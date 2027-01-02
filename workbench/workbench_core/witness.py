# Community research project. Use at your own risk. No warranty. Provided as is; not affiliated with the author's employer or Microsoft.
"""Cross-Family Witness Gate (ADR 0086 Phase 2, witness-verdict/v1).

Generalizes `docs/outside-observer-spec.md` Layer 3 into Tier 1 local and Tier 2 hosted workflows:
- Deterministic-first: hard policy invariants execute first and can never be overridden by any LLM.
- Cold isolation: witness receives only allowlisted redacted plan fields, live before-state, blast-radius diff,
  and F1 CLI backup digests -- never proposer chat history or rationale.
- Cross-family independence: witness model family must differ from proposer model family.
- Fail-closed dissent: `dissent` (or `error`/timeout when `witnessPolicy == "required"`) blocks 1-click confirm
  until revised or explicitly overridden (deterministic gate failures are never overridable).
"""

from __future__ import annotations

import hashlib
import hmac
import ipaddress
import json
import os
import re
import secrets
import shutil
import subprocess
import sys
import tempfile
import threading
import unicodedata
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Callable, Mapping
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Literal, Protocol

from .action_catalog import CATALOG_HASH, EXCLUDED_ACTIONS
from .audit import (
    _assert_no_ads_or_reparse,
    _assert_safe_regular_file,
    _enforce_owner_only_acl,
)
from .auth import build_minimal_cli_env
from .jcs import compute_local_l2_plan_hash64, verify_plan_hash64
from .profiles import (
    DEFAULT_CONTRACTS_DIR,
    NoRedirectHandler,
    _normalize_local_ollama_parts,
    build_local_ollama_opener,
    default_tenant_hash,
)

try:
    from avd_swarm_mcp import contracts as mcp_contracts
    from avd_swarm_mcp.egress import normalize_untrusted_text, scrub_telemetry_text
except ImportError:  # pragma: no cover - source checkout fallback
    _mcp_dir = Path(__file__).resolve().parents[1] / "mcp_server"
    if str(_mcp_dir) not in sys.path:
        sys.path.insert(0, str(_mcp_dir))
    from avd_swarm_mcp import contracts as mcp_contracts
    from avd_swarm_mcp.egress import normalize_untrusted_text, scrub_telemetry_text

REQUIRED_WITNESS_ACTIONS = frozenset(
    {
        "entra.user.revoke-sessions",
        "entra.group.member-change",
        "m365.user.license-change",
        "azure.vm.deallocate",
        "pac.env.toggle-admin-mode",
    }
)
OPTIONAL_WITNESS_ACTIONS = frozenset(
    {
        "intune.device.sync",
        "avd.host.toggle-drain",
    }
)
ALLOWED_EXTERNAL_WITNESS_BINARIES = frozenset({"claude", "codex", "opencode", "copilot", "grok"})
_SOVEREIGN_CLOUDS = frozenset({"usgov-gcc", "usgov-gcchigh", "usgov-dod"})
_SOVEREIGN_HOST_SUFFIXES = (".openai.azure.us", ".cognitiveservices.azure.us")
_COMMERCIAL_HOST_SUFFIXES = (".openai.azure.com", ".cognitiveservices.azure.com", ".anthropic.com", ".openai.com", ".x.ai")
_VALID_VERDICTS = frozenset({"approve", "warn", "dissent", "error"})
_VALID_FACT_STATUSES = frozenset({"verified", "contradicted", "unverified"})
_HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
_UNSAFE_OVERRIDE_RE = re.compile(
    "["
    "\x00-\x1f"
    "\x7f-\x9f"
    "\u00ad"
    "\u034f"
    "\u061c"
    "\u180e"
    "\u200b-\u200f"
    "\u2028-\u202e"
    "\u2060-\u2069"
    "\ufeff"
    "\U000e0000-\U000e007f"
    "]"
)
_EXCLUDED_COLD_KEYS = frozenset(
    {
        "messages",
        "chathistory",
        "chat_history",
        "conversation",
        "history",
        "prompt",
        "prompts",
        "proposerrationale",
        "proposer_rationale",
        "rationale",
        "assistantreply",
        "assistant_reply",
        "reasoning",
        "scratchpad",
    }
)
_REDACT_VALUE_KEYS = frozenset(
    {
        "opaqueref",
        "displaylabel",
        "resourcepath",
        "operator",
        "userid",
        "groupid",
        "deviceid",
        "skuid",
        "environmentid",
        "upn",
        "userprincipalname",
        "email",
        "tenanthash",
    }
)
_WITNESS_SYSTEM_PROMPT = (
    "You are an independent cold security witness reviewing a proposed administrative action plan. "
    "You receive only redacted structured fields. Respond strictly with a JSON object containing keys: "
    "verdict ('approve'|'warn'|'dissent'), factChecks (array of {claim, status, detail}), "
    "missedRisks (array of strings), preconditionGaps (array of strings), rationale (string)."
)

# Default witness schema cache
_WITNESS_SCHEMA_CACHE: dict[str, dict[str, Any]] = {}


def _utc_now() -> datetime:
    return datetime.now(UTC)


def _format_utc(dt: datetime) -> str:
    return dt.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def _parse_iso_utc(raw: str) -> datetime | None:
    if not isinstance(raw, str) or not raw.strip():
        return None
    s = raw.strip()
    if s.endswith("Z"):
        s = s[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(s)
    except ValueError:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=UTC)
    return dt.astimezone(UTC)


def _normalize_family(name: str | None) -> str:
    if not isinstance(name, str):
        return ""
    raw = name.strip().lower()
    if not raw:
        return ""
    # Collapse model tag suffixes like "llama3.1:8b" -> "llama3.1" or "provider/family-v1" -> "family"
    base = raw.split("/", 1)[-1].split(":", 1)[0]
    m = re.match(r"^(claude|gpt|gemini|grok|llama|qwen|mistral|phi|deepseek|gemma|command)", base)
    return m.group(1) if m else base


def _load_witness_schema(contracts_dir: Path | None = None) -> dict[str, Any]:
    base = Path(contracts_dir) if contracts_dir is not None else DEFAULT_CONTRACTS_DIR
    key = str(base.resolve())
    cached = _WITNESS_SCHEMA_CACHE.get(key)
    if cached is not None:
        return cached
    schema_path = base / "artifacts" / "witness-verdict.v1.schema.json"
    schema = json.loads(schema_path.read_text(encoding="utf-8"))
    _WITNESS_SCHEMA_CACHE[key] = schema
    return schema


def validate_witness_verdict(verdict: Mapping[str, Any], contracts_dir: Path | None = None) -> list[str]:
    """Validate a witness-verdict/v1 payload against its closed JSON Schema."""
    schema = _load_witness_schema(contracts_dir)
    return mcp_contracts.validate_against_schema(dict(verdict), schema)


def validate_witness_override(
    override: Mapping[str, Any] | None,
    *,
    expected_witness_id: str,
    expected_plan_hash64: str,
) -> str:
    """Validate explicit typed human override for a dissent/error witness verdict.

    Returns the normalized non-empty reason string or raises ValueError.
    """
    if not isinstance(override, Mapping):
        raise TypeError("Witness override must be an object containing witnessId and reason")
    ov_wid = str(override.get("witnessId") or "").strip()
    if not ov_wid or not hmac.compare_digest(ov_wid, str(expected_witness_id)):
        raise ValueError("Witness override witnessId does not match active verdict")
    ov_hash = override.get("planHash64")
    if ov_hash is not None and not verify_plan_hash64(str(ov_hash), str(expected_plan_hash64)):
        raise ValueError("Witness override planHash64 does not match plan")
    raw_reason = override.get("reason")
    if not isinstance(raw_reason, str):
        raise TypeError("Witness override reason must be a string")
    if _UNSAFE_OVERRIDE_RE.search(raw_reason):
        raise ValueError("Witness override reason contains forbidden bidi, zero-width, control, or Tag characters")
    norm = unicodedata.normalize("NFKC", raw_reason).strip()
    if len(norm) < 8:
        raise ValueError("Witness override reason must be at least 8 characters")
    if len(norm) > 512:
        raise ValueError("Witness override reason exceeds 512 characters")
    return norm


def resolve_witness_policy(
    plan: Mapping[str, Any],
    *,
    policy_overrides: Mapping[str, str] | None = None,
) -> Literal["optional", "required"]:
    """Determine whether a witness verdict is `required` or `optional` for the given plan."""
    action_id = str(plan.get("actionId") or "").strip()
    risk_tier = str(plan.get("riskTier") or "").strip()
    if policy_overrides and action_id in policy_overrides:
        val = str(policy_overrides[action_id]).strip().lower()
        if val in ("optional", "required"):
            return val  # type: ignore[return-value]
    if risk_tier == "L3" or action_id.startswith("clickops."):
        return "required"
    params = plan.get("params") if isinstance(plan.get("params"), Mapping) else {}
    batch_count = params.get("batchCount")
    if isinstance(batch_count, int) and not isinstance(batch_count, bool) and batch_count > 1:
        return "required"
    targets = params.get("targets")
    if isinstance(targets, (list, tuple)) and len(targets) > 1:
        return "required"
    if action_id in REQUIRED_WITNESS_ACTIONS or risk_tier == "L2-Standard":
        return "required"
    if action_id in OPTIONAL_WITNESS_ACTIONS:
        return "optional"
    return "required"


def run_deterministic_gate(
    plan: Mapping[str, Any],
    *,
    active_profile: Mapping[str, Any] | None = None,
    now: datetime | None = None,
) -> tuple[bool, list[str]]:
    """Run hard non-overridable deterministic invariants before any witness model call."""
    gaps: list[str] = []
    action_id = str(plan.get("actionId") or "").strip()
    risk_tier = str(plan.get("riskTier") or "").strip()

    if not action_id:
        gaps.append("missing-actionId")
    elif action_id in EXCLUDED_ACTIONS:
        gaps.append(f"excluded-action:{action_id}")

    is_clickops = action_id.startswith("clickops.")
    if is_clickops:
        if risk_tier not in ("L2-Standard", "L3"):
            gaps.append(f"disallowed-clickops-risk-tier:{risk_tier or 'missing'}")
        params = plan.get("params") if isinstance(plan.get("params"), Mapping) else {}
        if params.get("apiGap") is not True:
            gaps.append("clickops-missing-apiGap")
        rb_sha = str(params.get("runbookSha256") or "")
        if not _HEX64_RE.fullmatch(rb_sha):
            gaps.append("clickops-invalid-runbookSha256")
        recheck = str(params.get("apiRecheckAfter") or "")
        if not re.fullmatch(r"\d{4}-\d{2}-\d{2}", recheck):
            gaps.append("clickops-invalid-apiRecheckAfter")
        elif recheck < (now or _utc_now()).date().isoformat():
            gaps.append("clickops-apiRecheckAfter-expired")
        fallback = params.get("manualFallbackSteps")
        if not isinstance(fallback, list) or not fallback:
            gaps.append("clickops-missing-manualFallbackSteps")
    elif risk_tier not in ("L2-Light", "L2-Standard"):
        gaps.append(f"disallowed-risk-tier:{risk_tier or 'missing'}")

    claimed_hash = str(plan.get("planHash64") or "")
    if not _HEX64_RE.fullmatch(claimed_hash):
        gaps.append("invalid-planHash64-format")
    else:
        try:
            recomputed = compute_local_l2_plan_hash64(plan)
            if not verify_plan_hash64(claimed_hash, recomputed):
                gaps.append("planHash64-mismatch")
        except Exception:  # noqa: BLE001
            gaps.append("planHash64-recompute-failed")

    catalog_hash = str(plan.get("catalogHash") or "")
    if is_clickops:
        from .clickops import CLICKOPS_CATALOG_HASH

        if not (verify_plan_hash64(catalog_hash, CLICKOPS_CATALOG_HASH) or verify_plan_hash64(catalog_hash, CATALOG_HASH)):
            gaps.append("catalogHash-mismatch")
    elif not verify_plan_hash64(catalog_hash, CATALOG_HASH):
        gaps.append("catalogHash-mismatch")

    expires_raw = str(plan.get("expiresAtUtc") or "")
    expires_dt = _parse_iso_utc(expires_raw)
    current_dt = now or _utc_now()
    if expires_dt is None:
        gaps.append("invalid-expiresAtUtc")
    elif expires_dt <= current_dt:
        gaps.append("plan-expired")

    preconditions = plan.get("preconditions")
    if isinstance(preconditions, list):
        for pre in preconditions:
            if not isinstance(pre, Mapping):
                continue
            if pre.get("blocking") and pre.get("status") != "pass":
                name = str(pre.get("name") or "precondition")
                status = str(pre.get("status") or "unknown")
                gaps.append(f"blocking-precondition:{name}={status}")

    if active_profile is not None:
        active_pid = str(active_profile.get("profileId") or "")
        active_cloud = str(active_profile.get("cloud") or "")
        active_th = str(active_profile.get("tenantHash") or "").strip() or (
            default_tenant_hash(active_pid) if active_pid else ""
        )
        if active_profile.get("active") is False:
            gaps.append("profile-inactive")
        if str(plan.get("profileId") or "") != active_pid:
            gaps.append("profile-mismatch")
        if str(plan.get("cloud") or "") != active_cloud:
            gaps.append("cloud-mismatch")
        if str(plan.get("tenantHash") or "") != active_th:
            gaps.append("tenantHash-mismatch")

    return (len(gaps) == 0), gaps


def _hmac_pseudonym(value: str, key: bytes) -> str:
    digest = hmac.new(key, value.encode("utf-8"), hashlib.sha256).hexdigest()[:16]
    return f"hmac:{digest}"


def _scrub_and_pseudonymize(value: Any, *, key: bytes, field_name: str = "") -> Any:
    if isinstance(value, Mapping):
        out: dict[str, Any] = {}
        for k, v in value.items():
            ks = str(k)
            if ks.lower() in _EXCLUDED_COLD_KEYS:
                continue
            out[ks] = _scrub_and_pseudonymize(v, key=key, field_name=ks)
        return out
    if isinstance(value, (list, tuple)):
        return [_scrub_and_pseudonymize(item, key=key, field_name=field_name) for item in value]
    if isinstance(value, str):
        if field_name.lower() in _REDACT_VALUE_KEYS:
            return _hmac_pseudonym(value, key)
        cleaned = normalize_untrusted_text(scrub_telemetry_text(value))
        return cleaned[:512]
    return value


def build_cold_witness_bundle(
    plan: Mapping[str, Any],
    *,
    blast_radius_diff: Mapping[str, Any] | None = None,
    egress_mode: Literal["redacted", "local-only"] = "redacted",
    hmac_key: bytes | None = None,
) -> dict[str, Any]:
    """Construct a cold isolated bundle stripped of proposer conversation history or rationale."""
    if egress_mode not in ("redacted", "local-only"):
        raise ValueError(f"Unsupported witness egress_mode: {egress_mode!r}")

    cli_backup = plan.get("cliBackup") if isinstance(plan.get("cliBackup"), Mapping) else {}
    target_ref = plan.get("targetRef") if isinstance(plan.get("targetRef"), Mapping) else {}
    raw_bundle: dict[str, Any] = {
        "planHash64": str(plan.get("planHash64") or ""),
        "profileId": str(plan.get("profileId") or ""),
        "cloud": str(plan.get("cloud") or ""),
        "tenantHash": str(plan.get("tenantHash") or ""),
        "actionId": str(plan.get("actionId") or ""),
        "riskTier": str(plan.get("riskTier") or ""),
        "targetRef": {
            k: target_ref[k]
            for k in ("entityType", "opaqueRef", "displayLabel", "resourcePath")
            if k in target_ref
        },
        "params": dict(plan.get("params") or {}) if isinstance(plan.get("params"), Mapping) else {},
        "beforeState": dict(plan.get("beforeState") or {}) if isinstance(plan.get("beforeState"), Mapping) else {},
        "preconditions": list(plan.get("preconditions") or []) if isinstance(plan.get("preconditions"), list) else [],
        "cliBackupDigests": {
            "templateSha256": str(cli_backup.get("templateSha256") or ""),
            "renderedSha256": str(cli_backup.get("renderedSha256") or ""),
        },
        "expiresAtUtc": str(plan.get("expiresAtUtc") or ""),
        "blastRadiusDiff": dict(blast_radius_diff or {}),
    }

    if egress_mode == "redacted":
        key = hmac_key if hmac_key is not None else secrets.token_bytes(32)
        scrubbed = _scrub_and_pseudonymize(raw_bundle, key=key)
        assert isinstance(scrubbed, dict)
        # Keep cryptographic digests intact for binding checks
        scrubbed["planHash64"] = raw_bundle["planHash64"]
        scrubbed["cliBackupDigests"] = raw_bundle["cliBackupDigests"]
        return scrubbed

    # local-only still strips excluded proposer keys defensively
    return {k: v for k, v in raw_bundle.items() if k.lower() not in _EXCLUDED_COLD_KEYS}


def _sanitize_model_output(raw: Mapping[str, Any]) -> dict[str, Any]:
    verdict = str(raw.get("verdict") or "error").strip().lower()
    if verdict not in _VALID_VERDICTS:
        verdict = "error"

    fact_checks: list[dict[str, str]] = []
    for item in (raw.get("factChecks") or [])[:32]:
        if not isinstance(item, Mapping):
            continue
        claim = normalize_untrusted_text(str(item.get("claim") or "")).strip()[:256]
        if not claim:
            continue
        status = str(item.get("status") or "unverified").strip().lower()
        if status not in _VALID_FACT_STATUSES:
            status = "unverified"
        detail = normalize_untrusted_text(str(item.get("detail") or "")).strip()[:512]
        fact_checks.append({"claim": claim, "status": status, "detail": detail})

    missed_risks = [
        normalize_untrusted_text(str(r)).strip()[:512]
        for r in (raw.get("missedRisks") or [])[:32]
        if isinstance(r, str) and r.strip()
    ]
    precondition_gaps = [
        normalize_untrusted_text(str(g)).strip()[:512]
        for g in (raw.get("preconditionGaps") or [])[:32]
        if isinstance(g, str) and g.strip()
    ]
    rationale = normalize_untrusted_text(str(raw.get("rationale") or "")).strip()[:1024]
    error_code_raw = raw.get("errorCode")
    error_code = str(error_code_raw).strip()[:64] if isinstance(error_code_raw, str) and error_code_raw.strip() else None

    return {
        "verdict": verdict,
        "factChecks": fact_checks,
        "missedRisks": missed_risks,
        "preconditionGaps": precondition_gaps,
        "rationale": rationale,
        "errorCode": error_code,
    }


def _parse_json_response(text: str) -> dict[str, Any]:
    cleaned = text.strip()
    if cleaned.startswith("```"):
        cleaned = re.sub(r"^```(?:json)?\s*|\s*```$", "", cleaned, flags=re.IGNORECASE | re.DOTALL).strip()
    parsed = json.loads(cleaned)
    if not isinstance(parsed, dict):
        raise TypeError("Witness response must be a JSON object")
    return parsed


class WitnessAdapter(Protocol):
    """Protocol implemented by pluggable cold-witness adapters."""

    provider_type: Literal["local-ollama", "byo-cloud", "external-cli"]
    model_family: str
    egress_mode: Literal["redacted", "local-only"]

    def evaluate(self, cold_bundle: Mapping[str, Any]) -> dict[str, Any]:
        ...


class DeterministicWitnessAdapter:
    """Offline zero-LLM witness adapter that validates structural integrity without external calls."""

    provider_type: Literal["local-ollama", "byo-cloud", "external-cli"] = "local-ollama"
    model_family: str = "deterministic-policy"
    egress_mode: Literal["redacted", "local-only"] = "local-only"

    def evaluate(self, cold_bundle: Mapping[str, Any]) -> dict[str, Any]:
        action_id = str(cold_bundle.get("actionId") or "")
        risk_tier = str(cold_bundle.get("riskTier") or "")
        preconditions = cold_bundle.get("preconditions") or []
        gaps = [
            f"{p.get('name')}={p.get('status')}"
            for p in preconditions
            if isinstance(p, Mapping) and p.get("blocking") and p.get("status") != "pass"
        ]
        fact_checks = [
            {
                "claim": "planHash64 present (64 hex)",
                "status": "verified" if _HEX64_RE.fullmatch(str(cold_bundle.get("planHash64") or "")) else "contradicted",
                "detail": "Structural digest check passed." if not gaps else "Check blocking preconditions.",
            },
            {
                "claim": "cliBackup digests bound",
                "status": "verified"
                if _HEX64_RE.fullmatch(str((cold_bundle.get("cliBackupDigests") or {}).get("renderedSha256") or ""))
                else "unverified",
                "detail": "Deterministic cold witness check (no external LLM configured).",
            },
        ]
        missed_risks: list[str] = []
        if action_id == "entra.user.revoke-sessions":
            missed_risks.append("Active access tokens remain valid for up to ~1 hour after session revocation.")
        elif action_id == "azure.vm.deallocate":
            missed_risks.append("Residual managed disk and public IP charges continue after VM deallocation.")
        elif action_id == "avd.host.toggle-drain":
            missed_risks.append("Draining hosts may trigger standby VM autoscale double-billing.")
        return {
            "verdict": "dissent" if gaps else ("warn" if risk_tier == "L2-Standard" else "approve"),
            "factChecks": fact_checks,
            "missedRisks": missed_risks,
            "preconditionGaps": gaps,
            "rationale": (
                f"Offline deterministic witness evaluated {action_id} ({risk_tier}) with zero LLM egress."
            ),
        }


class LocalOllamaWitnessAdapter:
    """Loopback-only Ollama witness adapter (CodeQL py/full-ssrf-safe literal URL reconstruction)."""

    provider_type: Literal["local-ollama", "byo-cloud", "external-cli"] = "local-ollama"
    egress_mode: Literal["redacted", "local-only"] = "local-only"

    def __init__(
        self,
        base_url: str,
        model_family: str,
        *,
        timeout_s: float = 15.0,
        transport: Callable[[str, Mapping[str, Any], float], Mapping[str, Any]] | None = None,
    ) -> None:
        literal_host, port = _normalize_local_ollama_parts(base_url)
        self._literal_host = "[::1]" if literal_host == "[::1]" else "127.0.0.1"
        self._port = int(port) if port is not None else None
        self.model_family = model_family.strip()
        if not self.model_family:
            raise ValueError("model_family must be non-empty")
        self.timeout_s = max(1.0, min(float(timeout_s), 60.0))
        self._transport = transport

    def _build_chat_url(self) -> str:
        host_const = "[::1]" if self._literal_host == "[::1]" else "127.0.0.1"
        if self._port is not None:
            port_num = int(self._port)
            if not (1 <= port_num <= 65535):
                raise ValueError(f"Port out of range for local-ollama: {port_num}")
            return f"http://{host_const}:{port_num}/api/chat"
        return f"http://{host_const}/api/chat"

    def evaluate(self, cold_bundle: Mapping[str, Any]) -> dict[str, Any]:
        url = self._build_chat_url()
        payload = {
            "model": self.model_family,
            "stream": False,
            "format": "json",
            "messages": [
                {"role": "system", "content": _WITNESS_SYSTEM_PROMPT},
                {"role": "user", "content": json.dumps(dict(cold_bundle), sort_keys=True)},
            ],
        }
        if self._transport is not None:
            resp_obj = self._transport(url, payload, self.timeout_s)
        else:
            body = json.dumps(payload).encode("utf-8")
            req = urllib.request.Request(
                url,
                data=body,
                headers={"Content-Type": "application/json"},
                method="POST",
            )
            opener = build_local_ollama_opener()
            with opener.open(req, timeout=self.timeout_s) as resp:
                status = getattr(resp, "status", 200)
                if 300 <= status < 400:
                    raise ValueError(f"Redirect refused for local-ollama witness (status {status})")
                raw = resp.read(131072)
            resp_obj = json.loads(raw.decode("utf-8"))
        content = ""
        if isinstance(resp_obj, Mapping):
            msg = resp_obj.get("message")
            if isinstance(msg, Mapping) and isinstance(msg.get("content"), str):
                content = msg["content"]
            elif "verdict" in resp_obj:
                return dict(resp_obj)
        return _parse_json_response(content)


_DNS_HOSTNAME_RE = re.compile(
    r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$"
)
_SAFE_ENDPOINT_PATH_RE = re.compile(r"^/[A-Za-z0-9._/-]{0,128}$")


def _validate_byo_cloud_endpoint(endpoint_url: str, *, cloud: str, sovereign_approved: bool) -> str:
    if not isinstance(endpoint_url, str) or not endpoint_url.strip():
        raise ValueError("BYO cloud witness endpoint_url must be non-empty")
    parsed = urllib.parse.urlsplit(endpoint_url.strip())
    if parsed.scheme.lower() != "https":
        raise ValueError("BYO cloud witness endpoint must use https://")
    if parsed.username is not None or parsed.password is not None or "@" in parsed.netloc:
        raise ValueError("BYO cloud witness endpoint must not contain userinfo")
    if parsed.query or parsed.fragment:
        raise ValueError("BYO cloud witness endpoint must not contain query or fragment")
    hostname = (parsed.hostname or "").lower().rstrip(".")
    if not hostname or hostname in ("localhost", "127.0.0.1", "::1"):
        raise ValueError("BYO cloud witness endpoint must not target loopback")
    try:
        ip = ipaddress.ip_address(hostname)
        if ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_multicast:
            raise ValueError("BYO cloud witness endpoint must not target private/link-local IPs")
    except ValueError as exc:
        if "must not target" in str(exc):
            raise
    if not _DNS_HOSTNAME_RE.fullmatch(hostname):
        raise ValueError(f"Invalid BYO cloud witness DNS hostname: {hostname!r}")
    path = parsed.path or "/"
    if not _SAFE_ENDPOINT_PATH_RE.fullmatch(path) or ".." in path or "//" in path or "@" in path or "\\" in path:
        raise ValueError(f"Unsafe BYO cloud witness path: {path!r}")
    is_sovereign_host = any(hostname.endswith(sfx) for sfx in _SOVEREIGN_HOST_SUFFIXES)
    is_commercial_host = any(hostname.endswith(sfx) for sfx in _COMMERCIAL_HOST_SUFFIXES)
    if cloud in _SOVEREIGN_CLOUDS:
        if not (sovereign_approved and is_sovereign_host):
            raise PermissionError("sovereign-cloud-egress-blocked")
    elif not (is_commercial_host or is_sovereign_host):
        raise ValueError(f"Unrecognized BYO cloud witness host: {hostname!r}")
    return f"https://{hostname}{path}"


class ByoCloudWitnessAdapter:
    """Opt-in per-session BYO cloud witness adapter (redacted egress only, sovereign-gated)."""

    provider_type: Literal["local-ollama", "byo-cloud", "external-cli"] = "byo-cloud"
    egress_mode: Literal["redacted", "local-only"] = "redacted"

    def __init__(
        self,
        endpoint_url: str,
        model_family: str,
        *,
        api_key_env: str = "AVD_WITNESS_API_KEY",
        session_opt_in: bool = False,
        sovereign_approved: bool = False,
        cloud: str = "commercial",
        timeout_s: float = 15.0,
        transport: Callable[[str, Mapping[str, str], Mapping[str, Any], float], Mapping[str, Any]] | None = None,
    ) -> None:
        self.endpoint_url = endpoint_url.strip()
        self.model_family = model_family.strip()
        if not self.model_family:
            raise ValueError("model_family must be non-empty")
        self.api_key_env = api_key_env
        self.session_opt_in = bool(session_opt_in)
        self.sovereign_approved = bool(sovereign_approved)
        self.cloud = cloud
        self.timeout_s = max(1.0, min(float(timeout_s), 60.0))
        self._transport = transport

    def evaluate(self, cold_bundle: Mapping[str, Any]) -> dict[str, Any]:
        if not self.session_opt_in:
            return {
                "verdict": "error",
                "errorCode": "byo-cloud-disabled",
                "factChecks": [],
                "missedRisks": [],
                "preconditionGaps": ["BYO cloud witness requires explicit per-session opt-in."],
                "rationale": "Refused: byo-cloud witness is disabled by default.",
            }
        try:
            safe_url = _validate_byo_cloud_endpoint(
                self.endpoint_url,
                cloud=self.cloud,
                sovereign_approved=self.sovereign_approved,
            )
        except PermissionError:
            return {
                "verdict": "error",
                "errorCode": "sovereign-cloud-egress-blocked",
                "factChecks": [],
                "missedRisks": [],
                "preconditionGaps": [f"Cloud {self.cloud!r} blocks non-sovereign BYO witness egress."],
                "rationale": "Refused: sovereign cloud profiles require local or sovereign-approved witness endpoints.",
            }
        api_key = os.environ.get(self.api_key_env) or ""
        if not api_key and self._transport is None:
            return {
                "verdict": "error",
                "errorCode": "missing-api-key",
                "factChecks": [],
                "missedRisks": [],
                "preconditionGaps": [f"Environment variable {self.api_key_env} is not set."],
                "rationale": "Refused: witness API key must come from OS keyring/env.",
            }
        headers = {
            "Content-Type": "application/json",
            "Authorization": f"Bearer {api_key}" if api_key else "Bearer <injected-transport>",
        }
        payload = {
            "model": self.model_family,
            "messages": [
                {"role": "system", "content": _WITNESS_SYSTEM_PROMPT},
                {"role": "user", "content": json.dumps(dict(cold_bundle), sort_keys=True)},
            ],
        }
        if self._transport is not None:
            resp_obj = self._transport(safe_url, headers, payload, self.timeout_s)
            if isinstance(resp_obj, Mapping) and "verdict" in resp_obj:
                return dict(resp_obj)
            choices = resp_obj.get("choices") if isinstance(resp_obj, Mapping) else None
            if isinstance(choices, list) and choices:
                content = str(((choices[0] or {}).get("message") or {}).get("content") or "")
                return _parse_json_response(content)
            raise ValueError("Unexpected BYO cloud witness response shape")

        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirectHandler())
        req = urllib.request.Request(
            safe_url,
            data=json.dumps(payload).encode("utf-8"),
            headers=headers,
            method="POST",
        )
        with opener.open(req, timeout=self.timeout_s) as resp:
            status = getattr(resp, "status", 200)
            if 300 <= status < 400:
                raise ValueError(f"Redirect refused for BYO cloud witness (status {status})")
            raw = resp.read(131072)
        parsed = json.loads(raw.decode("utf-8"))
        choices = parsed.get("choices") if isinstance(parsed, Mapping) else None
        if isinstance(choices, list) and choices:
            content = str(((choices[0] or {}).get("message") or {}).get("content") or "")
            return _parse_json_response(content)
        if isinstance(parsed, Mapping) and "verdict" in parsed:
            return dict(parsed)
        raise ValueError("Unexpected BYO cloud witness response")


class ExternalCliWitnessAdapter:
    """Allowlisted external CLI witness adapter (`shell=False`, redacted stdin JSON only)."""

    provider_type: Literal["local-ollama", "byo-cloud", "external-cli"] = "external-cli"
    egress_mode: Literal["redacted", "local-only"] = "redacted"

    def __init__(
        self,
        argv_prefix: list[str] | tuple[str, ...],
        model_family: str,
        *,
        allowed_binaries: frozenset[str] = ALLOWED_EXTERNAL_WITNESS_BINARIES,
        timeout_s: float = 20.0,
        runner: Callable[..., subprocess.CompletedProcess[str]] | None = None,
    ) -> None:
        if not argv_prefix:
            raise ValueError("argv_prefix must be non-empty")
        binary = Path(argv_prefix[0]).stem.lower()
        if binary not in {b.lower() for b in allowed_binaries}:
            raise PermissionError(f"External witness binary {argv_prefix[0]!r} is not allowlisted")
        self.argv_prefix = [str(a) for a in argv_prefix]
        self.model_family = model_family.strip()
        if not self.model_family:
            raise ValueError("model_family must be non-empty")
        self.timeout_s = max(1.0, min(float(timeout_s), 60.0))
        self._runner = runner

    def evaluate(self, cold_bundle: Mapping[str, Any]) -> dict[str, Any]:
        stdin_payload = json.dumps(dict(cold_bundle), sort_keys=True)
        env = build_minimal_cli_env()
        if self._runner is not None:
            proc = self._runner(self.argv_prefix, input_text=stdin_payload, env=env, timeout_s=self.timeout_s)
        else:
            resolved = shutil.which(self.argv_prefix[0]) or self.argv_prefix[0]
            cmd = [resolved, *self.argv_prefix[1:]]
            proc = subprocess.run(
                cmd,
                input=stdin_payload,
                capture_output=True,
                text=True,
                timeout=self.timeout_s,
                env=env,
                shell=False,
                check=False,
            )
        if proc.returncode != 0:
            raise RuntimeError(f"External witness CLI exited with status {proc.returncode}")
        return _parse_json_response(proc.stdout)


class ApprovalFatigueTracker:
    """Tracks consecutive fast approvals to flag potential rubber-stamp approval fatigue."""

    def __init__(self, *, fast_threshold_s: float = 3.0, streak_limit: int = 5) -> None:
        self.fast_threshold_s = float(fast_threshold_s)
        self.streak_limit = int(streak_limit)
        self._lock = threading.Lock()
        self._fast_approval_streak = 0
        self._rejections = 0

    def record(self, *, approved: bool, elapsed_s: float) -> bool:
        with self._lock:
            if not approved:
                self._fast_approval_streak = 0
                self._rejections += 1
                return False
            if elapsed_s < self.fast_threshold_s:
                self._fast_approval_streak += 1
            else:
                self._fast_approval_streak = 0
            return self._fast_approval_streak >= self.streak_limit

    @property
    def is_fatigued(self) -> bool:
        with self._lock:
            return self._fast_approval_streak >= self.streak_limit


class WitnessStore:
    """Per-profile owner-only witness verdict persistence (symlink/junction/ADS-safe)."""

    def __init__(self, state_dir: Path) -> None:
        self.state_dir = Path(state_dir)
        _assert_no_ads_or_reparse(self.state_dir)
        self._lock = threading.RLock()

    def _verdict_path(self, profile_id: str, plan_hash64: str) -> Path:
        if not re.fullmatch(r"^[a-z0-9][a-z0-9-]{0,62}$", profile_id):
            raise ValueError(f"Invalid profileId for witness store: {profile_id!r}")
        if not _HEX64_RE.fullmatch(plan_hash64):
            raise ValueError("planHash64 must be 64 lowercase hex characters")
        p = self.state_dir / "profiles" / profile_id / "witness" / f"{plan_hash64}.json"
        _assert_no_ads_or_reparse(p)
        return p

    def save_verdict(self, profile_id: str, verdict: Mapping[str, Any]) -> Path:
        plan_hash64 = str(verdict.get("planHash64") or "")
        path = self._verdict_path(profile_id, plan_hash64)
        with self._lock:
            path.parent.mkdir(parents=True, exist_ok=True)
            _enforce_owner_only_acl(path.parent, is_dir=True)
            encoded = (json.dumps(dict(verdict), indent=2, sort_keys=True) + "\n").encode("utf-8")
            fd, tmp_name = tempfile.mkstemp(prefix=".witness-", suffix=".tmp", dir=str(path.parent))
            tmp_path = Path(tmp_name)
            try:
                if os.name != "nt":
                    os.fchmod(fd, 0o600)
                with os.fdopen(fd, "wb") as fh:
                    fh.write(encoded)
                    fh.flush()
                    os.fsync(fh.fileno())
                _enforce_owner_only_acl(tmp_path, is_dir=False)
                os.replace(tmp_path, path)
                _enforce_owner_only_acl(path, is_dir=False)
            except Exception:
                tmp_path.unlink(missing_ok=True)
                raise
        return path

    def load_verdict(self, profile_id: str, plan_hash64: str) -> dict[str, Any] | None:
        if not isinstance(plan_hash64, str) or not _HEX64_RE.fullmatch(plan_hash64.strip()):
            return None
        path = self._verdict_path(profile_id, plan_hash64.strip())
        with self._lock:
            if not path.exists():
                return None
            _assert_safe_regular_file(path)
            try:
                loaded = json.loads(path.read_text(encoding="utf-8"))
            except (OSError, json.JSONDecodeError):
                return None
            return loaded if isinstance(loaded, dict) else None


class WitnessGate:
    """Orchestrates deterministic checks, cold isolation, cross-family check, and schema validation."""

    def __init__(
        self,
        adapter: WitnessAdapter | None = None,
        *,
        policy_overrides: Mapping[str, str] | None = None,
        fatigue_tracker: ApprovalFatigueTracker | None = None,
        contracts_dir: Path | None = None,
        now_fn: Callable[[], datetime] | None = None,
    ) -> None:
        self.adapter: WitnessAdapter = adapter if adapter is not None else DeterministicWitnessAdapter()
        self.policy_overrides = dict(policy_overrides or {})
        self.fatigue_tracker = fatigue_tracker
        self.contracts_dir = contracts_dir
        self._now = now_fn or _utc_now

    def evaluate_plan(
        self,
        plan: Mapping[str, Any],
        *,
        active_profile: Mapping[str, Any] | None = None,
        proposer_model_family: str | None = None,
        blast_radius_diff: Mapping[str, Any] | None = None,
        hmac_key: bytes | None = None,
    ) -> dict[str, Any]:
        now_dt = self._now()
        policy = resolve_witness_policy(plan, policy_overrides=self.policy_overrides)
        det_passed, det_gaps = run_deterministic_gate(plan, active_profile=active_profile, now=now_dt)
        witness_id = f"wit-{secrets.token_hex(6)}"
        raw_hash = str(plan.get("planHash64") or "")
        safe_hash = raw_hash if _HEX64_RE.fullmatch(raw_hash) else ("0" * 64)

        norm_proposer = _normalize_family(proposer_model_family)
        norm_witness = _normalize_family(self.adapter.model_family)

        # Cross-family independence check
        if norm_proposer and norm_proposer == norm_witness:
            verdict_doc: dict[str, Any] = {
                "witnessId": witness_id,
                "planHash64": safe_hash,
                "verdict": "error",
                "deterministicGatePassed": det_passed,
                "modelFamily": self.adapter.model_family[:64],
                "providerType": self.adapter.provider_type,
                "egressMode": self.adapter.egress_mode,
                "factChecks": [],
                "missedRisks": [],
                "preconditionGaps": list(det_gaps) + ["witness model family must differ from proposer model family"],
                "evaluatedAtUtc": _format_utc(now_dt),
                "proposerModelFamily": proposer_model_family[:64] if proposer_model_family else None,
                "witnessPolicy": policy,
                "rationale": "Fail-closed: cross-family witness cannot share the proposer model family.",
                "approvalFatigueFlag": bool(self.fatigue_tracker.is_fatigued) if self.fatigue_tracker else False,
                "errorCode": "same-model-family",
            }
            return verdict_doc

        cold_bundle = build_cold_witness_bundle(
            plan,
            blast_radius_diff=blast_radius_diff,
            egress_mode=self.adapter.egress_mode,
            hmac_key=hmac_key,
        )

        error_code: str | None = None
        try:
            raw_result = self.adapter.evaluate(cold_bundle)
            sanitized = _sanitize_model_output(raw_result)
            error_code = sanitized.pop("errorCode", None)
        except TimeoutError:
            sanitized = {
                "verdict": "error",
                "factChecks": [],
                "missedRisks": [],
                "preconditionGaps": ["witness-timeout"],
                "rationale": "Fail-closed: witness evaluation timed out.",
            }
            error_code = "witness-timeout"
        except Exception as exc:  # noqa: BLE001
            sanitized = {
                "verdict": "error",
                "factChecks": [],
                "missedRisks": [],
                "preconditionGaps": [normalize_untrusted_text(f"witness-error: {type(exc).__name__}")[:256]],
                "rationale": "Fail-closed: witness adapter returned an error.",
            }
            error_code = "witness-error"

        final_verdict = sanitized["verdict"]
        combined_gaps = list(dict.fromkeys([*det_gaps, *sanitized["preconditionGaps"]]))[:32]
        missed_risks = list(sanitized["missedRisks"])

        # Deterministic gate can NEVER be overridden by any LLM response.
        if not det_passed and final_verdict in ("approve", "warn"):
            final_verdict = "dissent"
            if "deterministic-gate-failed" not in combined_gaps:
                combined_gaps.insert(0, "deterministic-gate-failed")

        fatigue_flag = False
        if self.fatigue_tracker and self.fatigue_tracker.is_fatigued:
            fatigue_flag = True
            note = "Rubber-stamp approval-fatigue streak detected; review diff carefully."
            if note not in missed_risks:
                missed_risks.append(note)

        verdict_doc = {
            "witnessId": witness_id,
            "planHash64": safe_hash,
            "verdict": final_verdict,
            "deterministicGatePassed": det_passed,
            "modelFamily": self.adapter.model_family[:64],
            "providerType": self.adapter.provider_type,
            "egressMode": self.adapter.egress_mode,
            "factChecks": sanitized["factChecks"],
            "missedRisks": missed_risks[:32],
            "preconditionGaps": combined_gaps[:32],
            "evaluatedAtUtc": _format_utc(now_dt),
            "proposerModelFamily": proposer_model_family[:64] if proposer_model_family else None,
            "witnessPolicy": policy,
            "rationale": sanitized["rationale"],
            "approvalFatigueFlag": fatigue_flag,
            "errorCode": error_code,
        }
        errors = validate_witness_verdict(verdict_doc, self.contracts_dir)
        if errors:
            raise ValueError(f"Generated witness-verdict/v1 failed schema validation: {'; '.join(errors)}")
        return verdict_doc
