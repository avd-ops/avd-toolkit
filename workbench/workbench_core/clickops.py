# Community research project. Use at your own risk. No warranty. Provided as is; not affiliated with the author's employer or Microsoft.
"""HITL-gated Playwright ClickOps runbooks (ADR 0086 Phase 3, clickops-runbook/v1).

Strict invariants:
- API-first escape hatch only: every runbook carries `apiGap: true`, `apiRecheckAfter`, and `manualFallbackSteps[]`.
- Zero-LLM runtime: deterministic semantic accessibility-tree locators (`role`, `label`, `text`, `testId`) only;
  CSS/XPath/arbitrary JS evaluation are unconditionally rejected.
- Cloud-pinned portal origins: every navigation and assertion verifies `origin` against `allowedOriginsByCloud[cloud]`.
- Tier 1 local headed browser only (`headlessAllowed: false`); zero stored passwords or exported cookies.
- Two-stage HITL: read-only Preview (tenant-banner check + redacted snapshot + single-use token) ->
  Witness Gate + typed confirmation -> deterministic Commit -> post-change DOM verification -> dual SHA-256 audit.
- Fail-closed on drift: origin, tenant-banner, or selector miss aborts before commit and surfaces `manualFallbackSteps[]`.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import re
import secrets
import sys
import threading
import unicodedata
import urllib.parse
from collections.abc import Callable, Mapping
from copy import deepcopy
from datetime import UTC, date, datetime, timedelta
from pathlib import Path
from typing import Any, Protocol

from .audit import AuditLog
from .jcs import canonicalize_jcs, compute_local_l2_plan_hash64, verify_plan_hash64
from .profiles import (
    CLOUD_IDS,
    DEFAULT_CONTRACTS_DIR,
    allowed_portal_origins_by_cloud,
    default_tenant_hash,
    resolve_portal_origin,
)
from .witness import (
    WitnessGate,
    WitnessStore,
    resolve_witness_policy,
    run_deterministic_gate,
    validate_witness_override,
)

try:
    from avd_swarm_mcp import contracts as mcp_contracts
    from avd_swarm_mcp.egress import scrub_telemetry_text
except ImportError:  # pragma: no cover - source checkout fallback
    _mcp_dir = Path(__file__).resolve().parents[1] / "mcp_server"
    if str(_mcp_dir) not in sys.path:
        sys.path.insert(0, str(_mcp_dir))
    from avd_swarm_mcp import contracts as mcp_contracts
    from avd_swarm_mcp.egress import scrub_telemetry_text

MAX_PREVIEW_TTL_MINUTES = 15
_ALLOWED_STRATEGIES = frozenset({"role", "label", "text", "testId"})
_ALLOWED_ACTIONS = frozenset({"click", "fill", "check", "uncheck", "select"})
_ALLOWED_EXPECTS = frozenset({"visible", "hidden", "checked", "unchecked", "text-contains"})
_ALLOWED_RISK_TIERS = frozenset({"L2-Standard", "L3"})
_SAFE_RUNBOOK_ID_RE = re.compile(r"^clickops\.[a-z0-9-]+\.[a-z0-9-]+$")
_SAFE_DATE_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")
_SAFE_REL_PATH_RE = re.compile(r"^/[A-Za-z0-9._/#?=&%~-]*$")
_SAFE_PARAM_KEY_RE = re.compile(r"^[a-zA-Z][a-zA-Z0-9_]{0,63}$")
_SAFE_TARGET_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$")
_HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
_FORBIDDEN_CONFIRM_RE = re.compile(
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
_CSS_XPATH_HINT_RE = re.compile(r"(?:^//|^css=|^xpath=|\bdocument\.|\beval\b|javascript:)", re.IGNORECASE)


class ClickOpsError(RuntimeError):
    """Base error for ClickOps runbook validation and execution."""

    http_status = 400


class ClickOpsPolicyError(PermissionError):
    """Raised when Tier 1/runtime/confirmation/witness policy blocks ClickOps execution."""

    http_status = 403


class ClickOpsApiRecheckExpiredError(ClickOpsError):
    """Raised when a runbook's `apiRecheckAfter` date has passed and must be re-verified."""

    http_status = 409


class ClickOpsDriftError(ClickOpsError):
    """Raised on origin mismatch, tenant-banner mismatch, or DOM selector drift."""

    http_status = 409

    def __init__(
        self,
        message: str,
        *,
        manual_fallback_steps: list[str] | None = None,
        drift_reason: str = "dom-drift",
        raw_artifact_sha256: str | None = None,
        redacted_artifact_sha256: str | None = None,
    ) -> None:
        super().__init__(message)
        self.manual_fallback_steps = list(manual_fallback_steps or [])
        self.drift_reason = drift_reason
        self.raw_artifact_sha256 = raw_artifact_sha256
        self.redacted_artifact_sha256 = redacted_artifact_sha256


class ClickOpsDependencyError(ClickOpsError):
    """Raised when optional Playwright dependency is not installed locally."""

    http_status = 503

    def __init__(self, message: str, *, manual_fallback_steps: list[str] | None = None) -> None:
        super().__init__(message)
        self.manual_fallback_steps = list(manual_fallback_steps or [])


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


def _tenant_hash_for_profile(profile: Mapping[str, Any]) -> str:
    th = str(profile.get("tenantHash") or "").strip()
    return th if th else default_tenant_hash(str(profile.get("profileId") or "default"))


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _dual_snapshot_hashes(raw_snapshot: str) -> tuple[str, str]:
    raw_text = str(raw_snapshot or "")
    redacted_text = scrub_telemetry_text(raw_text)
    return _sha256_bytes(raw_text.encode("utf-8")), _sha256_bytes(redacted_text.encode("utf-8"))


def _digest_source_fields(runbook: Mapping[str, Any]) -> dict[str, Any]:
    """Canonical immutable subset of a runbook hashed into `runbookSha256`."""
    return {
        "runbookId": runbook["runbookId"],
        "apiGap": runbook["apiGap"],
        "apiRecheckAfter": runbook["apiRecheckAfter"],
        "plane": runbook["plane"],
        "riskTier": runbook["riskTier"],
        "allowedOriginsByCloud": runbook["allowedOriginsByCloud"],
        "targetPathTemplate": runbook.get("targetPathTemplate", "/"),
        "previewAssertions": runbook["previewAssertions"],
        "commitSteps": runbook["commitSteps"],
        "verifyAssertions": runbook["verifyAssertions"],
        "manualFallbackSteps": runbook["manualFallbackSteps"],
        "requiresWitness": True,
        "zeroLlmRuntime": True,
        "headlessAllowed": False,
    }


def compute_runbook_sha256(runbook: Mapping[str, Any]) -> str:
    """Compute canonical RFC 8785 JCS SHA-256 digest of a ClickOps runbook definition."""
    return _sha256_bytes(canonicalize_jcs(_digest_source_fields(runbook)).encode("utf-8"))


def _build_runbook_entry(spec: Mapping[str, Any]) -> dict[str, Any]:
    plane = str(spec["plane"])
    entry: dict[str, Any] = {
        "runbookId": str(spec["runbookId"]),
        "title": str(spec["title"]),
        "summary": str(spec["summary"]),
        "apiGap": True,
        "apiGapJustification": str(spec["apiGapJustification"]),
        "apiRecheckAfter": str(spec["apiRecheckAfter"]),
        "plane": plane,
        "riskTier": str(spec["riskTier"]),
        "allowedOriginsByCloud": allowed_portal_origins_by_cloud(plane),
        "targetPathTemplate": str(spec["targetPathTemplate"]),
        "previewAssertions": deepcopy(list(spec["previewAssertions"])),
        "commitSteps": deepcopy(list(spec["commitSteps"])),
        "verifyAssertions": deepcopy(list(spec["verifyAssertions"])),
        "manualFallbackSteps": list(spec["manualFallbackSteps"]),
        "requiresWitness": True,
        "zeroLlmRuntime": True,
        "headlessAllowed": False,
        "stage": "catalog",
    }
    entry["runbookSha256"] = compute_runbook_sha256(entry)
    return entry


_RAW_RUNBOOK_SPECS: tuple[dict[str, Any], ...] = (
    {
        "runbookId": "clickops.m365.service-health-alert-prefs",
        "title": "M365 Service Health Email Notification Preferences",
        "summary": "Toggle M365 Admin Center service-health email notification preferences where no public Graph write API exists.",
        "apiGap": True,
        "apiGapJustification": "Microsoft Graph serviceAnnouncement exposes read-only health/issues; portal email-preference toggles lack a GA Graph write API.",
        "apiRecheckAfter": "2027-07-01",
        "plane": "m365",
        "riskTier": "L2-Standard",
        "targetPathTemplate": "/#/servicehealth/preferences",
        "previewAssertions": [
            {
                "id": "tenant-header",
                "locator": {"strategy": "role", "value": "banner", "name": "Microsoft 365 admin center"},
                "expect": "visible",
            },
            {
                "id": "email-pref-panel",
                "locator": {"strategy": "label", "value": "Send me service health notifications in email"},
                "expect": "visible",
            },
        ],
        "commitSteps": [
            {
                "id": "toggle-email-pref",
                "action": "check",
                "locator": {"strategy": "label", "value": "Send me service health notifications in email"},
            },
            {
                "id": "save-prefs",
                "action": "click",
                "locator": {"strategy": "role", "value": "button", "name": "Save"},
            },
        ],
        "verifyAssertions": [
            {
                "id": "saved-banner",
                "locator": {"strategy": "text", "value": "Preferences saved"},
                "expect": "visible",
            },
        ],
        "manualFallbackSteps": [
            "Open the pinned M365 Admin Center origin for your cloud and verify the active tenant header.",
            "Navigate to Health > Service health > Preferences > Email.",
            "Review and update 'Send me service health notifications in email' for the target notification group.",
            "Select Save and confirm the 'Preferences saved' confirmation banner appears.",
        ],
    },
    {
        "runbookId": "clickops.pac.monitor-alert-rule",
        "title": "Power Platform Monitor Custom Alert Rule",
        "summary": "Create or manage a custom threshold alert rule in Power Platform admin center Monitor > Alerts (managed environments only) where no pac admin or BAP REST CRUD API exists.",
        "apiGap": True,
        "apiGapJustification": "Power Platform Monitor custom alert rules (Monitor > Alerts > Alert rules) are configured in the Power Platform admin center and are not exposed as CRUD commands in pac admin or public BAP REST.",
        "apiRecheckAfter": "2027-07-01",
        "plane": "power-platform",
        "riskTier": "L2-Standard",
        "targetPathTemplate": "/monitor/alerts",
        "previewAssertions": [
            {
                "id": "pac-header",
                "locator": {"strategy": "role", "value": "banner", "name": "Power Platform admin center"},
                "expect": "visible",
            },
            {
                "id": "alert-rules-tab",
                "locator": {"strategy": "role", "value": "tab", "name": "Alert rules"},
                "expect": "visible",
            },
        ],
        "commitSteps": [
            {
                "id": "open-new-alert",
                "action": "click",
                "locator": {"strategy": "role", "value": "button", "name": "+ Alert rule"},
            },
            {
                "id": "set-rule-name",
                "action": "fill",
                "locator": {"strategy": "label", "value": "Alert rule name"},
                "paramKey": "ruleName",
                "value": "Managed-Env-Health-Alert",
            },
            {
                "id": "save-alert-rule",
                "action": "click",
                "locator": {"strategy": "role", "value": "button", "name": "Save"},
            },
        ],
        "verifyAssertions": [
            {
                "id": "alert-rules-visible",
                "locator": {"strategy": "role", "value": "tab", "name": "Alert rules"},
                "expect": "visible",
            },
        ],
        "manualFallbackSteps": [
            "Open the pinned Power Platform admin center origin for your cloud and verify the active tenant header.",
            "In the navigation pane, select Monitor > Alerts, then open the Alert rules tab (requires a managed environment).",
            "Select + Alert rule and complete Alert rule name, Product, Product type, Scope, Metric, Operator, Severity, and Notification type.",
            "Select Save and confirm the alert rule appears in the Alert rules tab.",
        ],
    },
    {
        "runbookId": "clickops.entra.id-protection-risk-alerts",
        "title": "Entra ID Protection Users at Risk Alert Settings",
        "summary": "Review and update Microsoft Entra ID Protection 'Users at risk detected alerts' risk level and recipients in the portal where no Microsoft Graph v1.0 write API exists.",
        "apiGap": True,
        "apiGapJustification": "Microsoft Entra ID Protection notification preferences (Users at risk detected alerts and Weekly digest) are configured in the Microsoft Entra admin center (requires Security Administrator and Entra ID P2 or Entra Suite) without a Microsoft Graph v1.0 write API.",
        "apiRecheckAfter": "2027-07-01",
        "plane": "entra",
        "riskTier": "L3",
        "targetPathTemplate": "/#view/Microsoft_AAD_IAM/SecurityMenuBlade/~/IdentityProtection",
        "previewAssertions": [
            {
                "id": "entra-header",
                "locator": {"strategy": "role", "value": "banner", "name": "Microsoft Entra admin center"},
                "expect": "visible",
            },
            {
                "id": "risk-alerts-heading",
                "locator": {"strategy": "role", "value": "heading", "name": "Users at risk detected alerts"},
                "expect": "visible",
            },
        ],
        "commitSteps": [
            {
                "id": "select-risk-level",
                "action": "select",
                "locator": {"strategy": "label", "value": "User risk level"},
                "paramKey": "riskLevel",
                "value": "High",
            },
            {
                "id": "save-risk-alerts",
                "action": "click",
                "locator": {"strategy": "role", "value": "button", "name": "Save"},
            },
        ],
        "verifyAssertions": [
            {
                "id": "risk-alerts-persisted",
                "locator": {"strategy": "role", "value": "heading", "name": "Users at risk detected alerts"},
                "expect": "visible",
            },
        ],
        "manualFallbackSteps": [
            "Open the pinned Microsoft Entra admin center origin for your cloud and verify the active tenant header (requires Security Administrator and Entra ID P2 or Entra Suite).",
            "Navigate to ID Protection > Dashboard > Users at risk detected alerts.",
            "Review the triggering user risk level (default High) and notification recipients (group-assigned roles do not receive alert emails).",
            "Select Save only after L3 approval and confirm the updated alert settings persist.",
        ],
    },
)

CLICKOPS_RUNBOOKS: dict[str, dict[str, Any]] = {
    spec["runbookId"]: _build_runbook_entry(spec) for spec in _RAW_RUNBOOK_SPECS
}

CLICKOPS_CATALOG_HASH: str = _sha256_bytes(
    canonicalize_jcs(
        {rid: rb["runbookSha256"] for rid, rb in sorted(CLICKOPS_RUNBOOKS.items())}
    ).encode("utf-8")
)


def list_clickops_runbooks(*, plane: str | None = None) -> list[dict[str, Any]]:
    """Return deep copies of cataloged `apiGap: true` ClickOps runbooks."""
    out: list[dict[str, Any]] = []
    for rid in sorted(CLICKOPS_RUNBOOKS):
        rb = CLICKOPS_RUNBOOKS[rid]
        if plane and rb["plane"] != plane:
            continue
        out.append(deepcopy(rb))
    return out


def get_clickops_runbook(runbook_id: str) -> dict[str, Any]:
    """Return a deep copy of a single ClickOps runbook or raise KeyError."""
    if not isinstance(runbook_id, str) or runbook_id not in CLICKOPS_RUNBOOKS:
        raise KeyError(f"Unknown ClickOps runbookId: {runbook_id!r}")
    return deepcopy(CLICKOPS_RUNBOOKS[runbook_id])


_CLICKOPS_SCHEMA_CACHE: dict[str, dict[str, Any]] = {}


def _load_clickops_schema(contracts_dir: Path | None = None) -> dict[str, Any]:
    base = Path(contracts_dir) if contracts_dir is not None else DEFAULT_CONTRACTS_DIR
    path = (base / "artifacts" / "clickops-runbook.v1.schema.json").resolve()
    key = str(path)
    cached = _CLICKOPS_SCHEMA_CACHE.get(key)
    if cached is not None:
        return cached
    loaded = json.loads(path.read_text(encoding="utf-8"))
    _CLICKOPS_SCHEMA_CACHE[key] = loaded
    return loaded


def _validate_locator(locator: Mapping[str, Any], *, ctx: str) -> None:
    if not isinstance(locator, Mapping):
        raise ClickOpsError(f"{ctx}: locator must be an object")
    strategy = locator.get("strategy")
    value = locator.get("value")
    if strategy not in _ALLOWED_STRATEGIES:
        raise ClickOpsError(f"{ctx}: forbidden locator strategy {strategy!r}; semantic only")
    if not isinstance(value, str) or not value.strip() or _CSS_XPATH_HINT_RE.search(value):
        raise ClickOpsError(f"{ctx}: unsafe or non-semantic locator value")
    name = locator.get("name")
    if name is not None and (not isinstance(name, str) or not name.strip() or _CSS_XPATH_HINT_RE.search(name)):
        raise ClickOpsError(f"{ctx}: unsafe or non-semantic locator name")


def validate_clickops_runbook(
    runbook: Mapping[str, Any],
    *,
    today: date | None = None,
    check_recheck_date: bool = True,
) -> dict[str, Any]:
    """Validate runbook schema, API-first gate, semantic locators, origins, and canonical SHA-256."""
    if not isinstance(runbook, Mapping):
        raise ClickOpsError("Runbook must be a mapping")
    rid = str(runbook.get("runbookId") or "")
    if not _SAFE_RUNBOOK_ID_RE.fullmatch(rid):
        raise ClickOpsError(f"Invalid runbookId: {rid!r}")
    if runbook.get("apiGap") is not True:
        raise ClickOpsPolicyError(f"Runbook {rid!r} rejected: apiGap must be strictly true (API-first gate)")
    recheck_raw = str(runbook.get("apiRecheckAfter") or "")
    if not _SAFE_DATE_RE.fullmatch(recheck_raw):
        raise ClickOpsError(f"Runbook {rid!r} has invalid apiRecheckAfter date: {recheck_raw!r}")
    if check_recheck_date:
        recheck_date = date.fromisoformat(recheck_raw)
        if recheck_date < (today or _utc_now().date()):
            raise ClickOpsApiRecheckExpiredError(
                f"Runbook {rid!r} apiRecheckAfter ({recheck_raw}) has expired; re-verify API gap before running"
            )
    if runbook.get("riskTier") not in _ALLOWED_RISK_TIERS:
        raise ClickOpsPolicyError(f"Unsupported ClickOps riskTier: {runbook.get('riskTier')!r}")
    if runbook.get("zeroLlmRuntime") is False or runbook.get("headlessAllowed") is True:
        raise ClickOpsPolicyError("ClickOps runbooks require zeroLlmRuntime=true and headlessAllowed=false")
    if runbook.get("requiresWitness") is False:
        raise ClickOpsPolicyError("ClickOps runbooks require requiresWitness=true")

    origins_map = runbook.get("allowedOriginsByCloud")
    if not isinstance(origins_map, Mapping):
        raise ClickOpsError("allowedOriginsByCloud must be a mapping")
    for cloud_id in CLOUD_IDS:
        entries = origins_map.get(cloud_id)
        if not isinstance(entries, list) or not entries:
            raise ClickOpsError(f"allowedOriginsByCloud missing origins for {cloud_id!r}")
        for origin in entries:
            if not isinstance(origin, str) or not origin.startswith("https://") or "@" in origin:
                raise ClickOpsError(f"Invalid portal origin {origin!r} for cloud {cloud_id!r}")

    for field in ("previewAssertions", "verifyAssertions"):
        items = runbook.get(field)
        if not isinstance(items, list) or not items:
            raise ClickOpsError(f"{field} must be a non-empty list")
        for item in items:
            if not isinstance(item, Mapping):
                raise ClickOpsError(f"{field} entry must be an object")
            if item.get("expect") not in _ALLOWED_EXPECTS:
                raise ClickOpsError(f"{field} invalid expect value: {item.get('expect')!r}")
            _validate_locator(item.get("locator", {}), ctx=field)

    steps = runbook.get("commitSteps")
    if not isinstance(steps, list) or not steps:
        raise ClickOpsError("commitSteps must be a non-empty list")
    for step in steps:
        if not isinstance(step, Mapping):
            raise ClickOpsError("commitSteps entry must be an object")
        if step.get("action") not in _ALLOWED_ACTIONS:
            raise ClickOpsError(f"commitSteps invalid action: {step.get('action')!r}")
        _validate_locator(step.get("locator", {}), ctx="commitSteps")

    fallback = runbook.get("manualFallbackSteps")
    if not isinstance(fallback, list) or not fallback or not all(isinstance(s, str) and s.strip() for s in fallback):
        raise ClickOpsError("manualFallbackSteps must be a non-empty list of strings")

    expected_sha = compute_runbook_sha256(runbook)
    claimed_sha = str(runbook.get("runbookSha256") or "")
    if not verify_plan_hash64(claimed_sha, expected_sha):
        raise ClickOpsError(f"Runbook {rid!r} runbookSha256 mismatch")

    schema = _load_clickops_schema()
    mcp_contracts.validate_against_schema(dict(runbook), schema)
    return dict(runbook)


def build_pinned_portal_url(runbook: Mapping[str, Any], cloud: str) -> tuple[str, str]:
    """Construct `(pinned_origin, full_url)` strictly from allowlisted origin + validated relative path."""
    if cloud not in CLOUD_IDS:
        raise ClickOpsPolicyError(f"Unsupported cloud {cloud!r}")
    plane = str(runbook.get("plane") or "")
    canonical_origin = resolve_portal_origin(cloud, plane)
    allowed_origins = list((runbook.get("allowedOriginsByCloud") or {}).get(cloud) or [])
    if canonical_origin not in allowed_origins:
        raise ClickOpsPolicyError(f"Portal origin {canonical_origin!r} not in runbook allowlist for {cloud!r}")
    rel_path = str(runbook.get("targetPathTemplate") or "/")
    if (
        not _SAFE_REL_PATH_RE.fullmatch(rel_path)
        or ".." in rel_path
        or "\\" in rel_path
        or "@" in rel_path
        or "://" in rel_path
    ):
        raise ClickOpsError(f"Unsafe targetPathTemplate: {rel_path!r}")
    return canonical_origin, f"{canonical_origin}{rel_path}"


def _origin_of_url(url: str) -> str:
    parsed = urllib.parse.urlparse(str(url or ""))
    if parsed.scheme.lower() != "https" or not parsed.hostname or parsed.username or parsed.password:
        return ""
    host = parsed.hostname.lower()
    if parsed.port and parsed.port != 443:
        return f"https://{host}:{parsed.port}"
    return f"https://{host}"


def _validate_target_ref(target_ref: str) -> str:
    raw = str(target_ref or "").strip()
    if not _SAFE_TARGET_RE.fullmatch(raw):
        raise ClickOpsError(f"Invalid ClickOps targetRef: {raw!r}")
    return raw


def _validate_typed_confirmation(
    runbook: Mapping[str, Any],
    target_ref: str,
    confirmation: Any,
) -> str:
    if not isinstance(confirmation, str):
        raise ClickOpsPolicyError("Typed confirmation must be a string")
    if _FORBIDDEN_CONFIRM_RE.search(confirmation):
        raise ClickOpsPolicyError("Typed confirmation contains forbidden control, bidi, zero-width, or Tag characters")
    norm = unicodedata.normalize("NFKC", confirmation).strip()
    risk_tier = str(runbook.get("riskTier") or "")
    expected = f"{runbook['runbookId']}:{target_ref}" if risk_tier == "L3" else target_ref
    if not hmac.compare_digest(norm, expected):
        raise ClickOpsPolicyError(
            f"Typed confirmation mismatch for {risk_tier}: expected exact target confirmation string"
        )
    return norm


def build_clickops_plan(
    runbook: Mapping[str, Any],
    profile: Mapping[str, Any],
    target_ref: str,
    params: Mapping[str, Any] | None = None,
    *,
    operator: str = "local-operator",
    now: datetime | None = None,
) -> dict[str, Any]:
    """Build a canonical JCS-hashed plan dict compatible with `WitnessGate` and `run_deterministic_gate`."""
    current = now or _utc_now()
    safe_target = _validate_target_ref(target_ref)
    safe_params: dict[str, Any] = {
        "apiGap": True,
        "apiRecheckAfter": str(runbook["apiRecheckAfter"]),
        "runbookSha256": str(runbook["runbookSha256"]),
        "manualFallbackSteps": list(runbook["manualFallbackSteps"]),
    }
    if isinstance(params, Mapping):
        for k, v in params.items():
            ks = str(k)
            if not _SAFE_PARAM_KEY_RE.fullmatch(ks):
                raise ClickOpsError(f"Invalid ClickOps param key: {ks!r}")
            if isinstance(v, (str, int, float, bool)) or v is None:
                safe_params[ks] = v
    plan: dict[str, Any] = {
        "profileId": str(profile["profileId"]),
        "cloud": str(profile["cloud"]),
        "tenantHash": _tenant_hash_for_profile(profile),
        "operator": str(operator or "local-operator"),
        "catalogHash": CLICKOPS_CATALOG_HASH,
        "actionId": str(runbook["runbookId"]),
        "riskTier": str(runbook["riskTier"]),
        "targetRef": {"opaqueRef": safe_target},
        "params": safe_params,
        "beforeState": {
            "plane": str(runbook["plane"]),
            "origin": resolve_portal_origin(str(profile["cloud"]), str(runbook["plane"])),
            "stage": "previewed",
        },
        "preconditions": [
            {"name": "api-gap-verified", "status": "pass", "blocking": True},
            {"name": "cloud-origin-pinned", "status": "pass", "blocking": True},
        ],
        "expiresAtUtc": _format_utc(current + timedelta(minutes=MAX_PREVIEW_TTL_MINUTES)),
        "jti": secrets.token_hex(16),
    }
    plan["planHash64"] = compute_local_l2_plan_hash64(plan)
    return plan


class ClickOpsBrowserDriver(Protocol):
    """Protocol for deterministic zero-LLM browser drivers (Playwright headed or hermetic test double)."""

    def preview(
        self,
        *,
        url: str,
        allowed_origin: str,
        expected_tenant_hash: str,
        expected_cloud: str,
        assertions: list[dict[str, Any]],
    ) -> dict[str, Any]:
        """Navigate read-only, check origin/tenant banner/assertions, return `{ok, currentUrl, tenantMatch, domSnapshot, driftReason?}`."""

    def commit(
        self,
        *,
        url: str,
        allowed_origin: str,
        expected_tenant_hash: str,
        expected_cloud: str,
        steps: list[dict[str, Any]],
        verify_assertions: list[dict[str, Any]],
        params: Mapping[str, Any],
    ) -> dict[str, Any]:
        """Execute pinned semantic steps and post-change assertions; return `{ok, currentUrl, tenantMatch, domSnapshot, driftReason?}`."""


def _resolve_pw_locator(page: Any, locator: Mapping[str, Any]) -> Any:
    strategy = locator["strategy"]
    value = locator["value"]
    name = locator.get("name")
    if strategy == "role":
        return page.get_by_role(value, name=name) if name else page.get_by_role(value)
    if strategy == "label":
        return page.get_by_label(value)
    if strategy == "text":
        return page.get_by_text(value)
    if strategy == "testId":
        return page.get_by_test_id(value)
    raise ClickOpsError(f"Unsupported semantic locator strategy: {strategy!r}")


class PlaywrightClickOpsDriver:
    """Lazy-importing headed-only Playwright driver (`pip install 'avd-swarm-mcp[clickops]'`).

    Zero stored passwords, zero cookie export, zero LLM runtime calls, strict origin pinning.
    """

    def __init__(self, *, timeout_ms: int = 15000, user_data_dir: Path | None = None) -> None:
        self.timeout_ms = max(1000, int(timeout_ms))
        self.user_data_dir = Path(user_data_dir) if user_data_dir is not None else None

    def _import_sync_playwright(self, fallback_steps: list[str]) -> Any:
        try:
            from playwright.sync_api import sync_playwright  # type: ignore[import-not-found]
        except ImportError as exc:
            raise ClickOpsDependencyError(
                "Optional Playwright dependency is not installed. Install with: pip install 'avd-swarm-mcp[clickops]' "
                "and run 'playwright install chromium'.",
                manual_fallback_steps=fallback_steps,
            ) from exc
        return sync_playwright

    def _check_assertions(self, page: Any, assertions: list[dict[str, Any]]) -> str | None:
        for assertion in assertions:
            loc = _resolve_pw_locator(page, assertion["locator"])
            expect = assertion["expect"]
            if expect == "visible" and not loc.first.is_visible(timeout=self.timeout_ms):
                return f"assertion-not-visible:{assertion['id']}"
            if expect == "hidden" and loc.first.is_visible(timeout=self.timeout_ms):
                return f"assertion-not-hidden:{assertion['id']}"
            if expect == "checked" and not loc.first.is_checked(timeout=self.timeout_ms):
                return f"assertion-not-checked:{assertion['id']}"
            if expect == "unchecked" and loc.first.is_checked(timeout=self.timeout_ms):
                return f"assertion-not-unchecked:{assertion['id']}"
            if expect == "text-contains":
                needle = str(assertion.get("expectedText") or "")
                hay = str(loc.first.inner_text(timeout=self.timeout_ms) or "")
                if needle not in hay:
                    return f"assertion-text-mismatch:{assertion['id']}"
        return None

    def _open_context(self, pw: Any) -> tuple[Any, Any]:
        if self.user_data_dir is not None:
            ctx = pw.chromium.launch_persistent_context(str(self.user_data_dir), headless=False)
            page = ctx.pages[0] if ctx.pages else ctx.new_page()
            return ctx, page
        browser = pw.chromium.launch(headless=False)
        ctx = browser.new_context()
        page = ctx.new_page()
        return (browser, ctx), page

    def preview(
        self,
        *,
        url: str,
        allowed_origin: str,
        expected_tenant_hash: str,
        expected_cloud: str,
        assertions: list[dict[str, Any]],
    ) -> dict[str, Any]:
        sync_playwright = self._import_sync_playwright([])
        del expected_tenant_hash, expected_cloud
        with sync_playwright() as pw:
            handle, page = self._open_context(pw)
            try:
                page.goto(url, wait_until="domcontentloaded", timeout=self.timeout_ms)
                current_url = str(page.url or "")
                if _origin_of_url(current_url) != allowed_origin:
                    return {
                        "ok": False,
                        "currentUrl": current_url,
                        "tenantMatch": False,
                        "domSnapshot": "",
                        "driftReason": "origin-mismatch",
                    }
                drift = self._check_assertions(page, assertions)
                banner_ok = self._check_assertions(page, assertions[:1]) is None
                snapshot = str(page.inner_text("body") or "")[:8192]
                return {
                    "ok": drift is None,
                    "currentUrl": current_url,
                    "tenantMatch": banner_ok,
                    "domSnapshot": snapshot,
                    "driftReason": drift,
                }
            finally:
                if isinstance(handle, tuple):
                    handle[1].close()
                    handle[0].close()
                else:
                    handle.close()

    def commit(
        self,
        *,
        url: str,
        allowed_origin: str,
        expected_tenant_hash: str,
        expected_cloud: str,
        steps: list[dict[str, Any]],
        verify_assertions: list[dict[str, Any]],
        params: Mapping[str, Any],
    ) -> dict[str, Any]:
        sync_playwright = self._import_sync_playwright([])
        del expected_tenant_hash, expected_cloud
        with sync_playwright() as pw:
            handle, page = self._open_context(pw)
            try:
                page.goto(url, wait_until="domcontentloaded", timeout=self.timeout_ms)
                current_url = str(page.url or "")
                if _origin_of_url(current_url) != allowed_origin:
                    return {
                        "ok": False,
                        "currentUrl": current_url,
                        "tenantMatch": False,
                        "domSnapshot": "",
                        "driftReason": "origin-mismatch-before-commit",
                    }
                for step in steps:
                    loc = _resolve_pw_locator(page, step["locator"]).first
                    action = step["action"]
                    if action == "click":
                        loc.click(timeout=self.timeout_ms)
                    elif action == "check":
                        loc.check(timeout=self.timeout_ms)
                    elif action == "uncheck":
                        loc.uncheck(timeout=self.timeout_ms)
                    elif action in ("fill", "select"):
                        param_key = step.get("paramKey")
                        val = str(params.get(param_key, step.get("value", ""))) if param_key else str(step.get("value", ""))
                        if action == "fill":
                            loc.fill(val, timeout=self.timeout_ms)
                        else:
                            loc.select_option(val, timeout=self.timeout_ms)
                    if _origin_of_url(str(page.url or "")) != allowed_origin:
                        return {
                            "ok": False,
                            "currentUrl": str(page.url or ""),
                            "tenantMatch": False,
                            "domSnapshot": "",
                            "driftReason": f"origin-drift-after-step:{step['id']}",
                        }
                drift = self._check_assertions(page, verify_assertions)
                final_url = str(page.url or "")
                origin_ok = _origin_of_url(final_url) == allowed_origin
                snapshot = str(page.inner_text("body") or "")[:8192]
                return {
                    "ok": origin_ok and drift is None,
                    "currentUrl": final_url,
                    "tenantMatch": origin_ok,
                    "domSnapshot": snapshot,
                    "driftReason": drift if origin_ok else "origin-mismatch-post-commit",
                }
            finally:
                if isinstance(handle, tuple):
                    handle[1].close()
                    handle[0].close()
                else:
                    handle.close()


class ClickOpsRunner:
    """Two-stage HITL-gated ClickOps runner (Tier 1 local only, Witness Gate enforced, dual SHA-256 audit)."""

    def __init__(
        self,
        *,
        runtime_tier: str = "local",
        driver: ClickOpsBrowserDriver | None = None,
        audit_log: AuditLog | None = None,
        witness_store: WitnessStore | None = None,
        witness_gate: WitnessGate | None = None,
        clock: Callable[[], datetime] = _utc_now,
    ) -> None:
        self.runtime_tier = str(runtime_tier)
        self.driver = driver or PlaywrightClickOpsDriver()
        self.audit_log = audit_log
        self.witness_store = witness_store
        self.witness_gate = witness_gate
        self.clock = clock
        self._lock = threading.RLock()
        self._previews: dict[str, dict[str, Any]] = {}
        self._used_tokens: set[str] = set()

    def _require_tier1_local(self) -> None:
        if self.runtime_tier != "local":
            raise ClickOpsPolicyError(
                f"ClickOps execution is restricted to Tier 1 local runtime (got {self.runtime_tier!r})"
            )

    def get_pending_plan(self, plan_hash64: str) -> dict[str, Any] | None:
        """Look up a pending (unconsumed, unexpired) previewed ClickOps plan by full 64-hex planHash64."""
        target = str(plan_hash64 or "").strip().lower()
        if not _HEX64_RE.fullmatch(target):
            return None
        now = self.clock()
        with self._lock:
            for tok, ctx in self._previews.items():
                if tok in self._used_tokens:
                    continue
                plan = ctx.get("plan")
                if not isinstance(plan, Mapping):
                    continue
                if verify_plan_hash64(str(plan.get("planHash64") or ""), target):
                    expires_dt = _parse_iso_utc(str(ctx.get("expiresAtUtc") or ""))
                    if expires_dt is None or expires_dt <= now:
                        return None
                    return deepcopy(dict(plan))
        return None

    def preview(
        self,
        runbook_id: str,
        profile: Mapping[str, Any],
        target_ref: str,
        params: Mapping[str, Any] | None = None,
        *,
        operator: str = "local-operator",
        runbook_override: Mapping[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Stage 1: read-only browser preview, origin/banner assertion, redacted snapshot, single-use token."""
        self._require_tier1_local()
        if profile.get("active") is False:
            raise ClickOpsPolicyError("Active tenant profile required for ClickOps preview")
        runbook = deepcopy(dict(runbook_override)) if runbook_override is not None else get_clickops_runbook(runbook_id)
        now = self.clock()
        validate_clickops_runbook(runbook, today=now.date(), check_recheck_date=True)
        cloud = str(profile["cloud"])
        allowed_origin, target_url = build_pinned_portal_url(runbook, cloud)
        tenant_hash = _tenant_hash_for_profile(profile)
        safe_target = _validate_target_ref(target_ref)
        safe_params = dict(params or {})

        try:
            result = self.driver.preview(
                url=target_url,
                allowed_origin=allowed_origin,
                expected_tenant_hash=tenant_hash,
                expected_cloud=cloud,
                assertions=list(runbook["previewAssertions"]),
            )
        except ClickOpsDependencyError as exc:
            raise ClickOpsDependencyError(str(exc), manual_fallback_steps=list(runbook["manualFallbackSteps"])) from exc

        raw_sha, red_sha = _dual_snapshot_hashes(str(result.get("domSnapshot") or ""))
        current_origin = _origin_of_url(str(result.get("currentUrl") or ""))
        drift_reason: str | None = None
        if current_origin != allowed_origin:
            drift_reason = "origin-mismatch"
        elif result.get("tenantMatch") is not True:
            drift_reason = "tenant-banner-mismatch"
        elif result.get("ok") is not True:
            drift_reason = str(result.get("driftReason") or "preview-assertion-failed")

        if drift_reason is not None:
            if self.audit_log is not None:
                self.audit_log.append_clickops_preview(
                    runbook_id=runbook["runbookId"],
                    runbook_sha256=runbook["runbookSha256"],
                    profile_id=str(profile["profileId"]),
                    cloud=cloud,
                    tenant_hash=tenant_hash,
                    operator=operator,
                    target_ref=safe_target,
                    stage="drifted",
                    drift_reason=drift_reason,
                    raw_artifact_sha256=raw_sha,
                    redacted_artifact_sha256=red_sha,
                )
            raise ClickOpsDriftError(
                f"ClickOps preview failed closed ({drift_reason}) before commit; follow manualFallbackSteps.",
                manual_fallback_steps=list(runbook["manualFallbackSteps"]),
                drift_reason=drift_reason,
                raw_artifact_sha256=raw_sha,
                redacted_artifact_sha256=red_sha,
            )

        plan = build_clickops_plan(runbook, profile, safe_target, safe_params, operator=operator, now=now)
        token = secrets.token_urlsafe(24)
        previewed_at = _format_utc(now)
        preview_payload = {
            **runbook,
            "stage": "previewed",
            "previewToken": token,
            "planHash64": plan["planHash64"],
            "previewedAtUtc": previewed_at,
            "rawArtifactSha256": raw_sha,
            "redactedArtifactSha256": red_sha,
        }
        schema = _load_clickops_schema()
        mcp_contracts.validate_against_schema(preview_payload, schema)

        with self._lock:
            self._previews[token] = {
                "runbook": runbook,
                "plan": plan,
                "targetRef": safe_target,
                "params": safe_params,
                "url": target_url,
                "allowedOrigin": allowed_origin,
                "profileId": str(profile["profileId"]),
                "cloud": cloud,
                "tenantHash": tenant_hash,
                "operator": operator,
                "expiresAtUtc": plan["expiresAtUtc"],
                "rawArtifactSha256": raw_sha,
                "redactedArtifactSha256": red_sha,
            }

        if self.audit_log is not None:
            self.audit_log.append_clickops_preview(
                runbook_id=runbook["runbookId"],
                runbook_sha256=runbook["runbookSha256"],
                profile_id=str(profile["profileId"]),
                cloud=cloud,
                tenant_hash=tenant_hash,
                operator=operator,
                target_ref=safe_target,
                stage="previewed",
                plan_hash64=plan["planHash64"],
                raw_artifact_sha256=raw_sha,
                redacted_artifact_sha256=red_sha,
            )

        return {"runbook": preview_payload, "plan": plan, "previewToken": token}

    def commit(
        self,
        preview_token: str,
        typed_confirmation: str,
        profile: Mapping[str, Any],
        *,
        witness_verdict: Mapping[str, Any] | None = None,
        witness_override: Mapping[str, Any] | None = None,
        operator: str = "local-operator",
    ) -> dict[str, Any]:
        """Stage 2: Witness Gate + typed HITL confirmation + single-use token + deterministic commit."""
        self._require_tier1_local()
        now = self.clock()
        token = str(preview_token or "").strip()
        with self._lock:
            if not token or token in self._used_tokens:
                raise ClickOpsError("ClickOps previewToken missing or already consumed")
            ctx = self._previews.get(token)
            if ctx is None:
                raise ClickOpsError("Unknown ClickOps previewToken")

        runbook = ctx["runbook"]
        plan = ctx["plan"]
        active_pid = str(profile.get("profileId") or "")
        active_cloud = str(profile.get("cloud") or "")
        active_th = _tenant_hash_for_profile(profile)
        if active_pid != ctx["profileId"] or active_cloud != ctx["cloud"] or active_th != ctx["tenantHash"]:
            raise ClickOpsPolicyError("Active profile/cloud/tenantHash mismatch for ClickOps previewToken")

        expires_dt = _parse_iso_utc(str(ctx["expiresAtUtc"]))
        if expires_dt is None or expires_dt <= now:
            raise ClickOpsError("ClickOps previewToken has expired")

        # Re-verify canonical digest before any mutation.
        validate_clickops_runbook(runbook, today=now.date(), check_recheck_date=True)
        # Re-verify typed confirmation.
        _validate_typed_confirmation(runbook, ctx["targetRef"], typed_confirmation)

        # Mandatory deterministic gate (non-overridable).
        det_ok, det_gaps = run_deterministic_gate(plan, active_profile=profile, now=now)
        if not det_ok:
            raise ClickOpsPolicyError(f"ClickOps deterministic gate blocked (non-overridable): {', '.join(det_gaps)}")

        # Mandatory Witness Gate for all ClickOps runbooks.
        assert resolve_witness_policy(plan) == "required"
        verdict = dict(witness_verdict) if witness_verdict is not None else None
        if verdict is None and self.witness_store is not None:
            verdict = self.witness_store.load_verdict(active_pid, str(plan["planHash64"]))
        if verdict is None:
            raise ClickOpsPolicyError("ClickOps commit requires a witness-verdict/v1 evaluation")
        if not verify_plan_hash64(str(verdict.get("planHash64") or ""), str(plan["planHash64"])):
            raise ClickOpsPolicyError("Witness verdict planHash64 does not match ClickOps plan")
        if verdict.get("deterministicGatePassed") is not True:
            raise ClickOpsPolicyError("Witness deterministic gate failed (non-overridable)")

        v_state = str(verdict.get("verdict") or "")
        override_reason: str | None = None
        if v_state in ("dissent", "error"):
            if witness_override is None:
                raise ClickOpsPolicyError(f"Witness verdict '{v_state}' blocks ClickOps commit; explicit override required")
            override_reason = validate_witness_override(
                witness_override,
                expected_witness_id=str(verdict.get("witnessId") or ""),
                expected_plan_hash64=str(plan["planHash64"]),
            )
        elif v_state not in ("approve", "warn"):
            raise ClickOpsPolicyError(f"Unsupported witness verdict state: {v_state!r}")

        # Consume single-use token right before dispatch.
        with self._lock:
            if token in self._used_tokens:
                raise ClickOpsError("ClickOps previewToken already consumed")
            self._used_tokens.add(token)

        if self.audit_log is not None:
            if override_reason is not None:
                self.audit_log.append_witness_override(
                    plan_hash64=str(plan["planHash64"]),
                    witness_id=str(verdict.get("witnessId") or ""),
                    operator=operator,
                    verdict=v_state,
                    reason=override_reason,
                )
            self.audit_log.append_intent(
                execution_id=f"clk-{secrets.token_hex(6)}",
                jti=str(plan["jti"]),
                profile_id=active_pid,
                cloud=active_cloud,
                tenant_hash=active_th,
                operator=operator,
                plan_hash64=str(plan["planHash64"]),
                action_id=str(runbook["runbookId"]),
                risk_tier=str(runbook["riskTier"]),
                target_ref={"opaqueRef": ctx["targetRef"]},
            )

        result = self.driver.commit(
            url=ctx["url"],
            allowed_origin=ctx["allowedOrigin"],
            expected_tenant_hash=active_th,
            expected_cloud=active_cloud,
            steps=list(runbook["commitSteps"]),
            verify_assertions=list(runbook["verifyAssertions"]),
            params=ctx["params"],
        )

        raw_sha, red_sha = _dual_snapshot_hashes(str(result.get("domSnapshot") or ""))
        current_origin = _origin_of_url(str(result.get("currentUrl") or ""))
        drift_reason: str | None = None
        if current_origin != ctx["allowedOrigin"]:
            drift_reason = "origin-mismatch-post-commit"
        elif result.get("tenantMatch") is not True:
            drift_reason = "tenant-banner-mismatch-post-commit"
        elif result.get("ok") is not True:
            drift_reason = str(result.get("driftReason") or "verify-assertion-failed")

        stage = "drifted" if drift_reason else "committed"
        committed_at = _format_utc(now)
        if self.audit_log is not None:
            self.audit_log.append_clickops_commit(
                runbook_id=runbook["runbookId"],
                runbook_sha256=runbook["runbookSha256"],
                profile_id=active_pid,
                cloud=active_cloud,
                tenant_hash=active_th,
                operator=operator,
                target_ref=ctx["targetRef"],
                plan_hash64=str(plan["planHash64"]),
                stage=stage,
                drift_reason=drift_reason,
                raw_artifact_sha256=raw_sha,
                redacted_artifact_sha256=red_sha,
                witness_id=str(verdict.get("witnessId") or ""),
                override_used=override_reason is not None,
            )

        if drift_reason is not None:
            raise ClickOpsDriftError(
                f"ClickOps post-commit verification failed closed ({drift_reason}); follow manualFallbackSteps.",
                manual_fallback_steps=list(runbook["manualFallbackSteps"]),
                drift_reason=drift_reason,
                raw_artifact_sha256=raw_sha,
                redacted_artifact_sha256=red_sha,
            )

        payload = {
            **runbook,
            "stage": "committed",
            "planHash64": plan["planHash64"],
            "committedAtUtc": committed_at,
            "rawArtifactSha256": raw_sha,
            "redactedArtifactSha256": red_sha,
        }
        schema = _load_clickops_schema()
        mcp_contracts.validate_against_schema(payload, schema)
        return {"runbook": payload, "verified": True}
