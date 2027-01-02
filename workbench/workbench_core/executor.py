# Community research project. Use at your own risk. No warranty. Provided as is; not affiliated with the author's employer or Microsoft.
"""Hardened Local L2 Plan Proposer and Executor with RFC 8785 planHash64, jti replay guard, and audit log."""

from __future__ import annotations

import json
import os
import re
import secrets
import tempfile
import threading
import unicodedata
from collections.abc import Callable, Mapping
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from .action_catalog import (
    CATALOG_HASH,
    build_rollback_ref,
    get_action_definition,
    validate_action_params,
)
from .adapters import (
    ConflictDriftError,
    PreconditionBlockedError,
    WorkbenchAdapterFabric,
)
from .audit import (
    AuditLog,
    _assert_no_ads_or_reparse,
    _assert_safe_regular_file,
    _enforce_owner_only_acl,
)
from .jcs import compute_local_l2_plan_hash64, verify_plan_hash64
from .profiles import default_tenant_hash
from .witness import WitnessStore, resolve_witness_policy, validate_witness_override

MAX_PLAN_TTL_MINUTES = 15

# Reject bidi overrides/isolates, zero-width chars, line/paragraph separators, C0/DEL/C1 controls, and Unicode Tag block.
_FORBIDDEN_CONFIRM_CHARS_RE = re.compile(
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
_HEX64_RE = re.compile(r"^[0-9a-f]{64}$")


class PlanConflictError(RuntimeError):
    """Raised with HTTP 409 semantics on hash mismatch, cross-profile, jti replay, expiry, or ETag drift."""

    http_status = 409


class ConfirmationError(PermissionError):
    """Raised with HTTP 403 semantics when confirmation fails or contains unsafe characters."""

    http_status = 403


class WitnessBlockedError(PlanConflictError):
    """Raised with HTTP 409 semantics when the Cross-Family Witness Gate blocks execution."""

    http_status = 409


def _parse_iso_utc(raw: str) -> datetime:
    if not isinstance(raw, str) or not raw.strip():
        raise PlanConflictError("Missing timestamp")
    s = raw.strip()
    if s.endswith("Z"):
        s = s[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(s)
    except ValueError as exc:
        raise PlanConflictError(f"Invalid RFC 3339 timestamp: {raw!r}") from exc
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=UTC)
    return dt.astimezone(UTC)


def _tenant_hash_for_profile(profile: Mapping[str, Any]) -> str:
    th = str(profile.get("tenantHash") or "").strip()
    if th:
        return th
    return default_tenant_hash(str(profile["profileId"]))


def _check_no_unsafe_confirm_chars(text: str) -> str:
    if _FORBIDDEN_CONFIRM_CHARS_RE.search(text):
        raise ConfirmationError("Confirmation rejected: contains bidi, zero-width, control, or Tag characters")
    norm = unicodedata.normalize("NFKC", text).strip()
    if not norm:
        raise ConfirmationError("Confirmation cannot be empty")
    return norm


def _validate_confirmation(
    action_id: str,
    risk_tier: str,
    target_ref: Mapping[str, Any],
    params: Mapping[str, Any],
    *,
    confirm_input: Any = None,
    operator_confirmed: bool = False,
) -> None:
    if risk_tier == "L2-Light":
        if confirm_input is not None:
            if isinstance(confirm_input, bool):
                if confirm_input is True:
                    return
                raise ConfirmationError("L2-Light confirmation cannot be False")
            if isinstance(confirm_input, str):
                _check_no_unsafe_confirm_chars(confirm_input)
                return
            raise ConfirmationError("L2-Light confirmation must be True or a non-empty safe string")
        if operator_confirmed is True:
            return
        raise ConfirmationError("L2-Light action requires explicit operator confirmation")

    # L2-Standard requires explicit typed target confirmation (never 1-click).
    if confirm_input is None:
        raise ConfirmationError(f"{action_id} ({risk_tier}) requires typed confirmation")

    if action_id == "entra.group.member-change":
        expected_group = str(params["groupId"]).lower()
        expected_user = str(params["userId"]).lower()
        expected_verb = str(params["verb"]).lower()
        if isinstance(confirm_input, Mapping):
            raw_g = _check_no_unsafe_confirm_chars(str(confirm_input.get("groupId") or "")).lower()
            raw_u = _check_no_unsafe_confirm_chars(str(confirm_input.get("userId") or "")).lower()
            raw_v = _check_no_unsafe_confirm_chars(str(confirm_input.get("verb") or "")).lower()
            if raw_g != expected_group or raw_u != expected_user or raw_v != expected_verb:
                raise ConfirmationError("Dual-target confirmation mismatch for entra.group.member-change")
            return
        if isinstance(confirm_input, str):
            norm = _check_no_unsafe_confirm_chars(confirm_input).lower()
            found_verbs = re.findall(r"\b(?:add|remove)\b", norm)
            if (
                expected_group in norm
                and expected_user in norm
                and len(set(found_verbs)) == 1
                and found_verbs[0] == expected_verb
            ):
                return
            raise ConfirmationError(
                "entra.group.member-change requires immutable groupId UUID, userId UUID, and unambiguous 'add'/'remove' verb"
            )
        raise ConfirmationError("Unsupported confirmation payload type")

    if action_id == "m365.user.license-change":
        expected_user = str(params["userId"]).lower()
        expected_sku = str(params["skuId"]).lower()
        expected_verb = str(params["verb"]).lower()
        if isinstance(confirm_input, Mapping):
            raw_u = _check_no_unsafe_confirm_chars(str(confirm_input.get("userId") or "")).lower()
            raw_s = _check_no_unsafe_confirm_chars(str(confirm_input.get("skuId") or "")).lower()
            raw_v = _check_no_unsafe_confirm_chars(str(confirm_input.get("verb") or "")).lower()
            if raw_u != expected_user or raw_s != expected_sku or raw_v != expected_verb:
                raise ConfirmationError("Dual-target confirmation mismatch for m365.user.license-change")
            return
        if isinstance(confirm_input, str):
            norm = _check_no_unsafe_confirm_chars(confirm_input).lower()
            found_verbs = re.findall(r"\b(?:add|remove|assign|unassign)\b", norm)
            if (
                expected_user in norm
                and expected_sku in norm
                and len(set(found_verbs)) == 1
                and found_verbs[0] == expected_verb
            ):
                return
            raise ConfirmationError(
                "m365.user.license-change requires immutable userId UUID, skuId UUID, and unambiguous verb"
            )
        raise ConfirmationError("Unsupported confirmation payload type")

    if not isinstance(confirm_input, str):
        raise ConfirmationError(f"{action_id} requires typed string target confirmation")
    norm = _check_no_unsafe_confirm_chars(confirm_input)
    accepted_targets = {
        unicodedata.normalize("NFKC", str(v)).strip()
        for v in (
            target_ref.get("displayLabel"),
            target_ref.get("opaqueRef"),
            target_ref.get("resourcePath"),
        )
        if isinstance(v, str) and v.strip()
    }
    # Also accept bare UUID / resource leaf name if opaqueRef is "prefix:<uuid>"
    opaque = str(target_ref.get("opaqueRef") or "")
    if ":" in opaque:
        accepted_targets.add(unicodedata.normalize("NFKC", opaque.split(":", 1)[1]).strip())
    if norm not in accepted_targets:
        raise ConfirmationError("Typed target confirmation does not match targetRef")


class LocalL2Executor:
    """Proposes, verifies, and executes Tier 1 Local L2 plans with pre-dispatch audit logging."""

    def __init__(
        self,
        fabric: WorkbenchAdapterFabric,
        audit_log: AuditLog,
        *,
        profile_store: Any = None,
        state_dir: Path | None = None,
        f1_builder: Callable[..., dict[str, Any]] | None = None,
        loopback_origin: str = "http://127.0.0.1:0",
        now_fn: Callable[[], datetime] | None = None,
        witness_enabled: bool = False,
        witness_store: WitnessStore | None = None,
        witness_policy_overrides: Mapping[str, str] | None = None,
    ) -> None:
        self.fabric = fabric
        self.audit_log = audit_log
        self.profile_store = profile_store
        inferred_state = getattr(profile_store, "state_dir", None) if profile_store is not None else None
        resolved_state = state_dir if state_dir is not None else inferred_state
        self.state_dir: Path | None = Path(resolved_state) if resolved_state is not None else None
        self.f1_builder = f1_builder
        self.loopback_origin = loopback_origin.rstrip("/")
        self._now = now_fn or (lambda: datetime.now(UTC))
        self.witness_enabled = bool(witness_enabled)
        self.witness_store = witness_store
        self.witness_policy_overrides = dict(witness_policy_overrides or {})
        self._state_lock = threading.RLock()
        self._pending_plans: dict[str, dict[str, Any]] = {}
        self._pending_etags: dict[str, str | None] = {}
        self._used_jtis: set[str] = set()
        self._target_locks: dict[str, threading.Lock] = {}

        if self.state_dir is not None:
            _assert_no_ads_or_reparse(self.state_dir)
            self.state_dir.mkdir(parents=True, exist_ok=True)
            _enforce_owner_only_acl(self.state_dir, is_dir=True)

        if self.profile_store is not None and hasattr(self.profile_store, "register_switch_callback"):
            self.profile_store.register_switch_callback(lambda _pid: self.invalidate_pending())

    def _plans_dir(self) -> Path | None:
        if self.state_dir is None:
            return None
        pdir = self.state_dir / "plans"
        _assert_no_ads_or_reparse(pdir)
        return pdir

    def _jtis_file(self) -> Path | None:
        if self.state_dir is None:
            return None
        jfile = self.state_dir / "consumed_jtis.jsonl"
        _assert_no_ads_or_reparse(jfile)
        return jfile

    def _persist_plan_unlocked(self, plan: Mapping[str, Any]) -> None:
        pdir = self._plans_dir()
        if pdir is None:
            return
        plan_hash = str(plan.get("planHash64") or "")
        if not _HEX64_RE.fullmatch(plan_hash):
            return
        pdir.mkdir(parents=True, exist_ok=True)
        _enforce_owner_only_acl(pdir, is_dir=True)
        out_path = pdir / f"{plan_hash}.json"
        _assert_no_ads_or_reparse(out_path)
        encoded = (json.dumps(dict(plan), indent=2, sort_keys=True) + "\n").encode("utf-8")
        fd, tmp_name = tempfile.mkstemp(prefix=".plan-", suffix=".tmp", dir=str(pdir))
        tmp_path = Path(tmp_name)
        try:
            if os.name != "nt":
                os.fchmod(fd, 0o600)
            with os.fdopen(fd, "wb") as fh:
                fh.write(encoded)
                fh.flush()
                os.fsync(fh.fileno())
            _enforce_owner_only_acl(tmp_path, is_dir=False)
            os.replace(tmp_path, out_path)
            _enforce_owner_only_acl(out_path, is_dir=False)
        except Exception:
            tmp_path.unlink(missing_ok=True)
            raise

    def _delete_persisted_plan_unlocked(self, plan_hash64: str) -> None:
        pdir = self._plans_dir()
        if pdir is None or not _HEX64_RE.fullmatch(plan_hash64) or not pdir.is_dir():
            return
        target = pdir / f"{plan_hash64}.json"
        _assert_no_ads_or_reparse(target)
        target.unlink(missing_ok=True)

    def _load_consumed_jtis_unlocked(self) -> set[str]:
        jfile = self._jtis_file()
        if jfile is None or not jfile.exists():
            return set()
        _assert_safe_regular_file(jfile)
        used: set[str] = set()
        for line in jfile.read_text(encoding="utf-8").splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                rec = json.loads(line)
            except json.JSONDecodeError:
                continue
            if isinstance(rec, dict) and isinstance(rec.get("jti"), str) and rec["jti"]:
                used.add(rec["jti"])
        return used

    def _record_consumed_jti_unlocked(self, jti: str) -> None:
        self._used_jtis.add(jti)
        jfile = self._jtis_file()
        if jfile is None:
            return
        _assert_safe_regular_file(jfile)
        line = (json.dumps({"jti": jti, "recordedAtUtc": self._now().strftime("%Y-%m-%dT%H:%M:%SZ")}) + "\n").encode("utf-8")
        flags = os.O_WRONLY | os.O_CREAT | os.O_APPEND
        if hasattr(os, "O_NOFOLLOW"):
            flags |= os.O_NOFOLLOW
        created = not jfile.exists()
        fd = os.open(str(jfile), flags, 0o600)
        try:
            if os.name != "nt":
                os.fchmod(fd, 0o600)
            with os.fdopen(fd, "ab") as fh:
                fd = -1
                fh.write(line)
                fh.flush()
                os.fsync(fh.fileno())
        finally:
            if fd >= 0:
                os.close(fd)
        _assert_safe_regular_file(jfile)
        if created:
            _enforce_owner_only_acl(jfile, is_dir=False)

    def is_jti_consumed(self, jti: str) -> bool:
        with self._state_lock:
            if jti in self._used_jtis:
                return True
            if self.state_dir is not None:
                self._used_jtis.update(self._load_consumed_jtis_unlocked())
                return jti in self._used_jtis
            return False

    def invalidate_pending(self) -> None:
        """Invalidate all cached and persisted pending plans and confirmation tokens on profile switch."""
        with self._state_lock:
            self._pending_plans.clear()
            self._pending_etags.clear()
            pdir = self._plans_dir()
            if pdir is not None and pdir.is_dir():
                for item in pdir.glob("*.json"):
                    _assert_no_ads_or_reparse(item)
                    item.unlink(missing_ok=True)

    def get_pending_plan(self, plan_hash64: str) -> dict[str, Any] | None:
        if not isinstance(plan_hash64, str) or not _HEX64_RE.fullmatch(plan_hash64.strip()):
            return None
        cleaned = plan_hash64.strip()
        with self._state_lock:
            plan = self._pending_plans.get(cleaned)
            if plan is not None:
                return dict(plan)
            pdir = self._plans_dir()
            if pdir is None:
                return None
            pfile = pdir / f"{cleaned}.json"
            _assert_no_ads_or_reparse(pfile)
            if not pfile.exists():
                return None
            _assert_safe_regular_file(pfile)
            try:
                loaded = json.loads(pfile.read_text(encoding="utf-8"))
            except (OSError, json.JSONDecodeError):
                return None
            if isinstance(loaded, dict):
                return loaded
            return None

    def _get_target_lock(self, target_key: str) -> threading.Lock:
        with self._state_lock:
            lock = self._target_locks.get(target_key)
            if lock is None:
                lock = threading.Lock()
                self._target_locks[target_key] = lock
            return lock

    def _build_cli_backup(
        self,
        action_id: str,
        cloud: str,
        target_ref: Mapping[str, Any],
        params: Mapping[str, Any],
    ) -> dict[str, Any]:
        f1_params = dict(params)
        if action_id == "m365.user.license-change":
            verb_map = {"add": "assign", "remove": "unassign"}
            raw_verb = str(f1_params.get("verb") or "")
            if raw_verb in verb_map:
                f1_params["verb"] = verb_map[raw_verb]
        if self.f1_builder is not None:
            return self.f1_builder(action_id, cloud, target_ref, f1_params)
        # Lazy import so Track 2 never blocks on Track 4 at module import time.
        from workbench_core.f1 import build_f1_backup

        return build_f1_backup(action_id, cloud, target_ref, f1_params)

    def propose_plan(
        self,
        profile: Mapping[str, Any],
        *,
        action_id: str,
        target_ref: Mapping[str, Any],
        params: Mapping[str, Any],
        operator: str = "operator@contoso.com",
        ttl_minutes: int = MAX_PLAN_TTL_MINUTES,
        approvable: bool = False,
    ) -> dict[str, Any]:
        """Build and validate a deterministic local-l2-plan/v1 with JCS planHash64 and F1 backup."""
        defn = get_action_definition(action_id)
        if isinstance(ttl_minutes, bool) or not isinstance(ttl_minutes, int) or not (1 <= ttl_minutes <= MAX_PLAN_TTL_MINUTES):
            raise ValueError(f"Plan TTL must be 1..{MAX_PLAN_TTL_MINUTES} minutes")

        norm_params = validate_action_params(action_id, params)
        clean_target: dict[str, Any] = {
            "entityType": str(target_ref.get("entityType") or defn.entity_types[0]),
            "opaqueRef": str(target_ref["opaqueRef"]),
            "displayLabel": str(target_ref.get("displayLabel") or target_ref["opaqueRef"]),
        }
        if target_ref.get("resourcePath") is not None:
            clean_target["resourcePath"] = str(target_ref["resourcePath"])

        adapter = self.fabric.get_adapter_for_action(action_id)
        preview = adapter.preview_action(profile, action_id, clean_target, norm_params)
        before_state = dict(preview.get("beforeState") or {})
        preconditions = list(preview.get("preconditions") or [])
        etag = preview.get("etag")

        tenant_hash = _tenant_hash_for_profile(profile)
        hash_fields = {
            "profileId": str(profile["profileId"]),
            "cloud": str(profile["cloud"]),
            "tenantHash": tenant_hash,
            "operator": str(operator),
            "catalogHash": CATALOG_HASH,
            "actionId": action_id,
            "targetRef": clean_target,
            "params": norm_params,
            "beforeState": before_state,
        }
        plan_hash64 = compute_local_l2_plan_hash64(hash_fields)
        cli_backup = self._build_cli_backup(action_id, str(profile["cloud"]), clean_target, norm_params)

        now_dt = self._now()
        expires_dt = now_dt + timedelta(minutes=ttl_minutes)
        plan_id = f"l2p-{now_dt.strftime('%Y%m%d')}-{secrets.token_hex(4)}"
        jti = f"jti_{secrets.token_urlsafe(18)}"

        plan: dict[str, Any] = {
            "planId": plan_id,
            "planHash64": plan_hash64,
            "profileId": str(profile["profileId"]),
            "cloud": str(profile["cloud"]),
            "tenantHash": tenant_hash,
            "operator": str(operator),
            "catalogHash": CATALOG_HASH,
            "actionId": action_id,
            "riskTier": defn.risk_tier,
            "targetRef": clean_target,
            "params": norm_params,
            "beforeState": before_state,
            "preconditions": preconditions,
            "cliBackup": {
                "templateSha256": str(cli_backup["templateSha256"]),
                "renderedSha256": str(cli_backup["renderedSha256"]),
                "command": str(cli_backup["command"]),
            },
            "handoff": {
                "loopbackUrl": f"{self.loopback_origin}/#plan/{plan_hash64}",
                "cliConfirmCommand": f"avd-workbench execute --plan-hash {plan_hash64}",
            },
            "expiresAtUtc": expires_dt.strftime("%Y-%m-%dT%H:%M:%SZ"),
            "jti": jti,
            "approvable": bool(approvable),
        }
        with self._state_lock:
            self._pending_plans[plan_hash64] = plan
            self._pending_etags[plan_hash64] = etag
            self._persist_plan_unlocked(plan)
        return plan

    def execute_plan(
        self,
        plan: Mapping[str, Any],
        *,
        active_profile: Mapping[str, Any],
        confirm_input: Any = None,
        operator_confirmed: bool = False,
        expected_plan_hash64: str | None = None,
        if_match: str | None = None,
        witness_override: Mapping[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Verify all invariants, re-read live preconditions, log pre-dispatch intent, execute, and verify."""
        action_id = str(plan.get("actionId") or "")
        defn = get_action_definition(action_id)

        # 1. Constant-time full 64-hex planHash64 and catalogHash checks (409 on mismatch)
        claimed_hash = str(plan.get("planHash64") or "")
        recomputed_hash = compute_local_l2_plan_hash64(plan)
        if not verify_plan_hash64(claimed_hash, recomputed_hash):
            raise PlanConflictError("planHash64 verification failed")
        if expected_plan_hash64 is not None and not verify_plan_hash64(expected_plan_hash64, recomputed_hash):
            raise PlanConflictError("Provided planHash64 does not match plan payload")
        if not verify_plan_hash64(str(plan.get("catalogHash") or ""), CATALOG_HASH):
            raise PlanConflictError("Plan catalogHash mismatch (catalog changed or tampered)")

        # 2. Active profile / cloud / tenantHash equality (409 on cross-profile or inactive profile)
        if active_profile.get("active") is False:
            raise PlanConflictError("Target profile is inactive; activate profile before executing")
        active_pid = str(active_profile.get("profileId") or "")
        if self.profile_store is not None:
            store_active = self.profile_store.get_active_profile()
            if store_active is not None and str(store_active.get("profileId") or "") != active_pid:
                raise PlanConflictError("Cross-profile plan execution refused (profile is not active)")
        active_cloud = str(active_profile.get("cloud") or "")
        active_th = _tenant_hash_for_profile(active_profile)
        if (
            str(plan.get("profileId") or "") != active_pid
            or str(plan.get("cloud") or "") != active_cloud
            or str(plan.get("tenantHash") or "") != active_th
        ):
            raise PlanConflictError("Cross-profile plan execution refused (profile/cloud/tenantHash mismatch)")

        # 3. Expiry <= 15 min & not expired
        now_dt = self._now()
        expires_dt = _parse_iso_utc(str(plan.get("expiresAtUtc") or ""))
        if expires_dt <= now_dt:
            raise PlanConflictError("Plan has expired")
        if (expires_dt - now_dt) > timedelta(minutes=MAX_PLAN_TTL_MINUTES, seconds=5):
            raise PlanConflictError(f"Plan expiry exceeds maximum {MAX_PLAN_TTL_MINUTES}-minute TTL")

        # 4. Validate typed confirmation BEFORE consuming jti on bad confirmation (403)
        target_ref = plan.get("targetRef") or {}
        norm_params = validate_action_params(action_id, plan.get("params") or {})
        _validate_confirmation(
            action_id,
            defn.risk_tier,
            target_ref,
            norm_params,
            confirm_input=confirm_input,
            operator_confirmed=operator_confirmed,
        )

        # 4.5. Cross-Family Witness Gate (Phase 2; fail-closed, deterministic gate non-overridable)
        effective_witness_enabled = self.witness_enabled or bool(active_profile.get("witnessEnabled"))
        policy = resolve_witness_policy(plan, policy_overrides=self.witness_policy_overrides)
        verdict = (
            self.witness_store.load_verdict(active_pid, recomputed_hash)
            if self.witness_store is not None
            else None
        )
        if verdict is not None and not verify_plan_hash64(str(verdict.get("planHash64") or ""), recomputed_hash):
            raise WitnessBlockedError("witness-planHash64-mismatch")
        if effective_witness_enabled and policy == "required" and verdict is None:
            raise WitnessBlockedError("witness-required")
        if verdict is not None:
            if verdict.get("deterministicGatePassed") is False:
                raise WitnessBlockedError("witness-deterministic-gate-failed")
            verdict_state = str(verdict.get("verdict") or "error")
            requires_override = verdict_state == "dissent" or (
                effective_witness_enabled and policy == "required" and verdict_state == "error"
            )
            if requires_override:
                try:
                    override_reason = validate_witness_override(
                        witness_override,
                        expected_witness_id=str(verdict.get("witnessId") or ""),
                        expected_plan_hash64=recomputed_hash,
                    )
                except (ValueError, TypeError) as exc:
                    raise WitnessBlockedError(f"witness-{verdict_state}-blocked: {exc}") from exc
                self.audit_log.append_witness_override(
                    plan_hash64=recomputed_hash,
                    witness_id=str(verdict.get("witnessId") or ""),
                    operator=str(plan.get("operator") or ""),
                    reason=override_reason,
                    verdict=verdict_state,
                )

        # 5. Single-use jti replay protection (409; persisted across processes when state_dir is configured)
        jti = str(plan.get("jti") or "")
        if not jti:
            raise PlanConflictError("Missing plan jti")
        with self._state_lock:
            if self.state_dir is not None:
                self._used_jtis.update(self._load_consumed_jtis_unlocked())
            if jti in self._used_jtis:
                raise PlanConflictError(f"Plan jti {jti!r} has already been used (replay refused)")
            self._record_consumed_jti_unlocked(jti)
            stored_etag = self._pending_etags.get(recomputed_hash)

        effective_if_match = if_match if if_match is not None else stored_etag
        target_key = f"{active_pid}:{action_id}:{target_ref.get('opaqueRef')}"
        target_lock = self._get_target_lock(target_key)

        with target_lock:
            adapter = self.fabric.get_adapter_for_action(action_id)
            live_preview = adapter.preview_action(active_profile, action_id, target_ref, norm_params)
            live_preconditions = list(live_preview.get("preconditions") or [])
            live_etag = live_preview.get("etag")

            # Enforce ETag drift detection when both stored/supplied and live ETags are present
            if effective_if_match and live_etag and effective_if_match != live_etag:
                raise ConflictDriftError(
                    f"ETag drift detected before execution: expected {effective_if_match!r}, got {live_etag!r}"
                )

            blocking_failures = [
                p
                for p in live_preconditions
                if p.get("blocking") and p.get("status") != "pass"
            ]
            rollback_ref = build_rollback_ref(action_id, target_ref, norm_params, plan.get("beforeState") or {})
            execution_id = f"l2e-{self._now().strftime('%Y%m%d')}-{secrets.token_hex(4)}"

            if blocking_failures:
                blocked_exec = {
                    "executionId": execution_id,
                    "jti": jti,
                    "profileId": active_pid,
                    "cloud": active_cloud,
                    "tenantHash": active_th,
                    "operator": str(plan.get("operator") or ""),
                    "planHash64": recomputed_hash,
                    "actionId": action_id,
                    "riskTier": defn.risk_tier,
                    "targetRef": {
                        k: target_ref[k]
                        for k in ("entityType", "opaqueRef", "displayLabel", "resourcePath")
                        if k in target_ref
                    },
                    "preconditionStatus": "blocked",
                    "beforeSummary": dict(plan.get("beforeState") or {}),
                    "afterSummary": None,
                    "verifyStatus": "failed",
                    "rollbackRef": rollback_ref,
                    "executedAtUtc": self._now().strftime("%Y-%m-%dT%H:%M:%SZ"),
                }
                self.audit_log.append_execution(blocked_exec)
                raise PreconditionBlockedError(
                    "; ".join(f"{p.get('name')}={p.get('status')}: {p.get('detail')}" for p in blocking_failures)
                )

            # 6. Pre-dispatch intent marker BEFORE invoking target mutation
            self.audit_log.append_intent(
                execution_id=execution_id,
                jti=jti,
                profile_id=active_pid,
                cloud=active_cloud,
                tenant_hash=active_th,
                operator=str(plan.get("operator") or ""),
                plan_hash64=recomputed_hash,
                action_id=action_id,
                risk_tier=defn.risk_tier,
                target_ref=target_ref,
            )

            # 7. Invoke mutation + post-write GET verify
            exec_res = adapter.execute_local_l2(
                active_profile,
                plan,
                if_match=effective_if_match or live_etag,
            )

            exec_record = {
                "executionId": execution_id,
                "jti": jti,
                "profileId": active_pid,
                "cloud": active_cloud,
                "tenantHash": active_th,
                "operator": str(plan.get("operator") or ""),
                "planHash64": recomputed_hash,
                "actionId": action_id,
                "riskTier": defn.risk_tier,
                "targetRef": {
                    k: target_ref[k]
                    for k in ("entityType", "opaqueRef", "displayLabel", "resourcePath")
                    if k in target_ref
                },
                "preconditionStatus": "passed",
                "beforeSummary": dict(plan.get("beforeState") or {}),
                "afterSummary": exec_res.get("afterSummary"),
                "verifyStatus": str(exec_res.get("verifyStatus") or "unknown"),
                "rollbackRef": rollback_ref,
                "executedAtUtc": self._now().strftime("%Y-%m-%dT%H:%M:%SZ"),
            }
            self.audit_log.append_execution(exec_record)
            with self._state_lock:
                self._pending_plans.pop(recomputed_hash, None)
                self._pending_etags.pop(recomputed_hash, None)
                self._delete_persisted_plan_unlocked(recomputed_hash)
            return exec_record
