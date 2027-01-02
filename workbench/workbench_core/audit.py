# Community research project. Use at your own risk. No warranty. Provided as is; not affiliated with the author's employer or Microsoft.
"""Owner-only JSONL pre-dispatch intent and execution audit log (hardened against symlinks/junctions/ADS)."""

from __future__ import annotations

import json
import os
import re
import shutil
import stat
import subprocess
import threading
from collections.abc import Mapping
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

_SECRET_KEYS_LOWER = frozenset(
    {
        "token",
        "accesstoken",
        "access_token",
        "refreshtoken",
        "refresh_token",
        "idtoken",
        "id_token",
        "secret",
        "clientsecret",
        "client_secret",
        "password",
        "passwd",
        "pwd",
        "apikey",
        "api_key",
        "sastoken",
        "sas_token",
        "registrationtoken",
        "registration_token",
        "authorization",
        "cookie",
        "csrftoken",
        "csrf_token",
        "bootstraptoken",
        "bootstrap_token",
        "stepuptoken",
        "step_up_token",
        "bearertoken",
        "bearer_token",
    }
)
_BEARER_RE = re.compile(r"(?i)\bBearer\s+[A-Za-z0-9\-._~+/]+=*")
_JWT_RE = re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{6,}")
_WIN_ADS_DRIVE_RE = re.compile(r"^[A-Za-z]:(?:[\\/]|$)")


class AuditSecurityError(PermissionError):
    """Raised when the audit log path uses symlinks, junctions, hardlinks, ADS, or unsafe permissions."""


def _assert_no_ads_or_reparse(path: Path) -> None:
    raw = str(path)
    if "\x00" in raw:
        raise AuditSecurityError("NUL byte refused in audit path")
    if raw.startswith(("\\\\?\\UNC\\", "\\\\.\\")):
        raise AuditSecurityError(f"Unsafe Windows device/UNC path refused: {raw!r}")
    if os.name == "nt":
        tail = raw[2:] if _WIN_ADS_DRIVE_RE.match(raw) else raw
        if ":" in tail:
            raise AuditSecurityError(f"Windows Alternate Data Stream refused in audit path: {raw!r}")
    elif ":" in raw:
        raise AuditSecurityError(f"Colon / ADS syntax refused in audit path: {raw!r}")

    # Walk existing path components and refuse symlinks / junctions / reparse points.
    # Call os.lstat directly (catching FileNotFoundError) so dangling Windows junctions are still caught.
    for candidate in (path, *path.parents):
        try:
            st = os.lstat(candidate)
        except FileNotFoundError:
            continue
        except OSError as exc:
            raise AuditSecurityError(f"Unable to lstat audit path component {candidate!r}: {exc}") from exc
        if stat.S_ISLNK(st.st_mode):
            raise AuditSecurityError(f"Symlink refused in audit path: {candidate!r}")
        if os.name == "nt" and (getattr(st, "st_file_attributes", 0) & 0x0400):
            raise AuditSecurityError(f"Reparse point / directory junction refused in audit path: {candidate!r}")


def _assert_safe_regular_file(path: Path) -> None:
    if not path.exists():
        return
    st = os.lstat(path)
    if stat.S_ISLNK(st.st_mode):
        raise AuditSecurityError(f"Symlink audit log refused: {path!r}")
    if os.name == "nt" and (getattr(st, "st_file_attributes", 0) & 0x0400):
        raise AuditSecurityError(f"Reparse point audit log refused: {path!r}")
    if not stat.S_ISREG(st.st_mode):
        raise AuditSecurityError(f"Non-regular audit log refused: {path!r}")
    if st.st_nlink > 1:
        raise AuditSecurityError(f"Hardlinked audit log refused (st_nlink={st.st_nlink}): {path!r}")


def _enforce_owner_only_acl(path: Path, *, is_dir: bool = False) -> None:
    if os.name != "nt":
        os.chmod(path, 0o700 if is_dir else 0o600)
        return
    icacls = shutil.which("icacls")
    if not icacls:
        return
    username = os.environ.get("USERNAME") or ""
    userdomain = os.environ.get("USERDOMAIN") or ""
    principal = f"{userdomain}\\{username}" if userdomain and username else username
    if not principal or any(c in principal for c in ("\r", "\n", "\x00")):
        return
    grant = f"{principal}:(OI)(CI)F" if is_dir else f"{principal}:F"
    subprocess.run(
        [icacls, str(path), "/inheritance:r", "/grant:r", grant],
        capture_output=True,
        text=True,
        check=False,
        shell=False,
    )


def strip_audit_secrets(value: Any) -> Any:
    """Recursively remove secret/token keys and scrub bearer/JWT strings before audit persistence."""
    if isinstance(value, Mapping):
        cleaned: dict[str, Any] = {}
        for k, v in value.items():
            ks = str(k)
            if ks.lower() in _SECRET_KEYS_LOWER or ks.lower().endswith(("token", "secret", "password")):
                continue
            cleaned[ks] = strip_audit_secrets(v)
        return cleaned
    if isinstance(value, (list, tuple)):
        return [strip_audit_secrets(item) for item in value]
    if isinstance(value, str):
        s = _BEARER_RE.sub("Bearer <redacted-token>", value)
        s = _JWT_RE.sub("<redacted-jwt>", s)
        return s
    return value


class AuditLog:
    """Owner-only append-only JSONL audit log with pre-dispatch intent markers."""

    def __init__(self, log_path: Path) -> None:
        self.log_path = Path(log_path)
        self._lock = threading.RLock()
        _assert_no_ads_or_reparse(self.log_path)
        self.log_path.parent.mkdir(parents=True, exist_ok=True)
        _assert_no_ads_or_reparse(self.log_path)
        _enforce_owner_only_acl(self.log_path.parent, is_dir=True)
        if self.log_path.exists():
            _assert_safe_regular_file(self.log_path)
            _enforce_owner_only_acl(self.log_path, is_dir=False)

    def _append_record(self, record: Mapping[str, Any]) -> dict[str, Any]:
        sanitized = strip_audit_secrets(record)
        assert isinstance(sanitized, dict)
        line = (json.dumps(sanitized, sort_keys=True, ensure_ascii=False) + "\n").encode("utf-8")
        with self._lock:
            _assert_no_ads_or_reparse(self.log_path)
            _assert_safe_regular_file(self.log_path)
            flags = os.O_WRONLY | os.O_CREAT | os.O_APPEND
            if hasattr(os, "O_NOFOLLOW"):
                flags |= os.O_NOFOLLOW
            created = not self.log_path.exists()
            fd = os.open(str(self.log_path), flags, 0o600)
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
            _assert_safe_regular_file(self.log_path)
            if created:
                _enforce_owner_only_acl(self.log_path, is_dir=False)
        return sanitized

    def append_intent(
        self,
        *,
        execution_id: str,
        jti: str,
        profile_id: str,
        cloud: str,
        tenant_hash: str,
        operator: str,
        plan_hash64: str,
        action_id: str,
        risk_tier: str,
        target_ref: Mapping[str, Any],
    ) -> dict[str, Any]:
        """Write an owner-only pre-dispatch intent marker BEFORE invoking target mutation."""
        intent_record = {
            "entryType": "intent",
            "intent": True,
            "executionId": execution_id,
            "jti": jti,
            "profileId": profile_id,
            "cloud": cloud,
            "tenantHash": tenant_hash,
            "operator": operator,
            "planHash64": plan_hash64,
            "actionId": action_id,
            "riskTier": risk_tier,
            "targetRef": dict(target_ref),
            "recordedAtUtc": datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ"),
        }
        return self._append_record(intent_record)

    def append_execution(self, execution_record: Mapping[str, Any]) -> dict[str, Any]:
        """Append a terminal local-l2-execution/v1 record after execution and verification."""
        return self._append_record(execution_record)

    def append_witness_verdict(self, verdict: Mapping[str, Any]) -> dict[str, Any]:
        """Append a secret-stripped witness-verdict/v1 audit record."""
        record = {
            "entryType": "witness-verdict",
            "recordedAtUtc": datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "witness": dict(verdict),
        }
        return self._append_record(record)

    def append_witness_override(
        self,
        *,
        plan_hash64: str,
        witness_id: str,
        operator: str,
        reason: str,
        verdict: str,
    ) -> dict[str, Any]:
        """Append an explicit human override record when overriding a non-deterministic witness dissent/error."""
        record = {
            "entryType": "witness-override",
            "planHash64": plan_hash64,
            "witnessId": witness_id,
            "operator": operator,
            "verdict": verdict,
            "reason": reason,
            "recordedAtUtc": datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ"),
        }
        return self._append_record(record)

    def append_clickops_preview(
        self,
        *,
        runbook_id: str,
        runbook_sha256: str,
        profile_id: str,
        cloud: str,
        tenant_hash: str,
        operator: str,
        target_ref: str,
        stage: str,
        raw_artifact_sha256: str,
        redacted_artifact_sha256: str,
        plan_hash64: str | None = None,
        drift_reason: str | None = None,
    ) -> dict[str, Any]:
        """Append a ClickOps Stage 1 preview record storing only snapshot SHA-256 digests (never raw DOM/PII)."""
        record: dict[str, Any] = {
            "entryType": "clickops-preview",
            "runbookId": runbook_id,
            "runbookSha256": runbook_sha256,
            "profileId": profile_id,
            "cloud": cloud,
            "tenantHash": tenant_hash,
            "operator": operator,
            "targetRef": target_ref,
            "stage": stage,
            "rawArtifactSha256": raw_artifact_sha256,
            "redactedArtifactSha256": redacted_artifact_sha256,
            "recordedAtUtc": datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ"),
        }
        if plan_hash64 is not None:
            record["planHash64"] = plan_hash64
        if drift_reason is not None:
            record["driftReason"] = drift_reason
        return self._append_record(record)

    def append_clickops_commit(
        self,
        *,
        runbook_id: str,
        runbook_sha256: str,
        profile_id: str,
        cloud: str,
        tenant_hash: str,
        operator: str,
        target_ref: str,
        plan_hash64: str,
        stage: str,
        raw_artifact_sha256: str,
        redacted_artifact_sha256: str,
        witness_id: str,
        override_used: bool = False,
        drift_reason: str | None = None,
    ) -> dict[str, Any]:
        """Append a ClickOps Stage 2 commit/verify record storing only snapshot SHA-256 digests."""
        record: dict[str, Any] = {
            "entryType": "clickops-commit",
            "runbookId": runbook_id,
            "runbookSha256": runbook_sha256,
            "profileId": profile_id,
            "cloud": cloud,
            "tenantHash": tenant_hash,
            "operator": operator,
            "targetRef": target_ref,
            "planHash64": plan_hash64,
            "stage": stage,
            "rawArtifactSha256": raw_artifact_sha256,
            "redactedArtifactSha256": redacted_artifact_sha256,
            "witnessId": witness_id,
            "overrideUsed": bool(override_used),
            "recordedAtUtc": datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ"),
        }
        if drift_reason is not None:
            record["driftReason"] = drift_reason
        return self._append_record(record)

    def read_entries(self, *, limit: int = 100) -> list[dict[str, Any]]:
        with self._lock:
            _assert_no_ads_or_reparse(self.log_path)
            if not self.log_path.exists():
                return []
            _assert_safe_regular_file(self.log_path)
            raw = self.log_path.read_text(encoding="utf-8")
        entries: list[dict[str, Any]] = []
        for line in raw.splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                obj = json.loads(line)
            except json.JSONDecodeError:
                continue
            if isinstance(obj, dict):
                entries.append(obj)
        if limit > 0 and len(entries) > limit:
            return entries[-limit:]
        return entries
