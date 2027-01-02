# Community research project. Use at your own risk. No warranty. Provided as is; not affiliated with the author's employer or Microsoft.
"""Brokered authentication, pure-stdlib JWT claim inspection, cross-CLI parity, and Intune step-up."""

from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import json
import math
import os
import re
import shutil
import subprocess
import time
import urllib.parse
from collections.abc import Callable, Mapping, Sequence
from pathlib import Path
from typing import Any, Protocol, TypeVar

from .profiles import default_tenant_hash, load_cloud_profile

T = TypeVar("T")

INTUNE_STEP_UP_SCOPE = "DeviceManagementManagedDevices.PrivilegedOperations.All"

_UUID_RE = re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")
_UNSAFE_CLI_CHARS_RE = re.compile(r"[\x00-\x1f\x7f;&|<>$`\"'\r\n]")
_SAFE_CHILD_ENV_KEYS = (
    "PATH",
    "SYSTEMROOT",
    "WINDIR",
    "COMSPEC",
    "PATHEXT",
    "TEMP",
    "TMP",
    "HOME",
    "USERPROFILE",
    "APPDATA",
    "LOCALAPPDATA",
    "LANG",
    "LC_ALL",
)


class AuthError(RuntimeError):
    """Base authentication error (never includes raw tokens)."""


class JwtValidationError(AuthError):
    """Raised when JWT claims fail validation."""


class CrossCliParityError(AuthError):
    """Raised when az, pac, or m365 CLI context disagrees on tenant ID or sovereign cloud."""


class AuthChallengeError(AuthError):
    """Structured error mapping Entra CA, CAE (cp1), or inactive PIM challenges to out-of-band hints."""

    def __init__(
        self,
        challenge_type: str,
        message: str,
        *,
        remediation_hint: str,
        claims_challenge: str | None = None,
        actionable_steps: Sequence[str] = (),
    ) -> None:
        super().__init__(message)
        self.challenge_type = challenge_type
        self.remediation_hint = remediation_hint
        self.claims_challenge = claims_challenge
        self.actionable_steps = tuple(actionable_steps)

    def to_dict(self) -> dict[str, Any]:
        return {
            "error": "auth-challenge",
            "challengeType": self.challenge_type,
            "message": str(self),
            "remediationHint": self.remediation_hint,
            "claimsChallenge": self.claims_challenge,
            "actionableSteps": list(self.actionable_steps),
        }


def _reject_unsafe_cli_arg(value: str, *, label: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise AuthError(f"Empty CLI argument for {label}")
    cleaned = value.strip()
    if cleaned.startswith("-"):
        raise AuthError(f"Leading '-' rejected in CLI argument {label}")
    if _UNSAFE_CLI_CHARS_RE.search(cleaned):
        raise AuthError(f"Unsafe control/shell character rejected in CLI argument {label}")
    return cleaned


def build_minimal_cli_env(cli_env: Mapping[str, str] | None = None) -> dict[str, str]:
    """Construct a minimal allowlisted subprocess environment with isolated CLI config dirs."""
    env: dict[str, str] = {}
    for key in _SAFE_CHILD_ENV_KEYS:
        val = os.environ.get(key)
        if val is not None:
            env[key] = val
    # Disable telemetry / interactive prompts in child CLIs
    env["AZURE_CORE_COLLECT_TELEMETRY"] = "false"
    env["AZURE_CORE_NO_COLOR"] = "true"
    if cli_env:
        for k in ("AZURE_CONFIG_DIR", "PAC_CONFIG_DIR", "M365_CONFIG_DIR"):
            if cli_env.get(k):
                env[k] = str(cli_env[k])
    return env


def _decode_jwt_payload(token: str) -> dict[str, Any]:
    if not isinstance(token, str) or not token.strip():
        raise JwtValidationError("Bearer token is empty")
    parts = token.strip().split(".")
    if len(parts) != 3 or not parts[0] or not parts[1]:
        raise JwtValidationError("Malformed JWT structure")
    payload_b64 = parts[1]
    pad_len = (-len(payload_b64)) % 4
    try:
        raw_bytes = base64.urlsafe_b64decode(payload_b64 + ("=" * pad_len))
        payload = json.loads(raw_bytes.decode("utf-8"))
    except (binascii.Error, UnicodeDecodeError, json.JSONDecodeError, ValueError) as exc:
        raise JwtValidationError("Unable to decode JWT claims payload") from exc
    if not isinstance(payload, dict):
        raise JwtValidationError("JWT claims payload must be a JSON object")
    return payload


def _parse_finite_num(raw_val: Any, *, field_name: str) -> float:
    if raw_val is None or isinstance(raw_val, bool):
        raise JwtValidationError(f"JWT claim {field_name!r} missing or non-numeric")
    try:
        val = float(raw_val)
    except (TypeError, ValueError) as exc:
        raise JwtValidationError(f"JWT claim {field_name!r} invalid numeric value") from exc
    if not math.isfinite(val):
        raise JwtValidationError(f"JWT claim {field_name!r} must be finite")
    return val


def _extract_scopes_and_roles(payload: Mapping[str, Any]) -> tuple[set[str], set[str]]:
    scopes: set[str] = set()
    raw_scp = payload.get("scp")
    if isinstance(raw_scp, str):
        scopes.update(s for s in raw_scp.split() if s)
    elif isinstance(raw_scp, list):
        scopes.update(str(s) for s in raw_scp if str(s).strip())

    roles: set[str] = set()
    raw_roles = payload.get("roles")
    if isinstance(raw_roles, str):
        roles.update(r for r in raw_roles.split() if r)
    elif isinstance(raw_roles, list):
        roles.update(str(r) for r in raw_roles if str(r).strip())
    return scopes, roles


def _normalize_audience(aud: str) -> str:
    val = aud.strip().rstrip("/")
    val = val.removeprefix("api://")
    return val.lower()


def validate_jwt_claims(
    token: str,
    expected_tid: str,
    cloud_profile: Mapping[str, Any],
    expected_aud: str,
    required_scopes: Sequence[str] = (),
    *,
    now_ts: float | None = None,
) -> dict[str, Any]:
    """Inspect JWT claims purely in memory without logging or persisting raw token strings."""
    payload = _decode_jwt_payload(token)

    tid = str(payload.get("tid") or "").strip()
    oid = str(payload.get("oid") or "").strip()
    if not _UUID_RE.fullmatch(tid):
        raise JwtValidationError("JWT 'tid' claim missing or not a valid UUID")
    if not _UUID_RE.fullmatch(oid):
        raise JwtValidationError("JWT 'oid' claim missing or not a valid UUID")
    if expected_tid and tid.lower() != expected_tid.strip().lower():
        raise JwtValidationError("JWT 'tid' claim does not match expected tenant ID")

    expected_login_host = str(cloud_profile.get("loginHost") or "").strip().lower()
    if not expected_login_host:
        raise JwtValidationError("Cloud profile missing loginHost")

    iss = str(payload.get("iss") or "").strip()
    if not iss:
        raise JwtValidationError("JWT 'iss' claim is missing")
    parsed_iss = urllib.parse.urlsplit(iss)
    if parsed_iss.scheme.lower() != "https" or parsed_iss.netloc.lower() != expected_login_host:
        raise JwtValidationError(
            f"JWT 'iss' host {parsed_iss.netloc!r} does not match cloud loginHost {expected_login_host!r}"
        )
    iss_parts = [p for p in parsed_iss.path.split("/") if p]
    if not iss_parts or iss_parts[0].lower() != tid.lower():
        raise JwtValidationError("JWT 'iss' path does not match token 'tid'")

    aud_raw = payload.get("aud")
    if isinstance(aud_raw, list):
        aud_candidates = [str(a) for a in aud_raw]
    elif isinstance(aud_raw, str):
        aud_candidates = [aud_raw]
    else:
        aud_candidates = []
    if not aud_candidates:
        raise JwtValidationError("JWT 'aud' claim is missing")
    norm_expected_aud = _normalize_audience(expected_aud)
    if not any(_normalize_audience(c) == norm_expected_aud for c in aud_candidates):
        raise JwtValidationError("JWT 'aud' claim does not match expected resource/audience")

    now = time.time() if now_ts is None else float(now_ts)
    exp = _parse_finite_num(payload.get("exp"), field_name="exp")
    if exp <= now:
        raise JwtValidationError("JWT token is expired")
    if "nbf" in payload and payload.get("nbf") is not None:
        nbf = _parse_finite_num(payload.get("nbf"), field_name="nbf")
        if nbf > now:
            raise JwtValidationError("JWT token is not yet valid ('nbf' is in the future)")

    scopes, roles = _extract_scopes_and_roles(payload)
    granted = scopes | roles
    missing_scopes = [s for s in required_scopes if s not in granted]
    if missing_scopes:
        raise JwtValidationError(f"JWT missing required scope(s)/role(s): {', '.join(missing_scopes)}")

    return {
        "tid": tid,
        "oid": oid,
        "iss": iss,
        "aud": aud_candidates[0],
        "exp": int(exp),
        "scopes": sorted(scopes),
        "roles": sorted(roles),
        "upn": str(payload.get("preferred_username") or payload.get("upn") or oid),
    }


def is_jwt_token(token: str) -> bool:
    """Return True when `token` has a 3-segment compact JWS/JWT structure."""
    if not isinstance(token, str):
        return False
    parts = token.strip().split(".")
    return len(parts) == 3 and all(bool(p) for p in parts)


def validate_token_for_profile(
    token: str,
    profile: Mapping[str, Any],
    cloud_profile: Mapping[str, Any],
    expected_aud: str,
    required_scopes: Sequence[str] = (),
    *,
    now_ts: float | None = None,
) -> dict[str, Any]:
    """Validate JWT claims and enforce sha256(tid) == profile['tenantHash'] when tid-bound."""
    expected_tid = str(profile.get("tenantId") or "").strip()
    claims = validate_jwt_claims(
        token,
        expected_tid,
        cloud_profile,
        expected_aud,
        required_scopes=required_scopes,
        now_ts=now_ts,
    )
    raw_th = str(profile.get("tenantHash") or "").strip().removeprefix("sha256:").lower()
    pid = str(profile.get("profileId") or "")
    if len(raw_th) == 64 and pid:
        pid_hash = default_tenant_hash(pid)
        if not hmac.compare_digest(raw_th, pid_hash):
            tid_hash = hashlib.sha256(claims["tid"].lower().encode("utf-8")).hexdigest()
            if not hmac.compare_digest(tid_hash, raw_th):
                raise JwtValidationError("JWT 'tid' claim does not match profile tenantHash")
    return claims


def classify_auth_challenge(
    error_text: str,
    *,
    www_authenticate: str = "",
    cloud_profile: Mapping[str, Any] | None = None,
) -> AuthChallengeError | None:
    """Map Entra Conditional Access, CAE (cp1), and inactive PIM errors into AuthChallengeError."""
    combined = f"{www_authenticate}\n{error_text}"
    lower = combined.lower()
    az_cloud = str((cloud_profile or {}).get("azCloud") or "AzureCloud")

    # Continuous Access Evaluation (CAE) cp1 claim challenge
    if "cp1" in lower and ("claims" in lower or "insufficient_claims" in lower or "cae" in lower):
        return AuthChallengeError(
            "cae-cp1",
            "Continuous Access Evaluation (CAE) claim challenge requires fresh interactive sign-in.",
            remediation_hint=f"az cloud set --name {az_cloud} ; az login --claims-challenge cp1",
            claims_challenge="cp1",
            actionable_steps=(
                "Run out-of-band interactive login to satisfy the CAE cp1 claims challenge.",
                f"In PowerShell 7: az cloud set --name {az_cloud}; az login",
            ),
        )

    # Conditional Access (AADSTS53003 / claims challenge)
    if (
        "aadsts53003" in lower
        or "conditional access" in lower
        or "insufficient_claims" in lower
        or ("claims=" in lower and "bearer" in lower)
    ):
        return AuthChallengeError(
            "conditional-access",
            "Entra Conditional Access policy requires out-of-band step-up authentication or compliant device.",
            remediation_hint=f"az cloud set --name {az_cloud} ; az login",
            claims_challenge="claims",
            actionable_steps=(
                "Satisfy Conditional Access out of band via interactive sign-in or compliant workstation.",
                f"Verify cloud context matches {az_cloud} before re-authenticating.",
            ),
        )

    # Inactive PIM role elevation
    if (
        "pim" in lower
        or "roleassignmentdoesnotexist" in lower
        or "eligible" in lower and "role" in lower
        or "elevationrequired" in lower
        or "aadsts50076" in lower
    ):
        return AuthChallengeError(
            "pim-elevation",
            "Required Entra/Azure PIM role is not currently active.",
            remediation_hint="Activate the eligible PIM role out of band in Entra/Azure Privileged Identity Management.",
            actionable_steps=(
                "Open Entra ID > Identity Governance > Privileged Identity Management > My roles.",
                "Activate the eligible least-privilege role for this action, then retry verification.",
            ),
        )

    return None


def verify_cross_cli_parity(
    cli_contexts: Mapping[str, Mapping[str, Any]],
    expected_tid: str,
    cloud_profile: Mapping[str, Any],
    *,
    required_clis: Sequence[str] = ("az", "pac", "m365"),
) -> dict[str, Any]:
    """Verify tenant ID and sovereign cloud parity across az, pac, and m365 adapters."""
    norm_tid = expected_tid.strip().lower()
    if not _UUID_RE.fullmatch(norm_tid):
        raise CrossCliParityError("Expected tenant ID must be a valid UUID")

    expected_az_cloud = str(cloud_profile.get("azCloud") or "")
    expected_pac_cloud = str(cloud_profile.get("pacCloud") or "")
    expected_graph_host = urllib.parse.urlsplit(str(cloud_profile.get("graphEndpoint") or "")).netloc.lower()

    verified: dict[str, Any] = {}
    for cli_name in required_clis:
        ctx = cli_contexts.get(cli_name)
        if not isinstance(ctx, Mapping):
            raise CrossCliParityError(f"Missing CLI context for {cli_name!r}")
        cli_tid = str(ctx.get("tid") or "").strip().lower()
        if cli_tid != norm_tid:
            raise CrossCliParityError(
                f"Tenant ID mismatch on {cli_name!r} CLI: expected {norm_tid}, got {cli_tid or 'missing'}"
            )
        if cli_name == "az":
            actual_cloud = str(ctx.get("cloud") or "")
            if actual_cloud != expected_az_cloud:
                raise CrossCliParityError(
                    f"az CLI cloud mismatch: expected {expected_az_cloud!r}, got {actual_cloud!r}"
                )
        elif cli_name == "pac":
            actual_cloud = str(ctx.get("cloud") or "")
            if actual_cloud != expected_pac_cloud:
                raise CrossCliParityError(
                    f"pac CLI cloud mismatch: expected {expected_pac_cloud!r}, got {actual_cloud!r}"
                )
        elif cli_name == "m365":
            actual_graph = str(ctx.get("graphHost") or ctx.get("cloud") or "").lower()
            if actual_graph not in (expected_graph_host, str(cloud_profile.get("c26Cloud") or "").lower(), expected_az_cloud.lower()):
                raise CrossCliParityError(
                    f"m365 CLI cloud/endpoint mismatch: expected {expected_graph_host!r}, got {actual_graph!r}"
                )
        verified[cli_name] = {"tid": cli_tid, "cloud": ctx.get("cloud") or ctx.get("graphHost")}
    return verified


class TokenBroker(Protocol):
    """Protocol for acquiring short-lived delegated tokens without persisting credentials."""

    def get_token(
        self,
        profile: Mapping[str, Any],
        resource: str,
        *,
        scopes: Sequence[str] = (),
        claims_challenge: str | None = None,
    ) -> str: ...

    def get_cli_context(self, profile: Mapping[str, Any]) -> dict[str, dict[str, Any]]: ...


class AzCliTokenBroker:
    """Broker tokens exclusively via `az account get-access-token` with isolated AZURE_CONFIG_DIR."""

    def __init__(
        self,
        profile_store: Any,
        *,
        contracts_dir: Path | None = None,
        timeout_s: float = 10.0,
    ) -> None:
        self.profile_store = profile_store
        self.contracts_dir = contracts_dir
        self.timeout_s = float(timeout_s)

    def _run_az(
        self,
        profile_id: str,
        args: list[str],
        *,
        cloud_profile: Mapping[str, Any] | None = None,
    ) -> dict[str, Any]:
        az_bin = shutil.which("az") or shutil.which("az.cmd")
        if not az_bin:
            raise AuthError("Azure CLI ('az') executable not found on PATH")
        cli_env = self.profile_store.get_cli_env(profile_id)
        env = build_minimal_cli_env(cli_env)
        proc = subprocess.run(
            [az_bin, *args],
            capture_output=True,
            text=True,
            timeout=self.timeout_s,
            env=env,
            shell=False,
            check=False,
        )
        if proc.returncode != 0:
            err_msg = (proc.stderr or proc.stdout or "").strip()
            challenge = classify_auth_challenge(err_msg, cloud_profile=cloud_profile)
            if challenge is not None:
                raise challenge
            raise AuthError(f"az CLI exited with code {proc.returncode}")
        try:
            data = json.loads(proc.stdout)
        except json.JSONDecodeError as exc:
            raise AuthError("az CLI returned invalid JSON") from exc
        if not isinstance(data, dict):
            raise AuthError("az CLI returned unexpected non-object JSON")
        return data

    def get_token(
        self,
        profile: Mapping[str, Any],
        resource: str,
        *,
        scopes: Sequence[str] = (),
        claims_challenge: str | None = None,
    ) -> str:
        profile_id = str(profile.get("profileId") or "")
        safe_resource = _reject_unsafe_cli_arg(resource, label="resource")
        cloud_prof = load_cloud_profile(str(profile.get("cloud") or ""), self.contracts_dir)
        argv = ["account", "get-access-token", "--resource", safe_resource, "--output", "json"]
        for sc in scopes:
            argv.extend(["--scope", _reject_unsafe_cli_arg(sc, label="scope")])
        if claims_challenge:
            argv.extend(["--claims-challenge", _reject_unsafe_cli_arg(claims_challenge, label="claims_challenge")])
        try:
            data = self._run_az(profile_id, argv, cloud_profile=cloud_prof)
        except AuthChallengeError:
            raise
        except AuthError as exc:
            challenge = classify_auth_challenge(str(exc), cloud_profile=cloud_prof)
            if challenge is not None:
                raise challenge from exc
            raise
        token = str(data.get("accessToken") or "").strip()
        if not token:
            raise AuthError("az CLI response did not contain accessToken")
        if is_jwt_token(token):
            validate_token_for_profile(
                token,
                profile,
                cloud_prof,
                safe_resource,
                required_scopes=scopes,
            )
        return token

    get_access_token = get_token

    def get_cli_context(self, profile: Mapping[str, Any]) -> dict[str, dict[str, Any]]:
        profile_id = str(profile.get("profileId") or "")
        cloud_prof = load_cloud_profile(str(profile.get("cloud") or ""), self.contracts_dir)
        acct = self._run_az(profile_id, ["account", "show", "--output", "json"], cloud_profile=cloud_prof)
        az_tid = str(acct.get("tenantId") or "")
        az_cloud = str(acct.get("environmentName") or cloud_prof["azCloud"])
        return {
            "az": {"tid": az_tid, "cloud": az_cloud},
        }


class MemoryTokenBroker:
    """Deterministic in-memory TokenBroker for hermetic tests."""

    def __init__(self) -> None:
        self._tokens: dict[tuple[str, str, tuple[str, ...]], str] = {}
        self._challenges: dict[tuple[str, str], AuthChallengeError] = {}
        self._cli_contexts: dict[str, dict[str, dict[str, Any]]] = {}
        self.acquired_step_up_tokens: list[str] = []
        self.discarded_step_up_tokens: list[str] = []

    def set_token(
        self,
        profile_id: str,
        resource: str,
        token: str,
        *,
        scopes: Sequence[str] = (),
    ) -> None:
        self._tokens[(profile_id, resource.rstrip("/"), tuple(scopes))] = token

    def set_challenge(self, profile_id: str, resource: str, challenge: AuthChallengeError) -> None:
        self._challenges[(profile_id, resource.rstrip("/"))] = challenge

    def set_cli_context(self, profile_id: str, contexts: dict[str, dict[str, Any]]) -> None:
        self._cli_contexts[profile_id] = contexts

    def get_token(
        self,
        profile: Mapping[str, Any],
        resource: str,
        *,
        scopes: Sequence[str] = (),
        claims_challenge: str | None = None,
    ) -> str:
        pid = str(profile.get("profileId") or "")
        res_key = resource.rstrip("/")
        if (pid, res_key) in self._challenges:
            raise self._challenges[(pid, res_key)]
        tok = self._tokens.get((pid, res_key, tuple(scopes)))
        if tok is None and scopes:
            tok = self._tokens.get((pid, res_key, ()))
        if tok is None:
            raise AuthError(f"No token provisioned for profile={pid!r}, resource={res_key!r}")
        if INTUNE_STEP_UP_SCOPE in scopes:
            self.acquired_step_up_tokens.append(tok)
        return tok

    def discard_ephemeral_token(self, token_id_hint: str) -> None:
        self.discarded_step_up_tokens.append(token_id_hint)

    def get_cli_context(self, profile: Mapping[str, Any]) -> dict[str, dict[str, Any]]:
        pid = str(profile.get("profileId") or "")
        return dict(self._cli_contexts.get(pid, {}))


def ephemeral_intune_step_up(
    broker: TokenBroker,
    profile: Mapping[str, Any],
    fn: Callable[[str], T],
    *,
    cloud_profile: Mapping[str, Any] | None = None,
    expected_tid: str | None = None,
    contracts_dir: Path | None = None,
) -> T:
    """Acquire an ephemeral Intune PrivilegedOperations step-up token, invoke `fn`, and discard immediately."""
    c_prof = dict(cloud_profile) if cloud_profile is not None else load_cloud_profile(str(profile["cloud"]), contracts_dir)
    graph_resource = str(c_prof["graphEndpoint"]).rstrip("/")
    step_up_holder: list[str | None] = [
        broker.get_token(
            profile,
            graph_resource,
            scopes=(INTUNE_STEP_UP_SCOPE,),
        )
    ]
    try:
        tok = step_up_holder[0]
        assert tok is not None
        if expected_tid or is_jwt_token(tok):
            if expected_tid:
                validate_jwt_claims(
                    tok,
                    expected_tid,
                    c_prof,
                    graph_resource,
                    required_scopes=(INTUNE_STEP_UP_SCOPE,),
                )
            else:
                validate_token_for_profile(
                    tok,
                    profile,
                    c_prof,
                    graph_resource,
                    required_scopes=(INTUNE_STEP_UP_SCOPE,),
                )
        return fn(tok)
    finally:
        # Compensating control: discard ephemeral step-up token reference immediately after single action.
        hint = "discarded"
        if hasattr(broker, "discard_ephemeral_token"):
            broker.discard_ephemeral_token(hint)
        step_up_holder[0] = None
        step_up_holder.clear()
