# Community research project. Use at your own risk. No warranty. Provided as is; not affiliated with the author's employer or Microsoft.
"""Hybrid 6-plane PlaneAdapter fabric with sovereign URLs, strict ID/CLI guards, and bounded retries."""

from __future__ import annotations

import concurrent.futures
import json
import re
import shutil
import subprocess
import time
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Callable, Mapping, Sequence
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Protocol

from . import PLANE_KEYS
from .action_catalog import (
    SECURITY_CRITICAL_SKU_PART_NUMBERS,
    ActionParamError,
    ExcludedActionError,
    get_action_definition,
    validate_action_params,
)
from .auth import (
    AuthChallengeError,
    AuthError,
    TokenBroker,
    build_minimal_cli_env,
    classify_auth_challenge,
    ephemeral_intune_step_up,
    is_jwt_token,
    validate_token_for_profile,
    verify_cross_cli_parity,
)
from .profiles import default_tenant_hash, load_cloud_profile

PLANE_TIMEOUT_S = 4.0
MAX_ODATA_TOP = 25
MAX_PAGES = 2
MAX_RATE_LIMIT_RETRIES = 2

UUID_RE = re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")
ARM_ID_RE = re.compile(
    r"^/subscriptions/[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}"
    r"/resourceGroups/[A-Za-z0-9._-]+/providers/Microsoft\.[A-Za-z0-9]+"
    r"(?:/[A-Za-z0-9._-]+/[A-Za-z0-9._-]+)+$",
    re.IGNORECASE,
)
AVD_SESSION_HOST_ARM_RE = re.compile(
    r"^/subscriptions/([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12})"
    r"/resourceGroups/([A-Za-z0-9._-]+)"
    r"/providers/Microsoft\.DesktopVirtualization/hostPools/([A-Za-z0-9._-]+)/sessionHosts/([A-Za-z0-9._-]+)$",
    re.IGNORECASE,
)
AZURE_VM_ARM_RE = re.compile(
    r"^/subscriptions/([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12})"
    r"/resourceGroups/([A-Za-z0-9._-]+)"
    r"/providers/Microsoft\.Compute/virtualMachines/([A-Za-z0-9._-]+)$",
    re.IGNORECASE,
)
_ALLOWED_KQL_TABLES = frozenset(
    {
        "WVDAgentHealthStatus",
        "WVDConnections",
        "WVDErrors",
        "Heartbeat",
        "SigninLogs",
    }
)
_UNSAFE_ARG_RE = re.compile(r"[\x00-\x1f\x7f;&|<>$`\"'\r\n]")
_SAFE_SUBPROCESS_ENV_KEYS = ("PATH", "SYSTEMROOT", "WINDIR", "COMSPEC", "PATHEXT", "TEMP", "TMP", "HOME", "USERPROFILE", "APPDATA", "LOCALAPPDATA")


class AdapterError(RuntimeError):
    """Base error for PlaneAdapter operations."""


class SubprocessArgError(ValueError):
    """Raised when a subprocess argument fails leading-'-' or injection checks."""


class PreconditionBlockedError(RuntimeError):
    """Raised when a live precondition fails or returns 'unknown'."""


class ConflictDriftError(RuntimeError):
    """Raised on ETag/If-Match or live-state drift (HTTP 409)."""


def validate_uuid(value: Any, *, field: str = "id") -> str:
    if not isinstance(value, str) or not UUID_RE.fullmatch(value.strip()):
        raise ActionParamError(f"Invalid canonical UUID for {field}: {value!r}")
    return value.strip().lower()


def validate_arm_id(value: Any, *, pattern: re.Pattern[str] = ARM_ID_RE) -> str:
    if not isinstance(value, str):
        raise ActionParamError(f"Invalid canonical ARM resource ID: {value!r}")
    cleaned = value.strip()
    segments = cleaned.split("/")
    if "." in segments or ".." in segments or "\\" in cleaned:
        raise ActionParamError(f"Path traversal segment refused in ARM resource ID: {value!r}")
    if not pattern.fullmatch(cleaned):
        raise ActionParamError(f"Invalid canonical ARM resource ID: {value!r}")
    return cleaned


def validate_cli_value(value: str, *, field: str = "arg") -> str:
    """Reject leading '-' and shell metacharacters in dynamic subprocess argument values."""
    if not isinstance(value, str) or not value.strip():
        raise SubprocessArgError(f"Empty CLI value for {field}")
    cleaned = value.strip()
    if cleaned.startswith("-"):
        raise SubprocessArgError(f"Leading '-' rejected in CLI argument value for {field}: {cleaned!r}")
    if _UNSAFE_ARG_RE.search(cleaned):
        raise SubprocessArgError(f"Unsafe control/shell character rejected in CLI argument value for {field}")
    return cleaned


def run_cli_argv(
    executable: str,
    argv: Sequence[str],
    *,
    dynamic_values: Sequence[str] = (),
    cli_env: Mapping[str, str] | None = None,
    timeout_s: float = PLANE_TIMEOUT_S,
) -> subprocess.CompletedProcess[str]:
    """Execute a CLI command with shell=False, leading-'-' argument guard, and minimal allowlisted env."""
    for val in dynamic_values:
        validate_cli_value(val, field="dynamic_value")
    resolved = shutil.which(executable) if not Path(executable).is_absolute() else executable
    if not resolved:
        raise AdapterError(f"CLI executable {executable!r} not found on PATH")
    cmd = [resolved, *[str(a) for a in argv]]
    env = build_minimal_cli_env(cli_env)
    return subprocess.run(
        cmd,
        capture_output=True,
        text=True,
        timeout=timeout_s,
        env=env,
        shell=False,
        check=False,
    )


def build_parameterized_odata_url(
    graph_endpoint: str,
    relative_path: str,
    *,
    search_term: str = "",
    filter_expr: str = "",
    select_fields: Sequence[str] = (),
    top: int = MAX_ODATA_TOP,
) -> str:
    """Build a strictly bounded ($top <= 25) and escaped OData URL on a sovereign Graph endpoint."""
    base = graph_endpoint.rstrip("/")
    rel = "/" + relative_path.lstrip("/")
    clamped_top = max(1, min(int(top), MAX_ODATA_TOP))
    params: list[tuple[str, str]] = [("$top", str(clamped_top))]
    if select_fields:
        safe_fields = [f.strip() for f in select_fields if re.fullmatch(r"[A-Za-z0-9_]+", f.strip())]
        if safe_fields:
            params.append(("$select", ",".join(safe_fields)))
    if filter_expr:
        params.append(("$filter", filter_expr))
    elif search_term:
        cleaned = re.sub(r"[\x00-\x1f\x7f]", "", search_term.strip())[:64].replace("'", "''")
        if cleaned:
            params.append(("$filter", f"startswith(displayName,'{cleaned}')"))
    return f"{base}{rel}?{urllib.parse.urlencode(params)}"


def build_parameterized_kql_payload(
    table: str,
    *,
    filter_params: Mapping[str, str],
    timespan: str = "PT1H",
    limit: int = MAX_ODATA_TOP,
) -> dict[str, Any]:
    """Construct a parameterized KQL query payload without inline string interpolation of values."""
    if table not in _ALLOWED_KQL_TABLES:
        raise AdapterError(f"Unsupported KQL table {table!r}")
    clamped_limit = max(1, min(int(limit), MAX_ODATA_TOP))
    clauses = []
    safe_params: dict[str, str] = {}
    for k, v in sorted(filter_params.items()):
        if not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]{0,31}", k):
            raise AdapterError(f"Invalid KQL parameter name {k!r}")
        cleaned_val = re.sub(r"[\x00-\x1f\x7f]", "", str(v))[:128]
        clauses.append(f"| where {k} == param_{k}")
        safe_params[f"param_{k}"] = cleaned_val
    query = " ".join([table, *clauses, f"| take {clamped_limit}"])
    return {"query": query, "timespan": timespan, "parameters": safe_params}


class HttpResponse(Mapping[str, Any]):
    """Lightweight immutable response object returned by PlaneHttpTransport."""

    def __init__(self, status: int, headers: Mapping[str, str], body: bytes) -> None:
        self.status = int(status)
        self.headers = {str(k).lower(): str(v) for k, v in headers.items()}
        self.body = bytes(body)

    def json(self) -> Any:
        if not self.body:
            return {}
        return json.loads(self.body.decode("utf-8"))

    def __getitem__(self, key: str) -> Any:
        return getattr(self, key)

    def __iter__(self):
        return iter(("status", "headers", "body"))

    def __len__(self) -> int:
        return 3


class PlaneHttpTransport(Protocol):
    def request(
        self,
        method: str,
        url: str,
        *,
        headers: Mapping[str, str] | None = None,
        json_body: Any = None,
        timeout_s: float = PLANE_TIMEOUT_S,
    ) -> HttpResponse: ...


class UrllibPlaneTransport:
    """Stdlib urllib transport with OS proxies bypassed (ProxyHandler({}))."""

    def __init__(self) -> None:
        self._opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))

    def request(
        self,
        method: str,
        url: str,
        *,
        headers: Mapping[str, str] | None = None,
        json_body: Any = None,
        timeout_s: float = PLANE_TIMEOUT_S,
    ) -> HttpResponse:
        req_headers = {"Accept": "application/json", **(dict(headers or {}))}
        data = None
        if json_body is not None:
            data = json.dumps(json_body).encode("utf-8")
            req_headers.setdefault("Content-Type", "application/json")
        req = urllib.request.Request(url, data=data, headers=req_headers, method=method.upper())
        try:
            with self._opener.open(req, timeout=timeout_s) as resp:
                return HttpResponse(resp.status, dict(resp.headers.items()), resp.read())
        except urllib.error.HTTPError as err:
            return HttpResponse(err.code, dict(err.headers.items()), err.read())


def request_with_backoff(
    transport: PlaneHttpTransport,
    method: str,
    url: str,
    *,
    headers: Mapping[str, str] | None = None,
    json_body: Any = None,
    timeout_s: float = PLANE_TIMEOUT_S,
    sleep_fn: Callable[[float], None] = time.sleep,
    cloud_profile: Mapping[str, Any] | None = None,
) -> HttpResponse:
    """Execute HTTP request with bounded 429 Retry-After backoff and CA/CAE/PIM error mapping."""
    delay_s = 0.25
    for attempt in range(MAX_RATE_LIMIT_RETRIES + 1):
        resp = transport.request(method, url, headers=headers, json_body=json_body, timeout_s=timeout_s)
        if resp.status == 429 and attempt < MAX_RATE_LIMIT_RETRIES:
            ra_raw = resp.headers.get("retry-after", "")
            try:
                wait_s = min(2.0, max(0.05, float(ra_raw))) if ra_raw else delay_s
            except ValueError:
                wait_s = delay_s
            sleep_fn(wait_s)
            delay_s = min(2.0, delay_s * 2.0)
            continue
        if resp.status in (401, 403):
            www_auth = resp.headers.get("www-authenticate", "")
            body_txt = resp.body.decode("utf-8", errors="replace") if resp.body else ""
            challenge = classify_auth_challenge(body_txt, www_authenticate=www_auth, cloud_profile=cloud_profile)
            if challenge is not None:
                raise challenge
        return resp
    return resp  # pragma: no cover


def _now_utc() -> str:
    return datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def _has_canary_or_hold_tag(tags: Any) -> bool:
    if not isinstance(tags, Mapping):
        return False
    for k, v in tags.items():
        kl = str(k).strip().lower()
        vl = str(v).strip().lower()
        if kl in ("avd-security-canary", "avd-quarantine-hold") and vl == "true":
            return True
    return False


def _classify_http_degradation(resp: HttpResponse) -> tuple[str, str]:
    body_text = resp.body.decode("utf-8", errors="replace")[:256] if resp.body else ""
    lower = body_text.lower()
    if resp.status == 403 or "authorization_requestdenied" in lower or "insufficient privileges" in lower:
        return "missing-scope", f"HTTP {resp.status}: missing required delegated scope or RBAC permission"
    if "license" in lower or "premium" in lower or "p2" in lower:
        return "missing-license", f"HTTP {resp.status}: required tenant license missing"
    if resp.status in (404, 501) and ("not supported" in lower or "sovereign" in lower):
        return "unsupported-cloud", f"HTTP {resp.status}: endpoint unsupported in target sovereign cloud"
    return "degraded", f"HTTP {resp.status}: plane probe degraded"


class PlaneAdapter(Protocol):
    @property
    def plane_id(self) -> str: ...

    def health(self, profile: Mapping[str, Any]) -> dict[str, Any]: ...

    def posture(self, profile: Mapping[str, Any]) -> dict[str, Any]: ...

    def search(
        self,
        profile: Mapping[str, Any],
        query: str,
        entity_types: Sequence[str] = (),
        timeout_s: float = PLANE_TIMEOUT_S,
    ) -> list[dict[str, Any]]: ...

    def get_entity_360(self, profile: Mapping[str, Any], entity_ref: Mapping[str, Any]) -> dict[str, Any]: ...

    def preview_action(
        self,
        profile: Mapping[str, Any],
        action_id: str,
        target: Mapping[str, Any],
        params: Mapping[str, Any],
    ) -> dict[str, Any]: ...

    def emit_cli_backup(self, plan: Mapping[str, Any]) -> dict[str, Any]: ...

    def execute_local_l2(
        self,
        profile: Mapping[str, Any],
        verified_plan: Mapping[str, Any],
        *,
        if_match: str | None = None,
    ) -> dict[str, Any]: ...


class _BasePlaneAdapter:
    plane_key: str = ""

    def __init__(
        self,
        *,
        token_broker: TokenBroker | None = None,
        transport: PlaneHttpTransport | None = None,
        contracts_dir: Path | None = None,
        profile_store: Any = None,
        sleep_fn: Callable[[float], None] = time.sleep,
        cli_runner: Callable[..., subprocess.CompletedProcess[str]] = run_cli_argv,
        f1_builder: Callable[..., dict[str, Any]] | None = None,
    ) -> None:
        self.token_broker = token_broker
        self.transport = transport or UrllibPlaneTransport()
        self.contracts_dir = contracts_dir
        self.profile_store = profile_store
        self.sleep_fn = sleep_fn
        self.cli_runner = cli_runner
        self.f1_builder = f1_builder

    @property
    def plane_id(self) -> str:
        return self.plane_key

    def _cloud(self, profile: Mapping[str, Any]) -> dict[str, Any]:
        return load_cloud_profile(str(profile["cloud"]), self.contracts_dir)

    def _auth_headers(self, profile: Mapping[str, Any], resource: str, *, scopes: Sequence[str] = ()) -> dict[str, str]:
        if self.token_broker is None:
            raise AuthError("TokenBroker is required for live plane operations")
        tok = self.token_broker.get_token(profile, resource, scopes=scopes)
        if is_jwt_token(tok):
            c_prof = self._cloud(profile)
            validate_token_for_profile(tok, profile, c_prof, resource, required_scopes=scopes)
        return {"Authorization": f"Bearer {tok}"}

    def _verify_cli_parity_if_available(self, profile: Mapping[str, Any]) -> None:
        if self.token_broker is None or not hasattr(self.token_broker, "get_cli_context"):
            return
        cli_ctx = self.token_broker.get_cli_context(profile)
        if not cli_ctx:
            return
        c_prof = self._cloud(profile)
        expected_tid = str((cli_ctx.get("az") or {}).get("tid") or "").strip()
        if not expected_tid:
            for ctx_val in cli_ctx.values():
                if isinstance(ctx_val, Mapping) and ctx_val.get("tid"):
                    expected_tid = str(ctx_val["tid"]).strip()
                    break
        present_clis = tuple(k for k in ("az", "pac", "m365") if k in cli_ctx)
        if expected_tid and present_clis:
            verify_cross_cli_parity(cli_ctx, expected_tid, c_prof, required_clis=present_clis)

    def _http(
        self,
        method: str,
        url: str,
        *,
        profile: Mapping[str, Any],
        resource: str,
        scopes: Sequence[str] = (),
        json_body: Any = None,
        extra_headers: Mapping[str, str] | None = None,
        timeout_s: float = PLANE_TIMEOUT_S,
    ) -> HttpResponse:
        c_prof = self._cloud(profile)
        hdrs = self._auth_headers(profile, resource, scopes=scopes)
        if extra_headers:
            hdrs.update(extra_headers)
        return request_with_backoff(
            self.transport,
            method,
            url,
            headers=hdrs,
            json_body=json_body,
            timeout_s=timeout_s,
            sleep_fn=self.sleep_fn,
            cloud_profile=c_prof,
        )

    def emit_cli_backup(self, plan: Mapping[str, Any]) -> dict[str, Any]:
        if self.f1_builder is not None:
            return self.f1_builder(
                str(plan["actionId"]),
                str(plan["cloud"]),
                plan.get("targetRef") or {},
                plan.get("params") or {},
            )
        from .f1 import build_f1_backup

        return build_f1_backup(
            str(plan["actionId"]),
            str(plan["cloud"]),
            plan.get("targetRef") or {},
            plan.get("params") or {},
        )

    def health(self, profile: Mapping[str, Any]) -> dict[str, Any]:
        p = self.posture(profile)
        return {"plane": self.plane_id, "status": p["status"], "collectedAtUtc": p["collectedAtUtc"]}


class AzurePlaneAdapter(_BasePlaneAdapter):
    plane_key = "azure"

    def posture(self, profile: Mapping[str, Any]) -> dict[str, Any]:
        c_prof = self._cloud(profile)
        arm = str(c_prof["armEndpoint"]).rstrip("/")
        url = f"{arm}/subscriptions?api-version=2022-12-01"
        resp = self._http("GET", url, profile=profile, resource=arm)
        if resp.status >= 400:
            st, reason = _classify_http_degradation(resp)
            return {"status": st, "collectedAtUtc": _now_utc(), "gapCount": 0, "degradedReason": reason, "summaryCounters": {}}
        subs = (resp.json() or {}).get("value") or []
        return {
            "status": "ok",
            "collectedAtUtc": _now_utc(),
            "gapCount": 0,
            "degradedReason": None,
            "summaryCounters": {"subscriptions": len(subs)},
        }

    def search(
        self,
        profile: Mapping[str, Any],
        query: str,
        entity_types: Sequence[str] = (),
        timeout_s: float = PLANE_TIMEOUT_S,
    ) -> list[dict[str, Any]]:
        if entity_types and "azure-resource" not in entity_types:
            return []
        c_prof = self._cloud(profile)
        arm = str(c_prof["armEndpoint"]).rstrip("/")
        url = f"{arm}/resources?api-version=2021-04-01&$top={MAX_ODATA_TOP}"
        resp = self._http("GET", url, profile=profile, resource=arm, timeout_s=timeout_s)
        if resp.status >= 400:
            return []
        q = query.strip().lower()
        results: list[dict[str, Any]] = []
        for item in ((resp.json() or {}).get("value") or [])[:MAX_ODATA_TOP]:
            arm_id = str(item.get("id") or "")
            name = str(item.get("name") or "")
            if q and q not in name.lower() and q not in arm_id.lower():
                continue
            results.append(
                {
                    "entityType": "azure-resource",
                    "plane": self.plane_id,
                    "opaqueRef": f"vm:{name}" if name else arm_id,
                    "displayLabel": name or arm_id,
                    "resourcePath": arm_id,
                }
            )
        return results[:MAX_ODATA_TOP]

    def get_entity_360(self, profile: Mapping[str, Any], entity_ref: Mapping[str, Any]) -> dict[str, Any]:
        c_prof = self._cloud(profile)
        arm = str(c_prof["armEndpoint"]).rstrip("/")
        arm_id = str(entity_ref.get("resourcePath") or "")
        if not ARM_ID_RE.fullmatch(arm_id):
            return {"status": "ok", "collectedAtUtc": _now_utc(), "summary": {"matched": False}, "reason": None}
        url = f"{arm}{arm_id}?api-version=2024-07-01"
        resp = self._http("GET", url, profile=profile, resource=arm)
        if resp.status >= 400:
            st, reason = _classify_http_degradation(resp)
            if st == "degraded":
                st = "missing-scope" if resp.status in (401, 403) else "timeout"
            return {"status": st, "collectedAtUtc": _now_utc(), "summary": {}, "reason": reason}
        vm_doc = resp.json() or {}
        return {
            "status": "ok",
            "collectedAtUtc": _now_utc(),
            "summary": {
                "name": str(vm_doc.get("name") or ""),
                "location": str(vm_doc.get("location") or ""),
                "powerState": str((vm_doc.get("properties") or {}).get("powerState") or vm_doc.get("powerState") or "unknown"),
            },
            "reason": None,
        }

    def _inspect_vm(self, profile: Mapping[str, Any], target: Mapping[str, Any]) -> tuple[dict[str, Any], list[dict[str, Any]], str | None]:
        c_prof = self._cloud(profile)
        arm = str(c_prof["armEndpoint"]).rstrip("/")
        arm_id = validate_arm_id(target.get("resourcePath") or target.get("opaqueRef"), pattern=AZURE_VM_ARM_RE)
        vm_resp = self._http("GET", f"{arm}{arm_id}?$expand=instanceView&api-version=2024-07-01", profile=profile, resource=arm)
        if vm_resp.status >= 400:
            raise AdapterError(f"Failed to read Azure VM state (HTTP {vm_resp.status})")
        vm_doc = vm_resp.json() or {}
        etag = vm_resp.headers.get("etag") or vm_doc.get("etag")
        tags = vm_doc.get("tags") or {}
        props = vm_doc.get("properties") or {}
        statuses = ((props.get("instanceView") or {}).get("statuses") or [])
        power_state = next(
            (str(s.get("code")) for s in statuses if str(s.get("code", "")).startswith("PowerState/")),
            str(vm_doc.get("powerState") or "unknown"),
        )
        raw_perms = vm_doc.get("effectivePermissions")
        required_perms = {
            "Microsoft.Compute/virtualMachines/deallocate/action",
            "Microsoft.Compute/virtualMachines/read",
            "Microsoft.Compute/virtualMachines/instanceView/read",
        }
        if isinstance(raw_perms, (list, tuple, set, frozenset)) and len(raw_perms) > 0:
            permissions = {str(p) for p in raw_perms}
            has_least_priv: bool | None = required_perms.issubset(permissions)
        elif isinstance(vm_doc.get("leastPrivilegeVerified"), bool):
            has_least_priv = vm_doc["leastPrivilegeVerified"]
        else:
            has_least_priv = None

        avd_backed = vm_doc.get("avdBacked")
        active_sessions = vm_doc.get("avdActiveSessions")
        avd_drained = vm_doc.get("avdDrained")
        if avd_backed is False:
            avd_status = "pass"
        elif (
            active_sessions is None
            or avd_drained is None
            or not isinstance(avd_drained, bool)
            or isinstance(active_sessions, bool)
            or not isinstance(active_sessions, int)
        ):
            avd_status = "unknown"
        elif not avd_drained or active_sessions > 0:
            avd_status = "fail"
        else:
            avd_status = "pass"

        canary_hold = _has_canary_or_hold_tag(tags)

        preconditions: list[dict[str, Any]] = [
            {
                "name": "leastPrivilegeRole",
                "status": "pass" if has_least_priv is True else ("unknown" if has_least_priv is None else "fail"),
                "blocking": True,
                "detail": "Requires Microsoft.Compute/virtualMachines/deallocate/action + read + instanceView/read.",
            },
            {
                "name": "canaryHoldTag",
                "status": "fail" if canary_hold else "pass",
                "blocking": True,
                "detail": "Blocked when avd-security-canary=true or avd-quarantine-hold=true." if canary_hold else "No canary or quarantine hold tag.",
            },
            {
                "name": "avdDrainAndSessions",
                "status": avd_status,
                "blocking": True,
                "detail": f"AVD activeSessions={active_sessions!r}, drained={avd_drained!r}.",
            },
        ]
        before = {
            "armId": arm_id,
            "powerState": power_state,
            "avdActiveSessions": active_sessions if isinstance(active_sessions, int) and not isinstance(active_sessions, bool) else "unknown",
            "avdDrained": avd_drained if isinstance(avd_drained, bool) else "unknown",
            "residualBillingDisclosure": "Managed disk and static public IP billing continue while deallocated.",
        }
        return before, preconditions, etag

    def preview_action(
        self,
        profile: Mapping[str, Any],
        action_id: str,
        target: Mapping[str, Any],
        params: Mapping[str, Any],
    ) -> dict[str, Any]:
        if action_id != "azure.vm.deallocate":
            raise ExcludedActionError(action_id, f"Unsupported action {action_id} on azure adapter")
        validate_action_params(action_id, params)
        before, preconditions, etag = self._inspect_vm(profile, target)
        return {"beforeState": before, "preconditions": preconditions, "etag": etag}

    def execute_local_l2(
        self,
        profile: Mapping[str, Any],
        verified_plan: Mapping[str, Any],
        *,
        if_match: str | None = None,
    ) -> dict[str, Any]:
        action_id = str(verified_plan["actionId"])
        if action_id != "azure.vm.deallocate":
            raise ExcludedActionError(action_id, f"Action {action_id!r} excluded on azure adapter")
        c_prof = self._cloud(profile)
        arm = str(c_prof["armEndpoint"]).rstrip("/")
        target = verified_plan["targetRef"]
        arm_id = validate_arm_id(target.get("resourcePath") or target.get("opaqueRef"), pattern=AZURE_VM_ARM_RE)
        extra_hdrs = {"If-Match": if_match} if if_match else None
        resp = self._http(
            "POST",
            f"{arm}{arm_id}/deallocate?api-version=2024-07-01",
            profile=profile,
            resource=arm,
            extra_headers=extra_hdrs,
        )
        if resp.status == 412 or resp.status == 409:
            raise ConflictDriftError(f"ARM ETag conflict on {arm_id} (HTTP {resp.status})")
        if resp.status >= 400:
            return {"afterSummary": None, "verifyStatus": "failed", "detail": f"HTTP {resp.status}"}
        # Post-write GET verification
        get_resp = self._http("GET", f"{arm}{arm_id}/instanceView?api-version=2024-07-01", profile=profile, resource=arm)
        if get_resp.status >= 400:
            return {"afterSummary": None, "verifyStatus": "unknown"}
        doc = get_resp.json() or {}
        statuses = doc.get("statuses") or []
        power_state = next(
            (str(s.get("code")) for s in statuses if str(s.get("code", "")).startswith("PowerState/")),
            str(doc.get("powerState") or "unknown"),
        )
        lower_ps = power_state.lower()
        if "deallocated" in lower_ps:
            v_status = "verified"
        elif "deallocating" in lower_ps:
            v_status = "pending"
        else:
            v_status = "mismatch"
        return {"afterSummary": {"armId": arm_id, "powerState": power_state}, "verifyStatus": v_status}


class AvdPlaneAdapter(_BasePlaneAdapter):
    plane_key = "avd"

    def posture(self, profile: Mapping[str, Any]) -> dict[str, Any]:
        c_prof = self._cloud(profile)
        arm = str(c_prof["armEndpoint"]).rstrip("/")
        url = f"{arm}/providers/Microsoft.DesktopVirtualization/hostPools?api-version=2024-04-03"
        resp = self._http("GET", url, profile=profile, resource=arm)
        if resp.status >= 400:
            st, reason = _classify_http_degradation(resp)
            return {"status": st, "collectedAtUtc": _now_utc(), "gapCount": 0, "degradedReason": reason, "summaryCounters": {}}
        pools = (resp.json() or {}).get("value") or []
        return {
            "status": "ok",
            "collectedAtUtc": _now_utc(),
            "gapCount": 0,
            "degradedReason": None,
            "summaryCounters": {"hostPools": len(pools)},
        }

    def search(
        self,
        profile: Mapping[str, Any],
        query: str,
        entity_types: Sequence[str] = (),
        timeout_s: float = PLANE_TIMEOUT_S,
    ) -> list[dict[str, Any]]:
        if entity_types and "azure-resource" not in entity_types:
            return []
        c_prof = self._cloud(profile)
        arm = str(c_prof["armEndpoint"]).rstrip("/")
        url = f"{arm}/providers/Microsoft.DesktopVirtualization/hostPools?api-version=2024-04-03&$top={MAX_ODATA_TOP}"
        resp = self._http("GET", url, profile=profile, resource=arm, timeout_s=timeout_s)
        if resp.status >= 400:
            return []
        q = query.strip().lower()
        out: list[dict[str, Any]] = []
        for item in ((resp.json() or {}).get("value") or [])[:MAX_ODATA_TOP]:
            arm_id = str(item.get("id") or "")
            name = str(item.get("name") or "")
            if q and q not in name.lower() and q not in arm_id.lower():
                continue
            out.append(
                {
                    "entityType": "azure-resource",
                    "plane": self.plane_id,
                    "opaqueRef": f"host:{name}",
                    "displayLabel": name or arm_id,
                    "resourcePath": arm_id,
                }
            )
        return out[:MAX_ODATA_TOP]

    def get_entity_360(self, profile: Mapping[str, Any], entity_ref: Mapping[str, Any]) -> dict[str, Any]:
        c_prof = self._cloud(profile)
        arm = str(c_prof["armEndpoint"]).rstrip("/")
        arm_id = str(entity_ref.get("resourcePath") or "")
        if not AVD_SESSION_HOST_ARM_RE.fullmatch(arm_id):
            return {"status": "ok", "collectedAtUtc": _now_utc(), "summary": {"matched": False}, "reason": None}
        resp = self._http("GET", f"{arm}{arm_id}?api-version=2024-04-03", profile=profile, resource=arm)
        if resp.status >= 400:
            st, reason = _classify_http_degradation(resp)
            if st == "degraded":
                st = "missing-scope" if resp.status in (401, 403) else "timeout"
            return {"status": st, "collectedAtUtc": _now_utc(), "summary": {}, "reason": reason}
        doc = resp.json() or {}
        props = doc.get("properties") or {}
        return {
            "status": "ok",
            "collectedAtUtc": _now_utc(),
            "summary": {
                "allowNewSession": props.get("allowNewSession"),
                "sessions": props.get("sessions", 0),
                "status": props.get("status", "Available"),
            },
            "reason": None,
        }

    def _inspect_session_host(self, profile: Mapping[str, Any], target: Mapping[str, Any]) -> tuple[dict[str, Any], list[dict[str, Any]], str | None]:
        c_prof = self._cloud(profile)
        arm = str(c_prof["armEndpoint"]).rstrip("/")
        arm_id = validate_arm_id(target.get("resourcePath") or target.get("opaqueRef"), pattern=AVD_SESSION_HOST_ARM_RE)
        resp = self._http("GET", f"{arm}{arm_id}?api-version=2024-04-03", profile=profile, resource=arm)
        if resp.status >= 400:
            raise AdapterError(f"Failed to read AVD session host (HTTP {resp.status})")
        doc = resp.json() or {}
        etag = resp.headers.get("etag") or doc.get("etag")
        props = doc.get("properties") or {}
        tags = doc.get("tags") or {}
        canary_hold = _has_canary_or_hold_tag(tags)
        preconditions = [
            {
                "name": "canaryHoldTag",
                "status": "fail" if canary_hold else "pass",
                "blocking": True,
                "detail": "Blocked by avd-security-canary=true or avd-quarantine-hold=true." if canary_hold else "No canary or quarantine hold tag present.",
            }
        ]
        before = {
            "armId": arm_id,
            "allowNewSession": props.get("allowNewSession"),
            "activeSessions": int(props.get("sessions", 0) or 0),
            "autoscaleDoubleBillingDisclosure": "Draining while Autoscale is active may trigger standby-VM double billing.",
        }
        return before, preconditions, etag

    def preview_action(
        self,
        profile: Mapping[str, Any],
        action_id: str,
        target: Mapping[str, Any],
        params: Mapping[str, Any],
    ) -> dict[str, Any]:
        if action_id != "avd.host.toggle-drain":
            raise ExcludedActionError(action_id, f"Unsupported action {action_id} on avd adapter")
        validate_action_params(action_id, params)
        before, preconditions, etag = self._inspect_session_host(profile, target)
        return {"beforeState": before, "preconditions": preconditions, "etag": etag}

    def execute_local_l2(
        self,
        profile: Mapping[str, Any],
        verified_plan: Mapping[str, Any],
        *,
        if_match: str | None = None,
    ) -> dict[str, Any]:
        action_id = str(verified_plan["actionId"])
        if action_id != "avd.host.toggle-drain":
            raise ExcludedActionError(action_id, f"Action {action_id!r} excluded on avd adapter")
        c_prof = self._cloud(profile)
        arm = str(c_prof["armEndpoint"]).rstrip("/")
        target = verified_plan["targetRef"]
        params = validate_action_params(action_id, verified_plan["params"])
        arm_id = validate_arm_id(target.get("resourcePath") or target.get("opaqueRef"), pattern=AVD_SESSION_HOST_ARM_RE)
        extra_hdrs = {"If-Match": if_match} if if_match else None
        resp = self._http(
            "PATCH",
            f"{arm}{arm_id}?api-version=2024-04-03",
            profile=profile,
            resource=arm,
            json_body={"properties": {"allowNewSession": params["allowNewSession"]}},
            extra_headers=extra_hdrs,
        )
        if resp.status in (409, 412):
            raise ConflictDriftError(f"ETag conflict patching session host {arm_id} (HTTP {resp.status})")
        if resp.status >= 400:
            return {"afterSummary": None, "verifyStatus": "failed"}
        verify_resp = self._http("GET", f"{arm}{arm_id}?api-version=2024-04-03", profile=profile, resource=arm)
        if verify_resp.status >= 400:
            return {"afterSummary": None, "verifyStatus": "unknown"}
        after_props = (verify_resp.json() or {}).get("properties") or {}
        actual_allow = after_props.get("allowNewSession")
        v_status = "verified" if actual_allow is params["allowNewSession"] else "mismatch"
        return {
            "afterSummary": {"armId": arm_id, "allowNewSession": actual_allow},
            "verifyStatus": v_status,
        }


class EntraPlaneAdapter(_BasePlaneAdapter):
    plane_key = "entra"

    def posture(self, profile: Mapping[str, Any]) -> dict[str, Any]:
        c_prof = self._cloud(profile)
        graph = str(c_prof["graphEndpoint"]).rstrip("/")
        url = build_parameterized_odata_url(graph, "/v1.0/organization", select_fields=("id", "displayName"), top=5)
        resp = self._http("GET", url, profile=profile, resource=graph)
        if resp.status >= 400:
            st, reason = _classify_http_degradation(resp)
            return {"status": st, "collectedAtUtc": _now_utc(), "gapCount": 0, "degradedReason": reason, "summaryCounters": {}}
        orgs = (resp.json() or {}).get("value") or []
        return {
            "status": "ok",
            "collectedAtUtc": _now_utc(),
            "gapCount": 0,
            "degradedReason": None,
            "summaryCounters": {"tenants": len(orgs)},
        }

    def search(
        self,
        profile: Mapping[str, Any],
        query: str,
        entity_types: Sequence[str] = (),
        timeout_s: float = PLANE_TIMEOUT_S,
    ) -> list[dict[str, Any]]:
        c_prof = self._cloud(profile)
        graph = str(c_prof["graphEndpoint"]).rstrip("/")
        results: list[dict[str, Any]] = []
        want_users = not entity_types or "user" in entity_types
        want_groups = not entity_types or "group" in entity_types
        if want_users:
            url = build_parameterized_odata_url(
                graph,
                "/v1.0/users",
                search_term=query,
                select_fields=("id", "displayName", "userPrincipalName"),
                top=MAX_ODATA_TOP,
            )
            resp = self._http("GET", url, profile=profile, resource=graph, timeout_s=timeout_s)
            if resp.status < 400:
                for u in ((resp.json() or {}).get("value") or [])[:MAX_ODATA_TOP]:
                    uid = str(u.get("id") or "")
                    if UUID_RE.fullmatch(uid):
                        results.append(
                            {
                                "entityType": "user",
                                "plane": self.plane_id,
                                "opaqueRef": f"user:{uid.lower()}",
                                "displayLabel": str(u.get("displayName") or u.get("userPrincipalName") or uid),
                            }
                        )
        if want_groups:
            url = build_parameterized_odata_url(
                graph,
                "/v1.0/groups",
                search_term=query,
                select_fields=("id", "displayName"),
                top=MAX_ODATA_TOP,
            )
            resp = self._http("GET", url, profile=profile, resource=graph, timeout_s=timeout_s)
            if resp.status < 400:
                for g in ((resp.json() or {}).get("value") or [])[:MAX_ODATA_TOP]:
                    gid = str(g.get("id") or "")
                    if UUID_RE.fullmatch(gid):
                        results.append(
                            {
                                "entityType": "group",
                                "plane": self.plane_id,
                                "opaqueRef": f"group:{gid.lower()}",
                                "displayLabel": str(g.get("displayName") or gid),
                            }
                        )
        return results[:MAX_ODATA_TOP]

    def get_entity_360(self, profile: Mapping[str, Any], entity_ref: Mapping[str, Any]) -> dict[str, Any]:
        c_prof = self._cloud(profile)
        graph = str(c_prof["graphEndpoint"]).rstrip("/")
        etype = str(entity_ref.get("entityType") or "")
        raw_id = str(entity_ref.get("opaqueRef") or "").split(":", 1)[-1]
        if etype not in ("user", "group") or not UUID_RE.fullmatch(raw_id):
            return {"status": "ok", "collectedAtUtc": _now_utc(), "summary": {"matched": False}, "reason": None}
        endpoint = f"{graph}/v1.0/{'users' if etype == 'user' else 'groups'}/{raw_id.lower()}"
        resp = self._http("GET", endpoint, profile=profile, resource=graph)
        if resp.status >= 400:
            st, reason = _classify_http_degradation(resp)
            if st == "degraded":
                st = "missing-scope" if resp.status in (401, 403) else "timeout"
            return {"status": st, "collectedAtUtc": _now_utc(), "summary": {}, "reason": reason}
        doc = resp.json() or {}
        return {
            "status": "ok",
            "collectedAtUtc": _now_utc(),
            "summary": {k: v for k, v in list(doc.items())[:12]},
            "reason": None,
        }

    def preview_action(
        self,
        profile: Mapping[str, Any],
        action_id: str,
        target: Mapping[str, Any],
        params: Mapping[str, Any],
    ) -> dict[str, Any]:
        c_prof = self._cloud(profile)
        graph = str(c_prof["graphEndpoint"]).rstrip("/")
        norm_params = validate_action_params(action_id, params)

        if action_id == "entra.user.revoke-sessions":
            user_id = validate_uuid(norm_params.get("userId") or str(target.get("opaqueRef", "")).split(":", 1)[-1], field="userId")
            resp = self._http(
                "GET",
                f"{graph}/v1.0/users/{user_id}?$select=id,displayName,signInSessionsValidFromDateTime,userType",
                profile=profile,
                resource=graph,
            )
            if resp.status >= 400:
                raise AdapterError(f"Failed to read Entra user (HTTP {resp.status})")
            user_doc = resp.json() or {}
            etag = resp.headers.get("etag") or user_doc.get("@odata.etag")
            operator_oid = str(profile.get("operatorOid") or target.get("operatorOid") or "").strip().lower()
            if not operator_oid and self.token_broker is not None:
                tok = self.token_broker.get_token(profile, graph)
                if is_jwt_token(tok):
                    claims = validate_token_for_profile(tok, profile, c_prof, graph)
                    operator_oid = str(claims.get("oid") or "").strip().lower()
            is_self = bool(operator_oid and operator_oid == user_id)
            is_break_glass = bool(
                user_doc.get("isBreakGlass")
                or "break-glass" in str(user_doc.get("displayName") or "").lower()
                or "breakglass" in str(user_doc.get("displayName") or "").lower()
            )
            preconditions = [
                {
                    "name": "selfLockoutGuard",
                    "status": "fail" if is_self else ("pass" if operator_oid else "unknown"),
                    "blocking": True,
                    "detail": "Operator cannot revoke their own sessions." if is_self else ("Operator OID differs from target." if operator_oid else "Operator OID unavailable."),
                },
                {
                    "name": "breakGlassExclusion",
                    "status": "fail" if is_break_glass else "pass",
                    "blocking": True,
                    "detail": "Break-glass accounts are excluded from session revocation." if is_break_glass else "Target is not a break-glass account.",
                },
            ]
            before = {
                "userId": user_id,
                "signInSessionsValidFromDateTime": user_doc.get("signInSessionsValidFromDateTime"),
                "tokenWindowDisclosure": "Access tokens remain valid for ~1 hour unless CAE (cp1) applies.",
            }
            return {"beforeState": before, "preconditions": preconditions, "etag": etag}

        if action_id == "entra.group.member-change":
            group_id = norm_params["groupId"]
            user_id = norm_params["userId"]
            resp = self._http(
                "GET",
                f"{graph}/v1.0/groups/{group_id}?$select=id,displayName,isAssignableToRole,groupTypes,onPremisesSyncEnabled,assignedLicenses",
                profile=profile,
                resource=graph,
            )
            if resp.status >= 400:
                raise AdapterError(f"Failed to read Entra group (HTTP {resp.status})")
            g_doc = resp.json() or {}
            etag = resp.headers.get("etag") or g_doc.get("@odata.etag")

            raw_role_assignable = g_doc.get("isAssignableToRole")
            role_status = (
                "unknown"
                if "isAssignableToRole" not in g_doc or raw_role_assignable is None
                else ("fail" if raw_role_assignable is True else "pass")
            )

            raw_group_types = g_doc.get("groupTypes")
            if not isinstance(raw_group_types, list):
                dynamic_status = "unknown"
            elif "DynamicMembership" in raw_group_types:
                dynamic_status = "fail"
            else:
                dynamic_status = "pass"

            if "onPremisesSyncEnabled" not in g_doc:
                on_prem_status = "unknown"
            elif g_doc.get("onPremisesSyncEnabled") is True:
                on_prem_status = "fail"
            else:
                on_prem_status = "pass"

            ca_bound = g_doc.get("boundToConditionalAccess")
            pim_bound = g_doc.get("boundToPim")
            rbac_bound = g_doc.get("boundToRbac")
            assigned_licenses = g_doc.get("assignedLicenses")
            if ca_bound is True or pim_bound is True or rbac_bound is True or bool(assigned_licenses):
                binding_status = "fail"
            elif (
                "assignedLicenses" not in g_doc
                or not isinstance(assigned_licenses, list)
                or ca_bound is None
                or pim_bound is None
                or rbac_bound is None
            ):
                binding_status = "unknown"
            else:
                binding_status = "pass"

            mem_url = build_parameterized_odata_url(
                graph,
                f"/v1.0/groups/{group_id}/members",
                filter_expr=f"id eq '{user_id}'",
                select_fields=("id",),
                top=1,
            )
            mem_resp = self._http("GET", mem_url, profile=profile, resource=graph)
            member_ids = {str(m.get("id") or "").lower() for m in ((mem_resp.json() or {}).get("value") or [])} if mem_resp.status < 400 else set()
            preconditions = [
                {
                    "name": "roleAssignableBlock",
                    "status": role_status,
                    "blocking": True,
                    "detail": "Role-assignable groups are blocked." if role_status == "fail" else ("Group is not role-assignable." if role_status == "pass" else "isAssignableToRole verification unavailable."),
                },
                {
                    "name": "dynamicGroupBlock",
                    "status": dynamic_status,
                    "blocking": True,
                    "detail": "Dynamic membership groups cannot be manually mutated." if dynamic_status == "fail" else ("Assigned membership group." if dynamic_status == "pass" else "groupTypes verification unavailable."),
                },
                {
                    "name": "onPremisesSyncBlock",
                    "status": on_prem_status,
                    "blocking": True,
                    "detail": "On-prem AD synced groups must be modified on-premises." if on_prem_status == "fail" else ("Cloud-only group." if on_prem_status == "pass" else "onPremisesSyncEnabled verification unavailable."),
                },
                {
                    "name": "sensitiveBindingBlock",
                    "status": binding_status,
                    "blocking": True,
                    "detail": "Groups bound to CA/PIM/RBAC/licensing are blocked." if binding_status == "fail" else ("No CA/PIM/RBAC/licensing bindings detected." if binding_status == "pass" else "CA/PIM/RBAC/licensing binding verification unavailable."),
                },
            ]
            before = {
                "groupId": group_id,
                "userId": user_id,
                "isMember": user_id in member_ids,
            }
            return {"beforeState": before, "preconditions": preconditions, "etag": etag}

        raise ExcludedActionError(action_id, f"Unsupported action {action_id} on entra adapter")

    def execute_local_l2(
        self,
        profile: Mapping[str, Any],
        verified_plan: Mapping[str, Any],
        *,
        if_match: str | None = None,
    ) -> dict[str, Any]:
        c_prof = self._cloud(profile)
        graph = str(c_prof["graphEndpoint"]).rstrip("/")
        action_id = str(verified_plan["actionId"])
        params = validate_action_params(action_id, verified_plan["params"])
        target = verified_plan["targetRef"]
        extra_hdrs = {"If-Match": if_match} if if_match else None

        if action_id == "entra.user.revoke-sessions":
            user_id = validate_uuid(params.get("userId") or str(target.get("opaqueRef", "")).split(":", 1)[-1], field="userId")
            resp = self._http(
                "POST",
                f"{graph}/v1.0/users/{user_id}/revokeSignInSessions",
                profile=profile,
                resource=graph,
                scopes=("User.RevokeSessions.All",),
                json_body={},
                extra_headers=extra_hdrs,
            )
            if resp.status in (409, 412):
                raise ConflictDriftError(f"ETag conflict on user {user_id}")
            if resp.status >= 400:
                return {"afterSummary": None, "verifyStatus": "failed"}
            get_resp = self._http(
                "GET",
                f"{graph}/v1.0/users/{user_id}?$select=id,signInSessionsValidFromDateTime",
                profile=profile,
                resource=graph,
            )
            if get_resp.status >= 400:
                return {"afterSummary": None, "verifyStatus": "unknown"}
            after_ts = (get_resp.json() or {}).get("signInSessionsValidFromDateTime")
            prev_ts = (verified_plan.get("beforeState") or {}).get("signInSessionsValidFromDateTime")
            v_status = "verified" if after_ts and after_ts != prev_ts else "mismatch"
            return {"afterSummary": {"userId": user_id, "signInSessionsValidFromDateTime": after_ts}, "verifyStatus": v_status}

        if action_id == "entra.group.member-change":
            group_id = params["groupId"]
            user_id = params["userId"]
            verb = params["verb"]
            if verb == "add":
                resp = self._http(
                    "POST",
                    f"{graph}/v1.0/groups/{group_id}/members/$ref",
                    profile=profile,
                    resource=graph,
                    scopes=("GroupMember.ReadWrite.All",),
                    json_body={"@odata.id": f"{graph}/v1.0/directoryObjects/{user_id}"},
                    extra_headers=extra_hdrs,
                )
            else:
                resp = self._http(
                    "DELETE",
                    f"{graph}/v1.0/groups/{group_id}/members/{user_id}/$ref",
                    profile=profile,
                    resource=graph,
                    scopes=("GroupMember.ReadWrite.All",),
                    extra_headers=extra_hdrs,
                )
            if resp.status in (409, 412):
                raise ConflictDriftError(f"ETag conflict on group {group_id}")
            if resp.status >= 400:
                return {"afterSummary": None, "verifyStatus": "failed"}
            mem_url = build_parameterized_odata_url(
                graph,
                f"/v1.0/groups/{group_id}/members",
                filter_expr=f"id eq '{user_id}'",
                select_fields=("id",),
                top=1,
            )
            mem_resp = self._http("GET", mem_url, profile=profile, resource=graph)
            if mem_resp.status >= 400:
                return {"afterSummary": None, "verifyStatus": "unknown"}
            member_ids = {str(m.get("id") or "").lower() for m in ((mem_resp.json() or {}).get("value") or [])}
            expected_present = verb == "add"
            actual_present = user_id in member_ids
            v_status = "verified" if actual_present is expected_present else "mismatch"
            return {"afterSummary": {"groupId": group_id, "userId": user_id, "isMember": actual_present}, "verifyStatus": v_status}

        raise ExcludedActionError(action_id, f"Unsupported action {action_id}")


class IntunePlaneAdapter(_BasePlaneAdapter):
    plane_key = "intune"

    def posture(self, profile: Mapping[str, Any]) -> dict[str, Any]:
        c_prof = self._cloud(profile)
        graph = str(c_prof["graphEndpoint"]).rstrip("/")
        url = build_parameterized_odata_url(graph, "/v1.0/deviceManagement/managedDevices", select_fields=("id", "complianceState"), top=MAX_ODATA_TOP)
        resp = self._http("GET", url, profile=profile, resource=graph)
        if resp.status >= 400:
            st, reason = _classify_http_degradation(resp)
            return {"status": st, "collectedAtUtc": _now_utc(), "gapCount": 0, "degradedReason": reason, "summaryCounters": {}}
        devs = (resp.json() or {}).get("value") or []
        non_compliant = sum(1 for d in devs if str(d.get("complianceState") or "").lower() == "noncompliant")
        return {
            "status": "ok",
            "collectedAtUtc": _now_utc(),
            "gapCount": non_compliant,
            "degradedReason": None,
            "summaryCounters": {"managedDevices": len(devs), "nonCompliant": non_compliant},
        }

    def search(
        self,
        profile: Mapping[str, Any],
        query: str,
        entity_types: Sequence[str] = (),
        timeout_s: float = PLANE_TIMEOUT_S,
    ) -> list[dict[str, Any]]:
        if entity_types and "device" not in entity_types:
            return []
        c_prof = self._cloud(profile)
        graph = str(c_prof["graphEndpoint"]).rstrip("/")
        url = build_parameterized_odata_url(
            graph,
            "/v1.0/deviceManagement/managedDevices",
            search_term=query,
            select_fields=("id", "deviceName"),
            top=MAX_ODATA_TOP,
        )
        resp = self._http("GET", url, profile=profile, resource=graph, timeout_s=timeout_s)
        if resp.status >= 400:
            return []
        out: list[dict[str, Any]] = []
        for d in ((resp.json() or {}).get("value") or [])[:MAX_ODATA_TOP]:
            did = str(d.get("id") or "")
            if UUID_RE.fullmatch(did):
                out.append(
                    {
                        "entityType": "device",
                        "plane": self.plane_id,
                        "opaqueRef": f"device:{did.lower()}",
                        "displayLabel": str(d.get("deviceName") or did),
                    }
                )
        return out

    def get_entity_360(self, profile: Mapping[str, Any], entity_ref: Mapping[str, Any]) -> dict[str, Any]:
        c_prof = self._cloud(profile)
        graph = str(c_prof["graphEndpoint"]).rstrip("/")
        raw_id = str(entity_ref.get("opaqueRef") or "").split(":", 1)[-1]
        if str(entity_ref.get("entityType") or "") != "device" or not UUID_RE.fullmatch(raw_id):
            return {"status": "ok", "collectedAtUtc": _now_utc(), "summary": {"matched": False}, "reason": None}
        resp = self._http("GET", f"{graph}/v1.0/deviceManagement/managedDevices/{raw_id.lower()}", profile=profile, resource=graph)
        if resp.status >= 400:
            st, reason = _classify_http_degradation(resp)
            if st == "degraded":
                st = "missing-scope" if resp.status in (401, 403) else "timeout"
            return {"status": st, "collectedAtUtc": _now_utc(), "summary": {}, "reason": reason}
        doc = resp.json() or {}
        return {
            "status": "ok",
            "collectedAtUtc": _now_utc(),
            "summary": {
                "deviceName": doc.get("deviceName"),
                "complianceState": doc.get("complianceState"),
                "lastSyncDateTime": doc.get("lastSyncDateTime"),
            },
            "reason": None,
        }

    def preview_action(
        self,
        profile: Mapping[str, Any],
        action_id: str,
        target: Mapping[str, Any],
        params: Mapping[str, Any],
    ) -> dict[str, Any]:
        if action_id != "intune.device.sync":
            raise ExcludedActionError(action_id, f"Unsupported action {action_id} on intune adapter")
        norm = validate_action_params(action_id, params)
        c_prof = self._cloud(profile)
        graph = str(c_prof["graphEndpoint"]).rstrip("/")
        device_id = validate_uuid(norm.get("deviceId") or str(target.get("opaqueRef", "")).split(":", 1)[-1], field="deviceId")
        resp = self._http("GET", f"{graph}/v1.0/deviceManagement/managedDevices/{device_id}", profile=profile, resource=graph)
        if resp.status >= 400:
            raise AdapterError(f"Failed to read Intune managedDevice (HTTP {resp.status})")
        doc = resp.json() or {}
        etag = resp.headers.get("etag") or doc.get("@odata.etag")
        preconditions = [
            {
                "name": "managedDeviceExists",
                "status": "pass",
                "blocking": True,
                "detail": "Managed device UUID verified; ephemeral step-up token required at execution.",
            }
        ]
        before = {
            "deviceId": device_id,
            "lastSyncDateTime": doc.get("lastSyncDateTime"),
            "stepUpControl": "DeviceManagementManagedDevices.PrivilegedOperations.All ephemeral step-up token discarded post-POST.",
        }
        return {"beforeState": before, "preconditions": preconditions, "etag": etag}

    def execute_local_l2(
        self,
        profile: Mapping[str, Any],
        verified_plan: Mapping[str, Any],
        *,
        if_match: str | None = None,
    ) -> dict[str, Any]:
        action_id = str(verified_plan["actionId"])
        if action_id != "intune.device.sync":
            raise ExcludedActionError(action_id, f"Action {action_id!r} excluded on intune adapter")
        if self.token_broker is None:
            raise AuthError("TokenBroker required for intune.device.sync step-up")
        c_prof = self._cloud(profile)
        graph = str(c_prof["graphEndpoint"]).rstrip("/")
        params = validate_action_params(action_id, verified_plan["params"])
        target = verified_plan["targetRef"]
        device_id = validate_uuid(params.get("deviceId") or str(target.get("opaqueRef", "")).split(":", 1)[-1], field="deviceId")
        sync_url = f"{graph}/v1.0/deviceManagement/managedDevices/{device_id}/syncDevice"

        def _invoke_with_step_up(step_up_token: str) -> HttpResponse:
            hdrs = {"Authorization": f"Bearer {step_up_token}"}
            if if_match:
                hdrs["If-Match"] = if_match
            return request_with_backoff(
                self.transport,
                "POST",
                sync_url,
                headers=hdrs,
                json_body={},
                timeout_s=PLANE_TIMEOUT_S,
                sleep_fn=self.sleep_fn,
                cloud_profile=c_prof,
            )

        expected_tid = str(profile.get("tenantId") or "").strip()
        if not expected_tid and hasattr(self.token_broker, "get_cli_context"):
            cli_ctx = self.token_broker.get_cli_context(profile)
            expected_tid = str((cli_ctx.get("az") or {}).get("tid") or "").strip()
        if not expected_tid:
            base_tok = self.token_broker.get_token(profile, graph)
            if is_jwt_token(base_tok):
                claims = validate_token_for_profile(base_tok, profile, c_prof, graph)
                expected_tid = str(claims.get("tid") or "").strip()

        resp = ephemeral_intune_step_up(
            self.token_broker,
            profile,
            _invoke_with_step_up,
            cloud_profile=c_prof,
            expected_tid=expected_tid or None,
            contracts_dir=self.contracts_dir,
        )
        if resp.status in (409, 412):
            raise ConflictDriftError(f"ETag conflict on device {device_id}")
        if resp.status >= 400:
            return {"afterSummary": None, "verifyStatus": "failed"}

        get_resp = self._http("GET", f"{graph}/v1.0/deviceManagement/managedDevices/{device_id}", profile=profile, resource=graph)
        if get_resp.status >= 400:
            return {"afterSummary": None, "verifyStatus": "unknown"}
        doc = get_resp.json() or {}
        after_sync = doc.get("lastSyncDateTime")
        prev_sync = (verified_plan.get("beforeState") or {}).get("lastSyncDateTime")
        if after_sync and after_sync != prev_sync:
            v_status = "verified"
        elif resp.status in (200, 202, 204):
            v_status = "pending"
        else:
            v_status = "unknown"
        return {"afterSummary": {"deviceId": device_id, "lastSyncDateTime": after_sync}, "verifyStatus": v_status}


class M365PlaneAdapter(_BasePlaneAdapter):
    plane_key = "m365"

    def posture(self, profile: Mapping[str, Any]) -> dict[str, Any]:
        c_prof = self._cloud(profile)
        graph = str(c_prof["graphEndpoint"]).rstrip("/")
        url = build_parameterized_odata_url(graph, "/v1.0/subscribedSkus", select_fields=("skuId", "skuPartNumber", "prepaidUnits", "consumedUnits"), top=MAX_ODATA_TOP)
        resp = self._http("GET", url, profile=profile, resource=graph)
        if resp.status >= 400:
            st, reason = _classify_http_degradation(resp)
            return {"status": st, "collectedAtUtc": _now_utc(), "gapCount": 0, "degradedReason": reason, "summaryCounters": {}}
        skus = (resp.json() or {}).get("value") or []
        return {
            "status": "ok",
            "collectedAtUtc": _now_utc(),
            "gapCount": 0,
            "degradedReason": None,
            "summaryCounters": {"subscribedSkus": len(skus)},
        }

    def search(
        self,
        profile: Mapping[str, Any],
        query: str,
        entity_types: Sequence[str] = (),
        timeout_s: float = PLANE_TIMEOUT_S,
    ) -> list[dict[str, Any]]:
        if entity_types and "user" not in entity_types:
            return []
        c_prof = self._cloud(profile)
        graph = str(c_prof["graphEndpoint"]).rstrip("/")
        url = build_parameterized_odata_url(
            graph,
            "/v1.0/users",
            search_term=query,
            select_fields=("id", "displayName", "usageLocation"),
            top=MAX_ODATA_TOP,
        )
        resp = self._http("GET", url, profile=profile, resource=graph, timeout_s=timeout_s)
        if resp.status >= 400:
            return []
        out: list[dict[str, Any]] = []
        for u in ((resp.json() or {}).get("value") or [])[:MAX_ODATA_TOP]:
            uid = str(u.get("id") or "")
            if UUID_RE.fullmatch(uid):
                out.append(
                    {
                        "entityType": "user",
                        "plane": self.plane_id,
                        "opaqueRef": f"user:{uid.lower()}",
                        "displayLabel": str(u.get("displayName") or uid),
                    }
                )
        return out

    def get_entity_360(self, profile: Mapping[str, Any], entity_ref: Mapping[str, Any]) -> dict[str, Any]:
        c_prof = self._cloud(profile)
        graph = str(c_prof["graphEndpoint"]).rstrip("/")
        raw_id = str(entity_ref.get("opaqueRef") or "").split(":", 1)[-1]
        if str(entity_ref.get("entityType") or "") != "user" or not UUID_RE.fullmatch(raw_id):
            return {"status": "ok", "collectedAtUtc": _now_utc(), "summary": {"matched": False}, "reason": None}
        resp = self._http("GET", f"{graph}/v1.0/users/{raw_id.lower()}?$select=id,usageLocation,assignedLicenses", profile=profile, resource=graph)
        if resp.status >= 400:
            st, reason = _classify_http_degradation(resp)
            if st == "degraded":
                st = "missing-scope" if resp.status in (401, 403) else "timeout"
            return {"status": st, "collectedAtUtc": _now_utc(), "summary": {}, "reason": reason}
        doc = resp.json() or {}
        return {
            "status": "ok",
            "collectedAtUtc": _now_utc(),
            "summary": {
                "usageLocation": doc.get("usageLocation"),
                "assignedLicenseCount": len(doc.get("assignedLicenses") or []),
            },
            "reason": None,
        }

    def preview_action(
        self,
        profile: Mapping[str, Any],
        action_id: str,
        target: Mapping[str, Any],
        params: Mapping[str, Any],
    ) -> dict[str, Any]:
        if action_id != "m365.user.license-change":
            raise ExcludedActionError(action_id, f"Unsupported action {action_id} on m365 adapter")
        self._verify_cli_parity_if_available(profile)
        norm = validate_action_params(action_id, params)
        user_id = norm["userId"]
        sku_id = norm["skuId"]
        verb = norm["verb"]
        is_add = verb in ("add", "assign")

        c_prof = self._cloud(profile)
        graph = str(c_prof["graphEndpoint"]).rstrip("/")
        u_resp = self._http("GET", f"{graph}/v1.0/users/{user_id}?$select=id,usageLocation,assignedLicenses", profile=profile, resource=graph)
        if u_resp.status >= 400:
            raise AdapterError(f"Failed to read M365 user licenses (HTTP {u_resp.status})")
        u_doc = u_resp.json() or {}
        etag = u_resp.headers.get("etag") or u_doc.get("@odata.etag")
        sku_resp = self._http("GET", f"{graph}/v1.0/subscribedSkus", profile=profile, resource=graph)
        if sku_resp.status >= 400:
            raise AdapterError(f"Failed to read tenant subscribedSkus (HTTP {sku_resp.status})")
        skus = (sku_resp.json() or {}).get("value") or []
        sku_entry = next((s for s in skus if str(s.get("skuId") or "").lower() == sku_id), None)

        preconditions: list[dict[str, Any]] = []
        usage_loc = str(u_doc.get("usageLocation") or "").strip()
        preconditions.append(
            {
                "name": "usageLocationSet",
                "status": "pass" if len(usage_loc) == 2 else "fail",
                "blocking": True,
                "detail": f"usageLocation={usage_loc!r} (2-letter ISO code required)." if usage_loc else "usageLocation is missing.",
            }
        )

        if sku_entry is None:
            preconditions.append(
                {
                    "name": "subscribedSkuPresent",
                    "status": "unknown",
                    "blocking": True,
                    "detail": f"SKU {sku_id} not found in subscribedSkus.",
                }
            )
            spare_seats = None
            sku_part = ""
        else:
            enabled_units = int((sku_entry.get("prepaidUnits") or {}).get("enabled") or 0)
            consumed_units = int(sku_entry.get("consumedUnits") or 0)
            spare_seats = enabled_units - consumed_units
            sku_part = str(sku_entry.get("skuPartNumber") or "").upper()
            if is_add:
                preconditions.append(
                    {
                        "name": "prepaidSpareSeat",
                        "status": "pass" if spare_seats >= 1 else "fail",
                        "blocking": True,
                        "detail": f"Prepaid reassignment only: enabled={enabled_units}, consumed={consumed_units}, spare={spare_seats}.",
                    }
                )
            else:
                is_sec_sku = sku_part in SECURITY_CRITICAL_SKU_PART_NUMBERS or bool(sku_entry.get("isSecurityCritical"))
                preconditions.append(
                    {
                        "name": "securitySkuRemovalBlock",
                        "status": "fail" if is_sec_sku else "pass",
                        "blocking": True,
                        "detail": f"Security-critical SKU {sku_part or sku_id} removal is blocked." if is_sec_sku else "SKU removal permitted.",
                    }
                )

        assigned_ids = sorted(str(item.get("skuId") or "").lower() for item in (u_doc.get("assignedLicenses") or []) if item.get("skuId"))
        before = {
            "userId": user_id,
            "usageLocation": usage_loc,
            "assignedSkuIds": assigned_ids,
            "spareSeats": spare_seats,
            "skuPartNumber": sku_part,
            "prepaidOnlyDisclosure": "Prepaid license seat reassignment only; never purchases new seats.",
        }
        return {"beforeState": before, "preconditions": preconditions, "etag": etag}

    def execute_local_l2(
        self,
        profile: Mapping[str, Any],
        verified_plan: Mapping[str, Any],
        *,
        if_match: str | None = None,
    ) -> dict[str, Any]:
        action_id = str(verified_plan["actionId"])
        if action_id != "m365.user.license-change":
            raise ExcludedActionError(action_id, f"Action {action_id!r} excluded on m365 adapter")
        self._verify_cli_parity_if_available(profile)
        params = validate_action_params(action_id, verified_plan["params"])
        user_id = params["userId"]
        sku_id = params["skuId"]
        is_add = params["verb"] in ("add", "assign")
        c_prof = self._cloud(profile)
        graph = str(c_prof["graphEndpoint"]).rstrip("/")
        body = {
            "addLicenses": [{"skuId": sku_id, "disabledPlans": []}] if is_add else [],
            "removeLicenses": [] if is_add else [sku_id],
        }
        extra_hdrs = {"If-Match": if_match} if if_match else None
        resp = self._http(
            "POST",
            f"{graph}/v1.0/users/{user_id}/assignLicense",
            profile=profile,
            resource=graph,
            scopes=("LicenseAssignment.ReadWrite.All",),
            json_body=body,
            extra_headers=extra_hdrs,
        )
        if resp.status in (409, 412):
            raise ConflictDriftError(f"ETag conflict on user {user_id}")
        if resp.status >= 400:
            return {"afterSummary": None, "verifyStatus": "failed"}

        get_resp = self._http("GET", f"{graph}/v1.0/users/{user_id}?$select=id,assignedLicenses", profile=profile, resource=graph)
        if get_resp.status >= 400:
            return {"afterSummary": None, "verifyStatus": "unknown"}
        after_skus = sorted(
            str(item.get("skuId") or "").lower()
            for item in ((get_resp.json() or {}).get("assignedLicenses") or [])
            if item.get("skuId")
        )
        has_sku = sku_id in after_skus
        v_status = "verified" if (has_sku is is_add) else "mismatch"
        return {"afterSummary": {"userId": user_id, "assignedSkuIds": after_skus}, "verifyStatus": v_status}


class PowerPlatformAdapter(_BasePlaneAdapter):
    plane_key = "power-platform"

    def posture(self, profile: Mapping[str, Any]) -> dict[str, Any]:
        c_prof = self._cloud(profile)
        bap = str(c_prof["bapEndpoint"]).rstrip("/")
        url = f"{bap}/providers/Microsoft.BusinessAppPlatform/scopes/admin/environments?api-version=2023-06-01"
        resp = self._http("GET", url, profile=profile, resource=bap)
        if resp.status >= 400:
            st, reason = _classify_http_degradation(resp)
            return {"status": st, "collectedAtUtc": _now_utc(), "gapCount": 0, "degradedReason": reason, "summaryCounters": {}}
        envs = (resp.json() or {}).get("value") or []
        return {
            "status": "ok",
            "collectedAtUtc": _now_utc(),
            "gapCount": 0,
            "degradedReason": None,
            "summaryCounters": {"environments": len(envs)},
        }

    def search(
        self,
        profile: Mapping[str, Any],
        query: str,
        entity_types: Sequence[str] = (),
        timeout_s: float = PLANE_TIMEOUT_S,
    ) -> list[dict[str, Any]]:
        if entity_types and "pac-environment" not in entity_types:
            return []
        c_prof = self._cloud(profile)
        bap = str(c_prof["bapEndpoint"]).rstrip("/")
        url = f"{bap}/providers/Microsoft.BusinessAppPlatform/scopes/admin/environments?api-version=2023-06-01&$top={MAX_ODATA_TOP}"
        resp = self._http("GET", url, profile=profile, resource=bap, timeout_s=timeout_s)
        if resp.status >= 400:
            return []
        q = query.strip().lower()
        out: list[dict[str, Any]] = []
        for env in ((resp.json() or {}).get("value") or [])[:MAX_ODATA_TOP]:
            eid = str(env.get("name") or env.get("id") or "").split("/")[-1]
            disp = str(((env.get("properties") or {}).get("displayName")) or eid)
            if q and q not in disp.lower() and q not in eid.lower():
                continue
            if UUID_RE.fullmatch(eid):
                out.append(
                    {
                        "entityType": "pac-environment",
                        "plane": self.plane_id,
                        "opaqueRef": f"pac-env:{eid.lower()}",
                        "displayLabel": disp,
                    }
                )
        return out

    def get_entity_360(self, profile: Mapping[str, Any], entity_ref: Mapping[str, Any]) -> dict[str, Any]:
        c_prof = self._cloud(profile)
        bap = str(c_prof["bapEndpoint"]).rstrip("/")
        raw_id = str(entity_ref.get("opaqueRef") or "").split(":", 1)[-1]
        if str(entity_ref.get("entityType") or "") != "pac-environment" or not UUID_RE.fullmatch(raw_id):
            return {"status": "ok", "collectedAtUtc": _now_utc(), "summary": {"matched": False}, "reason": None}
        url = f"{bap}/providers/Microsoft.BusinessAppPlatform/scopes/admin/environments/{raw_id.lower()}?api-version=2023-06-01"
        resp = self._http("GET", url, profile=profile, resource=bap)
        if resp.status >= 400:
            st, reason = _classify_http_degradation(resp)
            if st == "degraded":
                st = "missing-scope" if resp.status in (401, 403) else "timeout"
            return {"status": st, "collectedAtUtc": _now_utc(), "summary": {}, "reason": reason}
        props = (resp.json() or {}).get("properties") or {}
        states = props.get("states") or {}
        runtime_state = str(((states.get("runtime") or {}).get("id")) or props.get("runtimeState") or "Enabled")
        return {
            "status": "ok",
            "collectedAtUtc": _now_utc(),
            "summary": {"displayName": props.get("displayName"), "runtimeState": runtime_state},
            "reason": None,
        }

    def preview_action(
        self,
        profile: Mapping[str, Any],
        action_id: str,
        target: Mapping[str, Any],
        params: Mapping[str, Any],
    ) -> dict[str, Any]:
        if action_id != "pac.env.toggle-admin-mode":
            raise ExcludedActionError(action_id, f"Unsupported action {action_id} on power-platform adapter")
        self._verify_cli_parity_if_available(profile)
        norm = validate_action_params(action_id, params)
        env_id = norm["environmentId"]
        c_prof = self._cloud(profile)
        bap = str(c_prof["bapEndpoint"]).rstrip("/")
        url = f"{bap}/providers/Microsoft.BusinessAppPlatform/scopes/admin/environments/{env_id}?api-version=2023-06-01"
        resp = self._http("GET", url, profile=profile, resource=bap)
        if resp.status >= 400:
            raise AdapterError(f"Failed to read Power Platform environment (HTTP {resp.status})")
        doc = resp.json() or {}
        etag = resp.headers.get("etag") or doc.get("etag")
        props = doc.get("properties") or {}
        runtime_state = str((((props.get("states") or {}).get("runtime")) or {}).get("id") or props.get("runtimeState") or "Enabled")
        preconditions = [
            {
                "name": "pacCloudParity",
                "status": "pass",
                "blocking": True,
                "detail": f"Target pacCloud={c_prof['pacCloud']} validated for environment {env_id}.",
            }
        ]
        before = {"environmentId": env_id, "runtimeState": runtime_state, "pacCloud": c_prof["pacCloud"]}
        return {"beforeState": before, "preconditions": preconditions, "etag": etag}

    def execute_local_l2(
        self,
        profile: Mapping[str, Any],
        verified_plan: Mapping[str, Any],
        *,
        if_match: str | None = None,
    ) -> dict[str, Any]:
        action_id = str(verified_plan["actionId"])
        if action_id != "pac.env.toggle-admin-mode":
            raise ExcludedActionError(action_id, f"Action {action_id!r} excluded on power-platform adapter")
        self._verify_cli_parity_if_available(profile)
        params = validate_action_params(action_id, verified_plan["params"])
        env_id = params["environmentId"]
        state_val = params["state"]
        c_prof = self._cloud(profile)
        cli_env = self.profile_store.get_cli_env(str(profile["profileId"])) if self.profile_store else None
        proc = self.cli_runner(
            "pac",
            ["admin", "set-runtime-state", "--environment", env_id, "--runtime-state", state_val],
            dynamic_values=(env_id, state_val),
            cli_env=cli_env,
            timeout_s=PLANE_TIMEOUT_S,
        )
        if proc.returncode != 0:
            return {"afterSummary": None, "verifyStatus": "failed"}

        bap = str(c_prof["bapEndpoint"]).rstrip("/")
        get_resp = self._http(
            "GET",
            f"{bap}/providers/Microsoft.BusinessAppPlatform/scopes/admin/environments/{env_id}?api-version=2023-06-01",
            profile=profile,
            resource=bap,
        )
        if get_resp.status >= 400:
            return {"afterSummary": None, "verifyStatus": "unknown"}
        props = (get_resp.json() or {}).get("properties") or {}
        actual_state = str((((props.get("states") or {}).get("runtime")) or {}).get("id") or props.get("runtimeState") or "unknown")
        v_status = "verified" if actual_state.lower() == state_val.lower() else "mismatch"
        return {"afterSummary": {"environmentId": env_id, "runtimeState": actual_state}, "verifyStatus": v_status}


class WorkbenchAdapterFabric:
    """Hybrid 6-key PlaneAdapter fabric across azure, avd, entra, intune, m365, and power-platform."""

    def __init__(
        self,
        *,
        token_broker: TokenBroker | None = None,
        transport: PlaneHttpTransport | None = None,
        contracts_dir: Path | None = None,
        profile_store: Any = None,
        sleep_fn: Callable[[float], None] = time.sleep,
        cli_runner: Callable[..., subprocess.CompletedProcess[str]] = run_cli_argv,
        f1_builder: Callable[..., dict[str, Any]] | None = None,
        utcm_client: Any = None,
    ) -> None:
        self.token_broker = token_broker
        self.utcm_client = utcm_client
        common = {
            "token_broker": token_broker,
            "transport": transport,
            "contracts_dir": contracts_dir,
            "profile_store": profile_store,
            "sleep_fn": sleep_fn,
            "cli_runner": cli_runner,
            "f1_builder": f1_builder,
        }
        self.adapters: dict[str, _BasePlaneAdapter] = {
            "azure": AzurePlaneAdapter(**common),
            "avd": AvdPlaneAdapter(**common),
            "entra": EntraPlaneAdapter(**common),
            "intune": IntunePlaneAdapter(**common),
            "m365": M365PlaneAdapter(**common),
            "power-platform": PowerPlatformAdapter(**common),
        }
        assert tuple(self.adapters.keys()) == PLANE_KEYS

    def get_adapter_for_action(self, action_id: str) -> _BasePlaneAdapter:
        defn = get_action_definition(action_id)
        return self.adapters[defn.plane]

    def _tenant_hash(self, profile: Mapping[str, Any]) -> str:
        th = str(profile.get("tenantHash") or "").strip()
        if th:
            return th
        return default_tenant_hash(str(profile["profileId"]))

    def posture(self, profile: Mapping[str, Any], *, timeout_s: float = PLANE_TIMEOUT_S) -> dict[str, Any]:
        enabled = set(profile.get("enabledPlanes") or PLANE_KEYS)
        planes_out: dict[str, dict[str, Any]] = {}

        def _probe(plane: str) -> tuple[str, dict[str, Any]]:
            if plane not in enabled:
                return plane, {
                    "status": "disabled",
                    "collectedAtUtc": _now_utc(),
                    "gapCount": 0,
                    "degradedReason": "Plane disabled in tenant profile",
                    "summaryCounters": {},
                }
            try:
                return plane, self.adapters[plane].posture(profile)
            except AuthChallengeError as exc:
                return plane, {
                    "status": "missing-scope",
                    "collectedAtUtc": _now_utc(),
                    "gapCount": 0,
                    "degradedReason": exc.challenge_type,
                    "summaryCounters": {},
                }
            except TimeoutError:
                return plane, {
                    "status": "timeout",
                    "collectedAtUtc": _now_utc(),
                    "gapCount": 0,
                    "degradedReason": "Plane probe timed out",
                    "summaryCounters": {},
                }
            except Exception as exc:  # noqa: BLE001
                return plane, {
                    "status": "degraded",
                    "collectedAtUtc": _now_utc(),
                    "gapCount": 0,
                    "degradedReason": str(exc)[:256],
                    "summaryCounters": {},
                }

        with concurrent.futures.ThreadPoolExecutor(max_workers=len(PLANE_KEYS)) as pool:
            futures = {pool.submit(_probe, plane): plane for plane in PLANE_KEYS}
            for fut, plane in futures.items():
                try:
                    p_key, p_val = fut.result(timeout=timeout_s)
                    planes_out[p_key] = p_val
                except concurrent.futures.TimeoutError:
                    planes_out[plane] = {
                        "status": "timeout",
                        "collectedAtUtc": _now_utc(),
                        "gapCount": 0,
                        "degradedReason": f"Exceeded {timeout_s}s per-plane timeout",
                        "summaryCounters": {},
                    }

        return {
            "profileId": str(profile["profileId"]),
            "cloud": str(profile["cloud"]),
            "tenantHash": self._tenant_hash(profile),
            "collectedAtUtc": _now_utc(),
            "planes": {k: planes_out[k] for k in PLANE_KEYS},
        }

    def search_all(
        self,
        profile: Mapping[str, Any],
        query: str,
        *,
        entity_types: Sequence[str] = (),
        plane: str | None = None,
        top: int = MAX_ODATA_TOP,
        max_pages: int = MAX_PAGES,
        timeout_s: float = PLANE_TIMEOUT_S,
    ) -> dict[str, Any]:
        enabled = [p for p in PLANE_KEYS if p in (profile.get("enabledPlanes") or PLANE_KEYS)]
        if plane is not None and plane != "all":
            if plane not in PLANE_KEYS:
                raise AdapterError(f"Unsupported plane filter {plane!r}")
            enabled = [p for p in enabled if p == plane]
        clamped_top = max(1, min(int(top), MAX_ODATA_TOP))
        clamped_pages = max(1, min(int(max_pages), MAX_PAGES))
        items: list[dict[str, Any]] = []
        plane_status: dict[str, str] = {}

        def _search_plane(p_key: str) -> tuple[str, list[dict[str, Any]]]:
            return p_key, self.adapters[p_key].search(profile, query, entity_types, timeout_s)

        if not enabled:
            return {"items": [], "planeStatus": {}}

        with concurrent.futures.ThreadPoolExecutor(max_workers=max(1, len(enabled))) as pool:
            futures = {pool.submit(_search_plane, p): p for p in enabled}
            for fut, p_key in futures.items():
                try:
                    _, found = fut.result(timeout=timeout_s)
                    items.extend(found[:clamped_top])
                    plane_status[p_key] = "ok"
                except concurrent.futures.TimeoutError:
                    plane_status[p_key] = "timeout"
                except AuthChallengeError:
                    plane_status[p_key] = "missing-scope"
                except Exception:  # noqa: BLE001
                    plane_status[p_key] = "degraded"
        return {"items": items[: clamped_top * clamped_pages], "planeStatus": plane_status}

    def get_entity_360(
        self,
        profile: Mapping[str, Any],
        entity_ref: Mapping[str, Any],
        *,
        timeout_s: float = PLANE_TIMEOUT_S,
    ) -> dict[str, Any]:
        enabled = [p for p in PLANE_KEYS if p in (profile.get("enabledPlanes") or PLANE_KEYS)]
        sections: dict[str, dict[str, Any]] = {}

        def _read_sec(plane: str) -> tuple[str, dict[str, Any]]:
            return plane, self.adapters[plane].get_entity_360(profile, entity_ref)

        with concurrent.futures.ThreadPoolExecutor(max_workers=max(1, len(enabled))) as pool:
            futures = {pool.submit(_read_sec, p): p for p in enabled}
            for fut, plane in futures.items():
                try:
                    _, sec = fut.result(timeout=timeout_s)
                    sections[plane] = sec
                except concurrent.futures.TimeoutError:
                    sections[plane] = {
                        "status": "timeout",
                        "collectedAtUtc": _now_utc(),
                        "summary": {},
                        "reason": f"Exceeded {timeout_s}s per-plane timeout",
                    }
                except AuthChallengeError as exc:
                    sections[plane] = {
                        "status": "missing-scope",
                        "collectedAtUtc": _now_utc(),
                        "summary": {},
                        "reason": exc.challenge_type,
                    }
                except Exception as exc:  # noqa: BLE001
                    sections[plane] = {
                        "status": "missing-scope",
                        "collectedAtUtc": _now_utc(),
                        "summary": {},
                        "reason": str(exc)[:256],
                    }

        etype = str(entity_ref.get("entityType") or "")
        from .action_catalog import PHASE1_ACTIONS

        available = [
            aid
            for aid, defn in PHASE1_ACTIONS.items()
            if etype in defn.entity_types and defn.plane in enabled
        ][:7]

        return {
            "profileId": str(profile["profileId"]),
            "cloud": str(profile["cloud"]),
            "tenantHash": self._tenant_hash(profile),
            "collectedAtUtc": _now_utc(),
            "entityType": etype,
            "opaqueRef": str(entity_ref.get("opaqueRef") or ""),
            "planeSections": {p: sections[p] for p in enabled if p in sections},
            "availableActions": available,
        }

    def collect_utcm_drifts(self, profile: Mapping[str, Any], *, top: int = MAX_ODATA_TOP) -> dict[str, Any]:
        """Collect read-only Commercial Graph UTCM drifts (zero-HTTP unsupported-cloud on USGov)."""
        if self.utcm_client is not None:
            return self.utcm_client.collect_drifts(profile, token_broker=self.token_broker, top=top)
        from .utcm import UtcmDriftClient

        client = UtcmDriftClient()
        return client.collect_drifts(profile, token_broker=self.token_broker, top=top)
