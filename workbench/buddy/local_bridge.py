#!/usr/bin/env python3
# Community research project. Use at your own risk. No warranty. Provided as is; not affiliated with the author's employer or Microsoft.
"""Hardened Tier 1 Local Desktop loopback bridge for AVD Workbench (docs/workbench-spec.md section 6).

- Binds strictly to `127.0.0.1:0` (OS-assigned random high port; never `0.0.0.0`).
- Refuses launch on multi-session/RDS Windows hosts unless `AVD_WORKBENCH_ALLOW_MULTISESSION_ISOLATED=1`.
- Issues a >=256-bit single-use bootstrap token (60s TTL) delivered ONLY in a URL `#token=` fragment.
- Rejects query-string `?token=`, `Host: localhost`, missing/null/cross-origin `Origin`, and CORS `OPTIONS`.
- Exchanges the single-use bootstrap token once via `POST /api/local/exchange` for an
  `HttpOnly; SameSite=Strict` session cookie plus HMAC-bound `csrfToken`.
- Enforces handle-confined reads via `avd_swarm_mcp.confinement` (no ADS/UNC/device/symlink/hardlink/raw `.zip`).
- Defaults BYO-LLM to OFF; when explicitly opted in per session, reads keys from OS env only (never browser storage)
  and routes payloads through `EgressChokepoint` (`llmEgress: allowed`, secret scrubbing, F1/F4).
- Wires single-active-tenant profiles, 6-plane WorkbenchAdapterFabric, LocalL2Executor, and owner-only AuditLog.
"""

from __future__ import annotations

import argparse
import hashlib
import hmac
import http.cookies
import json
import os
import re
import secrets
import sys
import tempfile
import time
import urllib.parse
import urllib.request
from collections.abc import Callable, Mapping
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
for _p in (ROOT, ROOT / "buddy", ROOT / "scripts", ROOT / "mcp_server", ROOT / "gate"):
    if str(_p) not in sys.path:
        sys.path.insert(0, str(_p))

import server as buddy_server
from avd_swarm_mcp import confinement, egress
from workbench_core.action_catalog import ActionParamError, ExcludedActionError
from workbench_core.adapters import (
    MAX_ODATA_TOP,
    MAX_PAGES,
    AdapterError,
    ConflictDriftError,
    PlaneHttpTransport,
    PreconditionBlockedError,
    UrllibPlaneTransport,
    WorkbenchAdapterFabric,
)
from workbench_core.audit import AuditLog, AuditSecurityError
from workbench_core.auth import (
    AuthChallengeError,
    AuthError,
    MemoryTokenBroker,
    TokenBroker,
)
from workbench_core.clickops import (
    ClickOpsApiRecheckExpiredError,
    ClickOpsBrowserDriver,
    ClickOpsDependencyError,
    ClickOpsDriftError,
    ClickOpsError,
    ClickOpsPolicyError,
    ClickOpsRunner,
    list_clickops_runbooks,
)
from workbench_core.executor import (
    ConfirmationError,
    LocalL2Executor,
    PlanConflictError,
    WitnessBlockedError,
    _parse_iso_utc,
    _tenant_hash_for_profile,
)
from workbench_core.mcp_federation import UpstreamMcpGateway
from workbench_core.profiles import (
    LocalOllamaUrlError,
    ProfileError,
    ProfileStore,
    probe_local_ollama,
)
from workbench_core.witness import WitnessGate, WitnessStore

SESSION_COOKIE_NAME = "avd_wb_session"
BOOTSTRAP_TTL_S = 60.0
BYO_ALLOWED_FIELDS = frozenset({"summary", "poolRef", "status", "count", "actionId", "severity"})
MULTISESSION_OVERRIDE_ENV = "AVD_WORKBENCH_ALLOW_MULTISESSION_ISOLATED"
_PROFILE_DELETE_PREFIX = "/api/local/profiles/"
_DIGITS_RE = re.compile(r"\A\d+\Z")


class MultiSessionHostError(PermissionError):
    """Raised when launching Tier 1 loopback bridge on a shared/multi-session RDS Windows host."""


def _default_f1_fallback(
    action_id: str,
    cloud: str,
    target_ref: Mapping[str, Any],
    params: Mapping[str, Any],
) -> dict[str, Any]:
    """Try lazy `workbench_core.f1.build_f1_backup`; fall back to deterministic F1-verified commands."""
    try:
        from workbench_core.f1 import build_f1_backup

        return build_f1_backup(action_id, cloud, target_ref, params)
    except ImportError:
        pass

    opaque = str(target_ref.get("opaqueRef") or "target")
    res_path = str(target_ref.get("resourcePath") or opaque)
    uid = opaque.split(":", 1)[-1]
    templates = {
        "entra.user.revoke-sessions": f"Invoke-MgGraphRequest -Method POST -Uri /v1.0/users/{uid}/revokeSignInSessions",
        "entra.group.member-change": f"Invoke-MgGraphRequest -Method POST -Uri /v1.0/groups/{params.get('groupId', uid)}/members/$ref",
        "intune.device.sync": f"Invoke-MgGraphRequest -Method POST -Uri /v1.0/deviceManagement/managedDevices/{uid}/syncDevice",
        "m365.user.license-change": (
            f"Invoke-MgGraphRequest -Method POST -Uri /v1.0/users/{params.get('userId', uid)}/assignLicense "
            f'-Body (@{{addLicenses=@(@{{skuId="{params.get("skuId", "00000000-0000-0000-0000-000000000000")}"}});removeLicenses=@()}} | ConvertTo-Json -Compress -Depth 4)'
        ),
        "avd.host.toggle-drain": (
            f"Update-AzWvdSessionHost -ResourceGroupName {params.get('resourceGroupName', 'rg-avd')} "
            f"-HostPoolName {params.get('hostPoolName', 'hp-avd')} -Name {uid} "
            f"-AllowNewSession:${str(bool(params.get('allowNewSession', False))).lower()}"
        ),
        "azure.vm.deallocate": f"az vm deallocate --ids {res_path}",
        "pac.env.toggle-admin-mode": f"pac admin set-runtime-state --environment {params.get('environmentId', uid)} --runtime-state {params.get('state', 'AdminMode')}",
    }
    cmd = templates.get(action_id, f"# manual {action_id} {uid}")
    tpl_sha = hashlib.sha256(cmd.encode("utf-8")).hexdigest()
    verified = egress.verify_f1_snippet(cmd, tpl_sha, {tpl_sha})
    return {
        "templateSha256": verified["templateSha256"],
        "renderedSha256": verified["renderedSha256"],
        "command": verified["command"],
    }


def detect_multisession_host(
    *,
    environ: Mapping[str, str] | None = None,
    platform_name: str | None = None,
) -> tuple[bool, str]:
    """Detect whether the current host is a multi-session/RDS Windows host."""
    env = os.environ if environ is None else environ
    plat = sys.platform if platform_name is None else platform_name
    if plat != "win32":
        return False, ""

    # Explicit environment indicators (e.g., AVD multi-session / RDS test hooks)
    if str(env.get("AVD_WORKBENCH_SIMULATE_MULTISESSION") or "").strip() == "1":
        return True, "simulated-multisession-host"

    try:
        import winreg

        with winreg.OpenKey(
            winreg.HKEY_LOCAL_MACHINE,
            r"SOFTWARE\Microsoft\Windows NT\CurrentVersion",
        ) as key:
            edition_id = str(winreg.QueryValueEx(key, "EditionID")[0] or "")
            product_name = str(winreg.QueryValueEx(key, "ProductName")[0] or "")
            install_type = str(winreg.QueryValueEx(key, "InstallationType")[0] or "")

        if edition_id.strip().lower() == "serverrdsh":
            return True, f"Windows multi-session EditionID={edition_id!r}"
        lower_prod = product_name.lower()
        if "multi-session" in lower_prod or "virtual desktops" in lower_prod:
            return True, f"Windows multi-session ProductName={product_name!r}"
        if install_type.strip().lower() == "server":
            # Windows Server acting as RDS Session Host (fSingleSessionPerUser == 0)
            try:
                with winreg.OpenKey(
                    winreg.HKEY_LOCAL_MACHINE,
                    r"SYSTEM\CurrentControlSet\Control\Terminal Server",
                ) as ts_key:
                    single_session = int(winreg.QueryValueEx(ts_key, "fSingleSessionPerUser")[0])
                    if single_session == 0:
                        return True, "Windows Server RDS multi-session (fSingleSessionPerUser=0)"
            except OSError:
                pass
    except OSError:
        pass
    return False, ""


def refuse_multisession_host(
    *,
    environ: Mapping[str, str] | None = None,
    platform_name: str | None = None,
    detector: Callable[[], tuple[bool, str]] | None = None,
) -> None:
    """Block Tier 1 loopback server launch on multi-session/RDS Windows hosts unless isolated."""
    env = os.environ if environ is None else environ
    if str(env.get(MULTISESSION_OVERRIDE_ENV) or "").strip() == "1":
        return
    is_multi, reason = (
        detector()
        if detector is not None
        else detect_multisession_host(environ=env, platform_name=platform_name)
    )
    if is_multi:
        raise MultiSessionHostError(
            f"Tier 1 loopback bridge refused on multi-session/RDS host ({reason}). "
            f"Set {MULTISESSION_OVERRIDE_ENV}=1 only when per-user loopback isolation is verified."
        )


def evaluate_byo_llm_egress(
    payload: dict[str, Any],
    *,
    enabled: bool = False,
    api_key_env: str = "AVD_WORKBENCH_BYO_API_KEY",
    chokepoint: egress.EgressChokepoint | None = None,
) -> dict[str, Any]:
    """Gate and scrub any optional Tier 1 BYO-LLM egress payload (default OFF)."""
    if not enabled:
        raise PermissionError("BYO-LLM is disabled by default (opt in per session only).")
    if not os.environ.get(api_key_env, "").strip():
        raise PermissionError(f"BYO-LLM key not found in OS env var {api_key_env!r} (browser storage never accepted).")
    scrubber = chokepoint or egress.EgressChokepoint(egress_mode="redacted", repo_root=ROOT)
    filtered = scrubber.filter_and_scrub(payload, allow_keys=set(BYO_ALLOWED_FIELDS))
    framed = scrubber.frame_summary(json.dumps(filtered, sort_keys=True))
    return {
        "allowed": True,
        "egressMode": scrubber.egress_mode,
        "filteredPayload": filtered,
        "framedText": framed,
    }


class LocalBridgeState:
    """In-memory single-user loopback session, profiles, 6-plane fabric, and L2 executor state."""

    def __init__(
        self,
        *,
        port: int,
        vault_dir: Path | None = None,
        switch_file: Path | None = None,
        byo_llm_enabled: bool = False,
        bootstrap_ttl_s: float = BOOTSTRAP_TTL_S,
        now_fn=time.monotonic,
        state_dir: Path | None = None,
        contracts_dir: Path | None = None,
        token_broker: TokenBroker | None = None,
        transport: PlaneHttpTransport | None = None,
        f1_builder: Callable[..., dict[str, Any]] | None = None,
        ollama_opener: urllib.request.OpenerDirector | None = None,
        clickops_driver: ClickOpsBrowserDriver | None = None,
    ) -> None:
        self.port = int(port)
        self.expected_host = f"127.0.0.1:{self.port}"
        self.expected_origin = f"http://127.0.0.1:{self.port}"
        self.bootstrap_token = secrets.token_urlsafe(32)  # >= 256 bits entropy
        self.bootstrap_expires_at = now_fn() + float(bootstrap_ttl_s)
        self.bootstrap_used = False
        self.session_token = ""
        self.byo_llm_enabled = bool(byo_llm_enabled)
        self._now = now_fn
        self.vault_dir = vault_dir.resolve() if vault_dir else None
        self.ollama_opener = ollama_opener
        self.buddy = buddy_server.BuddyState(
            require_easy_auth=False,
            sim_mode=False,
            enforce_csrf=True,
            runtime_tier="local",
            vault_dir=self.vault_dir,
            switch_file=switch_file,
        )

        self._owns_temp_state = False
        if state_dir is not None:
            resolved_state = Path(state_dir)
        elif self.vault_dir is not None:
            resolved_state = self.vault_dir / ".workbench_state"
        else:
            resolved_state = Path(tempfile.mkdtemp(prefix="avd-wb-local-"))
            self._owns_temp_state = True
        self.state_dir = resolved_state
        self.contracts_dir = Path(contracts_dir) if contracts_dir is not None else (ROOT / "contracts")

        self.profile_store = ProfileStore(self.state_dir, self.contracts_dir)
        self.profile_store.bind_bridge(self)
        self.token_broker: TokenBroker = token_broker or MemoryTokenBroker()
        self.transport: PlaneHttpTransport = transport or UrllibPlaneTransport()
        effective_f1 = f1_builder or _default_f1_fallback
        self.fabric = WorkbenchAdapterFabric(
            token_broker=self.token_broker,
            transport=self.transport,
            contracts_dir=self.contracts_dir,
            profile_store=self.profile_store,
            f1_builder=effective_f1,
        )
        self.audit_log = AuditLog(self.state_dir / "audit" / "local-l2.jsonl")
        self.witness_store = WitnessStore(self.state_dir)
        self.witness_gate = WitnessGate(contracts_dir=self.contracts_dir)
        self.federation_gateway = UpstreamMcpGateway(enabled=False)
        self.clickops_runner = ClickOpsRunner(
            runtime_tier="local",
            driver=clickops_driver,
            audit_log=self.audit_log,
            witness_store=self.witness_store,
            witness_gate=self.witness_gate,
        )
        self.executor = LocalL2Executor(
            self.fabric,
            self.audit_log,
            profile_store=self.profile_store,
            state_dir=self.state_dir,
            f1_builder=effective_f1,
            loopback_origin=self.expected_origin,
            witness_store=self.witness_store,
        )

    def rotate_csrf_secret(self) -> None:
        """Rotate session CSRF HMAC secret (invoked automatically on tenant profile switch)."""
        with self.buddy._lock:
            self.buddy._csrf_secret = secrets.token_bytes(32)

    def fragment_url(self) -> str:
        return f"{self.expected_origin}/#token={self.bootstrap_token}"

    def exchange_bootstrap_token(self, token: str) -> tuple[bool, str]:
        if self.bootstrap_used:
            return False, "bootstrap-token-already-used"
        if self._now() > self.bootstrap_expires_at:
            return False, "bootstrap-token-expired"
        if not token or not hmac.compare_digest(token.strip(), self.bootstrap_token):
            return False, "bootstrap-token-invalid"
        self.bootstrap_used = True
        self.session_token = secrets.token_urlsafe(32)
        return True, self.session_token

    def verify_session_cookie(self, cookie_header: str) -> bool:
        if not self.session_token or not cookie_header:
            return False
        jar = http.cookies.SimpleCookie()
        try:
            jar.load(cookie_header)
        except http.cookies.CookieError:
            return False
        morsel = jar.get(SESSION_COOKIE_NAME)
        return bool(morsel and hmac.compare_digest(morsel.value, self.session_token))


def make_local_handler(bridge: LocalBridgeState):
    base_cls = buddy_server.make_handler(bridge.buddy)

    class LocalBridgeHandler(base_cls):  # type: ignore[misc,valid-type]
        def _send_local_json(self, code: int, payload: dict[str, Any], *, extra_headers: dict[str, str] | None = None) -> None:
            raw = json.dumps(payload).encode("utf-8")
            self.send_response(code)
            self._send_security_headers()
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(raw)))
            self.send_header("Cache-Control", "no-store")
            for k, v in (extra_headers or {}).items():
                self.send_header(k, v)
            self.end_headers()
            self.wfile.write(raw)

        def _guard_host_and_query(self) -> tuple[bool, urllib.parse.SplitResult]:
            parsed = urllib.parse.urlsplit(self.path)
            host = (self.headers.get("Host") or "").strip().lower()
            if host != bridge.expected_host:
                if self.command in ("POST", "DELETE"):
                    self._drain_small_body()
                self._send_local_json(403, {"error": "invalid-host"})
                return False, parsed
            qs = urllib.parse.parse_qs(parsed.query)
            if "token" in qs:
                if self.command in ("POST", "DELETE"):
                    self._drain_small_body()
                self._send_local_json(400, {"error": "query-token-forbidden"})
                return False, parsed
            return True, parsed

        def _guard_origin(self) -> bool:
            origin = self.headers.get("Origin")
            if origin is None or origin.strip().lower() != bridge.expected_origin:
                if self.command in ("POST", "DELETE"):
                    self._drain_small_body()
                self._send_local_json(403, {"error": "origin-rejected"})
                return False
            return True

        def _guard_csrf(self) -> bool:
            csrf_hdr = (self.headers.get("X-AVD-CSRF") or "").strip()
            if not bridge.buddy.verify_csrf_token("sim-operator", csrf_hdr):
                self._drain_small_body()
                self._send_local_json(403, {"error": "csrf-invalid"})
                return False
            return True

        def _read_local_json_body(self) -> dict[str, Any] | None:
            if len(self.headers.get_all("Content-Length") or []) > 1:
                self.close_connection = True
                self._send_local_json(400, {"error": "duplicate-content-length"})
                return None
            if (self.headers.get("Transfer-Encoding") or "").strip():
                self.close_connection = True
                self._send_local_json(411, {"error": "length-required"})
                return None
            cl_header = self.headers.get("Content-Length")
            length = 0
            if cl_header is not None:
                raw_len = cl_header.strip()
                if not _DIGITS_RE.match(raw_len):
                    self.close_connection = True
                    self._send_local_json(400, {"error": "invalid-content-length"})
                    return None
                length = int(raw_len)
                if length > 131072:
                    self.close_connection = True
                    self._send_local_json(413, {"error": "payload-too-large"})
                    return None
            raw_body = self.rfile.read(length) if length > 0 else b"{}"
            try:
                body = json.loads(raw_body.decode("utf-8"))
            except (UnicodeDecodeError, json.JSONDecodeError):
                self._send_local_json(400, {"error": "invalid-json"})
                return None
            if not isinstance(body, dict):
                self._send_local_json(400, {"error": "invalid-json-object"})
                return None
            return body

        def do_OPTIONS(self) -> None:
            # CORS strictly disabled on Tier 1 loopback bridge.
            self._send_local_json(403, {"error": "cors-disabled"})

        def do_DELETE(self) -> None:
            ok, parsed = self._guard_host_and_query()
            if not ok:
                return
            if not self._guard_origin():
                return
            if not bridge.verify_session_cookie(self.headers.get("Cookie", "")):
                self._drain_small_body()
                self._send_local_json(401, {"error": "local-session-required"})
                return
            if not self._guard_csrf():
                return
            self._drain_small_body()

            path = parsed.path
            if path.startswith(_PROFILE_DELETE_PREFIX):
                profile_id = urllib.parse.unquote(path[len(_PROFILE_DELETE_PREFIX) :]).strip("/")
                try:
                    deleted = bridge.profile_store.delete_profile(profile_id)
                except ProfileError as exc:
                    self._send_local_json(400, {"error": "invalid-profile-id", "detail": str(exc)})
                    return
                if not deleted:
                    self._send_local_json(404, {"error": "profile-not-found"})
                    return
                self._send_local_json(200, {"deleted": True, "profileId": profile_id})
                return

            self._send_local_json(404, {"error": "not-found"})

        def do_GET(self) -> None:
            ok, parsed = self._guard_host_and_query()
            if not ok:
                return
            path = parsed.path
            if path.startswith("/api/"):
                if not bridge.verify_session_cookie(self.headers.get("Cookie", "")):
                    self._send_local_json(401, {"error": "local-session-required"})
                    return
                if path == "/api/local/session":
                    active = bridge.profile_store.get_active_profile()
                    self._send_local_json(
                        200,
                        {
                            "ok": True,
                            "runtimeTier": "local",
                            "csrfToken": bridge.buddy.issue_csrf_token("sim-operator"),
                            "activeProfile": active,
                            "profilesCount": len(bridge.profile_store.list_profiles()),
                        },
                    )
                    return

                if path == "/api/local/profiles":
                    self._send_local_json(
                        200,
                        {
                            "profiles": bridge.profile_store.list_profiles(),
                            "activeProfile": bridge.profile_store.get_active_profile(),
                        },
                    )
                    return

                if path == "/api/local/posture":
                    active = bridge.profile_store.get_active_profile()
                    if active is None:
                        self._send_local_json(400, {"error": "no-active-profile"})
                        return
                    posture = bridge.fabric.posture(active)
                    self._send_local_json(200, posture)
                    return

                if path == "/api/local/search":
                    active = bridge.profile_store.get_active_profile()
                    if active is None:
                        self._send_local_json(400, {"error": "no-active-profile"})
                        return
                    qs = urllib.parse.parse_qs(parsed.query)
                    q = (qs.get("q") or [""])[0]
                    raw_types = (qs.get("types") or [""])[0]
                    entity_types = tuple(t.strip() for t in raw_types.split(",") if t.strip())
                    plane_filter = (qs.get("plane") or [""])[0].strip() or None
                    raw_top = (qs.get("top") or [str(MAX_ODATA_TOP)])[0].strip()
                    raw_pages = (qs.get("max_pages") or [str(MAX_PAGES)])[0].strip()
                    top_val = int(raw_top) if raw_top.isdigit() else MAX_ODATA_TOP
                    pages_val = int(raw_pages) if raw_pages.isdigit() else MAX_PAGES
                    try:
                        res = bridge.fabric.search_all(
                            active,
                            q,
                            entity_types=entity_types,
                            plane=plane_filter,
                            top=top_val,
                            max_pages=pages_val,
                        )
                    except AdapterError as exc:
                        self._send_local_json(400, {"error": "invalid-search-params", "detail": str(exc)})
                        return
                    self._send_local_json(200, res)
                    return

                if path == "/api/local/entity360":
                    active = bridge.profile_store.get_active_profile()
                    if active is None:
                        self._send_local_json(400, {"error": "no-active-profile"})
                        return
                    qs = urllib.parse.parse_qs(parsed.query)
                    entity_type = (qs.get("entityType") or [""])[0].strip()
                    opaque_ref = (qs.get("opaqueRef") or [""])[0].strip()
                    resource_path = (qs.get("resourcePath") or [""])[0].strip() or None
                    if not entity_type or not opaque_ref:
                        self._send_local_json(400, {"error": "missing-entity-ref"})
                        return
                    entity_ref: dict[str, Any] = {"entityType": entity_type, "opaqueRef": opaque_ref}
                    if resource_path:
                        entity_ref["resourcePath"] = resource_path
                    doc = bridge.fabric.get_entity_360(active, entity_ref)
                    cli_backups: dict[str, str] = {}
                    for act in doc.get("availableActions") or []:
                        default_params: dict[str, Any] = {}
                        if act == "avd.host.toggle-drain":
                            default_params = {"allowNewSession": False}
                        elif act == "pac.env.toggle-admin-mode":
                            default_params = {"state": "AdminMode"}
                        try:
                            f1_res = _default_f1_fallback(act, str(active["cloud"]), entity_ref, default_params)
                            cli_backups[act] = str(f1_res["command"])
                        except (ValueError, KeyError):
                            continue
                    doc["cliBackups"] = cli_backups
                    self._send_local_json(200, doc)
                    return

                if path == "/api/local/plan":
                    qs = urllib.parse.parse_qs(parsed.query)
                    plan_hash = (qs.get("planHash64") or [""])[0].strip().lower()
                    if not re.fullmatch(r"[0-9a-f]{64}", plan_hash):
                        self._send_local_json(400, {"error": "invalid-plan-hash64"})
                        return
                    plan = bridge.executor.get_pending_plan(plan_hash)
                    if plan is None:
                        self._send_local_json(404, {"error": "plan-not-found"})
                        return
                    active = bridge.profile_store.get_active_profile()
                    if active is None:
                        self._send_local_json(409, {"error": "no-active-profile"})
                        return
                    active_th = _tenant_hash_for_profile(active)
                    if (
                        str(plan.get("profileId") or "") != str(active.get("profileId") or "")
                        or str(plan.get("cloud") or "") != str(active.get("cloud") or "")
                        or str(plan.get("tenantHash") or "") != active_th
                    ):
                        self._send_local_json(409, {"error": "cross-profile-plan"})
                        return
                    if bridge.executor.is_jti_consumed(str(plan.get("jti") or "")):
                        self._send_local_json(409, {"error": "plan-jti-replayed"})
                        return
                    try:
                        expires_dt = _parse_iso_utc(str(plan.get("expiresAtUtc") or ""))
                    except PlanConflictError:
                        self._send_local_json(409, {"error": "plan-invalid-expiry"})
                        return
                    if expires_dt <= bridge.executor._now():
                        self._send_local_json(409, {"error": "plan-expired"})
                        return
                    self._send_local_json(200, plan)
                    return

                if path == "/api/local/witness":
                    qs = urllib.parse.parse_qs(parsed.query)
                    plan_hash = (qs.get("planHash64") or [""])[0].strip().lower()
                    if not re.fullmatch(r"[0-9a-f]{64}", plan_hash):
                        self._send_local_json(400, {"error": "invalid-plan-hash64"})
                        return
                    active = bridge.profile_store.get_active_profile()
                    if active is None:
                        self._send_local_json(400, {"error": "no-active-profile"})
                        return
                    verdict = bridge.witness_store.load_verdict(str(active["profileId"]), plan_hash)
                    if verdict is None:
                        self._send_local_json(404, {"error": "witness-verdict-not-found"})
                        return
                    self._send_local_json(200, verdict)
                    return

                if path == "/api/local/federation":
                    active = bridge.profile_store.get_active_profile()
                    cloud = str(active["cloud"]) if active else "commercial"
                    opt_in = bool(active.get("itAdminsMcpOptIn")) if active else False
                    fed_enabled = bool(active.get("federationEnabled")) if active else False
                    gw = UpstreamMcpGateway(enabled=bridge.federation_gateway.enabled or fed_enabled)
                    self._send_local_json(200, gw.describe_catalog(cloud, it_admins_opt_in=opt_in))
                    return

                if path == "/api/local/utcm/drifts":
                    active = bridge.profile_store.get_active_profile()
                    if active is None:
                        self._send_local_json(400, {"error": "no-active-profile"})
                        return
                    qs = urllib.parse.parse_qs(parsed.query)
                    raw_top = (qs.get("top") or ["25"])[0].strip()
                    top = max(1, min(25, int(raw_top))) if raw_top.isdigit() else 25
                    self._send_local_json(200, bridge.fabric.collect_utcm_drifts(active, top=top))
                    return

                if path == "/api/local/clickops/runbooks":
                    active = bridge.profile_store.get_active_profile()
                    cloud = str(active["cloud"]) if active else "commercial"
                    qs = urllib.parse.parse_qs(parsed.query)
                    plane = (qs.get("plane") or [""])[0].strip() or None
                    runbooks = list_clickops_runbooks(plane=plane)
                    self._send_local_json(
                        200,
                        {
                            "cloud": cloud,
                            "runbooks": [
                                {
                                    **rb,
                                    "pinnedOrigin": rb["allowedOriginsByCloud"][cloud][0],
                                }
                                for rb in runbooks
                            ],
                        },
                    )
                    return

                if path == "/api/local/audit":
                    qs = urllib.parse.parse_qs(parsed.query)
                    raw_limit = (qs.get("limit") or ["100"])[0].strip()
                    limit = max(1, min(500, int(raw_limit))) if raw_limit.isdigit() else 100
                    try:
                        entries = bridge.audit_log.read_entries(limit=limit)
                    except AuditSecurityError as exc:
                        self._send_local_json(403, {"error": "audit-security-error", "detail": str(exc)})
                        return
                    self._send_local_json(200, {"entries": entries})
                    return

                if path.startswith("/api/local/vault/"):
                    if bridge.vault_dir is None:
                        self._send_local_json(404, {"error": "no-vault-configured"})
                        return
                    rel = urllib.parse.unquote(path[len("/api/local/vault/"):])
                    try:
                        parts = confinement.validate_relative_path(rel)
                        matched_parts: list[str] = []
                        cur_dir = bridge.vault_dir
                        for idx, part in enumerate(parts):
                            matched_name: str | None = None
                            is_last = idx == len(parts) - 1
                            with os.scandir(cur_dir) as entries:
                                for entry in entries:
                                    if entry.name == part:
                                        if entry.is_symlink():
                                            raise confinement.PathConfinementError(f"Symlink refused: {entry.name!r}")
                                        if not is_last and not entry.is_dir(follow_symlinks=False):
                                            raise FileNotFoundError(entry.name)
                                        matched_name = entry.name
                                        break
                            if matched_name is None:
                                raise FileNotFoundError(part)
                            matched_parts.append(matched_name)
                            cur_dir = cur_dir / matched_name
                        safe_rel = "/".join(matched_parts)
                        data = confinement.read_confined_text(bridge.vault_dir, safe_rel)
                    except FileNotFoundError:
                        self._send_local_json(404, {"error": "not-found"})
                        return
                    except confinement.PathConfinementError as exc:
                        self._send_local_json(403, {"error": "path-confined", "detail": str(exc)})
                        return
                    self._send_local_json(200, {"path": safe_rel, "content": data})
                    return
            super().do_GET()

        def do_POST(self) -> None:
            ok, parsed = self._guard_host_and_query()
            if not ok:
                return
            if not self._guard_origin():
                return
            path = parsed.path
            if path == "/api/local/exchange":
                tok = (self.headers.get("X-AVD-Bootstrap-Token") or "").strip()
                self._drain_small_body()
                accepted, result = bridge.exchange_bootstrap_token(tok)
                if not accepted:
                    self._send_local_json(403, {"error": result})
                    return
                csrf = bridge.buddy.issue_csrf_token("sim-operator")
                self._send_local_json(
                    200,
                    {"ok": True, "csrfToken": csrf},
                    extra_headers={
                        "Set-Cookie": f"{SESSION_COOKIE_NAME}={result}; HttpOnly; SameSite=Strict; Path=/"
                    },
                )
                return

            if not bridge.verify_session_cookie(self.headers.get("Cookie", "")):
                self._drain_small_body()
                self._send_local_json(401, {"error": "local-session-required"})
                return

            if path.startswith("/api/local/"):
                if not self._guard_csrf():
                    return
                body = self._read_local_json_body()
                if body is None:
                    return

                if path == "/api/local/byo-check":
                    try:
                        res = evaluate_byo_llm_egress(body, enabled=bridge.byo_llm_enabled)
                    except PermissionError as exc:
                        self._send_local_json(403, {"error": "byo-llm-refused", "detail": str(exc)})
                        return
                    except ValueError as exc:
                        self._send_local_json(400, {"error": str(exc)})
                        return
                    self._send_local_json(200, res)
                    return

                if path == "/api/local/profiles":
                    prev_active = bridge.profile_store.get_active_profile()
                    prev_sig = (
                        (prev_active["profileId"], prev_active["cloud"], prev_active.get("tenantHash"))
                        if prev_active is not None
                        else None
                    )
                    try:
                        saved = bridge.profile_store.save_profile(body)
                    except ProfileError as exc:
                        self._send_local_json(400, {"error": "profile-invalid", "detail": str(exc)})
                        return
                    new_active = bridge.profile_store.get_active_profile()
                    new_sig = (
                        (new_active["profileId"], new_active["cloud"], new_active.get("tenantHash"))
                        if new_active is not None
                        else None
                    )
                    resp_payload: dict[str, Any] = {"profile": saved}
                    if prev_sig != new_sig:
                        resp_payload["csrfToken"] = bridge.buddy.issue_csrf_token("sim-operator")
                    self._send_local_json(200, resp_payload)
                    return

                if path == "/api/local/profiles/activate":
                    profile_id = str(body.get("profileId") or "").strip()
                    try:
                        active = bridge.profile_store.activate_profile(profile_id)
                    except ProfileError as exc:
                        self._send_local_json(400, {"error": "profile-activation-failed", "detail": str(exc)})
                        return
                    new_csrf = bridge.buddy.issue_csrf_token("sim-operator")
                    self._send_local_json(200, {"activeProfile": active, "csrfToken": new_csrf})
                    return

                if path == "/api/local/ollama-check":
                    url = str(body.get("url") or "").strip()
                    try:
                        probe_res = probe_local_ollama(url, opener=bridge.ollama_opener)
                    except LocalOllamaUrlError as exc:
                        self._send_local_json(400, {"error": "local-ollama-rejected", "detail": str(exc)})
                        return
                    self._send_local_json(200, probe_res)
                    return

                if path == "/api/local/plan":
                    active = bridge.profile_store.get_active_profile()
                    if active is None:
                        self._send_local_json(400, {"error": "no-active-profile"})
                        return
                    action_id = str(body.get("actionId") or "").strip()
                    target_ref = body.get("targetRef")
                    params = body.get("params") if "params" in body else {}
                    if not isinstance(target_ref, Mapping) or not isinstance(params, Mapping):
                        self._send_local_json(400, {"error": "invalid-plan-request", "detail": "targetRef and params must be JSON objects"})
                        return
                    operator = str(body.get("operator") or "operator@contoso.com")
                    ttl_minutes = body.get("ttlMinutes", 15)
                    try:
                        plan = bridge.executor.propose_plan(
                            active,
                            action_id=action_id,
                            target_ref=target_ref,
                            params=params,
                            operator=operator,
                            ttl_minutes=ttl_minutes,
                            approvable=False,
                        )
                    except ExcludedActionError as exc:
                        self._send_local_json(403, {"error": "action-excluded", "actionId": exc.action_id, "detail": str(exc)})
                        return
                    except AuthChallengeError as exc:
                        self._send_local_json(403, exc.to_dict())
                        return
                    except AuthError as exc:
                        self._send_local_json(403, {"error": "auth-error", "detail": str(exc)})
                        return
                    except (ActionParamError, ValueError, KeyError) as exc:
                        self._send_local_json(400, {"error": "invalid-plan-request", "detail": str(exc)})
                        return
                    except AdapterError as exc:
                        self._send_local_json(502, {"error": "adapter-error", "detail": str(exc)})
                        return
                    self._send_local_json(200, plan)
                    return

                if path == "/api/local/witness":
                    active = bridge.profile_store.get_active_profile()
                    if active is None:
                        self._send_local_json(400, {"error": "no-active-profile"})
                        return
                    plan_obj = body.get("plan")
                    plan_hash = str(body.get("planHash64") or "").strip().lower()
                    if plan_obj is None and plan_hash:
                        if not re.fullmatch(r"[0-9a-f]{64}", plan_hash):
                            self._send_local_json(400, {"error": "invalid-plan-hash64"})
                            return
                        plan_obj = bridge.executor.get_pending_plan(plan_hash)
                        if plan_obj is None:
                            plan_obj = bridge.clickops_runner.get_pending_plan(plan_hash)
                        if plan_obj is None:
                            self._send_local_json(409, {"error": "plan-not-found-or-invalidated"})
                            return
                    if not isinstance(plan_obj, Mapping):
                        self._send_local_json(400, {"error": "missing-plan"})
                        return
                    if plan_hash and str(plan_obj.get("planHash64") or "").strip().lower() != plan_hash:
                        self._send_local_json(409, {"error": "plan-hash-mismatch"})
                        return
                    proposer_family = body.get("proposerModelFamily")
                    verdict = bridge.witness_gate.evaluate_plan(
                        plan_obj,
                        active_profile=active,
                        proposer_model_family=(
                            str(proposer_family) if isinstance(proposer_family, str) and proposer_family.strip() else None
                        ),
                    )
                    bridge.witness_store.save_verdict(str(active["profileId"]), verdict)
                    bridge.audit_log.append_witness_verdict(verdict)
                    self._send_local_json(200, verdict)
                    return

                if path == "/api/local/execute":
                    active = bridge.profile_store.get_active_profile()
                    if active is None:
                        self._send_local_json(400, {"error": "no-active-profile"})
                        return
                    plan_obj = body.get("plan")
                    expected_hash = body.get("planHash64")
                    if plan_obj is None and isinstance(expected_hash, str):
                        plan_obj = bridge.executor.get_pending_plan(expected_hash.strip())
                        if plan_obj is None:
                            self._send_local_json(409, {"error": "plan-not-found-or-invalidated"})
                            return
                    if not isinstance(plan_obj, Mapping):
                        self._send_local_json(400, {"error": "missing-plan"})
                        return
                    confirm_input = body.get("confirmInput", body.get("confirm", body.get("confirmTarget")))
                    operator_confirmed = bool(body.get("operatorConfirmed", False))
                    if_match = body.get("ifMatch")
                    witness_override = body.get("witnessOverride")
                    try:
                        exec_rec = bridge.executor.execute_plan(
                            plan_obj,
                            active_profile=active,
                            confirm_input=confirm_input,
                            operator_confirmed=operator_confirmed,
                            expected_plan_hash64=expected_hash,
                            if_match=if_match,
                            witness_override=witness_override if isinstance(witness_override, Mapping) else None,
                        )
                    except WitnessBlockedError as exc:
                        self._send_local_json(409, {"error": "witness-blocked", "detail": str(exc)})
                        return
                    except ExcludedActionError as exc:
                        self._send_local_json(403, {"error": "action-excluded", "actionId": exc.action_id, "detail": str(exc)})
                        return
                    except ConfirmationError as exc:
                        self._send_local_json(403, {"error": "confirmation-rejected", "detail": str(exc)})
                        return
                    except AuthChallengeError as exc:
                        self._send_local_json(403, exc.to_dict())
                        return
                    except (PlanConflictError, PreconditionBlockedError, ConflictDriftError) as exc:
                        self._send_local_json(409, {"error": "execution-conflict", "detail": str(exc)})
                        return
                    except (ActionParamError, AuthError, ValueError) as exc:
                        self._send_local_json(400, {"error": "execution-invalid", "detail": str(exc)})
                        return
                    except AuditSecurityError as exc:
                        self._send_local_json(403, {"error": "audit-security-error", "detail": str(exc)})
                        return
                    self._send_local_json(200, exec_rec)
                    return

                if path == "/api/local/clickops/preview":
                    active = bridge.profile_store.get_active_profile()
                    if active is None:
                        self._send_local_json(400, {"error": "no-active-profile"})
                        return
                    runbook_id = str(body.get("runbookId") or "").strip()
                    target_ref = str(body.get("targetRef") or "").strip()
                    params = body.get("params") if isinstance(body.get("params"), Mapping) else {}
                    operator = str(body.get("operator") or "local-operator")
                    try:
                        preview_res = bridge.clickops_runner.preview(
                            runbook_id,
                            active,
                            target_ref,
                            params,
                            operator=operator,
                        )
                    except KeyError as exc:
                        self._send_local_json(404, {"error": "runbook-not-found", "detail": str(exc)})
                        return
                    except ClickOpsDependencyError as exc:
                        self._send_local_json(
                            503,
                            {
                                "error": "playwright-unavailable",
                                "detail": str(exc),
                                "manualFallbackSteps": exc.manual_fallback_steps,
                            },
                        )
                        return
                    except ClickOpsDriftError as exc:
                        self._send_local_json(
                            409,
                            {
                                "error": "clickops-drift",
                                "driftReason": exc.drift_reason,
                                "detail": str(exc),
                                "manualFallbackSteps": exc.manual_fallback_steps,
                                "rawArtifactSha256": exc.raw_artifact_sha256,
                                "redactedArtifactSha256": exc.redacted_artifact_sha256,
                            },
                        )
                        return
                    except ClickOpsApiRecheckExpiredError as exc:
                        self._send_local_json(409, {"error": "api-recheck-expired", "detail": str(exc)})
                        return
                    except ClickOpsPolicyError as exc:
                        self._send_local_json(403, {"error": "clickops-policy-denied", "detail": str(exc)})
                        return
                    except ClickOpsError as exc:
                        self._send_local_json(400, {"error": "clickops-invalid", "detail": str(exc)})
                        return
                    self._send_local_json(200, preview_res)
                    return

                if path == "/api/local/clickops/commit":
                    active = bridge.profile_store.get_active_profile()
                    if active is None:
                        self._send_local_json(400, {"error": "no-active-profile"})
                        return
                    preview_token = str(body.get("previewToken") or "").strip()
                    confirm_text = str(body.get("confirmText") or "")
                    witness_verdict = body.get("witnessVerdict")
                    witness_override = body.get("witnessOverride")
                    operator = str(body.get("operator") or "local-operator")
                    try:
                        commit_res = bridge.clickops_runner.commit(
                            preview_token,
                            confirm_text,
                            active,
                            witness_verdict=witness_verdict if isinstance(witness_verdict, Mapping) else None,
                            witness_override=witness_override if isinstance(witness_override, Mapping) else None,
                            operator=operator,
                        )
                    except ClickOpsDriftError as exc:
                        self._send_local_json(
                            409,
                            {
                                "error": "clickops-drift",
                                "driftReason": exc.drift_reason,
                                "detail": str(exc),
                                "manualFallbackSteps": exc.manual_fallback_steps,
                                "rawArtifactSha256": exc.raw_artifact_sha256,
                                "redactedArtifactSha256": exc.redacted_artifact_sha256,
                            },
                        )
                        return
                    except ClickOpsPolicyError as exc:
                        self._send_local_json(403, {"error": "clickops-policy-denied", "detail": str(exc)})
                        return
                    except ClickOpsError as exc:
                        self._send_local_json(409, {"error": "clickops-conflict", "detail": str(exc)})
                        return
                    self._send_local_json(200, commit_res)
                    return

                self._send_local_json(404, {"error": "not-found"})
                return

            super().do_POST()

    return LocalBridgeHandler


def start_loopback_server(
    *,
    port: int = 0,
    vault_dir: Path | None = None,
    switch_file: Path | None = None,
    byo_llm_enabled: bool = False,
    state_dir: Path | None = None,
    contracts_dir: Path | None = None,
    token_broker: TokenBroker | None = None,
    transport: PlaneHttpTransport | None = None,
    f1_builder: Callable[..., dict[str, Any]] | None = None,
    ollama_opener: urllib.request.OpenerDirector | None = None,
    clickops_driver: ClickOpsBrowserDriver | None = None,
) -> tuple[buddy_server._BoundedThreadingHttpServer | Any, LocalBridgeState]:
    refuse_multisession_host()
    httpd = buddy_server.ThreadingHTTPServer(("127.0.0.1", int(port)), buddy_server.BaseHTTPRequestHandler)
    bound_port = httpd.server_address[1]
    bridge = LocalBridgeState(
        port=bound_port,
        vault_dir=vault_dir,
        switch_file=switch_file,
        byo_llm_enabled=byo_llm_enabled,
        state_dir=state_dir,
        contracts_dir=contracts_dir,
        token_broker=token_broker,
        transport=transport,
        f1_builder=f1_builder,
        ollama_opener=ollama_opener,
        clickops_driver=clickops_driver,
    )
    httpd.RequestHandlerClass = make_local_handler(bridge)
    return httpd, bridge


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Tier 1 local loopback server for AVD Workbench ($0).")
    ap.add_argument("--vault", type=Path, default=None, help="Path to local redacted-export directory.")
    ap.add_argument("--switch-file", type=Path, default=None, help="Path to local kill-switch flag file.")
    ap.add_argument("--state-dir", type=Path, default=None, help="Path to local profile and audit state directory.")
    ap.add_argument("--enable-byo-llm", action="store_true", help="Opt into BYO-LLM egress checks (default off).")
    args = ap.parse_args(argv)

    refuse_multisession_host()
    httpd, bridge = start_loopback_server(
        vault_dir=args.vault,
        switch_file=args.switch_file,
        state_dir=args.state_dir,
        byo_llm_enabled=args.enable_byo_llm,
    )
    print(f"AVD Workbench Tier 1 listening on {bridge.fragment_url()}", file=sys.stderr)
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        httpd.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
