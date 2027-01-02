# Community research project. Use at your own risk. No warranty. Provided as is; not affiliated with the author's employer or Microsoft.
"""Pinned read-only upstream MCP federation gateway (ADR 0086 Phase 2).

Enforces in strict order before any upstream MCP invocation:
1. Federation enabled toggle (default OFF; deterministic adapters operate independently when disabled).
2. Fail-closed kill switch (`halt-all` / `halt-agents` / unreadable).
3. Exact pinned SemVer version (rejects `latest`, `*`, `^`, `~`, or mismatch).
4. Cloud eligibility (IT Admins MCP is strictly Commercial-only).
5. Explicit per-profile Commercial opt-in for remote IT Admins MCP (`mcp.svc.cloud.microsoft/admin`).
6. Positive read-only tool allowlist (write-capable upstream tools unconditionally blocked).
7. Strict argument-level read-only predicate (wraps write-capable `merill/lokka` to GET-only SSRF-safe paths).
8. Client-side sliding-window rate limiter (`100 req/min/user` for IT Admins MCP).
"""

from __future__ import annotations

import re
import sys
import threading
import time
from collections import deque
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from . import CLOUD_IDS

try:
    from avd_swarm_mcp import egress as mcp_egress
    from avd_swarm_mcp import kill_switch as mcp_kill_switch
except ImportError:  # pragma: no cover - source checkout fallback
    _mcp_dir = Path(__file__).resolve().parents[1] / "mcp_server"
    if str(_mcp_dir) not in sys.path:
        sys.path.insert(0, str(_mcp_dir))
    from avd_swarm_mcp import egress as mcp_egress
    from avd_swarm_mcp import kill_switch as mcp_kill_switch

_EXACT_SEMVER_RE = re.compile(r"^\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?$")
_UNSAFE_PATH_CTRL_RE = re.compile(r"[\x00-\x1f\x7f\s]")
_DEFAULT_RATE_LIMIT_WINDOW_S = 60.0
IT_ADMINS_RATE_LIMIT_PER_MIN = 100
IT_ADMINS_METER_DISCLOSURE = (
    "Calls to Microsoft MCP Server for IT Admins log via MicrosoftGraphActivityLogs, "
    "which incurs Log Analytics ingestion charges if enabled in the operator's tenant."
)


class FederationError(PermissionError):
    """Base error raised when an upstream MCP federation policy check fails."""


class FederationDisabledError(FederationError):
    """Raised when federation is disabled (rollback toggle)."""


class FederationVersionError(FederationError):
    """Raised when an upstream MCP version is unpinned or mismatches its catalog pin."""


class FederationCloudError(FederationError):
    """Raised when an upstream MCP is unsupported in the active cloud or lacks Commercial opt-in."""


class FederationToolDeniedError(FederationError):
    """Raised when a tool name or argument payload violates the positive read-only allowlist."""


class FederationRateLimitError(RuntimeError):
    """Raised when per-operator rate limiting exceeds the configured window cap."""

    http_status = 429


@dataclass(frozen=True)
class UpstreamMcpSpec:
    """Immutable specification of a pinned read-only upstream MCP server."""

    server_id: str
    display_name: str
    package_or_endpoint: str
    pinned_version: str
    license: str
    planes: tuple[str, ...]
    clouds: tuple[str, ...]
    transport: str
    allowed_tools: frozenset[str]
    blocked_tools: frozenset[str]
    requires_commercial_opt_in: bool = False
    required_flags: tuple[str, ...] = ()
    protocol_version: str = "2026-07-28"
    rate_limit_per_min: int = IT_ADMINS_RATE_LIMIT_PER_MIN
    meter_disclosure: str = ""
    write_capable_upstream: bool = False


UPSTREAM_MCP_CATALOG: dict[str, UpstreamMcpSpec] = {
    "azure-mcp": UpstreamMcpSpec(
        server_id="azure-mcp",
        display_name="Azure MCP Server (microsoft/mcp)",
        package_or_endpoint="@azure/mcp",
        pinned_version="3.0.3",
        license="MIT",
        planes=("azure", "avd"),
        clouds=CLOUD_IDS,
        transport="stdio",
        required_flags=("--read-only",),
        allowed_tools=frozenset(
            {
                "virtualdesktop_hostpool_list",
                "virtualdesktop_hostpool_host_list",
                "virtualdesktop_hostpool_host_user-list",
                "monitor_metrics_query",
                "monitor_metrics_definitions",
                "monitor_resource_log_query",
                "kusto_query",
                "kusto_cluster_list",
                "advisor_recommendation_list",
                "pricing_get",
                "quota_usage_check",
                "policy_assignment_list",
                "role_assignment_list",
            }
        ),
        blocked_tools=frozenset(),
    ),
    "it-admins-mcp": UpstreamMcpSpec(
        server_id="it-admins-mcp",
        display_name="Microsoft MCP Server for IT Admins",
        package_or_endpoint="https://mcp.svc.cloud.microsoft/admin",
        pinned_version="2026-07-28",
        license="Microsoft APIs Terms of Use",
        planes=("entra", "intune"),
        clouds=("commercial",),
        transport="streamable-http",
        protocol_version="2026-07-28",
        requires_commercial_opt_in=True,
        rate_limit_per_min=IT_ADMINS_RATE_LIMIT_PER_MIN,
        meter_disclosure=IT_ADMINS_METER_DISCLOSURE,
        write_capable_upstream=True,
        allowed_tools=frozenset(
            {
                "microsoft_graph_suggest_queries",
                "microsoft_graph_get",
                "microsoft_graph_list_properties",
            }
        ),
        blocked_tools=frozenset(
            {
                "microsoft_graph_post",
                "microsoft_graph_put",
                "microsoft_graph_patch",
                "microsoft_graph_delete",
                "request_access",
            }
        ),
    ),
    "pac-mcp": UpstreamMcpSpec(
        # Provisional tool names & version pin pending live `pac copilot mcp --run` tools/list check.
        server_id="pac-mcp",
        display_name="Power Platform CLI Built-in MCP Server",
        package_or_endpoint="pac copilot mcp --run",
        pinned_version="1.0.0",
        license="Microsoft CLI Terms",
        planes=("power-platform",),
        clouds=CLOUD_IDS,
        transport="stdio",
        required_flags=("copilot", "mcp", "--run"),
        allowed_tools=frozenset(
            {
                "pac_admin_list",
                "pac_admin_status",
                "pac_env_list",
                "pac_env_who",
                "pac_solution_list",
                "pac_tenant_settings_list",
            }
        ),
        blocked_tools=frozenset(),
    ),
    "m365-cli-mcp": UpstreamMcpSpec(
        server_id="m365-cli-mcp",
        display_name="CLI for Microsoft 365 MCP Server (PnP)",
        package_or_endpoint="@pnp/cli-microsoft365-mcp-server",
        pinned_version="0.1.30",
        license="MIT",
        planes=("m365",),
        clouds=CLOUD_IDS,
        transport="stdio",
        write_capable_upstream=True,
        allowed_tools=frozenset(
            {
                "m365_search_commands",
                "m365_get_command_docs",
                "m365_get_best_practices",
            }
        ),
        blocked_tools=frozenset({"m365_run_command"}),
    ),
    "lokka-mcp": UpstreamMcpSpec(
        server_id="lokka-mcp",
        display_name="Lokka Graph/ARM MCP Fallback (read-only wrapped)",
        package_or_endpoint="@merill/lokka",
        pinned_version="0.3.0",
        license="MIT",
        planes=("entra", "intune", "m365"),
        clouds=CLOUD_IDS,
        transport="stdio",
        write_capable_upstream=True,
        allowed_tools=frozenset({"Lokka-Microsoft", "get-auth-status"}),
        blocked_tools=frozenset({"set-access-token", "add-graph-permission"}),
    ),
}


def validate_pinned_version(spec: UpstreamMcpSpec, configured_version: str) -> str:
    """Enforce exact version pinning (rejects latest, wildcards, ranges, and catalog mismatches)."""
    ver = str(configured_version or "").strip()
    if not ver or ver.lower() == "latest" or any(ch in ver for ch in ("*", "^", "~", ">", "<", "=")):
        raise FederationVersionError(
            f"Upstream MCP {spec.server_id!r} requires an exact pinned version, got {configured_version!r}"
        )
    if spec.server_id == "it-admins-mcp":
        if ver != spec.pinned_version:
            raise FederationVersionError(
                f"Upstream MCP {spec.server_id!r} protocol pin mismatch: expected {spec.pinned_version!r}, got {ver!r}"
            )
        return ver
    if not _EXACT_SEMVER_RE.fullmatch(ver):
        raise FederationVersionError(
            f"Upstream MCP {spec.server_id!r} version must be exact SemVer, got {configured_version!r}"
        )
    if ver != spec.pinned_version:
        raise FederationVersionError(
            f"Upstream MCP {spec.server_id!r} version mismatch: expected {spec.pinned_version!r}, got {ver!r}"
        )
    return ver


def _validate_safe_relative_api_path(path: Any) -> str:
    if not isinstance(path, str) or not path.strip():
        raise FederationToolDeniedError("API path must be a non-empty string")
    raw = path.strip()
    if not raw.startswith("/"):
        raise FederationToolDeniedError("API path must start with '/'")
    if _UNSAFE_PATH_CTRL_RE.search(raw):
        raise FederationToolDeniedError("API path must not contain whitespace or control characters")
    if "@" in raw or "//" in raw or ".." in raw or "\\" in raw:
        raise FederationToolDeniedError("API path contains forbidden SSRF/traversal characters")
    low = raw.lower()
    if "http://" in low or "https://" in low:
        raise FederationToolDeniedError("Absolute URL injection refused in API path")
    return raw


def validate_tool_arguments(server_id: str, tool_name: str, arguments: Mapping[str, Any] | None) -> None:
    """Enforce argument-level read-only predicates for wrapped write-capable upstream MCPs."""
    args = dict(arguments or {})
    if server_id == "lokka-mcp" and tool_name == "Lokka-Microsoft":
        method = str(args.get("method") or "").strip().lower()
        if method != "get":
            raise FederationToolDeniedError(
                f"lokka-mcp Lokka-Microsoft is wrapped read-only; method {method!r} denied (only 'get' allowed)"
            )
        if args.get("body") is not None:
            raise FederationToolDeniedError("lokka-mcp Lokka-Microsoft read-only wrapper forbids request body")
        if args.get("fetchAll") is True:
            raise FederationToolDeniedError("lokka-mcp Lokka-Microsoft forbids unbounded fetchAll=true")
        api_type = str(args.get("apiType") or "").strip().lower()
        if api_type not in ("graph", "azure"):
            raise FederationToolDeniedError(
                f"lokka-mcp Lokka-Microsoft apiType must be 'graph' or 'azure', got {api_type!r}"
            )
        _validate_safe_relative_api_path(args.get("path"))


class SlidingWindowRateLimiter:
    """Thread-safe per-(server, operator) sliding-window rate limiter."""

    def __init__(self, *, window_s: float = _DEFAULT_RATE_LIMIT_WINDOW_S, clock: Callable[[], float] | None = None) -> None:
        self.window_s = float(window_s)
        self._clock = clock or time.monotonic
        self._lock = threading.Lock()
        self._buckets: dict[tuple[str, str], deque[float]] = {}

    def check_and_record(self, server_id: str, operator: str, limit: int) -> None:
        key = (server_id, operator or "anonymous")
        now = self._clock()
        cutoff = now - self.window_s
        with self._lock:
            dq = self._buckets.setdefault(key, deque())
            while dq and dq[0] <= cutoff:
                dq.popleft()
            if len(dq) >= limit:
                raise FederationRateLimitError(
                    f"Rate limit exceeded for {server_id} ({limit} req/{int(self.window_s)}s per user)"
                )
            dq.append(now)


def _redact_payload(value: Any) -> Any:
    if isinstance(value, Mapping):
        return {str(k): _redact_payload(v) for k, v in value.items()}
    if isinstance(value, list):
        return [_redact_payload(v) for v in value]
    if isinstance(value, str):
        return mcp_egress.normalize_untrusted_text(mcp_egress.scrub_telemetry_text(value))
    return value


class UpstreamMcpGateway:
    """Read-only allowlist gateway governing optional pinned upstream MCP servers."""

    def __init__(
        self,
        *,
        enabled: bool = False,
        catalog: Mapping[str, UpstreamMcpSpec] | None = None,
        configured_versions: Mapping[str, str] | None = None,
        kill_switch_position_fn: Callable[[], str] | None = None,
        invoker: Callable[[UpstreamMcpSpec, str, Mapping[str, Any]], Any] | None = None,
        rate_limiter: SlidingWindowRateLimiter | None = None,
        egress_mode: str = "redacted",
    ) -> None:
        self.enabled = bool(enabled)
        self.catalog: dict[str, UpstreamMcpSpec] = dict(catalog or UPSTREAM_MCP_CATALOG)
        self.configured_versions: dict[str, str] = dict(configured_versions or {})
        self._kill_switch_fn = kill_switch_position_fn or (lambda: "run")
        self._invoker = invoker
        self.rate_limiter = rate_limiter or SlidingWindowRateLimiter()
        self.egress_mode = egress_mode

    def _effective_version(self, spec: UpstreamMcpSpec) -> str:
        return self.configured_versions.get(spec.server_id, spec.pinned_version)

    def call_tool(
        self,
        server_id: str,
        tool_name: str,
        arguments: Mapping[str, Any] | None = None,
        *,
        cloud: str = "commercial",
        operator: str = "operator",
        it_admins_opt_in: bool = False,
    ) -> dict[str, Any]:
        """Validate policy guards in strict order and invoke a pinned read-only upstream MCP tool."""
        if not self.enabled:
            raise FederationDisabledError("Upstream MCP federation is disabled (deterministic adapters remain active)")

        # Fail-closed kill switch
        pos = self._kill_switch_fn()
        allowed, _preview_only, reason = mcp_kill_switch.enforce_switch(
            pos,
            kind="tool",
            name=f"federated:{server_id}:{tool_name}",
            is_person=False,
        )
        if not allowed:
            raise FederationError(reason)

        spec = self.catalog.get(server_id)
        if spec is None:
            raise FederationToolDeniedError(f"Unknown upstream MCP server: {server_id!r}")

        # Exact version pin
        validate_pinned_version(spec, self._effective_version(spec))

        # Cloud eligibility & opt-in
        if cloud not in spec.clouds:
            raise FederationCloudError(
                f"Upstream MCP {server_id!r} is unsupported in cloud {cloud!r} (allowed: {spec.clouds})"
            )
        if spec.requires_commercial_opt_in and not it_admins_opt_in:
            raise FederationCloudError(
                f"Upstream MCP {server_id!r} requires explicit per-profile Commercial opt-in (itAdminsMcpOptIn=true)"
            )

        # Positive read-only allowlist
        if tool_name in spec.blocked_tools or tool_name not in spec.allowed_tools:
            raise FederationToolDeniedError(
                f"Tool {tool_name!r} is not in positive read-only allowlist for {server_id!r}"
            )

        # Argument-level read-only predicate
        validate_tool_arguments(server_id, tool_name, arguments)

        # Sliding-window rate limiter
        self.rate_limiter.check_and_record(server_id, operator, spec.rate_limit_per_min)

        if self._invoker is None:
            raw_output: Any = {
                "status": "dry-run",
                "serverId": spec.server_id,
                "toolName": tool_name,
                "pinnedVersion": spec.pinned_version,
            }
        else:
            raw_output = self._invoker(spec, tool_name, dict(arguments or {}))

        result = _redact_payload(raw_output) if self.egress_mode == "redacted" else raw_output
        return {
            "serverId": spec.server_id,
            "toolName": tool_name,
            "pinnedVersion": spec.pinned_version,
            "redacted": self.egress_mode == "redacted",
            "meterDisclosure": spec.meter_disclosure or None,
            "result": result,
        }

    def describe_catalog(
        self,
        cloud: str = "commercial",
        *,
        it_admins_opt_in: bool = False,
    ) -> dict[str, Any]:
        """Return a safe summary of pinned upstream MCP servers for UI, CLI, and MCP reporting."""
        servers: list[dict[str, Any]] = []
        for server_id in sorted(self.catalog):
            spec = self.catalog[server_id]
            cloud_ok = cloud in spec.clouds
            opt_in_ok = (not spec.requires_commercial_opt_in) or bool(it_admins_opt_in)
            if not self.enabled:
                status = "disabled"
            elif not cloud_ok:
                status = "unsupported-cloud"
            elif not opt_in_ok:
                status = "opt-in-required"
            else:
                status = "available"
            servers.append(
                {
                    "serverId": spec.server_id,
                    "displayName": spec.display_name,
                    "packageOrEndpoint": spec.package_or_endpoint,
                    "pinnedVersion": self._effective_version(spec),
                    "license": spec.license,
                    "planes": list(spec.planes),
                    "transport": spec.transport,
                    "allowedToolCount": len(spec.allowed_tools),
                    "blockedToolCount": len(spec.blocked_tools),
                    "writeCapableUpstream": spec.write_capable_upstream,
                    "requiresCommercialOptIn": spec.requires_commercial_opt_in,
                    "rateLimitPerMin": spec.rate_limit_per_min,
                    "meterDisclosure": spec.meter_disclosure or None,
                    "status": status,
                }
            )
        return {
            "enabled": self.enabled,
            "cloud": cloud,
            "itAdminsOptIn": bool(it_admins_opt_in) if cloud == "commercial" else False,
            "servers": servers,
        }
