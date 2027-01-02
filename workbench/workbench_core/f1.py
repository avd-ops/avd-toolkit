# Community research project. Use at your own risk. No warranty. Provided as is; not affiliated with the author's employer or Microsoft.
"""F1 deterministic Cloud Shell / pwsh 7 backup command builder and validator.

Builds single-line, single-quote-free, cloud-aware CLI backup commands for:
- All 7 Phase 1 flagship L2 actions
- Hard-excluded out-of-band actions (`azure.vm.start`, `avd.host.restart-agent`, and L3 templates)

Every rendered command is validated through `avd_swarm_mcp.egress.verify_f1_snippet` against
`F1_TEMPLATE_ALLOWLIST_SHAS` after strict pre-render parameter validation.
"""

from __future__ import annotations

import hashlib
import json
import re
import sys
from pathlib import Path
from typing import Any

try:
    from avd_swarm_mcp.egress import verify_f1_snippet
except ImportError:  # pragma: no cover - source checkout fallback
    _mcp_dir = Path(__file__).resolve().parents[1] / "mcp_server"
    if str(_mcp_dir) not in sys.path:
        sys.path.insert(0, str(_mcp_dir))
    from avd_swarm_mcp.egress import verify_f1_snippet

def _resolve_default_contracts_dir() -> Path:
    checkout_dir = Path(__file__).resolve().parents[1] / "contracts"
    if (checkout_dir / "cloud-profiles.v1.json").is_file():
        return checkout_dir
    try:
        from avd_swarm_mcp import resolve_repo_root

        return resolve_repo_root() / "contracts"
    except Exception:  # noqa: BLE001
        return checkout_dir


DEFAULT_CONTRACTS_DIR = _resolve_default_contracts_dir()
PLACEHOLDER_UUID = "00000000-0000-0000-0000-000000000000"

FLAGSHIP_ACTIONS: tuple[str, ...] = (
    "entra.user.revoke-sessions",
    "entra.group.member-change",
    "intune.device.sync",
    "m365.user.license-change",
    "avd.host.toggle-drain",
    "azure.vm.deallocate",
    "pac.env.toggle-admin-mode",
)

EXCLUDED_OUT_OF_BAND_ACTIONS: tuple[str, ...] = (
    "azure.vm.start",
    "avd.host.restart-agent",
    "intune.device.wipe",
    "entra.role.assign",
    "entra.ca.modify",
    "azure.resource.delete",
    "m365.tenant.modify",
    "pac.env.delete",
)

READ_ONLY_BACKUP_ACTIONS: tuple[str, ...] = ("utcm.drifts.list", "clickops.manual-fallback")

ALL_F1_ACTIONS: frozenset[str] = frozenset(FLAGSHIP_ACTIONS + EXCLUDED_OUT_OF_BAND_ACTIONS + READ_ONLY_BACKUP_ACTIONS)

_UUID_RE = re.compile(
    r"\A[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\Z"
)
_SAFE_SLUG_RE = re.compile(r"\A[A-Za-z0-9][A-Za-z0-9._-]{0,63}\Z")
_ARM_RESOURCE_ID_RE = re.compile(
    r"\A/subscriptions/[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}"
    r"/resourceGroups/[A-Za-z0-9][A-Za-z0-9._-]{0,89}"
    r"/providers/[A-Za-z0-9][A-Za-z0-9._-]{1,63}(?:/[A-Za-z0-9][A-Za-z0-9._-]{0,63}/[A-Za-z0-9][A-Za-z0-9._-]{0,63})+\Z",
    re.IGNORECASE,
)
_ARM_AVD_HOST_RE = re.compile(
    r"\A/subscriptions/(?P<sub>[0-9a-fA-F-]{36})/resourceGroups/(?P<rg>[A-Za-z0-9][A-Za-z0-9._-]{0,89})"
    r"/providers/Microsoft\.DesktopVirtualization/hostPools/(?P<pool>[A-Za-z0-9][A-Za-z0-9._-]{0,63})"
    r"/sessionHosts/(?P<host>[A-Za-z0-9][A-Za-z0-9._-]{0,63})\Z",
    re.IGNORECASE,
)
_ARM_VM_ID_RE = re.compile(
    r"\A/subscriptions/(?P<sub>[0-9a-fA-F-]{36})/resourceGroups/(?P<rg>[A-Za-z0-9][A-Za-z0-9._-]{0,89})"
    r"/providers/Microsoft\.Compute/virtualMachines/(?P<vm>[A-Za-z0-9][A-Za-z0-9._-]{0,63})\Z",
    re.IGNORECASE,
)
_FORBIDDEN_INPUT_RE = re.compile(
    "["
    "'"
    '"'
    "\r\n"
    "\x00-\x1f"
    "\x7f-\x9f"
    "\u200b-\u200f"
    "\u202a-\u202e"
    "\u2060-\u2069"
    "\u061c"
    "\ufeff"
    "\U000e0000-\U000e007f"
    "`$;|&><(){}\\\\"
    "]"
)

_MG_ENV_MAP: dict[str, str] = {
    "commercial": "Global",
    "usgov-gcc": "Global",
    "usgov-gcchigh": "USGov",
    "usgov-dod": "USGovDoD",
}

F1_TEMPLATES: dict[str, str] = {
    "entra.user.revoke-sessions": (
        "az cloud set --name {az_cloud}; Connect-MgGraph -Environment {mg_env} -Scopes User.RevokeSessions.All; "
        "Invoke-MgGraphRequest -Method POST -Uri {graph_endpoint}/v1.0/users/{user_id}/revokeSignInSessions"
    ),
    "entra.group.member-change:add": (
        "az cloud set --name {az_cloud}; Connect-MgGraph -Environment {mg_env} -Scopes GroupMember.ReadWrite.All; "
        'Invoke-MgGraphRequest -Method POST -Uri {graph_endpoint}/v1.0/groups/{group_id}/members/$ref '
        '-Body (@{{"@odata.id"="{graph_endpoint}/v1.0/directoryObjects/{user_id}"}} | ConvertTo-Json -Compress)'
    ),
    "entra.group.member-change:remove": (
        "az cloud set --name {az_cloud}; Connect-MgGraph -Environment {mg_env} -Scopes GroupMember.ReadWrite.All; "
        "Invoke-MgGraphRequest -Method DELETE -Uri {graph_endpoint}/v1.0/groups/{group_id}/members/{user_id}/$ref"
    ),
    "intune.device.sync": (
        "az cloud set --name {az_cloud}; Connect-MgGraph -Environment {mg_env} "
        "-Scopes DeviceManagementManagedDevices.PrivilegedOperations.All; "
        "Invoke-MgGraphRequest -Method POST -Uri {graph_endpoint}/v1.0/deviceManagement/managedDevices/{device_id}/syncDevice"
    ),
    "m365.user.license-change:assign": (
        "az cloud set --name {az_cloud}; Connect-MgGraph -Environment {mg_env} -Scopes LicenseAssignment.ReadWrite.All; "
        "Invoke-MgGraphRequest -Method POST -Uri {graph_endpoint}/v1.0/users/{user_id}/assignLicense "
        '-Body (@{{addLicenses=@(@{{skuId="{sku_id}"}});removeLicenses=@()}} | ConvertTo-Json -Compress -Depth 4)'
    ),
    "m365.user.license-change:unassign": (
        "az cloud set --name {az_cloud}; Connect-MgGraph -Environment {mg_env} -Scopes LicenseAssignment.ReadWrite.All; "
        "Invoke-MgGraphRequest -Method POST -Uri {graph_endpoint}/v1.0/users/{user_id}/assignLicense "
        '-Body (@{{addLicenses=@();removeLicenses=@("{sku_id}")}} | ConvertTo-Json -Compress -Depth 4)'
    ),
    "avd.host.toggle-drain:rg": (
        "az cloud set --name {az_cloud}; Update-AzWvdSessionHost "
        "-ResourceGroupName {rg} -HostPoolName {pool} -Name {host} -AllowNewSession:${allow_new_session}"
    ),
    "azure.vm.deallocate:ids": "az cloud set --name {az_cloud}; az vm deallocate --ids {arm_id}",
    "azure.vm.deallocate:rg": "az cloud set --name {az_cloud}; az vm deallocate --resource-group {rg} --name {vm_name}",
    "pac.env.toggle-admin-mode": (
        "pac auth create --cloud {pac_cloud}; pac admin set-runtime-state --environment {env_id} --runtime-state {state}"
    ),
    "azure.vm.start:ids": "az cloud set --name {az_cloud}; az vm start --ids {arm_id}",
    "azure.vm.start:rg": "az cloud set --name {az_cloud}; az vm start --resource-group {rg} --name {vm_name}",
    "avd.host.restart-agent:ids": (
        "az cloud set --name {az_cloud}; az vm run-command invoke --ids {arm_id} "
        '--command-id RunPowerShellScript --scripts "Restart-Service RDAgentBootLoader"'
    ),
    "avd.host.restart-agent:rg": (
        "az cloud set --name {az_cloud}; az vm run-command invoke --resource-group {rg} --name {vm_name} "
        '--command-id RunPowerShellScript --scripts "Restart-Service RDAgentBootLoader"'
    ),
    "intune.device.wipe": (
        "az cloud set --name {az_cloud}; Connect-MgGraph -Environment {mg_env} "
        "-Scopes DeviceManagementManagedDevices.PrivilegedOperations.All; "
        "Invoke-MgGraphRequest -Method POST -Uri {graph_endpoint}/v1.0/deviceManagement/managedDevices/{device_id}/wipe"
    ),
    "entra.role.assign": (
        "az cloud set --name {az_cloud}; Connect-MgGraph -Environment {mg_env} -Scopes RoleManagement.ReadWrite.Directory; "
        "Invoke-MgGraphRequest -Method POST -Uri {graph_endpoint}/v1.0/roleManagement/directory/roleAssignments "
        '-Body (@{{principalId="{principal_id}";roleDefinitionId="{role_id}";directoryScopeId="/"}} | ConvertTo-Json -Compress)'
    ),
    "entra.ca.modify": (
        "az cloud set --name {az_cloud}; Connect-MgGraph -Environment {mg_env} -Scopes Policy.ReadWrite.ConditionalAccess; "
        "Invoke-MgGraphRequest -Method PATCH -Uri {graph_endpoint}/v1.0/identity/conditionalAccess/policies/{policy_id} "
        '-Body (@{{state="{ca_state}"}} | ConvertTo-Json -Compress)'
    ),
    "azure.resource.delete:ids": "az cloud set --name {az_cloud}; az resource delete --ids {arm_id}",
    "azure.resource.delete:rg": (
        "az cloud set --name {az_cloud}; az resource delete --resource-group {rg} --name {res_name} --resource-type {res_type}"
    ),
    "m365.tenant.modify": (
        "az cloud set --name {az_cloud}; Connect-MgGraph -Environment {mg_env} -Scopes Organization.ReadWrite.All; "
        "Invoke-MgGraphRequest -Method PATCH -Uri {graph_endpoint}/v1.0/organization/{tenant_id}"
    ),
    "pac.env.delete": "pac auth create --cloud {pac_cloud}; pac admin delete --environment {env_id}",
    "utcm.drifts.list": (
        "Connect-MgGraph -Environment {mg_env} -Scopes ConfigurationMonitoring.Read.All; "
        "Get-MgAdminConfigurationManagementConfigurationDrift"
    ),
    "clickops.manual-fallback": (
        "avd-workbench clickops inspect --runbook {runbook_id} --cloud {cloud}"
    ),
}


def _sha256_hex(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


F1_TEMPLATE_SHAS: dict[str, str] = {key: _sha256_hex(tmpl) for key, tmpl in F1_TEMPLATES.items()}
F1_TEMPLATE_ALLOWLIST_SHAS: frozenset[str] = frozenset(F1_TEMPLATE_SHAS.values())


def _load_cloud_profile(cloud: str, contracts_dir: Path | None = None) -> dict[str, Any]:
    cdir = (contracts_dir or _resolve_default_contracts_dir()).resolve()
    profiles_path = cdir / "cloud-profiles.v1.json"
    if not profiles_path.is_file():
        raise FileNotFoundError(f"Missing cloud profiles contract: {profiles_path}")
    doc = json.loads(profiles_path.read_text(encoding="utf-8"))
    profiles = doc.get("profiles") or {}
    if cloud not in profiles:
        raise ValueError(f"Unsupported cloud profile {cloud!r}; expected one of {sorted(profiles)}")
    return dict(profiles[cloud])


def _reject_forbidden_chars(val: str, *, field: str) -> str:
    if not isinstance(val, str):
        raise TypeError(f"F1 parameter {field!r} must be a string")
    if not val:
        raise ValueError(f"F1 parameter {field!r} must be non-empty")
    if _FORBIDDEN_INPUT_RE.search(val) or any(ch.isspace() for ch in val):
        raise ValueError(f"F1 parameter {field!r} contains forbidden or whitespace characters")
    return val


def _validate_uuid(val: str, *, field: str) -> str:
    cleaned = _reject_forbidden_chars(val, field=field)
    if not _UUID_RE.match(cleaned):
        raise ValueError(f"F1 parameter {field!r} must be a canonical UUID")
    return cleaned.lower()


def _validate_slug(val: str, *, field: str) -> str:
    cleaned = _reject_forbidden_chars(val, field=field)
    if not _SAFE_SLUG_RE.match(cleaned):
        raise ValueError(f"F1 parameter {field!r} must match safe slug pattern")
    return cleaned


def _validate_arm_id(val: str, *, field: str) -> str:
    cleaned = _reject_forbidden_chars(val, field=field)
    if ".." in cleaned or not _ARM_RESOURCE_ID_RE.match(cleaned):
        raise ValueError(f"F1 parameter {field!r} must be a valid canonical ARM resource ID")
    return cleaned


def _extract_target(target_ref: str | dict[str, Any]) -> tuple[str, str | None]:
    if isinstance(target_ref, dict):
        res_path = target_ref.get("resourcePath")
        opaque = target_ref.get("opaqueRef")
        if opaque is not None and not isinstance(opaque, str):
            raise ValueError("targetRef.opaqueRef must be a string")
        if res_path is not None and not isinstance(res_path, str):
            raise ValueError("targetRef.resourcePath must be a string")
        primary = opaque if isinstance(opaque, str) and opaque else (res_path or "")
        return primary, res_path if isinstance(res_path, str) and res_path else None
    if isinstance(target_ref, str):
        return target_ref, None
    raise ValueError("target_ref must be a string or targetRef object")


def _strip_known_prefix(raw: str, prefixes: tuple[str, ...]) -> str:
    for prefix in prefixes:
        if raw.startswith(prefix):
            return raw[len(prefix) :]
    return raw


def build_f1_backup(
    action_id: str,
    cloud: str,
    target_ref: str | dict[str, Any],
    params: dict[str, Any] | None = None,
    *,
    contracts_dir: Path | None = None,
) -> dict[str, str]:
    """Build and F1-validate a deterministic Cloud Shell / pwsh 7 backup command.

    Returns `{templateSha256, renderedSha256, command}` compatible with `local-l2-plan/v1` `cliBackup`.
    Raises `ValueError` fail-closed on unsupported actions/clouds or unsafe/malformed target or param inputs.
    """
    if action_id not in ALL_F1_ACTIONS:
        raise ValueError(f"Unsupported F1 actionId: {action_id!r}")

    profile = _load_cloud_profile(cloud, contracts_dir=contracts_dir)
    az_cloud = _validate_slug(str(profile["azCloud"]), field="azCloud")
    pac_cloud = _validate_slug(str(profile["pacCloud"]), field="pacCloud")
    mg_env = _MG_ENV_MAP[cloud]
    graph_endpoint = str(profile["graphEndpoint"]).rstrip("/")
    p: dict[str, Any] = dict(params) if params is not None else {}

    primary_target, resource_path = _extract_target(target_ref)
    if primary_target:
        _reject_forbidden_chars(primary_target, field="target_ref")
    if resource_path:
        _reject_forbidden_chars(resource_path, field="targetRef.resourcePath")

    for k, v in p.items():
        if isinstance(v, str):
            _reject_forbidden_chars(v, field=f"params.{k}")

    template_key: str
    fmt_kwargs: dict[str, str] = {
        "az_cloud": az_cloud,
        "pac_cloud": pac_cloud,
        "mg_env": mg_env,
        "graph_endpoint": graph_endpoint,
    }

    if action_id == "entra.user.revoke-sessions":
        template_key = action_id
        user_raw = _strip_known_prefix(primary_target, ("user:",))
        fmt_kwargs["user_id"] = _validate_uuid(user_raw, field="target_ref")

    elif action_id == "entra.group.member-change":
        verb = str(p.get("verb", "add")).strip().lower()
        if verb not in ("add", "remove"):
            raise ValueError(f"entra.group.member-change verb must be 'add' or 'remove', got {verb!r}")
        template_key = f"{action_id}:{verb}"
        group_raw = _strip_known_prefix(primary_target, ("group:",))
        fmt_kwargs["group_id"] = _validate_uuid(group_raw, field="target_ref")
        user_raw = str(p["userId"]) if "userId" in p else PLACEHOLDER_UUID
        fmt_kwargs["user_id"] = _validate_uuid(user_raw, field="params.userId")

    elif action_id == "intune.device.sync":
        template_key = action_id
        dev_raw = _strip_known_prefix(primary_target, ("device:",))
        fmt_kwargs["device_id"] = _validate_uuid(dev_raw, field="target_ref")

    elif action_id == "m365.user.license-change":
        raw_verb = str(p.get("verb", "assign")).strip().lower()
        verb_map = {"add": "assign", "remove": "unassign"}
        verb = verb_map.get(raw_verb, raw_verb)
        if verb not in ("assign", "unassign"):
            raise ValueError(
                f"m365.user.license-change verb must be 'assign', 'unassign', 'add', or 'remove', got {raw_verb!r}"
            )
        template_key = f"{action_id}:{verb}"
        user_raw = _strip_known_prefix(primary_target, ("user:",))
        fmt_kwargs["user_id"] = _validate_uuid(user_raw, field="target_ref")
        sku_raw = str(p["skuId"]) if "skuId" in p else PLACEHOLDER_UUID
        fmt_kwargs["sku_id"] = _validate_uuid(sku_raw, field="params.skuId")

    elif action_id == "avd.host.toggle-drain":
        raw_allow = p.get("allowNewSession", False)
        if not isinstance(raw_allow, bool):
            raise ValueError("params.allowNewSession must be a boolean")
        allow_str = "true" if raw_allow else "false"
        rg: str | None = str(p["resourceGroupName"]) if "resourceGroupName" in p else None
        pool: str | None = str(p["hostPoolName"]) if "hostPoolName" in p else None
        host: str | None = None

        candidate_arm = resource_path or (primary_target if primary_target.startswith("/") else None)
        if candidate_arm:
            _validate_arm_id(candidate_arm, field="target_ref")
            m = _ARM_AVD_HOST_RE.match(candidate_arm)
            if not m:
                raise ValueError("avd.host.toggle-drain ARM ID must reference a sessionHost resource")
            rg = m.group("rg")
            pool = m.group("pool")
            host = m.group("host")
        else:
            stripped = _strip_known_prefix(primary_target, ("host:", "azure-resource:"))
            if "/" in stripped:
                parts = stripped.split("/")
                if len(parts) != 2:
                    raise ValueError("avd.host.toggle-drain host target must be '<pool>/<host>'")
                pool = pool or parts[0]
                host = parts[1]
            else:
                host = stripped
                pool = pool or "hp-avd"
        rg_val = rg if rg is not None else "rg-avd"
        template_key = "avd.host.toggle-drain:rg"
        fmt_kwargs["rg"] = _validate_slug(rg_val, field="resourceGroupName")
        fmt_kwargs["pool"] = _validate_slug(pool or "", field="hostPoolName")
        fmt_kwargs["host"] = _validate_slug(host or "", field="sessionHostName")
        fmt_kwargs["allow_new_session"] = allow_str

    elif action_id in ("azure.vm.deallocate", "azure.vm.start", "avd.host.restart-agent"):
        candidate_arm = resource_path or (primary_target if primary_target.startswith("/") else None)
        if candidate_arm:
            arm_id = _validate_arm_id(candidate_arm, field="target_ref")
            if _ARM_VM_ID_RE.match(arm_id):
                template_key = f"{action_id}:ids"
                fmt_kwargs["arm_id"] = arm_id
            elif action_id == "avd.host.restart-agent" and _ARM_AVD_HOST_RE.match(arm_id):
                m = _ARM_AVD_HOST_RE.match(arm_id)
                assert m is not None
                template_key = f"{action_id}:rg"
                fmt_kwargs["rg"] = _validate_slug(m.group("rg"), field="resourceGroupName")
                fmt_kwargs["vm_name"] = _validate_slug(m.group("host"), field="sessionHostName")
            else:
                raise ValueError(f"{action_id} ARM ID must reference Microsoft.Compute/virtualMachines")
        else:
            vm_raw = _strip_known_prefix(primary_target, ("azure-resource:", "vm:", "host:"))
            vm_name = _validate_slug(vm_raw, field="target_ref")
            rg_val = _validate_slug(str(p.get("resourceGroupName", "rg-avd")), field="params.resourceGroupName")
            template_key = f"{action_id}:rg"
            fmt_kwargs["rg"] = rg_val
            fmt_kwargs["vm_name"] = vm_name

    elif action_id == "pac.env.toggle-admin-mode":
        template_key = action_id
        env_raw = _strip_known_prefix(primary_target, ("pac-env:", "pac-environment:", "env:"))
        if not _UUID_RE.match(env_raw) and "environmentId" in p:
            env_raw = str(p["environmentId"])
        fmt_kwargs["env_id"] = _validate_uuid(env_raw, field="target_ref")
        raw_state = p.get("state", p.get("adminMode", "AdminMode"))
        if isinstance(raw_state, bool):
            state = "AdminMode" if raw_state else "Enabled"
        elif str(raw_state) in ("AdminMode", "Enabled"):
            state = str(raw_state)
        else:
            raise ValueError(f"pac.env.toggle-admin-mode state must be AdminMode or Enabled, got {raw_state!r}")
        fmt_kwargs["state"] = state

    elif action_id == "intune.device.wipe":
        template_key = action_id
        dev_raw = _strip_known_prefix(primary_target, ("device:",))
        fmt_kwargs["device_id"] = _validate_uuid(dev_raw, field="target_ref")

    elif action_id == "entra.role.assign":
        template_key = action_id
        principal_raw = _strip_known_prefix(primary_target, ("user:", "principal:"))
        fmt_kwargs["principal_id"] = _validate_uuid(principal_raw, field="target_ref")
        role_raw = str(p["roleDefinitionId"]) if "roleDefinitionId" in p else PLACEHOLDER_UUID
        fmt_kwargs["role_id"] = _validate_uuid(role_raw, field="params.roleDefinitionId")

    elif action_id == "entra.ca.modify":
        template_key = action_id
        pol_raw = _strip_known_prefix(primary_target, ("policy:",))
        fmt_kwargs["policy_id"] = _validate_uuid(pol_raw, field="target_ref")
        ca_state = str(p.get("state", "enabledForReportingButNotEnforced"))
        if ca_state not in ("enabled", "disabled", "enabledForReportingButNotEnforced"):
            raise ValueError(f"Invalid Conditional Access policy state: {ca_state!r}")
        fmt_kwargs["ca_state"] = ca_state

    elif action_id == "azure.resource.delete":
        candidate_arm = resource_path or (primary_target if primary_target.startswith("/") else None)
        if candidate_arm:
            template_key = "azure.resource.delete:ids"
            fmt_kwargs["arm_id"] = _validate_arm_id(candidate_arm, field="target_ref")
        else:
            res_raw = _strip_known_prefix(primary_target, ("azure-resource:",))
            fmt_kwargs["res_name"] = _validate_slug(res_raw, field="target_ref")
            fmt_kwargs["rg"] = _validate_slug(str(p.get("resourceGroupName", "rg-avd")), field="params.resourceGroupName")
            res_type = str(p.get("resourceType", "Microsoft.Compute/virtualMachines"))
            if not re.fullmatch(r"[A-Za-z0-9.]+/[A-Za-z0-9.-]+", res_type):
                raise ValueError("params.resourceType must be a valid ARM resource type")
            fmt_kwargs["res_type"] = res_type
            template_key = "azure.resource.delete:rg"

    elif action_id == "m365.tenant.modify":
        template_key = action_id
        tid_raw = _strip_known_prefix(primary_target, ("tenant:",))
        fmt_kwargs["tenant_id"] = _validate_uuid(tid_raw, field="target_ref")

    elif action_id == "pac.env.delete":
        template_key = action_id
        env_raw = _strip_known_prefix(primary_target, ("pac-env:", "pac-environment:", "env:"))
        if not _UUID_RE.match(env_raw) and "environmentId" in p:
            env_raw = str(p["environmentId"])
        fmt_kwargs["env_id"] = _validate_uuid(env_raw, field="target_ref")

    elif action_id == "utcm.drifts.list":
        if cloud != "commercial":
            raise ValueError(f"utcm.drifts.list is supported only on 'commercial' cloud, got {cloud!r}")
        template_key = action_id

    elif action_id == "clickops.manual-fallback":
        rb_raw = str(p.get("runbookId") or primary_target).strip()
        if not re.fullmatch(r"clickops\.[a-z0-9-]+\.[a-z0-9-]+", rb_raw):
            raise ValueError(f"Invalid ClickOps runbookId for F1 backup: {rb_raw!r}")
        fmt_kwargs["runbook_id"] = rb_raw
        fmt_kwargs["cloud"] = _validate_slug(cloud, field="cloud")
        template_key = action_id

    else:  # pragma: no cover - guarded by ALL_F1_ACTIONS check above
        raise ValueError(f"Unsupported F1 actionId: {action_id!r}")

    template = F1_TEMPLATES[template_key]
    template_sha = F1_TEMPLATE_SHAS[template_key]
    command = template.format(**fmt_kwargs)
    verified = verify_f1_snippet(command, template_sha, set(F1_TEMPLATE_ALLOWLIST_SHAS))
    if not verified.get("verified") or not verified.get("copyAllowed"):
        raise ValueError("F1 snippet verification failed against F1_TEMPLATE_ALLOWLIST_SHAS")
    return {
        "templateSha256": str(verified["templateSha256"]),
        "renderedSha256": str(verified["renderedSha256"]),
        "command": str(verified["command"]),
    }
