# Community research project. Use at your own risk. No warranty. Provided as is; not affiliated with the author's employer or Microsoft.
"""Flagship 7 zero-spend Tier 1 Local L2 action catalog and hard-excluded 403 actions."""

from __future__ import annotations

import hashlib
import re
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any

from .jcs import canonicalize_jcs

_UUID_RE = re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")

EXCLUDED_ACTIONS: frozenset[str] = frozenset(
    {
        "azure.vm.start",
        "avd.host.restart-agent",
        "intune.device.wipe",
        "intune.device.retire",
        "intune.device.delete",
        "entra.role.assign",
        "entra.ca.modify",
        "azure.resource.delete",
        "m365.tenant.modify",
        "pac.env.delete",
        "pac.env.reset",
    }
)

SECURITY_CRITICAL_SKU_PART_NUMBERS: frozenset[str] = frozenset(
    {
        "AAD_PREMIUM",
        "AAD_PREMIUM_P2",
        "EMSPREMIUM",
        "DEFENDER_ENDPOINT_P1",
        "DEFENDER_ENDPOINT_P2",
        "WIN_DEF_ATP",
        "MDE_SMB",
        "INTUNE_A",
        "SPE_E5",
        "IDENTITY_THREAT_PROTECTION",
    }
)


class ExcludedActionError(PermissionError):
    """Raised with HTTP 403 semantics when an actionId is hard-excluded or unknown."""

    def __init__(self, action_id: str, reason: str) -> None:
        super().__init__(reason)
        self.action_id = action_id
        self.http_status = 403


class ActionParamError(ValueError):
    """Raised when action parameters fail strict type/UUID/enum validation."""


@dataclass(frozen=True)
class ActionDefinition:
    action_id: str
    plane: str
    risk_tier: str
    entity_types: tuple[str, ...]
    required_scopes: tuple[str, ...]
    required_permissions: tuple[str, ...]
    disclosures: tuple[str, ...]
    cost_reducing_only: bool = False
    ephemeral_step_up_scope: str | None = None
    requires_dual_target_confirm: bool = False

    def metadata(self) -> dict[str, Any]:
        return {
            "actionId": self.action_id,
            "plane": self.plane,
            "riskTier": self.risk_tier,
            "entityTypes": list(self.entity_types),
            "requiredScopes": list(self.required_scopes),
            "requiredPermissions": list(self.required_permissions),
            "costReducingOnly": self.cost_reducing_only,
            "ephemeralStepUpScope": self.ephemeral_step_up_scope,
            "requiresDualTargetConfirm": self.requires_dual_target_confirm,
        }


PHASE1_ACTIONS: dict[str, ActionDefinition] = {
    "entra.user.revoke-sessions": ActionDefinition(
        action_id="entra.user.revoke-sessions",
        plane="entra",
        risk_tier="L2-Standard",
        entity_types=("user",),
        required_scopes=("User.RevokeSessions.All",),
        required_permissions=(),
        disclosures=(
            "Existing access tokens remain valid for ~1 hour unless Continuous Access Evaluation (CAE cp1) applies.",
        ),
    ),
    "entra.group.member-change": ActionDefinition(
        action_id="entra.group.member-change",
        plane="entra",
        risk_tier="L2-Standard",
        entity_types=("group",),
        required_scopes=("GroupMember.ReadWrite.All",),
        required_permissions=(),
        disclosures=(
            "Modifies direct membership only; role-assignable, dynamic, CA/PIM/RBAC/licensing-bound, and on-prem synced groups are blocked.",
        ),
        requires_dual_target_confirm=True,
    ),
    "intune.device.sync": ActionDefinition(
        action_id="intune.device.sync",
        plane="intune",
        risk_tier="L2-Light",
        entity_types=("device",),
        required_scopes=("DeviceManagementManagedDevices.PrivilegedOperations.All",),
        required_permissions=(),
        disclosures=(
            "Uses ephemeral step-up PrivilegedOperations token discarded immediately after POST syncDevice.",
        ),
        ephemeral_step_up_scope="DeviceManagementManagedDevices.PrivilegedOperations.All",
    ),
    "m365.user.license-change": ActionDefinition(
        action_id="m365.user.license-change",
        plane="m365",
        risk_tier="L2-Standard",
        entity_types=("user",),
        required_scopes=("LicenseAssignment.ReadWrite.All",),
        required_permissions=(),
        disclosures=(
            "Prepaid seat reassignment only; never purchases new licenses. Security-critical SKU removal is blocked.",
        ),
        requires_dual_target_confirm=True,
    ),
    "avd.host.toggle-drain": ActionDefinition(
        action_id="avd.host.toggle-drain",
        plane="avd",
        risk_tier="L2-Light",
        entity_types=("azure-resource",),
        required_scopes=(),
        required_permissions=("Microsoft.DesktopVirtualization/hostPools/sessionHosts/write",),
        disclosures=(
            "Autoscale standby-VM double-billing risk: draining a session host while Autoscale is enabled may trigger replacement VM spin-up, and Autoscale may override manual drain mode unless an exclusion tag is set on the host pool or VM.",
        ),
    ),
    "azure.vm.deallocate": ActionDefinition(
        action_id="azure.vm.deallocate",
        plane="azure",
        risk_tier="L2-Standard",
        entity_types=("azure-resource",),
        required_scopes=(),
        required_permissions=(
            "Microsoft.Compute/virtualMachines/deallocate/action",
            "Microsoft.Compute/virtualMachines/read",
            "Microsoft.Compute/virtualMachines/instanceView/read",
        ),
        disclosures=(
            "Cost-reducing operation only. Residual managed disk and public IP charges continue while deallocated.",
        ),
        cost_reducing_only=True,
    ),
    "pac.env.toggle-admin-mode": ActionDefinition(
        action_id="pac.env.toggle-admin-mode",
        plane="power-platform",
        risk_tier="L2-Standard",
        entity_types=("pac-environment",),
        required_scopes=(),
        required_permissions=("PowerPlatform.Environment.Administration",),
        disclosures=(
            "Sets Power Platform environment administration mode (AdminMode/Enabled) via argv-only pac CLI.",
        ),
    ),
}

CATALOG_HASH: str = hashlib.sha256(
    canonicalize_jcs({k: v.metadata() for k, v in sorted(PHASE1_ACTIONS.items())}).encode("utf-8")
).hexdigest()


def get_action_definition(action_id: str) -> ActionDefinition:
    """Resolve a flagship Phase 1 action or raise ExcludedActionError (HTTP 403)."""
    if not isinstance(action_id, str) or not action_id.strip():
        raise ExcludedActionError(str(action_id or ""), "Unknown empty actionId (HTTP 403)")
    cleaned = action_id.strip()
    if cleaned in EXCLUDED_ACTIONS:
        raise ExcludedActionError(cleaned, f"Action {cleaned!r} is hard-excluded in Phase 1 (HTTP 403; use F1 CLI backup)")
    defn = PHASE1_ACTIONS.get(cleaned)
    if defn is None:
        raise ExcludedActionError(cleaned, f"Unknown actionId {cleaned!r} rejected by default-deny allowlist (HTTP 403)")
    return defn


def is_excluded_action(action_id: str) -> bool:
    return not isinstance(action_id, str) or action_id.strip() in EXCLUDED_ACTIONS or action_id.strip() not in PHASE1_ACTIONS


def _assert_uuid(val: Any, *, field: str) -> str:
    if not isinstance(val, str) or not _UUID_RE.fullmatch(val.strip()):
        raise ActionParamError(f"Parameter {field!r} must be a canonical UUID")
    return val.strip().lower()


def validate_action_params(action_id: str, params: Mapping[str, Any]) -> dict[str, Any]:
    """Validate and normalize typed parameters for a flagship action."""
    get_action_definition(action_id)
    if not isinstance(params, Mapping):
        raise ActionParamError("params must be a JSON object")

    if action_id == "entra.user.revoke-sessions":
        user_id = _assert_uuid(params.get("userId"), field="userId") if "userId" in params else None
        out: dict[str, Any] = {}
        if user_id:
            out["userId"] = user_id
        return out

    if action_id == "entra.group.member-change":
        group_id = _assert_uuid(params.get("groupId"), field="groupId")
        user_id = _assert_uuid(params.get("userId"), field="userId")
        verb = str(params.get("verb") or "").strip().lower()
        if verb not in ("add", "remove"):
            raise ActionParamError("entra.group.member-change requires verb='add' or 'remove'")
        return {"groupId": group_id, "userId": user_id, "verb": verb}

    if action_id == "intune.device.sync":
        out = {}
        if "deviceId" in params:
            out["deviceId"] = _assert_uuid(params.get("deviceId"), field="deviceId")
        return out

    if action_id == "m365.user.license-change":
        user_id = _assert_uuid(params.get("userId"), field="userId")
        sku_id = _assert_uuid(params.get("skuId"), field="skuId")
        verb = str(params.get("verb") or "").strip().lower()
        if verb not in ("add", "remove", "assign", "unassign"):
            raise ActionParamError("m365.user.license-change requires verb in ('add', 'remove', 'assign', 'unassign')")
        return {"userId": user_id, "skuId": sku_id, "verb": verb}

    if action_id == "avd.host.toggle-drain":
        allow = params.get("allowNewSession")
        if not isinstance(allow, bool):
            raise ActionParamError("avd.host.toggle-drain requires boolean 'allowNewSession'")
        out = {"allowNewSession": allow}
        if "drainTtlMinutes" in params and params["drainTtlMinutes"] is not None:
            ttl = params["drainTtlMinutes"]
            if isinstance(ttl, bool) or not isinstance(ttl, int) or not (1 <= ttl <= 1440):
                raise ActionParamError("drainTtlMinutes must be an integer between 1 and 1440")
            out["drainTtlMinutes"] = ttl
        return out

    if action_id == "azure.vm.deallocate":
        return {}

    if action_id == "pac.env.toggle-admin-mode":
        env_id = _assert_uuid(params.get("environmentId"), field="environmentId")
        state = str(params.get("state") or "").strip()
        if state not in ("AdminMode", "Enabled"):
            raise ActionParamError("pac.env.toggle-admin-mode requires state='AdminMode' or 'Enabled'")
        return {"environmentId": env_id, "state": state}

    raise ExcludedActionError(action_id, "Unhandled action")


def build_rollback_ref(
    action_id: str,
    target_ref: Mapping[str, Any],
    params: Mapping[str, Any],
    before_state: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """Build deterministic rollbackRef matching local-l2-execution/v1 schema."""
    get_action_definition(action_id)
    if action_id == "entra.user.revoke-sessions":
        return {
            "actionId": None,
            "params": None,
            "manualHint": "Session revocation cannot be reversed; user must complete a fresh interactive sign-in.",
        }
    if action_id == "entra.group.member-change":
        verb = str(params.get("verb") or "").lower()
        inverse = "remove" if verb == "add" else "add"
        return {
            "actionId": "entra.group.member-change",
            "params": {
                "groupId": params["groupId"],
                "userId": params["userId"],
                "verb": inverse,
            },
            "manualHint": f"Re-run entra.group.member-change with verb='{inverse}' on group {params['groupId']}.",
        }
    if action_id == "intune.device.sync":
        return {
            "actionId": None,
            "params": None,
            "manualHint": "Device check-in sync is non-destructive; inspect lastSyncDateTime in Intune.",
        }
    if action_id == "m365.user.license-change":
        verb = str(params.get("verb") or "").lower()
        inverse_map = {"add": "remove", "remove": "add", "assign": "unassign", "unassign": "assign"}
        inverse = inverse_map[verb]
        return {
            "actionId": "m365.user.license-change",
            "params": {
                "userId": params["userId"],
                "skuId": params["skuId"],
                "verb": inverse,
            },
            "manualHint": f"Re-run m365.user.license-change with verb='{inverse}' for SKU {params['skuId']}.",
        }
    if action_id == "avd.host.toggle-drain":
        prev_allow = (before_state or {}).get("allowNewSession")
        restore_val = bool(prev_allow) if isinstance(prev_allow, bool) else (not bool(params.get("allowNewSession")))
        return {
            "actionId": "avd.host.toggle-drain",
            "params": {"allowNewSession": restore_val},
            "manualHint": f"Toggle AVD session host allowNewSession back to {str(restore_val).lower()}.",
        }
    if action_id == "azure.vm.deallocate":
        arm_id = str(target_ref.get("resourcePath") or target_ref.get("opaqueRef") or "<vm-arm-id>")
        return {
            "actionId": None,
            "params": None,
            "manualHint": f"Out-of-band start (excluded from Tier 1): az vm start --ids {arm_id}",
        }
    if action_id == "pac.env.toggle-admin-mode":
        cur_state = str(params.get("state") or "Enabled")
        inverse_state = "AdminMode" if cur_state == "Enabled" else "Enabled"
        return {
            "actionId": "pac.env.toggle-admin-mode",
            "params": {"environmentId": params["environmentId"], "state": inverse_state},
            "manualHint": f"Run out-of-band or via Workbench: pac admin set-runtime-state --environment {params['environmentId']} --runtime-state {inverse_state}",
        }
    return {"actionId": None, "params": None, "manualHint": "Manual remediation required."}
