# Community research project. Use at your own risk. No warranty. Provided as is; not affiliated with the author's employer or Microsoft.
"""Tests for Phase 1 additive contract schemas and sovereign cloud profiles."""

from __future__ import annotations

import copy
import hashlib
import json
import sys
import unittest
import uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT / "mcp_server") not in sys.path:
    sys.path.insert(0, str(ROOT / "mcp_server"))

from avd_swarm_mcp import contracts

PLANE_KEYS = ("azure", "avd", "entra", "intune", "m365", "power-platform")
CLOUD_IDS = ("commercial", "usgov-gcc", "usgov-gcchigh", "usgov-dod")
FLAGSHIP_ACTIONS = (
    "entra.user.revoke-sessions",
    "entra.group.member-change",
    "intune.device.sync",
    "m365.user.license-change",
    "avd.host.toggle-drain",
    "azure.vm.deallocate",
    "pac.env.toggle-admin-mode",
)
PHASE1_SCHEMA_VERSIONS = (
    "tenant-profile/v1",
    "five-plane-posture/v1",
    "entity-360/v1",
    "local-l2-plan/v1",
    "local-l2-execution/v1",
)


def _sha256_hex(label: str) -> str:
    return hashlib.sha256(label.encode("utf-8")).hexdigest()


def _synthetic_uuid(label: str) -> str:
    return str(uuid.uuid5(uuid.NAMESPACE_URL, f"https://contoso.example/{label}"))


def _wrap_envelope(schema_version: str, payload: dict) -> dict:
    return {
        "schemaVersion": schema_version,
        "artifactId": f"phase1-{schema_version.replace('/', '-')}",
        "layer": 0,
        "runtimeTier": "local",
        "tokenCost": 0,
        "generatedAtUtc": "2027-01-01T20:00:00Z",
        "provenance": [
            {
                "source": "workbench-core",
                "ref": "phase1-test",
                "sha256Prefix": _sha256_hex(schema_version)[:12],
            }
        ],
        "meta": {
            "scrubberVersion": "1.0.0",
            "egressMode": "redacted",
            "untrusted": True,
        },
        "redacted": True,
        "_untrusted": True,
        "payload": payload,
    }


def _valid_tenant_profile() -> dict:
    return {
        "profileId": "contoso-gcc-high",
        "label": "Contoso USGov GCC High",
        "cloud": "usgov-gcchigh",
        "badgeColorToken": "--wb-cloud-gcchigh",
        "authMode": "cli-broker",
        "publicClientId": None,
        "enabledPlanes": list(PLANE_KEYS),
        "aiMode": "deterministic",
        "tenantHash": f"sha256:{_sha256_hex('tenant-a')}",
        "active": True,
        "createdAtUtc": "2027-01-01T20:00:00Z",
        "updatedAtUtc": "2027-01-01T20:00:00Z",
    }


def _valid_five_plane_posture() -> dict:
    planes = {}
    for idx, plane in enumerate(PLANE_KEYS):
        planes[plane] = {
            "status": "ok" if idx < 5 else "degraded",
            "collectedAtUtc": "2027-01-01T20:00:00Z",
            "gapCount": idx,
            "degradedReason": None if idx < 5 else "Timeout querying optional telemetry",
            "summaryCounters": {"total": 10 + idx, "healthy": 10},
        }
    return {
        "profileId": "contoso-commercial",
        "cloud": "commercial",
        "tenantHash": _sha256_hex("tenant-comm"),
        "collectedAtUtc": "2027-01-01T20:00:00Z",
        "planes": planes,
    }


def _valid_entity_360() -> dict:
    return {
        "profileId": "contoso-commercial",
        "cloud": "commercial",
        "tenantHash": _sha256_hex("tenant-comm"),
        "collectedAtUtc": "2027-01-01T20:00:00Z",
        "entityType": "user",
        "opaqueRef": f"user:{_synthetic_uuid('user-alice')}",
        "planeSections": {
            "entra": {
                "status": "ok",
                "collectedAtUtc": "2027-01-01T20:00:00Z",
                "summary": {"accountEnabled": True, "mfaRegistered": True},
                "reason": None,
            },
            "intune": {
                "status": "missing-scope",
                "collectedAtUtc": "2027-01-01T20:00:00Z",
                "summary": {},
                "reason": "DeviceManagementManagedDevices.Read.All not consented",
            },
        },
        "availableActions": [
            "entra.user.revoke-sessions",
            "m365.user.license-change",
        ],
    }


def _valid_local_l2_plan() -> dict:
    plan_hash = _sha256_hex("plan-1")
    return {
        "planId": "l2p-20270101-0001",
        "planHash64": plan_hash,
        "profileId": "contoso-commercial",
        "cloud": "commercial",
        "tenantHash": _sha256_hex("tenant-comm"),
        "operator": "operator@contoso.com",
        "catalogHash": _sha256_hex("catalog-v1"),
        "actionId": "avd.host.toggle-drain",
        "riskTier": "L2-Light",
        "targetRef": {
            "entityType": "azure-resource",
            "opaqueRef": "host:hp-prod-01/sh-01",
            "displayLabel": "sh-01 (hp-prod-01)",
            "resourcePath": "/subscriptions/00000000-0000-0000-0000-000000000000/resourceGroups/rg-avd/providers/Microsoft.DesktopVirtualization/hostPools/hp-prod-01/sessionHosts/sh-01",
        },
        "params": {"allowNewSession": False, "drainTtlMinutes": 60},
        "beforeState": {"allowNewSession": True, "activeSessions": 0},
        "preconditions": [
            {
                "name": "canaryHoldTag",
                "status": "pass",
                "blocking": False,
                "detail": "No canary or quarantine hold tag present.",
            }
        ],
        "cliBackup": {
            "templateSha256": _sha256_hex("tpl-drain"),
            "renderedSha256": _sha256_hex("cmd-drain"),
            "command": "Update-AzWvdSessionHost -ResourceGroupName rg-avd -HostPoolName hp-prod-01 -Name sh-01 -AllowNewSession:$false",
        },
        "handoff": {
            "loopbackUrl": f"http://127.0.0.1:49152/#plan/{plan_hash}",
            "cliConfirmCommand": f"avd-workbench execute --plan-hash {plan_hash}",
        },
        "expiresAtUtc": "2027-01-01T20:15:00Z",
        "jti": "jti_0123456789abcdef0123456789",
        "approvable": False,
    }


def _valid_local_l2_execution() -> dict:
    return {
        "executionId": "l2e-20270101-0001",
        "jti": "jti_0123456789abcdef0123456789",
        "profileId": "contoso-commercial",
        "cloud": "commercial",
        "tenantHash": _sha256_hex("tenant-comm"),
        "operator": "operator@contoso.com",
        "planHash64": _sha256_hex("plan-1"),
        "actionId": "avd.host.toggle-drain",
        "riskTier": "L2-Light",
        "targetRef": {
            "entityType": "azure-resource",
            "opaqueRef": "host:hp-prod-01/sh-01",
            "displayLabel": "sh-01 (hp-prod-01)",
        },
        "preconditionStatus": "passed",
        "beforeSummary": {"allowNewSession": True},
        "afterSummary": {"allowNewSession": False},
        "verifyStatus": "verified",
        "rollbackRef": {
            "actionId": "avd.host.toggle-drain",
            "params": {"allowNewSession": True},
            "manualHint": "Set allowNewSession back to true via Portal or az desktopvirtualization.",
        },
        "executedAtUtc": "2027-01-01T20:01:00Z",
    }


class Phase1CloudProfilesTests(unittest.TestCase):
    def test_cloud_profiles_endpoints_and_c26_mapping(self) -> None:
        doc = json.loads((ROOT / "contracts/cloud-profiles.v1.json").read_text(encoding="utf-8"))
        c26 = json.loads((ROOT / "contracts/cloud-environments.json").read_text(encoding="utf-8"))
        bindings = json.loads((ROOT / "contracts/c26-bindings.json").read_text(encoding="utf-8"))

        self.assertEqual(doc["schema"], "avd-cloud-profiles/v1")
        self.assertEqual(
            doc["c26Map"],
            {
                "commercial": "commercial",
                "usgov-gcc": "usgov",
                "usgov-gcchigh": "usgov",
                "usgov-dod": "usgov",
            },
        )
        self.assertEqual(tuple(doc["profiles"].keys()), CLOUD_IDS)

        expected_profiles = {
            "commercial": {
                "loginHost": "login.microsoftonline.com",
                "authorityBase": "https://login.microsoftonline.com",
                "armEndpoint": "https://management.azure.com/",
                "graphEndpoint": "https://graph.microsoft.com",
                "bapEndpoint": "https://api.bap.microsoft.com",
                "azCloud": "AzureCloud",
                "pacCloud": "Public",
                "c26Cloud": "commercial",
                "logAnalyticsHost": "api.loganalytics.io",
                "avdBrokerHost": "rdbroker.wvd.microsoft.com",
                "portalOrigins": {
                    "azure": "https://portal.azure.com",
                    "avd": "https://portal.azure.com",
                    "entra": "https://entra.microsoft.com",
                    "intune": "https://intune.microsoft.com",
                    "m365": "https://admin.microsoft.com",
                    "power-platform": "https://admin.powerplatform.microsoft.com",
                },
            },
            "usgov-gcc": {
                "loginHost": "login.microsoftonline.com",
                "authorityBase": "https://login.microsoftonline.com",
                "armEndpoint": "https://management.azure.com/",
                "graphEndpoint": "https://graph.microsoft.com",
                "bapEndpoint": "https://gov.api.bap.microsoft.us",
                "azCloud": "AzureCloud",
                "pacCloud": "UsGov",
                "c26Cloud": "usgov",
                "logAnalyticsHost": "api.loganalytics.io",
                "avdBrokerHost": "rdbroker.wvd.microsoft.com",
                "portalOrigins": {
                    "azure": "https://portal.azure.com",
                    "avd": "https://portal.azure.com",
                    "entra": "https://entra.microsoft.com",
                    "intune": "https://intune.microsoft.com",
                    "m365": "https://admin.microsoft.com",
                    "power-platform": "https://gcc.admin.powerplatform.microsoft.us",
                },
            },
            "usgov-gcchigh": {
                "loginHost": "login.microsoftonline.us",
                "authorityBase": "https://login.microsoftonline.us",
                "armEndpoint": "https://management.usgovcloudapi.net/",
                "graphEndpoint": "https://graph.microsoft.us",
                "bapEndpoint": "https://high.api.bap.microsoft.us",
                "azCloud": "AzureUSGovernment",
                "pacCloud": "UsGovHigh",
                "c26Cloud": "usgov",
                "logAnalyticsHost": "api.loganalytics.us",
                "avdBrokerHost": "rdbroker.wvd.azure.us",
                "portalOrigins": {
                    "azure": "https://portal.azure.us",
                    "avd": "https://portal.azure.us",
                    "entra": "https://entra.microsoft.us",
                    "intune": "https://intune.microsoft.us",
                    "m365": "https://portal.office365.us",
                    "power-platform": "https://high.admin.powerplatform.microsoft.us",
                },
            },
            "usgov-dod": {
                "loginHost": "login.microsoftonline.us",
                "authorityBase": "https://login.microsoftonline.us",
                "armEndpoint": "https://management.usgovcloudapi.net/",
                "graphEndpoint": "https://dod-graph.microsoft.us",
                "bapEndpoint": "https://api.bap.appsplatform.us",
                "azCloud": "AzureUSGovernment",
                "pacCloud": "UsGovDod",
                "c26Cloud": "usgov",
                "logAnalyticsHost": "api.loganalytics.us",
                "avdBrokerHost": "rdbroker.wvd.azure.us",
                "portalOrigins": {
                    "azure": "https://portal.azure.us",
                    "avd": "https://portal.azure.us",
                    "entra": "https://entra.microsoft.us",
                    "intune": "https://intune.microsoft.us",
                    "m365": "https://portal.apps.mil",
                    "power-platform": "https://admin.appsplatform.us",
                },
            },
        }

        for cloud_id, expected in expected_profiles.items():
            profile = doc["profiles"][cloud_id]
            self.assertEqual(profile, expected)
            self.assertEqual(profile["authorityBase"], f"https://{profile['loginHost']}")
            self.assertEqual(profile["c26Cloud"], doc["c26Map"][cloud_id])
            self.assertIn(profile["c26Cloud"], c26["clouds"])
            self.assertIn(profile["c26Cloud"], bindings["bindings"])


class Phase1ArtifactSchemaTests(unittest.TestCase):
    def setUp(self) -> None:
        self.registry = contracts.ArtifactSchemaRegistry(ROOT)

    def test_envelope_registers_all_18_schemas(self) -> None:
        enum_values = self.registry.envelope_schema["properties"]["schemaVersion"]["enum"]
        self.assertEqual(len(enum_values), 18)
        for schema_version in (*PHASE1_SCHEMA_VERSIONS, "witness-verdict/v1", "clickops-runbook/v1"):
            self.assertIn(schema_version, enum_values)
            self.assertIn(schema_version, self.registry.payload_schemas)

    def test_valid_phase1_envelopes_pass(self) -> None:
        # tenant-profile/v1 (both auth modes & ai modes)
        self.registry.validate_envelope(_wrap_envelope("tenant-profile/v1", _valid_tenant_profile()))
        byo_profile = _valid_tenant_profile()
        byo_profile["cloud"] = "usgov-dod"
        byo_profile["authMode"] = "byo-public-client"
        byo_profile["publicClientId"] = _synthetic_uuid("public-client-app")
        byo_profile["aiMode"] = "local-ollama"
        self.registry.validate_envelope(_wrap_envelope("tenant-profile/v1", byo_profile))

        # five-plane-posture/v1
        self.registry.validate_envelope(_wrap_envelope("five-plane-posture/v1", _valid_five_plane_posture()))

        # entity-360/v1
        self.registry.validate_envelope(_wrap_envelope("entity-360/v1", _valid_entity_360()))

        # local-l2-plan/v1 across all 7 flagship actions
        for action_id in FLAGSHIP_ACTIONS:
            plan = _valid_local_l2_plan()
            plan["actionId"] = action_id
            plan["riskTier"] = "L2-Light" if action_id in {"intune.device.sync", "avd.host.toggle-drain"} else "L2-Standard"
            self.registry.validate_envelope(_wrap_envelope("local-l2-plan/v1", plan))

        # local-l2-execution/v1 with verified state & manual-only rollback
        self.registry.validate_envelope(_wrap_envelope("local-l2-execution/v1", _valid_local_l2_execution()))
        manual_exec = _valid_local_l2_execution()
        manual_exec["actionId"] = "azure.vm.deallocate"
        manual_exec["riskTier"] = "L2-Standard"
        manual_exec["afterSummary"] = None
        manual_exec["verifyStatus"] = "pending"
        manual_exec["rollbackRef"] = {
            "actionId": None,
            "params": None,
            "manualHint": "az vm start --ids /subscriptions/...",
        }
        self.registry.validate_envelope(_wrap_envelope("local-l2-execution/v1", manual_exec))

    def test_invalid_tenant_profile_rejected(self) -> None:
        cases = [
            {**_valid_tenant_profile(), "aiMode": "byo-cloud"},
            {**_valid_tenant_profile(), "cloud": "usgov-high"},
            {**_valid_tenant_profile(), "enabledPlanes": ["azure", "azure"]},
            {**_valid_tenant_profile(), "enabledPlanes": ["azure", "win365"]},
            {**_valid_tenant_profile(), "enabledPlanes": []},
            {**_valid_tenant_profile(), "clientSecret": "never-allowed"},
            {**_valid_tenant_profile(), "token": "never-allowed"},
            {**_valid_tenant_profile(), "publicClientId": "not-a-uuid"},
        ]
        for bad in cases:
            with self.assertRaises(contracts.SchemaValidationError, msg=repr(bad)):
                self.registry.validate_envelope(_wrap_envelope("tenant-profile/v1", bad))

    def test_invalid_five_plane_posture_rejected(self) -> None:
        missing_plane = _valid_five_plane_posture()
        del missing_plane["planes"]["power-platform"]

        extra_plane = _valid_five_plane_posture()
        extra_plane["planes"]["win365"] = copy.deepcopy(extra_plane["planes"]["avd"])

        bad_status = _valid_five_plane_posture()
        bad_status["planes"]["azure"]["status"] = "unknown-status"

        negative_gap = _valid_five_plane_posture()
        negative_gap["planes"]["entra"]["gapCount"] = -1

        extra_prop = _valid_five_plane_posture()
        extra_prop["unexpected"] = True

        for bad in (missing_plane, extra_plane, bad_status, negative_gap, extra_prop):
            with self.assertRaises(contracts.SchemaValidationError, msg=repr(bad)):
                self.registry.validate_envelope(_wrap_envelope("five-plane-posture/v1", bad))

    def test_invalid_entity_360_rejected(self) -> None:
        bad_entity = _valid_entity_360()
        bad_entity["entityType"] = "subscription"

        bad_plane_key = _valid_entity_360()
        bad_plane_key["planeSections"]["invalid-plane"] = copy.deepcopy(bad_plane_key["planeSections"]["entra"])

        bad_section_status = _valid_entity_360()
        bad_section_status["planeSections"]["entra"]["status"] = "degraded"

        bad_action = _valid_entity_360()
        bad_action["availableActions"] = ["azure.vm.start"]

        too_many_actions = _valid_entity_360()
        too_many_actions["availableActions"] = list(FLAGSHIP_ACTIONS) + ["entra.user.revoke-sessions"]

        extra_prop = _valid_entity_360()
        extra_prop["rawToken"] = "x"

        for bad in (bad_entity, bad_plane_key, bad_section_status, bad_action, too_many_actions, extra_prop):
            with self.assertRaises(contracts.SchemaValidationError, msg=repr(bad)):
                self.registry.validate_envelope(_wrap_envelope("entity-360/v1", bad))

    def test_invalid_local_l2_plan_rejected(self) -> None:
        for excluded in ("azure.vm.start", "avd.host.restart-agent", "intune.device.wipe"):
            bad = _valid_local_l2_plan()
            bad["actionId"] = excluded
            with self.assertRaises(contracts.SchemaValidationError, msg=excluded):
                self.registry.validate_envelope(_wrap_envelope("local-l2-plan/v1", bad))

        bad_tier = {**_valid_local_l2_plan(), "riskTier": "L3"}
        bad_hash = {**_valid_local_l2_plan(), "planHash64": "abcd"}
        bad_id = {**_valid_local_l2_plan(), "planId": "bad-01"}
        bad_extra = {**_valid_local_l2_plan(), "extra": 1}

        bad_precond = _valid_local_l2_plan()
        bad_precond["preconditions"][0]["status"] = "maybe"

        for bad in (bad_tier, bad_hash, bad_id, bad_extra, bad_precond):
            with self.assertRaises(contracts.SchemaValidationError, msg=repr(bad)):
                self.registry.validate_envelope(_wrap_envelope("local-l2-plan/v1", bad))

    def test_invalid_local_l2_execution_rejected(self) -> None:
        bad_verify = {**_valid_local_l2_execution(), "verifyStatus": "bogus"}
        bad_precond = {**_valid_local_l2_execution(), "preconditionStatus": "skipped"}
        bad_action = {**_valid_local_l2_execution(), "actionId": "azure.vm.start"}
        bad_id = {**_valid_local_l2_execution(), "executionId": "exec-1"}
        bad_extra = {**_valid_local_l2_execution(), "extra": 1}

        bad_rollback = _valid_local_l2_execution()
        bad_rollback["rollbackRef"]["actionId"] = "azure.vm.start"

        for bad in (bad_verify, bad_precond, bad_action, bad_id, bad_extra, bad_rollback):
            with self.assertRaises(contracts.SchemaValidationError, msg=repr(bad)):
                self.registry.validate_envelope(_wrap_envelope("local-l2-execution/v1", bad))


if __name__ == "__main__":
    unittest.main()
