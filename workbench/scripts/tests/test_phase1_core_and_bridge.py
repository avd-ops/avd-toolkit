# Community research project. Use at your own risk. No warranty. Provided as is; not affiliated with the author's employer or Microsoft.
"""Hermetic tests for Milestone 2: workbench_core engine and hardened Tier 1 local_bridge."""

from __future__ import annotations

import base64
import hashlib
import json
import os
import stat
import subprocess
import sys
import tempfile
import threading
import unittest
import urllib.error
import urllib.parse
import urllib.request
import uuid
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
for _p in (ROOT, ROOT / "buddy", ROOT / "scripts", ROOT / "mcp_server", ROOT / "gate"):
    if str(_p) not in sys.path:
        sys.path.insert(0, str(_p))

import local_bridge
from avd_swarm_mcp import contracts, egress

from workbench_core import CLOUD_IDS, PLANE_KEYS
from workbench_core.action_catalog import (
    CATALOG_HASH,
    EXCLUDED_ACTIONS,
    ActionParamError,
    ExcludedActionError,
)
from workbench_core.adapters import (
    AVD_SESSION_HOST_ARM_RE,
    AZURE_VM_ARM_RE,
    ConflictDriftError,
    HttpResponse,
    PreconditionBlockedError,
    SubprocessArgError,
    WorkbenchAdapterFabric,
    build_parameterized_kql_payload,
    build_parameterized_odata_url,
    run_cli_argv,
    validate_arm_id,
    validate_cli_value,
)
from workbench_core.audit import AuditLog, AuditSecurityError
from workbench_core.auth import (
    INTUNE_STEP_UP_SCOPE,
    AuthError,
    AzCliTokenBroker,
    CrossCliParityError,
    JwtValidationError,
    MemoryTokenBroker,
    classify_auth_challenge,
    ephemeral_intune_step_up,
    validate_jwt_claims,
    verify_cross_cli_parity,
)
from workbench_core.executor import (
    ConfirmationError,
    LocalL2Executor,
    PlanConflictError,
)
from workbench_core.jcs import (
    LOCAL_L2_HASH_FIELDS,
    canonicalize_jcs,
    compute_local_l2_plan_hash64,
    verify_plan_hash64,
)
from workbench_core.profiles import (
    LocalOllamaUrlError,
    ProfileError,
    ProfileStore,
    assert_runtime_byo_cloud_non_sticky,
    default_tenant_hash,
    load_cloud_profile,
    probe_local_ollama,
    resolve_c26_cloud,
    validate_local_ollama_url,
)


def _synthetic_uuid(label: str) -> str:
    return str(uuid.uuid5(uuid.NAMESPACE_URL, f"https://contoso.example/{label}"))


def _sha256_hex(label: str) -> str:
    return hashlib.sha256(label.encode("utf-8")).hexdigest()


def _make_jwt(claims: dict) -> str:
    hdr = base64.urlsafe_b64encode(json.dumps({"alg": "RS256", "typ": "JWT"}).encode("utf-8")).rstrip(b"=").decode("ascii")
    pay = base64.urlsafe_b64encode(json.dumps(claims).encode("utf-8")).rstrip(b"=").decode("ascii")
    sig = base64.urlsafe_b64encode(b"synthetic-signature").rstrip(b"=").decode("ascii")
    return f"{hdr}.{pay}.{sig}"


def _wrap_envelope(schema_version: str, payload: dict) -> dict:
    return {
        "schemaVersion": schema_version,
        "artifactId": f"test-{schema_version.replace('/', '-')}",
        "layer": 0,
        "runtimeTier": "local",
        "tokenCost": 0,
        "generatedAtUtc": "2027-01-01T20:00:00Z",
        "provenance": [{"source": "workbench-core", "ref": "hermetic-test", "sha256Prefix": _sha256_hex(schema_version)[:12]}],
        "meta": {"scrubberVersion": "1.0.0", "egressMode": "redacted", "untrusted": True},
        "redacted": True,
        "_untrusted": True,
        "payload": payload,
    }


def _http_req(
    base_url: str,
    path: str,
    *,
    method: str = "GET",
    body: dict | None = None,
    headers: dict[str, str] | None = None,
) -> tuple[int, dict[str, str], bytes]:
    req_headers = dict(headers or {})
    data = None
    if body is not None:
        data = json.dumps(body).encode("utf-8")
        req_headers["Content-Type"] = "application/json"
    req = urllib.request.Request(base_url + path, data=data, headers=req_headers, method=method)
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    try:
        with opener.open(req, timeout=5) as resp:
            return resp.status, {k.lower(): v for k, v in resp.headers.items()}, resp.read()
    except urllib.error.HTTPError as err:
        return err.code, {k.lower(): v for k, v in err.headers.items()}, err.read()


class FakePlaneTransport:
    """In-memory deterministic transport simulating Graph, ARM, and BAP across all 4 clouds."""

    def __init__(self) -> None:
        self.calls: list[tuple[str, str, dict[str, str], Any]] = []
        self.sub_id = _synthetic_uuid("sub-1")
        self.user_id = _synthetic_uuid("target-user")
        self.operator_oid = _synthetic_uuid("operator-oid")
        self.group_id = _synthetic_uuid("target-group")
        self.device_id = _synthetic_uuid("target-device")
        self.sku_id = _synthetic_uuid("sku-m365-e3")
        self.sec_sku_id = _synthetic_uuid("sku-aad-p2")
        self.pac_env_id = _synthetic_uuid("pac-env-1")
        self.vm_arm = (
            f"/subscriptions/{self.sub_id}/resourceGroups/rg-avd/providers/"
            "Microsoft.Compute/virtualMachines/vm-avd-01"
        )
        self.sh_arm = (
            f"/subscriptions/{self.sub_id}/resourceGroups/rg-avd/providers/"
            "Microsoft.DesktopVirtualization/hostPools/hp-prod/sessionHosts/sh-01"
        )
        self.rate_limit_once = False
        self.etag_override: str | None = None
        self.user_sign_in_valid_from = "2027-01-01T10:00:00Z"
        self.group_members: set[str] = set()
        self.group_props: dict[str, Any] = {
            "id": self.group_id,
            "displayName": "grp-avd-users",
            "isAssignableToRole": False,
            "groupTypes": [],
            "onPremisesSyncEnabled": False,
            "assignedLicenses": [],
            "boundToConditionalAccess": False,
            "boundToPim": False,
            "boundToRbac": False,
        }
        self.user_break_glass = False
        self.device_last_sync = "2027-01-01T12:00:00Z"
        self.assigned_skus: set[str] = set()
        self.spare_seats = 3
        self.usage_location = "US"
        self.sh_allow_new = True
        self.sh_tags: dict[str, str] = {}
        self.vm_power_state = "PowerState/running"
        self.vm_avd_sessions: int | None = 0
        self.vm_avd_drained = True
        self.vm_avd_backed = True
        self.vm_least_priv: bool | None = True
        self.vm_tags: dict[str, str] = {}
        self.pac_runtime_state = "Enabled"
        self.etag_seq = 1
        self.raise_timeout_for: set[str] = set()
        self.return_403_for: set[str] = set()

    def current_etag(self) -> str:
        return self.etag_override or f'"etag-{self.etag_seq}"'

    def request(
        self,
        method: str,
        url: str,
        *,
        headers: dict[str, str] | None = None,
        json_body: Any = None,
        timeout_s: float = 4.0,
    ) -> HttpResponse:
        hdrs = {k.lower(): v for k, v in (headers or {}).items()}
        self.calls.append((method, url, hdrs, json_body))

        for marker in self.raise_timeout_for:
            if marker in url:
                raise TimeoutError(f"Simulated timeout on {url}")
        for marker in self.return_403_for:
            if marker in url:
                return HttpResponse(403, {}, json.dumps({"error": {"code": "Authorization_RequestDenied"}}).encode("utf-8"))

        if self.rate_limit_once:
            self.rate_limit_once = False
            return HttpResponse(429, {"Retry-After": "0.05"}, b"{}")

        parsed = urllib.parse.urlsplit(url)
        path = parsed.path

        # Subscriptions / posture
        if path == "/subscriptions":
            return HttpResponse(200, {}, json.dumps({"value": [{"subscriptionId": self.sub_id}]}).encode("utf-8"))
        if path == "/resources":
            return HttpResponse(200, {}, json.dumps({"value": [{"id": self.vm_arm, "name": "vm-avd-01"}]}).encode("utf-8"))
        if path == "/providers/Microsoft.DesktopVirtualization/hostPools":
            return HttpResponse(200, {}, json.dumps({"value": [{"id": self.sh_arm.rsplit("/sessionHosts/", 1)[0], "name": "hp-prod"}]}).encode("utf-8"))
        if path == "/v1.0/organization":
            return HttpResponse(200, {}, json.dumps({"value": [{"id": _synthetic_uuid("tenant-comm"), "displayName": "Contoso"}]}).encode("utf-8"))

        # Entra user
        if path in (f"/v1.0/users/{self.user_id}", f"/v1.0/users/{self.operator_oid}") and method == "GET":
            return HttpResponse(
                200,
                {"ETag": self.current_etag()},
                json.dumps(
                    {
                        "id": self.user_id,
                        "displayName": "BreakGlass Admin" if self.user_break_glass else "Alice Contoso",
                        "isBreakGlass": self.user_break_glass,
                        "signInSessionsValidFromDateTime": self.user_sign_in_valid_from,
                        "usageLocation": self.usage_location,
                        "assignedLicenses": [{"skuId": s} for s in sorted(self.assigned_skus)],
                    }
                ).encode("utf-8"),
            )
        if path == f"/v1.0/users/{self.user_id}/revokeSignInSessions" and method == "POST":
            if hdrs.get("if-match") and hdrs["if-match"] != self.current_etag():
                return HttpResponse(412, {}, b"{}")
            self.user_sign_in_valid_from = "2027-01-01T20:05:00Z"
            return HttpResponse(200, {}, json.dumps({"value": True}).encode("utf-8"))
        if path == f"/v1.0/users/{self.user_id}/assignLicense" and method == "POST":
            if hdrs.get("if-match") and hdrs["if-match"] != self.current_etag():
                return HttpResponse(412, {}, b"{}")
            for item in (json_body or {}).get("addLicenses") or []:
                self.assigned_skus.add(str(item["skuId"]).lower())
            for sid in (json_body or {}).get("removeLicenses") or []:
                self.assigned_skus.discard(str(sid).lower())
            return HttpResponse(200, {}, b"{}")
        if path == "/v1.0/users" and method == "GET":
            return HttpResponse(200, {}, json.dumps({"value": [{"id": self.user_id, "displayName": "Alice Contoso"}]}).encode("utf-8"))

        # Entra group
        if path == f"/v1.0/groups/{self.group_id}" and method == "GET":
            return HttpResponse(200, {"ETag": self.current_etag()}, json.dumps(self.group_props).encode("utf-8"))
        if path == f"/v1.0/groups/{self.group_id}/members" and method == "GET":
            qs = urllib.parse.parse_qs(parsed.query)
            flt = (qs.get("$filter") or [""])[0]
            if "id eq '" in flt:
                target_uid = flt.split("id eq '", 1)[1].split("'", 1)[0].lower()
                matched = [{"id": target_uid}] if target_uid in self.group_members else []
                return HttpResponse(200, {}, json.dumps({"value": matched}).encode("utf-8"))
            return HttpResponse(200, {}, json.dumps({"value": [{"id": m} for m in sorted(self.group_members)]}).encode("utf-8"))
        if path == f"/v1.0/groups/{self.group_id}/members/$ref" and method == "POST":
            uid = str((json_body or {}).get("@odata.id") or "").rsplit("/", 1)[-1].lower()
            self.group_members.add(uid)
            return HttpResponse(204, {}, b"")
        if path == f"/v1.0/groups/{self.group_id}/members/{self.user_id}/$ref" and method == "DELETE":
            self.group_members.discard(self.user_id)
            return HttpResponse(204, {}, b"")
        if path == "/v1.0/groups" and method == "GET":
            return HttpResponse(200, {}, json.dumps({"value": [self.group_props]}).encode("utf-8"))

        # Intune
        if path == "/v1.0/deviceManagement/managedDevices" and method == "GET":
            return HttpResponse(200, {}, json.dumps({"value": [{"id": self.device_id, "deviceName": "cpc-alice-01", "complianceState": "compliant"}]}).encode("utf-8"))
        if path == f"/v1.0/deviceManagement/managedDevices/{self.device_id}" and method == "GET":
            return HttpResponse(
                200,
                {"ETag": self.current_etag()},
                json.dumps({"id": self.device_id, "deviceName": "cpc-alice-01", "lastSyncDateTime": self.device_last_sync}).encode("utf-8"),
            )
        if path == f"/v1.0/deviceManagement/managedDevices/{self.device_id}/syncDevice" and method == "POST":
            self.device_last_sync = "2027-01-01T20:06:00Z"
            return HttpResponse(204, {}, b"")

        # M365 subscribedSkus
        if path == "/v1.0/subscribedSkus" and method == "GET":
            return HttpResponse(
                200,
                {},
                json.dumps(
                    {
                        "value": [
                            {
                                "skuId": self.sku_id,
                                "skuPartNumber": "ENTERPRISEPACK",
                                "prepaidUnits": {"enabled": 10},
                                "consumedUnits": 10 - self.spare_seats,
                            },
                            {
                                "skuId": self.sec_sku_id,
                                "skuPartNumber": "AAD_PREMIUM_P2",
                                "prepaidUnits": {"enabled": 10},
                                "consumedUnits": 5,
                            },
                        ]
                    }
                ).encode("utf-8"),
            )

        # AVD session host
        if path.lower() == self.sh_arm.lower():
            if method == "GET":
                return HttpResponse(
                    200,
                    {"ETag": self.current_etag()},
                    json.dumps(
                        {
                            "id": self.sh_arm,
                            "tags": self.sh_tags,
                            "properties": {"allowNewSession": self.sh_allow_new, "sessions": 0, "status": "Available"},
                        }
                    ).encode("utf-8"),
                )
            if method == "PATCH":
                if hdrs.get("if-match") and hdrs["if-match"] != self.current_etag():
                    return HttpResponse(412, {}, b"{}")
                self.sh_allow_new = bool((json_body or {}).get("properties", {}).get("allowNewSession"))
                return HttpResponse(200, {}, b"{}")

        # Azure VM
        if path.lower() == self.vm_arm.lower() and method == "GET":
            return HttpResponse(
                200,
                {"ETag": self.current_etag()},
                json.dumps(
                    {
                        "id": self.vm_arm,
                        "name": "vm-avd-01",
                        "location": "eastus",
                        "tags": self.vm_tags,
                        "avdBacked": self.vm_avd_backed,
                        "avdActiveSessions": self.vm_avd_sessions,
                        "avdDrained": self.vm_avd_drained,
                        "leastPrivilegeVerified": self.vm_least_priv,
                        "properties": {"instanceView": {"statuses": [{"code": self.vm_power_state}]}},
                    }
                ).encode("utf-8"),
            )
        if path.lower() == f"{self.vm_arm}/deallocate".lower() and method == "POST":
            if hdrs.get("if-match") and hdrs["if-match"] != self.current_etag():
                return HttpResponse(412, {}, b"{}")
            self.vm_power_state = "PowerState/deallocated"
            return HttpResponse(202, {}, b"{}")
        if path.lower() == f"{self.vm_arm}/instanceView".lower() and method == "GET":
            return HttpResponse(200, {}, json.dumps({"statuses": [{"code": self.vm_power_state}]}).encode("utf-8"))

        # Power Platform BAP
        if path == "/providers/Microsoft.BusinessAppPlatform/scopes/admin/environments" and method == "GET":
            return HttpResponse(
                200,
                {},
                json.dumps(
                    {
                        "value": [
                            {
                                "name": self.pac_env_id,
                                "properties": {"displayName": "Contoso Prod Env", "states": {"runtime": {"id": self.pac_runtime_state}}},
                            }
                        ]
                    }
                ).encode("utf-8"),
            )
        if path == f"/providers/Microsoft.BusinessAppPlatform/scopes/admin/environments/{self.pac_env_id}" and method == "GET":
            return HttpResponse(
                200,
                {"ETag": self.current_etag()},
                json.dumps(
                    {
                        "name": self.pac_env_id,
                        "properties": {"displayName": "Contoso Prod Env", "states": {"runtime": {"id": self.pac_runtime_state}}},
                    }
                ).encode("utf-8"),
            )

        return HttpResponse(404, {}, b"{}")


def _provision_broker_for_cloud(
    broker: MemoryTokenBroker,
    profile: dict,
    transport: FakePlaneTransport,
    *,
    contracts_dir: Path,
) -> None:
    c_prof = load_cloud_profile(profile["cloud"], contracts_dir)
    pid = profile["profileId"]
    tid = _synthetic_uuid(f"tid-{pid}")
    now = int(datetime.now(UTC).timestamp())

    for resource, scopes in (
        (c_prof["armEndpoint"].rstrip("/"), ()),
        (c_prof["graphEndpoint"].rstrip("/"), ()),
        (c_prof["graphEndpoint"].rstrip("/"), ("User.RevokeSessions.All",)),
        (c_prof["graphEndpoint"].rstrip("/"), ("GroupMember.ReadWrite.All",)),
        (c_prof["graphEndpoint"].rstrip("/"), ("LicenseAssignment.ReadWrite.All",)),
        (c_prof["graphEndpoint"].rstrip("/"), (INTUNE_STEP_UP_SCOPE,)),
        (c_prof["bapEndpoint"].rstrip("/"), ()),
    ):
        tok = _make_jwt(
            {
                "tid": tid,
                "oid": transport.operator_oid,
                "iss": f"https://{c_prof['loginHost']}/{tid}/v2.0",
                "aud": resource,
                "exp": now + 3600,
                "nbf": now - 60,
                "scp": " ".join(scopes) if scopes else "user_impersonation",
            }
        )
        broker.set_token(pid, resource, tok, scopes=scopes)

    broker.set_cli_context(
        pid,
        {
            "az": {"tid": tid, "cloud": c_prof["azCloud"]},
            "pac": {"tid": tid, "cloud": c_prof["pacCloud"]},
            "m365": {"tid": tid, "graphHost": urllib.parse.urlsplit(c_prof["graphEndpoint"]).netloc},
        },
    )


class Phase1CoreEngineTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.state_dir = Path(self._tmp.name) / "state"
        self.contracts_dir = ROOT / "contracts"
        self.schemas = contracts.ArtifactSchemaRegistry(ROOT)
        self.store = ProfileStore(self.state_dir, self.contracts_dir)
        self.transport = FakePlaneTransport()
        self.broker = MemoryTokenBroker()

        def _f1_builder(action_id: str, cloud: str, target_ref: dict, params: dict) -> dict:
            cmd = f"avd-workbench f1 --action {action_id} --cloud {cloud}"
            sha = hashlib.sha256(cmd.encode("utf-8")).hexdigest()
            return egress.verify_f1_snippet(cmd, sha, {sha})

        def _cli_runner(executable: str, argv: list[str], **kwargs):
            if executable == "pac" and "set-runtime-state" in argv:
                idx = argv.index("--runtime-state")
                self.transport.pac_runtime_state = argv[idx + 1]
                return subprocess.CompletedProcess([executable, *argv], 0, stdout='{"ok":true}', stderr="")
            return subprocess.CompletedProcess([executable, *argv], 1, stdout="", stderr="unexpected")

        self.fabric = WorkbenchAdapterFabric(
            token_broker=self.broker,
            transport=self.transport,
            contracts_dir=self.contracts_dir,
            profile_store=self.store,
            sleep_fn=lambda _s: None,
            cli_runner=_cli_runner,
            f1_builder=_f1_builder,
        )
        self.audit = AuditLog(self.state_dir / "audit" / "local-l2.jsonl")
        self.executor = LocalL2Executor(
            self.fabric,
            self.audit,
            profile_store=self.store,
            f1_builder=_f1_builder,
            loopback_origin="http://127.0.0.1:49152",
        )

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def _save_active_profile(self, pid: str = "comm-1", cloud: str = "commercial") -> dict:
        tid = _synthetic_uuid(f"tid-{pid}")
        prof = self.store.save_profile(
            {
                "profileId": pid,
                "label": f"Profile {pid}",
                "cloud": cloud,
                "badgeColorToken": "--wb-cloud-comm",
                "authMode": "cli-broker",
                "publicClientId": None,
                "enabledPlanes": list(PLANE_KEYS),
                "aiMode": "deterministic",
                "tenantHash": _sha256_hex(tid),
                "active": True,
            }
        )
        _provision_broker_for_cloud(self.broker, prof, self.transport, contracts_dir=self.contracts_dir)
        return prof

    def test_sovereign_endpoints_jwt_claims_cross_cli_and_challenges(self) -> None:
        for cloud in CLOUD_IDS:
            c_prof = load_cloud_profile(cloud, self.contracts_dir)
            c26 = resolve_c26_cloud(cloud, self.contracts_dir)
            self.assertEqual(c26, "commercial" if cloud == "commercial" else "usgov")
            tid = _synthetic_uuid(f"tid-{cloud}")
            oid = _synthetic_uuid(f"oid-{cloud}")
            now = int(datetime.now(UTC).timestamp())
            good_tok = _make_jwt(
                {
                    "tid": tid,
                    "oid": oid,
                    "iss": f"https://{c_prof['loginHost']}/{tid}/v2.0",
                    "aud": c_prof["graphEndpoint"],
                    "exp": now + 600,
                    "nbf": now - 10,
                    "scp": "User.RevokeSessions.All",
                }
            )
            claims = validate_jwt_claims(
                good_tok,
                tid,
                c_prof,
                c_prof["graphEndpoint"],
                required_scopes=("User.RevokeSessions.All",),
                now_ts=now,
            )
            self.assertEqual(claims["tid"], tid)
            self.assertEqual(claims["oid"], oid)

            # Wrong cloud issuer host rejected
            wrong_host = "login.microsoftonline.us" if c_prof["loginHost"] == "login.microsoftonline.com" else "login.microsoftonline.com"
            bad_iss_tok = _make_jwt(
                {
                    "tid": tid,
                    "oid": oid,
                    "iss": f"https://{wrong_host}/{tid}/v2.0",
                    "aud": c_prof["graphEndpoint"],
                    "exp": now + 600,
                }
            )
            with self.assertRaises(JwtValidationError):
                validate_jwt_claims(bad_iss_tok, tid, c_prof, c_prof["graphEndpoint"], now_ts=now)

            # Cross-CLI parity
            ctx = {
                "az": {"tid": tid, "cloud": c_prof["azCloud"]},
                "pac": {"tid": tid, "cloud": c_prof["pacCloud"]},
                "m365": {"tid": tid, "graphHost": urllib.parse.urlsplit(c_prof["graphEndpoint"]).netloc},
            }
            verify_cross_cli_parity(ctx, tid, c_prof)

            bad_ctx = {**ctx, "pac": {"tid": _synthetic_uuid("other-tid"), "cloud": c_prof["pacCloud"]}}
            with self.assertRaises(CrossCliParityError):
                verify_cross_cli_parity(bad_ctx, tid, c_prof)

        # CA, CAE cp1, and PIM challenge mapping
        ca = classify_auth_challenge("AADSTS53003: Access has been blocked by Conditional Access policies")
        self.assertIsNotNone(ca)
        self.assertEqual(ca.challenge_type, "conditional-access")

        cae = classify_auth_challenge("insufficient_claims", www_authenticate='Bearer claims="cp1"')
        self.assertIsNotNone(cae)
        self.assertEqual(cae.challenge_type, "cae-cp1")
        self.assertIn("cp1", cae.remediation_hint)

        pim = classify_auth_challenge("RoleAssignmentDoesNotExist: eligible PIM role not active")
        self.assertIsNotNone(pim)
        self.assertEqual(pim.challenge_type, "pim-elevation")

    def test_jcs_canonicalization_and_plan_hash64(self) -> None:
        self.assertEqual(canonicalize_jcs({"b": 1.0, "a": -0.0, "c": [True, False, None]}), '{"a":0,"b":1,"c":[true,false,null]}')
        for bad in (float("nan"), float("inf"), float("-inf")):
            with self.assertRaises(ValueError):
                canonicalize_jcs({"x": bad})

        fields = {
            "profileId": "comm-1",
            "cloud": "commercial",
            "tenantHash": _sha256_hex("t"),
            "operator": "operator@contoso.com",
            "catalogHash": CATALOG_HASH,
            "actionId": "avd.host.toggle-drain",
            "targetRef": {"entityType": "azure-resource", "opaqueRef": "host:hp/sh-01", "displayLabel": "sh-01"},
            "params": {"allowNewSession": False},
            "beforeState": {"allowNewSession": True},
        }
        self.assertEqual(tuple(fields.keys()), LOCAL_L2_HASH_FIELDS)
        h1 = compute_local_l2_plan_hash64(fields)
        self.assertRegex(h1, r"^[0-9a-f]{64}$")
        self.assertTrue(verify_plan_hash64(h1, h1))
        self.assertFalse(verify_plan_hash64(h1[:16], h1))

    def test_all_7_flagship_actions_propose_execute_verify_and_audit(self) -> None:
        prof = self._save_active_profile("comm-7", "commercial")

        cases = [
            (
                "entra.user.revoke-sessions",
                {"entityType": "user", "opaqueRef": f"user:{self.transport.user_id}", "displayLabel": "Alice Contoso"},
                {"userId": self.transport.user_id},
                "Alice Contoso",
                False,
            ),
            (
                "entra.group.member-change",
                {"entityType": "group", "opaqueRef": f"group:{self.transport.group_id}", "displayLabel": "grp-avd-users"},
                {"groupId": self.transport.group_id, "userId": self.transport.user_id, "verb": "add"},
                f"add {self.transport.user_id} {self.transport.group_id}",
                False,
            ),
            (
                "intune.device.sync",
                {"entityType": "device", "opaqueRef": f"device:{self.transport.device_id}", "displayLabel": "cpc-alice-01"},
                {"deviceId": self.transport.device_id},
                None,
                True,
            ),
            (
                "m365.user.license-change",
                {"entityType": "user", "opaqueRef": f"user:{self.transport.user_id}", "displayLabel": "Alice Contoso"},
                {"userId": self.transport.user_id, "skuId": self.transport.sku_id, "verb": "assign"},
                {"userId": self.transport.user_id, "skuId": self.transport.sku_id, "verb": "assign"},
                False,
            ),
            (
                "avd.host.toggle-drain",
                {
                    "entityType": "azure-resource",
                    "opaqueRef": "host:hp-prod/sh-01",
                    "displayLabel": "sh-01 (hp-prod)",
                    "resourcePath": self.transport.sh_arm,
                },
                {"allowNewSession": False, "drainTtlMinutes": 30},
                None,
                True,
            ),
            (
                "azure.vm.deallocate",
                {
                    "entityType": "azure-resource",
                    "opaqueRef": "vm:vm-avd-01",
                    "displayLabel": "vm-avd-01",
                    "resourcePath": self.transport.vm_arm,
                },
                {},
                "vm-avd-01",
                False,
            ),
            (
                "pac.env.toggle-admin-mode",
                {
                    "entityType": "pac-environment",
                    "opaqueRef": f"pac-env:{self.transport.pac_env_id}",
                    "displayLabel": "Contoso Prod Env",
                },
                {"environmentId": self.transport.pac_env_id, "state": "AdminMode"},
                "Contoso Prod Env",
                False,
            ),
        ]

        for action_id, target_ref, params, confirm_input, op_confirmed in cases:
            plan = self.executor.propose_plan(
                prof,
                action_id=action_id,
                target_ref=target_ref,
                params=params,
                operator="operator@contoso.com",
            )
            self.schemas.validate_envelope(_wrap_envelope("local-l2-plan/v1", plan))
            exec_rec = self.executor.execute_plan(
                plan,
                active_profile=prof,
                confirm_input=confirm_input,
                operator_confirmed=op_confirmed,
            )
            self.schemas.validate_envelope(_wrap_envelope("local-l2-execution/v1", exec_rec))
            self.assertEqual(exec_rec["verifyStatus"], "verified", action_id)
            self.assertEqual(exec_rec["preconditionStatus"], "passed", action_id)

        # Verify Intune step-up token was acquired and discarded
        self.assertEqual(len(self.broker.acquired_step_up_tokens), 1)
        self.assertEqual(len(self.broker.discarded_step_up_tokens), 1)

        # Verify pre-dispatch intent markers precede execution records
        entries = self.audit.read_entries(limit=50)
        self.assertEqual(len(entries), 14)
        for idx in range(0, 14, 2):
            self.assertTrue(entries[idx].get("intent"))
            self.assertEqual(entries[idx]["executionId"], entries[idx + 1]["executionId"])
            self.assertEqual(entries[idx + 1]["verifyStatus"], "verified")

    def test_403_excluded_and_unknown_actions(self) -> None:
        prof = self._save_active_profile()
        for bad_action in (*sorted(EXCLUDED_ACTIONS), "unknown.custom.action"):
            with self.assertRaises(ExcludedActionError) as ctx:
                self.executor.propose_plan(
                    prof,
                    action_id=bad_action,
                    target_ref={"entityType": "azure-resource", "opaqueRef": "x", "displayLabel": "x"},
                    params={},
                )
            self.assertEqual(ctx.exception.http_status, 403)

        # Invalid PAC runtime state 'Disabled' is rejected (must be 'AdminMode' or 'Enabled')
        with self.assertRaises(ActionParamError):
            self.executor.propose_plan(
                prof,
                action_id="pac.env.toggle-admin-mode",
                target_ref={"entityType": "pac-environment", "opaqueRef": f"pac-env:{self.transport.pac_env_id}", "displayLabel": "Contoso Prod Env"},
                params={"environmentId": self.transport.pac_env_id, "state": "Disabled"},
            )

    def test_409_guards_and_bidi_confirm_and_preconditions(self) -> None:
        prof = self._save_active_profile("comm-guard", "commercial")
        other_prof = self.store.save_profile(
            {
                "profileId": "gov-other",
                "label": "Other Gov",
                "cloud": "usgov-gcchigh",
                "badgeColorToken": "--wb-cloud-gcchigh",
                "authMode": "cli-broker",
                "publicClientId": None,
                "enabledPlanes": list(PLANE_KEYS),
                "aiMode": "deterministic",
                "tenantHash": _sha256_hex("tid-gov-other"),
                "active": False,
            }
        )
        target_vm = {
            "entityType": "azure-resource",
            "opaqueRef": "vm:vm-avd-01",
            "displayLabel": "vm-avd-01",
            "resourcePath": self.transport.vm_arm,
        }
        plan = self.executor.propose_plan(prof, action_id="azure.vm.deallocate", target_ref=target_vm, params={})

        # 1. planHash64 mismatch -> 409
        tampered = {**plan, "planHash64": _sha256_hex("tampered")}
        with self.assertRaises(PlanConflictError):
            self.executor.execute_plan(tampered, active_profile=prof, confirm_input="vm-avd-01")

        # 2. Cross-profile execution -> 409
        with self.assertRaises(PlanConflictError):
            self.executor.execute_plan(plan, active_profile=other_prof, confirm_input="vm-avd-01")

        # 3. Expiry > 15 min forged -> 409
        over_ttl = {**plan, "expiresAtUtc": (datetime.now(UTC) + timedelta(minutes=20)).strftime("%Y-%m-%dT%H:%M:%SZ")}
        with self.assertRaises(PlanConflictError):
            self.executor.execute_plan(over_ttl, active_profile=prof, confirm_input="vm-avd-01")

        # 4. Bidi / zero-width in typed confirm -> 403
        for bad_confirm in ("vm-avd-01\u202e", "vm-avd-01\u200b"):
            with self.assertRaises(ConfirmationError):
                self.executor.execute_plan(plan, active_profile=prof, confirm_input=bad_confirm)

        # 5. ETag conflict -> 409
        self.transport.etag_seq += 1
        with self.assertRaises(ConflictDriftError):
            self.executor.execute_plan(plan, active_profile=prof, confirm_input="vm-avd-01", if_match='"etag-stale"')

        # 6. Unknown precondition blocking -> 409 (fresh plan so jti isn't already consumed)
        plan_unknown = self.executor.propose_plan(prof, action_id="azure.vm.deallocate", target_ref=target_vm, params={})
        self.transport.vm_avd_sessions = None  # unknown active sessions on AVD-backed VM
        with self.assertRaises(PreconditionBlockedError):
            self.executor.execute_plan(plan_unknown, active_profile=prof, confirm_input="vm-avd-01")

        # 7. Restore precondition & execute cleanly, then replay same jti -> 409
        self.transport.vm_avd_sessions = 0
        plan2 = self.executor.propose_plan(prof, action_id="azure.vm.deallocate", target_ref=target_vm, params={})
        exec_ok = self.executor.execute_plan(plan2, active_profile=prof, confirm_input="vm-avd-01")
        self.assertEqual(exec_ok["verifyStatus"], "verified")
        with self.assertRaises(PlanConflictError):
            self.executor.execute_plan(plan2, active_profile=prof, confirm_input="vm-avd-01")

    def test_gate_regressions_confirm_bypass_catalog_persistence_and_fail_closed(self) -> None:
        prof = self._save_active_profile("comm-reg", "commercial")

        # 1. L2-Light falsy confirmInput (False, 0, {}, [], "") rejected with ConfirmationError (403)
        sync_plan = self.executor.propose_plan(
            prof,
            action_id="intune.device.sync",
            target_ref={"entityType": "device", "opaqueRef": f"device:{self.transport.device_id}", "displayLabel": "cpc-alice-01"},
            params={"deviceId": self.transport.device_id},
        )
        for falsy_confirm in (False, 0, {}, [], ""):
            with self.assertRaises(ConfirmationError, msg=repr(falsy_confirm)):
                self.executor.execute_plan(sync_plan, active_profile=prof, confirm_input=falsy_confirm, operator_confirmed=True)

        # 2. catalogHash mismatch -> 409
        bad_cat = {**sync_plan, "catalogHash": _sha256_hex("tampered-catalog")}
        with self.assertRaises(PlanConflictError):
            self.executor.execute_plan(bad_cat, active_profile=prof, operator_confirmed=True)

        # 3. Cross-process jti replay & pending plan persistence via state_dir
        self.assertIsNotNone(self.executor.get_pending_plan(sync_plan["planHash64"]))
        exec_res = self.executor.execute_plan(sync_plan, active_profile=prof, confirm_input="cpc-alice-01")
        self.assertEqual(exec_res["verifyStatus"], "verified")
        second_exec_instance = LocalL2Executor(
            self.fabric,
            self.audit,
            profile_store=self.store,
            state_dir=self.state_dir,
        )
        with self.assertRaises(PlanConflictError):
            second_exec_instance.execute_plan(sync_plan, active_profile=prof, operator_confirmed=True)

        # 4. Fail-closed 'unknown' preconditions when VM or group verification fields are absent
        vm_plan = self.executor.propose_plan(
            prof,
            action_id="azure.vm.deallocate",
            target_ref={
                "entityType": "azure-resource",
                "opaqueRef": "vm:vm-avd-01",
                "displayLabel": "vm-avd-01",
                "resourcePath": self.transport.vm_arm,
            },
            params={},
        )
        self.transport.vm_least_priv = None
        with self.assertRaises(PreconditionBlockedError):
            self.executor.execute_plan(vm_plan, active_profile=prof, confirm_input="vm-avd-01")
        self.transport.vm_least_priv = True
        self.transport.vm_avd_drained = None  # type: ignore[assignment]
        vm_plan_2 = self.executor.propose_plan(
            prof,
            action_id="azure.vm.deallocate",
            target_ref={
                "entityType": "azure-resource",
                "opaqueRef": "vm:vm-avd-01",
                "displayLabel": "vm-avd-01",
                "resourcePath": self.transport.vm_arm,
            },
            params={},
        )
        with self.assertRaises(PreconditionBlockedError):
            self.executor.execute_plan(vm_plan_2, active_profile=prof, confirm_input="vm-avd-01")
        self.transport.vm_avd_drained = True

        grp_plan = self.executor.propose_plan(
            prof,
            action_id="entra.group.member-change",
            target_ref={"entityType": "group", "opaqueRef": f"group:{self.transport.group_id}", "displayLabel": "grp-avd-users"},
            params={"groupId": self.transport.group_id, "userId": self.transport.user_id, "verb": "add"},
        )
        saved_ca = self.transport.group_props.pop("boundToConditionalAccess")
        try:
            with self.assertRaises(PreconditionBlockedError):
                self.executor.execute_plan(
                    grp_plan,
                    active_profile=prof,
                    confirm_input={"groupId": self.transport.group_id, "userId": self.transport.user_id, "verb": "add"},
                )
        finally:
            self.transport.group_props["boundToConditionalAccess"] = saved_ca

        # 5. Standardized default_tenant_hash and save_profile invalidation when active cloud changes
        self.assertEqual(default_tenant_hash("abc"), _sha256_hex("abc"))
        self.store.cache_set("posture", {"cached": True})
        updated_prof = {**prof, "cloud": "usgov-gcc"}
        self.store.save_profile(updated_prof)
        self.assertIsNone(self.store.cache_get("posture"))
        self.assertIsNone(self.executor.get_pending_plan(vm_plan["planHash64"]))

        # 6. Cross-CLI parity mismatch on PowerPlatformAdapter
        self.broker.set_cli_context(
            "comm-reg",
            {
                "az": {"tid": _synthetic_uuid("tid-comm-reg"), "cloud": "AzureCloud"},
                "pac": {"tid": _synthetic_uuid("wrong-pac-tid"), "cloud": "Public"},
            },
        )
        with self.assertRaises(CrossCliParityError):
            self.fabric.adapters["power-platform"].preview_action(
                prof,
                "pac.env.toggle-admin-mode",
                {"entityType": "pac-environment", "opaqueRef": f"pac-env:{self.transport.pac_env_id}"},
                {"environmentId": self.transport.pac_env_id, "state": "AdminMode"},
            )

    def test_action_precondition_blocks_breakglass_group_and_security_sku(self) -> None:
        prof = self._save_active_profile("comm-precond", "commercial")

        # Self-lockout guard on entra.user.revoke-sessions
        self_plan = self.executor.propose_plan(
            prof,
            action_id="entra.user.revoke-sessions",
            target_ref={"entityType": "user", "opaqueRef": f"user:{self.transport.operator_oid}", "displayLabel": "Self"},
            params={"userId": self.transport.operator_oid},
        )
        with self.assertRaises(PreconditionBlockedError):
            self.executor.execute_plan(self_plan, active_profile=prof, confirm_input="Self")

        # Break-glass blocking
        self.transport.user_break_glass = True
        bg_plan = self.executor.propose_plan(
            prof,
            action_id="entra.user.revoke-sessions",
            target_ref={"entityType": "user", "opaqueRef": f"user:{self.transport.user_id}", "displayLabel": "BreakGlass Admin"},
            params={"userId": self.transport.user_id},
        )
        with self.assertRaises(PreconditionBlockedError):
            self.executor.execute_plan(bg_plan, active_profile=prof, confirm_input="BreakGlass Admin")
        self.transport.user_break_glass = False

        # Role-assignable / dynamic / on-prem group blocking
        self.transport.group_props["isAssignableToRole"] = True
        g_plan = self.executor.propose_plan(
            prof,
            action_id="entra.group.member-change",
            target_ref={"entityType": "group", "opaqueRef": f"group:{self.transport.group_id}", "displayLabel": "grp-avd-users"},
            params={"groupId": self.transport.group_id, "userId": self.transport.user_id, "verb": "add"},
        )
        with self.assertRaises(PreconditionBlockedError):
            self.executor.execute_plan(
                g_plan,
                active_profile=prof,
                confirm_input={"groupId": self.transport.group_id, "userId": self.transport.user_id, "verb": "add"},
            )
        self.transport.group_props["isAssignableToRole"] = False

        # Security-critical SKU removal block
        sku_plan = self.executor.propose_plan(
            prof,
            action_id="m365.user.license-change",
            target_ref={"entityType": "user", "opaqueRef": f"user:{self.transport.user_id}", "displayLabel": "Alice Contoso"},
            params={"userId": self.transport.user_id, "skuId": self.transport.sec_sku_id, "verb": "remove"},
        )
        with self.assertRaises(PreconditionBlockedError):
            self.executor.execute_plan(
                sku_plan,
                active_profile=prof,
                confirm_input={"userId": self.transport.user_id, "skuId": self.transport.sec_sku_id, "verb": "remove"},
            )

    def test_posture_search_entity360_rate_limit_and_partial_degradation(self) -> None:
        prof = self._save_active_profile("comm-fabric", "commercial")
        self.transport.rate_limit_once = True
        self.transport.return_403_for.add("deviceManagement/managedDevices")
        self.transport.raise_timeout_for.add("subscribedSkus")

        posture = self.fabric.posture(prof)
        self.schemas.validate_envelope(_wrap_envelope("five-plane-posture/v1", posture))
        self.assertEqual(posture["planes"]["azure"]["status"], "ok")
        self.assertEqual(posture["planes"]["intune"]["status"], "missing-scope")
        self.assertEqual(posture["planes"]["m365"]["status"], "timeout")

        self.transport.return_403_for.clear()
        self.transport.raise_timeout_for.clear()

        search_res = self.fabric.search_all(prof, "Alice's")
        self.assertTrue(search_res["items"])
        e360 = self.fabric.get_entity_360(
            prof,
            {"entityType": "user", "opaqueRef": f"user:{self.transport.user_id}"},
        )
        self.schemas.validate_envelope(_wrap_envelope("entity-360/v1", e360))
        self.assertIn("entra.user.revoke-sessions", e360["availableActions"])

        # Parameterized OData & KQL checks
        odata = build_parameterized_odata_url("https://graph.microsoft.com", "/v1.0/users", search_term="O'Brien", top=999)
        self.assertIn("%24top=25", odata)
        self.assertIn("O%27%27Brien", odata)
        kql = build_parameterized_kql_payload("WVDAgentHealthStatus", filter_params={"SessionHostName": "sh-01"}, limit=50)
        self.assertIn("| take 25", kql["query"])
        self.assertEqual(kql["parameters"]["param_SessionHostName"], "sh-01")

    def test_ollama_ssrf_non_sticky_byo_cloud_subprocess_and_audit_hardening(self) -> None:
        # 1. Valid local-ollama URLs
        self.assertEqual(validate_local_ollama_url("http://127.0.0.1:11434"), "http://127.0.0.1:11434")
        self.assertEqual(validate_local_ollama_url("http://127.0.0.1:11434/api/tags"), "http://127.0.0.1:11434")
        self.assertEqual(validate_local_ollama_url("http://[::1]:11434"), "http://[::1]:11434")

        # 2. SSRF / userinfo / scheme / non-loopback / path / unicode-digit rejections
        for bad_url in (
            "https://127.0.0.1:11434",
            "http://localhost:11434",
            "http://127.0.0.2:11434",
            "http://0.0.0.0:11434",
            "http://user:pass@127.0.0.1:11434",
            "http://169.254.169.254/latest/meta-data",
            "http://127.0.0.1:11434/?q=1",
            "http://127.0.0.1:11434/api/delete",
            "http://127.0.0.1:\u00b2",
        ):
            with self.assertRaises(LocalOllamaUrlError, msg=bad_url):
                validate_local_ollama_url(bad_url)

        # Redirect rejection via NoRedirectHandler + proxy bypass
        with (
            mock.patch.dict(os.environ, {"HTTP_PROXY": "http://127.0.0.1:9999"}),
            mock.patch("urllib.request.OpenerDirector.open") as mock_open,
        ):
            from workbench_core.profiles import NoRedirectHandler

            handler = NoRedirectHandler()
            with self.assertRaises(LocalOllamaUrlError):
                handler.redirect_request(None, None, 302, "Found", {}, "http://169.254.169.254/")
            mock_open.return_value.__enter__.return_value = mock.Mock(status=302, read=lambda *_a: b"")
            with self.assertRaises(LocalOllamaUrlError):
                probe_local_ollama("http://127.0.0.1:11434")

        # 3. Non-sticky byo-cloud and secret persistence refusal
        for bad_prof in (
            {"profileId": "p1", "label": "P1", "cloud": "commercial", "badgeColorToken": "--wb-x", "authMode": "cli-broker", "enabledPlanes": ["azure"], "aiMode": "byo-cloud"},
            {"profileId": "p1", "label": "P1", "cloud": "commercial", "badgeColorToken": "--wb-x", "authMode": "cli-broker", "enabledPlanes": ["azure"], "aiMode": "deterministic", "token": "nope"},
        ):
            with self.assertRaises(ProfileError):
                assert_runtime_byo_cloud_non_sticky(bad_prof)
            with self.assertRaises(ProfileError):
                self.store.save_profile(bad_prof)

        # 4. Isolated CLI dirs
        cli_env = self.store.get_cli_env("isolated-p1")
        self.assertTrue(cli_env["AZURE_CONFIG_DIR"].endswith(os.path.join("cli_profiles", "isolated-p1", "azure")))
        self.assertTrue(cli_env["PAC_CONFIG_DIR"].endswith(os.path.join("cli_profiles", "isolated-p1", "pac")))
        self.assertTrue(cli_env["M365_CONFIG_DIR"].endswith(os.path.join("cli_profiles", "isolated-p1", "m365")))

        # 5. Subprocess leading '-' injection guard + .cmd safety + minimal env
        with self.assertRaises(SubprocessArgError):
            validate_cli_value("-malicious")
        with self.assertRaises(SubprocessArgError):
            run_cli_argv("pac.cmd", ["admin"], dynamic_values=["--injected"])
        broker = AzCliTokenBroker(self.store)
        with self.assertRaises(AuthError):
            broker.get_token({"profileId": "isolated-p1", "cloud": "commercial"}, "-bad-resource")

        # 6. Audit ADS / symlink / secret stripping
        with self.assertRaises(AuditSecurityError):
            AuditLog(self.state_dir / "audit.jsonl:hidden_ads")
        if os.name != "nt":
            mode = stat.S_IMODE(os.lstat(self.audit.log_path).st_mode) if self.audit.log_path.exists() else 0o600
            self.assertEqual(mode, 0o600)
        self.audit.append_intent(
            execution_id="l2e-20270101-abcd1234",
            jti="jti_0123456789abcdef",
            profile_id="isolated-p1",
            cloud="commercial",
            tenant_hash=_sha256_hex("t"),
            operator="operator@contoso.com",
            plan_hash64=_sha256_hex("p"),
            action_id="intune.device.sync",
            risk_tier="L2-Light",
            target_ref={"entityType": "device", "opaqueRef": "device:1", "token": "must-strip"},
        )
        last = self.audit.read_entries(limit=1)[-1]
        self.assertNotIn("token", last["targetRef"])

        # 7. Symlink audit log refusal (if OS allows symlink creation)
        sym_path = self.state_dir / "sym-audit.jsonl"
        target_file = self.state_dir / "real.jsonl"
        target_file.write_text("", encoding="utf-8")
        try:
            os.symlink(target_file, sym_path)
        except OSError:
            pass
        else:
            with self.assertRaises(AuditSecurityError):
                AuditLog(sym_path)

        # 8. Ephemeral step-up discards token even if callback raises
        def _boom(_tok: str) -> None:
            raise RuntimeError("boom")

        mem_broker = MemoryTokenBroker()
        c_prof = load_cloud_profile("commercial", self.contracts_dir)
        tid = _synthetic_uuid("ephem-tid")
        mem_broker.set_token(
            "ephem-p",
            c_prof["graphEndpoint"],
            _make_jwt(
                {
                    "tid": tid,
                    "oid": _synthetic_uuid("ephem-oid"),
                    "iss": f"https://{c_prof['loginHost']}/{tid}/v2.0",
                    "aud": c_prof["graphEndpoint"],
                    "exp": int(datetime.now(UTC).timestamp()) + 600,
                    "scp": INTUNE_STEP_UP_SCOPE,
                }
            ),
            scopes=(INTUNE_STEP_UP_SCOPE,),
        )
        with self.assertRaises(RuntimeError):
            ephemeral_intune_step_up(
                mem_broker,
                {"profileId": "ephem-p", "cloud": "commercial"},
                _boom,
                cloud_profile=c_prof,
                expected_tid=tid,
            )
        self.assertEqual(len(mem_broker.discarded_step_up_tokens), 1)


class Phase1LoopbackBridgeRoutesTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.state_dir = Path(self._tmp.name) / "wb_state"
        self.vault = Path(self._tmp.name) / "vault"
        self.vault.mkdir()
        self.transport = FakePlaneTransport()
        self.broker = MemoryTokenBroker()

        def _cli_runner(executable: str, argv: list[str], **kwargs):
            return subprocess.CompletedProcess([executable, *argv], 0, stdout='{"ok":true}', stderr="")

        self.httpd, self.bridge = local_bridge.start_loopback_server(
            vault_dir=self.vault,
            state_dir=self.state_dir,
            contracts_dir=ROOT / "contracts",
            token_broker=self.broker,
            transport=self.transport,
        )
        self.port = self.httpd.server_address[1]
        self.base_url = f"http://127.0.0.1:{self.port}"
        self.thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)
        self.thread.start()

        # Exchange bootstrap token once
        st, hdrs, raw = _http_req(
            self.base_url,
            "/api/local/exchange",
            method="POST",
            body={},
            headers={"Origin": self.base_url, "X-AVD-Bootstrap-Token": self.bridge.bootstrap_token},
        )
        self.assertEqual(st, 200)
        self.cookie = hdrs["set-cookie"].split(";", 1)[0]
        self.csrf = json.loads(raw.decode("utf-8"))["csrfToken"]

    def tearDown(self) -> None:
        self.httpd.shutdown()
        self.httpd.server_close()
        self._tmp.cleanup()

    def _auth_headers(self, csrf: str | None = None) -> dict[str, str]:
        return {
            "Origin": self.base_url,
            "Cookie": self.cookie,
            "X-AVD-CSRF": csrf or self.csrf,
        }

    def test_multisession_host_guard(self) -> None:
        with self.assertRaises(local_bridge.MultiSessionHostError):
            local_bridge.refuse_multisession_host(
                environ={},
                detector=lambda: (True, "ServerRdsh"),
            )
        # Explicit isolation override allows startup
        local_bridge.refuse_multisession_host(
            environ={local_bridge.MULTISESSION_OVERRIDE_ENV: "1"},
            detector=lambda: (True, "ServerRdsh"),
        )

    def test_local_bridge_profiles_csrf_rotation_and_l2_routes(self) -> None:
        # 1. GET /api/local/session
        st_sess, _, raw_sess = _http_req(self.base_url, "/api/local/session", headers={"Cookie": self.cookie})
        self.assertEqual(st_sess, 200)
        self.assertEqual(json.loads(raw_sess.decode("utf-8"))["runtimeTier"], "local")

        # 2. POST /api/local/profiles rejects byo-cloud
        st_bad_prof, _, _ = _http_req(
            self.base_url,
            "/api/local/profiles",
            method="POST",
            body={
                "profileId": "bad-byo",
                "label": "Bad",
                "cloud": "commercial",
                "badgeColorToken": "--wb-comm",
                "authMode": "cli-broker",
                "enabledPlanes": ["azure"],
                "aiMode": "byo-cloud",
            },
            headers=self._auth_headers(),
        )
        self.assertEqual(st_bad_prof, 400)

        # 3. Create 2 profiles and activate first
        p1 = {
            "profileId": "tenant-alpha",
            "label": "Tenant Alpha",
            "cloud": "commercial",
            "badgeColorToken": "--wb-comm",
            "authMode": "cli-broker",
            "publicClientId": None,
            "enabledPlanes": list(PLANE_KEYS),
            "aiMode": "deterministic",
            "tenantHash": _sha256_hex(_synthetic_uuid("tid-tenant-alpha")),
            "active": False,
        }
        p2 = {
            "profileId": "tenant-beta",
            "label": "Tenant Beta",
            "cloud": "usgov-gcchigh",
            "badgeColorToken": "--wb-gcchigh",
            "authMode": "cli-broker",
            "publicClientId": None,
            "enabledPlanes": list(PLANE_KEYS),
            "aiMode": "deterministic",
            "tenantHash": _sha256_hex(_synthetic_uuid("tid-tenant-beta")),
            "active": False,
        }
        for prof in (p1, p2):
            _provision_broker_for_cloud(self.broker, prof, self.transport, contracts_dir=ROOT / "contracts")
            st_p, _, _ = _http_req(self.base_url, "/api/local/profiles", method="POST", body=prof, headers=self._auth_headers())
            self.assertEqual(st_p, 200)

        st_act1, _, raw_act1 = _http_req(
            self.base_url,
            "/api/local/profiles/activate",
            method="POST",
            body={"profileId": "tenant-alpha"},
            headers=self._auth_headers(),
        )
        self.assertEqual(st_act1, 200)
        old_csrf = self.csrf
        new_csrf = json.loads(raw_act1.decode("utf-8"))["csrfToken"]
        self.assertNotEqual(old_csrf, new_csrf)

        # Old CSRF rejected after rotation (403)
        st_old_csrf, _, _ = _http_req(
            self.base_url,
            "/api/local/ollama-check",
            method="POST",
            body={"url": "http://127.0.0.1:11434"},
            headers=self._auth_headers(csrf=old_csrf),
        )
        self.assertEqual(st_old_csrf, 403)
        self.csrf = new_csrf

        # 4. Posture, search, entity360
        st_pos, _, raw_pos = _http_req(self.base_url, "/api/local/posture", headers={"Cookie": self.cookie})
        self.assertEqual(st_pos, 200)
        self.assertEqual(set(json.loads(raw_pos.decode("utf-8"))["planes"].keys()), set(PLANE_KEYS))

        st_srch, _, raw_srch = _http_req(self.base_url, "/api/local/search?q=Alice&plane=entra&top=5&max_pages=1", headers={"Cookie": self.cookie})
        self.assertEqual(st_srch, 200)
        self.assertTrue(json.loads(raw_srch.decode("utf-8"))["items"])

        st_e360, _, raw_e360 = _http_req(
            self.base_url,
            f"/api/local/entity360?entityType=user&opaqueRef=user:{self.transport.user_id}",
            headers={"Cookie": self.cookie},
        )
        self.assertEqual(st_e360, 200)
        e360_json = json.loads(raw_e360.decode("utf-8"))
        self.assertIn("entra.user.revoke-sessions", e360_json["availableActions"])
        self.assertIn("entra.user.revoke-sessions", e360_json.get("cliBackups", {}))

        # Invalid targetRef/params type on POST /api/local/plan -> 400
        st_bad_plan, _, _ = _http_req(
            self.base_url,
            "/api/local/plan",
            method="POST",
            body={"actionId": "avd.host.toggle-drain", "targetRef": "not-an-object", "params": []},
            headers=self._auth_headers(),
        )
        self.assertEqual(st_bad_plan, 400)

        # 5. Excluded action on /api/local/plan and /api/local/execute -> 403
        st_excl, _, _ = _http_req(
            self.base_url,
            "/api/local/plan",
            method="POST",
            body={"actionId": "azure.vm.start", "targetRef": {"entityType": "azure-resource", "opaqueRef": "vm:1"}, "params": {}},
            headers=self._auth_headers(),
        )
        self.assertEqual(st_excl, 403)
        st_excl_exec, _, _ = _http_req(
            self.base_url,
            "/api/local/execute",
            method="POST",
            body={"plan": {"actionId": "avd.host.restart-agent"}},
            headers=self._auth_headers(),
        )
        self.assertEqual(st_excl_exec, 403)

        # 6. Propose L2-Light plan, then activate tenant-beta -> pending plan invalidated + CSRF rotated!
        st_plan, _, raw_plan = _http_req(
            self.base_url,
            "/api/local/plan",
            method="POST",
            body={
                "actionId": "avd.host.toggle-drain",
                "targetRef": {
                    "entityType": "azure-resource",
                    "opaqueRef": "host:hp-prod/sh-01",
                    "displayLabel": "sh-01",
                    "resourcePath": self.transport.sh_arm,
                },
                "params": {"allowNewSession": False},
            },
            headers=self._auth_headers(),
        )
        self.assertEqual(st_plan, 200)
        plan_alpha = json.loads(raw_plan.decode("utf-8"))

        # GET /api/local/plan?planHash64=... returns 200 while pending, 404 on missing
        st_get_p, _, raw_get_p = _http_req(
            self.base_url,
            f"/api/local/plan?planHash64={plan_alpha['planHash64']}",
            headers={"Cookie": self.cookie},
        )
        self.assertEqual(st_get_p, 200)
        self.assertEqual(json.loads(raw_get_p.decode("utf-8"))["planHash64"], plan_alpha["planHash64"])

        st_get_missing, _, _ = _http_req(
            self.base_url,
            f"/api/local/plan?planHash64={_sha256_hex('missing-plan')}",
            headers={"Cookie": self.cookie},
        )
        self.assertEqual(st_get_missing, 404)

        st_act2, _, raw_act2 = _http_req(
            self.base_url,
            "/api/local/profiles/activate",
            method="POST",
            body={"profileId": "tenant-beta"},
            headers=self._auth_headers(),
        )
        self.assertEqual(st_act2, 200)
        self.csrf = json.loads(raw_act2.decode("utf-8"))["csrfToken"]

        # Cross-profile execute of alpha plan on beta -> 409
        st_cross, _, _ = _http_req(
            self.base_url,
            "/api/local/execute",
            method="POST",
            body={"plan": plan_alpha, "operatorConfirmed": True},
            headers=self._auth_headers(),
        )
        self.assertEqual(st_cross, 409)

        # Lookup invalidated pending plan by hash -> 409
        st_inv, _, _ = _http_req(
            self.base_url,
            "/api/local/execute",
            method="POST",
            body={"planHash64": plan_alpha["planHash64"], "operatorConfirmed": True},
            headers=self._auth_headers(),
        )
        self.assertEqual(st_inv, 409)

        # Propose & execute on active tenant-beta
        st_plan_b, _, raw_plan_b = _http_req(
            self.base_url,
            "/api/local/plan",
            method="POST",
            body={
                "actionId": "avd.host.toggle-drain",
                "targetRef": {
                    "entityType": "azure-resource",
                    "opaqueRef": "host:hp-prod/sh-01",
                    "displayLabel": "sh-01",
                    "resourcePath": self.transport.sh_arm,
                },
                "params": {"allowNewSession": False},
            },
            headers=self._auth_headers(),
        )
        self.assertEqual(st_plan_b, 200)
        plan_beta = json.loads(raw_plan_b.decode("utf-8"))

        st_exec_b, _, raw_exec_b = _http_req(
            self.base_url,
            "/api/local/execute",
            method="POST",
            body={"plan": plan_beta, "confirmTarget": "sh-01"},
            headers=self._auth_headers(),
        )
        self.assertEqual(st_exec_b, 200)
        self.assertEqual(json.loads(raw_exec_b.decode("utf-8"))["verifyStatus"], "verified")

        # save_profile changing active cloud rotates CSRF token
        st_save_rot, _, raw_save_rot = _http_req(
            self.base_url,
            "/api/local/profiles",
            method="POST",
            body={**p2, "cloud": "usgov-dod", "active": True},
            headers=self._auth_headers(),
        )
        self.assertEqual(st_save_rot, 200)
        save_rot_json = json.loads(raw_save_rot.decode("utf-8"))
        self.assertIn("csrfToken", save_rot_json)
        self.assertNotEqual(save_rot_json["csrfToken"], self.csrf)
        self.csrf = save_rot_json["csrfToken"]

        # Audit route returns intent + execution
        st_aud, _, raw_aud = _http_req(self.base_url, "/api/local/audit", headers={"Cookie": self.cookie})
        self.assertEqual(st_aud, 200)
        self.assertGreaterEqual(len(json.loads(raw_aud.decode("utf-8"))["entries"]), 2)

        # Ollama check rejects SSRF
        st_ol_bad, _, _ = _http_req(
            self.base_url,
            "/api/local/ollama-check",
            method="POST",
            body={"url": "http://localhost:11434"},
            headers=self._auth_headers(),
        )
        self.assertEqual(st_ol_bad, 400)

        # AuthError on POST /api/local/plan returns HTTP 403 JSON (fail-closed, no socket drop)
        with mock.patch.object(
            self.bridge.executor,
            "propose_plan",
            side_effect=AuthError("tenant mismatch in JWT"),
        ):
            st_auth_err, _, raw_auth_err = _http_req(
                self.base_url,
                "/api/local/plan",
                method="POST",
                body={
                    "actionId": "avd.host.toggle-drain",
                    "targetRef": {
                        "entityType": "azure-resource",
                        "opaqueRef": "host:hp-prod/sh-01",
                        "displayLabel": "sh-01",
                        "resourcePath": self.transport.sh_arm,
                    },
                    "params": {"allowNewSession": False},
                },
                headers=self._auth_headers(),
            )
        self.assertEqual(st_auth_err, 403)
        self.assertEqual(json.loads(raw_auth_err.decode("utf-8"))["error"], "auth-error")

        # DELETE profile
        st_del, _, _ = _http_req(
            self.base_url,
            "/api/local/profiles/tenant-alpha",
            method="DELETE",
            headers=self._auth_headers(),
        )
        self.assertEqual(st_del, 200)

    def test_regression_arm_id_traversal_and_unicode_separator_and_dual_verb_confirm(self) -> None:
        # 1. ARM ID '..' path traversal must be rejected before issuing ARM HTTP calls
        sub = _synthetic_uuid("trav-sub")
        for bad_arm, pattern in (
            (f"/subscriptions/{sub}/resourceGroups/../providers/Microsoft.Compute/virtualMachines/..", AZURE_VM_ARM_RE),
            (
                f"/subscriptions/{sub}/resourceGroups/rg-1/providers/Microsoft.DesktopVirtualization/hostPools/../sessionHosts/..",
                AVD_SESSION_HOST_ARM_RE,
            ),
        ):
            with self.assertRaises(ActionParamError, msg=bad_arm):
                validate_arm_id(bad_arm, pattern=pattern)

        # 2. U+2028 / U+2029 line/paragraph separators must be rejected (403) in typed confirmation
        prof = {
            "profileId": "reg-comm",
            "label": "Regression Comm",
            "cloud": "commercial",
            "badgeColorToken": "--wb-comm",
            "authMode": "cli-broker",
            "publicClientId": None,
            "enabledPlanes": list(PLANE_KEYS),
            "aiMode": "deterministic",
            "tenantHash": _sha256_hex(_synthetic_uuid("tid-reg-comm")),
            "active": True,
        }
        _provision_broker_for_cloud(self.broker, prof, self.transport, contracts_dir=ROOT / "contracts")
        st_save, _, raw_save = _http_req(self.base_url, "/api/local/profiles", method="POST", body=prof, headers=self._auth_headers())
        self.assertEqual(st_save, 200)
        save_json = json.loads(raw_save.decode("utf-8"))
        if "csrfToken" in save_json:
            self.csrf = save_json["csrfToken"]
        st_act, _, raw_act = _http_req(
            self.base_url,
            "/api/local/profiles/activate",
            method="POST",
            body={"profileId": "reg-comm"},
            headers=self._auth_headers(),
        )
        self.assertEqual(st_act, 200)
        self.csrf = json.loads(raw_act.decode("utf-8"))["csrfToken"]

        st_plan, _, raw_plan = _http_req(
            self.base_url,
            "/api/local/plan",
            method="POST",
            body={
                "actionId": "azure.vm.deallocate",
                "targetRef": {
                    "entityType": "azure-resource",
                    "opaqueRef": "vm:vm-avd-01",
                    "displayLabel": "vm-avd-01",
                    "resourcePath": self.transport.vm_arm,
                },
                "params": {},
            },
            headers=self._auth_headers(),
        )
        self.assertEqual(st_plan, 200)
        vm_plan = json.loads(raw_plan.decode("utf-8"))

        for sep in ("\u2028", "\u2029"):
            st_sep, _, _ = _http_req(
                self.base_url,
                "/api/local/execute",
                method="POST",
                body={"plan": vm_plan, "confirmInput": f"vm-avd-01{sep}"},
                headers=self._auth_headers(),
            )
            self.assertEqual(st_sep, 403, f"Expected 403 for separator {sep!r}")

        # 3. Ambiguous dual-verb typed confirmation strings must be rejected (403)
        st_gplan, _, raw_gplan = _http_req(
            self.base_url,
            "/api/local/plan",
            method="POST",
            body={
                "actionId": "entra.group.member-change",
                "targetRef": {"entityType": "group", "opaqueRef": f"group:{self.transport.group_id}", "displayLabel": "grp"},
                "params": {"groupId": self.transport.group_id, "userId": self.transport.user_id, "verb": "add"},
            },
            headers=self._auth_headers(),
        )
        self.assertEqual(st_gplan, 200)
        g_plan = json.loads(raw_gplan.decode("utf-8"))
        st_dual_g, _, _ = _http_req(
            self.base_url,
            "/api/local/execute",
            method="POST",
            body={"plan": g_plan, "confirmInput": f"add remove {self.transport.group_id} {self.transport.user_id}"},
            headers=self._auth_headers(),
        )
        self.assertEqual(st_dual_g, 403)

        st_lplan, _, raw_lplan = _http_req(
            self.base_url,
            "/api/local/plan",
            method="POST",
            body={
                "actionId": "m365.user.license-change",
                "targetRef": {"entityType": "user", "opaqueRef": f"user:{self.transport.user_id}", "displayLabel": "Alice"},
                "params": {"userId": self.transport.user_id, "skuId": self.transport.sku_id, "verb": "assign"},
            },
            headers=self._auth_headers(),
        )
        self.assertEqual(st_lplan, 200)
        l_plan = json.loads(raw_lplan.decode("utf-8"))
        st_dual_l, _, _ = _http_req(
            self.base_url,
            "/api/local/execute",
            method="POST",
            body={"plan": l_plan, "confirmInput": f"assign unassign {self.transport.user_id} {self.transport.sku_id}"},
            headers=self._auth_headers(),
        )
        self.assertEqual(st_dual_l, 403)


if __name__ == "__main__":
    unittest.main()
