# Community research project. Use at your own risk. No warranty. Provided as is; not affiliated with the author's employer or Microsoft.
"""Tests for Track 4: F1 backup builder/validator, avd-workbench CLI, and MCP 14-tool parity."""

from __future__ import annotations

import contextlib
import hashlib
import http.client
import io
import json
import os
import socket
import sys
import tempfile
import threading
import tomllib
import unittest
import uuid
from http.server import ThreadingHTTPServer
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
for _p in (ROOT, ROOT / "mcp_server", ROOT / "gate"):
    if str(_p) not in sys.path:
        sys.path.insert(0, str(_p))

from avd_swarm_mcp import egress, http_server, server, tools

from workbench_core import adapters, auth, cli, f1, jcs


def _synthetic_uuid(label: str) -> str:
    return str(uuid.uuid5(uuid.NAMESPACE_URL, f"https://contoso.example/{label}"))


def _arm_vm_id(name: str = "vm-avd-01") -> str:
    return (
        "/subscriptions/00000000-0000-0000-0000-000000000000"
        f"/resourceGroups/rg-avd-prod/providers/Microsoft.Compute/virtualMachines/{name}"
    )


def _arm_avd_host_id(pool: str = "hp-prod-01", host: str = "sh-01") -> str:
    return (
        "/subscriptions/00000000-0000-0000-0000-000000000000"
        f"/resourceGroups/rg-avd-prod/providers/Microsoft.DesktopVirtualization/hostPools/{pool}/sessionHosts/{host}"
    )


class _FakeHttpTransport:
    """Offline deterministic PlaneHttpTransport stub for CLI posture/search/entity/propose/execute tests."""

    def __init__(self) -> None:
        self.calls: list[tuple[str, str]] = []
        self.drained = False

    def request(
        self,
        method: str,
        url: str,
        *,
        headers: dict[str, str] | None = None,
        json_body: object = None,
        timeout_s: float = 4.0,
    ) -> adapters.HttpResponse:
        _ = (headers, timeout_s)
        self.calls.append((method, url))
        if method == "PATCH" and "/sessionHosts/" in url:
            if isinstance(json_body, dict):
                props = json_body.get("properties") or {}
                if props.get("allowNewSession") is False:
                    self.drained = True
                elif props.get("allowNewSession") is True:
                    self.drained = False
            return adapters.HttpResponse(200, {"etag": 'W/"sh-etag-2"'}, json.dumps({"properties": {"allowNewSession": not self.drained}}).encode())
        if "/sessionHosts/" in url:
            return adapters.HttpResponse(
                200,
                {"etag": 'W/"sh-etag-1"'},
                json.dumps(
                    {
                        "name": "hp-prod-01/sh-01",
                        "properties": {
                            "allowNewSession": not self.drained,
                            "status": "Available",
                            "sessions": 0,
                        },
                        "tags": {},
                    }
                ).encode(),
            )
        if "/resourcegraph/" in url or "/hostPools" in url or "/virtualMachines" in url:
            return adapters.HttpResponse(200, {}, json.dumps({"value": [], "data": []}).encode())
        if "/users" in url or "/managedDevices" in url or "/groups" in url:
            return adapters.HttpResponse(200, {}, json.dumps({"value": []}).encode())
        if "/environments" in url:
            return adapters.HttpResponse(200, {}, json.dumps({"value": []}).encode())
        return adapters.HttpResponse(200, {}, b"{}")


class Phase1F1Tests(unittest.TestCase):
    def test_all_7_flagship_and_excluded_actions_across_all_4_clouds(self) -> None:
        user_id = _synthetic_uuid("user-1")
        group_id = _synthetic_uuid("group-1")
        dev_id = _synthetic_uuid("device-1")
        sku_id = _synthetic_uuid("sku-1")
        env_id = _synthetic_uuid("env-1")
        pol_id = _synthetic_uuid("policy-1")
        role_id = _synthetic_uuid("role-1")
        tid = _synthetic_uuid("tenant-1")

        cases: list[tuple[str, str | dict, dict | None, str]] = [
            ("entra.user.revoke-sessions", user_id, None, "revokeSignInSessions"),
            ("entra.group.member-change", group_id, {"userId": user_id, "verb": "add"}, "members/$ref"),
            ("entra.group.member-change", group_id, {"userId": user_id, "verb": "remove"}, "/$ref"),
            ("intune.device.sync", dev_id, None, "syncDevice"),
            ("m365.user.license-change", user_id, {"skuId": sku_id, "verb": "assign"}, "assignLicense"),
            ("m365.user.license-change", user_id, {"skuId": sku_id, "verb": "unassign"}, "removeLicenses"),
            ("avd.host.toggle-drain", _arm_avd_host_id(), {"allowNewSession": False}, "-AllowNewSession:$false"),
            ("azure.vm.deallocate", _arm_vm_id(), None, "az vm deallocate"),
            ("pac.env.toggle-admin-mode", env_id, {"state": "AdminMode"}, "--runtime-state AdminMode"),
            # Excluded out-of-band actions & L3 templates
            ("azure.vm.start", _arm_vm_id(), None, "az vm start"),
            ("avd.host.restart-agent", _arm_avd_host_id(), None, "Restart-Service RDAgentBootLoader"),
            ("intune.device.wipe", dev_id, None, "/wipe"),
            ("entra.role.assign", user_id, {"roleDefinitionId": role_id}, "roleAssignments"),
            ("entra.ca.modify", pol_id, {"state": "disabled"}, "conditionalAccess/policies"),
            ("azure.resource.delete", _arm_vm_id(), None, "az resource delete"),
            ("m365.tenant.modify", tid, None, "/organization/"),
            ("pac.env.delete", env_id, None, "pac admin delete"),
        ]

        cloud_markers = {
            "commercial": ("AzureCloud", "https://graph.microsoft.com", "Global", "Public"),
            "usgov-gcc": ("AzureCloud", "https://graph.microsoft.com", "Global", "UsGov"),
            "usgov-gcchigh": ("AzureUSGovernment", "https://graph.microsoft.us", "USGov", "UsGovHigh"),
            "usgov-dod": ("AzureUSGovernment", "https://dod-graph.microsoft.us", "USGovDoD", "UsGovDod"),
        }

        for cloud, (az_c, graph_ep, mg_env, pac_c) in cloud_markers.items():
            for action_id, target, params, marker in cases:
                with self.subTest(cloud=cloud, action_id=action_id, marker=marker):
                    res = f1.build_f1_backup(action_id, cloud, target, params=params)
                    self.assertIn(res["templateSha256"], f1.F1_TEMPLATE_ALLOWLIST_SHAS)
                    self.assertEqual(
                        res["renderedSha256"],
                        hashlib.sha256(res["command"].encode("utf-8")).hexdigest(),
                    )
                    self.assertIn(marker, res["command"])
                    if "az cloud set" in res["command"]:
                        self.assertIn(az_c, res["command"])
                    if "Invoke-MgGraphRequest" in res["command"]:
                        self.assertIn(graph_ep, res["command"])
                        self.assertIn(f"-Environment {mg_env}", res["command"])
                    if "pac auth create" in res["command"]:
                        self.assertIn(f"--cloud {pac_c}", res["command"])
                    verified = egress.verify_f1_snippet(
                        res["command"], res["templateSha256"], set(f1.F1_TEMPLATE_ALLOWLIST_SHAS)
                    )
                    self.assertTrue(verified["verified"])
                    self.assertTrue(verified["copyAllowed"])

    def test_f1_rejects_forbidden_chars_and_injection_before_verify(self) -> None:
        base_id = _synthetic_uuid("bad-target")
        bad_chars = ("'", "\n", "\r", "\x00", "\x1f", "\x7f", "\x9f", "\u202e", "\u2066", "\U000e0041", "\u200b", "\ufeff", ";", "$", "`")
        with mock.patch.object(f1, "verify_f1_snippet", side_effect=AssertionError("must fail before verify_f1_snippet")):
            for ch in bad_chars:
                with self.subTest(char=repr(ch)):
                    with self.assertRaises(ValueError):
                        f1.build_f1_backup("entra.user.revoke-sessions", "commercial", f"{base_id}{ch}")
                    with self.assertRaises(ValueError):
                        f1.build_f1_backup(
                            "entra.group.member-change",
                            "commercial",
                            base_id,
                            params={"userId": f"{base_id}{ch}", "verb": "add"},
                        )
            with self.assertRaises(ValueError):
                f1.build_f1_backup("unknown.action", "commercial", base_id)
            with self.assertRaises(ValueError):
                f1.build_f1_backup("entra.user.revoke-sessions", "usgov-high", base_id)

    def test_f1_pac_env_prefix_fallback_and_m365_add_remove_verbs(self) -> None:
        env_id = _synthetic_uuid("pac-env-1")
        user_id = _synthetic_uuid("m365-user-1")
        sku_id = _synthetic_uuid("m365-sku-1")

        # pac-env:<uuid> prefix and params["environmentId"] fallback
        r_pref = f1.build_f1_backup(
            "pac.env.toggle-admin-mode",
            "usgov-gcc",
            f"pac-env:{env_id}",
            params={"state": "Enabled"},
        )
        self.assertIn(env_id, r_pref["command"])
        self.assertIn("--cloud UsGov", r_pref["command"])

        r_fallback = f1.build_f1_backup(
            "pac.env.toggle-admin-mode",
            "commercial",
            "env-slug-name",
            params={"environmentId": env_id, "state": "AdminMode"},
        )
        self.assertIn(env_id, r_fallback["command"])
        self.assertIn("--runtime-state AdminMode", r_fallback["command"])

        with self.assertRaises(ValueError):
            f1.build_f1_backup(
                "pac.env.toggle-admin-mode",
                "commercial",
                env_id,
                params={"environmentId": env_id, "state": "Disabled"},
            )

        r_del = f1.build_f1_backup("pac.env.delete", "usgov-gcchigh", f"pac-env:{env_id}")
        self.assertIn(env_id, r_del["command"])
        self.assertIn("pac admin delete", r_del["command"])

        # m365.user.license-change add/remove normalized to assign/unassign
        r_add = f1.build_f1_backup(
            "m365.user.license-change",
            "commercial",
            user_id,
            params={"userId": user_id, "skuId": sku_id, "verb": "add"},
        )
        self.assertIn("addLicenses=@(", r_add["command"])
        self.assertIn(sku_id, r_add["command"])

        r_rem = f1.build_f1_backup(
            "m365.user.license-change",
            "commercial",
            user_id,
            params={"userId": user_id, "skuId": sku_id, "verb": "remove"},
        )
        self.assertIn(f'removeLicenses=@("{sku_id}")', r_rem["command"])


class Phase1McpParityTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.tmp = Path(self._tmp.name)
        self.vault = self.tmp / "vault"
        self.vault.mkdir()
        self.bundles = self.tmp / "bundles"
        self.bundles.mkdir()
        self.switch_file = self.tmp / "switch.flag"
        self.switch_file.write_text("run", encoding="utf-8")
        self.core = tools.AvdSwarmMcpCore(
            repo_root=ROOT,
            vault_dir=self.vault,
            bundle_dir=self.bundles,
            switch_file=self.switch_file,
            egress_mode="redacted",
        )

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_mcp_tools_list_14_and_zero_commit_tool_invariant(self) -> None:
        resp = server.handle_jsonrpc_message(
            self.core, {"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}}
        )
        assert resp is not None
        listed = resp["result"]["tools"]
        self.assertEqual(len(listed), 17)
        self.assertEqual(len(tools.FROZEN_TOOL_ALLOWLIST), 17)
        names = {t["name"] for t in listed}
        self.assertIn("avd_five_plane_posture_get", names)
        self.assertIn("avd_entity_360_get", names)
        for t in listed:
            name_l = t["name"].lower()
            for forbidden in ("execute", "apply", "approve", "commit"):
                self.assertNotIn(forbidden, name_l)

    def test_five_plane_posture_and_entity_360_envelopes(self) -> None:
        (self.vault / "estate").mkdir()
        (self.vault / "estate" / "posture.json").write_text(
            json.dumps(
                {
                    "poolSummaries": [
                        {"poolRef": "pool-real", "hostCount": 2, "healthyCount": 2, "activeSessions": 1, "status": "healthy"},
                        {"poolRef": "pool-trap", "tags": {"avd-security-canary": "true"}},
                    ],
                    "openGaps": [{"factId": "gap-1", "status": "open", "summary": "gap"}],
                }
            ),
            encoding="utf-8",
        )

        posture_res = self.core.call_tool(
            "avd_five_plane_posture_get", {"profileId": "contoso-prod", "cloud": "usgov-gcchigh"}
        )
        posture_env = posture_res["structuredContent"]
        self.core.schemas.validate_envelope(posture_env)
        self.assertEqual(posture_env["schemaVersion"], "five-plane-posture/v1")
        self.assertEqual(set(posture_env["payload"]["planes"].keys()), {"azure", "avd", "entra", "intune", "m365", "power-platform"})
        self.assertEqual(posture_env["payload"]["planes"]["avd"]["summaryCounters"]["pools"], 1)
        self.assertIn('<untrusted_avd_data nonce="', posture_res["content"][0]["text"])

        e360_res = self.core.call_tool(
            "avd_entity_360_get",
            {"entityType": "user", "opaqueRef": f"user:{_synthetic_uuid('alice')}", "profileId": "contoso-prod", "cloud": "usgov-dod"},
        )
        e360_env = e360_res["structuredContent"]
        self.core.schemas.validate_envelope(e360_env)
        self.assertEqual(e360_env["schemaVersion"], "entity-360/v1")
        self.assertEqual(e360_env["payload"]["availableActions"], ["entra.user.revoke-sessions", "m365.user.license-change"])
        self.assertIn('<untrusted_avd_data nonce="', e360_res["content"][0]["text"])

    def test_avd_propose_change_phase1_and_legacy_parity(self) -> None:
        # 1. Phase 1 flagship action -> local-l2-plan/v1 with approvable=false, JCS hash, handoff, F1 cliBackup
        uid = _synthetic_uuid("target-user")
        res = self.core.call_tool(
            "avd_propose_change",
            {
                "actionId": "entra.user.revoke-sessions",
                "profileId": "contoso-comm",
                "cloud": "usgov-gcchigh",
                "targetRef": {"entityType": "user", "opaqueRef": f"user:{uid}", "displayLabel": "Alice"},
                "loopbackPort": 51234,
            },
        )
        env = res["structuredContent"]
        self.core.schemas.validate_envelope(env)
        self.assertEqual(env["schemaVersion"], "local-l2-plan/v1")
        self.assertEqual(env["layer"], 2)
        payload = env["payload"]
        self.assertIs(payload["approvable"], False)
        self.assertIs(res["_meta"]["approvable"], False)
        self.assertEqual(payload["planHash64"], jcs.compute_local_l2_plan_hash64(payload))
        self.assertEqual(payload["handoff"]["loopbackUrl"], f"http://127.0.0.1:51234/#plan/{payload['planHash64']}")
        self.assertEqual(payload["handoff"]["cliConfirmCommand"], f"avd-workbench execute --plan-hash {payload['planHash64']}")
        self.assertIn("https://graph.microsoft.us", payload["cliBackup"]["command"])
        self.assertEqual(
            payload["cliBackup"]["renderedSha256"],
            hashlib.sha256(payload["cliBackup"]["command"].encode("utf-8")).hexdigest(),
        )

        # Excluded Phase 1 action refused
        with self.assertRaises(tools.ToolExecutionError):
            self.core.call_tool(
                "avd_propose_change",
                {"actionId": "azure.vm.start", "targetRef": _arm_vm_id()},
            )

        # 2. Legacy plan -> plan-gate-inspector/v1 behavior 100% preserved
        legacy_plan = {
            "planId": "plan-20270101-01",
            "action": "host.drain",
            "cloud": "commercial",
            "targetSurface": "avd",
            "evidence": [{"factId": "c11.sessionHosts.status@hp-3fa2c1d0"}],
            "why": {"kind": "fix", "decision": "dec-0001"},
            "rollback": {"restoreAllowNewSession": True},
            "preconditionState": {
                "targetDigest": "sh-1",
                "allowNewSession": True,
                "heartbeatFresh": True,
                "activeSessions": 0,
                "recentConnectionsInWindow": False,
                "powerLocked": False,
                "scalingExcluded": False,
                "powerState": "running",
                "availableHostsAfterAction": 3,
                "requiredAvailableHostsFloor": 2,
                "inFlightPlanOnPool": None,
                "serviceHealthClear": True,
            },
        }
        leg_res = self.core.call_tool("avd_propose_change", {"plan": legacy_plan})
        leg_env = leg_res["structuredContent"]
        self.core.schemas.validate_envelope(leg_env)
        self.assertEqual(leg_env["schemaVersion"], "plan-gate-inspector/v1")
        self.assertIs(leg_env["payload"]["approvable"], False)

        # 3. String ARM targetRef sets resourcePath; invalid/missing params rejected via validate_action_params
        arm_res = self.core.call_tool(
            "avd_propose_change",
            {
                "actionId": "avd.host.toggle-drain",
                "targetRef": _arm_avd_host_id(),
                "params": {"allowNewSession": False},
            },
        )
        arm_payload = arm_res["structuredContent"]["payload"]
        self.assertEqual(arm_payload["targetRef"]["resourcePath"], _arm_avd_host_id())
        self.assertEqual(arm_payload["tenantHash"], hashlib.sha256(b"local-default").hexdigest())

        with self.assertRaises(tools.ToolExecutionError):
            self.core.call_tool(
                "avd_propose_change",
                {"actionId": "m365.user.license-change", "targetRef": f"user:{uid}", "params": {}},
            )

    def test_http_server_harness_read_scope_enforcement(self) -> None:
        now = 1_900_000_000.0
        tokens = {
            "tok-read": http_server.TokenClaims(
                aud="api://avd-swarm-mcp",
                iss="https://login.microsoftonline.com/<tenant-id>/v2.0",
                tid="contoso-tid",
                oid="oid-harness-1",
                azp="app-harness",
                scopes=frozenset({http_server.HARNESS_READ_SCOPE}),
                exp=now + 600,
                is_harness=True,
            ),
            "tok-propose-only": http_server.TokenClaims(
                aud="api://avd-swarm-mcp",
                iss="https://login.microsoftonline.com/<tenant-id>/v2.0",
                tid="contoso-tid",
                oid="oid-harness-2",
                azp="app-harness",
                scopes=frozenset({http_server.HARNESS_PROPOSE_SCOPE}),
                exp=now + 600,
                is_harness=True,
            ),
        }
        cfg = http_server.HttpMcpConfig(harness_app_ids=frozenset({"app-harness"}))
        state = http_server.HttpMcpState(
            core=self.core,
            config=cfg,
            token_verifier=tokens.get,
            clock=lambda: now,
        )
        srv = ThreadingHTTPServer(("127.0.0.1", 0), http_server.make_http_handler(state))
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        port = srv.server_address[1]
        try:
            def _post(tok: str, tool_name: str, args: dict) -> tuple[int, dict, dict]:
                body = json.dumps(
                    {
                        "jsonrpc": "2.0",
                        "id": 1,
                        "method": "tools/call",
                        "params": {"name": tool_name, "arguments": args},
                    }
                ).encode("utf-8")
                conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5.0)
                conn.request(
                    "POST",
                    "/mcp",
                    body=body,
                    headers={
                        "Authorization": f"Bearer {tok}",
                        "MCP-Protocol-Version": http_server.PROTOCOL_2026,
                        "Content-Type": "application/json",
                        "Content-Length": str(len(body)),
                    },
                )
                resp = conn.getresponse()
                hdrs = {k.lower(): v for k, v in resp.getheaders()}
                data = json.loads(resp.read().decode("utf-8"))
                conn.close()
                return resp.status, hdrs, data

            # Harness.Read succeeds on both new tools
            st1, _, d1 = _post("tok-read", "avd_five_plane_posture_get", {})
            self.assertEqual(st1, 200)
            self.assertEqual(d1["result"]["structuredContent"]["schemaVersion"], "five-plane-posture/v1")

            st2, _, d2 = _post("tok-read", "avd_entity_360_get", {"entityType": "device", "opaqueRef": "dev-1"})
            self.assertEqual(st2, 200)
            self.assertEqual(d2["result"]["structuredContent"]["schemaVersion"], "entity-360/v1")

            # Harness.Propose-only fails closed with 403 insufficient-scope + WWW-Authenticate
            for read_tool, args in (
                ("avd_five_plane_posture_get", {}),
                ("avd_entity_360_get", {"entityType": "device", "opaqueRef": "dev-1"}),
            ):
                st_deny, hdrs_deny, d_deny = _post("tok-propose-only", read_tool, args)
                self.assertEqual(st_deny, 403)
                self.assertEqual(d_deny["error"], "insufficient-scope")
                self.assertIn(http_server.HARNESS_READ_SCOPE, hdrs_deny.get("www-authenticate", ""))

            # Harness.Propose succeeds on avd_propose_change Phase 1
            st_prop, _, d_prop = _post(
                "tok-propose-only",
                "avd_propose_change",
                {"actionId": "intune.device.sync", "targetRef": _synthetic_uuid("dev-9")},
            )
            self.assertEqual(st_prop, 200)
            self.assertEqual(d_prop["result"]["structuredContent"]["schemaVersion"], "local-l2-plan/v1")
        finally:
            srv.shutdown()
            srv.server_close()


class Phase1CliAndPyprojectTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.state_dir = Path(self._tmp.name) / "state"

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def _run_cli(self, argv: list[str]) -> tuple[int, str, str]:
        out = io.StringIO()
        err = io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            rc = cli.main(argv)
        return rc, out.getvalue(), err.getvalue()

    def test_pyproject_metadata_and_frozen_deps(self) -> None:
        data = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))
        deps = data["project"]["dependencies"]
        self.assertEqual([d.split("==", 1)[0] for d in deps], ["mcp", "pyyaml"])
        for dep in deps:
            self.assertIn("==", dep, f"Runtime dependency must be exact-pinned: {dep!r}")
        self.assertEqual(data["project"]["scripts"]["avd-workbench"], "workbench_core.cli:main")
        self.assertIn("workbench_core", data["tool"]["hatch"]["build"]["targets"]["wheel"]["packages"])
        self.assertIn(
            "contracts/cloud-profiles.v1.json",
            data["tool"]["hatch"]["build"]["targets"]["wheel"]["force-include"],
        )

    def test_cli_f1_profile_posture_search_entity_propose_execute_audit(self) -> None:
        # 1. f1 subcommand
        uid = _synthetic_uuid("cli-user")
        rc, out, _ = self._run_cli(
            [
                "f1",
                "--action",
                "entra.user.revoke-sessions",
                "--cloud",
                "usgov-dod",
                "--target",
                uid,
                "--json",
            ]
        )
        self.assertEqual(rc, 0)
        f1_doc = json.loads(out)
        self.assertIn("https://dod-graph.microsoft.us", f1_doc["command"])

        # 2. profile create -> list -> activate -> delete
        rc, out, _ = self._run_cli(
            [
                "profile",
                "create",
                "--profile-id",
                "contoso-gov",
                "--label",
                "Contoso Gov",
                "--cloud",
                "usgov-gcchigh",
                "--activate",
                "--state-dir",
                str(self.state_dir),
                "--json",
            ]
        )
        self.assertEqual(rc, 0)
        self.assertTrue(json.loads(out)["active"])

        rc, out, _ = self._run_cli(["profile", "list", "--state-dir", str(self.state_dir), "--json"])
        self.assertEqual(rc, 0)
        self.assertEqual(len(json.loads(out)["profiles"]), 1)

        # 3. posture, search, entity, propose, execute, audit with offline MemoryTokenBroker + _FakeHttpTransport
        fake_transport = _FakeHttpTransport()
        broker = auth.MemoryTokenBroker()
        for res_url in (
            "https://management.usgovcloudapi.net",
            "https://graph.microsoft.us",
            "https://high.api.bap.microsoft.us",
        ):
            broker.set_token("contoso-gov", res_url, "synthetic-bearer-token")

        def _fake_build_fabric(store: object, contracts_dir: Path) -> adapters.WorkbenchAdapterFabric:
            return adapters.WorkbenchAdapterFabric(
                token_broker=broker,
                transport=fake_transport,
                contracts_dir=contracts_dir,
                profile_store=store,
            )

        with mock.patch.object(cli, "_build_fabric", side_effect=_fake_build_fabric):
            rc, out, _ = self._run_cli(["posture", "--state-dir", str(self.state_dir), "--json"])
            self.assertEqual(rc, 0)
            posture_doc = json.loads(out)
            self.assertEqual(set(posture_doc["planes"].keys()), {"azure", "avd", "entra", "intune", "m365", "power-platform"})

            rc, out, _ = self._run_cli(["search", "sh-01", "--plane", "avd", "--state-dir", str(self.state_dir), "--json"])
            self.assertEqual(rc, 0)
            self.assertIn("items", json.loads(out))

            rc, out, _ = self._run_cli(
                ["entity", "azure-resource", _arm_avd_host_id(), "--state-dir", str(self.state_dir), "--json"]
            )
            self.assertEqual(rc, 0)
            self.assertEqual(json.loads(out)["entityType"], "azure-resource")

            # Excluded action refused on propose
            rc_bad, _, _ = self._run_cli(
                [
                    "propose",
                    "--action",
                    "azure.vm.start",
                    "--entity-type",
                    "azure-resource",
                    "--target",
                    _arm_vm_id(),
                    "--state-dir",
                    str(self.state_dir),
                    "--json",
                ]
            )
            self.assertNotEqual(rc_bad, 0)

            # Flagship L2-Light propose -> execute -> audit
            rc, out, _ = self._run_cli(
                [
                    "propose",
                    "--action",
                    "avd.host.toggle-drain",
                    "--entity-type",
                    "azure-resource",
                    "--target",
                    _arm_avd_host_id(),
                    "--params-json",
                    '{"allowNewSession": false}',
                    "--state-dir",
                    str(self.state_dir),
                    "--json",
                ]
            )
            self.assertEqual(rc, 0)
            plan = json.loads(out)
            self.assertIs(plan["approvable"], False)
            plan_hash = plan["planHash64"]

            # Execute using --plan-hash
            rc, out, _ = self._run_cli(
                ["execute", "--plan-hash", plan_hash, "--state-dir", str(self.state_dir), "--json"]
            )
            self.assertEqual(rc, 0)
            exec_res = json.loads(out)
            self.assertEqual(exec_res["verifyStatus"], "verified")
            self.assertEqual(exec_res["planHash64"], plan_hash)

            # Execute refuses excluded action in --plan-file
            bad_plan_path = self.state_dir / "bad-plan.json"
            bad_plan_path.write_text(json.dumps({**plan, "actionId": "azure.vm.start"}), encoding="utf-8")
            rc_ex, _, _ = self._run_cli(
                [
                    "execute",
                    "--plan-hash",
                    plan_hash,
                    "--plan-file",
                    str(bad_plan_path),
                    "--state-dir",
                    str(self.state_dir),
                    "--json",
                ]
            )
            self.assertNotEqual(rc_ex, 0)

        # Audit check
        rc, out, _ = self._run_cli(["audit", "--limit", "10", "--state-dir", str(self.state_dir), "--json"])
        self.assertEqual(rc, 0)
        audit_doc = json.loads(out)
        self.assertGreaterEqual(audit_doc["count"], 2)  # pre-dispatch intent + terminal execution

        # Delete profile
        rc, out, _ = self._run_cli(
            ["profile", "delete", "contoso-gov", "--state-dir", str(self.state_dir), "--json"]
        )
        self.assertEqual(rc, 0)
        self.assertTrue(json.loads(out)["deleted"])

    def test_regression_cli_execute_blocks_jti_replay_and_inactive_profile(self) -> None:
        rc, _, _ = self._run_cli(
            [
                "profile",
                "create",
                "--profile-id",
                "cli-active",
                "--label",
                "CLI Active",
                "--cloud",
                "commercial",
                "--activate",
                "--state-dir",
                str(self.state_dir),
                "--json",
            ]
        )
        self.assertEqual(rc, 0)
        rc, _, _ = self._run_cli(
            [
                "profile",
                "create",
                "--profile-id",
                "cli-inactive",
                "--label",
                "CLI Inactive",
                "--cloud",
                "usgov-gcchigh",
                "--state-dir",
                str(self.state_dir),
                "--json",
            ]
        )
        self.assertEqual(rc, 0)

        fake_transport = _FakeHttpTransport()
        broker = auth.MemoryTokenBroker()
        for pid, arm, graph, bap in (
            ("cli-active", "https://management.azure.com", "https://graph.microsoft.com", "https://api.bap.microsoft.com"),
            ("cli-inactive", "https://management.usgovcloudapi.net", "https://graph.microsoft.us", "https://high.api.bap.microsoft.us"),
        ):
            for res in (arm, graph, bap):
                broker.set_token(pid, res, "synthetic-bearer-token")

        def _fake_build_fabric(store: object, contracts_dir: Path) -> adapters.WorkbenchAdapterFabric:
            return adapters.WorkbenchAdapterFabric(
                token_broker=broker,
                transport=fake_transport,
                contracts_dir=contracts_dir,
                profile_store=store,
            )

        with mock.patch.object(cli, "_build_fabric", side_effect=_fake_build_fabric):
            # 1. Propose and execute once on active profile
            rc, out, _ = self._run_cli(
                [
                    "propose",
                    "--action",
                    "avd.host.toggle-drain",
                    "--entity-type",
                    "azure-resource",
                    "--target",
                    _arm_avd_host_id(),
                    "--params-json",
                    '{"allowNewSession": false}',
                    "--state-dir",
                    str(self.state_dir),
                    "--json",
                ]
            )
            self.assertEqual(rc, 0)
            plan_hash = json.loads(out)["planHash64"]

            rc_first, _, _ = self._run_cli(
                ["execute", "--plan-hash", plan_hash, "--state-dir", str(self.state_dir), "--json"]
            )
            self.assertEqual(rc_first, 0)

            # Second CLI invocation with the same planHash64 / jti must fail closed
            rc_replay, _, _ = self._run_cli(
                ["execute", "--plan-hash", plan_hash, "--state-dir", str(self.state_dir), "--json"]
            )
            self.assertNotEqual(rc_replay, 0)

            # 2. Plan proposed for inactive profile must not execute while another profile is active
            rc_inact, out_inact, _ = self._run_cli(
                [
                    "propose",
                    "--action",
                    "avd.host.toggle-drain",
                    "--entity-type",
                    "azure-resource",
                    "--target",
                    _arm_avd_host_id(),
                    "--params-json",
                    '{"allowNewSession": false}',
                    "--profile",
                    "cli-inactive",
                    "--state-dir",
                    str(self.state_dir),
                    "--json",
                ]
            )
            self.assertEqual(rc_inact, 0)
            inact_hash = json.loads(out_inact)["planHash64"]
            rc_cross, _, _ = self._run_cli(
                ["execute", "--plan-hash", inact_hash, "--state-dir", str(self.state_dir), "--json"]
            )
            self.assertNotEqual(rc_cross, 0)

    def test_mcp_propose_to_cli_execute_cross_surface_handoff(self) -> None:
        rc, _, _ = self._run_cli(
            [
                "profile",
                "create",
                "--profile-id",
                "handoff-prof",
                "--label",
                "Handoff Profile",
                "--cloud",
                "commercial",
                "--activate",
                "--state-dir",
                str(self.state_dir),
                "--json",
            ]
        )
        self.assertEqual(rc, 0)

        with tempfile.TemporaryDirectory() as mcp_tmp:
            sw = Path(mcp_tmp) / "switch.flag"
            sw.write_text("run", encoding="utf-8")
            core = tools.AvdSwarmMcpCore(repo_root=ROOT, switch_file=sw, egress_mode="redacted")
            with mock.patch.dict(os.environ, {"AVD_WORKBENCH_STATE_DIR": str(self.state_dir)}):
                mcp_res = core.call_tool(
                    "avd_propose_change",
                    {
                        "actionId": "avd.host.toggle-drain",
                        "profileId": "handoff-prof",
                        "cloud": "commercial",
                        "targetRef": _arm_avd_host_id(),
                        "params": {"allowNewSession": False},
                    },
                )
        plan = mcp_res["structuredContent"]["payload"]
        self.assertIs(plan["approvable"], False)
        plan_file = self.state_dir / "mcp-plan.json"
        plan_file.write_text(json.dumps(plan), encoding="utf-8")

        fake_transport = _FakeHttpTransport()
        broker = auth.MemoryTokenBroker()
        broker.set_token("handoff-prof", "https://management.azure.com", "synthetic-bearer-token")

        def _fake_build_fabric(store: object, contracts_dir: Path) -> adapters.WorkbenchAdapterFabric:
            return adapters.WorkbenchAdapterFabric(
                token_broker=broker,
                transport=fake_transport,
                contracts_dir=contracts_dir,
                profile_store=store,
            )

        with mock.patch.object(cli, "_build_fabric", side_effect=_fake_build_fabric):
            rc_exec, out_exec, _ = self._run_cli(
                [
                    "execute",
                    "--plan-hash",
                    plan["planHash64"],
                    "--plan-file",
                    str(plan_file),
                    "--state-dir",
                    str(self.state_dir),
                    "--json",
                ]
            )
        self.assertEqual(rc_exec, 0)
        exec_doc = json.loads(out_exec)
        self.assertEqual(exec_doc["verifyStatus"], "verified")
        self.assertEqual(exec_doc["planHash64"], plan["planHash64"])

    def test_cli_serve_port_host_binding_parity(self) -> None:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
            probe.bind(("127.0.0.1", 0))
            free_port = probe.getsockname()[1]

        captured: dict[str, object] = {}
        orig_serve_forever = ThreadingHTTPServer.serve_forever

        def _fake_serve_forever(httpd_self: ThreadingHTTPServer) -> None:
            captured["port"] = httpd_self.server_address[1]
            t = threading.Thread(target=orig_serve_forever, args=(httpd_self,), daemon=True)
            t.start()
            try:
                conn = http.client.HTTPConnection("127.0.0.1", free_port, timeout=5.0)
                conn.request("GET", "/api/status", headers={"Host": f"127.0.0.1:{free_port}"})
                resp = conn.getresponse()
                captured["status"] = resp.status
                resp.read()
                conn.close()
            finally:
                httpd_self.shutdown()
                t.join(timeout=2.0)

        with mock.patch.object(ThreadingHTTPServer, "serve_forever", _fake_serve_forever):
            rc, out, _ = self._run_cli(
                ["serve", "--port", str(free_port), "--state-dir", str(self.state_dir), "--json"]
            )
        self.assertEqual(rc, 0)
        self.assertEqual(captured.get("port"), free_port)
        self.assertNotEqual(captured.get("status"), 403)
        self.assertEqual(json.loads(out)["port"], free_port)


if __name__ == "__main__":
    unittest.main()
