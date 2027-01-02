# Community research project. Use at your own risk. No warranty. Provided as is; not affiliated with the author's employer or Microsoft.
"""ADR 0086 Phase 2 tests: pinned upstream MCP federation, Commercial Graph UTCM drift, MCP tools, and CLI."""

from __future__ import annotations

import io
import json
import sys
import tempfile
import unittest
import uuid
from contextlib import redirect_stdout
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
for _p in (ROOT, ROOT / "buddy", ROOT / "scripts", ROOT / "mcp_server"):
    if str(_p) not in sys.path:
        sys.path.insert(0, str(_p))

from avd_swarm_mcp import server as mcp_server
from avd_swarm_mcp import tools as mcp_tools

from workbench_core import cli, f1
from workbench_core.mcp_federation import (
    IT_ADMINS_METER_DISCLOSURE,
    IT_ADMINS_RATE_LIMIT_PER_MIN,
    FederationCloudError,
    FederationDisabledError,
    FederationError,
    FederationRateLimitError,
    FederationToolDeniedError,
    FederationVersionError,
    SlidingWindowRateLimiter,
    UpstreamMcpGateway,
)
from workbench_core.profiles import ProfileError, ProfileStore
from workbench_core.utcm import UTCM_REQUIRED_SCOPE, UtcmDriftClient


class UpstreamMcpFederationTests(unittest.TestCase):
    def test_disabled_by_default_and_kill_switch_fail_closed(self) -> None:
        gw_off = UpstreamMcpGateway(enabled=False)
        with self.assertRaises(FederationDisabledError):
            gw_off.call_tool("azure-mcp", "pricing_get", {})

        gw_halt = UpstreamMcpGateway(enabled=True, kill_switch_position_fn=lambda: "halt-all")
        with self.assertRaises(FederationError):
            gw_halt.call_tool("azure-mcp", "pricing_get", {})

        gw_agents = UpstreamMcpGateway(enabled=True, kill_switch_position_fn=lambda: "halt-agents")
        with self.assertRaises(FederationError):
            gw_agents.call_tool("azure-mcp", "pricing_get", {})

    def test_version_pin_rejects_latest_wildcard_and_mismatch(self) -> None:
        for bad_ver in ("latest", "*", "^3.0.3", "~3.0.3", "2.9.9"):
            gw = UpstreamMcpGateway(enabled=True, configured_versions={"azure-mcp": bad_ver})
            with self.assertRaises(FederationVersionError, msg=bad_ver):
                gw.call_tool("azure-mcp", "pricing_get", {})

    def test_it_admins_mcp_commercial_opt_in_allowlist_and_rate_limit(self) -> None:
        now = [100.0]
        limiter = SlidingWindowRateLimiter(clock=lambda: now[0])
        gw = UpstreamMcpGateway(
            enabled=True,
            rate_limiter=limiter,
            invoker=lambda spec, name, args: {"ok": True, "tool": name},
        )
        # Blocked on all sovereign clouds even if opt-in=True
        for sov_cloud in ("usgov-gcc", "usgov-gcchigh", "usgov-dod"):
            with self.assertRaises(FederationCloudError, msg=sov_cloud):
                gw.call_tool(
                    "it-admins-mcp",
                    "microsoft_graph_get",
                    {"path": "/users"},
                    cloud=sov_cloud,
                    it_admins_opt_in=True,
                )

        # Requires explicit opt-in on Commercial
        with self.assertRaises(FederationCloudError):
            gw.call_tool("it-admins-mcp", "microsoft_graph_get", {}, cloud="commercial", it_admins_opt_in=False)

        # Write & consent tools strictly blocked
        for blocked in (
            "microsoft_graph_post",
            "microsoft_graph_put",
            "microsoft_graph_patch",
            "microsoft_graph_delete",
            "request_access",
        ):
            with self.assertRaises(FederationToolDeniedError, msg=blocked):
                gw.call_tool("it-admins-mcp", blocked, {}, cloud="commercial", it_admins_opt_in=True)

        # Allowed up to 100 req/min/user; 101st fails with 429
        for _ in range(IT_ADMINS_RATE_LIMIT_PER_MIN):
            res = gw.call_tool(
                "it-admins-mcp",
                "microsoft_graph_get",
                {"path": "/users"},
                cloud="commercial",
                operator="op-1",
                it_admins_opt_in=True,
            )
            self.assertEqual(res["meterDisclosure"], IT_ADMINS_METER_DISCLOSURE)
        with self.assertRaises(FederationRateLimitError):
            gw.call_tool(
                "it-admins-mcp",
                "microsoft_graph_get",
                {"path": "/users"},
                cloud="commercial",
                operator="op-1",
                it_admins_opt_in=True,
            )

    def test_m365_cli_mcp_blocks_run_command(self) -> None:
        gw = UpstreamMcpGateway(enabled=True, invoker=lambda spec, name, args: {"ok": True})
        with self.assertRaises(FederationToolDeniedError):
            gw.call_tool("m365-cli-mcp", "m365_run_command", {"command": "m365 status"})
        for allowed in ("m365_search_commands", "m365_get_command_docs", "m365_get_best_practices"):
            res = gw.call_tool("m365-cli-mcp", allowed, {})
            self.assertTrue(res["result"]["ok"])

    def test_lokka_mcp_read_only_wrapper_and_ssrf_guards(self) -> None:
        gw = UpstreamMcpGateway(enabled=True, invoker=lambda spec, name, args: {"ok": True})
        for blocked in ("set-access-token", "add-graph-permission"):
            with self.assertRaises(FederationToolDeniedError, msg=blocked):
                gw.call_tool("lokka-mcp", blocked, {})

        # Valid GET passes
        ok = gw.call_tool("lokka-mcp", "Lokka-Microsoft", {"apiType": "graph", "method": "get", "path": "/v1.0/users"})
        self.assertTrue(ok["result"]["ok"])

        # Non-GET, body, fetchAll, SSRF paths blocked
        bad_args_list = [
            {"apiType": "graph", "method": "post", "path": "/v1.0/users"},
            {"apiType": "graph", "method": "delete", "path": "/v1.0/users/1"},
            {"apiType": "graph", "method": "get", "path": "/v1.0/users", "body": {"a": 1}},
            {"apiType": "graph", "method": "get", "path": "/v1.0/users", "fetchAll": True},
            {"apiType": "graph", "method": "get", "path": "/v1.0/@evil.example/users"},
            {"apiType": "graph", "method": "get", "path": "//evil.example/users"},
            {"apiType": "graph", "method": "get", "path": "https://evil.example/users"},
            {"apiType": "graph", "method": "get", "path": "/v1.0/../secrets"},
        ]
        for bad_args in bad_args_list:
            with self.assertRaises(FederationToolDeniedError, msg=str(bad_args)):
                gw.call_tool("lokka-mcp", "Lokka-Microsoft", bad_args)

    def test_profile_store_rejects_it_admins_opt_in_on_usgov(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            store = ProfileStore(Path(td))
            with self.assertRaises(ProfileError):
                store.save_profile(
                    {
                        "profileId": "gov-test",
                        "label": "Gov",
                        "cloud": "usgov-gcchigh",
                        "badgeColorToken": "warn",
                        "authMode": "cli-broker",
                        "enabledPlanes": ["entra"],
                        "aiMode": "deterministic",
                        "itAdminsMcpOptIn": True,
                    }
                )


class UtcmDriftTests(unittest.TestCase):
    def test_zero_http_unsupported_cloud_on_all_usgov_clouds(self) -> None:
        calls = []

        def fake_get(url, headers, timeout_s):
            calls.append(url)
            return 200, {"value": []}

        client = UtcmDriftClient(transport=fake_get)
        for sov_cloud in ("usgov-gcc", "usgov-gcchigh", "usgov-dod"):
            res = client.collect_drifts({"cloud": sov_cloud, "profileId": "gov-1"})
            self.assertEqual(res["status"], "unsupported-cloud")
            self.assertEqual(res["activeCount"], 0)
        self.assertEqual(calls, [])

    def test_commercial_drift_parsing_plane_mapping_and_error_states(self) -> None:
        sample_payload = {
            "value": [
                {
                    "id": "drift-1",
                    "monitorId": "mon-1",
                    "tenantId": str(uuid.uuid5(uuid.NAMESPACE_URL, "https://contoso.example/utcm-tenant-1")),
                    "resourceType": "microsoft.aad.conditionalaccesspolicy",
                    "baselineResourceDisplayName": "Corporate Access",
                    "firstReportedDateTime": "2027-01-01T06:00:00Z",
                    "status": "active",
                    "driftedProperties": [{"propertyName": "State", "currentValue": "Disabled", "desiredValue": "Enabled"}],
                },
                {
                    "id": "drift-2",
                    "monitorId": "mon-1",
                    "resourceType": "microsoft.intune.devicecompliancepolicy",
                    "baselineResourceDisplayName": "Win11 Compliance",
                    "status": "active",
                    "driftedProperties": [],
                },
                {
                    "id": "drift-3",
                    "monitorId": "mon-2",
                    "resourceType": "microsoft.exchange.accepteddomain",
                    "baselineResourceDisplayName": "Accepted Domain",
                    "status": "fixed",
                    "driftedProperties": [],
                },
            ]
        }
        client = UtcmDriftClient(transport=lambda url, h, t: (200, sample_payload))
        res = client.collect_drifts({"cloud": "commercial", "profileId": "c1"}, top=10)
        self.assertEqual(res["status"], "ok")
        self.assertEqual(res["activeCount"], 2)
        self.assertEqual(res["byPlane"], {"entra": 1, "intune": 1, "m365": 0})
        self.assertEqual(res["requiredScope"], UTCM_REQUIRED_SCOPE)
        self.assertNotIn("tenantId", json.dumps(res["drifts"]))

        for status_code, expected in ((403, "missing-scope"), (404, "degraded"), (429, "degraded")):
            err_client = UtcmDriftClient(transport=lambda url, h, t, s=status_code: (s, {}))
            self.assertEqual(err_client.collect_drifts({"cloud": "commercial"})["status"], expected)

        # F1 backup command works on commercial and refuses USGov
        f1_ok = f1.build_f1_backup("utcm.drifts.list", "commercial", "tenant")
        self.assertIn("Get-MgAdminConfigurationManagementConfigurationDrift", f1_ok["command"])
        with self.assertRaises(ValueError):
            f1.build_f1_backup("utcm.drifts.list", "usgov-dod", "tenant")


class Phase2McpAndCliParityTests(unittest.TestCase):
    def test_mcp_allowlist_16_and_new_tools(self) -> None:
        self.assertEqual(len(mcp_tools.FROZEN_TOOL_ALLOWLIST), 16)
        self.assertIn("avd_witness_evaluate", mcp_tools.FROZEN_TOOL_ALLOWLIST)
        self.assertIn("avd_utcm_drift_get", mcp_tools.FROZEN_TOOL_ALLOWLIST)
        for name in mcp_tools.FROZEN_TOOL_ALLOWLIST:
            for forbidden in ("execute", "apply", "approve", "commit"):
                self.assertNotIn(forbidden, name.lower())

        with tempfile.TemporaryDirectory() as td:
            vault = Path(td) / "vault"
            bundles = Path(td) / "bundles"
            vault.mkdir()
            bundles.mkdir()
            sw = Path(td) / "switch"
            sw.write_text("run", encoding="utf-8")
            core = mcp_tools.AvdSwarmMcpCore(
                repo_root=ROOT,
                vault_dir=vault,
                bundle_dir=bundles,
                switch_file=sw,
                egress_mode="redacted",
            )
            utcm_resp = mcp_server.handle_jsonrpc_message(
                core,
                {
                    "jsonrpc": "2.0",
                    "id": 2,
                    "method": "tools/call",
                    "params": {"name": "avd_utcm_drift_get", "arguments": {"cloud": "usgov-dod"}},
                },
            )
            assert utcm_resp is not None
            payload_text = utcm_resp["result"]["content"][0]["text"]
            self.assertIn("unsupported-cloud", payload_text)

    def test_cli_federation_and_utcm_subcommands(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            buf = io.StringIO()
            with redirect_stdout(buf):
                rc = cli.main(["--state-dir", td, "--json", "federation", "list", "--cloud", "usgov-gcchigh"])
            self.assertEqual(rc, 0)
            fed = json.loads(buf.getvalue())
            self.assertEqual(len(fed["servers"]), 5)
            it_admins = next(s for s in fed["servers"] if s["serverId"] == "it-admins-mcp")
            self.assertIn(it_admins["status"], ("disabled", "unsupported-cloud"))

            buf2 = io.StringIO()
            with redirect_stdout(buf2):
                rc2 = cli.main(["--state-dir", td, "--json", "federation", "check", "--server", "azure-mcp", "--version", "3.0.3"])
            self.assertEqual(rc2, 0)
            self.assertTrue(json.loads(buf2.getvalue())["ok"])

            buf3 = io.StringIO()
            with redirect_stdout(buf3):
                rc3 = cli.main(["--state-dir", td, "--json", "utcm", "drifts", "--cloud", "usgov-dod"])
            self.assertEqual(rc3, 0)
            self.assertEqual(json.loads(buf3.getvalue())["status"], "unsupported-cloud")


if __name__ == "__main__":
    unittest.main()
