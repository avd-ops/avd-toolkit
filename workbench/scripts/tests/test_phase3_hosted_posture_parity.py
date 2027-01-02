# Community research project. Use at your own risk. No warranty. Provided as is; not affiliated with the author's employer or Microsoft.
"""ADR 0086 Phase 3 tests: Tier 2 Hosted read-only 5-plane posture parity via agent_api/MCP."""

from __future__ import annotations

import asyncio
import importlib.util
import json
import sys
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
for _p in (ROOT, ROOT / "buddy", ROOT / "scripts", ROOT / "mcp_server"):
    if str(_p) not in sys.path:
        sys.path.insert(0, str(_p))

import server as buddy_server
from avd_swarm_mcp import contracts


def _load_agent_api_main():
    agent_api_dir = ROOT / "spikes/s1a/agent_api"
    if str(agent_api_dir) not in sys.path:
        sys.path.insert(0, str(agent_api_dir))
    spec = importlib.util.spec_from_file_location("agent_api_main_p3", agent_api_dir / "main.py")
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    with mock.patch.dict(
        "os.environ",
        {
            "CLOUD_ENVIRONMENT": "commercial",
            "AZURE_TENANT_ID": "00000000-0000-0000-0000-000000000000",
            "AVD_HOSTED": "false",
        },
        clear=False,
    ):
        spec.loader.exec_module(mod)
    return mod


class Tier2FivePlanePostureParityTests(unittest.TestCase):
    def test_buddy_five_plane_posture_fails_closed_without_fallback(self) -> None:
        state = buddy_server.BuddyState(
            require_easy_auth=True,
            sim_mode=False,
            runtime_tier="hosted",
            agent_api_url="https://agent-api.example.invalid",
        )
        # 500 or wrong schema from agent_api must raise Tier2PostureUnavailableError (zero fallback).
        with (
            mock.patch.object(state, "_agent_api_request", return_value=(503, {"error": "halt-all"})),
            self.assertRaises(buddy_server.Tier2PostureUnavailableError),
        ):
            state.build_artifact("five-plane-posture")

        with (
            mock.patch.object(
                state,
                "_agent_api_request",
                return_value=(200, {"schemaVersion": "estate-posture/v1", "redacted": True}),
            ),
            self.assertRaises(buddy_server.Tier2PostureUnavailableError),
        ):
            state.build_artifact("five-plane-posture")

        # Valid redacted five-plane-posture/v1 envelope passes schema validation.
        valid_env = state.mcp_core.call_tool(
            "avd_five_plane_posture_get",
            {"profileId": "hosted-readonly", "cloud": "usgov-gcchigh"},
        )["structuredContent"]
        with mock.patch.object(state, "_agent_api_request", return_value=(200, valid_env)):
            out = state.build_artifact("five-plane-posture")
            self.assertEqual(out["schemaVersion"], "five-plane-posture/v1")
            self.assertEqual(out["payload"]["cloud"], "usgov-gcchigh")
            self.assertIs(out["redacted"], True)

        # Unredacted response rejected fail-closed.
        bad_redacted = dict(valid_env, redacted=False)
        with (
            mock.patch.object(state, "_agent_api_request", return_value=(200, bad_redacted)),
            self.assertRaises(buddy_server.Tier2PostureUnavailableError),
        ):
            state.build_artifact("five-plane-posture")

    def test_buddy_sim_mode_five_plane_posture_and_no_clickops_routes(self) -> None:
        state = buddy_server.BuddyState(require_easy_auth=False, sim_mode=True, runtime_tier="demo")
        env = state.build_artifact("five-plane-posture")
        contracts.ArtifactSchemaRegistry(ROOT).validate_envelope(env)
        self.assertEqual(env["schemaVersion"], "five-plane-posture/v1")
        src = (ROOT / "buddy/server.py").read_text(encoding="utf-8")
        self.assertNotIn("/api/local/clickops", src)

    def test_agent_api_routes_registered_and_sovereign_mapping(self) -> None:
        try:
            mod = _load_agent_api_main()
        except ImportError as exc:
            self.skipTest(f"Optional agent_api dependency unavailable: {exc}")
        route_paths = {getattr(r, "path", "") for r in mod.app.routes}
        self.assertIn("/api/artifacts/posture", route_paths)
        self.assertIn("/api/artifacts/five-plane-posture", route_paths)
        self.assertEqual(mod._resolve_hosted_cloud_id("commercial"), "commercial")
        self.assertEqual(mod._resolve_hosted_cloud_id("usgov-gcc"), "usgov-gcc")
        self.assertEqual(mod._resolve_hosted_cloud_id("usgov"), "usgov-gcchigh")
        self.assertEqual(mod._resolve_hosted_cloud_id("usgov-dod"), "usgov-dod")

        class _Req:
            def __init__(self) -> None:
                self.headers: dict[str, str] = {}

        with mock.patch.object(mod, "_check_mission_kill_switch", return_value=None):
            with mock.patch.object(mod, "CLOUD_ENVIRONMENT", "usgov-dod"):
                resp = asyncio.run(mod.artifacts_five_plane_posture(_Req()))
                self.assertEqual(resp.status_code, 200)
                self.assertEqual(resp.headers.get("cache-control"), "no-store")
                body = json.loads(resp.body.decode("utf-8"))
                self.assertEqual(body["schemaVersion"], "five-plane-posture/v1")
                self.assertEqual(body["payload"]["cloud"], "usgov-dod")
                self.assertIs(body["redacted"], True)

            resp2 = asyncio.run(mod.artifacts_posture(_Req()))
            self.assertEqual(resp2.status_code, 200)
            body2 = json.loads(resp2.body.decode("utf-8"))
            self.assertEqual(body2["schemaVersion"], "estate-posture/v1")
            self.assertIs(body2["redacted"], True)

        # Kill-switch blocks fail-closed with 503.
        ks_resp = mod.JSONResponse({"error": "halt-all"}, status_code=503)
        with mock.patch.object(mod, "_check_mission_kill_switch", return_value=ks_resp):
            blocked = asyncio.run(mod.artifacts_five_plane_posture(_Req()))
            self.assertEqual(blocked.status_code, 503)


if __name__ == "__main__":
    unittest.main()
