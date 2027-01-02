# Community research project. Use at your own risk. No warranty. Provided as is; not affiliated with the author's employer or Microsoft.
"""ADR 0086 Phase 2 tests: Cross-Family Witness Gate, witness-verdict/v1 schema, and executor/bridge integration."""

from __future__ import annotations

import base64
import hashlib
import json
import os
import subprocess
import sys
import tempfile
import unittest
import urllib.error
import urllib.request
import uuid
from datetime import UTC, datetime, timedelta
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
for _p in (ROOT, ROOT / "buddy", ROOT / "scripts", ROOT / "mcp_server"):
    if str(_p) not in sys.path:
        sys.path.insert(0, str(_p))

import local_bridge
from avd_swarm_mcp import contracts

from workbench_core.adapters import HttpResponse, WorkbenchAdapterFabric
from workbench_core.audit import AuditLog
from workbench_core.auth import MemoryTokenBroker
from workbench_core.executor import LocalL2Executor, WitnessBlockedError
from workbench_core.profiles import ProfileStore
from workbench_core.witness import (
    ApprovalFatigueTracker,
    ByoCloudWitnessAdapter,
    ExternalCliWitnessAdapter,
    LocalOllamaWitnessAdapter,
    WitnessGate,
    WitnessStore,
    build_cold_witness_bundle,
    validate_witness_verdict,
)


def _synthetic_uuid(label: str) -> str:
    return str(uuid.uuid5(uuid.NAMESPACE_URL, f"https://contoso.example/{label}"))


def _make_jwt(claims: dict) -> str:
    enc = lambda d: base64.urlsafe_b64encode(json.dumps(d, separators=(",", ":")).encode("utf-8")).rstrip(b"=").decode("ascii")
    return f"{enc({'alg': 'none', 'typ': 'JWT'})}.{enc(claims)}.sig"


USER_UUID = _synthetic_uuid("phase2-user-1")
DEV_UUID = _synthetic_uuid("phase2-device-1")
TENANT_UUID = _synthetic_uuid("phase2-tenant-comm-1")
OPERATOR_OID = _synthetic_uuid("phase2-operator-1")


class _StubPlaneTransport:
    def __init__(self) -> None:
        self._revoked = False

    def request(self, method, url, *, headers=None, json_body=None, timeout_s=4.0):
        if "managedDevices" in url and method == "GET":
            return HttpResponse(
                200,
                {},
                json.dumps({"id": DEV_UUID, "deviceName": "dev-01", "lastSyncDateTime": "2027-01-01T10:00:00Z"}).encode("utf-8"),
            )
        if "syncDevice" in url and method == "POST":
            return HttpResponse(204, {}, b"")
        if "revokeSignInSessions" in url and method == "POST":
            self._revoked = True
            return HttpResponse(200, {}, json.dumps({"value": True}).encode("utf-8"))
        if "/users/" in url and method == "GET":
            valid_from = "2027-01-01T12:00:00Z" if self._revoked else "2027-01-01T09:00:00Z"
            return HttpResponse(
                200,
                {"etag": '"etag-1"'},
                json.dumps(
                    {
                        "id": USER_UUID,
                        "userPrincipalName": "alice@contoso.com",
                        "signInSessionsValidFromDateTime": valid_from,
                        "assignedLicenses": [],
                    }
                ).encode("utf-8"),
            )
        return HttpResponse(200, {}, json.dumps({"value": []}).encode("utf-8"))


class _StaticWitnessAdapter:
    def __init__(self, result, *, provider_type="local-ollama", model_family="qwen2.5", egress_mode="local-only"):
        self.result = result
        self.provider_type = provider_type
        self.model_family = model_family
        self.egress_mode = egress_mode
        self.seen_bundles = []

    def evaluate(self, cold_bundle):
        self.seen_bundles.append(cold_bundle)
        if isinstance(self.result, Exception):
            raise self.result
        return dict(self.result)


def _envelope(payload: dict) -> dict:
    return {
        "schemaVersion": "witness-verdict/v1",
        "artifactId": "art-wit-00001",
        "layer": 2,
        "runtimeTier": "local",
        "tokenCost": 0,
        "generatedAtUtc": "2027-01-01T12:00:00Z",
        "provenance": [{"source": "witness-gate", "ref": payload["witnessId"], "sha256Prefix": "a" * 12}],
        "meta": {"scrubberVersion": "1.0.0", "egressMode": "redacted", "untrusted": True},
        "redacted": True,
        "_untrusted": True,
        "payload": payload,
    }


def _make_profile(store: ProfileStore, *, profile_id="comm-1", cloud="commercial", witness_enabled=False):
    prof = {
        "profileId": profile_id,
        "label": "Commercial Test",
        "cloud": cloud,
        "badgeColorToken": "info",
        "authMode": "cli-broker",
        "enabledPlanes": ["azure", "avd", "entra", "intune", "m365", "power-platform"],
        "aiMode": "deterministic",
        "tenantHash": hashlib.sha256(TENANT_UUID.encode("utf-8")).hexdigest(),
        "witnessEnabled": witness_enabled,
        "active": True,
    }
    return store.save_profile(prof)


def _seed_broker(broker: MemoryTokenBroker, profile_id: str) -> None:
    now = int(datetime.now(UTC).timestamp())
    graph = "https://graph.microsoft.com"
    for scopes in ((), ("User.RevokeSessions.All",)):
        tok = _make_jwt(
            {
                "tid": TENANT_UUID,
                "oid": OPERATOR_OID,
                "iss": f"https://login.microsoftonline.com/{TENANT_UUID}/v2.0",
                "aud": graph,
                "exp": now + 3600,
                "nbf": now - 60,
                "scp": " ".join(scopes) if scopes else "user_impersonation",
            }
        )
        broker.set_token(profile_id, graph, tok, scopes=scopes)
    broker.set_cli_context(
        profile_id,
        {
            "az": {"tid": TENANT_UUID, "cloud": "AzureCloud"},
            "pac": {"tid": TENANT_UUID, "cloud": "Public"},
            "m365": {"tid": TENANT_UUID, "graphHost": "graph.microsoft.com"},
        },
    )


class WitnessSchemaAndColdIsolationTests(unittest.TestCase):
    def setUp(self) -> None:
        self.registry = contracts.ArtifactSchemaRegistry(ROOT)

    def test_witness_verdict_schema_valid_and_rejects_extra_keys(self) -> None:
        valid = {
            "witnessId": "wit-abcdef123456",
            "planHash64": "a" * 64,
            "verdict": "dissent",
            "deterministicGatePassed": True,
            "modelFamily": "qwen2.5",
            "providerType": "local-ollama",
            "egressMode": "local-only",
            "factChecks": [{"claim": "target exists", "status": "verified", "detail": "ok"}],
            "missedRisks": ["Token remains live for ~1h."],
            "preconditionGaps": ["Confirm window"],
            "evaluatedAtUtc": "2027-01-01T12:00:00Z",
        }
        self.assertEqual(validate_witness_verdict(valid), [])
        self.registry.validate_envelope(_envelope(valid))

        bad = {**valid, "unexpectedField": "nope"}
        self.assertTrue(validate_witness_verdict(bad))

        bad_enum = {**valid, "verdict": "maybe"}
        self.assertTrue(validate_witness_verdict(bad_enum))

    def test_cold_bundle_strips_proposer_chat_and_pseudonymizes_redacted(self) -> None:
        plan = {
            "planHash64": "b" * 64,
            "profileId": "comm-1",
            "cloud": "commercial",
            "tenantHash": "c" * 32,
            "operator": "alice@contoso.com",
            "actionId": "entra.user.revoke-sessions",
            "riskTier": "L2-Standard",
            "targetRef": {
                "entityType": "user",
                "opaqueRef": f"user:{USER_UUID}",
                "displayLabel": "alice@contoso.com",
                "resourcePath": f"/users/{USER_UUID}",
            },
            "params": {"userId": USER_UUID},
            "beforeState": {"userPrincipalName": "alice@contoso.com"},
            "preconditions": [],
            "cliBackup": {"templateSha256": "d" * 64, "renderedSha256": "e" * 64, "command": "Invoke-MgGraphRequest"},
            "expiresAtUtc": "2027-01-01T12:15:00Z",
            "messages": [{"role": "user", "content": "SECRET CHAT"}],
            "chatHistory": ["should never appear"],
            "proposerRationale": "trust me please",
            "reasoning": "internal chain of thought",
        }
        cold = build_cold_witness_bundle(plan, egress_mode="redacted", hmac_key=b"k" * 32)
        serialized = json.dumps(cold)
        for leak in ("SECRET CHAT", "should never appear", "trust me please", "internal chain of thought", "alice@contoso.com", USER_UUID):
            self.assertNotIn(leak, serialized)
        self.assertTrue(cold["targetRef"]["opaqueRef"].startswith("hmac:"))
        self.assertEqual(cold["planHash64"], "b" * 64)
        self.assertEqual(cold["cliBackupDigests"]["renderedSha256"], "e" * 64)

    def test_same_model_family_fails_closed(self) -> None:
        adapter = _StaticWitnessAdapter({"verdict": "approve"}, model_family="llama3.1:8b")
        gate = WitnessGate(adapter=adapter)
        plan = {
            "planHash64": "a" * 64,
            "actionId": "intune.device.sync",
            "riskTier": "L2-Light",
            "expiresAtUtc": (datetime.now(UTC) + timedelta(minutes=10)).strftime("%Y-%m-%dT%H:%M:%SZ"),
        }
        verdict = gate.evaluate_plan(plan, proposer_model_family="ollama/llama3.1:70b")
        self.assertEqual(verdict["verdict"], "error")
        self.assertEqual(verdict["errorCode"], "same-model-family")
        self.assertEqual(len(adapter.seen_bundles), 0)

    def test_deterministic_gate_failure_cannot_be_overridden_by_approve(self) -> None:
        adapter = _StaticWitnessAdapter(
            {"verdict": "approve", "factChecks": [], "missedRisks": [], "preconditionGaps": [], "rationale": "looks fine"},
            model_family="independent-model",
        )
        gate = WitnessGate(adapter=adapter)
        tampered_plan = {
            "planHash64": "f" * 64,
            "catalogHash": "0" * 64,
            "actionId": "entra.user.revoke-sessions",
            "riskTier": "L2-Standard",
            "expiresAtUtc": "2020-01-01T00:00:00Z",
            "preconditions": [{"name": "breakGlass", "status": "fail", "blocking": True, "detail": "blocked"}],
        }
        verdict = gate.evaluate_plan(tampered_plan, proposer_model_family="other-model")
        self.assertFalse(verdict["deterministicGatePassed"])
        self.assertEqual(verdict["verdict"], "dissent")
        self.assertIn("deterministic-gate-failed", verdict["preconditionGaps"])

    def test_timeout_and_fatigue_tracking(self) -> None:
        tracker = ApprovalFatigueTracker(fast_threshold_s=3.0, streak_limit=5)
        for _ in range(5):
            flagged = tracker.record(approved=True, elapsed_s=1.2)
        self.assertTrue(flagged)
        gate = WitnessGate(
            adapter=_StaticWitnessAdapter(TimeoutError("boom")),
            fatigue_tracker=tracker,
        )
        verdict = gate.evaluate_plan(
            {"planHash64": "a" * 64, "actionId": "intune.device.sync", "riskTier": "L2-Light"}
        )
        self.assertEqual(verdict["verdict"], "error")
        self.assertEqual(verdict["errorCode"], "witness-timeout")
        self.assertTrue(verdict["approvalFatigueFlag"])
        self.assertTrue(any("approval-fatigue" in r for r in verdict["missedRisks"]))


class WitnessAdaptersTests(unittest.TestCase):
    def test_local_ollama_witness_adapter_loopback_and_rejection(self) -> None:
        with self.assertRaises(ValueError):
            LocalOllamaWitnessAdapter("https://evil.example.com", "qwen2.5")
        with self.assertRaises(ValueError):
            LocalOllamaWitnessAdapter("http://user:pass@127.0.0.1:11434", "qwen2.5")
        seen_urls = []

        def fake_transport(url, payload, timeout_s):
            seen_urls.append(url)
            return {"message": {"content": json.dumps({"verdict": "approve", "factChecks": [], "missedRisks": [], "preconditionGaps": [], "rationale": "ok"})}}

        adapter = LocalOllamaWitnessAdapter("http://127.0.0.1:11434", "qwen2.5", transport=fake_transport)
        res = adapter.evaluate({"planHash64": "a" * 64})
        self.assertEqual(res["verdict"], "approve")
        self.assertEqual(seen_urls, ["http://127.0.0.1:11434/api/chat"])

        adapter_v6 = LocalOllamaWitnessAdapter("http://[::1]:11434", "qwen2.5", transport=fake_transport)
        adapter_v6.evaluate({"planHash64": "a" * 64})
        self.assertEqual(seen_urls[-1], "http://[::1]:11434/api/chat")

    def test_byo_cloud_default_off_and_sovereign_gate(self) -> None:
        off_adapter = ByoCloudWitnessAdapter("https://example.openai.azure.com/openai/v1/chat", "gpt-5", session_opt_in=False)
        res_off = off_adapter.evaluate({"planHash64": "a" * 64})
        self.assertEqual(res_off["verdict"], "error")
        self.assertEqual(res_off["errorCode"], "byo-cloud-disabled")

        gov_blocked = ByoCloudWitnessAdapter(
            "https://example.openai.azure.com/openai/v1/chat",
            "gpt-5",
            session_opt_in=True,
            cloud="usgov-gcchigh",
        )
        res_gov = gov_blocked.evaluate({"planHash64": "a" * 64})
        self.assertEqual(res_gov["verdict"], "error")
        self.assertEqual(res_gov["errorCode"], "sovereign-cloud-egress-blocked")

        gov_ok = ByoCloudWitnessAdapter(
            "https://contoso.openai.azure.us/openai/v1/chat",
            "gpt-5",
            session_opt_in=True,
            sovereign_approved=True,
            cloud="usgov-gcchigh",
            transport=lambda url, headers, payload, t: {"verdict": "warn", "factChecks": [], "missedRisks": [], "preconditionGaps": [], "rationale": "ok"},
        )
        self.assertEqual(gov_ok.evaluate({"planHash64": "a" * 64})["verdict"], "warn")

    def test_external_cli_witness_adapter_allowlist_and_shell_false(self) -> None:
        with self.assertRaises(PermissionError):
            ExternalCliWitnessAdapter(["bash", "-c", "echo hi"], "bad-bin")

        seen = {}

        def fake_runner(argv, *, input_text, env, timeout_s):
            seen["argv"] = argv
            seen["input"] = input_text
            return subprocess.CompletedProcess(
                argv, 0, stdout=json.dumps({"verdict": "approve", "factChecks": [], "missedRisks": [], "preconditionGaps": [], "rationale": "ok"}), stderr=""
            )

        adapter = ExternalCliWitnessAdapter(["claude", "--print"], "claude-witness", runner=fake_runner)
        res = adapter.evaluate({"planHash64": "a" * 64})
        self.assertEqual(res["verdict"], "approve")
        self.assertEqual(seen["argv"], ["claude", "--print"])
        self.assertIn("planHash64", seen["input"])


class WitnessExecutorAndBridgeIntegrationTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.state_dir = Path(self._tmp.name)
        self.store = ProfileStore(self.state_dir)
        self.profile = _make_profile(self.store, witness_enabled=True)
        self.broker = MemoryTokenBroker()
        _seed_broker(self.broker, self.profile["profileId"])
        self.transport = _StubPlaneTransport()
        self.fabric = WorkbenchAdapterFabric(
            token_broker=self.broker,
            transport=self.transport,
            profile_store=self.store,
        )
        self.audit = AuditLog(self.state_dir / "audit.jsonl")
        self.witness_store = WitnessStore(self.state_dir)
        self.executor = LocalL2Executor(
            self.fabric,
            self.audit,
            profile_store=self.store,
            state_dir=self.state_dir,
            witness_enabled=True,
            witness_store=self.witness_store,
        )

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def _propose_revoke(self) -> dict:
        return self.executor.propose_plan(
            self.profile,
            action_id="entra.user.revoke-sessions",
            target_ref={"entityType": "user", "opaqueRef": f"user:{USER_UUID}", "displayLabel": "alice@contoso.com"},
            params={"userId": USER_UUID},
        )

    def test_required_witness_blocks_missing_dissent_allows_typed_override_and_logs(self) -> None:
        plan = self._propose_revoke()
        with self.assertRaises(WitnessBlockedError):
            self.executor.execute_plan(plan, active_profile=self.profile, confirm_input="alice@contoso.com")

        # Save dissent verdict with deterministicGatePassed=True
        dissent = WitnessGate(
            adapter=_StaticWitnessAdapter({"verdict": "dissent", "factChecks": [], "missedRisks": ["1h token"], "preconditionGaps": [], "rationale": "check"})
        ).evaluate_plan(plan, active_profile=self.profile)
        self.witness_store.save_verdict(self.profile["profileId"], dissent)

        with self.assertRaises(WitnessBlockedError):
            self.executor.execute_plan(plan, active_profile=self.profile, confirm_input="alice@contoso.com")

        # Short override reason refused
        with self.assertRaises(WitnessBlockedError):
            self.executor.execute_plan(
                plan,
                active_profile=self.profile,
                confirm_input="alice@contoso.com",
                witness_override={"witnessId": dissent["witnessId"], "reason": "short"},
            )

        # Valid override unblocks and records audit override entry
        exec_rec = self.executor.execute_plan(
            plan,
            active_profile=self.profile,
            confirm_input="alice@contoso.com",
            witness_override={"witnessId": dissent["witnessId"], "reason": "Approved maintenance window verified by ops"},
        )
        self.assertEqual(exec_rec["verifyStatus"], "verified")
        entries = self.audit.read_entries(limit=20)
        self.assertTrue(any(e.get("entryType") == "witness-override" for e in entries))

    def test_deterministic_failure_verdict_is_non_overridable(self) -> None:
        plan = self._propose_revoke()
        det_fail = {
            "witnessId": "wit-detfail00001",
            "planHash64": plan["planHash64"],
            "verdict": "dissent",
            "deterministicGatePassed": False,
            "modelFamily": "qwen2.5",
            "providerType": "local-ollama",
            "egressMode": "local-only",
            "factChecks": [],
            "missedRisks": [],
            "preconditionGaps": ["deterministic-gate-failed"],
            "evaluatedAtUtc": "2027-01-01T12:00:00Z",
        }
        self.witness_store.save_verdict(self.profile["profileId"], det_fail)
        with self.assertRaises(WitnessBlockedError):
            self.executor.execute_plan(
                plan,
                active_profile=self.profile,
                confirm_input="alice@contoso.com",
                witness_override={"witnessId": det_fail["witnessId"], "reason": "Trying to override deterministic failure"},
            )

    def test_local_bridge_witness_routes(self) -> None:
        import threading

        with mock.patch.dict(os.environ, {"AVD_WORKBENCH_ALLOW_MULTISESSION_ISOLATED": "1"}):
            httpd, bridge = local_bridge.start_loopback_server(
                state_dir=self.state_dir,
                token_broker=self.broker,
                transport=self.transport,
            )
        t = threading.Thread(target=httpd.serve_forever, daemon=True)
        t.start()
        try:
            origin = bridge.expected_origin
            # Exchange bootstrap token
            req = urllib.request.Request(
                f"{origin}/api/local/exchange",
                method="POST",
                headers={
                    "Host": bridge.expected_host,
                    "Origin": origin,
                    "X-AVD-Bootstrap-Token": bridge.bootstrap_token,
                    "Content-Length": "0",
                },
            )
            with urllib.request.urlopen(req, timeout=5) as resp:
                cookie = resp.headers.get("Set-Cookie", "").split(";", 1)[0]
                csrf = json.loads(resp.read().decode("utf-8"))["csrfToken"]

            # Propose plan via bridge
            plan_body = json.dumps(
                {
                    "actionId": "entra.user.revoke-sessions",
                    "targetRef": {"entityType": "user", "opaqueRef": f"user:{USER_UUID}", "displayLabel": "alice@contoso.com"},
                    "params": {"userId": USER_UUID},
                }
            ).encode("utf-8")
            req_plan = urllib.request.Request(
                f"{origin}/api/local/plan",
                data=plan_body,
                method="POST",
                headers={
                    "Host": bridge.expected_host,
                    "Origin": origin,
                    "Cookie": cookie,
                    "X-AVD-CSRF": csrf,
                    "Content-Type": "application/json",
                },
            )
            with urllib.request.urlopen(req_plan, timeout=5) as resp:
                plan = json.loads(resp.read().decode("utf-8"))

            # Evaluate witness via POST /api/local/witness
            wit_body = json.dumps({"planHash64": plan["planHash64"]}).encode("utf-8")
            req_wit = urllib.request.Request(
                f"{origin}/api/local/witness",
                data=wit_body,
                method="POST",
                headers={
                    "Host": bridge.expected_host,
                    "Origin": origin,
                    "Cookie": cookie,
                    "X-AVD-CSRF": csrf,
                    "Content-Type": "application/json",
                },
            )
            with urllib.request.urlopen(req_wit, timeout=5) as resp:
                verdict = json.loads(resp.read().decode("utf-8"))
            self.assertEqual(verdict["planHash64"], plan["planHash64"])
            self.assertIn(verdict["verdict"], ("approve", "warn", "dissent"))

            # Read back via GET /api/local/witness
            req_get = urllib.request.Request(
                f"{origin}/api/local/witness?planHash64={plan['planHash64']}",
                method="GET",
                headers={"Host": bridge.expected_host, "Cookie": cookie},
            )
            with urllib.request.urlopen(req_get, timeout=5) as resp:
                loaded = json.loads(resp.read().decode("utf-8"))
            self.assertEqual(loaded["witnessId"], verdict["witnessId"])

            # Federation & UTCM GET routes
            req_fed = urllib.request.Request(
                f"{origin}/api/local/federation",
                method="GET",
                headers={"Host": bridge.expected_host, "Cookie": cookie},
            )
            with urllib.request.urlopen(req_fed, timeout=5) as resp:
                fed = json.loads(resp.read().decode("utf-8"))
            self.assertEqual(len(fed["servers"]), 5)
        finally:
            httpd.shutdown()
            httpd.server_close()
            t.join(timeout=2)


if __name__ == "__main__":
    unittest.main()
