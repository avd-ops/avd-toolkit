# Community research project. Use at your own risk. No warranty. Provided as is; not affiliated with the author's employer or Microsoft.
"""ADR 0086 Phase 3 tests: ClickOps runbooks (`clickops-runbook/v1`), Witness/HITL/drift gates, CLI/bridge/MCP parity."""

from __future__ import annotations

import hashlib
import io
import json
import sys
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
from contextlib import redirect_stdout
from copy import deepcopy
from datetime import UTC, datetime, timedelta
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
for _p in (ROOT, ROOT / "buddy", ROOT / "scripts", ROOT / "mcp_server"):
    if str(_p) not in sys.path:
        sys.path.insert(0, str(_p))

import local_bridge
from avd_swarm_mcp import contracts
from avd_swarm_mcp import tools as mcp_tools
from workbench_core import cli as wb_cli
from workbench_core import f1 as f1_mod
from workbench_core.audit import AuditLog
from workbench_core.clickops import (
    CLICKOPS_CATALOG_HASH,
    ClickOpsApiRecheckExpiredError,
    ClickOpsDriftError,
    ClickOpsError,
    ClickOpsPolicyError,
    ClickOpsRunner,
    build_pinned_portal_url,
    compute_runbook_sha256,
    get_clickops_runbook,
    list_clickops_runbooks,
    validate_clickops_runbook,
)
from workbench_core.profiles import (
    ProfileStore,
    allowed_portal_origins_by_cloud,
    resolve_portal_origin,
)
from workbench_core.witness import WitnessStore, run_deterministic_gate


class _FakeClickOpsDriver:
    def __init__(
        self,
        *,
        preview_url: str = "https://admin.microsoft.com/#/servicehealth/preferences",
        preview_ok: bool = True,
        tenant_match: bool = True,
        preview_drift: str | None = None,
        commit_url: str = "https://admin.microsoft.com/#/servicehealth/preferences",
        commit_ok: bool = True,
        commit_drift: str | None = None,
        snapshot: str = "Service health notifications contact=admin@contoso.com token=secret-value",
    ) -> None:
        self.preview_url = preview_url
        self.preview_ok = preview_ok
        self.tenant_match = tenant_match
        self.preview_drift = preview_drift
        self.commit_url = commit_url
        self.commit_ok = commit_ok
        self.commit_drift = commit_drift
        self.snapshot = snapshot
        self.preview_calls = 0
        self.commit_calls = 0

    def preview(self, *, url, allowed_origin, expected_tenant_hash, expected_cloud, assertions):
        self.preview_calls += 1
        del url, allowed_origin, expected_tenant_hash, expected_cloud, assertions
        return {
            "ok": self.preview_ok,
            "currentUrl": self.preview_url,
            "tenantMatch": self.tenant_match,
            "domSnapshot": self.snapshot,
            "driftReason": self.preview_drift,
        }

    def commit(self, *, url, allowed_origin, expected_tenant_hash, expected_cloud, steps, verify_assertions, params):
        self.commit_calls += 1
        del url, allowed_origin, expected_tenant_hash, expected_cloud, steps, verify_assertions, params
        return {
            "ok": self.commit_ok,
            "currentUrl": self.commit_url,
            "tenantMatch": self.tenant_match,
            "domSnapshot": self.snapshot + " saved",
            "driftReason": self.commit_drift,
        }


def _make_profile(profile_id: str = "comm-lab", cloud: str = "commercial") -> dict:
    return {
        "profileId": profile_id,
        "label": f"Lab {cloud}",
        "cloud": cloud,
        "badgeColorToken": "info",
        "authMode": "cli-broker",
        "enabledPlanes": ["azure", "avd", "entra", "intune", "m365", "power-platform"],
        "aiMode": "deterministic",
        "tenantHash": hashlib.sha256(f"tenant:{profile_id}:{cloud}".encode()).hexdigest(),
        "active": True,
    }


def _make_witness_verdict(plan: dict, *, verdict: str = "approve", det_passed: bool = True) -> dict:
    return {
        "witnessId": "wit-phase3-0001",
        "planHash64": plan["planHash64"],
        "verdict": verdict,
        "deterministicGatePassed": det_passed,
        "modelFamily": "qwen-2.5",
        "providerType": "local-ollama",
        "egressMode": "local-only",
        "factChecks": [{"claim": "apiGap verified", "status": "verified", "detail": "ok"}],
        "missedRisks": [],
        "preconditionGaps": [] if det_passed else ["planHash64-mismatch"],
        "evaluatedAtUtc": datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ"),
    }


class ClickOpsContractAndCatalogTests(unittest.TestCase):
    def test_four_cloud_portal_origins_match_spec(self) -> None:
        self.assertEqual(resolve_portal_origin("commercial", "azure"), "https://portal.azure.com")
        self.assertEqual(resolve_portal_origin("commercial", "m365"), "https://admin.microsoft.com")
        self.assertEqual(resolve_portal_origin("commercial", "power-platform"), "https://admin.powerplatform.microsoft.com")
        self.assertEqual(resolve_portal_origin("usgov-gcc", "power-platform"), "https://gcc.admin.powerplatform.microsoft.us")
        self.assertEqual(resolve_portal_origin("usgov-gcchigh", "m365"), "https://portal.office365.us")
        self.assertEqual(resolve_portal_origin("usgov-gcchigh", "power-platform"), "https://high.admin.powerplatform.microsoft.us")
        self.assertEqual(resolve_portal_origin("usgov-dod", "m365"), "https://portal.apps.mil")
        self.assertEqual(resolve_portal_origin("usgov-dod", "power-platform"), "https://admin.appsplatform.us")
        self.assertEqual(set(allowed_portal_origins_by_cloud("entra").keys()), {"commercial", "usgov-gcc", "usgov-gcchigh", "usgov-dod"})

    def test_all_catalog_runbooks_pass_schema_and_api_first_gate(self) -> None:
        reg = contracts.ArtifactSchemaRegistry(ROOT)
        self.assertIn("clickops-runbook/v1", reg.envelope_schema["properties"]["schemaVersion"]["enum"])
        runbooks = list_clickops_runbooks()
        self.assertEqual(len(runbooks), 3)
        self.assertEqual(len(CLICKOPS_CATALOG_HASH), 64)
        for rb in runbooks:
            validate_clickops_runbook(rb, today=datetime(2027, 1, 2, tzinfo=UTC).date())
            self.assertIs(rb["apiGap"], True)
            self.assertIs(rb["zeroLlmRuntime"], True)
            self.assertIs(rb["headlessAllowed"], False)
            self.assertIs(rb["requiresWitness"], True)
            origin, url = build_pinned_portal_url(rb, "usgov-dod")
            self.assertTrue(url.startswith(origin))

    def test_rejects_non_api_gap_expired_recheck_and_css_xpath_selectors(self) -> None:
        rb = get_clickops_runbook("clickops.m365.service-health-alert-prefs")

        no_gap = deepcopy(rb)
        no_gap["apiGap"] = False
        no_gap["runbookSha256"] = compute_runbook_sha256(no_gap)
        with self.assertRaises(ClickOpsPolicyError):
            validate_clickops_runbook(no_gap)

        expired = deepcopy(rb)
        expired["apiRecheckAfter"] = "2026-01-01"
        expired["runbookSha256"] = compute_runbook_sha256(expired)
        with self.assertRaises(ClickOpsApiRecheckExpiredError):
            validate_clickops_runbook(expired, today=datetime(2027, 1, 2, tzinfo=UTC).date())

        css_rb = deepcopy(rb)
        css_rb["previewAssertions"][0]["locator"] = {"strategy": "css", "value": ".btn-save"}
        css_rb["runbookSha256"] = compute_runbook_sha256(css_rb)
        with self.assertRaises(ClickOpsError):
            validate_clickops_runbook(css_rb)

        xpath_rb = deepcopy(rb)
        xpath_rb["previewAssertions"][0]["locator"] = {"strategy": "text", "value": "//button[@id='save']"}
        xpath_rb["runbookSha256"] = compute_runbook_sha256(xpath_rb)
        with self.assertRaises(ClickOpsError):
            validate_clickops_runbook(xpath_rb)

        tampered = deepcopy(rb)
        tampered["manualFallbackSteps"].append("Injected step")
        with self.assertRaises(ClickOpsError):
            validate_clickops_runbook(tampered)

    def test_f1_manual_fallback_template(self) -> None:
        res = f1_mod.build_f1_backup(
            "clickops.manual-fallback",
            "usgov-dod",
            "clickops.m365.service-health-alert-prefs",
        )
        self.assertIn("avd-workbench clickops inspect", res["command"])
        self.assertIn("usgov-dod", res["command"])
        self.assertEqual(len(res["templateSha256"]), 64)
        self.assertEqual(len(res["renderedSha256"]), 64)


class ClickOpsRunnerIntegrationTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.tmp_dir = Path(self._tmp.name)
        self.audit = AuditLog(self.tmp_dir / "audit" / "local-l2.jsonl")
        self.witness_store = WitnessStore(self.tmp_dir)
        self.profile = _make_profile()
        self.now = datetime(2027, 1, 2, 12, 0, 0, tzinfo=UTC)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_two_stage_hitl_preview_witness_commit_and_dual_hash_audit(self) -> None:
        driver = _FakeClickOpsDriver()
        runner = ClickOpsRunner(
            runtime_tier="local",
            driver=driver,
            audit_log=self.audit,
            witness_store=self.witness_store,
            clock=lambda: self.now,
        )
        pre = runner.preview("clickops.m365.service-health-alert-prefs", self.profile, "alert-group-01")
        self.assertEqual(driver.preview_calls, 1)
        self.assertEqual(driver.commit_calls, 0)
        self.assertEqual(len(pre["runbook"]["rawArtifactSha256"]), 64)
        self.assertEqual(len(pre["runbook"]["redactedArtifactSha256"]), 64)
        self.assertNotEqual(pre["runbook"]["rawArtifactSha256"], pre["runbook"]["redactedArtifactSha256"])

        det_ok, det_gaps = run_deterministic_gate(pre["plan"], active_profile=self.profile, now=self.now)
        self.assertTrue(det_ok, f"Unexpected det gaps: {det_gaps}")

        # Missing witness verdict blocks commit
        with self.assertRaises(ClickOpsPolicyError):
            runner.commit(pre["previewToken"], "alert-group-01", self.profile)

        # Dissent without override blocks commit
        dissent = _make_witness_verdict(pre["plan"], verdict="dissent", det_passed=True)
        with self.assertRaises(ClickOpsPolicyError):
            runner.commit(pre["previewToken"], "alert-group-01", self.profile, witness_verdict=dissent)

        # Wrong typed confirmation blocks commit
        approve = _make_witness_verdict(pre["plan"], verdict="approve", det_passed=True)
        with self.assertRaises(ClickOpsPolicyError):
            runner.commit(pre["previewToken"], "wrong-target", self.profile, witness_verdict=approve)

        # Bidi/control char in confirmation blocks commit
        with self.assertRaises(ClickOpsPolicyError):
            runner.commit(pre["previewToken"], "alert-group-01\u202e", self.profile, witness_verdict=approve)

        # Valid commit succeeds and logs only SHA-256 digests (no raw DOM/email)
        com = runner.commit(pre["previewToken"], "alert-group-01", self.profile, witness_verdict=approve)
        self.assertTrue(com["verified"])
        self.assertEqual(com["runbook"]["stage"], "committed")
        self.assertEqual(driver.commit_calls, 1)

        # Single-use token replay rejected
        with self.assertRaises(ClickOpsError):
            runner.commit(pre["previewToken"], "alert-group-01", self.profile, witness_verdict=approve)

        raw_log = self.audit.log_path.read_text(encoding="utf-8")
        self.assertNotIn("admin@contoso.com", raw_log)
        self.assertIn("clickops-preview", raw_log)
        self.assertIn("clickops-commit", raw_log)

    def test_l3_clickops_requires_runbook_colon_target_confirmation(self) -> None:
        driver = _FakeClickOpsDriver(
            preview_url="https://entra.microsoft.com/#view/Microsoft_AAD_IAM/SecurityMenuBlade/~/IdentityProtection",
            commit_url="https://entra.microsoft.com/#view/Microsoft_AAD_IAM/SecurityMenuBlade/~/IdentityProtection",
        )
        runner = ClickOpsRunner(
            runtime_tier="local",
            driver=driver,
            audit_log=self.audit,
            clock=lambda: self.now,
        )
        pre = runner.preview("clickops.entra.id-protection-risk-alerts", self.profile, "diag-01")
        verdict = _make_witness_verdict(pre["plan"], verdict="approve", det_passed=True)
        with self.assertRaises(ClickOpsPolicyError):
            runner.commit(pre["previewToken"], "diag-01", self.profile, witness_verdict=verdict)
        res = runner.commit(
            pre["previewToken"],
            "clickops.entra.id-protection-risk-alerts:diag-01",
            self.profile,
            witness_verdict=verdict,
        )
        self.assertTrue(res["verified"])

    def test_drift_origin_mismatch_and_banner_mismatch_fail_closed_with_manual_steps(self) -> None:
        # Origin mismatch
        bad_origin = _FakeClickOpsDriver(preview_url="https://evil.example/fake")
        runner = ClickOpsRunner(runtime_tier="local", driver=bad_origin, audit_log=self.audit, clock=lambda: self.now)
        with self.assertRaises(ClickOpsDriftError) as ctx:
            runner.preview("clickops.m365.service-health-alert-prefs", self.profile, "alert-01")
        self.assertEqual(ctx.exception.drift_reason, "origin-mismatch")
        self.assertGreater(len(ctx.exception.manual_fallback_steps), 0)
        self.assertEqual(bad_origin.commit_calls, 0)

        # Tenant banner mismatch
        bad_tenant = _FakeClickOpsDriver(tenant_match=False)
        runner2 = ClickOpsRunner(runtime_tier="local", driver=bad_tenant, audit_log=self.audit, clock=lambda: self.now)
        with self.assertRaises(ClickOpsDriftError) as ctx2:
            runner2.preview("clickops.m365.service-health-alert-prefs", self.profile, "alert-01")
        self.assertEqual(ctx2.exception.drift_reason, "tenant-banner-mismatch")

        # Post-commit verify drift
        bad_verify = _FakeClickOpsDriver(commit_ok=False, commit_drift="assertion-not-visible:saved-banner")
        runner3 = ClickOpsRunner(runtime_tier="local", driver=bad_verify, audit_log=self.audit, clock=lambda: self.now)
        pre = runner3.preview("clickops.m365.service-health-alert-prefs", self.profile, "alert-01")
        approve = _make_witness_verdict(pre["plan"], verdict="approve", det_passed=True)
        with self.assertRaises(ClickOpsDriftError) as ctx3:
            runner3.commit(pre["previewToken"], "alert-01", self.profile, witness_verdict=approve)
        self.assertGreater(len(ctx3.exception.manual_fallback_steps), 0)

    def test_hosted_runtime_and_expired_token_blocked(self) -> None:
        hosted = ClickOpsRunner(runtime_tier="hosted", driver=_FakeClickOpsDriver(), clock=lambda: self.now)
        with self.assertRaises(ClickOpsPolicyError):
            hosted.preview("clickops.m365.service-health-alert-prefs", self.profile, "alert-01")

        clock = {"t": self.now}
        local = ClickOpsRunner(runtime_tier="local", driver=_FakeClickOpsDriver(), clock=lambda: clock["t"])
        pre = local.preview("clickops.m365.service-health-alert-prefs", self.profile, "alert-01")
        clock["t"] = self.now + timedelta(minutes=16)
        approve = _make_witness_verdict(pre["plan"], verdict="approve", det_passed=True)
        with self.assertRaises(ClickOpsError):
            local.commit(pre["previewToken"], "alert-01", self.profile, witness_verdict=approve)

    def test_mcp_tool_cli_and_local_bridge_parity(self) -> None:
        # MCP read-only inspect tool
        core = mcp_tools.AvdSwarmMcpCore(repo_root=ROOT, switch_file=None, egress_mode="redacted")
        self.assertIn("avd_clickops_runbook_get", mcp_tools.FROZEN_TOOL_ALLOWLIST)
        res = core.call_tool(
            "avd_clickops_runbook_get",
            {"runbookId": "clickops.pac.monitor-alert-rule", "cloud": "usgov-dod"},
        )
        self.assertIs(res["_meta"]["approvable"], False)
        self.assertEqual(res["_meta"]["pinnedOrigin"], "https://admin.appsplatform.us")
        self.assertEqual(res["structuredContent"]["schemaVersion"], "clickops-runbook/v1")

        # CLI list & inspect
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = wb_cli.main(["clickops", "list", "--cloud", "usgov-gcchigh", "--json"])
        self.assertEqual(rc, 0)
        cli_list = json.loads(buf.getvalue())
        self.assertEqual(len(cli_list["runbooks"]), 3)
        self.assertEqual(cli_list["cloud"], "usgov-gcchigh")

        # Loopback bridge preview -> witness -> commit
        store = ProfileStore(self.tmp_dir / "bridge-state")
        store.save_profile(_make_profile("bridge-comm", "commercial"))
        store.activate_profile("bridge-comm")
        fake_driver = _FakeClickOpsDriver()
        httpd, bridge = local_bridge.start_loopback_server(
            state_dir=self.tmp_dir / "bridge-state",
            clickops_driver=fake_driver,
        )
        th = threading.Thread(target=httpd.serve_forever, daemon=True)
        th.start()
        try:
            base = bridge.expected_origin

            def _req(method: str, path: str, body=None, headers=None):
                data = json.dumps(body).encode("utf-8") if body is not None else None
                hdrs = {"Origin": base, "Host": bridge.expected_host}
                if data is not None:
                    hdrs["Content-Type"] = "application/json"
                if headers:
                    hdrs.update(headers)
                req = urllib.request.Request(base + path, data=data, headers=hdrs, method=method)
                try:
                    with urllib.request.urlopen(req, timeout=5) as resp:
                        return resp.status, json.loads(resp.read().decode("utf-8")), dict(resp.headers)
                except urllib.error.HTTPError as exc:
                    return exc.code, json.loads(exc.read().decode("utf-8")), dict(exc.headers)

            st, ex, hdrs = _req("POST", "/api/local/exchange", {}, {"X-AVD-Bootstrap-Token": bridge.bootstrap_token})
            self.assertEqual(st, 200)
            cookie = hdrs.get("Set-Cookie", "").split(";", 1)[0]
            auth_h = {"Cookie": cookie, "X-AVD-CSRF": ex["csrfToken"]}

            st, rbs, _ = _req("GET", "/api/local/clickops/runbooks", headers=auth_h)
            self.assertEqual(st, 200)
            self.assertEqual(len(rbs["runbooks"]), 3)

            st, pre, _ = _req(
                "POST",
                "/api/local/clickops/preview",
                {"runbookId": "clickops.m365.service-health-alert-prefs", "targetRef": "alert-01"},
                headers=auth_h,
            )
            self.assertEqual(st, 200)

            st, wit, _ = _req(
                "POST",
                "/api/local/witness",
                {"planHash64": pre["plan"]["planHash64"]},
                headers=auth_h,
            )
            self.assertEqual(st, 200)
            self.assertEqual(wit["planHash64"], pre["plan"]["planHash64"])

            st, com, _ = _req(
                "POST",
                "/api/local/clickops/commit",
                {"previewToken": pre["previewToken"], "confirmText": "alert-01"},
                headers=auth_h,
            )
            self.assertEqual(st, 200)
            self.assertTrue(com["verified"])
        finally:
            httpd.shutdown()
            httpd.server_close()


if __name__ == "__main__":
    unittest.main()
