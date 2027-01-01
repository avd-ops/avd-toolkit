#!/usr/bin/env python3
# Community research project. Use at your own risk. No warranty. Provided as is; not affiliated with the author's employer or Microsoft.
"""Phase 1 Track 3 tests: UI guardrails, schema-valid fixtures, and strict Tier 0/1/2 isolation."""

from __future__ import annotations

import base64
import gzip
import hashlib
import json
import re
import shutil
import subprocess
import sys
import unittest
from html.parser import HTMLParser
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
APP_DIR = ROOT.parent / "portals/workbench"
for _p in (ROOT, ROOT / "mcp_server"):
    if str(_p) not in sys.path:
        sys.path.insert(0, str(_p))

from avd_swarm_mcp import contracts


def _strip_js_comments(text: str) -> str:
    text = re.sub(r"/\*.*?\*/", "", text, flags=re.DOTALL)
    return re.sub(r"(?<!:)//.*", "", text)


class Phase1UiGuardrailsTests(unittest.TestCase):
    def test_subtitle_cloud_badges_plane_pills_and_sw_version(self) -> None:
        html = (APP_DIR / "index.html").read_text(encoding="utf-8")
        subtitle = "Agentic Microsoft Admin Workbench: Azure · Entra · Intune · M365 · PAC · AVD"
        self.assertIn(subtitle, html)
        self.assertIn(f'<meta name="description" content="{subtitle}', html)
        self.assertIn("Community research project. Use at your own risk. No warranty.", html)
        self.assertIn("zero write path in UI", html)
        self.assertIn('closedby="any"', html)
        self.assertNotIn('role="dialog"', html)
        self.assertNotIn('aria-modal=', html)
        for plane in ("all", "azure", "entra", "intune", "m365", "power-platform", "avd"):
            self.assertIn(f'data-plane="{plane}"', html)

        sw_js = (APP_DIR / "sw.js").read_text(encoding="utf-8")
        self.assertIn('const CACHE_NAME = "avd-workbench-shell-v19";', sw_js)
        self.assertIn("Community research project, not for production", sw_js)

        css = (APP_DIR / "app.css").read_text(encoding="utf-8")
        css_nc = re.sub(r"/\*.*?\*/", "", css, flags=re.DOTALL)
        self.assertIsNone(re.search(r"#[0-9a-fA-F]{3,8}\b", css_nc))
        for bp in ("390px", "767px", "768px", "1023px", "1024px", "1199px", "1200px"):
            self.assertIn(bp, css)

    def test_zero_guids_jwts_forbidden_strings_and_budget_60(self) -> None:
        guid_re = re.compile(r"\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b")
        jwt_re = re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b")
        forbidden_tokens = (
            "/api/approve",
            "/api/plans/approve",
            "/api/switch/reset",
            "approve_plan",
            "apply_plan",
            "l1_contain",
            "Approve plan",
            "Apply plan",
            "Reset kill switch",
        )
        forbidden_sinks = ("innerHTML", "outerHTML", "insertAdjacentHTML", "document.write", "eval(", "new Function")

        for rel in ("index.html", "app.js", "workbench.js", "fixtures.js", "sw.js", "app.css"):
            raw = (APP_DIR / rel).read_text(encoding="utf-8")
            self.assertIsNone(guid_re.search(raw), f"GUID found in {rel}")
            self.assertIsNone(jwt_re.search(raw), f"JWT found in {rel}")
            for tok in forbidden_tokens:
                self.assertNotIn(tok, raw, f"Forbidden string {tok!r} in {rel}")
            if rel.endswith((".js", ".html")):
                code = raw if rel.endswith(".html") else _strip_js_comments(raw)
                for sink in forbidden_sinks:
                    self.assertNotIn(sink, code, f"Forbidden sink {sink!r} in {rel}")
                if rel in ("workbench.js", "fixtures.js"):
                    self.assertNotIn(".style.", code, f".style. forbidden in {rel}")

        app_js_nc = _strip_js_comments((APP_DIR / "app.js").read_text(encoding="utf-8"))
        wb_js_nc = _strip_js_comments((APP_DIR / "workbench.js").read_text(encoding="utf-8"))
        self.assertIn("AVD Assistant never approves changes inside the app", app_js_nc)
        self.assertIn("Review and approve in GitHub", app_js_nc)
        for name, code in (("app.js", app_js_nc), ("workbench.js", wb_js_nc)):
            for m in re.finditer(r"localStorage\.setItem\(([^,]+),", code):
                self.assertIn(m.group(1).strip(), {"ADOPTER_THEME_KEY", "SETTINGS_KEY", '"avd-ops-devmode"'}, name)

        budget_60 = sum(
            len(gzip.compress((APP_DIR / f).read_bytes(), mtime=0))
            for f in ("app.js", "workbench.js", "fixtures.js", "sw.js")
        )
        self.assertLessEqual(budget_60, 61440, f"budget_60 exceeded: {budget_60}")

    def test_sri_hashes_match_all_workbench_assets(self) -> None:
        class _Parser(HTMLParser):
            def __init__(self) -> None:
                super().__init__()
                self.items: list[tuple[str, str | None]] = []

            def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
                am = {k.lower(): v for k, v in attrs}
                if tag.lower() == "script" and am.get("src"):
                    self.items.append((am["src"] or "", am.get("integrity")))
                elif tag.lower() == "link" and (am.get("rel") or "").lower() == "stylesheet" and am.get("href"):
                    self.items.append((am["href"] or "", am.get("integrity")))

        p = _Parser()
        p.feed((APP_DIR / "index.html").read_text(encoding="utf-8"))
        for ref, sri in p.items:
            rel = ref.split("?", 1)[0].split("#", 1)[0]
            expected = "sha384-" + base64.b64encode(hashlib.sha384((APP_DIR / rel).resolve().read_bytes()).digest()).decode("ascii")
            self.assertEqual(sri, expected, f"SRI mismatch for {ref}")

    def test_phase1_ui_fixtures_validate_against_schemas(self) -> None:
        node_bin = shutil.which("node")
        if not node_bin:
            self.skipTest("node not installed")
        res = subprocess.run(
            [
                node_bin,
                "-e",
                (
                    'const fs=require("fs"),vm=require("vm");'
                    'const ctx={window:{}};ctx.globalThis=ctx;'
                    'vm.runInNewContext(fs.readFileSync("../portals/workbench/fixtures.js","utf8"),ctx);'
                    'const fx=ctx.window.AVD_BUDDY_FIXTURES;'
                    'const plans=Object.keys(fx.ACTION_META).map(a=>fx.buildDemoL2Plan(a));'
                    'console.log(JSON.stringify({profiles:fx.DEMO_PROFILES,posture:fx.DEMO_FIVE_PLANE_POSTURE,entities:fx.DEMO_ENTITY_360,plans}));'
                ),
            ],
            cwd=str(ROOT),
            capture_output=True,
            text=True,
            check=True,
        )
        data = json.loads(res.stdout)
        reg = contracts.ArtifactSchemaRegistry(ROOT)

        def wrap(ver: str, payload: dict) -> dict:
            return {
                "schemaVersion": ver,
                "artifactId": f"ui-fix-{ver.replace('/', '-')}",
                "layer": 0,
                "runtimeTier": "demo",
                "tokenCost": 0,
                "generatedAtUtc": "2026-12-28T12:00:00Z",
                "provenance": [{"source": "fixtures", "ref": "ui-demo", "sha256Prefix": "0123456789abcdef"}],
                "meta": {"scrubberVersion": "1.0.0", "egressMode": "redacted", "untrusted": True},
                "redacted": True,
                "_untrusted": True,
                "payload": payload,
            }

        for prof in data["profiles"]:
            reg.validate_envelope(wrap("tenant-profile/v1", prof))
        reg.validate_envelope(wrap("five-plane-posture/v1", data["posture"]))
        for ent in data["entities"].values():
            clean_ent = {k: v for k, v in ent.items() if k != "displayLabel"}
            reg.validate_envelope(wrap("entity-360/v1", clean_ent))
        for plan in data["plans"]:
            reg.validate_envelope(wrap("local-l2-plan/v1", plan))
            self.assertFalse(plan["approvable"])

    def test_tier_isolation_non_loopback_blocks_exchange_and_execute(self) -> None:
        node_bin = shutil.which("node")
        if not node_bin:
            self.skipTest("node not installed")
        script = r"""
const fs = require("fs");
const vm = require("vm");
const assert = require("assert");

function mk(tag, id="") {
  return {
    tagName: tag.toUpperCase(), id, className: "", textContent: "", value: "",
    type: "", disabled: false, hidden: false, children: [], attrs: {}, listeners: {},
    classList: { add(){}, remove(){}, toggle(){}, contains(){ return false; } },
    setAttribute(k,v){ this.attrs[k]=String(v); }, getAttribute(k){ return this.attrs[k]||""; },
    removeAttribute(k){ delete this.attrs[k]; },
    addEventListener(e,fn){ (this.listeners[e]=this.listeners[e]||[]).push(fn); },
    appendChild(c){ this.children.push(c); return c; }, replaceChildren(...x){ this.children=x; },
    focus(){}, scrollIntoView(){}, showModal(){}, close(){}
  };
}
function txt(n) { return !n ? "" : (n.textContent||"") + " " + (n.children||[]).map(txt).join(" "); }

const byId = {};
for (const id of ["wb-env-badge","wb-profile-select","wb-inbox-list","wb-posture-body","wb-entity-body","wb-plan-body","artifact-pane","wb-artifacts-toggle"]) {
  byId[id] = mk("div", id);
}
const fxCtx = { window: {} }; fxCtx.globalThis = fxCtx;
vm.runInNewContext(fs.readFileSync("../portals/workbench/fixtures.js", "utf8"), fxCtx);

// Non-127.0.0.1 host with #token= and runtimeTier='local' spoofed MUST NOT call /api/local/exchange or render execute button
const calls = [];
const domReady = [];
const ctx = {
  URL, URLSearchParams, Set, Map, Object, Array, Number, String, Boolean, Math, JSON,
  Promise, AbortController, console, setTimeout, clearTimeout,
  HTMLButtonElement: { prototype: {} }, HTMLDialogElement: { prototype: { closedBy: "any" } },
  AVD_BUDDY_FIXTURES: fxCtx.window.AVD_BUDDY_FIXTURES,
  location: { protocol: "https:", hostname: "workbench.avd-ops.app", pathname: "/", search: "", hash: "#token=evil-leak" },
  history: { replaceState(){} },
  localStorage: { getItem:()=>null, setItem(){} },
  document: {
    documentElement: { setAttribute(){}, removeAttribute(){} },
    getElementById: (id) => byId[id] || null,
    querySelectorAll: () => [],
    createElement: (t) => mk(t),
    createElementNS: (_ns, t) => mk(t),
    createTextNode: (t) => ({ textContent: String(t), children: [] }),
    addEventListener: (e, fn) => { if (e === "DOMContentLoaded") domReady.push(fn); }
  },
  addEventListener(){},
  fetch: async (url) => {
    calls.push(String(url));
    if (String(url) === "/api/status") {
      return { ok: true, status: 200, json: async () => ({ runtimeTier: "local", switchPosition: "run" }) };
    }
    return { ok: false, status: 404, json: async () => ({}) };
  }
};
ctx.window = ctx; ctx.globalThis = ctx;
vm.createContext(ctx);
vm.runInNewContext(fs.readFileSync("../portals/workbench/workbench.js", "utf8"), ctx);
Promise.resolve(domReady[0]()).then(() => {
  assert.ok(!calls.some((u) => u.startsWith("/api/local/")), "Non-127.0.0.1 host must never hit /api/local/*");
  ctx.AvdWorkbench.renderPlan(fxCtx.window.AVD_BUDDY_FIXTURES.buildDemoL2Plan("intune.device.sync"));
  assert.ok(!txt(byId["wb-plan-body"]).includes("Confirm & Execute (Local)"), "Non-127.0.0.1 host must never render Execute button");
  assert.strictEqual(byId["wb-profile-select"].hidden, true);
});
"""
        res = subprocess.run([node_bin, "-e", script], cwd=str(ROOT), capture_output=True, text=True, check=False)
        self.assertEqual(res.returncode, 0, res.stderr or res.stdout)

    def test_live_local_bridge_deeplink_execute_and_profile_csrf_parity(self) -> None:
        node_bin = shutil.which("node")
        if not node_bin:
            self.skipTest("node not installed")

        import os
        import tempfile
        import threading
        import time
        import uuid

        for p in (ROOT / "buddy", ROOT / "scripts", ROOT / "gate"):
            if str(p) not in sys.path:
                sys.path.insert(0, str(p))
        import build_buddy_icons
        import local_bridge

        from workbench_core.adapters import HttpResponse
        from workbench_core.auth import MemoryTokenBroker

        if not (APP_DIR / "icons/icon-512.png").is_file():
            build_buddy_icons.build_icons(ROOT)

        def _uid(name: str) -> str:
            return str(uuid.uuid5(uuid.NAMESPACE_URL, f"https://contoso.example/{name}"))

        user_uuid = _uid("probe-user")
        dev_uuid = _uid("probe-dev")
        grp_uuid = _uid("probe-grp")
        sub_uuid = _uid("probe-sub")

        class _Transport:
            def __init__(self) -> None:
                self.synced = False
                self.revoked_ts = "2026-01-01T00:00:00Z"

            def request(self, method: str, url: str, *, headers=None, json_body=None, timeout_s: float = 4.0):
                if "/v1.0/users?" in url:
                    return HttpResponse(200, {}, json.dumps({"value": [{"id": user_uuid, "displayName": "Alex", "userPrincipalName": "alex@contoso.com"}]}).encode())
                if "/v1.0/groups?" in url:
                    return HttpResponse(200, {}, json.dumps({"value": [{"id": grp_uuid, "displayName": "sg-avd-pooled-users"}]}).encode())
                if "/v1.0/deviceManagement/managedDevices?" in url:
                    return HttpResponse(200, {}, json.dumps({"value": [{"id": dev_uuid, "deviceName": "cpc-alex-win11", "complianceState": "compliant"}]}).encode())
                if f"/v1.0/deviceManagement/managedDevices/{dev_uuid}/syncDevice" in url and method == "POST":
                    self.synced = True
                    return HttpResponse(204, {}, b"")
                if f"/v1.0/deviceManagement/managedDevices/{dev_uuid}" in url:
                    ts = "2026-12-28T12:05:00Z" if self.synced else "2026-12-28T10:00:00Z"
                    return HttpResponse(200, {"etag": '"dev-1"'}, json.dumps({"id": dev_uuid, "deviceName": "cpc-alex-win11", "lastSyncDateTime": ts}).encode())
                if f"/v1.0/users/{user_uuid}/revokeSignInSessions" in url and method == "POST":
                    self.revoked_ts = "2026-12-28T12:05:00Z"
                    return HttpResponse(200, {}, json.dumps({"value": True}).encode())
                if f"/v1.0/users/{user_uuid}" in url:
                    return HttpResponse(200, {"etag": '"usr-1"'}, json.dumps({"id": user_uuid, "displayName": "Alex", "signInSessionsValidFromDateTime": self.revoked_ts, "usageLocation": "US", "assignedLicenses": []}).encode())
                if "/v1.0/organization" in url:
                    return HttpResponse(200, {}, json.dumps({"value": [{"id": sub_uuid}]}).encode())
                if "/subscriptions?" in url:
                    return HttpResponse(200, {}, json.dumps({"value": [{"subscriptionId": sub_uuid}]}).encode())
                return HttpResponse(200, {}, json.dumps({"value": []}).encode())

        def _make_jwt(claims: dict) -> str:
            hdr = base64.urlsafe_b64encode(json.dumps({"alg": "RS256", "typ": "JWT"}).encode("utf-8")).rstrip(b"=").decode("ascii")
            pay = base64.urlsafe_b64encode(json.dumps(claims).encode("utf-8")).rstrip(b"=").decode("ascii")
            sig = base64.urlsafe_b64encode(b"sig").rstrip(b"=").decode("ascii")
            return f"{hdr}.{pay}.{sig}"

        tid_uuid = _uid("probe-tid")
        op_uuid = _uid("probe-operator")
        with tempfile.TemporaryDirectory(prefix="wb-ui-e2e-") as tmp:
            broker = MemoryTokenBroker()
            graph_jwt = _make_jwt({
                "tid": tid_uuid,
                "oid": op_uuid,
                "iss": f"https://login.microsoftonline.com/{tid_uuid}/v2.0",
                "aud": "https://graph.microsoft.com",
                "exp": int(time.time()) + 3600,
                "nbf": int(time.time()) - 60,
                "scp": "User.RevokeSessions.All DeviceManagementManagedDevices.PrivilegedOperations.All",
            })
            for pid in ("p1", "p2"):
                broker.set_token(pid, "https://graph.microsoft.com", graph_jwt)
                for res_url in ("https://management.azure.com", "https://api.bap.microsoft.com", "https://gov.api.bap.microsoft.us"):
                    broker.set_token(pid, res_url, f"tok-{pid}")

            httpd, bridge = local_bridge.start_loopback_server(
                state_dir=Path(tmp),
                transport=_Transport(),
                token_broker=broker,
            )
            bridge.profile_store.save_profile({
                "profileId": "p1",
                "label": "Lab Commercial",
                "cloud": "commercial",
                "badgeColorToken": "commercial",
                "authMode": "cli-broker",
                "enabledPlanes": ["azure", "avd", "entra", "intune", "m365", "power-platform"],
                "aiMode": "deterministic",
                "tenantHash": "sha256:0123456789abcdef0123456789abcdef",
                "active": True,
            })
            bridge.profile_store.save_profile({
                "profileId": "p2",
                "label": "Lab GCC",
                "cloud": "usgov-gcc",
                "badgeColorToken": "usgov-gcc",
                "authMode": "cli-broker",
                "enabledPlanes": ["azure", "avd", "entra", "intune", "m365", "power-platform"],
                "aiMode": "deterministic",
                "tenantHash": "sha256:abcdef0123456789abcdef0123456789",
                "active": False,
            })
            light_plan = bridge.executor.propose_plan(
                bridge.profile_store.get_active_profile(),
                action_id="intune.device.sync",
                target_ref={"entityType": "device", "opaqueRef": f"device:{dev_uuid}", "displayLabel": "cpc-alex-win11"},
                params={"deviceId": dev_uuid},
            )
            std_plan = bridge.executor.propose_plan(
                bridge.profile_store.get_active_profile(),
                action_id="entra.user.revoke-sessions",
                target_ref={
                    "entityType": "user",
                    "opaqueRef": f"user:{user_uuid}",
                    "displayLabel": "Alex",
                },
                params={"userId": user_uuid},
            )
            srv_thread = threading.Thread(target=httpd.serve_forever, daemon=True)
            srv_thread.start()
            try:
                cfg = json.dumps({
                    "origin": bridge.expected_origin,
                    "token": bridge.bootstrap_token,
                    "lightHash": light_plan["planHash64"],
                    "lightPlan": light_plan,
                    "stdPlan": std_plan,
                    "userUuid": user_uuid,
                })
                node_script = r"""
const fs = require("fs");
const vm = require("vm");
const cfg = JSON.parse(process.env.WB_PROBE_CFG);

function mk(tag, id="") {
  return {
    tagName: tag.toUpperCase(), id, className: "", textContent: "", value: "",
    type: "", disabled: false, hidden: false, children: [], attrs: {}, listeners: {},
    classList: { add(){}, remove(){}, toggle(){}, contains(){ return false; } },
    setAttribute(k,v){ this.attrs[k]=String(v); }, getAttribute(k){ return this.attrs[k]||""; },
    removeAttribute(k){ delete this.attrs[k]; },
    addEventListener(e,fn){ (this.listeners[e]=this.listeners[e]||[]).push(fn); },
    appendChild(c){ this.children.push(c); return c; }, replaceChildren(...x){ this.children=x; },
    focus(){}, scrollIntoView(){}, showModal(){}, close(){}
  };
}
function findAll(n, p, out=[]) { if(!n) return out; if(p(n)) out.push(n); for(const c of n.children||[]) findAll(c,p,out); return out; }
function txt(n) { return !n ? "" : (n.textContent||"") + " " + (n.children||[]).map(txt).join(" "); }

let cookieHeader = "";
const httpLog = [];
const realFetch = async (url, opts={}) => {
  const full = String(url).startsWith("/") ? cfg.origin + url : String(url);
  const headers = Object.assign({}, opts.headers || {}, { Origin: cfg.origin });
  if (cookieHeader) headers.Cookie = cookieHeader;
  const res = await fetch(full, Object.assign({}, opts, { headers }));
  const sc = res.headers.get("set-cookie");
  if (sc) cookieHeader = sc.split(";")[0];
  httpLog.push({ method: opts.method || "GET", path: String(url), status: res.status });
  return res;
};

const byId = {};
for (const id of [
  "wb-env-badge","wb-profile-select","wb-inbox-list","wb-posture-body","wb-entity-body","wb-plan-body",
  "artifact-pane","wb-artifacts-toggle","command-palette","cmd-palette-input","cmd-entity-status","cmd-entity-results",
  "tab-posture","tab-entity","tab-plan","panel-posture","panel-entity","panel-plan"
]) byId[id] = mk("div", id);
const tabs = ["posture","entity","plan"].map((t) => { const b = mk("button"); b.setAttribute("data-tab", t); return b; });
const fxCtx = { window: {} }; fxCtx.globalThis = fxCtx;
vm.runInNewContext(fs.readFileSync("../portals/workbench/fixtures.js", "utf8"), fxCtx);
const domReady = [];
const ctx = {
  URL, URLSearchParams, Set, Map, Object, Array, Number, String, Boolean, Math, JSON,
  Promise, AbortController, console, setTimeout, clearTimeout,
  HTMLButtonElement: { prototype: {} }, HTMLDialogElement: { prototype: { closedBy: "any" } },
  AVD_BUDDY_FIXTURES: fxCtx.window.AVD_BUDDY_FIXTURES,
  location: { protocol: "http:", hostname: "127.0.0.1", pathname: "/", search: "", hash: "#token=" + cfg.token + "&plan=" + cfg.lightHash },
  history: { replaceState(_s,_t,u){ const i = String(u).indexOf("#"); ctx.location.hash = i>=0 ? String(u).slice(i) : ""; } },
  localStorage: { getItem:()=>null, setItem(){} },
  document: {
    documentElement: { setAttribute(){}, removeAttribute(){} },
    getElementById: (id) => byId[id] || null,
    querySelectorAll: (s) => s === ".wb-tab" ? tabs : [],
    createElement: (t) => mk(t),
    createElementNS: (_ns, t) => mk(t),
    createTextNode: (t) => ({ textContent: String(t), children: [] }),
    addEventListener: (e, fn) => { if (e === "DOMContentLoaded") domReady.push(fn); }
  },
  addEventListener(){},
  fetch: realFetch
};
ctx.window = ctx; ctx.globalThis = ctx;
vm.createContext(ctx);
vm.runInNewContext(fs.readFileSync("../portals/workbench/workbench.js", "utf8"), ctx);

(async () => {
  const failures = [];
  await domReady[0]();
  await new Promise((r) => setTimeout(r, 150));

  // 1. Deep-link GET /api/local/plan must return 200 and render L2-Light Confirm & Execute (Local)
  const planGet = httpLog.find((x) => x.method === "GET" && x.path.startsWith("/api/local/plan"));
  if (!planGet || planGet.status !== 200) {
    failures.push("GET /api/local/plan must return 200, got " + JSON.stringify(planGet));
  }
  const deepLightBtn = findAll(byId["wb-plan-body"], (n) => n.tagName === "BUTTON" && n.textContent === "Confirm & Execute (Local)")[0];
  if (!deepLightBtn) {
    failures.push("Deep-linked L2-Light plan must render Confirm & Execute (Local)");
  }

  // 2. L2-Light (intune.device.sync) 1-click execute must succeed with 200 against live local_bridge.py
  ctx.AvdWorkbench.renderPlan(cfg.lightPlan);
  const lightBtn = findAll(byId["wb-plan-body"], (n) => n.tagName === "BUTTON" && n.textContent === "Confirm & Execute (Local)")[0];
  await lightBtn.listeners.click[0]();
  const lightExec = httpLog.filter((x) => x.path === "/api/local/execute").pop();
  if (!lightExec || lightExec.status !== 200) {
    failures.push("L2-Light execute must return 200, got " + JSON.stringify(lightExec));
  }

  // 3. L2-Standard typed confirmation must succeed with 200 against live local_bridge.py
  ctx.AvdWorkbench.renderPlan(cfg.stdPlan);
  const stdInput = findAll(byId["wb-plan-body"], (n) => n.tagName === "INPUT")[0];
  const stdBtn = findAll(byId["wb-plan-body"], (n) => n.tagName === "BUTTON" && n.textContent === "Confirm & Execute (Local)")[0];
  stdInput.value = "Alex";
  stdInput.listeners.input[0]();
  await stdBtn.listeners.click[0]();
  const stdExec = httpLog.filter((x) => x.path === "/api/local/execute").pop();
  if (!stdExec || stdExec.status !== 200) {
    failures.push("L2-Standard execute must return 200, got " + JSON.stringify(stdExec));
  }

  // 4. Profile switch rotates CSRF token; subsequent UI POST /api/local/plan must succeed (not 403 csrf-invalid)
  byId["wb-profile-select"].value = "p2";
  await byId["wb-profile-select"].listeners.change[0]();
  ctx.AvdWorkbench.renderEntity360({
    profileId: "p2", cloud: "usgov-gcc", tenantHash: "sha256:abcdef0123456789abcdef0123456789",
    collectedAtUtc: "2026-12-28T12:00:00Z", entityType: "user",
    opaqueRef: "user:" + cfg.userUuid, displayLabel: "Alex",
    planeSections: {}, availableActions: ["entra.user.revoke-sessions"]
  });
  const prevBtn = findAll(byId["wb-entity-body"], (n) => n.tagName === "BUTTON" && n.textContent === "Preview Plan")[0];
  await prevBtn.listeners.click[0]();
  const postSwitchPlan = httpLog.filter((x) => x.path === "/api/local/plan").pop();
  if (!postSwitchPlan || postSwitchPlan.status !== 200) {
    failures.push("Post-profile-switch /api/local/plan must succeed (not 403 csrf-invalid), got " + JSON.stringify(postSwitchPlan));
  }

  if (failures.length > 0) {
    throw new Error(failures.join(" | "));
  }
})().catch((e) => { console.error(e && e.stack ? e.stack : e); process.exit(1); });
"""
                env = dict(os.environ)
                env["WB_PROBE_CFG"] = cfg
                res = subprocess.run([node_bin, "-e", node_script], cwd=str(ROOT), env=env, capture_output=True, text=True, check=False)
                self.assertEqual(res.returncode, 0, res.stderr or res.stdout)
            finally:
                httpd.shutdown()
                httpd.server_close()


if __name__ == "__main__":
    unittest.main()
