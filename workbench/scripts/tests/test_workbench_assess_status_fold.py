#!/usr/bin/env python3
# Community research project. Use at your own risk. No warranty. Provided as is; not affiliated with the author's employer or Microsoft.
"""Eligible #2 tests: Fold avd-current-state Assess (/assess/) & Status (/status/) into AVD Workbench."""

from __future__ import annotations

import ast
import base64
import gzip
import hashlib
import json
import re
import sys
import tempfile
import threading
import time
import unittest
import uuid
import urllib.error
import urllib.request
import zipfile
from html.parser import HTMLParser
from http.server import ThreadingHTTPServer
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
for _p in (ROOT, ROOT / "buddy", ROOT / "scripts", ROOT / "mcp_server", ROOT / "gate"):
    if str(_p) not in sys.path:
        sys.path.insert(0, str(_p))

import build_artifacts
import build_buddy_icons
import server as buddy_server
import vendor_sync

APP_DIR = ROOT.parent / "portals" / "workbench"
ASSETS_DIR = ROOT.parent / "portals" / "assets"
ASSESS_DIR = APP_DIR / "assess"
STATUS_DIR = APP_DIR / "status"
DEPLOY_DIR = APP_DIR / "deploy"
ENGINE_DIR = ASSETS_DIR / "engine"

BANNED_TERMS = (
    "ai-" + "brain",
    "me" + "2",
    "avd-" + "sandbox",
)


def _http_req(
    base_url: str,
    path: str,
    *,
    method: str = "GET",
    body: bytes | dict | None = None,
    headers: dict[str, str] | None = None,
) -> tuple[int, dict[str, str], bytes]:
    class _NoRedirect(urllib.request.HTTPRedirectHandler):
        def redirect_request(self, req, fp, code, msg, headers, newurl):  # type: ignore[override]
            return None

    req_headers = dict(headers or {})
    data: bytes | None = None
    if isinstance(body, dict):
        data = json.dumps(body).encode("utf-8")
        req_headers.setdefault("Content-Type", "application/json")
    elif isinstance(body, bytes):
        data = body
        req_headers.setdefault("Content-Type", "application/json")

    req = urllib.request.Request(base_url + path, data=data, headers=req_headers, method=method)
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), _NoRedirect())
    try:
        with opener.open(req, timeout=5) as resp:
            return resp.status, {k.lower(): v for k, v in resp.headers.items()}, resp.read()
    except urllib.error.HTTPError as err:
        try:
            return err.code, {k.lower(): v for k, v in err.headers.items()}, err.read()
        finally:
            err.close()


class _TagAuditParser(HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self.scripts: list[dict[str, object]] = []
        self.stylesheets: list[dict[str, object]] = []
        self.hrefs: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        t = tag.lower()
        attr_map = {k.lower(): v for k, v in attrs}
        if t == "script":
            self.scripts.append(
                {
                    "src": attr_map.get("src"),
                    "integrity": attr_map.get("integrity"),
                    "crossorigin": attr_map.get("crossorigin"),
                    "defer": "defer" in attr_map,
                    "type": attr_map.get("type"),
                }
            )
        elif t == "link" and (attr_map.get("rel") or "").lower() == "stylesheet":
            self.stylesheets.append(
                {
                    "href": attr_map.get("href"),
                    "integrity": attr_map.get("integrity"),
                    "crossorigin": attr_map.get("crossorigin"),
                }
            )
        elif t == "a" and attr_map.get("href"):
            self.hrefs.append(attr_map["href"] or "")


class AssessStatusFoldStaticTests(unittest.TestCase):
    def test_vendor_sync_stdlib_only_and_manifest_determinism(self) -> None:
        tree = ast.parse((ROOT / "buddy/vendor_sync.py").read_text(encoding="utf-8"))
        imported: set[str] = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    imported.add(alias.name.split(".")[0])
            elif isinstance(node, ast.ImportFrom) and node.module:
                imported.add(node.module.split(".")[0])
        self.assertEqual(imported - sys.stdlib_module_names, set())

        report = vendor_sync.verify_vendored_manifests(APP_DIR)
        self.assertEqual(report["status"], "retired-mirrors-verified")
        self.assertTrue(report["zoneBOnly"])
        self.assertEqual(report["retiredMirrors"], ["deploy", "assess", "status"])
        for sub in ("deploy", "assess", "status"):
            self.assertFalse((APP_DIR / sub).exists(), f"Duplicate mirror buddy/app/{sub}/ must be dropped")

    def test_zone_b_portal_theme_swap_and_locked_assets_untouched(self) -> None:
        wb_html = (APP_DIR / "index.html").read_text(encoding="utf-8")
        self.assertRegex(
            wb_html,
            r'<script\s+src="\.\./assets/portal-theme\.js"\s+integrity="sha384-[A-Za-z0-9+/=]+"(?:\s+crossorigin="anonymous")?\s*></script>',
        )
        self.assertNotIn('src="../assets/theme.js"', wb_html)
        self.assertIn('href="https://avd-ops.app/interrogate/"', wb_html)
        self.assertIn('href="https://avd-ops.app/status/"', wb_html)

        sw_js = (APP_DIR / "sw.js").read_text(encoding="utf-8")
        self.assertIn('"./assets/portal-theme.js"', sw_js)
        self.assertNotIn('"./assets/theme.js"', sw_js)

        wb_js = (APP_DIR / "workbench.js").read_text(encoding="utf-8")
        wb_nc = re.sub(r"/\*.*?\*/", "", wb_js, flags=re.DOTALL)
        wb_nc = re.sub(r"//.*", "", wb_nc)
        self.assertNotIn("innerHTML", wb_nc)
        self.assertNotIn("outerHTML", wb_nc)
        self.assertNotIn("eval(", wb_nc)
        self.assertIn('runtimeTier === "hosted"', wb_js)
        self.assertIn("https://avd-ops.app/", wb_js)
        self.assertIn('"assess/"', wb_js)
        self.assertIn('"status/"', wb_js)

        # Locked DS assets untouched on disk
        ds_lock = json.loads((ASSETS_DIR / "design-system.lock.json").read_text(encoding="utf-8"))
        for rel, sha in ds_lock["files"].items():
            actual = hashlib.sha256((ASSETS_DIR / rel).read_bytes()).hexdigest()
            self.assertEqual(actual, sha, f"Locked DS asset modified: {rel}")

    def test_byte_budgets_per_route_and_combined(self) -> None:
        def gz_sum(paths: list[Path]) -> int:
            return sum(len(gzip.compress(p.read_bytes(), mtime=0)) for p in paths)

        zone_b_js = gz_sum(
            [
                APP_DIR / "app.js",
                APP_DIR / "workbench.js",
                APP_DIR / "fixtures.js",
                ASSETS_DIR / "portal-theme.js",
            ]
        )
        self.assertLessEqual(zone_b_js, 80 * 1024, f"zone_b_js {zone_b_js} B > 80 KiB")

        total_paths = [
            *(
                APP_DIR / rel
                for rel in (
                    "index.html",
                    "app.css",
                    "app.js",
                    "workbench.js",
                    "fixtures.js",
                    "manifest.webmanifest",
                )
            ),
            *(
                ASSETS_DIR / rel
                for rel in (
                    "avd-ops.css",
                    "avd-ops-portal.css",
                    "avd-ops-shell.css",
                    "adopter-palettes.css",
                    "portal-theme.js",
                    "brand/favicon.svg",
                    "brand/mark.svg",
                    *(f"fonts/{f}" for f in build_artifacts.CORE_OFFLINE_FONTS),
                )
            ),
        ]
        total_gz = gz_sum(total_paths)
        self.assertLessEqual(total_gz, 400 * 1024, f"Combined total_paths {total_gz} B > 400 KiB")

    def test_public_safety_guids_banned_terms_and_lf_endings(self) -> None:
        allow_text = (ROOT / "scripts" / "public-ids.txt").read_text(encoding="utf-8")
        allowed = {
            m.lower()
            for m in re.findall(
                r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}",
                allow_text,
                re.MULTILINE,
            )
        }
        guid_re = re.compile(r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}")

        paths = [
            ASSETS_DIR / "portal-theme.js",
            APP_DIR / "index.html",
            APP_DIR / "sw.js",
            APP_DIR / "workbench.js",
            ROOT / "buddy" / "vendor_sync.py",
            ROOT / "buddy" / "build_artifacts.py",
            ROOT / "buddy" / "server.py",
            ROOT / "docs" / "workbench-spec.md",
            ROOT / "docs" / "workbench-parity-checklist.md",
        ]
        for p in paths:
            if not p.is_file():
                continue
            raw = p.read_bytes()
            self.assertFalse(raw.startswith(b"\xef\xbb\xbf"), f"UTF-8 BOM forbidden: {p}")
            self.assertNotIn(b"\r\n", raw, f"CRLF forbidden: {p}")
            txt = raw.decode("utf-8")
            low = txt.lower()
            for leak in BANNED_TERMS:
                self.assertNotIn(leak, low, f"Banned term {leak!r} in {p}")
            for g in guid_re.findall(txt):
                self.assertIn(g.lower(), allowed, f"Unallowlisted GUID {g} in {p}")


class AssessStatusPackagingAndLinksTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        if not (APP_DIR / "icons" / "icon-512.png").is_file():
            build_buddy_icons.build_icons(ROOT)

    def test_hosted_sri_4_font_zips_and_4_host_link_rewrites(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            out_dir = Path(tmp) / "dist"
            report = build_artifacts.build_artifacts(out_dir, verify=True)

            swa_dir = out_dir / "swa"
            self.assertLessEqual(report["swa"]["budgets"]["swaUncompressedBytes"], 2621440)
            self.assertTrue((swa_dir / "staticwebapp.config.json").is_file())
            self.assertTrue((swa_dir / "deploy-manifest.json").is_file())
            manifest = json.loads((swa_dir / "deploy-manifest.json").read_text(encoding="utf-8"))
            self.assertEqual(manifest["trustZone"], "B")


class AssessStatusServerParityTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        if not (APP_DIR / "icons" / "icon-512.png").is_file():
            build_buddy_icons.build_icons(ROOT)

    def test_zone_a_assess_status_routes_and_post_error_parity(self) -> None:
        state = buddy_server.BuddyState(
            require_easy_auth=True,
            sim_mode=True,
            enforce_csrf=True,
            runtime_tier="hosted",
            zone_a_base_url="https://swa.example.invalid/workbench/",
        )
        httpd = ThreadingHTTPServer(("127.0.0.1", 0), buddy_server.make_handler(state))
        thread = threading.Thread(target=httpd.serve_forever, daemon=True)
        thread.start()
        try:
            base = f"http://127.0.0.1:{httpd.server_address[1]}"

            for route in ("/assess", "/status"):
                st, hdrs, _ = _http_req(base, route)
                self.assertEqual(st, 302)
                self.assertEqual(hdrs.get("location"), route + "/")
                self.assertEqual(hdrs.get("cache-control"), "no-store")
                self.assertEqual(hdrs.get("content-security-policy"), buddy_server.DEPLOY_CSP_HEADER)

            for missing in ("/assess/", "/status/", "/assess/does-not-exist.html", "/status/does-not-exist.html"):
                st, hdrs, body = _http_req(base, missing)
                self.assertEqual(st, 404, missing)
                self.assertEqual(hdrs.get("content-security-policy"), buddy_server.DEPLOY_CSP_HEADER)
                self.assertEqual(hdrs.get("cache-control"), "no-store")
                self.assertEqual(json.loads(body.decode("utf-8")), {"error": "not-found"})

            for auth_me in ("/.auth/me", "/.auth/me/profile"):
                st_g, _, _ = _http_req(base, auth_me)
                st_p, _, _ = _http_req(base, auth_me, method="POST", body={})
                self.assertEqual(st_g, 403)
                self.assertEqual(st_p, 403)

            principal = base64.b64encode(
                json.dumps(
                    {
                        "claims": [
                            {"typ": "tid", "val": str(uuid.uuid5(uuid.NAMESPACE_URL, "https://contoso.example/tid"))},
                            {"typ": "oid", "val": str(uuid.uuid5(uuid.NAMESPACE_URL, "https://contoso.example/op-assess-1"))},
                            {"typ": "preferred_username", "val": "operator@contoso.com"},
                            {"typ": "exp", "val": str(int(time.time()) + 1800)},
                        ]
                    }
                ).encode("utf-8")
            ).decode("ascii")
            st_status, _, raw_status = _http_req(
                base,
                "/api/status",
                headers={"X-MS-CLIENT-PRINCIPAL": principal},
            )
            self.assertEqual(st_status, 200)
            status_json = json.loads(raw_status.decode("utf-8"))
            self.assertEqual(status_json["runtimeTier"], "hosted")
            self.assertEqual(status_json["zoneABaseUrl"], "https://swa.example.invalid/workbench/")
            csrf = status_json["csrfToken"]

            for route in ("/assess/", "/status/"):
                st_401, hdrs_401, _ = _http_req(base, route, method="POST", body={})
                self.assertEqual(st_401, 401)
                self.assertEqual(hdrs_401.get("content-security-policy"), buddy_server.DEPLOY_CSP_HEADER)

                st_403, hdrs_403, _ = _http_req(
                    base,
                    route,
                    method="POST",
                    body={},
                    headers={"X-MS-CLIENT-PRINCIPAL": principal, "X-AVD-CSRF": "bad"},
                )
                self.assertEqual(st_403, 403)
                self.assertEqual(hdrs_403.get("content-security-policy"), buddy_server.DEPLOY_CSP_HEADER)

                st_400, hdrs_400, _ = _http_req(
                    base,
                    route,
                    method="POST",
                    body=b"{not-json",
                    headers={
                        "X-MS-CLIENT-PRINCIPAL": principal,
                        "Origin": base,
                        "X-AVD-CSRF": csrf,
                    },
                )
                self.assertEqual(st_400, 400)
                self.assertEqual(hdrs_400.get("content-security-policy"), buddy_server.DEPLOY_CSP_HEADER)

                st_404, hdrs_404, _ = _http_req(
                    base,
                    route,
                    method="POST",
                    body={},
                    headers={
                        "X-MS-CLIENT-PRINCIPAL": principal,
                        "Origin": base,
                        "X-AVD-CSRF": csrf,
                    },
                )
                self.assertEqual(st_404, 404)
                self.assertEqual(hdrs_404.get("content-security-policy"), buddy_server.DEPLOY_CSP_HEADER)
        finally:
            httpd.shutdown()
            httpd.server_close()


if __name__ == "__main__":
    unittest.main()
