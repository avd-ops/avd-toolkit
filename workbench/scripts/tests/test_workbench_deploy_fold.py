# Community research project. Use at your own risk. No warranty. Provided as is; not affiliated with the author's employer or Microsoft.
"""Track C tests: Fold Deploy Zone A (avd-ops/site/deploy/) into buddy/app/deploy/."""

from __future__ import annotations

import gzip
import hashlib
import json
import re
import unittest
from html.parser import HTMLParser
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
APP_DIR = ROOT.parent / "portals" / "workbench"
ASSETS_DIR = ROOT.parent / "portals" / "assets"
DEPLOY_DIR = ROOT.parent / "portals" / "deploy"
ENGINE_DIR = ASSETS_DIR / "engine"

EXPECTED_DEPLOY_FILES = (
    "byo-deployer-handoff.schema.json",
    "caf-binding.lock.json",
    "caf-binding.schema.json",
    "deploy-checkpoint.schema.json",
    "deploy-config.schema.json",
    "deploy-contract.json",
    "deploy-core.js",
    "deploy-data.js",
    "deploy-page.js",
    "deploy-theme.js",
    "deploy.css",
    "federalavd-handoff.lock.json",
    "federalavd-handoff.schema.json",
    "federalavd-naming-snapshot.json",
    "federalavd-schema-snapshot.json",
    "index.html",
    "package.json",
    "retail-prices.snapshot.json",
)
EXPECTED_ENGINE_FILES = ("core.js", "blocks.js", "runin.js", "statelines.js", "redact.js")
SYNTHETIC_VECTOR_GUIDS = (
    "11111111-1111-1111-1111-111111111111",
    "22222222-2222-2222-2222-222222222222",
    "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa",
)


def _strip_js_comments(text: str) -> str:
    no_block = re.sub(r"/\*.*?\*/", "", text, flags=re.DOTALL)
    return re.sub(r"//.*", "", no_block)


class _DeployHtmlAuditParser(HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self.inline_styles: list[str] = []
        self.style_tags: int = 0
        self.event_handlers: list[tuple[str, str]] = []
        self.module_scripts: list[str] = []
        self.script_srcs: list[str | None] = []
        self.inline_script_bodies: list[str] = []
        self.link_rels_and_hrefs: list[tuple[str, str]] = []
        self.img_srcs: list[str] = []
        self.anchor_hrefs: list[str] = []
        self.switcher_links: list[tuple[str, str | None]] = []
        self._in_script = False
        self._in_switcher = False
        self._current_a_href: str | None = None
        self._current_a_current: str | None = None
        self._current_a_text: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        t = tag.lower()
        attr_map = {k.lower(): v for k, v in attrs}
        if "style" in attr_map:
            self.inline_styles.append(t)
        for k in attr_map:
            if k.startswith("on"):
                self.event_handlers.append((t, k))
        if t == "style":
            self.style_tags += 1
        elif t == "script":
            self._in_script = True
            if (attr_map.get("type") or "").strip().lower() == "module":
                self.module_scripts.append(attr_map.get("src") or "<inline>")
            self.script_srcs.append(attr_map.get("src"))
        elif t == "link":
            rel = (attr_map.get("rel") or "").lower()
            href = attr_map.get("href") or ""
            self.link_rels_and_hrefs.append((rel, href))
        elif t == "img":
            if attr_map.get("src"):
                self.img_srcs.append(attr_map["src"] or "")
        elif t == "nav" and "switcher" in (attr_map.get("class") or "").split():
            self._in_switcher = True
        elif t == "a":
            href = attr_map.get("href") or ""
            self.anchor_hrefs.append(href)
            if self._in_switcher:
                self._current_a_href = href
                self._current_a_current = attr_map.get("aria-current")
                self._current_a_text = []

    def handle_endtag(self, tag: str) -> None:
        t = tag.lower()
        if t == "script":
            self._in_script = False
        elif t == "nav" and self._in_switcher:
            self._in_switcher = False
        elif t == "a" and self._in_switcher and self._current_a_href is not None:
            self.switcher_links.append((self._current_a_href, self._current_a_current))
            self._current_a_href = None
            self._current_a_current = None
            self._current_a_text = []

    def handle_data(self, data: str) -> None:
        if self._in_script and data.strip():
            self.inline_script_bodies.append(data.strip())
        if self._current_a_href is not None:
            self._current_a_text.append(data)


class WorkbenchDeployFoldTests(unittest.TestCase):
    def test_vendor_manifest_hashes_and_inventory(self) -> None:
        for retired in ("deploy", "assess", "status"):
            self.assertFalse((APP_DIR / retired).exists(), f"Duplicate mirror buddy/app/{retired}/ must be dropped")

        actual_deploy = {p.name for p in DEPLOY_DIR.iterdir() if p.is_file()}
        self.assertEqual(actual_deploy, set(EXPECTED_DEPLOY_FILES))
        actual_engine = {p.name for p in ENGINE_DIR.iterdir() if p.is_file()}
        self.assertTrue(set(EXPECTED_ENGINE_FILES).issubset(actual_engine))

    def test_lf_line_endings_and_zero_bom(self) -> None:
        paths = (
            list(DEPLOY_DIR.rglob("*"))
            + [ENGINE_DIR / name for name in EXPECTED_ENGINE_FILES]
            + [
                APP_DIR / "index.html",
                APP_DIR / "workbench.js",
                ROOT / "scripts" / "public-ids.txt",
            ]
        )
        for p in paths:
            if not p.is_file():
                continue
            raw = p.read_bytes()
            self.assertFalse(raw.startswith(b"\xef\xbb\xbf"), f"UTF-8 BOM forbidden: {p}")
            self.assertNotIn(b"\r\n", raw, f"CRLF forbidden: {p}")

    def test_classic_scripts_zero_inline_zero_sinks_and_relative_links(self) -> None:
        deploy_html_path = DEPLOY_DIR / "index.html"
        html = deploy_html_path.read_text(encoding="utf-8")
        html_no_comments = re.sub(r"<!--.*?-->", "", html, flags=re.DOTALL)

        parser = _DeployHtmlAuditParser()
        parser.feed(html)
        self.assertEqual(parser.module_scripts, [], "type='module' is forbidden")
        self.assertEqual(parser.inline_script_bodies, [], "Inline <script> body is forbidden")
        self.assertTrue(all(src for src in parser.script_srcs), "Every <script> must have src")
        self.assertEqual(parser.style_tags, 0, "<style> tags are forbidden")
        self.assertEqual(parser.inline_styles, [], "Inline style= attributes are forbidden")
        self.assertEqual(parser.event_handlers, [], "Inline on*= attributes are forbidden")

        for ref in [*parser.script_srcs, *[h for _, h in parser.link_rels_and_hrefs], *parser.img_srcs]:
            self.assertNotIn("probe.js", ref or "")
            self.assertNotIn("assets/theme.js", ref or "")
        self.assertNotIn("probe.js", html_no_comments)
        self.assertNotIn("assets/theme.js", html_no_comments)

        for cdn in ("unpkg", "jsdelivr", "cdnjs", "fonts.googleapis.com"):
            self.assertNotIn(cdn, html)

        for rel, href in parser.link_rels_and_hrefs:
            if rel != "canonical":
                self.assertFalse(href.startswith(("http://", "https://", "//")), f"Remote link forbidden: {href}")
        for src in [*parser.script_srcs, *parser.img_srcs]:
            self.assertFalse((src or "").startswith(("http://", "https://", "//")), f"Remote asset forbidden: {src}")

        # Verify every relative href/src resolves cleanly inside buddy/app/
        rel_refs: list[str] = []
        for s in parser.script_srcs:
            if s:
                rel_refs.append(s)
        for rel, href in parser.link_rels_and_hrefs:
            if rel != "canonical" and href:
                rel_refs.append(href)
        rel_refs.extend(parser.img_srcs)
        rel_refs.extend(parser.anchor_hrefs)

        portals_resolved = DEPLOY_DIR.parent.resolve()
        for ref in rel_refs:
            if ref.startswith(("#", "https://", "http://")):
                continue
            clean = ref.split("#", 1)[0].split("?", 1)[0]
            if clean == "federalavd-deploy-offline.zip":
                continue
            resolved = (DEPLOY_DIR / clean).resolve()
            self.assertTrue(
                resolved == portals_resolved or portals_resolved in resolved.parents,
                f"Relative ref escapes portals/: {ref} -> {resolved}",
            )
            if resolved.is_dir():
                self.assertTrue((resolved / "index.html").is_file(), f"Missing directory index for {ref}")
            else:
                self.assertTrue(resolved.is_file(), f"Broken relative ref in deploy/index.html: {ref}")

        # Verify JS files under deploy/ and assets/engine/
        js_paths = list(DEPLOY_DIR.glob("*.js")) + [ENGINE_DIR / name for name in EXPECTED_ENGINE_FILES]
        for js_path in js_paths:
            code = _strip_js_comments(js_path.read_text(encoding="utf-8"))
            self.assertNotIn("innerHTML", code, f"innerHTML forbidden in {js_path.name}")
            self.assertNotIn("outerHTML", code, f"outerHTML forbidden in {js_path.name}")
            self.assertNotIn("eval(", code, f"eval( forbidden in {js_path.name}")
            self.assertNotIn('type="module"', code, f"type=module forbidden in {js_path.name}")
            self.assertNotIn("probe.js", code, f"probe.js ref forbidden in {js_path.name}")
            self.assertNotIn("assets/theme.js", code, f"assets/theme.js ref forbidden in {js_path.name}")

    def test_zone_a_zone_b_links_and_tool_separation(self) -> None:
        wb_html = (APP_DIR / "index.html").read_text(encoding="utf-8")
        wb_js = (APP_DIR / "workbench.js").read_text(encoding="utf-8")
        deploy_html = (DEPLOY_DIR / "index.html").read_text(encoding="utf-8")

        self.assertIn('href="https://avd-ops.app/deploy/"', wb_html)
        self.assertIn('"deploy/"', wb_js)

        parser = _DeployHtmlAuditParser()
        parser.feed(deploy_html)
        self.assertIn(("https://workbench.avd-ops.app/", "true"), parser.switcher_links)
        self.assertIn(("https://avd-ops.app/interrogate/", None), parser.switcher_links)
        self.assertIn("federalavd-deploy-offline.zip", parser.anchor_hrefs)

        # Standalone tools remain external/separate (never folded into portals/deploy/)
        self.assertIn("https://avd-ops.app/benchmark/", deploy_html)
        self.assertIn("https://avd-ops.app/linecheck/", deploy_html)
        self.assertNotIn("customizer/", deploy_html)
        for tool in ("benchmark", "linecheck", "customizer", "interrogate", "lineage"):
            self.assertFalse((APP_DIR / tool).exists(), f"{tool} must stay separate from portals/workbench/")

    def test_byte_budgets_initial_js_and_total_bundle(self) -> None:
        def gz_sum(paths: list[Path]) -> int:
            return sum(len(gzip.compress(p.read_bytes(), mtime=0)) for p in paths)

        zone_b_js = [
            APP_DIR / "app.js",
            APP_DIR / "workbench.js",
            APP_DIR / "fixtures.js",
            ASSETS_DIR / "portal-theme.js",
        ]
        zone_a_js = [
            DEPLOY_DIR / "deploy-theme.js",
            DEPLOY_DIR / "deploy-data.js",
            DEPLOY_DIR / "deploy-core.js",
            DEPLOY_DIR / "deploy-page.js",
            *(ENGINE_DIR / name for name in EXPECTED_ENGINE_FILES),
        ]
        zone_b_gz = gz_sum(zone_b_js)
        zone_a_gz = gz_sum(zone_a_js)
        self.assertLessEqual(zone_b_gz, 80 * 1024, f"Zone B initial JS {zone_b_gz} > 80 KiB")
        self.assertLessEqual(zone_a_gz, 96 * 1024, f"Zone A initial JS {zone_a_gz} > 96 KiB")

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
                    *(f"fonts/{f}" for f in ("inter-latin-400-normal.woff2", "inter-latin-600-normal.woff2", "schibsted-grotesk-latin-600-normal.woff2", "ibm-plex-mono-latin-400-normal.woff2")),
                )
            ),
            *(DEPLOY_DIR / name for name in EXPECTED_DEPLOY_FILES),
            *(ENGINE_DIR / name for name in EXPECTED_ENGINE_FILES),
        ]
        total_gz = gz_sum(total_paths)
        self.assertLessEqual(total_gz, 400 * 1024, f"Total bundle {total_gz} > 400 KiB")

    def test_public_ids_allowlist_and_design_system_lock_untouched(self) -> None:
        allow_text = (ROOT / "scripts" / "public-ids.txt").read_text(encoding="utf-8")
        allowed = {
            line.strip().lower()
            for line in allow_text.splitlines()
            if re.match(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$", line.strip())
        }
        for guid in SYNTHETIC_VECTOR_GUIDS:
            self.assertIn(guid, allowed, f"Missing synthetic regexVector GUID in scripts/public-ids.txt: {guid}")

        guid_re = re.compile(r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}")
        for p in list(DEPLOY_DIR.iterdir()) + [ENGINE_DIR / n for n in EXPECTED_ENGINE_FILES] + [APP_DIR / "index.html", APP_DIR / "workbench.js"]:
            if not p.is_file():
                continue
            txt = p.read_text(encoding="utf-8")
            for found in guid_re.findall(txt):
                self.assertIn(found.lower(), allowed, f"Unallowlisted GUID {found} in {p}")
            for leak in ("avd-" + "sandbox", "me" + "2"):
                self.assertNotIn(leak, txt.lower(), f"Public-safety leak term {leak!r} in {p}")

        lock = json.loads((ASSETS_DIR / "design-system.lock.json").read_text(encoding="utf-8"))
        for rel, expected_sha in lock["files"].items():
            actual_sha = hashlib.sha256((ASSETS_DIR / rel).read_bytes()).hexdigest()
            self.assertEqual(actual_sha, expected_sha, f"Locked DS asset modified: {rel}")


if __name__ == "__main__":
    unittest.main()
