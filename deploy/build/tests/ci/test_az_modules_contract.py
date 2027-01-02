"""Unit tests for deploy/contracts/az-modules.json (Phase 4 shared Az module contract)."""

from __future__ import annotations

import json
import os
import re
import unittest
from pathlib import Path

DEPLOY_ROOT = Path(__file__).resolve().parents[3]
AZ_MODULES_PATH = DEPLOY_ROOT / "contracts" / "az-modules.json"
UTF8_BOM = b"\xef\xbb\xbf"
SEMVER_RE = re.compile(r"\A(\d+)\.(\d+)\.(\d+)\Z")

EXPECTED_INSPECT_REQUIRED: dict[str, tuple[str, str]] = {
    "Az.Accounts": ("2.12.0", "5.99.99"),
    "Az.Resources": ("6.0.0", "10.99.99"),
    "Az.Compute": ("5.0.0", "11.99.99"),
    "Az.Network": ("5.0.0", "8.99.99"),
    "Az.Storage": ("5.0.0", "9.99.99"),
    "Az.DesktopVirtualization": ("3.0.0", "6.99.99"),
}

EXPECTED_INSPECT_OPTIONAL: dict[str, tuple[str, str]] = {
    "Az.OperationalInsights": ("3.0.0", "3.99.99"),
    "Az.Monitor": ("4.0.0", "7.99.99"),
    "Az.RecoveryServices": ("6.0.0", "7.99.99"),
}

EXPECTED_DEPLOY_REQUIRED = {
    "Az.Accounts",
    "Az.Resources",
    "Az.Compute",
    "Az.Network",
    "Az.DesktopVirtualization",
    "Az.OperationalInsights",
    "Az.RecoveryServices",
    "Az.MarketplaceOrdering",
    "Az.PrivateDns",
    "Az.KeyVault",
    "Az.DataProtection",
    "Az.NetAppFiles",
}

EXPECTED_OPS_HELPER_CORE = {
    "Az.Accounts",
    "Az.Resources",
    "Az.Compute",
    "Az.Storage",
}


def _parse_version(raw: object) -> tuple[int, int, int]:
    if not isinstance(raw, str):
        raise TypeError(f"Expected SemVer string, got {raw!r}")
    match = SEMVER_RE.match(raw)
    if not match:
        raise ValueError(f"Invalid SemVer string: {raw!r}")
    return int(match.group(1)), int(match.group(2)), int(match.group(3))


def _find_avd_inspect_validator() -> Path | None:
    env_root = os.environ.get("AVD_INSPECT_ROOT")
    candidates: list[Path] = []
    if env_root:
        candidates.append(Path(env_root) / "avd_deployment_validator.ps1")
    candidates.extend(
        [
            DEPLOY_ROOT.parent.parent / "avd-inspect" / "avd_deployment_validator.ps1",
            DEPLOY_ROOT.parent.parent.parent / "avd-inspect" / "avd_deployment_validator.ps1",
        ]
    )
    for candidate in candidates:
        if candidate.is_file():
            return candidate
    return None


class AzModulesContractTests(unittest.TestCase):
    def _load_manifest(self) -> dict:
        self.assertTrue(AZ_MODULES_PATH.is_file(), f"Missing {AZ_MODULES_PATH}")
        self.assertFalse(AZ_MODULES_PATH.is_symlink(), "az-modules.json must not be a symlink")
        raw = AZ_MODULES_PATH.read_bytes()
        self.assertNotIn(b"\r", raw, "az-modules.json must be LF-only (no CR bytes)")
        self.assertFalse(raw.startswith(UTF8_BOM), "az-modules.json must not have a UTF-8 BOM")
        self.assertNotIn(UTF8_BOM, raw, "az-modules.json must not contain mid-file BOM bytes")
        doc = json.loads(raw.decode("utf-8"))
        self.assertIsInstance(doc, dict)
        return doc

    def test_outside_flat_deploy_contracts_dir(self) -> None:
        self.assertEqual(AZ_MODULES_PATH.parent, DEPLOY_ROOT / "contracts")
        self.assertFalse((DEPLOY_ROOT / "contracts" / "deploy" / "az-modules.json").exists())

    def test_schema_and_excluded_resource_graph(self) -> None:
        doc = self._load_manifest()
        self.assertEqual(doc.get("schema"), "avd-deploy-az-modules/v1")
        excluded = doc.get("excludedModules")
        self.assertEqual(excluded, ["Az.ResourceGraph"])
        modules = doc.get("modules", {})
        self.assertNotIn("Az.ResourceGraph", modules)
        for mode_name, mode_map in doc.get("deployModes", {}).items():
            self.assertNotIn("Az.ResourceGraph", mode_map, f"Az.ResourceGraph leaked into {mode_name}")

    def test_module_inventory_and_version_bounds(self) -> None:
        doc = self._load_manifest()
        modules = doc["modules"]
        self.assertEqual(len(modules), 14)

        deploy_required = {
            name for name, meta in modules.items() if meta.get("deploy") == "required"
        }
        self.assertEqual(len(deploy_required), 12)
        self.assertEqual(deploy_required, EXPECTED_DEPLOY_REQUIRED)

        ops_helper = {
            name for name, meta in modules.items() if meta.get("deploy") == "ops-helper"
        }
        self.assertEqual(ops_helper, {"Az.Storage"})
        self.assertTrue(EXPECTED_OPS_HELPER_CORE.issubset(set(modules.keys())))

        for name, meta in modules.items():
            pin = _parse_version(meta.get("pinnedVersion"))
            min_v = _parse_version(meta.get("minVersion"))
            max_v = _parse_version(meta.get("maxVersion"))
            self.assertLessEqual(min_v, pin, f"{name}: pinnedVersion {pin} < minVersion {min_v}")
            self.assertLessEqual(pin, max_v, f"{name}: pinnedVersion {pin} > maxVersion {max_v}")
            self.assertIn(meta.get("deploy"), {"required", "ops-helper", "none"})
            self.assertIn(meta.get("avdInspectValidator"), {"required", "optional", "none"})
            cmds = meta.get("commands")
            self.assertIsInstance(cmds, list)
            if meta["deploy"] == "required":
                self.assertGreater(len(cmds), 0, f"{name}: required deploy module needs commands")
            else:
                self.assertEqual(cmds, [], f"{name}: non-required deploy module should have empty commands")

    def test_matches_avd_inspect_validator_bounds(self) -> None:
        doc = self._load_manifest()
        modules = doc["modules"]

        actual_req = {
            name: (meta["minVersion"], meta["maxVersion"])
            for name, meta in modules.items()
            if meta.get("avdInspectValidator") == "required"
        }
        actual_opt = {
            name: (meta["minVersion"], meta["maxVersion"])
            for name, meta in modules.items()
            if meta.get("avdInspectValidator") == "optional"
        }
        self.assertEqual(actual_req, EXPECTED_INSPECT_REQUIRED)
        self.assertEqual(actual_opt, EXPECTED_INSPECT_OPTIONAL)

        validator_path = _find_avd_inspect_validator()
        if validator_path is None:
            self.skipTest("avd-inspect sibling checkout not found")

        text = validator_path.read_text(encoding="utf-8")
        bounds_block = re.search(
            r"\$script:ModuleVersionBounds\s*=\s*@\{(?P<body>.*?)\n\}",
            text,
            re.DOTALL,
        )
        self.assertIsNotNone(bounds_block, "Could not locate $script:ModuleVersionBounds in validator")
        assert bounds_block is not None
        parsed_bounds: dict[str, tuple[str, str]] = {}
        for m in re.finditer(
            r"'(?P<name>Az\.[A-Za-z0-9]+)'\s*=\s*@\{\s*Min\s*=\s*'(?P<min>\d+\.\d+\.\d+)'\s*;\s*Max\s*=\s*'(?P<max>\d+\.\d+\.\d+)'\s*\}",
            bounds_block.group("body"),
        ):
            parsed_bounds[m.group("name")] = (m.group("min"), m.group("max"))

        self.assertEqual(parsed_bounds, {**EXPECTED_INSPECT_REQUIRED, **EXPECTED_INSPECT_OPTIONAL})
        for mod_name, (min_v, max_v) in parsed_bounds.items():
            self.assertEqual(
                (modules[mod_name]["minVersion"], modules[mod_name]["maxVersion"]),
                (min_v, max_v),
                f"{mod_name} bounds drifted from {validator_path.name}",
            )

        req_block = re.search(r"\$requiredModules\s*=\s*@\((?P<body>.*?)\)", text, re.DOTALL)
        opt_block = re.search(r"\$optionalModules\s*=\s*@\((?P<body>.*?)\)", text, re.DOTALL)
        self.assertIsNotNone(req_block)
        self.assertIsNotNone(opt_block)
        assert req_block is not None and opt_block is not None
        live_req = set(re.findall(r"'(Az\.[A-Za-z0-9]+)'", req_block.group("body")))
        live_opt = set(re.findall(r"'(Az\.[A-Za-z0-9]+)'", opt_block.group("body")))
        self.assertEqual(live_req, set(actual_req.keys()))
        self.assertEqual(live_opt, set(actual_opt.keys()))

    def test_deploy_modes_present_and_valid(self) -> None:
        doc = self._load_manifest()
        modules = doc["modules"]
        deploy_modes = doc.get("deployModes", {})
        self.assertEqual(set(deploy_modes.keys()), {"Tier1Preflight", "Tier2Probe", "Lifecycle"})
        for mode_name, mode_map in deploy_modes.items():
            self.assertIsInstance(mode_map, dict)
            self.assertGreater(len(mode_map), 0)
            for mod_name, cmds in mode_map.items():
                self.assertIn(mod_name, modules, f"{mode_name} references unknown module {mod_name}")
                self.assertIsInstance(cmds, list)
                self.assertGreater(len(cmds), 0, f"{mode_name}.{mod_name} must list commands")


if __name__ == "__main__":
    unittest.main()
