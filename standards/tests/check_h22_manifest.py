#!/usr/bin/env python3
"""Offline unit and fail-closed tests for scripts/build_h22_manifest.py (ADR 0087 section 5.3).

Community research project. Use at your own risk. No warranty. Provided as is; not affiliated with the author's employer or Microsoft.
"""
from __future__ import annotations

import copy
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))
import build_h22_manifest as h22

errors: list[str] = []


def expect(cond: bool, msg: str) -> None:
    if not cond:
        errors.append(msg)


# 1. Live manifest passes verify_manifest and --check.
manifest_path = ROOT / "evals" / "h22-corpus-manifest.json"
expect(manifest_path.is_file(), "evals/h22-corpus-manifest.json must exist")
if manifest_path.is_file():
    live = json.loads(manifest_path.read_text(encoding="utf-8"))
    live_errs = h22.verify_manifest(live, ROOT)
    expect(not live_errs, f"live h22-corpus-manifest failed verification: {live_errs}")
    expect(h22.main(["--check"]) == 0, "build_h22_manifest.py --check failed on live tree")

    # 2. Tampered checklist corpusSha256 rejected.
    bad_sha = copy.deepcopy(live)
    bad_sha["corpora"]["reviewChecklist"]["corpusSha256"] = "sha256:" + ("0" * 64)
    expect(bool(h22.verify_manifest(bad_sha, ROOT)), "tampered reviewChecklist corpusSha256 must fail")

    # 3. Disabled APRL item included in active items rejected.
    bad_disabled = copy.deepcopy(live)
    bad_disabled["corpora"]["aprl"]["items"][0]["id"] = h22.DISABLED_APRL_DV_ID
    expect(bool(h22.verify_manifest(bad_disabled, ROOT)), "disabled APRL item in active list must fail")

    # 4. Unaccounted checklist item rejected.
    bad_unacc = copy.deepcopy(live)
    bad_unacc["corpora"]["reviewChecklist"]["items"][0]["accountedBy"] = {
        "dimensions": [],
        "checks": [],
        "excludedReason": None,
    }
    expect(bool(h22.verify_manifest(bad_unacc, ROOT)), "unaccounted checklist item must fail")

    # 5. Crosswalk pointing to unknown checklistId rejected.
    bad_cw = copy.deepcopy(live)
    bad_cw["dedupCrosswalk"][0]["checklistId"] = "Z99.99"
    expect(bool(h22.verify_manifest(bad_cw, ROOT)), "unknown checklistId in dedupCrosswalk must fail")

    # 6. Pooled/wrong counts rejected.
    bad_cnt = copy.deepcopy(live)
    bad_cnt["corpora"]["aprl"]["activeCount"] = 157
    expect(bool(h22.verify_manifest(bad_cnt, ROOT)), "pooled activeCount=157 must fail")

if errors:
    for e in errors:
        print(f"ERROR: {e}")
    print(f"RESULT FAIL ({len(errors)} error(s))")
    sys.exit(1)

print("RESULT PASS (h22_manifest: 130 checklist + 27 active APRL unpooled, JCS SHA-256 + 5 negative tests verified)")
