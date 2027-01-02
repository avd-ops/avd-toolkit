#!/usr/bin/env python3
"""Builds and verifies the SHA-256-hashed H2.2 evaluation corpus manifest (ADR 0087 section 5.3).

Strictly separates:
  1. reviewChecklist: 130 items from references/review-checklists-avd.yaml
  2. aprl: 27 active items (4 aprl-desktop-virtualization excluding disabled
     38721758-2cc2-4d6b-b7b7-8b47dadbf7df + 23 aprl-specialized-avd excluding
     disabled service-and-resource-health-monitoring)

Coverage denominators are never pooled across corpora (policy: active-only-unpooled);
overlaps between the 27 active APRL advisories and the 130 Review Checklist items are
recorded explicitly in dedupCrosswalk.

  python3 scripts/build_h22_manifest.py --write
  python3 scripts/build_h22_manifest.py --check

Community research project. Use at your own risk. No warranty. Provided as is; not affiliated with the author's employer or Microsoft.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import sys
from pathlib import Path
from typing import Any

import yaml

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tools"))
import interrogate

OUT_PATH = ROOT / "evals" / "h22-corpus-manifest.json"
MANIFEST_SCHEMA = "avd-assess-h22-corpus-manifest/v1"
POLICY = "active-only-unpooled"
APRL_COMMIT = "78db959ac5d70f09953e7bd50e7261f0168fbece"

DISABLED_APRL_DV_ID = "38721758-2cc2-4d6b-b7b7-8b47dadbf7df"
DISABLED_APRL_SPEC_ID = "service-and-resource-health-monitoring"

# Explicit reasons for review-checklists-avd items not directly cited on a dimensions.yaml row or method.json check.
CHECKLIST_EXCLUSIONS: dict[str, str] = {
    "C02.02": "External application dependencies are captured during workload discovery/intake rather than a single platform dimension row.",
    "G02.04": "Windows 11 Gen2 and Trusted Launch requirement is enforced operationally via G02.03 (check asm-hosts-trusted-launch and security.host-type).",
    "G02.05": "Screen capture protection is modeled in use-cases.yaml (regulated-data), methods/security.md, and security.staff-ai-copilot-governance.",
    "G03.02": "Enterprise internet browsing and web-proxy filtering policy is evaluated at network egress/client security rather than host-pool provisioning.",
    "G03.07": "Unauthorized software installation restriction is covered by tiered-admin and WDAC posture under security.execution-control rather than a single check.",
    "G05.01": "Umbrella Zero Trust principle spans identity, network, host, and governance pillars (methods/security.md) rather than a single dimension row.",
}

# Crosswalk linking all 27 active APRL items to overlapping AVD Review Checklist items (without pooling denominators).
DEDUP_CROSSWALK: list[dict[str, str]] = [
    {
        "aprlRefId": "aprl-desktop-virtualization",
        "aprlId": "013ac34e-7c4b-425f-9e0c-216f0cc06181",
        "checklistId": "E01.11",
        "relationship": "equivalent",
        "note": "Both require creating a validation (canary) host pool.",
    },
    {
        "aprlRefId": "aprl-desktop-virtualization",
        "aprlId": "499769ae-67c9-492e-9ca5-cfd4cece5209",
        "checklistId": "E01.04",
        "relationship": "narrower",
        "note": "APRL specifies per-region scaling plans; E01.04 covers host pool autoscaling requirements broadly.",
    },
    {
        "aprlRefId": "aprl-desktop-virtualization",
        "aprlId": "939cb85c-102a-4e0a-ab82-5c92116d3778",
        "checklistId": "D01.02",
        "relationship": "equivalent",
        "note": "Both require a dedicated Active Directory OU per domain-joined host pool.",
    },
    {
        "aprlRefId": "aprl-desktop-virtualization",
        "aprlId": "979ff8be-5f3a-4d8e-9aa3-407ecdd6d6f7",
        "checklistId": "E01.10",
        "relationship": "equivalent",
        "note": "Both require configuring scheduled agent updates on host pools.",
    },
    {
        "aprlRefId": "aprl-specialized-avd",
        "aprlId": "0025ed2e-41f4-4ada-93c1-12484cef8b0c",
        "checklistId": "A03.02",
        "relationship": "narrower",
        "note": "APRL specifies Azure Backup for FSLogix Azure Files shares; A03.02 covers overall profile/Office backup strategy.",
    },
    {
        "aprlRefId": "aprl-specialized-avd",
        "aprlId": "0714d039-535e-468d-9732-e32b5c094faa",
        "checklistId": "A01.02",
        "relationship": "equivalent",
        "note": "Both require a documented multi-region BCDR plan for host pools.",
    },
    {
        "aprlRefId": "aprl-specialized-avd",
        "aprlId": "0cf72d91-644d-4591-9bb7-84ba3f705a41",
        "checklistId": "E02.01",
        "relationship": "narrower",
        "note": "APRL targets the AVD Insights workbook specifically; E02.01 covers enabling AVD monitoring.",
    },
    {
        "aprlRefId": "aprl-specialized-avd",
        "aprlId": "1c6c97d7-4d03-4f53-985d-fa239f715173",
        "checklistId": "F01.08",
        "relationship": "narrower",
        "note": "APRL specifies bypassing inspecting hub paths for AVD control-plane traffic; F01.08 covers forced tunneling/inspection.",
    },
    {
        "aprlRefId": "aprl-specialized-avd",
        "aprlId": "1f57434f-f884-41f3-b818-129bbe3c5d3b",
        "checklistId": "A02.02",
        "relationship": "narrower",
        "note": "APRL covers Key Vault resiliency (soft delete/purge protection); A02.02 covers infrastructure dependencies.",
    },
    {
        "aprlRefId": "aprl-specialized-avd",
        "aprlId": "204b56b0-9710-4c16-b506-bafb5fb318ed",
        "checklistId": "C01.11",
        "relationship": "broader",
        "note": "APRL covers landing zone scale-unit structuring; C01.11 checks AVD scalability limits.",
    },
    {
        "aprlRefId": "aprl-specialized-avd",
        "aprlId": "2831dab9-6a43-44a1-8aec-90a8e84894bc",
        "checklistId": "E01.09",
        "relationship": "narrower",
        "note": "APRL mandates redeploy-from-image rather than in-place patching; E01.09 covers patching/update strategy.",
    },
    {
        "aprlRefId": "aprl-specialized-avd",
        "aprlId": "37d1091b-e599-4548-a067-a9286be16e45",
        "checklistId": "A01.02",
        "relationship": "narrower",
        "note": "APRL isolates production and DR VNets/NSGs as part of geo DR design (A01.02).",
    },
    {
        "aprlRefId": "aprl-specialized-avd",
        "aprlId": "3835b4b3-0479-4be8-9ffd-34ae29fa33b9",
        "checklistId": "F01.11",
        "relationship": "broader",
        "note": "APRL covers RDP Shortpath for both public and managed networks; F01.11 focuses on managed networks.",
    },
    {
        "aprlRefId": "aprl-specialized-avd",
        "aprlId": "483f5a00-84a0-49f7-903b-ef6f1fc0c389",
        "checklistId": "E02.03",
        "relationship": "broader",
        "note": "APRL covers storage diagnostics and host FSLogix event collection; E02.03 covers profile storage alerting.",
    },
    {
        "aprlRefId": "aprl-specialized-avd",
        "aprlId": "7d9c96a6-1ce5-4cf0-ad1b-638a37f753cb",
        "checklistId": "B02.01",
        "relationship": "broader",
        "note": "Both isolate App Attach package shares from FSLogix profiles; APRL adds DR plan inclusion.",
    },
    {
        "aprlRefId": "aprl-specialized-avd",
        "aprlId": "89b4d8f6-6345-4d66-9012-c3fc2aef94e8",
        "checklistId": "E02.02",
        "relationship": "narrower",
        "note": "APRL separates Log Analytics workspaces between prod and DR; E02.02 covers diagnostic workspace routing.",
    },
    {
        "aprlRefId": "aprl-specialized-avd",
        "aprlId": "99bf5c94-aa68-4bb3-8b7f-45d1c5f09b5d",
        "checklistId": "A02.02",
        "relationship": "narrower",
        "note": "APRL requires redundant DNS servers across availability zones per region; A02.02 covers infrastructure dependencies.",
    },
    {
        "aprlRefId": "aprl-specialized-avd",
        "aprlId": "9b2301af-9cac-4f1a-871a-f17475d01812",
        "checklistId": "H02.02",
        "relationship": "equivalent",
        "note": "Both require enabling SMB Continuous Availability on Azure NetApp Files profile volumes.",
    },
    {
        "aprlRefId": "aprl-specialized-avd",
        "aprlId": "c15b2b73-52a1-4db2-88dd-d592424ff4e4",
        "checklistId": "H04.04",
        "relationship": "equivalent",
        "note": "Both require applying standard FSLogix profile container registry/configuration settings.",
    },
    {
        "aprlRefId": "aprl-specialized-avd",
        "aprlId": "d51e0a70-8b50-4be3-af8a-7c9065e47360",
        "checklistId": "B01.07",
        "relationship": "broader",
        "note": "APRL covers explicit FSLogix agent upgrade management; B01.07 covers golden image FSLogix updates.",
    },
    {
        "aprlRefId": "aprl-specialized-avd",
        "aprlId": "d61f6ee8-de1b-4fd9-9ce3-316cfe11ee05",
        "checklistId": "D01.01",
        "relationship": "equivalent",
        "note": "Both require at least two domain controllers across availability zones in each AVD region.",
    },
    {
        "aprlRefId": "aprl-specialized-avd",
        "aprlId": "db1727d1-5c8e-4a01-a31e-f0d58cfd95b1",
        "checklistId": "F01.02",
        "relationship": "narrower",
        "note": "APRL mandates consistent route tables/Route Server per region; F01.02 covers hub-spoke/VWAN topology.",
    },
    {
        "aprlRefId": "aprl-specialized-avd",
        "aprlId": "e1a34ac6-8761-4020-b537-d60c0be7514e",
        "checklistId": "A02.02",
        "relationship": "narrower",
        "note": "APRL requires cross-region DNS zone replication; A02.02 covers infrastructure dependencies.",
    },
    {
        "aprlRefId": "aprl-specialized-avd",
        "aprlId": "e718ac1a-ebab-4f75-9e4a-1a5ccef20d1f",
        "checklistId": "F01.04",
        "relationship": "narrower",
        "note": "APRL specifies permitting control-plane egress and RDP Shortpath UDP; F01.04 covers outbound traffic controls.",
    },
    {
        "aprlRefId": "aprl-specialized-avd",
        "aprlId": "ed1f0327-0914-49e8-9518-16acb0d6b8d6",
        "checklistId": "H03.03",
        "relationship": "narrower",
        "note": "APRL limits one FSLogix share per storage account; H03.03 prohibits sharing profile storage between pools.",
    },
    {
        "aprlRefId": "aprl-specialized-avd",
        "aprlId": "ef4b3561-c85f-47cf-8cb0-51fae9ddf929",
        "checklistId": "C03.03",
        "relationship": "equivalent",
        "note": "Both require tracking and planning compute, storage, and quota capacity.",
    },
    {
        "aprlRefId": "aprl-specialized-avd",
        "aprlId": "ff916698-7507-4519-b545-c94dd81d73c5",
        "checklistId": "H03.03",
        "relationship": "equivalent",
        "note": "Both require dedicating a separate FSLogix profile file share per host pool.",
    },
]


def _jcs_sha256(obj: Any) -> str:
    raw = interrogate.jcs_dumps(obj).encode("utf-8")
    return "sha256:" + hashlib.sha256(raw).hexdigest()


def _load_yaml(path: Path) -> dict[str, Any]:
    return yaml.safe_load(path.read_text(encoding="utf-8")) or {}


def _citation_index(root: Path) -> tuple[dict[str, list[str]], dict[str, list[str]]]:
    dims_doc = _load_yaml(root / "dimensions.yaml")
    method_doc = json.loads((root / "method.json").read_text(encoding="utf-8"))

    by_dim: dict[str, set[str]] = {}
    for row in dims_doc.get("dimensions") or []:
        did = str(row.get("id") or "")
        for claim in (row.get("baseline") or {}).get("claims") or []:
            by_dim.setdefault(str(claim), set()).add(did)

    by_check: dict[str, set[str]] = {}
    for chk in method_doc.get("checks") or []:
        cid = str(chk.get("id") or "")
        for claim in chk.get("claims") or []:
            by_check.setdefault(str(claim), set()).add(cid)

    return (
        {k: sorted(v) for k, v in by_dim.items()},
        {k: sorted(v) for k, v in by_check.items()},
    )


def build_manifest(root: Path = ROOT) -> dict[str, Any]:
    """Build the canonical H2.2 corpus manifest dict from references/, dimensions.yaml, and method.json."""
    by_dim, by_check = _citation_index(root)
    crosswalk_by_aprl = {(e["aprlRefId"], e["aprlId"]): e for e in DEDUP_CROSSWALK}

    # 1. reviewChecklist (130 items)
    rc_doc = _load_yaml(root / "references" / "review-checklists-avd.yaml")
    rc_claims = sorted(rc_doc.get("claims") or [], key=lambda c: str(c["id"]))
    rc_hash_records: list[dict[str, str]] = []
    rc_items: list[dict[str, Any]] = []
    rc_mapped = 0
    rc_excluded = 0

    for c in rc_claims:
        cid = str(c["id"])
        says = str(c["says"])
        item_sha = _jcs_sha256({"id": cid, "says": says})
        rc_hash_records.append({"id": cid, "says": says, "sha256": item_sha})
        key = f"ref:review-checklists-avd#{cid}"
        dims = by_dim.get(key, [])
        chks = by_check.get(key, [])
        excl = None if (dims or chks) else CHECKLIST_EXCLUSIONS.get(cid)
        if dims or chks:
            rc_mapped += 1
        elif excl:
            rc_excluded += 1
        rc_items.append({
            "id": cid,
            "sha256": item_sha,
            "accountedBy": {
                "dimensions": dims,
                "checks": chks,
                "excludedReason": excl,
            },
        })

    rc_unaccounted = len(rc_items) - rc_mapped - rc_excluded
    rc_corpus_sha = _jcs_sha256(rc_hash_records)

    # 2. aprl (4 active desktop-virtualization + 23 active specialized-avd = 27 active items)
    dv_doc = _load_yaml(root / "references" / "aprl-desktop-virtualization.yaml")
    spec_doc = _load_yaml(root / "references" / "aprl-specialized-avd.yaml")

    dv_active = [c for c in (dv_doc.get("claims") or []) if str(c["id"]) != DISABLED_APRL_DV_ID]
    spec_active = [c for c in (spec_doc.get("claims") or []) if str(c["id"]) != DISABLED_APRL_SPEC_ID]

    aprl_records: list[tuple[str, dict[str, Any]]] = (
        [("aprl-desktop-virtualization", c) for c in dv_active]
        + [("aprl-specialized-avd", c) for c in spec_active]
    )
    aprl_records.sort(key=lambda pair: (pair[0], str(pair[1]["id"])))

    aprl_hash_records: list[dict[str, str]] = []
    aprl_items: list[dict[str, Any]] = []
    aprl_mapped = 0
    aprl_excluded = 0

    for ref_id, c in aprl_records:
        cid = str(c["id"])
        says = str(c["says"])
        item_sha = _jcs_sha256({"refId": ref_id, "id": cid, "says": says})
        aprl_hash_records.append({"refId": ref_id, "id": cid, "says": says, "sha256": item_sha})
        key = f"ref:{ref_id}#{cid}"
        dims = by_dim.get(key, [])
        chks = by_check.get(key, [])
        excl = None
        if dims or chks:
            aprl_mapped += 1
        else:
            cw = crosswalk_by_aprl.get((ref_id, cid))
            if cw:
                rc_key = f"ref:review-checklists-avd#{cw['checklistId']}"
                rc_dims = by_dim.get(rc_key, [])
                rc_chks = by_check.get(rc_key, [])
                if rc_dims or rc_chks:
                    excl = (
                        f"Covered via dedupCrosswalk to review-checklists-avd#{cw['checklistId']} "
                        f"({cw['relationship']}; dimensions={rc_dims}, checks={rc_chks})."
                    )
                else:
                    excl = (
                        f"Manual WARA item paired via dedupCrosswalk with review-checklists-avd#{cw['checklistId']} "
                        f"({cw['relationship']})."
                    )
                aprl_excluded += 1
        aprl_items.append({
            "refId": ref_id,
            "id": cid,
            "sha256": item_sha,
            "accountedBy": {
                "dimensions": dims,
                "checks": chks,
                "excludedReason": excl,
            },
        })

    aprl_unaccounted = len(aprl_items) - aprl_mapped - aprl_excluded
    aprl_corpus_sha = _jcs_sha256(aprl_hash_records)

    crosswalk_sorted = sorted(DEDUP_CROSSWALK, key=lambda e: (e["aprlRefId"], e["aprlId"], e["checklistId"]))

    return {
        "schema": MANIFEST_SCHEMA,
        "policy": POLICY,
        "corpora": {
            "reviewChecklist": {
                "refId": "review-checklists-avd",
                "pin": str(rc_doc.get("pin") or ""),
                "itemCount": len(rc_items),
                "corpusSha256": rc_corpus_sha,
                "items": rc_items,
                "accountedSummary": {
                    "total": len(rc_items),
                    "mapped": rc_mapped,
                    "excludedWithReason": rc_excluded,
                    "unaccounted": rc_unaccounted,
                },
            },
            "aprl": {
                "commit": APRL_COMMIT,
                "scopeNote": "Reliability only",
                "activeOnlyPolicy": (
                    "Excludes upstream recommendationMetadataState == Disabled items "
                    "so later upstream disables cannot shrink the denominator."
                ),
                "sources": {
                    "aprl-desktop-virtualization": {
                        "activeCount": len(dv_active),
                        "excludedDisabled": [
                            {
                                "id": DISABLED_APRL_DV_ID,
                                "reason": (
                                    "Upstream recommendationMetadataState Disabled (Azure Site Recovery); "
                                    "retained in references/aprl-desktop-virtualization.yaml for index continuity only."
                                ),
                            }
                        ],
                    },
                    "aprl-specialized-avd": {
                        "activeCount": len(spec_active),
                        "excludedDisabled": [
                            {
                                "id": DISABLED_APRL_SPEC_ID,
                                "reason": "24th upstream item disabled in APRL recommendations.yaml; excluded from active denominator.",
                            }
                        ],
                    },
                },
                "activeCount": len(aprl_items),
                "corpusSha256": aprl_corpus_sha,
                "items": aprl_items,
                "accountedSummary": {
                    "total": len(aprl_items),
                    "mapped": aprl_mapped,
                    "excludedWithReason": aprl_excluded,
                    "unaccounted": aprl_unaccounted,
                },
            },
        },
        "dedupCrosswalk": crosswalk_sorted,
    }


def verify_manifest(manifest: dict[str, Any], root: Path = ROOT) -> list[str]:
    """Fail-closed semantic and SHA-256 verification of an H2.2 corpus manifest."""
    errors: list[str] = []
    if manifest.get("schema") != MANIFEST_SCHEMA:
        errors.append(f"schema must be {MANIFEST_SCHEMA!r}, got {manifest.get('schema')!r}")
    if manifest.get("policy") != POLICY:
        errors.append(f"policy must be {POLICY!r}, got {manifest.get('policy')!r}")

    corpora = manifest.get("corpora") or {}
    rc = corpora.get("reviewChecklist") or {}
    aprl = corpora.get("aprl") or {}

    if rc.get("itemCount") != 130 or len(rc.get("items") or []) != 130:
        errors.append(f"reviewChecklist must have exactly 130 items, got itemCount={rc.get('itemCount')} len={len(rc.get('items') or [])}")
    rc_sum = rc.get("accountedSummary") or {}
    if rc_sum.get("unaccounted") != 0:
        errors.append(f"reviewChecklist unaccounted must be 0, got {rc_sum.get('unaccounted')!r}")

    rc_ids: set[str] = set()
    for it in rc.get("items") or []:
        cid = it.get("id")
        rc_ids.add(str(cid))
        ab = it.get("accountedBy") or {}
        if not ab.get("dimensions") and not ab.get("checks") and not str(ab.get("excludedReason") or "").strip():
            errors.append(f"reviewChecklist item {cid} is unaccounted (empty dimensions/checks and excludedReason)")

    sources = aprl.get("sources") or {}
    dv_src = sources.get("aprl-desktop-virtualization") or {}
    spec_src = sources.get("aprl-specialized-avd") or {}
    if dv_src.get("activeCount") != 4:
        errors.append(f"aprl-desktop-virtualization activeCount must be 4, got {dv_src.get('activeCount')!r}")
    if spec_src.get("activeCount") != 23:
        errors.append(f"aprl-specialized-avd activeCount must be 23, got {spec_src.get('activeCount')!r}")
    if aprl.get("activeCount") != 27 or len(aprl.get("items") or []) != 27:
        errors.append(f"aprl must have exactly 27 active items, got activeCount={aprl.get('activeCount')} len={len(aprl.get('items') or [])}")

    dv_excl_ids = {e.get("id") for e in (dv_src.get("excludedDisabled") or [])}
    if DISABLED_APRL_DV_ID not in dv_excl_ids:
        errors.append(f"aprl-desktop-virtualization excludedDisabled must include {DISABLED_APRL_DV_ID}")
    spec_excl_ids = {e.get("id") for e in (spec_src.get("excludedDisabled") or [])}
    if DISABLED_APRL_SPEC_ID not in spec_excl_ids:
        errors.append(f"aprl-specialized-avd excludedDisabled must include {DISABLED_APRL_SPEC_ID}")

    aprl_sum = aprl.get("accountedSummary") or {}
    if aprl_sum.get("unaccounted") != 0:
        errors.append(f"aprl unaccounted must be 0, got {aprl_sum.get('unaccounted')!r}")

    aprl_ids: set[tuple[str, str]] = set()
    for it in aprl.get("items") or []:
        rid = str(it.get("refId"))
        cid = str(it.get("id"))
        if cid == DISABLED_APRL_DV_ID or cid == DISABLED_APRL_SPEC_ID:
            errors.append(f"disabled APRL item {cid} must not appear in active aprl.items")
        aprl_ids.add((rid, cid))
        ab = it.get("accountedBy") or {}
        if not ab.get("dimensions") and not ab.get("checks") and not str(ab.get("excludedReason") or "").strip():
            errors.append(f"aprl item {rid}#{cid} is unaccounted")

    # Verify crosswalk references resolve cleanly in both corpora.
    for cw in manifest.get("dedupCrosswalk") or []:
        pair = (str(cw.get("aprlRefId")), str(cw.get("aprlId")))
        if pair not in aprl_ids:
            errors.append(f"dedupCrosswalk references unknown/inactive APRL item {pair}")
        if str(cw.get("checklistId")) not in rc_ids:
            errors.append(f"dedupCrosswalk references unknown checklistId {cw.get('checklistId')!r}")
        if cw.get("relationship") not in {"equivalent", "narrower", "broader"}:
            errors.append(f"dedupCrosswalk invalid relationship {cw.get('relationship')!r}")

    # Recompute canonical manifest from source YAMLs to verify SHA-256 digests and exact parity.
    expected = build_manifest(root)
    if rc.get("corpusSha256") != expected["corpora"]["reviewChecklist"]["corpusSha256"]:
        errors.append("reviewChecklist corpusSha256 mismatch against source references/review-checklists-avd.yaml")
    if aprl.get("corpusSha256") != expected["corpora"]["aprl"]["corpusSha256"]:
        errors.append("aprl corpusSha256 mismatch against source references/aprl-*.yaml")
    if manifest != expected:
        errors.append("manifest differs from deterministic build_manifest(root) output; run scripts/build_h22_manifest.py --write")

    return errors


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    mode = ap.add_mutually_exclusive_group()
    mode.add_argument("--write", action="store_true", help="Write evals/h22-corpus-manifest.json")
    mode.add_argument("--check", action="store_true", help="Verify committed evals/h22-corpus-manifest.json")
    args = ap.parse_args(argv)

    manifest = build_manifest(ROOT)
    rendered = json.dumps(manifest, indent=2, ensure_ascii=True) + "\n"

    if args.write:
        OUT_PATH.parent.mkdir(parents=True, exist_ok=True)
        OUT_PATH.write_bytes(rendered.encode("utf-8"))
        rc = manifest["corpora"]["reviewChecklist"]
        aprl = manifest["corpora"]["aprl"]
        print(
            f"Wrote {OUT_PATH.relative_to(ROOT).as_posix()} "
            f"(reviewChecklist={rc['itemCount']} [{rc['corpusSha256'][:19]}], "
            f"aprl={aprl['activeCount']} [{aprl['corpusSha256'][:19]}], "
            f"crosswalk={len(manifest['dedupCrosswalk'])})"
        )
        return 0

    if not OUT_PATH.is_file():
        print(f"RESULT FAIL {OUT_PATH.relative_to(ROOT).as_posix()} missing; run scripts/build_h22_manifest.py --write")
        return 1
    raw = OUT_PATH.read_bytes()
    if b"\r" in raw:
        print(f"RESULT FAIL {OUT_PATH.relative_to(ROOT).as_posix()} contains CRLF bytes")
        return 1
    actual_text = raw.decode("utf-8")
    actual_doc = json.loads(actual_text)
    errs = verify_manifest(actual_doc, ROOT)
    if actual_text != rendered and "manifest differs" not in " ".join(errs):
        errs.append("formatting drift in h22-corpus-manifest.json; run scripts/build_h22_manifest.py --write")
    if errs:
        for e in errs:
            print(f"ERROR: {e}")
        print(f"RESULT FAIL ({len(errs)} error(s))")
        return 1
    rc = actual_doc["corpora"]["reviewChecklist"]
    aprl = actual_doc["corpora"]["aprl"]
    print(
        f"RESULT PASS (h22-corpus-manifest: reviewChecklist={rc['itemCount']} "
        f"[{rc['accountedSummary']['mapped']} mapped, {rc['accountedSummary']['excludedWithReason']} excluded, 0 unaccounted], "
        f"aprl={aprl['activeCount']} [4 dv + 23 spec, 0 unaccounted], "
        f"crosswalk={len(actual_doc['dedupCrosswalk'])})"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
