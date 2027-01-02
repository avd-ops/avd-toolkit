#!/usr/bin/env python3
"""Offline unit tests for scripts/audit_intake_health.py (ADR 0087 Rule 6).

Verifies fail-closed rejection on missing claims, newly deprecated ref citations, hash
mismatch, and duplicate question binds[], plus clean pass on the live standards/ tree.

Community research project. Use at your own risk. No warranty. Provided as is; not affiliated with the author's employer or Microsoft.
"""
from __future__ import annotations

import hashlib
import json
import sys
import tempfile
from datetime import date
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))
import audit_intake_health

errors: list[str] = []


def expect(cond: bool, msg: str) -> None:
    if not cond:
        errors.append(msg)


# 1. Live standards/ tree passes with zero deprecated pack claims, 32/32 bound fields, 0 unmapped C19 fields, and full persona parity.
live = audit_intake_health.evaluate_intake_health(ROOT, today=date(2027, 1, 1))
expect(live["ok"] is True, f"live intake health should pass, errors={live['errors']}")
expect(live["deprecatedPackClaims"] == [], f"expected zero deprecatedPackClaims, got {live['deprecatedPackClaims']}")
expect(live["grandfatheredResolved"] == [], f"expected empty grandfatheredResolved, got {live['grandfatheredResolved']}")
expect(live["packHashMatchesSidecar"] is True, "live pack hash should match sidecar")
expect(live["personaParity"]["inSync"] is True, f"live persona parity should be inSync, got {live['personaParity']}")
expect(live["personaParity"]["useCasePriorCount"] == live["personaParity"]["useCaseEntriesTotal"], "all use-cases.yaml entries must be in VALID_USE_CASE_PRIORS")
expect(live["constraintFieldBinding"]["totalConstraintFields"] == 32, f"expected 32 constraint fields, got {live['constraintFieldBinding']}")
expect(live["constraintFieldBinding"]["unboundCount"] == 0, f"expected 0 unbound constraint fields, got {live['constraintFieldBinding']}")
expect(live["c19ScopeFieldCoverage"]["boundFieldsNotInC19ScopeMap"] == [], f"expected 0 unmapped C19 scope fields, got {live['c19ScopeFieldCoverage']['boundFieldsNotInC19ScopeMap']}")
expect(live["intakeDimensionCoverage"]["intakeDimensionCount"] > 0, "expected intake dimensions > 0")

# 2. Synthetic tree tests fail-closed invariants.
def _write_synthetic(tdir: Path, *, ref_deprecated=False, extra_claim=None, dup_bind=False, bad_hash=False):
    (tdir / "references").mkdir()
    (tdir / "observations").mkdir()
    (tdir / "gaps").mkdir()
    (tdir / "tools").mkdir()
    (tdir / "references" / "sample-ref.yaml").write_text(
        yaml.safe_dump({
            "id": "sample-ref",
            "deprecated": ref_deprecated,
            "claims": [{"id": "c1", "says": "sample", "kind": "published"}],
        }),
        encoding="utf-8",
    )
    claims = ["ref:sample-ref#c1"]
    if extra_claim:
        claims.append(extra_claim)
    (tdir / "constraints.yaml").write_text(
        yaml.safe_dump({
            "rules": [{"id": "r1", "when": [{"field": "poolType", "op": "eq", "value": "pooled"}], "claims": claims}]
        }),
        encoding="utf-8",
    )
    (tdir / "interrogation-aggregates.yaml").write_text(
        yaml.safe_dump({
            "retailRateSnapshot": {"snapshotId": "s1", "retrievedOn": "2026-12-22", "freshnessDays": 30},
            "rules": [],
        }),
        encoding="utf-8",
    )
    binds = ["poolType", "poolType"] if dup_bind else ["poolType"]
    (tdir / "interrogation-questions.yaml").write_text(
        yaml.safe_dump({"questions": [{"id": "q1", "binds": binds, "claims": claims}]}),
        encoding="utf-8",
    )
    (tdir / "dimensions.yaml").write_text(
        yaml.safe_dump({"dimensions": [{"id": "pool.type", "measure": "intake", "home": {"intake": ["poolType"]}}]}),
        encoding="utf-8",
    )
    (tdir / "use-cases.yaml").write_text(
        yaml.safe_dump({"entries": [{"id": "task-worker", "kind": "persona"}]}),
        encoding="utf-8",
    )
    (tdir / "tools" / "interrogate.py").write_text(
        'VALID_SCOPE_FIELDS = ("poolType",)\nVALID_USE_CASE_PRIORS = {"task-worker": {}}\n',
        encoding="utf-8",
    )
    pack = {
        "packVersion": "1.0.0",
        "localRules": [{"id": "r1", "claims": claims}],
        "aggregateRules": [],
        "questions": [{"id": "q1", "claims": claims}],
        "personas": ["task-worker"],
    }
    raw = json.dumps(pack, sort_keys=True).encode("utf-8")
    (tdir / "interrogation-pack.json").write_bytes(raw)
    sha = "0" * 64 if bad_hash else hashlib.sha256(raw).hexdigest()
    (tdir / "interrogation-pack.sha256").write_text(f"{sha}  interrogation-pack.json\n", encoding="utf-8")


with tempfile.TemporaryDirectory() as tmp:
    d_ok = Path(tmp) / "ok"
    d_ok.mkdir()
    _write_synthetic(d_ok)
    res_ok = audit_intake_health.evaluate_intake_health(d_ok, today=date(2027, 1, 1), grandfathered=frozenset())
    expect(res_ok["ok"] is True, f"synthetic ok failed: {res_ok['errors']}")

    d_dep = Path(tmp) / "dep"
    d_dep.mkdir()
    _write_synthetic(d_dep, ref_deprecated=True)
    res_dep = audit_intake_health.evaluate_intake_health(d_dep, today=date(2027, 1, 1), grandfathered=frozenset())
    expect(res_dep["ok"] is False and any("deprecated" in e for e in res_dep["errors"]), "should reject new deprecated ref")

    d_miss = Path(tmp) / "miss"
    d_miss.mkdir()
    _write_synthetic(d_miss, extra_claim="ref:does-not-exist#nope")
    res_miss = audit_intake_health.evaluate_intake_health(d_miss, today=date(2027, 1, 1), grandfathered=frozenset())
    expect(res_miss["ok"] is False and any("missing claim" in e for e in res_miss["errors"]), "should reject missing claim")

    d_dup = Path(tmp) / "dup"
    d_dup.mkdir()
    _write_synthetic(d_dup, dup_bind=True)
    res_dup = audit_intake_health.evaluate_intake_health(d_dup, today=date(2027, 1, 1), grandfathered=frozenset())
    expect(res_dup["ok"] is False and any("duplicate bind" in e for e in res_dup["errors"]), "should reject duplicate bind")

    d_hash = Path(tmp) / "hash"
    d_hash.mkdir()
    _write_synthetic(d_hash, bad_hash=True)
    res_hash = audit_intake_health.evaluate_intake_health(d_hash, today=date(2027, 1, 1), grandfathered=frozenset())
    expect(res_hash["ok"] is False and any("mismatch" in e for e in res_hash["errors"]), "should reject bad pack hash")

    d_stale = Path(tmp) / "stale"
    d_stale.mkdir()
    _write_synthetic(d_stale)
    res_stale = audit_intake_health.evaluate_intake_health(d_stale, today=date(2027, 3, 1), grandfathered=frozenset())
    expect(res_stale["ok"] is True and res_stale["retailRateSnapshot"]["stale"] is True, "stale rate warns by default")
    res_stale_fail = audit_intake_health.evaluate_intake_health(
        d_stale, today=date(2027, 3, 1), grandfathered=frozenset(), fail_on_stale_rates=True
    )
    expect(res_stale_fail["ok"] is False, "stale rate fails when --fail-on-stale-rates is set")

if errors:
    print("\n".join(errors))
    print(f"RESULT FAIL ({len(errors)} errors)")
    sys.exit(1)
print("RESULT PASS (audit_intake_health.py: live scorecard + fail-closed synthetic tests)")
