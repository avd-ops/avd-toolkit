#!/usr/bin/env python3
"""Read-only mechanical health scorecard for the deterministic AVD Design Intake pack (ADR 0087 Rule 6).

Enforces fail-closed invariants on `interrogation-pack.json` and its source YAMLs:
  1. Every `claims[]` entry on constraints, aggregates, and questions resolves in references/observations/gaps.
  2. Zero NEW deprecated `ref:` citations in `interrogation-pack.json` (only the grandfathered Phase 1
     CAF reference on `q-pool-type` is permitted until Phase 2 Fix 5 replaces retired CAF citations).
  3. `interrogation-pack.json` matches `interrogation-pack.sha256` byte-for-byte.
  4. Every question declares non-empty, unique `binds[]` fields.

Emits structured JSON and/or concise Markdown reporting:
  - Bound vs. unbound `constraints.yaml` fields
  - `dimensions.yaml` intake dimension coverage
  - `C19 avd-intake/v2` scope-field mapping coverage in `tools/interrogate.py`
  - `use-cases.yaml` persona parity vs. `interrogation-pack.json`
  - `retailRateSnapshot` freshness status (warning only unless `--fail-on-stale-rates`)

Community research project. Use at your own risk. No warranty. Provided as is; not affiliated with the author's employer or Microsoft.
"""
from __future__ import annotations

import argparse
import ast
import hashlib
import json
import sys
from datetime import UTC, date, datetime
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parent.parent

# Phase 2 Fix 5 removed the final grandfathered CAF claim; zero deprecated pack claims allowed.
GRANDFATHERED_DEPRECATED_CLAIMS = frozenset()

# Core C19 fields explicitly handled outside VALID_SCOPE_FIELDS in build_intake_from_bundle().
CORE_C19_NON_SCOPE_FIELDS = frozenset({
    "cloud",
    "identityLane",
    "hostAgent",
})

# Genuine solver-internal evaluation predicates that do not represent standalone C19 target-design
# properties (represented in C19 via isolationClass='cleanroom', controlSubstitutes/waivers, or C11 telemetry).
INTERNAL_SOLVER_NON_C19_FIELDS = frozenset({
    "cloudOnlyServiceEnabled",
    "sharesBoundaryWithStandard",
    "sentinelGrantMisuseDetected",
})


def _load_yaml(path: Path) -> dict:
    return yaml.safe_load(path.read_text(encoding="utf-8")) or {}


def _load_known_and_deprecated_claims(root: Path) -> tuple[set[str], set[str]]:
    known: set[str] = set()
    deprecated: set[str] = set()
    for p in sorted((root / "references").glob("*.yaml")):
        doc = _load_yaml(p)
        rid = str(doc.get("id") or p.stem)
        is_dep = bool(doc.get("deprecated"))
        known.add(f"ref:{rid}")
        if is_dep:
            deprecated.add(f"ref:{rid}")
        for c in doc.get("claims") or []:
            if not isinstance(c, dict) or not c.get("id"):
                continue
            cid = f"ref:{rid}#{c['id']}"
            known.add(cid)
            if is_dep or c.get("deprecated"):
                deprecated.add(cid)
    for p in sorted((root / "observations").glob("*.yaml")):
        doc = _load_yaml(p)
        oid = str(doc.get("id") or p.stem)
        known.add(f"obs:{oid}")
        if doc.get("deprecated"):
            deprecated.add(f"obs:{oid}")
    for p in sorted((root / "gaps").glob("*.md")):
        if p.stem == "README":
            continue
        known.add(f"gap:{p.stem}")
    return known, deprecated


def _extract_constraint_fields(constraints_doc: dict) -> set[str]:
    fields: set[str] = set()
    for rule in constraints_doc.get("rules") or []:
        if not isinstance(rule, dict):
            continue
        for cond in rule.get("when") or []:
            if isinstance(cond, dict) and cond.get("field"):
                fields.add(str(cond["field"]))
        # Also catch aggregate/simple `field` keys if present.
        if rule.get("field"):
            fields.add(str(rule["field"]))
    return fields


def _extract_valid_scope_fields(interrogate_py: Path) -> set[str]:
    if not interrogate_py.is_file():
        return set()
    tree = ast.parse(interrogate_py.read_text(encoding="utf-8"))
    for node in tree.body:
        if isinstance(node, ast.Assign):
            for tgt in node.targets:
                if isinstance(tgt, ast.Name) and tgt.id == "VALID_SCOPE_FIELDS":
                    val = ast.literal_eval(node.value)
                    return {str(x) for x in val}
        elif isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name) and node.target.id == "VALID_SCOPE_FIELDS" and node.value is not None:
            val = ast.literal_eval(node.value)
            return {str(x) for x in val}
    return set()


def _extract_valid_use_case_priors(interrogate_py: Path) -> set[str]:
    if not interrogate_py.is_file():
        return set()
    tree = ast.parse(interrogate_py.read_text(encoding="utf-8"))
    for node in tree.body:
        if isinstance(node, ast.Assign):
            for tgt in node.targets:
                if isinstance(tgt, ast.Name) and tgt.id == "VALID_USE_CASE_PRIORS":
                    val = ast.literal_eval(node.value)
                    return {str(k) for k in val}
        elif isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name) and node.target.id == "VALID_USE_CASE_PRIORS" and node.value is not None:
            val = ast.literal_eval(node.value)
            return {str(k) for k in val}
    return set()


def _check_pack_hash(root: Path) -> tuple[bool, str, str, dict]:
    pack_path = root / "interrogation-pack.json"
    sha_path = root / "interrogation-pack.sha256"
    if not pack_path.is_file() or not sha_path.is_file():
        return False, "", "", {}
    raw = pack_path.read_bytes().replace(b"\r\n", b"\n")
    actual = hashlib.sha256(raw).hexdigest()
    expected = sha_path.read_text(encoding="utf-8").strip().split()[0].lower()
    pack_doc = json.loads(raw.decode("utf-8"))
    return (actual == expected), actual, expected, pack_doc


def evaluate_intake_health(
    root: Path = ROOT,
    *,
    today: date | None = None,
    grandfathered: frozenset[tuple[str, str, str]] = GRANDFATHERED_DEPRECATED_CLAIMS,
    fail_on_stale_rates: bool = False,
) -> dict:
    """Audit interrogation-pack.json and its source YAMLs; returns structured scorecard dict."""
    as_of = today or datetime.now(UTC).date()
    errors: list[str] = []
    warnings: list[str] = []

    known_claims, deprecated_claims = _load_known_and_deprecated_claims(root)
    cons_doc = _load_yaml(root / "constraints.yaml")
    agg_doc = _load_yaml(root / "interrogation-aggregates.yaml")
    qs_doc = _load_yaml(root / "interrogation-questions.yaml")
    dims_doc = _load_yaml(root / "dimensions.yaml")
    uc_doc = _load_yaml(root / "use-cases.yaml")

    hash_ok, actual_sha, expected_sha, pack_doc = _check_pack_hash(root)
    if not hash_ok:
        errors.append(
            f"interrogation-pack.sha256 mismatch (actual={actual_sha or 'missing'}, expected={expected_sha or 'missing'})"
        )

    # 1. Verify every claims[] entry in source YAMLs resolves.
    missing_claims: list[dict] = []
    for bucket, doc, key in (
        ("localRules", cons_doc, "rules"),
        ("aggregateRules", agg_doc, "rules"),
        ("questions", qs_doc, "questions"),
    ):
        for item in doc.get(key) or []:
            if not isinstance(item, dict):
                continue
            iid = str(item.get("id") or "?")
            for cid in item.get("claims") or []:
                cstr = str(cid)
                if cstr not in known_claims:
                    missing_claims.append({"bucket": bucket, "id": iid, "claim": cstr})
                    errors.append(f"missing claim in {bucket}:{iid}: {cstr}")

    # 2. Verify zero NEW deprecated ref citations inside compiled interrogation-pack.json.
    deprecated_hits: list[dict] = []
    grandfathered_hits: list[tuple[str, str, str]] = []
    for bucket in ("localRules", "aggregateRules", "questions"):
        for item in pack_doc.get(bucket) or []:
            if not isinstance(item, dict):
                continue
            iid = str(item.get("id") or "?")
            for cid in item.get("claims") or []:
                cstr = str(cid)
                base_ref = cstr.split("#", 1)[0]
                if cstr in deprecated_claims or base_ref in deprecated_claims:
                    triple = (bucket, iid, cstr)
                    is_gf = triple in grandfathered
                    deprecated_hits.append({"bucket": bucket, "id": iid, "claim": cstr, "grandfathered": is_gf})
                    if is_gf:
                        grandfathered_hits.append(triple)
                    else:
                        errors.append(f"new deprecated ref citation in interrogation-pack.json ({bucket}:{iid}): {cstr}")

    resolved_grandfathered = sorted(grandfathered - set(grandfathered_hits))
    if resolved_grandfathered:
        warnings.append(
            f"{len(resolved_grandfathered)} grandfathered deprecated claim(s) resolved; remove from allowlist."
        )

    # 3. Bound vs. unbound constraint fields + unique binds[] per question.
    bound_fields: set[str] = set()
    for q in qs_doc.get("questions") or []:
        if not isinstance(q, dict):
            continue
        qid = str(q.get("id") or "?")
        binds = q.get("binds")
        if not isinstance(binds, list) or not binds:
            errors.append(f"question {qid} has empty binds[]")
            continue
        seen_q: set[str] = set()
        for b in binds:
            bstr = str(b).strip()
            if not bstr:
                errors.append(f"question {qid} has blank binds[] entry")
            elif bstr in seen_q:
                errors.append(f"question {qid} has duplicate bind target {bstr}")
            seen_q.add(bstr)
            bound_fields.add(bstr)

    constraint_fields = _extract_constraint_fields(cons_doc)
    bound_constraint_fields = sorted(constraint_fields & bound_fields)
    unbound_constraint_fields = sorted(constraint_fields - bound_fields)

    # 4. dimensions.yaml intake coverage.
    intake_dims = [
        str(d["id"])
        for d in (dims_doc.get("dimensions") or [])
        if isinstance(d, dict) and (d.get("measure") == "intake" or bool((d.get("home") or {}).get("intake")))
    ]
    intake_tokens = sorted({
        str(tok)
        for d in (dims_doc.get("dimensions") or [])
        if isinstance(d, dict)
        for tok in ((d.get("home") or {}).get("intake") or [])
        if isinstance(tok, str)
    })

    # 5. C19 avd-intake/v2 scope-field mapping coverage.
    scope_fields = _extract_valid_scope_fields(root / "tools" / "interrogate.py")
    mapped_c19_fields = scope_fields | CORE_C19_NON_SCOPE_FIELDS | INTERNAL_SOLVER_NON_C19_FIELDS
    unmapped_bound_fields = sorted(bound_fields - mapped_c19_fields)

    # 6. Persona & overlay parity between use-cases.yaml, interrogation-pack.json, and VALID_USE_CASE_PRIORS.
    uc_entries = [e for e in (uc_doc.get("entries") or []) if isinstance(e, dict)]
    uc_personas = sorted(str(e.get("id")) for e in uc_entries if e.get("kind") == "persona")
    uc_all_ids = sorted(str(e.get("id")) for e in uc_entries if e.get("id"))
    pack_personas = sorted(
        str(p.get("id") if isinstance(p, dict) else p)
        for p in (pack_doc.get("personas") or [])
    )
    prior_ids = sorted(_extract_valid_use_case_priors(root / "tools" / "interrogate.py"))

    # 7. retailRateSnapshot freshness.
    rate_snap = agg_doc.get("retailRateSnapshot") or {}
    retrieved_on = str(rate_snap.get("retrievedOn") or "")
    freshness_days = int(rate_snap.get("freshnessDays") or 30)
    age_days: int | None = None
    rate_stale = False
    if retrieved_on:
        try:
            age_days = (as_of - date.fromisoformat(retrieved_on)).days
            rate_stale = age_days > freshness_days
        except ValueError:
            warnings.append(f"invalid retailRateSnapshot.retrievedOn: {retrieved_on!r}")
    if rate_stale:
        msg = f"retailRateSnapshot is stale ({age_days}d old > {freshness_days}d freshnessDays; retrievedOn={retrieved_on})"
        if fail_on_stale_rates:
            errors.append(msg)
        else:
            warnings.append(msg)

    return {
        "schema": "avd-intake-health/v1",
        "ok": not errors,
        "packVersion": pack_doc.get("packVersion"),
        "packSha256": actual_sha,
        "packHashMatchesSidecar": hash_ok,
        "missingClaims": missing_claims,
        "deprecatedPackClaims": deprecated_hits,
        "grandfatheredResolved": [list(t) for t in resolved_grandfathered],
        "constraintFieldBinding": {
            "totalConstraintFields": len(constraint_fields),
            "boundCount": len(bound_constraint_fields),
            "unboundCount": len(unbound_constraint_fields),
            "unboundFields": unbound_constraint_fields,
        },
        "intakeDimensionCoverage": {
            "intakeDimensionCount": len(intake_dims),
            "questionCount": len(qs_doc.get("questions") or []),
            "boundQuestionFieldCount": len(bound_fields),
            "distinctHomeIntakeTokenCount": len(intake_tokens),
        },
        "c19ScopeFieldCoverage": {
            "validScopeFields": sorted(scope_fields),
            "coreNonScopeFields": sorted(CORE_C19_NON_SCOPE_FIELDS),
            "internalSolverNonC19Fields": sorted(INTERNAL_SOLVER_NON_C19_FIELDS),
            "boundFieldsNotInC19ScopeMap": unmapped_bound_fields,
        },
        "personaParity": {
            "useCaseEntriesTotal": len(uc_entries),
            "useCasePersonaCount": len(uc_personas),
            "packPersonaCount": len(pack_personas),
            "useCasePriorCount": len(prior_ids),
            "missingUseCasePriors": sorted(set(uc_all_ids) - set(prior_ids)),
            "inSync": (uc_personas == pack_personas) and (uc_all_ids == prior_ids),
        },
        "retailRateSnapshot": {
            "snapshotId": rate_snap.get("snapshotId"),
            "retrievedOn": retrieved_on,
            "freshnessDays": freshness_days,
            "ageDays": age_days,
            "stale": rate_stale,
        },
        "warnings": warnings,
        "errors": errors,
    }


def render_markdown(report: dict) -> str:
    cfb = report["constraintFieldBinding"]
    idc = report["intakeDimensionCoverage"]
    c19 = report["c19ScopeFieldCoverage"]
    pp = report["personaParity"]
    rs = report["retailRateSnapshot"]
    dep = report["deprecatedPackClaims"]
    lines = [
        "## Deterministic intake health scorecard (report-only metrics + fail-closed claim gates)",
        "",
        f"- Pack: `v{report.get('packVersion') or '?'}` (`{str(report.get('packSha256') or '')[:12]}`)",
        f"- Constraint fields bound by questions: **{cfb['boundCount']}/{cfb['totalConstraintFields']}** ({cfb['unboundCount']} unbound)",
        f"- Intake dimensions in `dimensions.yaml`: **{idc['intakeDimensionCount']}** ({idc['questionCount']} questions, {idc['boundQuestionFieldCount']} bound fields)",
        f"- Bound fields not mapped in `C19` `VALID_SCOPE_FIELDS`: **{len(c19['boundFieldsNotInC19ScopeMap'])}**",
        f"- Persona parity (`use-cases.yaml` vs pack): **{pp['packPersonaCount']}/{pp['useCasePersonaCount']}** (of {pp['useCaseEntriesTotal']} entries; inSync=`{pp['inSync']}`)",
        f"- Deprecated `ref:` citations in pack: **{len(dep)}**",
        f"- Retail rate snapshot: `{rs.get('snapshotId') or '?'}` (retrieved `{rs.get('retrievedOn') or '?'}`, age `{rs.get('ageDays')}`d / max `{rs.get('freshnessDays')}`d, stale=`{rs.get('stale')}`)",
    ]
    if cfb["unboundFields"]:
        lines.append(f"- Unbound constraint fields: {', '.join(f'`{f}`' for f in cfb['unboundFields'])}")
    if dep:
        items = ", ".join(
            f"`{d['id']}` -> `{d['claim']}`{' (grandfathered)' if d.get('grandfathered') else ''}"
            for d in dep
        )
        lines.append(f"- Deprecated pack claims: {items}")
    for w in report.get("warnings") or []:
        lines.append(f"- Warning: {w}")
    for e in report.get("errors") or []:
        lines.append(f"- Error: {e}")
    return "\n".join(lines) + "\n"


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--json", help="Write JSON scorecard to FILE")
    ap.add_argument("--write-report", help="Write Markdown report to FILE")
    ap.add_argument("--fail-on-stale-rates", action="store_true")
    args = ap.parse_args(argv)

    report = evaluate_intake_health(ROOT, fail_on_stale_rates=args.fail_on_stale_rates)
    md = render_markdown(report)
    if args.json:
        p = Path(args.json)
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(json.dumps(report, indent=2, ensure_ascii=True) + "\n", encoding="utf-8")
    if args.write_report:
        p = Path(args.write_report)
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(md, encoding="utf-8", newline="\n")

    cfb = report["constraintFieldBinding"]
    if not report["ok"]:
        for err in report["errors"]:
            print(f"ERROR: {err}", file=sys.stderr)
        print(f"RESULT FAIL ({len(report['errors'])} intake health errors)")
        return 1
    print(
        f"RESULT PASS (intake health: {cfb['boundCount']}/{cfb['totalConstraintFields']} constraint fields bound, "
        f"{len(report['deprecatedPackClaims'])} grandfathered deprecated claim(s), "
        f"{len(report['warnings'])} warning(s))"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
