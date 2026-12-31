@../AGENTS.md
@AGENTS.md

# CLAUDE.md (`avd-toolkit/standards`)

`standards/` holds the AVD family's assessment methodology, pinned source-of-truth citation index, and canonical foundation contracts (consolidated from archived `avd-ops/avd-assess` under ADR 0084). Design background lives in `docs/assess-spec.md`.

## Validate before pushing

Run from `standards/`:

```bash
python3 scripts/build_index.py --check
python3 tests/check_method.py
python3 tests/check_contracts.py
python3 tests/check_dimensions.py
python3 tests/check_baselines.py
python3 tests/check_use_cases.py
python3 tests/check_endpoints.py
python3 tests/check_wording.py
python3 tests/check_security_review.py
python3 tests/check_bundle.py
python3 tests/check_evidence_issue.py
python3 scripts/bundle/build_bundle.py --check
pwsh -c "Invoke-Pester ./tests/AvdAssessBundle.Tests.ps1 -CI"
```

## Rules

- **Zero-Azure methodology & verifier tooling:** Only `tools/` release bundle verifiers and diff utilities ship alongside the declarative maps and schemas.
- **Unsigned SLSA-attested releases only:** Contract bundles publish via `avd-ops/avd-ops` `cut-release.yml` (ADR 0029 / ADR 0074 / ADR 0084) with GitHub SLSA provenance attestations on `standards-v*` tags; never move downstream component pins without owner approval.
- **Pinned sources, zero copied prose:** Store claim IDs and single-line summaries in our own words with immutable pins (`git_commit_id` or 40-char commit SHA).
- **Zero GUIDs or tenant data:** Cite review checklist items by short ID (`A01.01`), never GUIDs, emails, IPs, or private project names.
- **Trademark neutrality (ADR 0036):** Neutral factual technical naming of released third-party products is permitted with zero implied endorsement or SLA; `tests/check_wording.py` enforces `tests/wording.json`.
- **Community research project. Use at your own risk. No warranty.** Keep the MIT `LICENSE` and disclaimer notices intact. American English.
