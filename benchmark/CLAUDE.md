@../AGENTS.md
@AGENTS.md

# CLAUDE.md (`avd-toolkit/benchmark`)

`benchmark/` (consolidated from archived `avd-ops/avd-benchmark` under ADR 0084) runs the Tier 1 synthetic and control-plane benchmark harness (`Invoke-AvdBenchmark.ps1`, `scripts/run-benchmark.sh`, `scripts/AvdBenchmark.psm1`), sandbox runner (`scripts/runner/`), and guard templates (`infra/guard/`). The interactive Benchmark Explorer & Runner Portal lives in `../portals/benchmark/`. Benchmark profile definitions and the public corpus come from `../standards/` and are pinned in `PINS.json`.

## Validate before pushing

Run from `benchmark/`:

```bash
python3 -m unittest discover -s tests
node --test "tests/*.test.mjs"
pwsh -NoProfile -Command "Import-Module Pester -MinimumVersion 5.5.0 -MaximumVersion 5.99.99; Invoke-Pester -Path ./tests -CI"
```

## Rules

- Every portal page in `../portals/benchmark/` keeps the `Community research project. Use at your own risk. No warranty.` notice before its first `<h2>`, uses the vendored `avd-ops` design system (`../portals/assets/`), has no inline styles (`style=`), names no partner product or HCL tooling, and ends with the credit line.
- Every standalone shell block uses `https://github.com/avd-ops/avd-toolkit.git` and `Set-Location ~/avd-toolkit/benchmark; git checkout -q main; git pull -q --ff-only`.
- Every `*.ps1`, `*.psm1`, and `../portals/benchmark/*` file stays strictly ASCII (U+0000-U+007F).
- Do not modify pinned `contracts/benchmark-result.schema.json` or `PINS.json` except when bumping to a tagged `standards-v*` release.
- Never provision or start cloud resources without `-SandboxBatchApproval "go batch <id> $<total>"`.
- Every `C25` (`avd-benchmark-result/v2`) output must pass `Test-AvdBenchmarkResult` (closed enums, banded sample sizes, aggregate percentiles with `n` and `quantileMethod`, provenance metadata on `sandbox`/`lab`, zero GUIDs/emails/IPs/domains).
