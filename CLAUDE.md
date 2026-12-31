# CLAUDE.md

Read [AGENTS.md](AGENTS.md) first for the family rules, lifecycle map (ADR 0084), and component boundaries. This file captures the canonical verification commands and invariants for `avd-toolkit`.

## Verification commands

Run component checks from the repository root (`C:\antigravity\avd-toolkit` or repo root on Linux/macOS):

- **Portals (`portals/`):**
  `node --test "portals/tests/*.test.mjs"`
- **Standards (`standards/`):**
  `cd standards && python3 scripts/check_all.py && python3 scripts/bundle/build_bundle.py --check`
- **Deploy (`deploy/`):**
  `cd deploy && python3 scripts/ci/check_skill_safety.py && python3 scripts/ci/check_deploy_contracts.py && python3 scripts/ci/check_secure_defaults_gate.py && node --test "build/tests/portal/*.test.mjs" "build/tests/workflows/*.test.mjs" && python3 -m unittest discover -s build/tests/ci`
- **Benchmark (`benchmark/`):**
  `cd benchmark && python3 -m unittest discover -s tests && node --test "tests/*.test.mjs"`
- **Workbench (`workbench/` & `workbench/remediate/`):**
  `cd workbench && python3 buddy/vendor_sync.py --verify && python3 buddy/build_artifacts.py --out /tmp/wb-dist --verify && python3 -m unittest discover -s scripts/tests`
  `cd workbench/remediate && node --test "tests/*.test.mjs"`
- **Workflows:**
  `python3 workbench/scripts/check_workflows.py --public .github/workflows/*.yml workbench/templates/workflows/*.yml`

On Windows PowerShell 5.1, use `;` instead of `&&`, `py -3` instead of `python3`, `$env:TEMP\wb-dist` instead of `/tmp/wb-dist`, and `Import-Module Pester -MinimumVersion 5.5.0 -MaximumVersion 5.99.99` when running Pester suites.

## Standing invariants

- **Branch & PR only:** Never push to, force-push, or merge into `main`. Never push git tags manually.
- **No HCL (`no-HCL`):** Never add `*.tf`, `*.tfvars`, `*.tf.json`, `*.hcl`, or `*.pkr.json` files anywhere in this repository.
- **Single consolidated portal surface (`portals/`):** All browser UIs live under `portals/{workbench,benchmark,deploy,remediate}/` sharing `portals/assets/` (`avd-ops` design system `ds-v3.1.3`). Never re-introduce legacy mirror directories (`workbench/buddy/app/`, `benchmark/site/`, `deploy/site/`, `workbench/remediate/site/`).
- **Notice profile (`profiles.labOnly`):** All `README.md` and `portals/*/index.html` surfaces must carry `"Community research project. Use at your own risk. No warranty."` and zero retired or `readonly`-only phrases.
- **Unsigned SLSA-attested releases (ADR 0074 / ADR 0084):** Never describe release artifacts as Authenticode-signed or `signed`; `standards/`, `deploy/`, and `benchmark/` ship unsigned with GitHub Actions SLSA build provenance attestations and `.sha256` checksums, while `workbench/` ships unsigned with `.sha256` checksums and CycloneDX SBOM (zero `id-token: write` per W1).
- **KB updates (`avd-ops`):** Operational lessons and decisions belong in [`avd-ops/docs/knowledge/`](https://github.com/avd-ops/avd-ops/tree/main/docs/knowledge); otherwise include a `No KB entry: <reason>` line in the PR body.
