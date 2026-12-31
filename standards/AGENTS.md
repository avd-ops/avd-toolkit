# Standards (`avd-toolkit/standards`) -- Agent Instructions

Component-specific addendum to root [`../AGENTS.md`](../AGENTS.md). Read root `AGENTS.md` and [`CLAUDE.md`](CLAUDE.md) first; where they differ, the more specific rule and the owner's explicit instructions take precedence.

## Family (ADR 0084)

- **avd-ops** (active): Front door website, centralized KB (`docs/knowledge/`), reusable CI workflows (`avd-ops.dev`).
- **avd-inspect** (active): Read-only estate collector, validator, and portals (`/interrogate/`, `/assess/`, `/status/`; replaces archived `avd-current-state`).
- **avd-toolkit** (active): Consolidated toolkit holding `standards/`, `deploy/`, `benchmark/`, `workbench/`, and `portals/` (`avd-assess`, `avd-landing-zone`, `avd-benchmark`, `avd-swarm`, and `avd-remediate` are archived read-only stubs).
- **avd-archive** (archived) & **avd-hcl**, **avd-second-brain**, **avd-linecheck**, **avd-aws**, **avd-gcp**, **avd-servicenow** (archived): Read-only historical references. Optional Liquidware tier lives in `nickprignano/lw-automation`.

## Component rules

- **Methodology only, no Azure calls:** Nothing in `standards/` calls Azure or runs live probes.
- **Map, not shadow source:** Link pinned upstream claims (`git_commit_id` / commit SHA) in `dimensions.yaml`, `endpoints.yaml`, and `security-review.yaml` without copying vendor prose.
- **Foundation contracts:** `standards/contracts/` authors `C11`, `C15`, `C17`, `C19`-`C39`, and unnumbered schemas (`deploy-config/v2`, `federalavd-handoff/v1`, `win365-handoff/v1`, `avd-workload-plan/v1`, `avd-pricing-catalog/v1`, `avd-pricing-overrides/v1`, `avd-vm-skus/v1`, `avd-threat-observation/v1`).
- **Notice & releases:** Community research project. Use at your own risk. No warranty. Releases publish unsigned, GitHub SLSA-attested contract bundles under `standards-v*` tags via `avd-ops/avd-ops` `cut-release.yml` only on explicit owner approval.
- **KB & handoffs:** Record operational lessons in `avd-ops/avd-ops` `docs/knowledge/` and link `KB: <link>` or `No KB entry: <reason>` in PR bodies.
