# Benchmark (`avd-toolkit/benchmark`) -- Agent Instructions

Component-specific addendum to root [`../AGENTS.md`](../AGENTS.md). Read root `AGENTS.md` and [`CLAUDE.md`](CLAUDE.md) first; where they differ, the more specific rule and the owner's explicit instructions take precedence.

## Family (ADR 0084)

- **avd-ops** (active): Front door website, centralized KB (`docs/knowledge/`), reusable CI workflows (`avd-ops.dev`).
- **avd-inspect** (active): Read-only estate collector, validator, and `/interrogate/`, `/assess/`, `/status/` portals (replaces archived `avd-current-state`).
- **avd-toolkit** (active): Unified toolkit holding `standards/`, `deploy/`, `benchmark/`, `workbench/`, and `portals/` (`avd-assess`, `avd-landing-zone`, `avd-benchmark`, `avd-swarm`, and `avd-remediate` are archived read-only stubs).
- **avd-archive** (archived), **avd-hcl**, **avd-second-brain**, **avd-linecheck**, **avd-aws**, **avd-gcp**, **avd-servicenow** (archived): Archived read-only references. Optional Liquidware tier lives in `nickprignano/lw-automation`.

## Component rules

- `benchmark/` holds the executable Tier 1 benchmark harness (`Invoke-AvdBenchmark.ps1`, `scripts/run-benchmark.sh`, `scripts/AvdBenchmark.psm1`), two-tier sandbox runner (`scripts/runner/`), and fleet guard templates (`infra/guard/`), while its browser portal lives in [`../portals/benchmark/`](../portals/benchmark/index.html).
- Any mode that provisions, starts, or scales cloud resources requires explicit `-SandboxBatchApproval "go batch <id> $<total>"`. Without it, `Invoke-AvdBenchmark.ps1` runs only in `OfflineFixture` or `ExistingHostPool` inspection mode.
- Every emitted `C25` (`avd-benchmark-result/v2`) file is validated and scanned for leaks before writing: closed enums, public VM SKUs, banded sample counts (`1-2`, `3-9`, `10-25`, `26-100`, `100+`), and aggregate percentiles (`p50`, `p90`, `p95`, `p99`) only.
- Foundation contracts and benchmark profiles come from `../standards/` (`PINS.json`); never edit a vendored copy without bumping the pin.
- Releases publish under `benchmark-v*` component tags via `avd-ops/avd-ops` `cut-release.yml` with unsigned GitHub SLSA provenance attestations on explicit owner approval.
- Community research project. Use at your own risk. No warranty. Keep notices intact. American English.
