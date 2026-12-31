# Benchmark (`avd-toolkit/benchmark`)

Part of [avd-ops](https://avd-ops.dev/), the open toolkit for Azure Virtual Desktop.

Active Tier 1 synthetic and control-plane benchmark harness (`Invoke-AvdBenchmark.ps1`, `scripts/run-benchmark.sh`), two-tier sandbox runner (`scripts/runner/`), `Azure/FederalAVD` offline guest kit, and interactive **Benchmark Explorer & Runner Portal** (`../portals/benchmark/`, hosted at `https://avd-ops.app/benchmark/`).

> **Community research project. Use at your own risk. No warranty.**
>
> - Built for research and learning, not affiliated with, endorsed by or supported by my employer or Microsoft.
> - Provided "as is", without warranty of any kind, under the [MIT License](LICENSE). Contributions and forks are welcome and encouraged.
> - Do not run active synthetic load profiles on production session hosts. Any mode that provisions, starts, or scales cloud resources requires `-SandboxBatchApproval "go batch <id> $<total>"`.

## Consolidation notice (ADR 0084)

Per [ADR 0084](https://github.com/avd-ops/avd-ops/blob/main/docs/knowledge/decisions/0084-consolidate-org-to-three-active-repos-and-archive-vault.md), the former `avd-ops/avd-benchmark` repository was consolidated into `avd-ops/avd-toolkit` under `benchmark/` with its browser portal consolidated into [`../portals/benchmark/`](../portals/benchmark/index.html). Releases publish under `benchmark-v*` component tags with unsigned GitHub SLSA provenance attestations.

## How it connects

| Layer | Repository / Component | Role |
|---|---|---|
| Front door & KB | [avd-ops](https://github.com/avd-ops/avd-ops#readme) | Overview, centralized KB (`docs/knowledge/`), and reusable CI workflows |
| Read-only discovery | [avd-inspect](https://github.com/avd-ops/avd-inspect#readme) | Passive Tier 2 observational telemetry and estate validation |
| Standards & corpus | [standards/](../standards/README.md) | Defines Tier 1 profiles, experience gates, and the public `C25` baseline corpus (`PINS.json`) |
| Landing zone front door | [deploy/](../deploy/README.md) | Supplies deployment topology and contracts (`C37`, `deploy-config/v2`, `federalavd-handoff/v1`) |
| Operations workbench | [workbench/](../workbench/README.md) | Consumes benchmark telemetry and hosts `Export-AvdHostTelemetry.ps1` workflows |
| Benchmark portal | [portals/benchmark/](../portals/benchmark/index.html) | Consolidated static Benchmark Explorer & Runner UI (`https://avd-ops.app/benchmark/`) |

## Tier 1 Benchmark Profiles

`benchmark/` implements the five declarative Tier 1 benchmark profiles pinned from `standards/`:

1. `session-host-smoke` — Fast single-host provisioning, Entra join, and session host registration timing.
2. `login-sign-in-burst` — Synthetic multi-session concurrent sign-in, FSLogix attach, and desktop readiness timing.
3. `protocol-shortpath-rtt` — UDP Shortpath negotiation, RTT, and packet-loss probe against target session hosts.
4. `knowledge-worker-multiapp` — Deterministic Windows User Digital Twin UI/office-style workload under synthetic concurrency.
5. `gpu-remoting-ux` — GPU-accelerated frame timing and encode-latency check on NV-series session hosts.

## Usage (`Invoke-AvdBenchmark.ps1` & `scripts/run-benchmark.sh`)

### PowerShell 7

```powershell
if (-not (Test-Path ~/avd-toolkit)) { git clone https://github.com/avd-ops/avd-toolkit.git ~/avd-toolkit }
Set-Location ~/avd-toolkit/benchmark; git checkout -q main; git pull -q --ff-only
./Invoke-AvdBenchmark.ps1 -Profile session-host-smoke -Mode OfflineFixture
```

### Bash

```bash
[ -d ~/avd-toolkit ] || git clone https://github.com/avd-ops/avd-toolkit.git ~/avd-toolkit
cd ~/avd-toolkit/benchmark && git checkout -q main && git pull -q --ff-only
./scripts/run-benchmark.sh --profile session-host-smoke --mode OfflineFixture
```

## Phase 5 Exploratory Waiver: Windows 365 ExternalAttach (2026-12-28)

- **Date & Scope:** `2026-12-28` -- non-inferential, exploratory single-seat Windows 365 Cloud PC scope (`scenario.arm: "single"`, `inferenceClass: "observational-only"`, `costNormalizationStatus: "unavailable-byo"`).
- **Written Capability & Attachment Contract:** Conforms to `contracts/target-adapter.schema.json` (`avd-target-adapter/v1`, `platform: "windows365"`, `mode: "ExternalAttach"`, `targetSource: "byo-external-attach"`, `executionTransport: "rdp-session-harness" | "manual-ingest"`) and `contracts/benchmark-run-v2.schema.json` (`euc-benchmark-run/v2`).
- **Degraded Non-`SYSTEM` Measurement Boundary:** `capabilities.systemPrivilegeStaging: false`, `capabilities.hostTenancyVisibility: false`, `degradedNonSystemSupported: true`, and `operations.stageAndVerifyGuest: false`. `SandboxBatch`, `azure-run-command`, `arc-run-command`, and `log-analytics-only` are rejected; Windows 365 runs use locked off-SUT `net48` fixtures only (never live SaaS browser/Teams launch inside Job Object workloads).
- **Explicit `C25` Exclusion:** Windows 365 `ExternalAttach` bundles must never be exported or promoted into the `C25` (`avd-benchmark-result/v2`) public corpus (`Export-AvdV2Corpus`, `Test-AvdBenchmarkResult`, and `Invoke-AvdBenchmarkProfile` fail closed).

## Contract C25 (`avd-benchmark-result/v2`) and Redaction Guard

Every emitted `C25` result passes `Test-AvdBenchmarkResult`: closed enums, public VM SKUs only, banded sample sizes (`1-2`, `3-9`, `10-25`, `26-100`, `100+`), aggregate percentiles (`p50`, `p90`, `p95`, `p99`) with `n` and `quantileMethod`, provenance metadata on `sandbox`/`lab` runs, and zero GUIDs, emails, IP addresses, or tenant domains.

## Interactive Benchmark Explorer & Runner Portal (`portals/benchmark/`)

The consolidated portal lives at [`../portals/benchmark/`](../portals/benchmark/index.html) and is served at `https://avd-ops.app/benchmark/`. It lets operators compare public `C25` results side-by-side, generate standalone PowerShell 7 and Bash commands, and validate `C25` JSON offline in the browser.

## Checks

Run from `benchmark/`:

```powershell
py -3 -m unittest discover -s tests
node --test "tests/*.test.mjs"
pwsh -NoProfile -Command "Import-Module Pester -MinimumVersion 5.5.0 -MaximumVersion 5.99.99; Invoke-Pester -Path ./tests -CI"
```

## Contributing

Work on a branch and open a pull request against `avd-ops/avd-toolkit` following the root [CONTRIBUTING.md](../CONTRIBUTING.md) and [AGENTS.md](../AGENTS.md). All `*.ps1`, `*.psm1`, and `portals/benchmark/*` files must stay strictly ASCII.

## License

MIT License. See [LICENSE](LICENSE).
