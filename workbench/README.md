# Workbench (`avd-toolkit/workbench`)

Part of [avd-ops](https://avd-ops.dev/), the open toolkit for Azure Virtual Desktop.

> **Community research project. Use at your own risk. No warranty.**
>
> - Built for research and learning, not affiliated with, endorsed by or supported by my employer or Microsoft.
> - Provided "as is", without warranty of any kind, under the [MIT License](../LICENSE). Contributions and forks are welcome.
> - Test components that pass their [readiness gates](docs/spec.md#9a-build-order-proposed-2026-10-19-after-the-second-red-team) first in a dedicated lab subscription with explicit human spend caps.

An agent-assisted Desktop DevOps operations workbench for Azure Virtual Desktop (`avd`), Windows 365 (`win365`), and Microsoft Intune (`intune`), combining read-only telemetry analysis, `avd-swarm-mcp` (`mcp_server/`), deterministic governance/kill-switch gating, and folded diagnostics (`remediate/`).

**Build order** ([spec §9a](docs/spec.md#9a-build-order-proposed-2026-10-19-after-the-second-red-team)): 1. the S1a spike on its own token and cost cap; 2. the Python gateway and governance gate against synthetic fixtures; 3. the action catalog and `catalog/kql/` allowlist; 4. the read-only Bicep templates and workflows.

Tier 2 Hosted and public CI stay strictly zero-write; under ADR 0086 Phase 1, Tier 1 local loopback executes only the 7 allowlisted zero-spend L2 actions after explicit human confirmation, while `L3`, `runCommand`, and spend-bearing execution plans run only out-of-band in a private environment synced from a release tag ([spec §5b](docs/spec.md#5b-where-the-write-path-runs-private-environment)).

## Consolidation notice (ADR 0084)

Per [ADR 0084](https://github.com/avd-ops/avd-ops/blob/main/docs/knowledge/decisions/0084-consolidate-org-to-three-active-repos-and-archive-vault.md), the former `avd-ops/avd-swarm` and `avd-ops/avd-remediate` repositories were consolidated into `avd-ops/avd-toolkit` under `workbench/` and `workbench/remediate/`. The AVD Workbench browser portal lives at [`../portals/workbench/`](../portals/workbench/index.html) (`https://workbench.avd-ops.app/`). Releases publish under `workbench-v*` component tags with unsigned GitHub SLSA provenance attestations.

## How it connects

| Layer | Repository / Component | Role |
|---|---|---|
| Front door & KB | [avd-ops](https://github.com/avd-ops/avd-ops#readme) | Website (`avd-ops.dev`), centralized KB (`docs/knowledge/`), and reusable CI workflows |
| Read-only discovery | [avd-inspect](https://github.com/avd-ops/avd-inspect#readme) | Produces estate `C11` facts and `C21` assessment reports |
| Standards & contracts | [standards/](../standards/README.md) | Authors `C15` fact register, `C26` bindings, `index.json`, `map.json`, and threat schemas (`contracts/PINS.json`) |
| Landing zone front door | [deploy/](../deploy/README.md) | Receives governed change proposals via contract handoffs |
| Benchmark harness | [benchmark/](../benchmark/README.md) | Consumes host telemetry and `C25` evidence |
| Diagnostics & playbooks | [remediate/](remediate/README.md) | Folded 5-step diagnostics, `C24` probes, and playbook catalog |
| Hosted Workbench UI | [portals/workbench/](../portals/workbench/index.html) | Installable PWA and static operations workbench (`https://workbench.avd-ops.app/`) |

## Entry points

- **AVD Workbench UI**: [`../portals/workbench/index.html`](../portals/workbench/index.html) (packaged by `buddy/build_artifacts.py` and served locally by `buddy/server.py`)
- **MCP Server**: `mcp_server/avd_swarm_mcp/` (read-only + plan-proposal tools only)
- **Governance Gate & Ledger**: `gate/avd_gate/` and `docs/standing-cost-ledger.json`
- **Action & KQL Catalogs**: `catalog/actions/` and `catalog/kql/`
- **Templates & Workflows**: `templates/` (alert paths, DCRs, outside observer, kill switch, RBAC)
- **Lab Spikes**: `spikes/s1a/` and `spikes/bouncer-verify/`

## Checks

Run from `workbench/`:

```powershell
py -3 buddy/vendor_sync.py --verify
py -3 buddy/build_artifacts.py --out $env:TEMP\wb-dist --verify
py -3 scripts/check_workflows.py ../.github/workflows/ci-gate.yml ../.github/workflows/hygiene.yml
py -3 -m unittest discover -s scripts/tests
```

## Contributing

Work on a branch and open a pull request against `avd-ops/avd-toolkit` following the root [CONTRIBUTING.md](../CONTRIBUTING.md) and [AGENTS.md](../AGENTS.md). Never add write-path credentials, unpinned actions, or HCL files.

## License

MIT License. See [LICENSE](../LICENSE).
