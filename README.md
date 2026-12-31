# avd-toolkit

Part of [avd-ops](https://avd-ops.dev/), the open toolkit for Azure Virtual Desktop.

> **Community research project. Use at your own risk. No warranty.**
>
> Built on my own time for research and learning. Not affiliated with, endorsed by or supported by my employer or Microsoft.
>
> Don't run any of it in production or against tenants that matter. Test in a dedicated lab subscription and tenant first.
>
> Provided "as is", without warranty of any kind, under the [MIT License](LICENSE). You use it at your own risk and own the Azure charges it incurs.
>
> Contributions and forks are welcome and encouraged.

## Repository Layout (ADR 0084)

| Directory | Former Repository | Purpose |
|---|---|---|
| `standards/` | `avd-ops/avd-assess` | Assessment method, JSON schemas, citation graph, sizing/cost catalogs, and threat register (zero Azure calls) |
| `deploy/` | `avd-ops/avd-landing-zone` | AI-assisted AVD and Windows 365 landing-zone orchestration front door and `planes/` overlays (ADR 0078) |
| `benchmark/` | `avd-ops/avd-benchmark` | Dual-ended benchmark harness (`net48` RPA worker, DriverCapture, FixtureApp) and two-tier sandbox runner (`scripts/runner/`, `infra/guard/`) |
| `workbench/` | `avd-ops/avd-swarm` | AVD Workbench Zone B app, MCP server, policy gate, remediation engine, and ACA runner |
| `portals/` | Consolidated UIs | Static browser portals (`benchmark/`, `workbench/`, `deploy/`, `remediate/`) served via `avd-ops.app` / `workbench.avd-ops.app` (direct `*.github.io` hosting refuses boot) |

Read-only estate collection lives separately in [`avd-ops/avd-inspect`](https://github.com/avd-ops/avd-inspect) to preserve a physical repository-level trust boundary.

## How it connects

| Direction | Repo / Layer | Relationship |
|---|---|---|
| Front door | [avd-ops](https://github.com/avd-ops/avd-ops#readme) | Website, centralized knowledge base (`docs/knowledge/`), reusable CI workflows, and [avd-toolkit docs](https://avd-ops.dev/docs/repos/avd-toolkit.html) |
| Upstream sensor | [avd-inspect](https://github.com/avd-ops/avd-inspect#readme) | Standalone read-only PowerShell collector, validator, drift engine, and `/intake/` (Design Intake) portal supplying redacted `C11`/`C21`/`C25`/`C27` facts |
| Standards (`standards/`) | [`standards/`](standards/README.md) | Zero-Azure assessment method (`method.json`), JSON schemas, citation graph, sizing/cost catalogs, and threat register |
| Deploy (`deploy/`) | [`deploy/`](deploy/README.md) | AI-assisted AVD and Windows 365 landing-zone front door and `planes/` overlays (ADR 0078) consuming `standards/` contracts and checked for drift by `avd-inspect` |
| Benchmark (`benchmark/`) | [`benchmark/`](benchmark/README.md) | Dual-ended `net48` RPA harness, two-tier sandbox runner (`scripts/runner/`), and fleet kit (`infra/guard/`) pairing `avd-inspect` observations with synthetic runs |
| Workbench (`workbench/`) | [`workbench/`](workbench/README.md) | Governed Zone B triage, MCP server, policy gate, remediation engine, and ACA runner consuming redacted `avd-inspect` `C11` facts and `standards/` schemas |
| Portals (`portals/`) | [`portals/`](portals/) | Static browser portals (`benchmark/`, `workbench/`, `deploy/`, `remediate/`) served via `avd-ops.app` / `workbench.avd-ops.app` |

## Component Releases (V2)

Each component cuts independent SemVer tags:

- `standards/vMAJOR.MINOR.PATCH` — unsigned, SLSA/provenance-attested (`$0/mo`) standards bundle + CycloneDX SBOM + `.sha256`
- `deploy/vMAJOR.MINOR.PATCH` — unsigned, SLSA/provenance-attested (`$0/mo`) deploy overlay bundle + CycloneDX SBOM + `.sha256`
- `benchmark/vMAJOR.MINOR.PATCH` — unsigned, SLSA/provenance-attested (`$0/mo`) `net48` RPA bundle + CycloneDX SBOM + `.sha256`
- `workbench/vMAJOR.MINOR.PATCH` — unsigned, `.sha256`-verified (`$0/mo`; zero `id-token: write` per W1) `avd-swarm-mcp` wheel + CycloneDX SBOM

Verify SLSA provenance before use on `standards/`, `deploy/`, or `benchmark/` artifacts:

```bash
gh attestation verify <artifact.zip> --repo avd-ops/avd-toolkit \
  --signer-workflow avd-ops/avd-toolkit/.github/workflows/release-<component>.yml \
  --source-ref refs/tags/<component>/vX.Y.Z \
  --deny-self-hosted-runners
```
