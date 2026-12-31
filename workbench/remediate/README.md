# Remediate (`avd-toolkit/workbench/remediate`)

Part of [avd-ops](https://avd-ops.dev/), the open toolkit for Azure Virtual Desktop.

A native Azure Virtual Desktop troubleshooting, diagnosis, host-level telemetry collection, and remediation module within `avd-toolkit/workbench/`. It pairs a 5-step browser workflow (`../../portals/remediate/`, consolidated into AVD Workbench) with read-only host diagnostic probes, `C24` parameter patches, `C25` host telemetry exports, and remediation playbooks.

> **Community research project. Use at your own risk. No warranty.**
>
> - Built for research and learning, not affiliated with, endorsed by or supported by my employer or Microsoft.
> - Provided "as is", without warranty of any kind, under the [MIT License](../../LICENSE). Contributions and forks are welcome.

## Consolidation notice (ADR 0084)

Per [ADR 0084](https://github.com/avd-ops/avd-ops/blob/main/docs/knowledge/decisions/0084-consolidate-org-to-three-active-repos-and-archive-vault.md), the former `avd-ops/avd-remediate` repository was consolidated into `avd-ops/avd-toolkit` under `workbench/remediate/`, with its static HTML portal placed at [`../../portals/remediate/`](../../portals/remediate/index.html). Live operations and triage workflows are served from AVD Workbench (`https://workbench.avd-ops.app/`).

## How it connects

| Layer | Repository / Component | Role |
|---|---|---|
| Front door & KB | [avd-ops](https://github.com/avd-ops/avd-ops#readme) | Overview, centralized KB (`docs/knowledge/`), and reusable CI workflows |
| Read-only discovery | [avd-inspect](https://github.com/avd-ops/avd-inspect#readme) | Supplies `C11` facts and `C21` assessment reports |
| Standards & contracts | [standards/](../../standards/README.md) | Supplies `ref:`/`obs:` claims and `C24` remediation schemas |
| Landing zone front door | [deploy/](../../deploy/README.md) | Receives `C24` parameter patches across control planes |
| Benchmark harness | [benchmark/](../../benchmark/README.md) | Consumes exported `C25` host telemetry (`Export-AvdHostTelemetry.ps1`) |
| Workbench core | [workbench/](../README.md) | Hosts `catalog/actions/*.yml` and governed human-approval workflows |

## Quick start (PowerShell 7 or Bash)

```powershell
# PowerShell 7 (local workstation or Cloud Shell)
if (-not (Test-Path ~/avd-toolkit)) { git clone https://github.com/avd-ops/avd-toolkit.git ~/avd-toolkit }
Set-Location ~/avd-toolkit/workbench/remediate; git checkout -q main; git pull -q --ff-only
node ./scripts/server.mjs --vault ../avd-vault --port 8787
```

```bash
# Bash (macOS, Linux, or Azure Cloud Shell)
[ -d ~/avd-toolkit ] || git clone https://github.com/avd-ops/avd-toolkit.git ~/avd-toolkit
cd ~/avd-toolkit/workbench/remediate && git checkout -q main && git pull -q --ff-only
node ./scripts/server.mjs --vault ../avd-vault --port 8787
```

## Upstream contracts & checks

- Contract locks live in [`contracts/PINS.json`](contracts/PINS.json).
- Portal core and regression suites validate against [`../../portals/remediate/`](../../portals/remediate/index.html):

```powershell
node --test "tests/*.test.mjs"
```

## Contributing

Work on a branch and open a pull request against `avd-ops/avd-toolkit` following the root [CONTRIBUTING.md](../../CONTRIBUTING.md) and [AGENTS.md](../../AGENTS.md).

## License

MIT License. See [LICENSE](../../LICENSE).
