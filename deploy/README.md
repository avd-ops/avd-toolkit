# Deploy (`avd-toolkit/deploy`)

Part of [avd-ops](https://avd-ops.dev/), the open toolkit for Azure Virtual Desktop.

> **Community research project. Use at your own risk. No warranty.**
>
> - Built for research and learning, not affiliated with, endorsed by or supported by my employer or Microsoft.
> - Provided "as is", without warranty of any kind, under the [MIT License](../LICENSE). Contributions and forks are welcome.

AI-assisted Azure Virtual Desktop (AVD) and Windows 365 landing-zone orchestration front door composing pinned `Azure/missionlz` (`C37`), `Azure/FederalAVD` (`deploy-config/v2`), and non-Azure control-plane overlays (`planes/`) via versioned contracts.

## Consolidation notice (ADR 0084 & ADR 0078)

Per [ADR 0084](https://github.com/avd-ops/avd-ops/blob/main/docs/knowledge/decisions/0084-consolidate-org-to-three-active-repos-and-archive-vault.md) and [ADR 0078](https://github.com/avd-ops/avd-ops/blob/main/docs/knowledge/decisions/0078-reframe-avd-landing-zone-as-ai-assisted-avd-win365-front-door.md), the former `avd-ops/avd-landing-zone` repository was consolidated into `avd-ops/avd-toolkit` under `deploy/` (with its browser UI hosted at `portals/deploy/` and archived preview routes under `https://workbench.avd-ops.app/`). Legacy root `bicep/main.bicep`, `bicep/modules/`, `bicep/demo/main.bicep`, and root `parameters/{dev,lab,prod,test}.bicepparam` were retired at archive tag `v1.2.1-legacy-bicep`. Sandbox runner and fleet guard automation live in [benchmark/](../benchmark/README.md) per ADR 0066.

## How it connects

| Layer | Repository / Component | Role |
|---|---|---|
| Front door & KB | [avd-ops](https://github.com/avd-ops/avd-ops#readme) | Website (`avd-ops.dev`), centralized KB (`docs/knowledge/`), reusable CI workflows, and retail pricing snapshots |
| Read-only discovery | [avd-inspect](https://github.com/avd-ops/avd-inspect#readme) | Read-only estate collector, validator, drift engine, and `C11`/`C21` producer |
| Upstream AVD spoke | [Azure/FederalAVD](https://github.com/Azure/FederalAVD) | Pinned subscription-scoped AVD spoke deployer (`deploy-config/v2` + `federalavd-handoff/v1`) |
| Upstream landing zone | [Azure/missionlz](https://github.com/Azure/missionlz) | Pinned MissionLZ platform baseline (`C37`) |
| Standards & contracts | [standards/](../standards/README.md) | Zero-Azure standards library and canonical schemas |
| Benchmark & runner | [benchmark/](../benchmark/README.md) | Tier 1 benchmark harness, sandbox runner, and guard templates |
| Operations workbench | [workbench/](../workbench/README.md) | AVD Workbench, triage, and governed automation |
| Deploy portal | [portals/deploy/](../portals/deploy/index.html) | Consolidated static deployment wizard |

## Quick start & safety boundaries

- Read-only AI skills and prompts under `.claude/skills/` and `.github/prompts/` emit inert JSON or checklists only (`scripts/ci/check_skill_safety.py` enforces this in CI).
- `planes/` provides Entra, Intune, M365, minimal networking (`networkOwner: anc-mini`), platform, Power Platform, and opt-in L1 security containment overlays.
- `bicep/images/`, `bicep/bootstrap/`, and `bicep/portal/` remain the only active Bicep templates; no HCL (Terraform/Packer) is permitted.
- Releases follow the `deploy-v*` component tag schedule with unsigned GitHub SLSA provenance attestations.

## Checks

Run from `deploy/`:

```powershell
py -3 scripts/ci/check_skill_safety.py
py -3 scripts/ci/check_deploy_contracts.py
py -3 scripts/ci/check_secure_defaults_gate.py
node --test "build/tests/portal/*.test.mjs" "build/tests/workflows/*.test.mjs"
py -3 -m unittest discover -s build/tests/ci
pwsh -NoProfile -Command "Import-Module Pester -MinimumVersion 5.5.0 -MaximumVersion 5.99.99; Invoke-Pester -Path ./build/tests,./tests/deploy -CI"
```

## Contributing

Work on a branch and open a pull request against `avd-ops/avd-toolkit` following the root [CONTRIBUTING.md](../CONTRIBUTING.md) and [AGENTS.md](../AGENTS.md). Keep real-run lessons in [`build/lessons/`](build/lessons/README.md) and shared KB entries in `avd-ops/avd-ops`.

## License and disclaimer

MIT License. See [LICENSE](../LICENSE). Community research project. Use at your own risk. No warranty. Provided "as is", without warranty of any kind, and not affiliated with, endorsed by or supported by my employer or Microsoft.
