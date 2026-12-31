# Standards (`avd-toolkit/standards`)

Part of [avd-ops](https://avd-ops.dev/), the open toolkit for Azure Virtual Desktop.

> **Community research project. Use at your own risk. No warranty.**
>
> - Built for research and learning, not affiliated with, endorsed by or supported by my employer or Microsoft.
> - Provided "as is", without warranty of any kind, under the [MIT License](../LICENSE). Contributions and forks are welcome.

`standards/` is the AVD family's pinned research index, assessment methodology, and canonical foundation contract library (`C11`, `C15`, `C17`, `C19`-`C39`, plus unnumbered handoff and pricing schemas). Nothing here calls Azure or runs probes against live tenants.

## Consolidation notice (ADR 0084)

Per [ADR 0084](https://github.com/avd-ops/avd-ops/blob/main/docs/knowledge/decisions/0084-consolidate-org-to-three-active-repos-and-archive-vault.md), the former `avd-ops/avd-assess` repository was consolidated into `avd-ops/avd-toolkit` under `standards/` (the legacy repository remains an archived read-only stub). Releases publish unsigned, GitHub SLSA-attested contract bundles under `standards-v*` component tags and the monthly platform release train.

## How it connects

| Layer | Repository / Component | Role |
|---|---|---|
| Front door & KB | [avd-ops](https://github.com/avd-ops/avd-ops#readme) | Website (`avd-ops.dev`), centralized KB (`docs/knowledge/`), reusable CI workflows, and retail pricing snapshots |
| Read-only discovery | [avd-inspect](https://github.com/avd-ops/avd-inspect#readme) | Implements `method.json` and `endpoints.json` to collect estate facts (`C11`) and validate drift (`C21`) |
| Landing zone front door | [deploy/](../deploy/README.md) | Composes `C37`, `deploy-config/v2`, `win365-handoff/v1`, and `planes/` overlays |
| Benchmark harness | [benchmark/](../benchmark/README.md) | Implements Tier 1 synthetic profiles and emits redacted `C25` results |
| Operations workbench | [workbench/](../workbench/README.md) | Consumes `index.json`, `map.json`, `fact-register.json`, `threat-register.json`, and `C24`/`C26` schemas |
| Consolidated portals | [portals/](../portals/) | Static browser portals served from `avd-toolkit` (`avd-ops.app`) |

## Key contents

- `methods/`: Assessment, collection, scoring, FinOps, security, identity, networking, reliability, and migration methods.
- `contracts/`: Foundation JSON schemas and registries consumed across `avd-toolkit` and `avd-inspect`.
- `dimensions.yaml`, `pillars.yaml`, `baselines.yaml`, `use-cases.yaml`, `endpoints.yaml`, `security-review.yaml`: Source maps compiled into `index.json`, `map.json`, `method.json`, `endpoints.json`, and `security-review.json`.
- `benchmarks/`: Tier 1 benchmark profiles (`profiles.yaml`) and deployment landscape registry.
- `scripts/` & `tests/`: Deterministic index builders, pin verifiers, leak scanners, and bundle validators.

## Checks

Run from `standards/`:

```powershell
py -3 scripts/build_index.py --check
py -3 tests/check_method.py
py -3 tests/check_contracts.py
py -3 tests/check_dimensions.py
py -3 tests/check_baselines.py
py -3 tests/check_use_cases.py
py -3 tests/check_endpoints.py
py -3 tests/check_wording.py
py -3 tests/check_security_review.py
py -3 tests/check_bundle.py
py -3 tests/check_evidence_issue.py
py -3 tests/check_pin_check.py
```

## Contributing

Work on a branch and open a pull request against `avd-ops/avd-toolkit` following the root [CONTRIBUTING.md](../CONTRIBUTING.md) and [AGENTS.md](../AGENTS.md). Never commit tenant IDs, GUIDs, domains, secrets, or copied vendor documentation.

## License

MIT License. See [LICENSE](../LICENSE).
