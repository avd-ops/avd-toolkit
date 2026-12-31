# Deploy (`avd-toolkit/deploy`) — Agent Instructions

Component-specific addendum to root [`../AGENTS.md`](../AGENTS.md). Read root `AGENTS.md` and [`CLAUDE.md`](CLAUDE.md) first; where they differ, the more specific rule and the owner's own words win.

> **ACTIVE FRONT DOOR (ADR 0078 / ADR 0084):** `deploy/` (consolidated from archived `avd-ops/avd-landing-zone`) is the AI-assisted AVD and Windows 365 landing-zone orchestration front door composing pinned `Azure/missionlz` (`C37`), `Azure/FederalAVD` (`deploy-config/v2`), and `planes/` overlays via contracts. Legacy root `bicep/main.bicep`, `bicep/modules/`, root `parameters/{dev,lab,prod,test}.bicepparam`, and the legacy `site/portal/` wizard are retired (archive tag `v1.2.1-legacy-bicep`); `../portals/deploy/` (and `https://workbench.avd-ops.app/`) hold the consolidated browser surfaces. **ADR 0066 `superseded_paths` remain enforced:** `benchmark/` (`scripts/runner/` and `infra/guard/`) retains sole ownership of sandbox runner and fleet automation. **Read-only skills/prompts boundary:** `.claude/skills/` and `.github/prompts/` emit inert JSON or checklists only (`scripts/ci/check_skill_safety.py`).

## Family (ADR 0084)

Authoritative lifecycle states live in `avd-ops/lifecycle.json`:

- **avd-ops** (active) — front door website, centralized KB (`docs/knowledge/`), reusable CI workflows, and retail pricing snapshots.
- **avd-inspect** (active) — read-only estate collector, validator, drift engine, and `C11`/`C21` producer (replaces archived `avd-current-state`).
- **avd-toolkit** (active) — unified toolkit monorepo holding `standards/`, `deploy/`, `benchmark/`, `workbench/`, and `portals/` (`avd-assess`, `avd-landing-zone`, `avd-benchmark`, `avd-swarm`, and `avd-remediate` are archived read-only stubs).
- **avd-archive** (archived), **avd-hcl**, **avd-second-brain**, **avd-linecheck**, **avd-aws**, **avd-gcp**, **avd-servicenow** (archived) — archived read-only references. Optional Liquidware tier moved to `nickprignano/lw-automation`.

## Component rules

- **Community research project. Use at your own risk. No warranty.** Keep the notices in `README.md`, `../LICENSE`, and `../portals/deploy/index.html`.
- **KB & handoffs:** Record lessons in `avd-ops/avd-ops` `docs/knowledge/` and link `KB: <link>` or `No KB entry: <reason>` in PR bodies.
- **ADR 0066 `superseded_paths`:** Never modify legacy sandbox/detached/spend paths superseded by `../benchmark/`.
- **Releases:** Unsigned GitHub SLSA-attested releases under `deploy-v*` tags via `avd-ops/avd-ops` `cut-release.yml` on explicit owner approval.
