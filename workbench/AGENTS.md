# Workbench (`avd-toolkit/workbench`) — Agent Instructions

Component-specific addendum to root [`../AGENTS.md`](../AGENTS.md). Read root `AGENTS.md` and [`CLAUDE.md`](CLAUDE.md) first; where they differ, the more specific rule and the owner's own words take precedence.

## Family (ADR 0084)

- **avd-ops** (active): Front door website, centralized KB (`docs/knowledge/`), reusable CI workflows (`avd-ops.dev`).
- **avd-inspect** (active): Read-only estate collector, validator, and `/interrogate/`, `/assess/`, `/status/` portals (replaces archived `avd-current-state`).
- **avd-toolkit** (active): Unified toolkit holding `standards/`, `deploy/`, `benchmark/`, `workbench/`, and `portals/` (`avd-assess`, `avd-landing-zone`, `avd-benchmark`, `avd-swarm`, and `avd-remediate` are archived read-only stubs).
- **avd-archive** (archived), **avd-hcl**, **avd-second-brain**, **avd-linecheck**, **avd-aws**, **avd-gcp**, **avd-servicenow** (archived): Archived read-only references. Optional Liquidware tier lives in `nickprignano/lw-automation`.

## Component rules

- Read [`CLAUDE.md`](CLAUDE.md) and [`docs/spec.md`](docs/spec.md) first.
- **No spend / Tier 2 zero-write boundary:** Hosted Tier 2 and MCP `stdio` agents remain strictly read-and-propose only (`approvable: false`); under ADR 0086 Phase 1, the Tier 1 local loopback workbench executes only the 7 allowlisted zero-spend L2 actions after explicit human confirmation (`L3`, `runCommand`, and spend-bearing ops stay `403` and run out-of-band).
- **KB & handoffs:** Record operational lessons in `avd-ops/avd-ops` `docs/knowledge/` and link `KB: <link>` or `No KB entry: <reason>` in PR bodies. Check open `handoff` issues before starting work.
- **Sandbox workflow:** When work involves a lab sandbox run, follow the [sandbox skill](.claude/skills/sandbox/SKILL.md) ([`docs/sandbox-skill.md`](docs/sandbox-skill.md)).
- **Consolidated UI:** The AVD Workbench browser portal lives in [`../portals/workbench/`](../portals/workbench/index.html) (`https://workbench.avd-ops.app/`).
- **Releases:** V2 component SemVer tags (`workbench/v*`) via `.github/workflows/release-workbench.yml` and `avd-ops/avd-ops` `cut-release.yml` on explicit owner approval; artifacts ship with `.sha256` checksums and a CycloneDX SBOM (zero `id-token: write` per `W1`).
- **Community research project. Use at your own risk. No warranty.** Keep the notices intact. American English.
