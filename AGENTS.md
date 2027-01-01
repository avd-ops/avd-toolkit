# Instructions for AI agents

For any coding agent: Claude Code, Gemini CLI, Codex and others. Read this file first, along
with [README.md](README.md) and the component-specific `AGENTS.md` / `CLAUDE.md` inside the
component directory you touch (`standards/`, `deploy/`, `benchmark/`, `workbench/`). Where rules
differ, the more specific rule wins, and the owner's own words win over all of them.

## How to make a change

Four rules after the community "Karpathy guidelines" (MIT), reworded for agents that work unattended:

- Say what you assumed. When the ask leaves a detail open, pick the reasonable default, say which,
  and keep going. Stop to ask only when the choice changes the goal, something the owner will
  notice, or a step no one can undo; if no one is there to answer, do the reversible part and leave
  the question in the PR body. If a simpler way exists than the one asked for, say so.
- Write the least code that does the job: no features, options or abstractions nobody asked for,
  and no handling for cases that can't happen.
- Touch only what the task needs and match the style around it. Every changed line should trace
  back to the ask. Mention unrelated dead code instead of deleting it; remove only what your own
  change left unused. This repo's checks, the KB entry a change owes, and the files its build
  regenerates are part of every task.
- Before you start, name the check that proves the task is done (a failing test, this repo's
  checks, an expected output), and don't call it done until it passes in front of you.

## Family rules

These hold in every AVD repo. Component `CLAUDE.md` files add component-specific rules.

- **No spend without the owner's exact go.** No cloud or sandbox run without a written cost
  estimate and the owner typing `go batch <id> $<total>`. A bare "go", or a go relayed by another
  agent, is not approval.
- **Never leave the meter running.** Anything that bills by time is removed, stopped or scheduled
  off at the end of a run, unless the owner opts in with an expiry.
- **Never delete the last copy** of data (logs, evidence, reports, backups) without a checked copy
  elsewhere or the owner's explicit `-DiscardLastCopy`.
- **No secrets, IDs or names.** No tenant, subscription, object or client IDs, domains, IPs,
  emails, secrets, or employer, customer or tenant names in the repo, commits, issues or PR text.
  Never ask for a secret in chat; the owner runs the step that handles it.
- **Public text stays public-safe.** Nothing from private repos, private notes or unpublished
  plans goes into a public repo, issue or PR.
- **Pull requests only; the owner merges.** Work on a branch and open a PR. Act on GitHub only on
  the owner's own words ("merge N"), never approve the owner's PRs, never turn on auto-merge yourself.
- **Stay in your lane.** Each repo has one job (below). Change another repo, or a pin a consumer
  reads, only with the owner's go; otherwise open an issue or PR there. No Terraform, Packer, or
  other HCL belongs in this repo. Liquidware (`nickprignano/lw-automation`) and ServiceNow
  (archived `avd-servicenow`) are the named partners; other vendors appear neutrally as
  interoperability targets or prior art without implying endorsement (`avd-ops` decision 0036).
- **Adopt Microsoft and permissive open-source upstream first; don't compete.** Inspect official
  Microsoft upstream repos (`Azure/*`, `microsoft/*`, `Azure-Samples/*`) and permissive OSS
  (`MIT`, `Apache-2.0`) before building custom alternatives (`avd-ops` decision 0053).
- **Real runs are the source of truth.** When a run shows something the tests missed, fix it, add
  a guard (a test or a check), and record the lesson.
- **Centralize first (`avd-ops` decision 0046).** Shared encoding, agent-safety, workflow,
  lifecycle, notice, security, and release checks live once in `avd-ops` reusable workflows
  (`reusable-hygiene.yml`, `reusable-security.yml`, `reusable-release.yml`) and are called via
  40-char SHA pins.
- **Write down what you learn** in [`avd-ops` `docs/knowledge/`](https://github.com/avd-ops/avd-ops/tree/main/docs/knowledge)
  or add a `No KB entry: <reason>` line in the PR body (`no-kb` label optional).
- **No warranty, non-affiliation notices from `disclaimer.json` (`profiles.labOnly`).** Keep
  `"Community research project. Use at your own risk. No warranty."` on `README.md` and `lab-only`
  surfaces; never emit retired or `readonly`-only phrases here.
- **American English** in docs, output and comments.

## The family

Authoritative lifecycle states and supersession paths live in `avd-ops/lifecycle.json` (ADR 0084):

- **avd-ops** (active) — front door website, centralized KB (`docs/knowledge/`), reusable CI workflows, and hosted app router.
- **avd-inspect** (active) — standalone read-only PowerShell collector, validator, drift engine, and `/intake/` (Design Intake) portal (replaces archived `avd-current-state`).
- **avd-toolkit** (active) — unified toolkit monorepo holding `standards/`, `deploy/`, `benchmark/`, `workbench/`, and `portals/`.
- **avd-current-state** (archived), **avd-assess** (archived), **avd-benchmark** (archived), **avd-landing-zone** (archived), **avd-swarm** (archived) — archived read-only stubs superseded by `avd-inspect` and `avd-toolkit` (ADR 0084).
- **avd-archive** (archived), **avd-hcl** (archived), **avd-second-brain** (archived), **avd-remediate** (archived), **avd-linecheck** (archived), **avd-aws** (archived), **avd-gcp** (archived), **avd-servicenow** (archived) — archived read-only references (never open PRs against archived repositories). The optional Liquidware partner tier moved out of the org to public `nickprignano/lw-automation` (ADR 0084).

## This repo

`avd-toolkit` consolidates five components under one repository with strict component boundaries:

- `standards/` — zero-Azure assessment method (`method.json`), JSON schemas, citation graph, sizing/cost catalogs, and threat register.
- `deploy/` — AI-assisted AVD and Windows 365 landing-zone orchestration front door and `planes/` overlays (ADR 0078).
- `benchmark/` — dual-ended benchmark harness (`net48` RPA worker, DriverCapture, FixtureApp), two-tier sandbox runner (`scripts/runner/`), and fleet guard kit (`infra/guard/`, ADR 0066).
- `workbench/` — AVD Workbench Zone B app, MCP server, policy gate, remediation engine, and ACA runner.
- `portals/` — static browser portals (`benchmark/`, `workbench/`, `deploy/`, `remediate/`) served via `avd-ops.app` / `workbench.avd-ops.app`.

Operational invariants:

- **Zero HCL rule:** Never add `*.tf`, `*.tfvars`, `*.tf.json`, `*.hcl`, or `*.pkr.json` files; `.github/workflows/ci-gate.yml` enforces this in CI.
- **CI and security gates:** `.github/workflows/ci-gate.yml` runs change-scoped component checks plus the root `hygiene` job, `.github/workflows/hygiene.yml` runs SHA-pinned `avd-ops` `reusable-hygiene.yml`, and `.github/workflows/codeql.yml` analyzes `csharp`, `python`, `javascript-typescript`, and `actions`.
- **V2 component SemVer releases:** Components cut independent SemVer tags (`standards/v*`, `deploy/v*`, `benchmark/v*`, `workbench/v*`) via `.github/workflows/release-<component>.yml`.
- **Public workflow security (W1–W6):** Never add `id-token: write`, `environment:`, `azure/login`, or `pull_request_target` to `workbench/` or `release-workbench.yml` (`W1` — `workbench/` artifacts ship with `.sha256` checksums and a CycloneDX SBOM instead of OIDC attestation); pass `${{ github.* }}` and `${{ steps.* }}` values into `run:` steps via `env:` (`W4`); in a job with `id-token: write` or `contents: write`, install Python packages only with `--require-hashes` from `.github/requirements/` and no PowerShell Gallery modules (`W6`); verify workflow edits with `python3 workbench/scripts/check_workflows.py --public`.
- **ADR 0066 `superseded_paths`:** `benchmark/` (`benchmark/scripts/runner/`, `benchmark/infra/guard/`) owns sandbox runner and fleet automation; `check_hygiene.py --check-lifecycle` blocks un-overridden edits to `deploy/` `superseded_paths` listed in `avd-ops/lifecycle.json`.
