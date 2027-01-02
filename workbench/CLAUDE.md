@../AGENTS.md
@AGENTS.md

# CLAUDE.md (`avd-toolkit/workbench`)

Desktop DevOps operations workbench, `avd-swarm-mcp` server (`mcp_server/`), governance gate (`gate/`), and folded host diagnostics (`remediate/`), consolidated from archived `avd-ops/avd-swarm` and `avd-ops/avd-remediate` under ADR 0084. Read [`docs/spec.md`](docs/spec.md) first.

## Rules

- **Read & propose only; human approval out-of-band:** MCP and Tier 2 Hosted agents read and propose plans; `L3`, `runCommand`, and spend-bearing executions require human approval out-of-band in the `approve` environment ([spec §5](docs/spec.md)), while Tier 1 local loopback executes only ADR 0086's 7 zero-spend L2 actions after explicit human confirmation.
- **Contract-bound inputs:** Estate evidence reaches `workbench/` via cited `C11`/`C12` evidence named by `C15` fact register IDs authored in `../standards/contracts/` (`contracts/PINS.json`); live writes re-verify live state out-of-band.
- **Stay in the AVD lane:** Zero Terraform, Packer, or other HCL. Liquidware optional tier lives in `nickprignano/lw-automation`.
- **Graph & secret hygiene:** Graph reads only where scoped (`Users` agent); run `scripts/check_no_ids.sh` before pushing. Zero Key Vault or Azure RBAC on `buddy`; OIDC federated credentials and managed identities only (internal `buddy` -> `agent_api` hop uses a direct ACA `@secure()` HMAC assertion via `AVD_INTERNAL_SIGNING_KEY`).
- **Never delete the last copy:** Logs and teardown evidence stay by default (`-TeardownLogs Keep`), and only the approving person can pass `-DiscardLastCopy`.
- **Governance & kill switch isolation:** `governance/` and the observer registry are protected paths; zero UI write or kill-switch reset affordances (`../portals/workbench/` exposes trip-only halting).
- **Consolidated portal:** Static assets and HTML live in `../portals/workbench/` and `../portals/remediate/`.
- **Community research project. Use at your own risk. No warranty.** Keep the MIT `../LICENSE`, README warning, and entry-point notices intact. American English.
