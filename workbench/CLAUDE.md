@../AGENTS.md
@AGENTS.md

# CLAUDE.md (`avd-toolkit/workbench`)

Desktop DevOps operations workbench, `avd-swarm-mcp` server (`mcp_server/`), governance gate (`gate/`), and folded host diagnostics (`remediate/`), consolidated from archived `avd-ops/avd-swarm` and `avd-ops/avd-remediate` under ADR 0084. Read [`docs/spec.md`](docs/spec.md) first.

## Rules

- **Read & propose only; human approval out-of-band:** MCP and Tier 2 Hosted agents read and propose plans; `L3`, `runCommand`, and spend-bearing executions require human approval out-of-band in the `approve` environment ([spec §5](docs/spec.md)), while Tier 1 local loopback executes only ADR 0086's 7 zero-spend L2 actions after explicit human confirmation.
- **Contract-bound inputs:** Estate evidence reaches `workbench/` via cited `C11`/`C12` evidence named by `C15` fact register IDs authored in `../standards/contracts/` (`contracts/PINS.json`); live writes re-verify live state out-of-band.
- **Stay in the AVD lane:** Zero Terraform, Packer, or other HCL. Liquidware optional tier lives in `nickprignano/lw-automation`.
- **Graph & secret hygiene:** Graph reads only where scoped (`Users` agent); run `scripts/check-no-ids.sh` before pushing. Zero Key Vault or Azure RBAC on `buddy`; OIDC federated credentials and managed identities only (internal `buddy` -> `agent_api` hop uses a direct ACA `@secure()` HMAC assertion via `AVD_INTERNAL_SIGNING_KEY`).
- **Never delete the last copy:** Logs and teardown evidence stay by default (`-TeardownLogs Keep`), and only the approving person can pass `-DiscardLastCopy`.
- **Governance & kill switch isolation:** `governance/` and the observer registry are protected paths; zero UI write or kill-switch reset affordances (`../portals/workbench/` exposes trip-only halting).
- **Consolidated portal:** Static assets and HTML live in `../portals/workbench/` and `../portals/remediate/`.
- **CodeQL SSRF-safe loopback probes (`py/full-ssrf`):** Never pass slices of validated user URLs (`netloc`, `parsed.path`) into `urllib.request.urlopen()` or HTTP clients — CodeQL keeps taint attached even after loopback validation. Reconstruct loopback probe URLs solely from literal host constants (`"127.0.0.1"` / `"[::1]"`), a bounded ASCII `int` port, and literal path constants (e.g., `"/api/tags"`).
- **Dependabot-safe frozen-dependency tests:** Tests guarding `workbench/pyproject.toml` frozen dependencies must assert the exact package allowlist (e.g., `["mcp", "pyyaml"]`) and exact `==` pinning syntax — never hardcode patch/minor version literals that Dependabot bumps under strict branch protection.
- **Verified Microsoft CLI syntax (AVD & Power Platform):** `az desktopvirtualization` has no `session-host` / `sessionhost` subcommand — use `Update-AzWvdSessionHost` (`Az.DesktopVirtualization`). `pac admin set-runtime-state` uses `--environment` and `--runtime-state AdminMode|Enabled` (`Disabled` is invalid).
- **Local verification (Ruff & Windows Git Bash):** Run `uvx ruff check` from `workbench/` (where `pyproject.toml` lives). On Windows, run shell scripts (`scripts/check-no-ids.sh`) with Git Bash (`C:\Program Files\Git\bin\bash.exe`) rather than bare `bash` (WSL fails under Windows 11 Admin Protection).
- **Community research project. Use at your own risk. No warranty.** Keep the MIT `../LICENSE`, README warning, and entry-point notices intact. American English.
