# Security policy (`avd-toolkit/workbench`)

See the repository-wide policy in [`../SECURITY.md`](../SECURITY.md). `workbench/` is a community research project. Use at your own risk. No warranty. Provided "as is", not for production, and not affiliated with the author's employer or Microsoft.

## Reporting a vulnerability

- **Privately, please.** Use **Report a vulnerability** on the `avd-ops/avd-toolkit` Security tab (GitHub private vulnerability reporting). Never put secrets, tenant, subscription, or object IDs, names, or estate data in a public issue.
- Say what is affected (a gate rule, the gateway, a runbook, or a workflow check), how it can be misused, and how to reproduce it with synthetic data.

## Scope

`workbench/` holds the agentic operations core, MCP server, check runner, and governance gate for `avd-toolkit`. No `workbench/` workflow connects to an Azure tenant; the repository's one gated exception is `benchmark-live.yml` (enforced by `scripts/check_workflows.py`, described in the root [SECURITY.md](../SECURITY.md)). See [docs/redteam.md](docs/redteam.md), [docs/governance.md](docs/governance.md), and the [security review page](https://avd-ops.dev/security.html).
