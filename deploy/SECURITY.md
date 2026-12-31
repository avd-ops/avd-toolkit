# Security policy (`avd-toolkit/deploy`)

See the repository-wide policy in [`../SECURITY.md`](../SECURITY.md). `deploy/` is a community research project. Use at your own risk. No warranty. Provided "as is", not for production, and not affiliated with the author's employer or Microsoft.

## Reporting a vulnerability

- **Privately, please.** Use **Report a vulnerability** on the `avd-ops/avd-toolkit` Security tab (GitHub private vulnerability reporting). Never put secrets, tenant, subscription, or object IDs, names, or estate data in a public issue.
- Say what is affected (a template, script, contract, or portal file), how it can be misused, and how to reproduce it with synthetic placeholder data.

## Scope

`deploy/` composes landing-zone contracts, control-plane overlays (`planes/`), Bicep image/bootstrap templates, and PowerShell/Bash operator scripts. See [docs/threat-model.md](docs/threat-model.md) and the [security review page](https://avd-ops.dev/security.html).
