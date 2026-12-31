# Security policy (`avd-toolkit/standards`)

See the repository-wide policy in [`../SECURITY.md`](../SECURITY.md). `standards/` is a community research project. Use at your own risk. No warranty. Provided "as is", not for production, and not affiliated with the author's employer or Microsoft.

## Reporting a vulnerability

- **Privately, please.** Use **Report a vulnerability** on the `avd-ops/avd-toolkit` Security tab (GitHub private vulnerability reporting). Never put secrets, tenant, subscription, or object IDs, names, or estate data in a public issue.
- Say what is affected (a file, contract schema, or verifier check), how it can be misused, and how to reproduce it with synthetic data.

## Scope

`standards/` holds assessment methodology, pinned references, foundation contracts, and local verifiers. Nothing here calls Azure. Security issues affecting live collectors or deploy/workbench components belong to `avd-inspect` or the corresponding `avd-toolkit/` component listed in [security-review.yaml](security-review.yaml).
