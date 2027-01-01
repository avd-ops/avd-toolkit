# Security policy

`avd-toolkit` is a community research project, not for production, provided as is, and not affiliated with the author's employer or Microsoft. There is no support agreement and no guaranteed response time, but security reports are welcome and read carefully.

## Reporting a vulnerability

- **Privately, please.** Use **Report a vulnerability** on this repository's GitHub Security tab (private vulnerability reporting). If unavailable, open an issue titled `"Security contact request"` with no exploit details so a private channel can be arranged.
- **Never include secrets, tenant, subscription, object, or client IDs, domains, IPs, or estate data** in a report or public issue.
- Describe the affected component (`standards/`, `deploy/`, `benchmark/`, `workbench/`, `workbench/remediate/`, or `portals/`), how the issue can be misused, and how to reproduce it with synthetic fixtures.

## Scope and trust boundaries

- **No stored Azure credentials in CI, and one gated sign-in:** Only `.github/workflows/benchmark-live.yml` can sign in to Azure. It starts by hand, waits for the `benchmark-live` environment's required reviewer, uses a short-lived OIDC token, and reads its IDs from environment secrets so they are masked in public logs. `workbench/scripts/check_workflows.py --public`, run by `ci-gate.yml` on every workflow, fails any other `azure/login` step.
- **Read-only estate collection is separate:** Read-only PowerShell estate collection lives in [`avd-ops/avd-inspect`](https://github.com/avd-ops/avd-inspect) to preserve a physical repository-level trust boundary.
- **Out-of-band human approval:** `portals/` and `workbench/` read and propose plans only; `portals/deploy/` and `portals/benchmark/` execute zero network calls (`connect-src 'none'`) and refuse boot on `*.github.io`.
- **Unsigned SLSA-attested releases (ADR 0074 / ADR 0084):** Releases are unsigned (not Authenticode-signed) and ship with `.sha256` checksums, CycloneDX SBOMs, and (for `standards/`, `deploy/`, and `benchmark/`) GitHub Actions SLSA build provenance attestations (`gh attestation verify`).

See the [avd-ops security review map](https://avd-ops.dev/security.html) for the full family-wide posture.
