# Contributing to avd-toolkit

Part of [avd-ops](https://avd-ops.dev/), the open toolkit for Azure Virtual Desktop.

> **Community research project. Use at your own risk. No warranty.**
>
> Built on my own time for research and learning. Not affiliated with, endorsed by or supported by my employer or Microsoft.
>
> Don't run any of it in production or against tenants that matter. Test in a dedicated lab subscription and tenant first.
>
> Provided "as is", without warranty of any kind, under the [MIT License](LICENSE). You use it at your own risk and own the Azure charges it incurs.

Contributions and forks are welcome and encouraged. Small, focused pull requests are easiest to review.

## Before you open a pull request

1. **Read the instructions:** Review [AGENTS.md](AGENTS.md), [CLAUDE.md](CLAUDE.md), and the component `README.md` / `AGENTS.md` / `CLAUDE.md` for the directory you are changing (`standards/`, `deploy/`, `benchmark/`, `workbench/`, or `portals/`).
2. **Stay within scope and boundaries:**
   - Open pull requests from a feature branch; never push directly to `main`.
   - Never add Terraform, Packer, or other HCL files (`*.tf`, `*.tfvars`, `*.hcl`, `*.pkr.json`).
   - Keep tenant, subscription, object, and client IDs, private domains, IPv4 addresses, emails, and secrets out of code, tests, commits, issues, and PR descriptions. Use documented synthetic placeholders (`contoso.com`, `<tenant-id>`, `10.x`).
   - Follow ADR 0036 neutral trademark usage for third-party VDI/AVD vendors and ADR 0074/0084 unsigned SLSA-attested release posture.
   - Do not modify or restore removed legacy site mirrors (`workbench/buddy/app/`, `benchmark/site/`, `deploy/site/`, `workbench/remediate/site/`). Shared browser UIs live in `portals/`.
3. **Run local checks:** Run the verification commands listed in [CLAUDE.md](CLAUDE.md) for every component you touch (plus `portals/tests/*.test.mjs` and `workbench/scripts/check_workflows.py --public` if workflows or portals change).
4. **Update the knowledge base:** Record generalizable lessons or contract updates in [`avd-ops/docs/knowledge/`](https://github.com/avd-ops/avd-ops/tree/main/docs/knowledge), or add a `No KB entry: <reason>` line in your PR description.

## License

By contributing, you agree that your contributions are licensed under the repository [MIT License](LICENSE).
