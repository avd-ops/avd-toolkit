# Contributing (`avd-toolkit/deploy`)

Contributions and forks are welcome and encouraged. Please follow the root [`../CONTRIBUTING.md`](../CONTRIBUTING.md) and [`../AGENTS.md`](../AGENTS.md) when opening a pull request against `avd-ops/avd-toolkit`.

`deploy/` is a community research project. Use at your own risk. No warranty. Provided "as is" under the [MIT License](../LICENSE), and not affiliated with, endorsed by, or supported by the author's employer or Microsoft.

## Scope & layout

- **Active orchestration:** `planes/`, `.claude/skills/`, `.github/prompts/`, `contracts/`, `bicep/images/`, `bicep/bootstrap/`, `bicep/portal/`, `scripts/deploy/`, `scripts/ops/`.
- **Consolidated browser portal:** [`../portals/deploy/`](../portals/deploy/index.html).
- **Tests, lessons, and decisions:** `build/` and `tests/deploy/`. Nothing in `bicep/`, `parameters/`, or `scripts/` may read from `portals/` or `build/` (`build/tests/portal/layout.test.mjs`).

## Checks before opening a PR

Run from `deploy/`:

```powershell
py -3 scripts/ci/check_skill_safety.py
py -3 scripts/ci/check_deploy_contracts.py
py -3 scripts/ci/check_secure_defaults_gate.py
py -3 -m unittest discover -s build/tests/ci
node --test "build/tests/portal/*.test.mjs" "build/tests/workflows/*.test.mjs"
pwsh -NoProfile -Command "Import-Module Pester -MinimumVersion 5.5.0 -MaximumVersion 5.99.99; Invoke-Pester -Path ./build/tests,./tests/deploy -CI"
```

## Real runs & conventions

- When a lab run uncovers a failure, add an offline regression guard under `build/tests/` and record a lesson in `build/lessons/`.
- Keep `scripts/sessionhost/` and `scripts/ops/host/` compatible with Windows PowerShell 5.1, keep `scripts/ops/` check-by-default (`-WhatIf`), and never commit secrets, GUIDs, or tenant data.
