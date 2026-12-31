@../AGENTS.md
@AGENTS.md

# CLAUDE.md (`avd-toolkit/deploy`)

AI-assisted AVD and Windows 365 landing-zone orchestration front door (consolidated from archived `avd-ops/avd-landing-zone` under ADR 0084): non-Azure `planes/` overlays (`entra`, `intune`, `m365`, `networking`, `platform`, `power-platform`, `security`), read-only agent skills/prompts (`.claude/skills/`, `.github/prompts/`), remaining non-competing templates (`bicep/images/`, `bicep/bootstrap/`, `bicep/portal/`), and PowerShell ops utilities (`scripts/ops/`).

## Read first
- `build/lessons/README.md` & `build/decisions/README.md`
- `docs/operations.md`, `docs/deploy.md`
- `avd-ops` [ADR 0078](https://github.com/avd-ops/avd-ops/blob/main/docs/knowledge/decisions/0078-reframe-avd-landing-zone-as-ai-assisted-avd-win365-front-door.md) and [ADR 0084](https://github.com/avd-ops/avd-ops/blob/main/docs/knowledge/decisions/0084-consolidate-org-to-three-active-repos-and-archive-vault.md)

## Validate before pushing
Run from `deploy/`:

```bash
bicep lint bicep/images/main.bicep && bicep lint bicep/images/build.bicep
python3 scripts/ci/check_skill_safety.py
python3 scripts/ci/check_deploy_contracts.py
python3 scripts/ci/check_secure_defaults_gate.py
python3 -m unittest discover -s build/tests/ci -v
pwsh -NoProfile -Command "Import-Module Pester -MinimumVersion 5.5.0 -MaximumVersion 5.99.99; Invoke-Pester -Path ./build/tests,./tests/deploy -CI"
node --test "build/tests/portal/*.test.mjs" "build/tests/workflows/*.test.mjs"
```

## Rules
- **Read-only agent skills and prompts:** `.claude/skills/` and `.github/prompts/` emit inert JSON or checklists only (`scripts/ci/check_skill_safety.py`). Exclude `planes/security/` L1 containment from skills and MCP tooling.
- **No competing root Bicep or HCL:** Compose pinned `Azure/missionlz` (`C37`) and `Azure/FederalAVD` (`deploy-config/v2`); keep `planes/networking/` limited to `networkOwner: anc-mini`. Zero Terraform, Packer, or other HCL.
- **Consolidated browser UI:** `../portals/deploy/` (and `https://workbench.avd-ops.app/`) hold the static browser surfaces.
- **Shared redaction core:** `scripts/ops/redact-core.cjs` powers `scripts/ops/redact.mjs`; keep synthetic fixtures covered in `build/tests/portal/fixtures/pii-sample.txt`.
- **Host scripts run in Windows PowerShell 5.1** (`scripts/ops/host`, `scripts/sessionhost`, `scripts/automation/Invoke-AvdPowerAction.ps1`).
- **PSScriptAnalyzer & defensive counting:** Approved verbs, `@($x | Where-Object { $_ }).Count`, empty guards on optional `.bicepparam` vars, `RestMethod`/REST when cmdlets reshape errors.
- **Never delete the last copy** (`-DiscardLastCopy`) and **never leave the meter running**.
- **Community research project. Use at your own risk. No warranty.** Keep `../LICENSE`, `README.md`, and `../portals/deploy/index.html` notices intact. American English.
