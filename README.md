# Level.io RMM Repository

Private internal operations repository for everything **Level.io RMM**: Windows PowerShell 5.1 & 7+ endpoint scripts, REST API v2 tooling, declarative blueprints, verified knowledge notes, and Antigravity agent skills.

## Structure

```text
.
├── AGENTS.md                        # Always-on repository rules for coding agents
├── .agents/skills/                  # On-demand skills (script authoring, API/blueprints, knowledge)
├── api/
│   ├── LevelRmm/                    # PowerShell 5.1 & 7+ API v2 (35 functions) & webhook HMAC module
│   ├── schema/                      # Pinned Level.io OpenAPI v2 JSON reference
│   ├── mcp/                         # Evaluation & setup guide for pbozzay/level-mcp (MIT)
│   └── examples/                    # Device export & alert report helpers (outputs to exports/)
├── blueprints/
│   ├── automations/                 # Declarative automation specs
│   ├── monitors/                    # Baseline monitor policy specs
│   └── custom-fields/               # Organization -> Group -> Device custom field schema
├── knowledge/                       # Verified Level.io reference docs & gotchas
├── schemas/                         # JSON Schemas for script metadata & blueprints
├── scripts/
│   ├── _templates/                  # Starter .ps1 and .meta.json template
│   └── windows/                     # diagnostics, inventory, maintenance, remediation, security, software
├── tools/
│   ├── validate_repo.py             # Offline stdlib validator (BOM, LF, secrets, metadata, blueprints, skills)
│   └── Test-Repo.ps1                # PowerShell AST parse, LevelRmm unit tests & PSScriptAnalyzer runner
├── .github/workflows/ci.yml         # CI: Python validator, ShellCheck (when .sh exist), PS 5.1 & PS 7
├── PSScriptAnalyzerSettings.psd1    # Compatibility & security lint rules (PS 5.1 + 7.4)
└── .env.example                     # Environment variable template (never commit .env)
```

## Quick Start

### Run Validation Locally

```powershell
# Python validator (stdlib only; works offline)
python tools\validate_repo.py

# PowerShell AST parse, LevelRmm offline unit tests, and optional PSScriptAnalyzer
powershell.exe -NoProfile -ExecutionPolicy Bypass -File tools\Test-Repo.ps1
```

### Use the REST API v2 Module

```powershell
$env:LEVEL_API_KEY = 'your_api_key_here'
Import-Module .\api\LevelRmm\LevelRmm.psd1 -Force
Connect-LevelApi
Get-LevelDevice | Select-Object -First 5
Disconnect-LevelApi
```

### Smoke-Test a Read-Only Endpoint Script

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File scripts\windows\inventory\Get-DeviceSummary.ps1
```

## Adding Content

- **New endpoint script**: Copy `scripts/_templates/template.ps1` and `template.meta.json` into `scripts/windows/<category>/` and update both files (see `.agents/skills/level-script-author/SKILL.md`).
- **Future macOS/Linux scripts**: Place under `scripts/macos/` or `scripts/linux/`; CI runs ShellCheck automatically once any `.sh` file exists.
- **New blueprint**: Add a JSON spec under `blueprints/` matching `schemas/blueprint.schema.json`.
- **New knowledge note**: Verify claims against https://level.io/docs or https://developers.level.io and update `knowledge/README.md`.

## Security Hygiene

- Never commit `.env`, API keys, webhook secrets, live `downloads.level.io` enrollment commands, or exported device CSV/JSON files.
- `exports/`, `logs/`, `secrets/`, and `.env` are gitignored, and `tools/validate_repo.py` scans for common secret patterns.
