# titanhold-level

> [!WARNING]
> **Status: Alpha — Active Development, Not Ready for Public Use.** `titanhold-level` is in an early Alpha stage and under active development; APIs, scripts, schemas, and interfaces may change without notice and it is not yet ready for production or public use. Beta builds are planned for Q1 2027.

Dual-use standalone toolkit **and** Antigravity plugin for **Level.io RMM**: Windows PowerShell 5.1 & 7+ endpoint scripts, REST API v2 tooling, declarative blueprints, verified knowledge docs, human guides, and Antigravity agent skills.

Part of the TitanHold.ca infrastructure toolkit family.

> **Git SHA-256**: This repository uses the **SHA-256** Git object format (`64`-character commit IDs; requires Git 2.30+, 2.41+ recommended).

## Start Here

- **Humans**: Read [docs/README.md](./docs/README.md), [CONTRIBUTING.md](./CONTRIBUTING.md), [THIRD_PARTY_NOTICES.md](./THIRD_PARTY_NOTICES.md), and the auto-generated [docs/CATALOG.md](./docs/CATALOG.md).
- **AI Agents**: Read [AGENTS.md](./AGENTS.md), [rules/AGENTS.md](./rules/AGENTS.md), and `skills/*/SKILL.md`.
- **Knowledge Base**: Read [knowledge/README.md](./knowledge/README.md) (12 verified docs covering lifecycle, scripting, osquery, patching, API/webhooks, RBAC, troubleshooting, glossary, and gotchas).

## Structure

```text
.
├── LICENSE                          # MIT License
├── AGENTS.md                        # Always-on rules for coding agents
├── CONTRIBUTING.md                  # Human-facing mirror of AGENTS.md
├── THIRD_PARTY_NOTICES.md           # Third-party license attributions & vendor spec policy
├── plugin.json                      # Antigravity plugin manifest (installable as a bundle)
├── assets/logo.svg                  # Square plugin icon (transparent background)
├── .agents/skills.json              # Exposes top-level skills/ in workspace mode
├── rules/AGENTS.md                  # Plugin-scoped always-on safety rules
├── skills/                          # On-demand skills (script authoring, API/blueprints, knowledge)
├── pyproject.toml + uv.lock         # uv run --offline (Python 3.11+ stdlib-first)
├── tests/                           # Offline structure & plugin manifest unittest suite
├── docs/                            # Human guides + auto-generated CATALOG.md
├── api/
│   ├── LevelRmm/                    # PowerShell 5.1 & 7+ API v2 module (35 functions) & webhook HMAC
│   ├── schema/                      # Update-OpenApiSpec.ps1 to fetch Level.io OpenAPI v2 JSON locally (gitignored)
│   ├── mcp/                         # Evaluation & template config for pbozzay/level-mcp (MIT)
│   └── examples/                    # 6 runnable CLI scripts (device export, alerts, stale, updates, audit, webhook)
├── blueprints/
│   ├── automations/                 # Declarative automation specs (incl. onboarding, Wake-on-LAN)
│   ├── monitors/                    # Baseline & specialized monitor policy specs
│   └── custom-fields/               # Organization -> Group -> Device & Tag-Gate schemas
├── knowledge/                       # Verified Level.io reference docs, runbooks, glossary & gotchas
├── schemas/                         # JSON Schemas for script metadata & blueprints
├── scripts/
│   ├── _templates/                  # Starter .ps1 and .meta.json template
│   └── windows/                     # diagnostics, inventory, maintenance, remediation, security, software
├── tools/
│   ├── New-LevelScript.ps1          # Human scaffolder for endpoint scripts & .meta.json
│   ├── New-LevelBlueprint.ps1       # Human scaffolder for blueprints
│   ├── LevelScriptHelpers.ps1       # Clean-room Tag-Gate & concurrent-run lock helpers
│   ├── build_catalog.py             # Auto-generates docs/CATALOG.md (--check for CI)
│   ├── mock_level_api.py            # Offline loopback mock Level.io REST API v2 server
│   ├── validate_repo.py             # Offline validator (BOM, LF, secrets, schemas, IDs, links, skills)
│   ├── Test-LevelApiOffline.ps1     # Loopback E2E integration tests against mock_level_api.py
│   └── Test-Repo.ps1                # PowerShell AST parse, unit tests & PSScriptAnalyzer runner
├── .github/workflows/ci.yml         # CI: validator, catalog check, ShellCheck, PS 5.1 & PS 7
├── PSScriptAnalyzerSettings.psd1    # Compatibility & security lint rules (PS 5.1 + 7.4)
└── .env.example                     # Environment variable template (never commit .env)
```

## Quick Start

### Generate, Validate & Test Locally

```powershell
# Regenerate human-browsable catalog after adding scripts, blueprints, or API functions
uv run --offline python tools\build_catalog.py

# Validate repo hygiene, schemas, duplicate IDs, relative links, and skills
uv run --offline python tools\validate_repo.py

# AST parse, unit tests, and optional PSScriptAnalyzer
powershell.exe -NoProfile -ExecutionPolicy Bypass -File tools\Test-Repo.ps1
```

### Scaffold New Content (No AI Required)

```powershell
# New endpoint script
powershell.exe -NoProfile -ExecutionPolicy Bypass -File tools\New-LevelScript.ps1 `
  -Name 'Get-ExampleCheck' -Category 'diagnostics' -Description 'Checks example endpoint state.'

# New blueprint
powershell.exe -NoProfile -ExecutionPolicy Bypass -File tools\New-LevelBlueprint.ps1 `
  -Id 'example-monitor' -Kind 'monitor_policy' -Name 'Example Monitor' -Description 'Checks example endpoint health.'
```

### Use the REST API v2 Module

```powershell
$env:LEVEL_API_KEY = 'your_api_key_here'
Import-Module .\api\LevelRmm\LevelRmm.psd1 -Force
Connect-LevelApi
Get-LevelDevice | Select-Object -First 5
Disconnect-LevelApi
```

## Security Hygiene

- Never commit `.env`, API keys, webhook secrets, live agent `--key` values, `downloads.level.io` enrollment commands, or exported device CSV/JSON files.
- `exports/`, `logs/`, `secrets/`, and `.env` are gitignored, and `tools/validate_repo.py` scans for common secret patterns.
