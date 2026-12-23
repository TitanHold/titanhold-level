# Level.io RMM Repository Rules (`AGENTS.md`)

This is an open-source TitanHold.ca toolkit and Antigravity plugin repository containing Level.io RMM endpoint scripts, REST API v2 tooling, declarative blueprints, knowledge base docs, and Antigravity workflow skills.

## Repository Layout

- `scripts/windows/<category>/` — Production Windows PowerShell scripts (`.ps1`) paired with metadata (`.meta.json`). Future platforms go under `scripts/macos/` or `scripts/linux/`.
- `scripts/_templates/` — Starter `.ps1` and `.meta.json` templates.
- `api/LevelRmm/` — PowerShell 5.1 & 7 compatible module for Level.io REST API v2 and webhook HMAC verification.
- `api/examples/` — Runnable API example/reporting scripts writing generated output to gitignored `exports/`.
- `blueprints/` — Declarative JSON specifications for automations, monitor policies, and custom field schemas.
- `knowledge/` — Verified Level.io RMM documentation notes, system variables, API references, and gotchas.
- `schemas/` — JSON Schemas (`script-meta.schema.json`, `blueprint.schema.json`).
- `docs/` — Human-accessible equivalents of all agent skills, plus auto-generated `docs/CATALOG.md` (see `CONTRIBUTING.md`).
- `tools/` — Offline validators (`validate_repo.py`), catalog generator (`build_catalog.py`), scaffolders (`New-LevelScript.ps1`, `New-LevelBlueprint.ps1`), reusable helpers (`LevelScriptHelpers.ps1`), offline mock API v2 server (`mock_level_api.py`, `Test-LevelApiOffline.ps1`), and PowerShell checks (`Test-Repo.ps1`).
- `skills/` — On-demand Antigravity skills (exposed in workspace mode via `.agents/skills.json`) for authoring scripts, API/blueprints, and curating knowledge.
- `rules/AGENTS.md` — Concise plugin-scoped always-on safety rules.
- `tests/` — Offline Python `unittest` checks (`test_repo_structure.py`).

## Mandatory Engineering Invariants

0. **Git SHA-256 Object Format**:
   - This repository uses **Git SHA-256** (`64`-character commit IDs). Never hardcode 40-character SHA-1 commit regexes or lengths in tooling or CI.

1. **PowerShell 5.1 & 7 Dual Compatibility**:
   - All `.ps1`, `.psm1`, and `.psd1` files must parse and run cleanly on **both** Windows PowerShell 5.1 (`powershell.exe`) and PowerShell 7+ (`pwsh.exe`).
   - Do **not** use PS7-only syntax or .NET Core-only APIs: no `&&` / `||` pipeline chains, no `??` / `?.` / ternary `? :`, no `[Convert]::ToHexString`, no `[RandomNumberGenerator]::Fill`, no `[CryptographicOperations]::FixedTimeEquals`, no `ConvertFrom-Json -AsHashtable`.
   - Use BOM-free UTF-8 encoding and LF line endings (`.editorconfig` / `.gitattributes`).

2. **Level.io Script Conventions**:
   - Always exit explicitly with `exit 0` (success) or non-zero (`exit 1`, `exit 2`, etc.) on failure. Implicit exit `0` causes Level.io to mark failed runs as succeeded.
   - Use `Set-StrictMode -Version Latest` and explicit `$ErrorActionPreference` / `try`/`catch` handling.
   - Assume scripts run under **`LOCAL SYSTEM`** unless `.meta.json` specifies `current_user`. Do not assume interactive `HKCU`, `CurrentUser` ExecutionPolicy, user `PATH` entries (such as WinGet), or mapped network drives exist under `LOCAL SYSTEM`.
   - When embedding Level.io `{{VariableName}}` placeholders, treat substituted values as **untrusted strings** — validate format/allowlists before passing to commands, paths, or dynamic expressions to prevent quote/command injection during pre-execution substitution.
   - Keep runtime comfortably under Level.io's **100-second default timeout** (or document the required higher timeout in `.meta.json`).
   - Every script under `scripts/` must have a matching `<ScriptName>.meta.json` conforming to `schemas/script-meta.schema.json`.
   - Mutating scripts (`"mutates_system": true`) should support `-WhatIf` or a `-DryRun` flag wherever practical.

3. **Level.io API & Security Hygiene**:
   - **Never commit secrets**: no API keys, webhook secrets, passwords, tenant IDs, client hostnames, or exported CSVs/JSONs. Use `.env` (gitignored) or environment variables (`LEVEL_API_KEY`, `LEVEL_WEBHOOK_SECRET`).
   - Level.io API v2 base URL is `https://api.level.io/v2`. Send the raw API key in the `Authorization` header with **no `Bearer ` prefix**.
   - Never print, log, or embed `Authorization` headers or secret values in error messages.
   - Verify outbound Level.io webhooks using `X-Level-Signature` (`sha256=<lowercase hex HMAC-SHA256>`) over the **raw request bytes** using a constant-time comparison.

4. **Knowledge Grounding**:
   - Cite official `level.io` / `developers.level.io` sources when adding facts to `knowledge/`.
   - Mark any tenant-specific or unverified behavior explicitly as **Unverified / Confirm in Tenant** rather than guessing.

5. **Validation Before Finishing**:
   - Run `python tools/build_catalog.py` (or `uv run --offline python tools/build_catalog.py` if `python` is unavailable) after adding, renaming, or updating scripts, blueprints, or `LevelRmm` exports.
   - Run `python tools/validate_repo.py` (or `uv run --offline python tools/validate_repo.py` if `python` is unavailable) and `powershell.exe -NoProfile -ExecutionPolicy Bypass -File tools/Test-Repo.ps1` after edits.
   - When `PSScriptAnalyzer` is available, `Test-Repo.ps1` runs it automatically using `PSScriptAnalyzerSettings.psd1`.
