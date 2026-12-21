# Authoring Endpoint Scripts (Human Guide)

Human equivalent of `.agents/skills/level-script-author/SKILL.md`.

## Quick Start (Scaffolder)

Generate a new script and companion `.meta.json` from `_templates/`:

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File tools\New-LevelScript.ps1 `
  -Name 'Get-ExampleCheck' `
  -Category 'diagnostics' `
  -Description 'Checks example endpoint state and emits structured JSON.'
```

Pass `-MutatesSystem` if the script modifies the endpoint (adds a `-DryRun` flag reminder).

## Authoring Checklist

1. **Choose the right folder**: `scripts/windows/<category>/<Verb-Noun>.ps1` where `<category>` is `diagnostics`, `inventory`, `maintenance`, `remediation`, `security`, or `software`.
2. **PowerShell 5.1 & 7+ dual compatibility**:
   - No `&&`, `||`, `??`, `?.`, ternary `? :`, `[Convert]::ToHexString`, `[RandomNumberGenerator]::Fill`, `[CryptographicOperations]::FixedTimeEquals`, or `ConvertFrom-Json -AsHashtable`.
   - Call `$list.ToArray()` instead of `@($genericList)` in PS 5.1 (see [gotchas.md](../knowledge/gotchas.md)).
   - Use approved PowerShell verbs, singular function nouns, and `SupportsShouldProcess` on helper functions using state-changing verbs (`Set-`, `New-`, `Remove-`, `Update-`).
   - Save as **BOM-free UTF-8** with **LF** line endings.
3. **Level.io runtime safety**:
   - Start with `Set-StrictMode -Version Latest` and `$ErrorActionPreference = 'Stop'`.
   - Always call explicit `exit 0` (success) or non-zero (`exit 1`, `exit 2`).
   - Assume **`LOCAL SYSTEM`** execution unless `run_as` is `current_user`.
   - Treat `{{VariableName}}` values as untrusted strings (validate with allowlists/regex; never pass to `Invoke-Expression`). When wrapping a `param()` script in Level.io, bind placeholders with a single-quoted here-string (`@' ... '@`) followed by strict regex/allowlist validation — never place `{{VariableName}}` directly inside `param([string]$X = '{{var}}')`. See [scripting-and-variables.md](../knowledge/scripting-and-variables.md) for the full pattern and `cf_` custom field prefix convention.
   - Provide `-DryRun` on mutating scripts (and `-CheckOnly` for drift monitors).
   - Keep runtime under **100 seconds** or set `timeout_seconds` explicitly in `.meta.json`.
4. **Keep metadata complete**: Verify every field in `<ScriptName>.meta.json` matches [script-meta.schema.json](../schemas/script-meta.schema.json).

## Verify & Regenerate Catalog

```powershell
uv run --offline python tools\build_catalog.py
uv run --offline python tools\validate_repo.py
powershell.exe -NoProfile -ExecutionPolicy Bypass -File tools\Test-Repo.ps1
```

Smoke-test read-only scripts or pass `-DryRun` locally before pushing. CI validates Python hygiene, PowerShell 5.1, PowerShell 7+, and `PSScriptAnalyzer` on every push and PR.
