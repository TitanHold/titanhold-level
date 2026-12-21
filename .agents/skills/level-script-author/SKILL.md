---
name: level-script-author
description: >-
  Use this skill when creating, modifying, reviewing, or debugging Level.io RMM
  endpoint scripts and their companion `.meta.json` files in this repository.
---

# Level.io Endpoint Script Authoring

Follow this procedure whenever adding or updating a script under `scripts/`.

## Steps

1. **Review invariants and templates**:
   - Read [scripting-and-variables.md](../../../knowledge/scripting-and-variables.md) and [gotchas.md](../../../knowledge/gotchas.md) for current Level.io execution rules.
   - Start from [template.ps1](../../../scripts/_templates/template.ps1) and [template.meta.json](../../../scripts/_templates/template.meta.json).
2. **Place files in the right category**:
   - Windows PowerShell scripts live at `scripts/windows/<category>/<Verb-Noun>.ps1` with companion `<Verb-Noun>.meta.json`.
   - Categories: `diagnostics`, `inventory`, `maintenance`, `remediation`, `security`, `software`.
3. **Ensure PowerShell 5.1 & 7 compatibility**:
   - Avoid PS7-only syntax (`??`, `?.`, ternary, `&&`/`||`), `[Convert]::ToHexString`, `[RandomNumberGenerator]::Fill`, and `ConvertFrom-Json -AsHashtable`.
   - Save as BOM-free UTF-8 with LF line endings.
4. **Enforce Level.io runtime safety**:
   - Use `Set-StrictMode -Version Latest` and `$ErrorActionPreference = 'Stop'` inside `try`/`catch`.
   - Emit explicit `exit 0` (success) or non-zero (`exit 1` / `exit 2`) exit codes.
   - Assume `LOCAL SYSTEM` execution unless `run_as` is `current_user`.
   - Guard all `{{VariableName}}` inputs as untrusted strings (validate with regex/allowlists; never pass to `Invoke-Expression`).
   - Support `-DryRun` / `-WhatIf` for mutating scripts (`"mutates_system": true`).
   - Keep expected runtime below 100 seconds or set `timeout_seconds` explicitly in `.meta.json`.
5. **Document metadata accurately**:
   - Populate every required field in [script-meta.schema.json](../../../schemas/script-meta.schema.json), matching `script_path` (repo-relative POSIX path), `variables`, `exit_codes`, and `tags`.
6. **Validate**:
   - Run `python tools/build_catalog.py` (updates `docs/CATALOG.md` when scripts or metadata change)
   - Run `python tools/validate_repo.py`
   - Run `powershell.exe -NoProfile -ExecutionPolicy Bypass -File tools/Test-Repo.ps1`
   - If the script reads local system state safely (read-only), smoke-test it locally with `powershell.exe` before finalizing.
