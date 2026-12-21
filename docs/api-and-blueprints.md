# API, Webhooks & Blueprints (Human Guide)

Human equivalent of `.agents/skills/level-api-and-blueprints/SKILL.md`.

## 1. Using the Level.io REST API v2 CLI

Set your API key in the current PowerShell session (never commit keys):

```powershell
$env:LEVEL_API_KEY = 'your_api_key_here'
Import-Module .\api\LevelRmm\LevelRmm.psd1 -Force
Connect-LevelApi
Get-LevelDevice -Limit 20 -TotalLimit 20 | Select-Object id, hostname, last_seen_at
Disconnect-LevelApi
```

Key reminders:
- `-Limit` sets the per-page size (max `100`); use `-TotalLimit` to cap the total number of returned devices across paginated requests.
- `api/LevelRmm` sends the **raw API key** in `Authorization` (**no `Bearer ` prefix**).
- Start with a **Read-Only** API key when exploring or reporting.
- Mutating functions (`New-*`, `Update-*`, `Remove-*`, `Set-*`, `Add-*`, `Resolve-LevelAlert`, `Invoke-LevelAutomationWebhook`) support `-WhatIf` and `-Confirm`.
- Runnable reporting scripts under `api/examples/` write output to gitignored `exports/`.

## 2. Debugging Outbound Webhook Signatures

Verify an `X-Level-Signature` header locally against the raw payload bytes:

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File api\examples\Test-WebhookPayload.ps1 `
  -PayloadPath .\sample-body.json `
  -SignatureHeader 'sha256=...'
```

Never parse and re-serialize JSON before computing HMAC-SHA256.

## 3. Refreshing the OpenAPI v2 Spec

Pull and compare Level.io's official OpenAPI v2 JSON:

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File api\schema\Update-OpenApiSpec.ps1 -CheckOnly
```

Drop `-CheckOnly` to update `api/schema/level-v2-rest-api.json` cleanly (LF, BOM-free UTF-8).

## 4. Creating a Declarative Blueprint

Scaffold a new blueprint matching [blueprint.schema.json](../schemas/blueprint.schema.json):

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File tools\New-LevelBlueprint.ps1 `
  -Id 'my-monitor-policy' `
  -Kind 'monitor_policy' `
  -Name 'My Monitor Policy' `
  -Description 'Monitors baseline service state and alerts on non-zero exits.'
```

Then fill in `spec` and `ui_setup_steps`, regenerate `docs/CATALOG.md`, and run validators:

```powershell
uv run --offline python tools\build_catalog.py
uv run --offline python tools\validate_repo.py
```
