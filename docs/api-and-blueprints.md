# API, Webhooks & Blueprints (Human Guide)

Human equivalent of `skills/level-api-and-blueprints/SKILL.md`.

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

## 3. Fetching / Refreshing the OpenAPI v2 Spec

Level.io's proprietary OpenAPI v2 JSON is not vendored in this repository. Download a local gitignored copy (`api/schema/level-v2-rest-api.json`, normalized to LF, BOM-free UTF-8) directly from Level.io:

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File api\schema\Update-OpenApiSpec.ps1
```

Once downloaded locally, pass `-CheckOnly` to compare upstream drift against your local copy without overwriting it.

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

## 5. Offline Testing with the Mock API v2 Server

No live `LEVEL_API_KEY` is required to test `LevelRmm`, `api/examples/*.ps1`, pagination, `429`/`5xx` `Retry-After` backoff, `DELETE` JSON-body framing, or webhook HMAC verification:

```powershell
# Automated E2E loopback test suite (PS 5.1 & 7+ compatible)
powershell.exe -NoProfile -ExecutionPolicy Bypass -File tools\Test-LevelApiOffline.ps1

# Standalone Python stdlib mock server self-test
uv run --offline python tools\mock_level_api.py --self-test

# Interactive mock server on http://127.0.0.1:8787/v2
uv run --offline python tools\mock_level_api.py --port 8787
```

In a second shell pointing at the interactive server:

```powershell
$env:LEVEL_API_BASE_URL = 'http://127.0.0.1:8787/v2'
$env:LEVEL_API_KEY = 'your_mock_rw_key'
$env:LEVEL_API_ALLOW_INSECURE_LOOPBACK = '1'
Import-Module .\api\LevelRmm\LevelRmm.psd1 -Force
Connect-LevelApi -AllowInsecureLoopback
Get-LevelDevice
Disconnect-LevelApi
```

Plain HTTP is strictly limited to loopback hosts (`127.0.0.1`, `localhost`, `::1`) with explicit opt-in (`-AllowInsecureLoopback` or `LEVEL_API_ALLOW_INSECURE_LOOPBACK=1`). Pass `--ro-blocks-recovery-keys` to simulate a tenant where read-only API keys cannot retrieve `include_recovery_keys=true`.
