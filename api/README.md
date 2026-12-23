# Level.io REST API v2 Tooling

PowerShell 5.1 & 7+ module (`api/LevelRmm/`) and runnable examples for querying Level.io Public REST API v2 and verifying outbound webhooks.

## Quick Start

Set your API key in the current PowerShell session (never commit keys):

```powershell
$env:LEVEL_API_KEY = 'your_api_key_here'
Import-Module .\api\LevelRmm\LevelRmm.psd1 -Force
Connect-LevelApi
Get-LevelDevice | Select-Object -First 5
Disconnect-LevelApi
```

Or run an example script:

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\api\examples\Export-DeviceInventory.ps1 -Format json
```

Generated exports go to `exports/`, which is gitignored.

## Example CLI Scripts (`api/examples/`)

- `Export-DeviceInventory.ps1` — Paginates `/v2/devices` to JSON/CSV under `exports/`.
- `Get-OpenAlertsReport.ps1` — Lists alerts from `/v2/alerts` (JSON or table).
- `Get-StaleDevicesReport.ps1` — Finds devices not seen in `-DaysStale` days and exports to `exports/`.
- `Get-PendingUpdatesReport.ps1` — Queries `/v2/updates` with optional `-DeviceId`, `-Status`, `-Category`.
- `Get-ActivityAuditReport.ps1` — Queries `/v2/activities` audit trail.
- `Test-WebhookPayload.ps1` — Verifies a raw payload file against `X-Level-Signature` using `LEVEL_WEBHOOK_SECRET`.

## Fetching / Refreshing the OpenAPI Spec

Level.io's proprietary OpenAPI v2 JSON is not vendored in this repository (see [api/schema/README.md](./schema/README.md)). Fetch a local gitignored copy (`api/schema/level-v2-rest-api.json`) directly from Level.io:

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\api\schema\Update-OpenApiSpec.ps1
```

Once fetched locally, pass `-CheckOnly` to check for upstream drift without overwriting the file.

## Important Details

- Base URL defaults to `https://api.level.io/v2` (override via `$env:LEVEL_API_BASE_URL` or `Connect-LevelApi -BaseUrl`).
- The API key is sent as a **raw `Authorization` header** with **no `Bearer ` prefix**.
- `Get-LevelPagedList` uses cursor pagination (`limit` ≤ 100, `starting_after`, `has_more`).
- `Invoke-LevelApiRequest` retries `429` and transient `5xx` errors with exponential backoff (respecting `Retry-After`).
- `Test-LevelWebhookSignature` verifies `X-Level-Signature` (`sha256=<lowercase hex>`) over raw bytes using constant-time comparison compatible with PowerShell 5.1 and 7+.
- Module `v0.3.1` covers all `21` paths (`36` operations) in Level.io's official OpenAPI v2 specification (fetch locally via `api/schema/Update-OpenApiSpec.ps1`). All mutating cmdlets support `-WhatIf` / `-Confirm`.
- See [knowledge/api-and-webhooks.md](../knowledge/api-and-webhooks.md) for the full endpoint matrix and webhook docs.

## Offline Testing (Dummy Loopback API v2 Server)

Test `LevelRmm` and all `api/examples/*.ps1` scripts completely offline without a live tenant or API key:

```powershell
# Run the full automated loopback integration test suite (starts/stops mock server automatically)
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\tools\Test-LevelApiOffline.ps1

# Or run the mock server interactively for manual testing
uv run --offline python .\tools\mock_level_api.py --port 8787
```

Plain HTTP is accepted **only** for loopback hosts (`127.0.0.1`, `localhost`, `::1`) when `-AllowInsecureLoopback` is passed to `Connect-LevelApi` / `Invoke-LevelAutomationWebhook` or `$env:LEVEL_API_ALLOW_INSECURE_LOOPBACK = '1'` is set. Non-loopback `http://` URLs are always rejected.
