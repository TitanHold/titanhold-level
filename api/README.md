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

## Important Details

- Base URL defaults to `https://api.level.io/v2` (override via `$env:LEVEL_API_BASE_URL` or `Connect-LevelApi -BaseUrl`).
- The API key is sent as a **raw `Authorization` header** with **no `Bearer ` prefix**.
- `Get-LevelPagedList` uses cursor pagination (`limit` ≤ 100, `starting_after`, `has_more`).
- `Invoke-LevelApiRequest` retries `429` and transient `5xx` errors with exponential backoff (respecting `Retry-After`).
- `Test-LevelWebhookSignature` verifies `X-Level-Signature` (`sha256=<lowercase hex>`) over raw bytes using constant-time comparison compatible with PowerShell 5.1 and 7+.
- Module `v0.2.0` covers all `21` paths (`36` operations) in the official OpenAPI v2 spec (`api/schema/level-v2-rest-api.json`). All mutating cmdlets support `-WhatIf` / `-Confirm`.
- See [knowledge/api-and-webhooks.md](../knowledge/api-and-webhooks.md) for the full endpoint matrix and webhook docs.
