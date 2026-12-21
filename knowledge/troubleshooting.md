# Level.io Troubleshooting Runbooks

Last verified: **2026-12-21**.

## 1. Endpoint Shows Offline

1. Run local agent diagnostics (elevated PowerShell):
   ```powershell
   powershell.exe -NoProfile -ExecutionPolicy Bypass -File scripts\windows\diagnostics\Get-LevelAgentHealth.ps1
   ```
   (Runs `& 'C:\Program Files\Level\level.exe' --check` and inspects the `Level` / `Level Agent Service` Windows service.)
2. Verify outbound TCP **443** reachability to `online.level.io`, `agents.level.io`, and `downloads.level.io`:
   ```powershell
   powershell.exe -NoProfile -ExecutionPolicy Bypass -File scripts\windows\diagnostics\Get-NetworkDiagnostics.ps1
   ```
3. Check TLS inspection / proxy / EDR blocks against `C:\Program Files\Level\level.exe`.
4. If the agent install is corrupted, run `& 'C:\Program Files\Level\level.exe' --action uninstall`, wait for `level` to exit, remove `C:\Program Files\Level`, and redeploy using the console installer command (see [agent-lifecycle.md](./agent-lifecycle.md)).

## 2. Script Marked "Succeeded" When It Actually Failed

- Cause: Non-terminating PowerShell errors leave exit code `0`.
- Fix: Wrap script body in `try { ... exit 0 } catch { Write-Error ...; exit 1 }` with `$ErrorActionPreference = 'Stop'` and `Set-StrictMode -Version Latest`.

## 3. Script Works Interactively but Fails in Level.io

Check the top four `LOCAL SYSTEM` differences:
- **`winget.exe` not found** → Resolve dynamically under `C:\Program Files\WindowsApps\Microsoft.DesktopAppInstaller_*_8wekyb3d8bbwe\`.
- **`HKCU:` missing user settings** → Under `SYSTEM`, `HKCU:` is `S-1-5-18`, not the logged-on user. Target `HKEY_USERS\<SID>` if required.
- **ExecutionPolicy error** → PS 5.1 and PS 7 use separate ExecutionPolicy hives; `CurrentUser` applies to `systemprofile`. Pass `-ExecutionPolicy Bypass` to the process invocation.
- **Mapped drives / network share denied** → Use UNC paths and computer-account permissions, not user-mapped drive letters.

## 4. Script Times Out

- Default Level.io action timeout is **100 seconds**.
- Check `timeout_seconds` in the script's `.meta.json` and raise **Timeout (in seconds)** in Level.io's action panel (e.g., `DISM`/`SFC` = `900s`, `winget upgrade --all` = `600s`).

## 5. REST API Errors (`401`, `429`, Double `/v2`)

- **`401 Unauthorized`**: Ensure `Authorization` contains the **raw API key** with **no `Bearer ` prefix**, and confirm the key is not revoked.
- **`404 Not Found` on `level-mcp`**: Set `LEVEL_API_BASE_URL=https://api.level.io` (**no `/v2`**) for `level-mcp`, vs `https://api.level.io/v2` for `api/LevelRmm`.
- **`429 Too Many Requests`**: `Invoke-LevelApiRequest` retries automatically with `Retry-After` / exponential backoff; reduce polling frequency if sustained.

## 6. Webhook Signature Verification Fails

1. Verify you hashed the **exact raw HTTP request body bytes** — do not parse/re-serialize JSON.
2. Confirm header format is `sha256=<lowercase hex>` (no uppercase hex, no missing `sha256=` prefix).
3. Test locally with [Test-WebhookPayload.ps1](../api/examples/Test-WebhookPayload.ps1).
