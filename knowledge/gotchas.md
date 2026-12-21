# Level.io & Windows RMM Gotchas

Living log of sharp edges discovered during scripting, API integration, and fleet ops.

| Area | Pitfall | Mitigation |
| :--- | :--- | :--- |
| API Auth | Sending `Authorization: Bearer <key>` fails authentication. | Send the raw API key: `Authorization: <key>`. |
| API Pagination | Assuming `page=` or `offset=` returns additional pages. | Use cursor pagination: `limit=100`, `starting_after=<last_id>`, loop while `has_more` is `true`. |
| Webhooks | Parsing JSON then re-serializing before checking `X-Level-Signature`. | Compute HMAC-SHA256 over the exact raw request body bytes; compare `sha256=<lowercase_hex>` in constant time. |
| Script Exit Codes | PowerShell non-terminating errors still exit with `0`, so Level marks failed runs green. | Use `$ErrorActionPreference = 'Stop'` inside `try`/`catch` and explicitly call `exit 0` / `exit 1`. |
| Script Timeouts | Default action timeout is **100 seconds**; long patching/cleanup tasks fail silently at the deadline. | Bound runtime or increase **Timeout (in seconds)** in the UI and match `timeout_seconds` in `.meta.json`. |
| Variable Substitution | `{{VariableName}}` substitutes text *before* PowerShell parses the script; single quotes or subexpressions in values can cause injection/syntax errors. | Validate/allowlist substituted values strictly; never interpolate untrusted text into `Invoke-Expression`. |
| PowerShell 5.1 vs 7 | Separate ExecutionPolicy registry hives and incompatible syntax (`??`, `&&`, `[Convert]::ToHexString`). | Test with `powershell.exe` 5.1 and `pwsh` 7, run `PSScriptAnalyzer` `PSUseCompatibleSyntax` for `5.1` and `7.4`. |
| `LOCAL SYSTEM` Scope | `CurrentUser` policy and `HKCU:` point to `systemprofile`, not the interactive user. | Use `-Scope Process` for session policy bypass and target `HKEY_USERS\<SID>` explicitly when needed. |
| WinGet under `SYSTEM` | `winget.exe` is normally missing from `LOCAL SYSTEM`'s `PATH`. | Locate it dynamically under `C:\Program Files\WindowsApps\Microsoft.DesktopAppInstaller_*_8wekyb3d8bbwe\winget.exe`. |
| PowerShell 5.1 UTF-8 | `Set-Content -Encoding UTF8` adds a UTF-8 BOM, breaking strict JSON/YAML/Python parsers. | Write BOM-free UTF-8 via `[IO.File]::WriteAllText($path, $text, (New-Object System.Text.UTF8Encoding $false))`. |
| PowerShell 5.1 `@($genericList)` | Wrapping `System.Collections.Generic.List[object]` in `@(...)` can throw `Argument types do not match` in `PSEnumerableBinder.MaybeDebase`. | Call `$list.ToArray()` instead of `@($list)`. |
| Custom Field Loops | Updating a custom field inside an automation triggered by **Custom Field Changed** can re-trigger itself. | Add explicit trigger/action guard conditions (e.g., compare prior vs target state or use a separate status field). |
| Secrets Hygiene | Committing a tenant enrollment one-liner (`downloads.level.io/...`) or API key exposes tenant access. | Never paste live enrollment URLs, keys, or CSV exports into tracked files; rely on `.gitignore` and `tools/validate_repo.py`. |
