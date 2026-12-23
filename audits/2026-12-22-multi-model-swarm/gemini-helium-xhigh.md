# Security, Architecture & Invariant Audit — `titanhold-level`

## 1. Header Metadata

| Field | Value |
| :--- | :--- |
| **Model ID** | `gemini-helium-xhigh` |
| **Audit Date** | `2026-12-22` |
| **Repository** | `titanhold-level` (`adpaolucci/titanhold-level`) |
| **Commit (`HEAD`, SHA-256)** | `5d97bbd76e2c21fa40e215a9bc7a0c92280b1824726f98b6c67b80d0bac40717` |
| **Executive Verdict** | **CONDITIONAL GO** |
| **Overall Score** | **84 / 100** |

> Independent read-only audit conducted directly from source at `HEAD`. Automated PowerShell execution (`pwsh`/`powershell.exe`) and `shellcheck` were unavailable on this Linux host; PowerShell and shell files were audited statically alongside read-only execution of Python validation and unit tests.

## 2. Executive Summary & Audit Scope

`titanhold-level` is a well-structured internal operations repository containing Windows PowerShell endpoint scripts (paired with `.meta.json` descriptors), a PowerShell 5.1/7+ compatible REST API v2 module (`api/LevelRmm`), declarative JSON blueprints, knowledge base docs, Antigravity skills, an offline loopback mock API v2 server, and CI checks.

Baseline checks executed read-only with `PYTHONDONTWRITEBYTECODE=1`:
- `uv run --offline python tools/validate_repo.py` — **PASS** (`OK: validated 180 file(s) with 0 errors.`)
- `uv run --offline python -m unittest discover -s tests -v` — **PASS** (`Ran 4 tests in 0.254s`)
- Parity cross-check (`api/schema/level-v2-rest-api.json` vs `LevelRmm.psd1` / `LevelRmm.psm1`) — **21 paths / 36 operations**, **35 exported functions**, zero drift between `.psd1` and `Export-ModuleMember`.

Scope inspected:
- Module & API examples: `api/LevelRmm/LevelRmm.psd1`, `api/LevelRmm/LevelRmm.psm1`, `api/schema/Update-OpenApiSpec.ps1`, `api/examples/*.ps1`, `api/mcp/README.md`, `.env.example`.
- Tooling & CI: `tools/LevelScriptHelpers.ps1`, `tools/validate_repo.py`, `tools/build_catalog.py`, `tools/mock_level_api.py`, `tools/Test-Repo.ps1`, `tools/Test-LevelApiOffline.ps1`, `tools/New-LevelScript.ps1`, `tools/New-LevelBlueprint.ps1`, `.github/workflows/ci.yml`, `tests/test_repo_structure.py`, `PSScriptAnalyzerSettings.psd1`.
- Endpoint scripts & templates: `scripts/_templates/template.ps1`, automated static scan across all `scripts/windows/**/*.ps1`, and full line-by-line review of security, remediation, maintenance, software, diagnostics, and inventory scripts.
- Governance & metadata: `plugin.json`, `.agents/skills.json`, `rules/AGENTS.md`, `skills/*/SKILL.md`, `blueprints/**/*.json`, `knowledge/api-and-webhooks.md`.

No Critical or High vulnerabilities were identified. Four Medium findings (`L-01` through `L-04`) cover URL/path normalization bypasses, `-BaseUrl` credential redirection during active sessions, lockfile reparse-point checking/error masking, and unhardened OpenAPI spec fetching. The repo merits **CONDITIONAL GO** for internal operations, with `L-01`–`L-04` and live Windows PS 5.1/7+ CI verification (including the open `F-32` `DELETE` body check) tracked before broad unattended rollout.

## 3. Findings Summary Table

| ID | Severity | Category | File(s) | Summary |
| :--- | :--- | :--- | :--- | :--- |
| `L-01` | Medium | Security / Path Traversal | `api/LevelRmm/LevelRmm.psm1` | Path guard regex misses mixed percent-encoded dot-segments (`%2e.`, `.%2e`), double encoding (`%252e%252e`), and DEL (`\x7F`). |
| `L-02` | Medium | Security / Auth Header Exfiltration | `api/LevelRmm/LevelRmm.psm1` | `-BaseUrl` override on `Invoke-LevelApiRequest` sends the active session's raw `Authorization` API key to any `https://` host without origin matching. |
| `L-03` | Medium | Security / Filesystem Race & Error Masking | `tools/LevelScriptHelpers.ps1` | `Invoke-WithLevelScriptLock` checks `ReparsePoint` on the directory but not on `$lockPath`, and masks all `IOException` errors as `Acquired = $false`. |
| `L-04` | Medium | Security / Supply-Chain Fetch | `api/schema/Update-OpenApiSpec.ps1` | `Invoke-WebRequest` lacks `-MaximumRedirection 0`, size cap, post-redirect host/scheme checks, and raw UTF-8 byte decoding. |
| `L-05` | Low | Security / Secret Redaction | `api/LevelRmm/LevelRmm.psm1` | `Protect-LevelErrorText` does not scrub the active raw API key if echoed in server errors; `Connect-LevelApi` omits control-char validation on keys. |
| `L-06` | Low | Compatibility / TLS 1.3 | `api/LevelRmm/LevelRmm.psm1`, `api/schema/Update-OpenApiSpec.ps1` | Unconditionally OR-ing `Tls12` into `ServicePointManager.SecurityProtocol` overwrites `SystemDefault` (`0`) and disables TLS 1.3 on PS 5.1 (.NET 4.8). |
| `L-07` | Low | Security / Allowlist Bypass | `scripts/windows/security/Get-LocalAdminAudit.ps1` | `-AllowedPrincipals` matches bare `$leafName`, letting an untrusted `EVIL\Admin` principal pass when `Admin` is allowed. |
| `L-08` | Low | Reliability / False Healthy & Cleanup | `scripts/windows/diagnostics/Get-DiskHealthSmart.ps1`, `scripts/windows/security/Get-BitLockerRecoveryStatus.ps1`, `scripts/windows/maintenance/Invoke-TempCleanup.ps1` | Zero disks reports `healthy = true` (`exit 0`); BitLocker omits `FullyEncrypted`/`100%` check; `Invoke-TempCleanup.ps1` swallows `wuauserv` restart errors. |
| `L-09` | Low | Correctness / Localization | `scripts/windows/maintenance/Set-AlwaysOnPowerPolicy.ps1` | Parses English-only `powercfg.exe /a` strings, causing silent `false` detection for Modern Standby and hibernation on non-English Windows locales. |
| `L-10` | Low | Governance / Validator Coverage | `tools/validate_repo.py` | `PS7_SYNTAX_PATTERNS` negative lookbehind skips quoted `&&`/`||` chains and omits multiple PS6/7-only APIs, cmdlet flags, and ternary syntax checks. |
| `L-11` | Low | Correctness / Input & Null Edge Cases | `api/LevelRmm/LevelRmm.psm1`, `scripts/windows/software/Test-WingetPackage.ps1`, `scripts/windows/remediation/Invoke-WakeOnLan.ps1` | `Get-LevelPagedList` crashes on `[null]` items under StrictMode; `Test-WingetPackage.ps1` lacks ID match in stdout; `TryParse` allows `+`/whitespace in IPv4 octets; webhook verifier trims header and does not zero `$keyBytes`. |
| `L-12` | Info | Defense-in-Depth & Open Checks | `api/examples/Export-DeviceInventory.ps1`, `api/examples/Get-StaleDevicesReport.ps1`, `scripts/windows/remediation/Reset-WindowsUpdate.ps1`, `scripts/windows/security/Find-RemoteAccessTools.ps1`, `scripts/windows/security/Get-RdpExposureStatus.ps1`, `scripts/windows/diagnostics/Get-UserAccountsReport.ps1`, `scripts/windows/security/Disable-LocalUserAccount.ps1`, `tools/mock_level_api.py` | CSV formula prefixes unescaped; recursive backup deletion checks reparse only at top level; RAT/RDP/DC audit coverage gaps; mock control routes allow empty-body CSRF; `F-32` (`DELETE` JSON body) pending live API verification. |

## 4. Detailed Findings

### `L-01` — Incomplete Path Traversal & Encoding Guard in `Invoke-LevelApiRequest` (Medium)
- **Location**: `api/LevelRmm/LevelRmm.psm1:279-282` (`Invoke-LevelApiRequest`)
- **Detail**: Path validation checks:
  - `(^|[\\/])\.\.([\\/]|$)`
  - `(?i)%2e%2e|%2f|%5c`
  - `[\x00-\x1F]`
  This misses **mixed percent-encoded dot-segments** such as `/devices/%2e./alerts` or `/devices/.%2e/alerts`, **double-encoded sequences** such as `/%252e%252e/v1/other`, and ASCII DEL (`\x7F`).
- **Concrete Scenario**: Because RFC 3986 treats `.` (`%2e`) as an unreserved character, .NET's `System.UriBuilder` / `System.Uri` normalizes `%2e.` and `.%2e` segments to `..` and collapses them when producing `$uriBuilder.Uri.AbsoluteUri` (`api/LevelRmm/LevelRmm.psm1:326,354`). A caller constructing `-Path "/devices/%2e./automations/webhooks"` bypasses line 279 and reaches an unintended route.
- **Remediation**: Reject `\x7F` (`[\x00-\x1F\x7F]`) and iteratively unescape `$Path` (up to 8 rounds, aborting on depth overflow), rejecting any `%2e`, `%2f`, `%5c`, `%7f`, `%00`-`%1f`, `\`, `?`, `#`, empty segments (`//`), `.`, or `..` at every round. Add `%2e.`, `.%2e`, `%252e%252e`, and `\x7F` negative test cases to `tools/Test-Repo.ps1:171`.

### `L-02` — `-BaseUrl` Override Sends Active Session API Key to Arbitrary Hosts (Medium)
- **Location**: `api/LevelRmm/LevelRmm.psm1:312-318,347-350` (`Invoke-LevelApiRequest`)
- **Detail**: When `-Unauthenticated` is **not** set and `$script:LevelApiSession` is active, passing `-BaseUrl` allows overriding the destination URL to any syntactically valid `https://` origin (passing `Test-AllowedApiBaseUrl`), and line 349 still attaches the session's live raw `Authorization` header.
- **Concrete Scenario**: A wrapper script or diagnostic helper accepting a configurable target URL and calling `Invoke-LevelApiRequest -Method GET -Path '/devices' -BaseUrl $targetUrl` while authenticated leaks the tenant's raw Level.io API key to an attacker-controlled HTTPS server.
- **Remediation**: Restrict `-BaseUrl` override to `-Unauthenticated` calls (e.g., `Invoke-LevelAutomationWebhook`), or require the override scheme, host, and port to match `$script:LevelApiSession.BaseUrl` strictly before attaching `Authorization`.

### `L-03` — Lockfile Reparse-Point Gap and Broad `IOException` Swallowing (Medium)
- **Location**: `tools/LevelScriptHelpers.ps1:139-173` (`Invoke-WithLevelScriptLock`)
- **Detail**: Lines 139–146 verify that `$LockDirectory` is not a `ReparsePoint`, but lines 152–165 open `$lockPath` (`$LockName.lock`) using `FileMode.OpenOrCreate` with `FileOptions.DeleteOnClose` without checking whether `$lockPath` itself already exists as a symlink/junction/reparse point. Furthermore, lines 167–173 catch **all** `[IO.IOException]` exceptions and silently return `Acquired = $false`.
- **Concrete Scenario**:
  1. If a caller overrides `-LockDirectory` to a shared/user-writable location (e.g., a temp folder) and a local user pre-creates `$LockName.lock` as a symbolic link or mount point, a `LOCAL SYSTEM` execution may follow the link and trigger `DeleteOnClose` or overwrite content depending on link type and OS handling.
  2. Disk-full, missing path, or permission/sharing anomalies unrelated to lock contention are misreported as "already locked" (`Acquired = $false`), masking real failures.
- **Remediation**: Before opening `$lockPath`, check `if (Test-Path -LiteralPath $lockPath)` and inspect `Get-Item -LiteralPath $lockPath -Force` to refuse `ReparsePoint` targets and directories (note: small TOCTOU remains on user-writable dirs, so also recommend ACL-restricted SYSTEM-only lock directories). Inspect the `IOException.HResult` (e.g., `0x80070020` `ERROR_SHARING_VIOLATION` / `0x80070021` `ERROR_LOCK_VIOLATION`) to return `Acquired = $false` only on genuine lock contention and rethrow unexpected I/O errors.

### `L-04` — Unhardened Remote OpenAPI Fetch in `Update-OpenApiSpec.ps1` (Medium)
- **Location**: `api/schema/Update-OpenApiSpec.ps1:22-37,67`
- **Detail**: `Invoke-WebRequest -Uri $SourceUrl -UseBasicParsing -TimeoutSec 30 -ErrorAction Stop` (line 34) does not set `-MaximumRedirection 0`, does not enforce a maximum byte size, does not verify the final resolved URI host/scheme after redirects, and decodes `$resp.Content` using PowerShell 5.1's implicit charset heuristics rather than raw UTF-8 bytes from `RawContentStream`. It also overwrites `api/schema/level-v2-rest-api.json` directly (line 67) rather than writing atomically.
- **Concrete Scenario**: A compromised redirect on `SourceUrl` could downgrade `https://` to `http://` or redirect to an internal/arbitrary host, or return a huge response exhausting memory. In PS 5.1, missing `charset=utf-8` headers can silently corrupt non-ASCII descriptions in `level-v2-rest-api.json`.
- **Remediation**: Set `-MaximumRedirection 0` (or validate redirect hops explicitly against an allowlist of HTTPS hosts), cap response bytes before parsing, decode raw bytes via `[Text.Encoding]::UTF8`, validate that `$spec` is an object containing a `paths` object, and write via a sibling temp file + atomic move.

### `L-05` — Incomplete Error Redaction & Late Key Control-Char Validation (Low)
- **Location**: `api/LevelRmm/LevelRmm.psm1:123-132,200-214,385-387`
- **Detail**: `Protect-LevelErrorText` scrubs `/automations/webhooks/{token}` and `http(s)://user@` userinfo, but does not scrub the active raw `$plainKey` if a reverse proxy, WAF, or server error echoes request header text back in `$_.Exception.Message`. Separately, `Connect-LevelApi` checks only `$resolvedKey.Length -eq 0` without rejecting `\r`, `\n`, or other control characters (`[\x00-\x1F\x7F]`).
- **Concrete Scenario**: An intermediary echoing `Authorization: <raw_key>` in an error message exposes the key through thrown exceptions and logs. A trailing newline or control char in `LEVEL_API_KEY` fails late during HTTP header construction instead of at connect time.
- **Remediation**: Pass optional `-ExtraSecrets` (`@($plainKey)`) into `Protect-LevelErrorText` inside `Invoke-LevelApiRequest`'s catch block (matching longest-first literal and URI-escaped forms) before building the exception string. Reject control characters and accidental `Bearer ` prefixes (warn/error) in `Connect-LevelApi`.

### `L-06` — `ServicePointManager.SecurityProtocol` Overwrites `SystemDefault` on PS 5.1 (Low)
- **Location**: `api/LevelRmm/LevelRmm.psm1:216-219,302-305`, `api/schema/Update-OpenApiSpec.ps1:28-31`
- **Detail**: `[System.Net.ServicePointManager]::SecurityProtocol = ... -bor [System.Net.SecurityProtocolType]::Tls12` runs unconditionally when `$PSVersionTable.PSEdition -eq 'Desktop'`. On Windows 10/11 and Server 2022 with .NET Framework 4.7+/4.8, the default value is `0` (`SystemDefault`), which negotiates TLS 1.3 automatically. OR-ing `Tls12` onto `0` sets it strictly to `Tls12`, **disabling TLS 1.3**. Conversely, if legacy `Tls`/`Tls11` were already enabled on an older host, `-bor Tls12` leaves them enabled.
- **Concrete Scenario**: Modern Windows endpoints running PS 5.1 downgrade from TLS 1.3 to TLS 1.2 after loading `LevelRmm`, or retain legacy TLS versions where OS defaults still include them.
- **Remediation**: Guard with `if ([int][System.Net.ServicePointManager]::SecurityProtocol -ne 0)` before OR-ing `Tls12` (and `Tls13` when the enum member exists), preserving `SystemDefault` on modern .NET Framework hosts.

### `L-07` — Bare Leaf-Name Matching in `Get-LocalAdminAudit.ps1` (Low)
- **Location**: `scripts/windows/security/Get-LocalAdminAudit.ps1:87-96`
- **Detail**: Line 92 evaluates `$allowed.Contains($fullName) -or $allowed.Contains($leafName) -or $allowed.Contains([string]$m.SID)`. Matching bare `$leafName` ignores domain/source qualification.
- **Concrete Scenario**: If an operator configures `-AllowedPrincipals 'ITAdmin'` expecting `CONTOSO\ITAdmin`, an unauthorized account `OTHERDOMAIN\ITAdmin` or a local account named `ITAdmin` is erroneously classified as `allowed = $true` and exits `0`.
- **Remediation**: Prefer matching full `DOMAIN\User` or SID; if bare leaf matching is retained for convenience, restrict it to explicit opt-in or local-machine-qualified names (`$env:COMPUTERNAME\$leafName`).

### `L-08` — False-Healthy Zero-Disk Check, Partial BitLocker Check & Silent `wuauserv` Failure (Low)
- **Location**: `scripts/windows/diagnostics/Get-DiskHealthSmart.ps1:15-23,62,67-70`; `scripts/windows/security/Get-BitLockerRecoveryStatus.ps1:33-38`; `scripts/windows/maintenance/Invoke-TempCleanup.ps1:159-163`
- **Detail**:
  1. `Get-DiskHealthSmart.ps1`: If `Get-PhysicalDisk` returns an empty array (e.g., restricted virtual controller), `$hasUnhealthy` stays `$false`, yielding `healthy = true` and `exit 0`.
  2. `Get-BitLockerRecoveryStatus.ps1`: Compliance checks `ProtectionStatus -eq 'On'` and `RecoveryPassword` protector presence, but omits verifying `VolumeStatus -eq 'FullyEncrypted'` / `EncryptionPercentage -eq 100`.
  3. `Invoke-TempCleanup.ps1`: Unlike `Reset-WindowsUpdate.ps1:116-137`, the `finally` block restarts `wuauserv` with `-ErrorAction SilentlyContinue` without waiting for `Running` status or exiting non-zero if restart fails.
- **Remediation**: Fail or emit explicit `status = 'unknown'` with non-zero exit (e.g., `exit 2`) when `disk_count -eq 0`. Require `EncryptionPercentage -eq 100` (or flag `encrypting` as non-compliant) in `Get-BitLockerRecoveryStatus.ps1`. Verify `wuauserv` returns to `Running` in `Invoke-TempCleanup.ps1` and exit `1` if it fails.

### `L-09` — Locale-Dependent `powercfg.exe /a` Parsing (Low)
- **Location**: `scripts/windows/maintenance/Set-AlwaysOnPowerPolicy.ps1:151-154,187-189`
- **Detail**: Both `Test-ModernStandbyState` and `Get-HibernateRegistryState` regex-match English strings (`'The following sleep states are available on this system:'`, `'S0 Low Power Idle'`, `'\bHibernate\b'`).
- **Concrete Scenario**: On non-English Windows installations (e.g., `fr-CA`, `de-DE`, `es-ES`), `modern_standby_detected` and `hibernate_available` silently evaluate to `$false`, weakening drift visibility and hibernate audit accuracy (though `hiberfil_present` and `HibernateEnabled` registry checks still operate).
- **Remediation**: Document English-locale dependency explicitly or supplement with locale-independent APIs (e.g., `powercfg.exe /qh` numeric hex output already used at line 88, WMI/registry `CsEnabled`/`PlatformAoAcOverride`, or `CallNtPowerInformation` P/Invoke `GetPwrCapabilities`).

### `L-10` — Gaps in Static PS 5.1 Compatibility Checks in `validate_repo.py` (Low)
- **Location**: `tools/validate_repo.py:103-125,194-205`
- **Detail**:
  1. `PS7_SYNTAX_PATTERNS` defines `(?<!['"])\s&&\s` and `(?<!['"])\s\|\|\s` (lines 117–118), which intentionally avoids quoted strings inside expressions? Actually, the negative lookbehind checks the character *before* the space, so valid PS7 pipeline chains like `'cmd1' && 'cmd2'` bypass detection.
  2. `BANNED_PS_PATTERNS` / `PS7_SYNTAX_PATTERNS` do not detect `[Convert]::FromHexString`, `ForEach-Object -Parallel`, `Get-Content -AsByteStream`, `Invoke-RestMethod -SkipCertificateCheck` / `-MaximumRetryCount` / `-Authentication`, `Join-Path -AdditionalChildPath`, `Get-Date -AsUTC`, `Select-Object -SkipLast`, `Sort-Object -Top`, `Split-Path -LeafBase`, or ternary `? :`.
- **Concrete Scenario**: On Linux-only PR reviews (or before Windows CI completes), contributors can introduce PS7-only APIs that pass `validate_repo.py`.
- **Remediation**: Expand `BANNED_PS_PATTERNS` and `PS7_SYNTAX_PATTERNS` (and keep full AST validation via `PSScriptAnalyzer`'s `PSUseCompatibleSyntax` in Windows CI, which already runs with `TargetVersions = @('5.1', '7.4')`).

### `L-11` — Edge-Case Robustness & Hygiene Items (Low)
- **Locations**:
  - `api/LevelRmm/LevelRmm.psm1:512-514` (`Get-LevelPagedList`): Accessing `$edgeItem.PSObject.Properties['id']` throws under `Set-StrictMode -Version Latest` if the API returns `[null]` as the edge element of `data`. Guard with `if ($null -eq $edgeItem)`.
  - `scripts/windows/software/Test-WingetPackage.ps1:83`: `$isInstalled = ($wingetExit -eq 0) -and (-not [string]::IsNullOrWhiteSpace($outText))` could return a false positive if a WinGet build/locale exits `0` with a "No installed package found" message; additionally assert `$outText -match [regex]::Escape($trimmedId)`.
  - `scripts/windows/remediation/Invoke-WakeOnLan.ps1:47`: `[int]::TryParse($part, [ref]$octet)` permits whitespace and `+` signs (e.g., `192.168.+1.0/24`); pass `[Globalization.NumberStyles]::None, [Globalization.CultureInfo]::InvariantCulture`.
  - `api/LevelRmm/LevelRmm.psm1:1216,1219-1223` (`Test-LevelWebhookSignature`): `$SignatureHeader.Trim()` accepts leading/trailing whitespace/newlines (strictly comparing untrimmed ASCII or rejecting whitespace is cleaner), and `$keyBytes` is not cleared with `[Array]::Clear($keyBytes, 0, $keyBytes.Length)` in `finally` (minor defense-in-depth note; managed strings in PowerShell cannot be reliably zeroed).

### `L-12` — Defense-in-Depth & Open Live-Verification Items (Info)
- `api/examples/Export-DeviceInventory.ps1:59-61` and `api/examples/Get-StaleDevicesReport.ps1:65-67`: CSV exports do not neutralize spreadsheet formula-injection prefixes (`=`, `+`, `-`, `@`, `\t`, `\r`) in untrusted device fields (`hostname`, `notes`, `nickname`).
- `scripts/windows/remediation/Reset-WindowsUpdate.ps1:95-98`: Checks `ReparsePoint` on top-level `*.bak-*` directories only before `Remove-Item -Recurse -Force` (low risk under `%WINDIR%` / `System32` ACLs, still worth checking recursively or using a non-following walker like `Invoke-TempCleanup.ps1`).
- `scripts/windows/security/Find-RemoteAccessTools.ps1:44-50`: Inspects only `HKLM:\...\Uninstall\*` (misses per-user installs under `HKCU`/AppData when not actively running).
- `scripts/windows/security/Get-RdpExposureStatus.ps1:78-80`: Queries only built-in firewall rule group `@FirewallAPI.dll,-28752`, missing custom inbound rules exposing `$portVal`.
- `scripts/windows/diagnostics/Get-UserAccountsReport.ps1:43` and `scripts/windows/security/Disable-LocalUserAccount.ps1:45`: `Get-LocalUser` is unavailable on Domain Controllers; document DC exclusion explicitly or detect `ProductType -eq 2`.
- `tools/mock_level_api.py:541`: `/_mock/reset` and `/_mock/shutdown` accept empty bodies (`raw_len == 0`), bypassing the `Content-Type: application/json` CORS preflight guard on loopback (very low risk for an ephemeral test server).
- `api/LevelRmm/LevelRmm.psm1:377`: Open comment `F-32` notes `DELETE` with JSON body + `Expect: 100-continue` on PS 5.1 still awaits live `api.level.io/v2` gateway verification.

## 5. Repo-Specific Invariant Audit

| Invariant | Status | Notes |
| :--- | :--- | :--- |
| **PS 5.1 & 7+ dual compatibility** | **PASS (with notes)** | Static scan across all repo `.ps1`/`.psm1`/`.psd1` found zero PS7-only operators (`&&`, `||`, `??`, `?.`) and zero banned .NET Core-only APIs (`ToHexString`, `RandomNumberGenerator::Fill`, `FixedTimeEquals`, `-AsHashtable`). See `L-06` (TLS 1.3 clobbering) and `L-10` (validator gaps). |
| **`LOCAL SYSTEM` assumptions** | **PASS** | WinGet scripts resolve `WindowsApps\Microsoft.DesktopAppInstaller_*` without relying on user `PATH`; no `HKCU` or interactive mapped-drive dependencies detected; `Invoke-TempCleanup.ps1` passes `-WhatIf:$false -Confirm:$false`. Note DC `Get-LocalUser` caveat (`L-12`). |
| **`{{VariableName}}` injection safety** | **PASS** | Template uses strict regex allowlist and `Resolve-LevelVariable`; `Invoke-WakeOnLan.ps1`, `Repair-WindowsService.ps1`, `Set-ScheduledReboot.ps1`, `Set-WindowsLapsConfig.ps1`, `Disable-LocalUserAccount.ps1`, `Rename-Workstation.ps1`, and WinGet scripts validate inputs before invocation; zero `Invoke-Expression` usage found; `blueprints/automations/wake-on-lan.json:38,69` explicitly documents osquery single-quote and here-string cautions. |
| **Explicit exit codes** | **PASS** | Every script under `scripts/windows/` and `scripts/_templates/` contains explicit `exit 0` / non-zero `exit 1`/`exit 2` paths; static cross-check confirmed zero undeclared exit codes versus `.meta.json`. |
| **`Set-StrictMode -Version Latest`** | **PASS** | Present across all reviewed production scripts, `LevelRmm.psm1`, `tools/LevelScriptHelpers.ps1`, `tools/Test-Repo.ps1`, `tools/Test-LevelApiOffline.ps1`, and `api/examples/*.ps1` (minor null-item edge case in `L-11`). |
| **API v2 raw `Authorization` header (no `Bearer `)** | **PASS** | `api/LevelRmm/LevelRmm.psm1:349` sets `$headers['Authorization'] = $plainKey` directly; `mock_level_api.py:321-322` actively rejects `Bearer `-prefixed headers with `HTTP 401`. See `L-02` for `-BaseUrl` override risk. |
| **Webhook HMAC constant-time raw-byte verification** | **PASS** | `Test-LevelWebhookSignature` (`api/LevelRmm/LevelRmm.psm1:1168-1225`) supports `-RawBodyBytes` directly (used by `api/examples/Test-WebhookPayload.ps1:46-47`), computes lowercase `sha256=<hex>` HMAC-SHA256, and compares with `Test-ConstantTimeEquality` (`32-50`). Minor hardening notes in `L-11`. |
| **`.meta.json` / blueprint / catalog / skill parity** | **PASS** | All `scripts/windows/**/*.ps1` pair 1:1 with valid `.meta.json`; `docs/CATALOG.md` is fresh; `plugin.json` adheres to allowed top-level fields and `suggestedPrompts` <= 3; `.agents/skills.json` resolves `skills/`; all 3 `SKILL.md` files have minimal `name`/`description` frontmatter matching folder names; 35 `LevelRmm` exports match `.psd1`/`.psm1` and cover all 21 OpenAPI paths / 36 ops. |
| **Git SHA-256 handling** | **PASS** | `HEAD` is a 64-character SHA-256 commit ID. No 40-char SHA-1 commit regexes or lengths exist in repo tooling or tests. (GitHub Actions action pins in `ci.yml` use GitHub's SHA-1 action refs, which is expected.) |
| **CI & validators** | **PASS (with notes)** | `.github/workflows/ci.yml` enforces `permissions: contents: read`, `persist-credentials: false`, `concurrency`, `timeout-minutes: 15`, Ubuntu validator/catalog/mock/unittest/ShellCheck, plus Windows PS 5.1 & PS 7 `Test-Repo.ps1 -RequireAnalyzer` and `Test-LevelApiOffline.ps1`. See `L-10`. |

## 6. Strengths & Verified-Clean Areas

- **Excellent webhook verification & test design**: Raw-byte `HMACSHA256` with custom constant-time bytewise XOR loop works identically on PS 5.1 and PS 7+, and `Test-Repo.ps1:88-101` even tests empty `byte[]` payloads.
- **No plaintext recovery-key leakage in endpoint scripts**: `Get-BitLockerRecoveryStatus.ps1` audits protector *types* only and intentionally never emits recovery passwords; `LevelRmm.psm1:854-856` and `api/mcp/README.md:20` explicitly warn about `include_recovery_keys=true` exposure (`F-10`).
- **Strong redirect & URL hardening in `LevelRmm`**: `Invoke-LevelApiRequest` sets `MaximumRedirection = 0` (`357`), strips `Authorization` in `finally` (`405-407`), restricts `http://` strictly to loopback with explicit opt-in (`150-160`), and rejects UserInfo/query/fragment in `BaseUrl` (`144`).
- **Clean `LOCAL SYSTEM` filesystem safety**: `Invoke-TempCleanup.ps1`, `Find-ExposedCredentialFile.ps1`, and `Get-LargeFoldersReport.ps1` use queue-based BFS traversal checking `ReparsePoint` on root, subdirectories, and files instead of naive `Get-ChildItem -Recurse`.
- **Solid offline mock lab & CI parity**: `tools/mock_level_api.py` implements all 21 paths / 36 operations strictly on `127.0.0.1` with Host-header validation, body size caps, fault injection (`429` integer and HTTP-date, `503`), telemetry redaction of API keys/webhook tokens, and E2E tests on both PS 5.1 and PS 7 in CI.

## 7. Prioritized Remediation Roadmap

### `P0` — Fix Before Broad Rollout / Untrusted Input Exposure
1. **`L-01`**: Upgrade `Invoke-LevelApiRequest` path validation (`api/LevelRmm/LevelRmm.psm1:279`) to iterative URL-decoding rejecting `%2e`, `%2f`, `%5c`, `%7f`, `\x00-\x1F`, `\x7F`, `.`, `..`, and empty segments; add negative tests in `tools/Test-Repo.ps1`.
2. **`L-02`**: Disallow `-BaseUrl` host/scheme/port changes in `Invoke-LevelApiRequest` (`api/LevelRmm/LevelRmm.psm1:312-318`) when authenticated (unless matching session origin).
3. **`L-03`**: Check `$lockPath` for `ReparsePoint`/directory status before opening in `Invoke-WithLevelScriptLock` (`tools/LevelScriptHelpers.ps1:152-165`), and distinguish lock-contention `HResult`s from fatal `IOException`s.
4. **`L-04`**: Harden `api/schema/Update-OpenApiSpec.ps1:34-67` with `-MaximumRedirection 0`, byte cap, raw UTF-8 decoding, schema check, and atomic replace.

### `P1` — Hardening & Correctness Improvements
1. **`L-05`**: Scrub `$plainKey` inside `Protect-LevelErrorText` on `Invoke-LevelApiRequest` error paths and reject control chars early in `Connect-LevelApi`.
2. **`L-06`**: Preserve `SystemDefault` (`0`) when configuring `ServicePointManager.SecurityProtocol` on PS 5.1 in `LevelRmm.psm1` and `Update-OpenApiSpec.ps1`.
3. **`L-07`**: Tighten `-AllowedPrincipals` matching in `Get-LocalAdminAudit.ps1:91-92` so bare leaf names cannot match untrusted domains.
4. **`L-08`**: Fix `Get-DiskHealthSmart.ps1` zero-disk `healthy = true`, check `FullyEncrypted`/`100%` in `Get-BitLockerRecoveryStatus.ps1`, and verify `wuauserv` restart in `Invoke-TempCleanup.ps1`.
5. **`L-10`**: Expand `tools/validate_repo.py` PS 5.1 compatibility checks and fix the `&&`/`||` lookbehind pattern.
6. Verify `F-32` (`DELETE` JSON body `Expect: 100-continue` behavior) against a live `api.level.io/v2` tenant gateway once credentials are available.

### `P2` — Localization, Completeness & Polish
1. **`L-09`**: Replace or supplement English-only `powercfg.exe /a` parsing in `Set-AlwaysOnPowerPolicy.ps1`.
2. **`L-11`**: Add `$null` edge-item guard in `Get-LevelPagedList`, ID verification in `Test-WingetPackage.ps1`, `NumberStyles.None` in `Invoke-WakeOnLan.ps1`, and strict whitespace / `[Array]::Clear` hardening in `Test-LevelWebhookSignature`.
3. **`L-12`**: Neutralize CSV formula prefixes in `api/examples/` exports, check nested reparse points in `Reset-WindowsUpdate.ps1`, expand RAT/RDP/DC coverage caveats, and require `Content-Type` or token guard for empty-body `/_mock/` POST routes.
