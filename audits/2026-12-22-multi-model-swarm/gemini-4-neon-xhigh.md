# Independent Security, Architecture, Correctness & Invariant Audit — `titanhold-level`

## 1. Header Metadata

| Field | Value |
| :--- | :--- |
| **Model ID** | `gemini-4-neon-xhigh` |
| **Audit Date** | `2026-12-22` |
| **Repository** | `titanhold-level` (`adpaolucci/titanhold-level`) |
| **Audited Commit (`HEAD`, SHA-256)** | `5d97bbd76e2c21fa40e215a9bc7a0c92280b1824726f98b6c67b80d0bac40717` |
| **Executive Verdict** | **CONDITIONAL GO** |
| **Overall Score** | **82 / 100** |

---

## 2. Executive Summary & Audit Scope

`titanhold-level` is a well-organized private internal operations repository and Antigravity plugin for Level.io RMM containing 38 production Windows PowerShell scripts (plus 1 starter template), a dual-compatible PowerShell REST API v2 module (`api/LevelRmm/`), 6 runnable API reporting/webhook CLIs (`api/examples/`), 16 declarative JSON blueprints (`blueprints/`), offline schema/hygiene tooling (`tools/`), an offline loopback mock Level.io API v2 server (`tools/mock_level_api.py`), 3 Antigravity skills (`skills/`), and verified operational documentation (`knowledge/`).

Overall repository discipline is high: every endpoint script pairs cleanly with a schema-valid `.meta.json` file with 100% parameter, exit-code, `Set-StrictMode`, and `-DryRun` parity; `LevelRmm.psd1` and `LevelRmm.psm1` export an identical set of 35 functions covering all 21 OpenAPI v2 paths and 36 operations; webhook verification uses constant-time raw-byte HMAC-SHA256; and offline Python validation (`tools/validate_repo.py`, `tests/test_repo_structure.py`, `tools/mock_level_api.py --self-test`, and `tools/build_catalog.py --check`) passes with zero errors.

However, a fresh static and functional audit of current `HEAD` identified **12 verified findings** (**3 High**, **6 Medium**, **3 Low**) that prevent an unconditional `GO`. The three highest-impact issues are: (1) a percent-encoded path traversal bypass (`/.%2e/` / `/%2e./`) in `Invoke-LevelApiRequest` that lets callers escape `/v2/` under `.NET` URI canonicalization, (2) a genuine PowerShell 7+ runtime breakage in `New-SystemRestorePoint.ps1` (calls three cmdlets removed in PowerShell 6/7 while declaring `["5.1", "7+"]`), and (3) a parse-time `LOCAL SYSTEM` PowerShell injection vector in the documented `@' ... '@` here-string wrapper pattern for pre-execution `{{VariableName}}` substitution (especially acute for webhook-triggered automations).

### Audit Scope

- **API Module, Examples & Schema**: `api/LevelRmm/LevelRmm.psm1`, `api/LevelRmm/LevelRmm.psd1`, `api/examples/*.ps1` (6 files), `api/schema/Update-OpenApiSpec.ps1`, `api/schema/level-v2-rest-api.json`, `api/mcp/README.md`.
- **Endpoint Scripts & Metadata**: All 38 production scripts under `scripts/windows/` (`diagnostics/`, `inventory/`, `maintenance/`, `remediation/`, `security/`, `software/`), `scripts/_templates/template.ps1`, and all 39 companion `.meta.json` files.
- **Tooling, CI & Mock Server**: `tools/validate_repo.py`, `tools/build_catalog.py`, `tools/mock_level_api.py`, `tools/LevelScriptHelpers.ps1`, `tools/New-LevelScript.ps1`, `tools/New-LevelBlueprint.ps1`, `tools/Test-Repo.ps1`, `tools/Test-LevelApiOffline.ps1`, `PSScriptAnalyzerSettings.psd1`, `tests/test_repo_structure.py`, `.github/workflows/ci.yml`.
- **Blueprints, Schemas, Skills & Knowledge**: `schemas/*.json`, `blueprints/**/*.json` (16 files), `plugin.json`, `.agents/skills.json`, `rules/AGENTS.md`, `skills/*/SKILL.md`, and core docs in `knowledge/`.
- **Offline Verification Executed (Read-Only)**: `PYTHONDONTWRITEBYTECODE=1 uv run --offline python -m unittest discover -s tests -v`, `tools/validate_repo.py` (`180` files, `0` errors), `tools/mock_level_api.py --self-test`, `tools/build_catalog.py --check`, plus automated cross-file AST/regex parity analysis across all PowerShell, metadata, OpenAPI, and blueprint files. (`pwsh`/`powershell.exe` are not installed on this Linux audit host, so PowerShell analysis was performed statically and cross-checked against Microsoft Learn PS 5.1/7.x specifications.)

---

## 3. Findings Summary Table

| ID | Severity | Category | File(s) | One-Line Summary |
| :--- | :--- | :--- | :--- | :--- |
| `L-01` | **High** | Security | `api/LevelRmm/LevelRmm.psm1` | Path traversal filter misses mixed percent-encoded dot segments (`/.%2e/`, `/%2e./`) and `\x7F`, allowing `/v2/` escape via `.NET` `UriBuilder` canonicalization. |
| `L-02` | **High** | Compatibility | `scripts/windows/maintenance/New-SystemRestorePoint.ps1`, `scripts/windows/maintenance/New-SystemRestorePoint.meta.json`, `PSScriptAnalyzerSettings.psd1` | Calls PS 5.1-only cmdlets (`Enable-ComputerRestore`, `Get-ComputerRestorePoint`, `Checkpoint-Computer`) removed in PowerShell 6/7 despite declaring `powershell_versions: ["5.1", "7+"]`. |
| `L-03` | **High** | Security | `knowledge/scripting-and-variables.md`, `blueprints/automations/wake-on-lan.json`, `blueprints/automations/service-auto-remediation.json` | Documented `@' ... '@` here-string wrapper for pre-execution `{{VariableName}}` substitution is trivially broken out of by `\n'@` at parse time, enabling `LOCAL SYSTEM` code execution before validation runs. |
| `L-04` | **Medium** | Security | `api/LevelRmm/LevelRmm.psm1` | Passing `-BaseUrl` on an authenticated `Invoke-LevelApiRequest` or `Invoke-LevelAutomationWebhook` call transmits the session's live raw API key to an arbitrary HTTPS host; `Protect-LevelErrorText` does not scrub `$plainKey`. |
| `L-05` | **Medium** | Security | `scripts/windows/inventory/Get-LargeFoldersReport.ps1` | Unvalidated `-RootPath` accepts UNC paths (`\\host\share`, enabling `LOCAL SYSTEM` SMB/NTLM coercion) and non-FileSystem PSDrives (`HKLM:\`, crashing under `Set-StrictMode`). |
| `L-06` | **Medium** | Correctness | `scripts/windows/security/Find-ExposedCredentialFile.ps1` | Blanket `ReparsePoint` filtering skips OneDrive Files On-Demand cloud-filter directories/files (`IO_REPARSE_TAG_CLOUD*`), silently defeating its advertised OneDrive KFM scan; traversal also lacks depth/file bounds. |
| `L-07` | **Medium** | Correctness | `api/examples/Get-OpenAlertsReport.ps1` | Calls `Get-LevelAlert` with no `-Status 'active'` filter (and exposes no `-Status` parameter), returning resolved alerts alongside open alerts. |
| `L-08` | **Medium** | Reliability | `scripts/windows/diagnostics/Get-TimeSyncStatus.ps1`, `scripts/windows/maintenance/Set-AlwaysOnPowerPolicy.ps1` | English-only stdout regex parsing of `w32tm.exe /query /status` and `powercfg.exe /a` produces false failures or missed detections on non-English Windows installations. |
| `L-09` | **Medium** | Security / Correctness | `scripts/windows/security/Get-PowerShellLoggingStatus.ps1`, `scripts/windows/security/Get-AdminLogonEvents.ps1` | `Get-PowerShellLoggingStatus.ps1` marks module logging compliant without checking `ModuleNames` or PS7 policy inheritance; `Get-AdminLogonEvents.ps1` caps 4672 queries at 2,000 events before filtering noisy SYSTEM logons without reporting truncation. |
| `L-10` | **Low** | Reliability | `tools/Test-LevelApiOffline.ps1` | Uninitialized `$mockPid` under `Set-StrictMode -Version Latest` triggers an exception in `finally` on startup timeout, skipping `Stop-Process -Id $proc.Id` and leaking the mock server process. |
| `L-11` | **Low** | Portability / Tooling | `api/examples/*.ps1`, `tools/Test-Repo.ps1`, `tools/Test-LevelApiOffline.ps1`, `tools/New-LevelScript.ps1`, `tools/New-LevelBlueprint.ps1`, `api/schema/Update-OpenApiSpec.ps1` | Hardcoded `\` in `Join-Path` breaks cross-platform `pwsh`; `Test-Repo.ps1` fails to exclude `.venv`; `Update-OpenApiSpec.ps1` lacks host allowlist, UserInfo rejection, and `-MaximumRedirection 0`. |
| `L-12` | **Low** | Reliability | `scripts/windows/security/Get-SecurityPosture.ps1`, `scripts/windows/software/Test-WingetPackage.ps1`, `scripts/windows/diagnostics/Get-LevelAgentHealth.ps1`, `tools/LevelScriptHelpers.ps1` | `Get-SecurityPosture.ps1` lacks the ADSI fallback for orphaned Entra SIDs; `Test-WingetPackage.ps1` does not verify `$trimmedId` in stdout; `Get-LevelAgentHealth.ps1` hardcodes `C:\Program Files\Level`; `Invoke-WithLevelScriptLock` exposes unused `-StaleAfterMinute`. |

---

## 4. Detailed Findings

### `L-01` — Path Traversal Bypass via Mixed Percent-Encoded Dot Segments in `Invoke-LevelApiRequest`
- **Severity**: High | **Category**: Security
- **Location**: `api/LevelRmm/LevelRmm.psm1:279`, `api/LevelRmm/LevelRmm.psm1:325-326` (`Invoke-LevelApiRequest`)
- **Evidence**:
  Line 279 validates `$Path` with:
  `if ([string]::IsNullOrWhiteSpace($Path) -or $Path -match '(^|[\\/])\.\.([\\/]|$)' -or $Path -match '(?i)%2e%2e|%2f|%5c' -or $Path -match '[\x00-\x1F]' -or $Path.Contains('\') -or $Path.Contains('?') -or $Path.Contains('#'))`
  Lines 325-326 then concatenate and construct `$uriBuilder = New-Object System.UriBuilder ($resolvedBaseUrl + $relativePath)`.
- **Attack / Failure Scenario**:
  The regex `(?i)%2e%2e` matches only when *both* dots are percent-encoded, and `[\x00-\x1F]` omits ASCII DEL (`\x7F`). Passing `-Path '/.%2e/v1/admin'` or `-Path '/%2e./v1/admin'` bypasses every condition on line 279. Because `.` (`0x2E`) is an RFC 3986 unreserved character, `.NET`'s `System.Uri` (used inside `System.UriBuilder.Uri.AbsoluteUri`) unescapes `%2e` to `.` *before* dot-segment resolution, canonicalizing `https://api.level.io/v2/.%2e/v1/admin` to `https://api.level.io/v1/admin` and sending the live `Authorization` API key outside `/v2/`.
- **Remediation**:
  1. Reject any `%2e`, `%2f`, `%5c`, `%00`–`%1f`, `%7f`, and raw `[\x00-\x1F\x7F]` iteratively (repeat `[Uri]::UnescapeDataString` up to 8 rounds until stable, rejecting empty/`.`/`..` segments).
  2. After constructing `$uriBuilder.Uri`, assert that `$uriBuilder.Uri.AbsolutePath` still begins with the base URL's normalized path prefix (`$baseUri.AbsolutePath.TrimEnd('/') + '/'`) and that `$uriBuilder.Uri.Authority` matches `$baseUri.Authority`.
  3. Add regression cases (`/.%2e/v1/other`, `/%2e./v1/other`, `/%252e%252e/v1/other`, `"/devices` + `[char]0x7F"`) to `tools/Test-Repo.ps1`.

### `L-02` — PowerShell 7+ Runtime Failure in `New-SystemRestorePoint.ps1` (Removed PS 5.1 Cmdlets)
- **Severity**: High | **Category**: Compatibility / Invariant Violation
- **Location**: `scripts/windows/maintenance/New-SystemRestorePoint.ps1:55,56,64,66`, `scripts/windows/maintenance/New-SystemRestorePoint.meta.json:12`, `PSScriptAnalyzerSettings.psd1:8-22`
- **Evidence**:
  `New-SystemRestorePoint.meta.json:12` declares `"powershell_versions": ["5.1", "7+"]`, and `AGENTS.md` Invariant 1 mandates that all `.ps1` files run cleanly on both Windows PowerShell 5.1 and PowerShell 7+. However, `New-SystemRestorePoint.ps1` invokes `Enable-ComputerRestore` (line 55), `Get-ComputerRestorePoint` (lines 56, 66), and `Checkpoint-Computer` (line 64). Microsoft removed all three cmdlets from `Microsoft.PowerShell.Management` in PowerShell 6/7 (documented in Microsoft Learn's *Differences between Windows PowerShell 5.1 and PowerShell 7.x*).
- **Attack / Failure Scenario**:
  Executing `New-SystemRestorePoint.ps1` without `-DryRun` under `pwsh.exe` (PowerShell 7+) on any Windows workstation immediately fails with `CommandNotFoundException` (`The term 'Enable-ComputerRestore' is not recognized`). CI did not detect this because `PSScriptAnalyzerSettings.psd1` enables only `PSUseCompatibleSyntax` (which checks grammar, not removed cmdlets), and `tools/Test-Repo.ps1` does not run non-`DryRun` unit tests for this script.
- **Remediation**:
  Replace the removed cmdlets with CIM calls that work identically on PowerShell 5.1 and PowerShell 7+:
  - `Invoke-CimMethod -Namespace 'root\default' -ClassName 'SystemRestore' -MethodName 'Enable' -Arguments @{ Drive = $driveRoot }`
  - `Get-CimInstance -Namespace 'root\default' -ClassName 'SystemRestore'`
  - `Invoke-CimMethod -Namespace 'root\default' -ClassName 'SystemRestore' -MethodName 'CreateRestorePoint' -Arguments @{ Description = $cleanDesc; RestorePointType = [uint32]12; EventType = [uint32]100 }` (and check `ReturnValue -eq 0`).
  Additionally, enable `PSUseCompatibleCommands` in `PSScriptAnalyzerSettings.psd1` (or maintain an explicit banned PS 5.1-only cmdlet list in `tools/validate_repo.py`).

### `L-03` — Parse-Time `LOCAL SYSTEM` Injection Risk in Documented `{{VariableName}}` Here-String Pattern
- **Severity**: High | **Category**: Security
- **Location**: `knowledge/scripting-and-variables.md:35-46`, `blueprints/automations/wake-on-lan.json:35,58-61,69`, `blueprints/automations/service-auto-remediation.json:38,60`
- **Evidence**:
  `knowledge/scripting-and-variables.md:35-46` recommends binding Level.io pre-execution `{{VariableName}}` templates into PowerShell scripts via a single-quoted here-string (`$rawServiceName = @'\n{{service_name}}\n'@`) followed by an in-script regex check, with a parenthetical note "(note: reject inputs containing a newline followed by `'@`)". Both `blueprints/automations/wake-on-lan.json:69` and `blueprints/automations/service-auto-remediation.json:60` direct operators to follow this exact pattern, and `wake-on-lan.json:58-61` feeds HTTP webhook parameters (`{{MacAddress}}`, `{{TargetCidr}}`) into a `LOCAL SYSTEM` script. Similarly, `wake-on-lan.json:35` interpolates `'{{cf_wake_on_lan_subnet}}'` directly into an osquery SQL string.
- **Attack / Failure Scenario**:
  Because Level.io performs textual `{{VariableName}}` substitution *before* PowerShell parses the script, the script itself cannot reject a payload containing `\n'@`. Any caller able to trigger the Wake-on-LAN webhook (or modify a custom field used in a template) who supplies a JSON parameter such as `"\n'@\n<arbitrary PowerShell>\n$null = @'\n"` terminates the here-string at parse time and executes arbitrary commands as `LOCAL SYSTEM` before line 42's regex ever runs.
- **Remediation**:
  1. Update `knowledge/scripting-and-variables.md` and the affected blueprints to explicitly warn that **no PowerShell quoting construct (including `@' ... '@`) is injection-proof against raw pre-execution text substitution of untrusted multi-line input**.
  2. Recommend passing dynamic values via Level.io script environment variables / typed parameters (if supported by the tenant — verify in tenant) or Base64-encoding untrusted values upstream (e.g., before webhook submission) and decoding/validating inside the script.
  3. Require webhook authentication (`Authorization` header) and strict server-side schema validation on any external caller invoking `POST /v2/automations/webhooks/{token}`.

### `L-04` — Session API Key Exfiltration via `-BaseUrl` Override and Missing Key Scrubbing in `Protect-LevelErrorText`
- **Severity**: Medium | **Category**: Security
- **Location**: `api/LevelRmm/LevelRmm.psm1:123-132,312-322,347-350,701-710` (`Protect-LevelErrorText`, `Invoke-LevelApiRequest`, `Invoke-LevelAutomationWebhook`)
- **Evidence**:
  When a session is active (`$script:LevelApiSession` set via `Connect-LevelApi`), `Invoke-LevelApiRequest` accepts `-BaseUrl` even when `-Unauthenticated` is *not* set (lines 312-319). `Test-AllowedApiBaseUrl` approves *any* `https://` URL, and lines 347-350 unconditionally decrypt `$script:LevelApiSession.ApiKeySecure` and attach `Authorization: $plainKey` to the request sent to the overridden `-BaseUrl`. Similarly, `Invoke-LevelAutomationWebhook` (lines 701-706) only sets `Unauthenticated = $true` if `-Unauthenticated` was explicitly passed or no session exists; calling `Invoke-LevelAutomationWebhook -Token $tok -BaseUrl 'https://other.example/v2'` while connected sends the tenant's live `LEVEL_API_KEY` to `other.example`. Additionally, `Protect-LevelErrorText` (lines 123-132) scrubs webhook tokens and URL userinfo, but never scrubs `$plainKey` if a gateway/proxy echoes it in an exception message.
- **Attack / Failure Scenario**:
  A script or operator invoking `Invoke-LevelAutomationWebhook -BaseUrl <custom>` or `Invoke-LevelApiRequest -BaseUrl <custom>` during an active session inadvertently leaks the raw Level.io Read-Write API key to a third-party HTTPS server.
- **Remediation**:
  1. Disallow `-BaseUrl` overrides when `-Unauthenticated` is false unless the normalized scheme+authority matches `$script:LevelApiSession.BaseUrl` (require calling `Connect-LevelApi` explicitly to target a different host).
  2. Pass `-SecretValues @($plainKey)` into `Protect-LevelErrorText` (scrubbing raw and URL-encoded forms longest-first) before throwing on line 387.

### `L-05` — Unvalidated `-RootPath` in `Get-LargeFoldersReport.ps1` Enables `LOCAL SYSTEM` SMB Coercion & Provider Crashes
- **Severity**: Medium | **Category**: Security
- **Location**: `scripts/windows/inventory/Get-LargeFoldersReport.ps1:14,29-38`
- **Evidence**:
  Line 14 accepts an unconstrained `[string]$RootPath`. Line 29 checks only `Test-Path -LiteralPath $RootPath -PathType Container`, and lines 34-35 call `$rootItem = Get-Item -LiteralPath $RootPath -Force` and read `$rootItem.Attributes`.
- **Attack / Failure Scenario**:
  1. If `-RootPath` receives a UNC path (e.g., `\\attacker.example\share`), `Test-Path` initiates an outbound SMB connection as `LOCAL SYSTEM` (`DOMAIN\COMPUTER$`), exposing the machine account's NTLMv2 hash (or Kerberos relay target) to an attacker-controlled server.
  2. If `-RootPath` receives a non-FileSystem PowerShell provider path (e.g., `HKLM:\SOFTWARE`), `Test-Path -PathType Container` returns `$true`, and line 35 throws under `Set-StrictMode` because `RegistryKey` lacks an `.Attributes` property.
- **Remediation**:
  Validate that `$RootPath` matches a local drive root/path (`^[A-Za-z]:\\`), reject UNC prefixes (`\\` and `\\?\UNC\`), and confirm `(Get-Item -LiteralPath $RootPath -Force).PSProvider.Name -eq 'FileSystem'` and `-is [System.IO.DirectoryInfo]` before traversing.

### `L-06` — OneDrive Known Folder Move Scan Silently Skips Cloud Filter Reparse Points and Lacks Traversal Bounds
- **Severity**: Medium | **Category**: Correctness / Reliability
- **Location**: `scripts/windows/security/Find-ExposedCredentialFile.ps1:51,61,72,85,131,146-173` (`Get-NonReparseMatchingFile`), `scripts/windows/security/Find-ExposedCredentialFile.meta.json:4,11`
- **Evidence**:
  `Find-ExposedCredentialFile.meta.json:4` explicitly advertises scanning `OneDrive*\Desktop and OneDrive*\Documents`. However, lines 51, 61, 72, 85, and 131 skip every directory and file whose `Attributes` contain `[IO.FileAttributes]::ReparsePoint`. On Windows 10/11, OneDrive Files On-Demand (via `cldflt.sys`) sets `FILE_ATTRIBUTE_REPARSE_POINT` (with `IO_REPARSE_TAG_CLOUD*`, `0x9000001A`–`0x9000F01A`) on synced OneDrive folders and cloud-only placeholder files. Furthermore, lines 146-172 walk the entire directory tree for every profile without a depth limit or file-count cap, and continue scanning even after `$matchesList.Count -ge $MaxMatches`.
- **Attack / Failure Scenario**:
  1. On modern Microsoft 365 endpoints with OneDrive Known Folder Move enabled, `Find-ExposedCredentialFile.ps1` silently skips OneDrive `Desktop` and `Documents` folders or placeholder files (such as `passwords.xlsx`), producing false-clean exit `0` results.
  2. On developer workstations with deep `Documents`/`Downloads` directories (e.g., `node_modules` or build artifacts), the unbounded walk can exceed the script's 90-second timeout (`Find-ExposedCredentialFile.meta.json:11`).
- **Remediation**:
  1. Distinguish symlinks/junctions from cloud-filter reparse points (e.g., reject only `LinkType` in `SymbolicLink`/`Junction`/`HardLink` or inspect the reparse tag to skip `0xA000000C` / `0xA0000003` while allowing `IO_REPARSE_TAG_CLOUD*` metadata enumeration, which does not hydrate files).
  2. Add bounded traversal (`-MaxDepth`, `-MaxFilesScanned`) and emit a `truncated` boolean in the output JSON if limits are hit.

### `L-07` — `Get-OpenAlertsReport.ps1` Returns Resolved Alerts (Missing Status Filter)
- **Severity**: Medium | **Category**: Correctness
- **Location**: `api/examples/Get-OpenAlertsReport.ps1:8-12,23`, `tools/Test-LevelApiOffline.ps1:349-351`
- **Evidence**:
  Despite being named `Get-OpenAlertsReport.ps1` and referenced in `plugin.json:17` ("Query open alerts"), line 23 calls `$alerts = @(Get-LevelAlert)` without `-Status 'active'` and defines no `-Status` parameter. In `tools/Test-LevelApiOffline.ps1:351`, the test explicitly asserts `@($alertsJson).Count -eq 2` against `tools/mock_level_api.py:155-172`, where `alt_002` has `"status": "resolved"`.
- **Attack / Failure Scenario**:
  Operators or scheduled reporting pipelines running `Get-OpenAlertsReport.ps1` receive the full historical list of resolved alerts mixed with active alerts, inflating alert counts and creating false-positive escalations.
- **Remediation**:
  Add a `[ValidateSet('active', 'resolved', 'all')][string]$Status = 'active'` parameter to `Get-OpenAlertsReport.ps1`, passing `-Status $Status` to `Get-LevelAlert` when `$Status -ne 'all'`, and update `tools/Test-LevelApiOffline.ps1:351` accordingly.

### `L-08` — English-Only Stdout Parsing in `Get-TimeSyncStatus.ps1` and `Set-AlwaysOnPowerPolicy.ps1`
- **Severity**: Medium | **Category**: Reliability / Internationalization
- **Location**: `scripts/windows/diagnostics/Get-TimeSyncStatus.ps1:49-55`, `scripts/windows/maintenance/Set-AlwaysOnPowerPolicy.ps1:151,187`
- **Evidence**:
  - `Get-TimeSyncStatus.ps1:49-51` matches English labels `^Source:\s*(.+)$`, `^Last Successful Sync Time:\s*(.+)$`, and `^Stratum:\s*(\d+)`, and line 55 checks `$source -notmatch 'Free-running|Local CMOS'`.
  - `Set-AlwaysOnPowerPolicy.ps1:151,187` matches the English heading `'The following sleep states are available on this system:'` and `'S0 Low Power Idle'` / `'\bHibernate\b'` from `powercfg.exe /a`.
- **Attack / Failure Scenario**:
  On non-English Windows endpoints (e.g., French-Canadian `fr-CA` / `fr-FR`, German, or Spanish OS builds), `w32tm.exe /query /status` and `powercfg.exe /a` emit localized strings. `Get-TimeSyncStatus.ps1` leaves `$stratum` and `$source` as `$null`, falsely alerting `healthy = false` (exit `1`) on healthy endpoints; `Set-AlwaysOnPowerPolicy.ps1` silently reports `modern_standby_detected = false` and `hibernate_available = false`.
- **Remediation**:
  - For `Set-AlwaysOnPowerPolicy.ps1`, read Modern Standby capability from `HKLM:\SYSTEM\CurrentControlSet\Control\Power\CsEnabled` / `PlatformAoAcOverride` or `Get-CimInstance` / P/Invoke `CallNtPowerInformation(SystemPowerCapabilities)` instead of parsing localized `powercfg /a` prose; rely on `HibernateEnabled` / `HiberbootEnabled` / `hiberfil.sys` rather than English text.
  - For `Get-TimeSyncStatus.ps1`, query `Win32_OperatingSystem`/registry or parse `w32tm /query /status` positionally/via `System.Diagnostics` or document English-locale limitation explicitly if `w32tm` CLI output is retained.

### `L-09` — Security Audit Blind Spots in `Get-PowerShellLoggingStatus.ps1` and `Get-AdminLogonEvents.ps1`
- **Severity**: Medium | **Category**: Security / Correctness
- **Location**: `scripts/windows/security/Get-PowerShellLoggingStatus.ps1:36-51`, `scripts/windows/security/Get-AdminLogonEvents.ps1:33-38,42-74`
- **Evidence**:
  1. `Get-PowerShellLoggingStatus.ps1:37,46,51` evaluates `$modEnabled = (Get-RegValueOrNull -Path $modPath -Name 'EnableModuleLogging') -eq 1` and marks `compliant = $true` without checking whether the `ModuleNames` subkey under `ModuleLogging` contains any entries (such as `*`). In PowerShell, setting `EnableModuleLogging = 1` with an empty `ModuleNames` subkey logs zero modules. Additionally, lines 45-51 ignore `HKLM:\SOFTWARE\Policies\Microsoft\PowerShellCore\UseWindowsPowerShellPolicySetting = 1`, which causes PowerShell 7 to inherit Windows PowerShell 5.1 logging policies.
  2. `Get-AdminLogonEvents.ps1:33-38` sets `$maxEvents = [math]::Min([math]::Max($Threshold * 10, 2000), 50000)` for `PrivilegedLogon` (Event ID `4672`), fetches the newest `$maxEvents` records from the Security log, and *then* filters out `SYSTEM`/service/computer accounts in PowerShell (lines 56-74). No `truncated` flag is emitted when `$events.Count -eq $maxEvents`.
- **Attack / Failure Scenario**:
  1. A misconfigured GPO enables `EnableModuleLogging = 1` without setting `ModuleNames = *`; `Get-PowerShellLoggingStatus.ps1` reports `compliant: true` (exit `0`) while module logging is effectively inactive.
  2. On an active Windows Server generating >2,000 routine `SYSTEM`/service 4672 events in a 24-hour window, an attacker's interactive privileged logon 6 hours earlier falls outside the top 2,000 raw events and is silently missed with exit `0`.
- **Remediation**:
  1. In `Get-PowerShellLoggingStatus.ps1`, inspect `<ModuleLogging>\ModuleNames` (require at least one non-empty property value, reporting `module_names_configured`), and honor `UseWindowsPowerShellPolicySetting -eq 1` for `pwsh_core`.
  2. In `Get-AdminLogonEvents.ps1`, filter out `S-1-5-18`/`19`/`20` directly in an XML XPath query via `Get-WinEvent -FilterXml` before applying `-MaxEvents`, and add a `query_truncated = ($events.Count -ge $maxEvents)` field to the JSON output.

### `L-10` — Uninitialized `$mockPid` Causes Mock Process Leak on Timeout in `Test-LevelApiOffline.ps1`
- **Severity**: Low | **Category**: Reliability
- **Location**: `tools/Test-LevelApiOffline.ps1:140-143,172-174,181-184,392-404`
- **Evidence**:
  `$proc`, `$rootUrl`, and `$baseUrl` are initialized to `$null` before the `try` block (lines 140-142), but `$mockPid` is only assigned at line 181 *after* waiting for `$readyFile` (lines 167-176). Under `Set-StrictMode -Version Latest` (line 13), if the ready-file wait throws at line 173, the `finally` block enters line 395 (`if ($null -ne $mockPid -and $mockPid -ne $proc.Id)`), throws `VariableIsUndefined`, jumps immediately to `catch { $null = $_ }` (line 401), and skips `Stop-Process -Id $proc.Id` on line 398.
- **Remediation**:
  Initialize `$mockPid = $null` alongside `$proc = $null` at line 140.

### `L-11` — Cross-Platform `pwsh` Path Separators, `.venv` Lint Leakage, and `Update-OpenApiSpec.ps1` Transport Guards
- **Severity**: Low | **Category**: Portability / Tooling / Security
- **Location**: `api/examples/*.ps1` (all 6 files), `tools/Test-Repo.ps1:25,41,338`, `tools/Test-LevelApiOffline.ps1:17`, `tools/New-LevelScript.ps1:67,93`, `tools/New-LevelBlueprint.ps1:49`, `api/schema/Update-OpenApiSpec.ps1:23,34`
- **Evidence**:
  1. All 6 cross-platform REST API example scripts and 4 tooling scripts pass Windows backslashes in `Join-Path -ChildPath` (e.g., `Join-Path -Path $repoRoot -ChildPath 'api\LevelRmm\LevelRmm.psd1'`), which resolves to a literal backslash filename and fails on Linux/macOS PowerShell 7 (`pwsh`).
  2. `tools/Test-Repo.ps1:25` excludes `exports`, `logs`, `secrets`, and `.git` but omits `.venv`, causing local Windows runs with an initialized `uv` virtual environment to scan `.venv\Scripts\Activate.ps1` with `PSScriptAnalyzer`.
  3. `api/schema/Update-OpenApiSpec.ps1:23,34` validates only `$uri.Scheme -eq 'https'` without blocking `UserInfo`, enforcing a host allowlist (e.g., `levelapi.readme.io`, `developers.level.io`), or setting `-MaximumRedirection 0` (permitting HTTPS-to-HTTP redirect downgrades under PS 5.1 if pointed at an untrusted `-SourceUrl`).
- **Remediation**:
  1. Nest two-argument `Join-Path` calls (e.g., `Join-Path (Join-Path (Join-Path $repoRoot 'api') 'LevelRmm') 'LevelRmm.psd1'`) so PS 5.1 Windows and PS 7 Linux/macOS all work cleanly.
  2. Add `\.venv` to the exclusion regex in `tools/Test-Repo.ps1:25`.
  3. Add host allowlist (with opt-in override), UserInfo rejection, and `-MaximumRedirection 0` to `api/schema/Update-OpenApiSpec.ps1`.

### `L-12` — Minor Endpoint Reliability & Helper API Inconsistencies
- **Severity**: Low | **Category**: Reliability / Maintainability
- **Location**: `scripts/windows/security/Get-SecurityPosture.ps1:71`, `scripts/windows/software/Test-WingetPackage.ps1:83`, `scripts/windows/diagnostics/Get-LevelAgentHealth.ps1:20`, `tools/LevelScriptHelpers.ps1:136,179`
- **Evidence**:
  1. `Get-SecurityPosture.ps1:71` calls `Get-LocalGroupMember -SID 'S-1-5-32-544'` without the ADSI fallback already implemented in `Get-LocalAdminAudit.ps1:42-82`, `Get-UserAccountsReport.ps1:22-41`, and `Disable-LocalUserAccount.ps1:90-104`, causing `local_admins` collection to fail on Entra-joined devices with orphaned SIDs.
  2. `Test-WingetPackage.ps1:83` determines `$isInstalled` from `($wingetExit -eq 0) -and (-not [string]::IsNullOrWhiteSpace($outText))` without confirming `$trimmedId` appears in `$outText` (older WinGet builds returned exit `0` with `"No installed package found matching input criteria."`).
  3. `Get-LevelAgentHealth.ps1:20` hardcodes `'C:\Program Files\Level'` instead of using `$env:ProgramW6432` / `$env:ProgramFiles` (unlike `Resolve-WingetPath` in `scripts/windows/software/*.ps1`).
  4. `tools/LevelScriptHelpers.ps1:136,179` (`Invoke-WithLevelScriptLock`) accepts `-StaleAfterMinute` and writes it into the lock JSON payload, but never evaluates lock age to break stale locks (kernel `DeleteOnClose` handles crash cleanup automatically), creating misleading API expectations.
- **Remediation**:
  Add the ADSI fallback to `Get-SecurityPosture.ps1`, verify `[regex]::Escape($trimmedId)` in `Test-WingetPackage.ps1` output, resolve `$env:ProgramW6432`/`$env:ProgramFiles` in `Get-LevelAgentHealth.ps1`, and either deprecate/rename `-StaleAfterMinute` in `LevelScriptHelpers.ps1` or document it strictly as diagnostic metadata.

---

## 5. Repo-Specific Invariant Audit (`titanhold-level`)

| Invariant | Status | Verified Details |
| :--- | :--- | :--- |
| **PS 5.1 & 7+ Dual Compatibility** | **FAIL** | Zero PS7-only syntax (`??`, `?.`, `&&`, `||`, ternary) or banned .NET Core-only APIs (`ToHexString`, `FixedTimeEquals`, `-AsHashtable`) found across all `.ps1`/`.psm1`/`.psd1`. However, **`New-SystemRestorePoint.ps1:55-66` calls 3 cmdlets removed in PS 6/7 (`L-02`)**, and `api/examples/*.ps1` + `tools/*.ps1` hardcode `\` in `Join-Path` (`L-11`). |
| **`LOCAL SYSTEM` Assumptions** | **PARTIAL** | Excellent `Resolve-WingetPath` handling of `WindowsApps` under `SYSTEM`; `Invoke-TempCleanup.ps1` uses BFS reparse checks; no `HKCU:` / mapped-drive assumptions. However, `Get-LargeFoldersReport.ps1` allows UNC paths under `SYSTEM` (`L-05`), `Find-ExposedCredentialFile.ps1` breaks on OneDrive cloud-filter reparse points (`L-06`), `Get-LevelAgentHealth.ps1` hardcodes `C:\Program Files\Level` (`L-12`), and `Find-RemoteAccessTools.ps1` scans only `HKLM` (documenting per-user `HKU` gap would improve clarity). |
| **`{{VariableName}}` Pre-Execution Injection Safety** | **PARTIAL** | All 38 production `.ps1` scripts cleanly accept `param(...)` inputs with strict regex/allowlist validation (e.g., `PackageId`, `ServiceName`, `MacAddress`, `NewName`, ReDoS timeout on `NameFilter`) and zero `Invoke-Expression`. However, documented wrapper guidance (`knowledge/scripting-and-variables.md:35-46`) and blueprints (`wake-on-lan.json`, `service-auto-remediation.json`) rely on `@' ... '@` here-strings, which are escapable by `\n'@` at parse time (`L-03`). |
| **Explicit Exit Codes** | **PASS** | Verified across all 39 `.ps1` scripts under `scripts/`: every script emits explicit `exit 0` / `exit 1` / `exit 2` matching its `.meta.json` `exit_codes` map with 100% parity. |
| **`Set-StrictMode -Version Latest`** | **PASS** | Present in `LevelRmm.psm1`, all 39 scripts under `scripts/`, all 6 `api/examples/*.ps1`, and all `tools/*.ps1`. (Exposed `$mockPid` teardown defect in `Test-LevelApiOffline.ps1`, `L-10`.) |
| **API v2 Raw `Authorization` Header (No `Bearer `)** | **PASS** | Verified in `api/LevelRmm/LevelRmm.psm1:349` (`$headers['Authorization'] = $plainKey`), enforced with HTTP 401 rejection in `tools/mock_level_api.py:321-322,593-594`, and tested in `tools/Test-LevelApiOffline.ps1:214-224`. |
| **Webhook HMAC Constant-Time Raw-Byte Verification** | **PASS** | `Test-LevelWebhookSignature` (`api/LevelRmm/LevelRmm.psm1:32-50,1168-1225`) computes HMAC-SHA256 over raw bytes, requires lowercase `sha256=<64 hex>`, and compares via bitwise XOR/OR loop `Test-ConstantTimeEquality` without early exit. `api/examples/Test-WebhookPayload.ps1:46` reads raw bytes via `[IO.File]::ReadAllBytes`. |
| **`.meta.json` / Blueprint / Catalog / Skill Parity** | **PASS** | 39/39 `.ps1` scripts have valid `.meta.json` with exact param/exit-code match; 16/16 blueprints validate with verified `script_ref`/`remediation_ref`/`monitor_policy_ref`; `docs/CATALOG.md` is in sync (`build_catalog.py --check` passed); 35/35 `psd1`/`psm1` exports match; `plugin.json` and 3 `skills/*/SKILL.md` pass schema/frontmatter checks. |
| **Git SHA-256 Handling** | **PASS** | `HEAD` is 64-char SHA-256 (`5d97bbd7...`); CI pins `actions/checkout` v7 (`3d3c42e5...`); zero hardcoded 40-char SHA-1 assumptions in tooling or CI. |
| **CI & Validators** | **PARTIAL** | Strong dual-OS CI (`ubuntu-latest` + `windows-latest` running both PS 5.1 and PS 7, pinned action SHAs, `persist-credentials: false`, `concurrency:`, `timeout-minutes: 15`). Gaps: `PSScriptAnalyzerSettings.psd1` omits `PSUseCompatibleCommands` (`L-02`), `tools/Test-Repo.ps1` omits `.venv` exclusion (`L-11`), and `tools/validate_repo.py` does not scan for all PS7-only parameters (e.g., `-AsByteStream`, `utf8NoBOM`, ternary `? :`). |

---

## 6. Strengths & Verified-Clean Areas

- **Exceptional Metadata & Catalog Discipline**: Automated parity check confirmed zero drift across all 39 scripts (`param()` names, `.meta.json` variables, `exit` codes, `-DryRun` presence on every `mutates_system: true` script) and 100% alignment across `LevelRmm.psd1`, `LevelRmm.psm1`, and `api/schema/level-v2-rest-api.json` (21 paths / 36 operations).
- **Strong Cryptographic & Auth Hygiene**: Constant-time byte comparison (`Test-ConstantTimeEquality`), `SecureString` BSTR zeroing in `finally` (`ConvertFrom-SecureStringToPlainText`), raw `Authorization` header with explicit `Authorization` key removal in `finally` (`LevelRmm.psm1:403-408`), strict HTTPS default with explicit loopback-only opt-in, and zero committed secrets across 180 scanned files.
- **Thoughtful Windows RMM Hardening**: `Invoke-TempCleanup.ps1` performs iterative BFS reparse-point checks and deletes only files (never `-Recurse` on directories); `Disable-LocalUserAccount.ps1` protects built-in accounts by both name and SID/RID (`500`/`501`/`503`/`504`) with ADSI fallback; `Get-InstalledSoftware.ps1` enforces a 2-second ReDoS regex timeout; `Invoke-WakeOnLan.ps1` handles PowerShell `[uint32]` bitwise promotion cleanly; `Get-BitLockerRecoveryStatus.ps1` never prints recovery passwords.
- **High-Quality Offline Testing**: `tools/mock_level_api.py` strictly binds `127.0.0.1`, validates loopback `Host` headers against DNS rebinding, never logs raw `Authorization` headers or webhook tokens, and exercises all 36 OpenAPI operations, fault injection, `Retry-After` (int + HTTP-date), cursor pagination, and all 6 example scripts offline.

---

## 7. Prioritized Remediation Roadmap

### `P0` — Fix Immediately (Before Production / Release)
1. **Patch path traversal in `api/LevelRmm/LevelRmm.psm1` (`L-01`)**: Replace the `%2e%2e` regex with iterative URL-decoding checks blocking any `%2e`/`%2f`/`%5c`/control/DEL bytes plus post-canonicalization `AbsolutePath`/`Authority` prefix assertions; add negative tests to `tools/Test-Repo.ps1`.
2. **Fix PowerShell 7+ breakage in `scripts/windows/maintenance/New-SystemRestorePoint.ps1` (`L-02`)**: Migrate `Enable-ComputerRestore`, `Get-ComputerRestorePoint`, and `Checkpoint-Computer` to `root\default:SystemRestore` CIM calls; add `PSUseCompatibleCommands` (or banned PS5.1-only cmdlet checks) to CI.
3. **Revise `{{VariableName}}` wrapper guidance (`L-03`)**: Update `knowledge/scripting-and-variables.md`, `blueprints/automations/wake-on-lan.json`, and `blueprints/automations/service-auto-remediation.json` to document the `\n'@` parse-time breakout risk and require upstream validation / Base64 encoding or environment-variable binding.

### `P1` — Next Sprint (Security Hardening & Correctness)
4. **Harden `-BaseUrl` and error scrubbing in `api/LevelRmm/LevelRmm.psm1` (`L-04`)**: Reject cross-origin `-BaseUrl` overrides on authenticated calls and scrub `$plainKey` inside `Protect-LevelErrorText`.
5. **Restrict `-RootPath` in `scripts/windows/inventory/Get-LargeFoldersReport.ps1` (`L-05`)**: Reject UNC paths and non-FileSystem PSDrives before `Test-Path`/`Get-Item`.
6. **Fix OneDrive cloud-filter handling & add traversal caps in `scripts/windows/security/Find-ExposedCredentialFile.ps1` (`L-06`)**: Allow `IO_REPARSE_TAG_CLOUD*` metadata traversal while blocking symlinks/junctions, and enforce bounded depth/file caps with `truncated` output.
7. **Fix `api/examples/Get-OpenAlertsReport.ps1` (`L-07`)**: Default to `-Status 'active'` and update `tools/Test-LevelApiOffline.ps1`.
8. **Address locale fragility (`L-08`) and security audit blind spots (`L-09`)**: Remove English-only parsing in `Get-TimeSyncStatus.ps1` and `Set-AlwaysOnPowerPolicy.ps1`; verify `ModuleNames` and PS7 policy inheritance in `Get-PowerShellLoggingStatus.ps1`; push 4672 SID filtering into `-FilterXml` with truncation reporting in `Get-AdminLogonEvents.ps1`.

### `P2` — Maintenance & Polish
9. **Fix `$mockPid` initialization (`L-10`)** in `tools/Test-LevelApiOffline.ps1:140`.
10. **Fix cross-platform `Join-Path`, `.venv` exclusion, and `Update-OpenApiSpec.ps1` redirect/host guards (`L-11`)**.
11. **Close minor endpoint/helper gaps (`L-12`)**: Add ADSI fallback to `Get-SecurityPosture.ps1`, verify package ID in `Test-WingetPackage.ps1` stdout, use `$env:ProgramW6432` in `Get-LevelAgentHealth.ps1`, and clarify/remove unused `-StaleAfterMinute` in `tools/LevelScriptHelpers.ps1`.
