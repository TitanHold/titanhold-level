# Security, Architecture & Invariant Audit — `titanhold-level`

- **Model ID:** `gemini-4-hydrogen-xhigh`
- **Audit Date:** `2026-12-22`
- **Repository:** `titanhold-level`
- **HEAD Commit (SHA-256):** `5d97bbd76e2c21fa40e215a9bc7a0c92280b1824726f98b6c67b80d0bac40717`
- **Executive Verdict:** `CONDITIONAL GO`
- **Overall Score:** `88/100`

---

## 1. Executive Summary & Audit Scope

`titanhold-level` is a well-structured internal operations repository combining 46 production Windows endpoint PowerShell scripts (plus 1 starter template) with companion `.meta.json` descriptors, a 35-function PowerShell 5.1/7+ REST API v2 module (`api/LevelRmm/` covering all 21 paths / 36 operations in `api/schema/level-v2-rest-api.json`), 16 declarative blueprints (`blueprints/`), offline mock API and validation harnesses (`tools/`), Antigravity skills (`skills/`), and human documentation (`docs/`, `knowledge/`).

### Audit Scope
- **PowerShell Module & Examples:** Inspected all 1,264 lines of `api/LevelRmm/LevelRmm.psm1`, `api/LevelRmm/LevelRmm.psd1`, `api/schema/Update-OpenApiSpec.ps1`, `api/schema/level-v2-rest-api.json`, and all 6 scripts in `api/examples/`.
- **Endpoint Scripts & Metadata:** Inspected all 46 production `.ps1` scripts across `scripts/windows/{diagnostics,inventory,maintenance,remediation,security,software}/`, `scripts/_templates/template.ps1`, and cross-checked all 47 `.meta.json` files against `schemas/script-meta.schema.json`.
- **Tooling, Blueprints, Knowledge & CI:** Inspected `tools/validate_repo.py`, `tools/build_catalog.py`, `tools/Test-Repo.ps1`, `tools/Test-LevelApiOffline.ps1`, `tools/mock_level_api.py`, `tools/LevelScriptHelpers.ps1`, `tools/New-LevelScript.ps1`, `tools/New-LevelBlueprint.ps1`, `PSScriptAnalyzerSettings.psd1`, `.github/workflows/ci.yml`, `blueprints/`, `skills/`, `docs/`, and `knowledge/`.
- **Environment Constraints:** Audited statically for Windows PowerShell 5.1 / 7+ behavior (no `pwsh`/`powershell.exe` in Linux container); executed Python offline validators, catalog check, mock API self-test, and `tests/test_repo_structure.py` read-only.

Overall engineering quality is high: endpoint scripts consistently enforce `Set-StrictMode -Version Latest`, explicit exit codes, parameter validation, and `-DryRun`, and zero committed secrets or PS7-only syntax leaks were found. The `CONDITIONAL GO` verdict reflects three medium issues in API path canonicalization, Windows PowerShell 5.1 TLS negotiation, and local Windows contributor test tooling, alongside the unverified live `api.level.io/v2` `DELETE` + JSON-body behavior (`F-32`).

---

## 2. Findings Summary Table

| ID | Severity | Category | File(s) | Summary |
| :--- | :--- | :--- | :--- | :--- |
| `L-01` | Medium | Input Validation / Path Traversal | `api/LevelRmm/LevelRmm.psm1` | Mixed `%2e` dot-segment traversal (`/.%2e/`, `/%2e./`) and single-dot IDs (`.`) bypass `Invoke-LevelApiRequest` path guards and normalize in `System.UriBuilder`. |
| `L-02` | Medium | TLS / PS 5.1 Compatibility | `api/LevelRmm/LevelRmm.psm1`, `api/schema/Update-OpenApiSpec.ps1` | Unconditional `SecurityProtocol -bor Tls12` overwrites `SystemDefault` (`0`) on PS 5.1, silently disabling TLS 1.3 negotiation on modern Windows. |
| `L-03` | Medium | Developer Tooling / CI Parity | `tools/Test-Repo.ps1` | File discovery excludes `exports`, `logs`, `secrets`, `.git` but omits `.venv`, causing `PSScriptAnalyzer` to lint `.venv/Scripts/Activate.ps1` after `uv` runs. |
| `L-04` | Low | Locking Correctness / Docs Drift | `tools/LevelScriptHelpers.ps1`, `knowledge/script-patterns.md` | `Invoke-WithLevelScriptLock` accepts `StaleAfterMinute` without enforcing it, and `knowledge/script-patterns.md` still describes superseded `CreateNew`/`%ProgramData%` lock semantics. |
| `L-05` | Low | CLI Argument Sanitization | `scripts/windows/maintenance/Invoke-UserRebootPrompt.ps1` | Leading `-` followed by space and `/` (e.g., `- /V`) leaves a leading `/` after `.Trim()`, allowing `msg.exe` flag smuggling. |
| `L-06` | Low | Diagnostics Accuracy | `scripts/windows/diagnostics/Test-Win11Readiness.ps1` | Queries `$secureBoot` via `Confirm-SecureBootUEFI` but omits `$secureBoot` from `$checksPassed`, exiting `0` even when Secure Boot is disabled. |
| `L-07` | Low | Validator Extensibility | `tools/validate_repo.py`, `schemas/script-meta.schema.json` | Schema supports `bash`/`python`/`osquery`/`macos`/`linux`, but `validate_repo.py` hardcodes `.ps1` companion paths and scans only `*.ps1`. |
| `L-08` | Low | Cross-Platform `pwsh` Portability | `api/examples/*.ps1`, `tools/Test-LevelApiOffline.ps1` | Hardcoded `'api\LevelRmm\LevelRmm.psd1'` backslash child paths fail if run on Linux/macOS `pwsh`, despite cross-platform PS 7+ module support. |
| `L-09` | Low | API Contract & Live Verification | `api/LevelRmm/LevelRmm.psm1` | `Invoke-LevelAutomationWebhook` stringifies `device_ids` if passed inside `-Parameters` without `-DeviceIds`; `DELETE` JSON-body `Expect: 100-continue` (`F-32`) awaits live tenant test. |
| `L-10` | Info | Audit Coverage & Docs Mismatch | `scripts/windows/security/Get-LocalAdminAudit.ps1`, `scripts/windows/security/Find-RemoteAccessTools.ps1` | `Get-LocalAdminAudit.ps1` header claims substring/exact match but uses exact `HashSet` match (safer) and lacks inner DC guard in ADSI fallback; `Find-RemoteAccessTools.ps1` `Level` regex only matches `^Level(\s+Agent\s+Service)?$`. |

---

## 3. Detailed Findings

### `L-01` — Mixed `%2e` Traversal & Single-Dot ID Normalization Bypass in `Invoke-LevelApiRequest`
- **Severity:** Medium
- **Category:** Input Validation / Path Traversal
- **Location:** `api/LevelRmm/LevelRmm.psm1:279-282,325-340,468-1166`
- **Details:** `Invoke-LevelApiRequest` validates `$Path` at `api/LevelRmm/LevelRmm.psm1:279`:
  `if ([string]::IsNullOrWhiteSpace($Path) -or $Path -match '(^|[\\/])\.\.([\\/]|$)' -or $Path -match '(?i)%2e%2e|%2f|%5c' -or $Path -match '[\x00-\x1F]' -or $Path.Contains('\') -or $Path.Contains('?') -or $Path.Contains('#'))`
  Two bypasses exist before `$uriBuilder = New-Object System.UriBuilder ($resolvedBaseUrl + $relativePath)` (`api/LevelRmm/LevelRmm.psm1:326`) canonicalizes the URI via `.Uri.AbsoluteUri` (`api/LevelRmm/LevelRmm.psm1:354`):
  1. **Mixed-encoded dot segments:** Paths such as `/devices/.%2e/alerts` or `/devices/%2e./%2e./v1/internal` do not match `(?i)%2e%2e` or `(^|[\\/])\.\.([\\/]|$)`. Because `.` (`0x2E`) is an RFC 3986 unreserved character, .NET `System.Uri` unescapes `%2e` to `.` prior to dot-segment compression, resolving `/v2/devices/%2e./%2e./v1/internal` to `https://api.level.io/v1/internal`.
  2. **Single-dot segments & wrapper IDs:** Wrapper cmdlets (`Get-LevelDevice`, `Get-LevelAlert`, `Remove-LevelDevice`, `Resolve-LevelAlert`, etc.) escape `$Id` via `[Uri]::EscapeDataString($Id)`. Passing `-Id '.'` produces `'.'` (unreserved), so `Get-LevelDevice -Id '.'` requests `/v2/devices/.`, which `System.Uri` normalizes to `/v2/devices/` (returning the device collection rather than a single device or rejecting invalid input).
- **Remediation:**
  1. Reject any `(?i)%2e` anywhere in `$Path` (or iteratively decode unreserved encodings and reject any segment equal to `.` or `..` after splitting on `/`).
  2. Add a shared identifier guard in `LevelRmm.psm1` rejecting whitespace-only strings, `.`, and `..` on all `-Id` and `-Token` parameters.

### `L-02` — Unconditional `SecurityProtocol -bor Tls12` Overwrites `SystemDefault` on PowerShell 5.1
- **Severity:** Medium
- **Category:** TLS / PS 5.1 Compatibility
- **Location:** `api/LevelRmm/LevelRmm.psm1:216-219,302-305`, `api/schema/Update-OpenApiSpec.ps1:28-31`
- **Details:** Both `Connect-LevelApi` (`api/LevelRmm/LevelRmm.psm1:216-219`), `Invoke-LevelApiRequest` (`api/LevelRmm/LevelRmm.psm1:302-305`), and `Update-OpenApiSpec.ps1:28-31` execute:
  `if ($PSVersionTable.PSEdition -eq 'Desktop') { [System.Net.ServicePointManager]::SecurityProtocol = [System.Net.ServicePointManager]::SecurityProtocol -bor [System.Net.SecurityProtocolType]::Tls12 }`
  On Windows 10/11 and Server 2019+ running .NET Framework 4.7+/4.8, `SecurityProtocol` defaults to `0` (`SystemDefault`), enabling OS SChannel negotiation of TLS 1.2 and TLS 1.3. Performing `0 -bor 3072` replaces `SystemDefault` (`0`) with `Tls12` (`3072`) only, silently disabling TLS 1.3.
- **Remediation:** Check `if ([int][System.Net.ServicePointManager]::SecurityProtocol -ne 0)` before applying `-bor [System.Net.SecurityProtocolType]::Tls12` (and conditionally `-bor Tls13` if present in `[Enum]::GetNames([System.Net.SecurityProtocolType])`), matching the pattern verified in `titanhold-unifi`.

### `L-03` — `tools/Test-Repo.ps1` Scans `.venv/` When Run After `uv` on Windows
- **Severity:** Medium
- **Category:** Developer Tooling / CI Parity
- **Location:** `tools/Test-Repo.ps1:22-26,461-467`, `CONTRIBUTING.md:20-26`
- **Details:** `CONTRIBUTING.md:21-24` directs contributors to run `uv run --offline python tools\validate_repo.py` followed by `tools\Test-Repo.ps1`. While `tools/validate_repo.py:16` skips `.venv`, `tools/Test-Repo.ps1:25` only filters paths matching `exports`, `logs`, `secrets`, or `.git` segments. When `uv` initializes `.venv` on Windows, it creates `.venv\Scripts\Activate.ps1`, which `Test-Repo.ps1` then feeds into AST parsing and `Invoke-ScriptAnalyzer -Settings PSScriptAnalyzerSettings.psd1`, risking false analyzer failures on third-party venv activation scripts.
- **Remediation:** Update `tools/Test-Repo.ps1:25` to also exclude `.venv` directory segments alongside `exports`, `logs`, `secrets`, and `.git`.

### `L-04` — Dead `StaleAfterMinute` Parameter in `Invoke-WithLevelScriptLock` & Documentation Drift
- **Severity:** Low
- **Category:** Locking Correctness / Documentation Parity
- **Location:** `tools/LevelScriptHelpers.ps1:131-199`, `knowledge/script-patterns.md:28-36`
- **Details:** `Invoke-WithLevelScriptLock` (`tools/LevelScriptHelpers.ps1:134-136`) validates `[ValidateRange(1, 1440)][int]$StaleAfterMinute = 30` and serializes `stale_after_minute` into the lock payload (`tools/LevelScriptHelpers.ps1:179`), but never reads or enforces `StaleAfterMinute` anywhere in the function. Because the lock relies on `[IO.FileShare]::None` + `[IO.FileOptions]::DeleteOnClose` (`tools/LevelScriptHelpers.ps1:158-165`), dead processes release locks automatically via kernel handle closure, but a hung process holding the lock will never time out after `StaleAfterMinute`. Simultaneously, `knowledge/script-patterns.md:32-35` still documents the older `%ProgramData%\LevelRmm\locks\` + `[IO.FileMode]::CreateNew` + age/PID reclamation design rather than the actual `systemprofile\AppData\Local\LevelRmm\locks` + `DeleteOnClose` implementation.
- **Remediation:** Either remove `StaleAfterMinute` (or document it explicitly as advisory metadata for external diagnostics) and update `knowledge/script-patterns.md:32-35` to match `tools/LevelScriptHelpers.ps1:132-198`.

### `L-05` — `Invoke-UserRebootPrompt.ps1` Permits Leading `/` Option Smuggling Into `msg.exe`
- **Severity:** Low
- **Category:** Input Sanitization
- **Location:** `scripts/windows/maintenance/Invoke-UserRebootPrompt.ps1:40-45,56`
- **Details:** Lines 40-41 sanitize `$Message`:
  `$cleanMsg = (($Message -replace '[^A-Za-z0-9 .,:\-_!?()\[\]]', '').Trim()) -replace '^[\-/]+', ''`
  `$cleanMsg = $cleanMsg.Trim()`
  If `$Message` is `'- /V'` or `'- /SERVER:host'`, the regex strips the leading `'-'` before `.Trim()`, leaving `'/V'` or `'/SERVER:host'` to be passed as an argument to `& $msgExe '*' /TIME:300 $cleanMsg` (`Invoke-UserRebootPrompt.ps1:56`), where `msg.exe` interprets leading `/` tokens as CLI switches.
- **Remediation:** Strip leading whitespace, hyphens, and slashes iteratively (`^[\s\-/]+`) or loop until `$cleanMsg` no longer begins with `-` or `/` (or prefix safe non-empty text if stripped).

### `L-06` — `Test-Win11Readiness.ps1` Computes Secure Boot State Without Enforcing It in `$checksPassed`
- **Severity:** Low
- **Category:** Diagnostics Accuracy
- **Location:** `scripts/windows/diagnostics/Test-Win11Readiness.ps1:3,34-51,70,85,87`, `scripts/windows/diagnostics/Test-Win11Readiness.meta.json:4`
- **Details:** Both the `.SYNOPSIS` (`Test-Win11Readiness.ps1:3`) and `Test-Win11Readiness.meta.json:4` state that the script checks "UEFI/Secure Boot, and TPM 2.0 readiness". Lines 36-51 capture `$secureBoot = [bool]$sb`, yet line 70 computes `$checksPassed = $is64Bit -and $ramOk -and $diskOk -and $cpuCoresOk -and ($firmwareType -eq 'UEFI') -and $tpmOk`, omitting `$secureBoot`. On a UEFI device where Secure Boot is disabled (`secure_boot: false`), the script still exits `0` with `checks_passed: true`.
- **Remediation:** Either require `($secureBoot -eq $true)` in `$checksPassed` (or add an explicit `-RequireSecureBootEnabled` switch and clarify in `.meta.json` that `UEFI` capability rather than active Secure Boot enforcement is gated by default).

### `L-07` — `tools/validate_repo.py` Hardcodes `.ps1` Companion Paths Despite Multi-Language Schema
- **Severity:** Low
- **Category:** Validator Extensibility
- **Location:** `tools/validate_repo.py:290,360-375`, `schemas/script-meta.schema.json:45-51`
- **Details:** `schemas/script-meta.schema.json:46,50` permits `macos`/`linux`/`cross-platform` and `bash`/`zsh`/`python`/`osquery`/`ansible`/`go`, but `tools/validate_repo.py:290` enforces `expected_script_path = rel[: -len(".meta.json")] + ".ps1"` and `validate_scripts_tree` (`tools/validate_repo.py:362-375`) only pairs `*.ps1` files with `*.meta.json`.
- **Remediation:** Map `language` to expected extensions in `validate_repo.py` (e.g., `powershell` -> `.ps1`, `bash`/`zsh` -> `.sh`/`.zsh`, `python` -> `.py`) instead of hardcoding `.ps1`.

### `L-08` — Hardcoded Windows Backslashes in `api/examples/*.ps1` & `Test-LevelApiOffline.ps1`
- **Severity:** Low
- **Category:** Cross-Platform `pwsh` Compatibility
- **Location:** `api/examples/Export-DeviceInventory.ps1:25`, `api/examples/Get-ActivityAuditReport.ps1:20`, `api/examples/Get-OpenAlertsReport.ps1:19`, `api/examples/Get-PendingUpdatesReport.ps1:18`, `api/examples/Get-StaleDevicesReport.ps1:24`, `api/examples/Test-WebhookPayload.ps1:25`, `tools/Test-LevelApiOffline.ps1:17`
- **Details:** All 6 API example scripts and `Test-LevelApiOffline.ps1` invoke `Join-Path -Path $repoRoot -ChildPath 'api\LevelRmm\LevelRmm.psd1'`. Because `api/LevelRmm/` itself is pure .NET/PS 5.1 & 7+ compatible, operators running `pwsh` on Linux or macOS cannot execute the REST API examples because `\` is treated as a literal filename character on POSIX.
- **Remediation:** Use nested `Join-Path` calls or forward slashes (`'api/LevelRmm/LevelRmm.psd1'`), which PowerShell resolves cleanly on both Windows and POSIX.

### `L-09` — `Invoke-LevelAutomationWebhook` `device_ids` Coercion & Unverified Live `DELETE` Expect Header (`F-32`)
- **Severity:** Low
- **Category:** API Contract Hygiene
- **Location:** `api/LevelRmm/LevelRmm.psm1:377-378,673-690`
- **Details:**
  1. In `Invoke-LevelAutomationWebhook` (`api/LevelRmm/LevelRmm.psm1:685-689`), if `-DeviceIds` is omitted and the caller supplies `device_ids` inside `-Parameters` (e.g., `-Parameters @{ device_ids = @('dev_1') }`), line 688 casts `[string]$Parameters[$k]`, flattening the array into a string instead of preserving an array or rejecting the key (the duplicate-key guard on line 674 only runs when `$hasDeviceIds` is true).
  2. As noted at `api/LevelRmm/LevelRmm.psm1:377` (`F-32`), Windows PowerShell 5.1 `Invoke-RestMethod -Method DELETE` with a JSON body sends `Expect: 100-continue` via .NET Framework `HttpWebRequest`, which is tested against `tools/mock_level_api.py` (`tools/Test-LevelApiOffline.ps1:274`) but not yet verified against live `https://api.level.io/v2`.
- **Remediation:** Reject or handle `device_ids` consistently inside `Invoke-LevelAutomationWebhook` regardless of whether `-DeviceIds` was supplied, and verify `Remove-LevelTagDevice` / `Remove-LevelGroupDevice` / `Remove-LevelCustomFieldValue` against a live Level.io sandbox tenant under Windows PowerShell 5.1.

### `L-10` — `Get-LocalAdminAudit.ps1` Documentation / DC Guard & `Find-RemoteAccessTools.ps1` Agent Signature
- **Severity:** Info
- **Category:** Security Diagnostics / Accuracy
- **Location:** `scripts/windows/security/Get-LocalAdminAudit.ps1:5,42-82,89-117`, `scripts/windows/security/Find-RemoteAccessTools.ps1:18`
- **Details:**
  1. `Get-LocalAdminAudit.ps1:5` states `(case-insensitive substring/exact match on leaf name or full name)`, while lines 91-93 implement exact `HashSet.Contains` matching on full name, leaf name, or SID (exact match is safer against false positives; update the comment). Additionally, lines 45-47 lack an inner `try/catch` around the `[ADSI]` fallback (unlike `Get-UserAccountsReport.ps1:25-40`), and when `$AllowedPrincipals` is empty (`''`) with `unresolved_sid_count > 0`, `compliant` remains `$true` and exits `0`.
  2. `Find-RemoteAccessTools.ps1:18` matches `Level` with `^Level(\s+Agent\s+Service)?$`; if `DisplayName` in Uninstall keys or a helper service differs (e.g., `Level Agent`), it could avoid matching `'Level'`.
- **Remediation:** Align the `.PARAMETER AllowedPrincipals` comment in `Get-LocalAdminAudit.ps1:5` with exact matching and optionally flag unresolved SIDs cleanly.

---

## 4. Repo-Specific Invariant Audit (`titanhold-level`)

| Invariant | Status | Verification Evidence |
| :--- | :--- | :--- |
| **PS 5.1 & 7+ Dual Compatibility** | **Pass (with `L-02`, `L-08`)** | All 47 endpoint/template scripts and `LevelRmm` avoid `&&`, `||`, `??`, `?.`, ternary, `[Convert]::ToHexString`, `[RandomNumberGenerator]::Fill`, `FixedTimeEquals`, `-AsHashtable`, and `@($genericList)`. `PSScriptAnalyzerSettings.psd1` targets `@('5.1', '7.4')`. Only `L-02` (`SystemDefault` TLS overwrite) and `L-08` (example backslash paths) require fixes. |
| **`LOCAL SYSTEM` Assumptions** | **Pass** | All 46 production scripts declare `run_as: system`. WinGet scripts (`Test-WingetPackage.ps1`, `Install-WingetPackage.ps1`, `Invoke-WingetUpgradeAll.ps1`) dynamically resolve `winget.exe` under `%ProgramW6432%\WindowsApps\Microsoft.DesktopAppInstaller_*_8wekyb3d8bbwe\`; zero scripts assume `HKCU:` or mapped user drives. |
| **`{{VariableName}}` Pre-Execution Safety** | **Pass (with `L-05`)** | `template.ps1:25-56`, `Repair-WindowsService.ps1:43`, `Rename-Workstation.ps1:23`, `Install-WingetPackage.ps1:53`, `Test-WingetPackage.ps1:52`, `Invoke-WakeOnLan.ps1:95`, `Disable-LocalUserAccount.ps1:34`, `Set-WindowsLapsConfig.ps1:69`, `Set-ScheduledReboot.ps1:33`, and `Get-InstalledSoftware.ps1:26` (2s ReDoS timeout) validate/allowlist inputs with zero `Invoke-Expression` usage. Only `L-05` (`msg.exe` leading `/`) has a minor edge case. |
| **Explicit Exit Codes & StrictMode** | **Pass** | Verified across all 47 scripts: every script declares `Set-StrictMode -Version Latest`, `$ErrorActionPreference = 'Stop'`, and explicit `exit 0` / `exit 1` / `exit 2` in `try`/`catch`. |
| **API v2 Raw `Authorization` Header** | **Pass** | `api/LevelRmm/LevelRmm.psm1:349` sends raw key in `Authorization` (no `Bearer ` prefix), stores key as `SecureString` (`LevelRmm.psm1:206`), redacts webhook tokens and URL userinfo (`Protect-LevelErrorText`, `LevelRmm.psm1:123-132`), disables redirects (`MaximumRedirection = 0`, `LevelRmm.psm1:357`), and rejects non-loopback `http://` (`Test-AllowedApiBaseUrl`, `LevelRmm.psm1:134-162`). |
| **Webhook HMAC Constant-Time Raw-Byte Check** | **Pass** | `Test-LevelWebhookSignature` (`LevelRmm.psm1:1168-1225`) accepts `[AllowEmptyCollection()][byte[]]$RawBodyBytes`, computes lowercase `sha256=<hex>`, and compares via `Test-ConstantTimeEquality` (`LevelRmm.psm1:32-50`) without short-circuiting. `api/examples/Test-WebhookPayload.ps1:45` reads exact bytes with `[IO.File]::ReadAllBytes`. |
| **`.meta.json` / Blueprint / Catalog / Skill Parity** | **Pass (with `L-04`, `L-07`)** | All 47 scripts and 16 blueprints pass schema validation (`validate_repo.py`), `docs/CATALOG.md` matches `build_catalog.py --check`, and skills/human guides (`docs/`) match 1:1. |
| **Git SHA-256 Handling** | **Pass** | `rg` scan confirmed zero 40-char SHA-1 commit regexes; `README.md:5`, `CONTRIBUTING.md:8`, `AGENTS.md:23`, and `.github/workflows/ci.yml` (`actions/checkout@3d3c42e... # v7.0.1`) support SHA-256 commits. |
| **CI & Offline Validators** | **Pass (with `L-03`)** | Verified locally: `uv run --offline python tools/validate_repo.py`, `tools/build_catalog.py --check`, `tools/mock_level_api.py --self-test`, and `unittest discover -s tests` all pass. CI runs Ubuntu validator + ShellCheck + Windows PS 5.1 & PS 7 `Test-Repo.ps1 -RequireAnalyzer` + `Test-LevelApiOffline.ps1`. |

---

## 5. Strengths & Verified-Clean Areas

- **Endpoint Script Safety Discipline:** Reparse-point traversal protection is consistently implemented across `Invoke-TempCleanup.ps1`, `Find-ExposedCredentialFile.ps1`, `Get-LargeFoldersReport.ps1`, `Reset-WindowsUpdate.ps1`, and `LevelScriptHelpers.ps1` (checking root, subdirectory, and file `ReparsePoint` attributes).
- **Sensitive Data Hygiene:** `Get-BitLockerRecoveryStatus.ps1` and `Get-SecurityPosture.ps1` inspect protector presence only and never emit BitLocker recovery passwords; `Find-ExposedCredentialFile.ps1` inspects filenames only (never reading contents) and offers `-RedactFileNames`; `api/mcp/README.md:20` explicitly warns about `include_recovery_keys=true` RBAC exposure on Read-Only API keys.
- **Built-in Account Protection:** Both `Disable-LocalUserAccount.ps1:39-60` and `Clear-StaleUserProfile.ps1:33-68` guard against built-in SIDs/RIDs (`S-1-5-18/19/20/80-/82-/83-/90-/96-`, RIDs `500/501/503/504`) and Windows `1601` FILETIME epoch values, and `Disable-LocalUserAccount.ps1` + `Get-LocalAdminAudit.ps1` + `Get-UserAccountsReport.ps1` handle orphaned SID errors in `Get-LocalGroupMember` via ADSI fallback.
- **Offline API Test Infrastructure:** `tools/mock_level_api.py` and `tools/Test-LevelApiOffline.ps1` simulate all 36 OpenAPI operations, cursor pagination (`starting_after`, `ending_before`), `429`/`5xx` `Retry-After` (both integer and HTTP-date), `DELETE` JSON bodies, and DNS-rebinding-safe loopback control routes while sanitizing tokens from telemetry.

---

## 6. Prioritized Remediation Roadmap

- **P0 (Before Live Production / Heavy Module Reuse):**
  1. Fix `L-01` in `api/LevelRmm/LevelRmm.psm1:279` to reject all `%2e` encodings and single-dot `.` segments, and validate `-Id` / `-Token` wrapper parameters against `.` and `..`.
  2. Fix `L-02` in `api/LevelRmm/LevelRmm.psm1:216-219,302-305` and `api/schema/Update-OpenApiSpec.ps1:28-31` to preserve `SystemDefault` (`0`) when configuring `ServicePointManager.SecurityProtocol`.
  3. Verify `F-32` (`L-09`) `DELETE` + JSON-body behavior (`Remove-LevelTagDevice`, `Remove-LevelGroupDevice`, `Remove-LevelCustomFieldValue`) against a live Level.io tenant on Windows PowerShell 5.1.
- **P1 (Next Maintenance Window):**
  1. Fix `L-03` in `tools/Test-Repo.ps1:25` to exclude `.venv` so contributors running `uv` before `Test-Repo.ps1` do not hit `Activate.ps1` lint errors.
  2. Fix `L-05` in `scripts/windows/maintenance/Invoke-UserRebootPrompt.ps1:40-41` to prevent leading `/` or `-` argument smuggling into `msg.exe`.
  3. Resolve `L-04` (`StaleAfterMinute` in `tools/LevelScriptHelpers.ps1` and `knowledge/script-patterns.md` lock docs) and `L-06` (`Test-Win11Readiness.ps1` Secure Boot gating).
- **P2 (Backlog / Polish):**
  1. Fix `L-07` in `tools/validate_repo.py` when onboarding non-Windows (`macos`/`linux`) scripts.
  2. Fix `L-08` in `api/examples/*.ps1` and `tools/Test-LevelApiOffline.ps1` for POSIX `pwsh` portability, and address `L-09` (`device_ids` inside `-Parameters`) and `L-10` (doc comment alignment in `Get-LocalAdminAudit.ps1`).
