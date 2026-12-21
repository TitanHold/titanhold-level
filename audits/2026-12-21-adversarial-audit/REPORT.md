# Adversarial Security Audit & Architecture Review: `levelioscripts`

- **Repository**: `adpaolucci/levelioscripts` (private internal operations repo)
- **Companion Run Artifacts**: [verification-output.md](./verification-output.md), [run_full_audit.py](./artifacts/run_full_audit.py), [Invoke-EdgeCaseAudit.ps1](./artifacts/Invoke-EdgeCaseAudit.ps1), [Test-Ps51HttpAndStrictMode.ps1](./artifacts/Test-Ps51HttpAndStrictMode.ps1)
- **Evaluated Commit (`HEAD`)**: `4528d76f89cad0b75572bc8d2c63811770c4903841650f3ff3995a52563cbf1b` (Git **SHA-256** object format, 7 total commits)
- **Audit Mode**: Strictly read-only (`git status` verified empty before and after; temporary AST/loopback/history checks executed exclusively from `scratch/`)
- **Coverage**: **159 / 159 tracked files (100.0%)** inspected line-by-line and programmatically cross-verified

---

## 1. Executive Verdict & Readiness Score

> [!WARNING]
> **Pilot Rollout Verdict: CONDITIONAL NO-GO for unattended mutating automations / monitor alerting (`Readiness Score: 74 / 100`) — GO for read-only inventory & manual `-DryRun` lab testing after `P0` patches (~2–3 hours of surgical fixes).**

The repository has an unusually clean architectural foundation: 100% BOM-free UTF-8 and LF hygiene across all 159 tracked files, zero secrets or tenant leaks across the entire 7-commit SHA-256 Git history, proper `SecureString` BSTR zeroing and constant-time HMAC-SHA256 webhook verification, zero PowerShell 5.1 syntax errors across all 60 PowerShell files, and clean-room separation from copyleft (`GPL`/`AGPL`) RMM frameworks.

However, deep line-by-line adversarial inspection and live PowerShell 5.1 reproductions uncovered **32 concrete findings** (`1 Critical`, `8 High`, `13 Medium`, `7 Low`, `3 Nit`) that must be addressed before enabling unattended `LOCAL SYSTEM` remediation or production alerting:

1. **`LOCAL SYSTEM` Junction-Traversal Arbitrary File Deletion (`F-01`, Critical)**: Under Windows PowerShell 5.1, `Get-ChildItem -Recurse` in [Invoke-TempCleanup.ps1](../../scripts/windows/maintenance/Invoke-TempCleanup.ps1#L55) traverses unprivileged user-planted NTFS directory junctions inside world-writable `C:\Windows\Temp`, allowing any non-admin local user to trigger `LOCAL SYSTEM` deletion of arbitrary files older than `MaxAgeDays` anywhere on the filesystem.
2. **Built-in Account & Orphaned-SID Security Bypasses (`F-02`, `F-03`, `F-04`, High)**: [Clear-StaleUserProfile.ps1](../../scripts/windows/maintenance/Clear-StaleUserProfile.ps1#L33) and [Disable-LocalUserAccount.ps1](../../scripts/windows/security/Disable-LocalUserAccount.ps1#L37) guard built-in accounts by English name only (missing SID/RID `-500`/`-501`/`-503`/`-504` checks), risking deletion or lockout of renamed/localized break-glass Administrator accounts. Multiple scripts rely on PS 5.1 `Get-LocalGroupMember -SID 'S-1-5-32-544'`, which throws on any orphaned AD/Entra SID and is caught silently — reporting `is_admin: false` for all users or leaving offboarded accounts inside local `Administrators` while exiting `0`. [Get-RdpExposureStatus.ps1](../../scripts/windows/security/Get-RdpExposureStatus.ps1#L17) ignores GPO/Intune `Policies` registry overrides and treats missing `UserAuthentication` (`$null`) as NLA-compliant.
3. **Dead Security Monitors, Perpetual Service Alert Loops & Non-Idempotent Forced Restarts (`F-05`, `F-06`, High)**: Security monitor blueprints wire `Enable-MicrosoftDefender.ps1 -DryRun`, `Get-SecurityPosture.ps1`, and `Get-PowerShellLoggingStatus.ps1` as health checks even though all three **unconditionally `exit 0`** when protections are disabled; [windows-baseline-health.json](../../blueprints/monitors/windows-baseline-health.json#L34) monitors trigger-start `wuauserv` as always-running (causing 24/7 false-alert/remediation loops); and [Repair-WindowsService.ps1](../../scripts/windows/remediation/Repair-WindowsService.ps1#L87) executes `Restart-Service -Force` even when a service is **already `Running`**, risking forced restarts of live Domain Controller (`NTDS`, `DNS`) or Exchange services.
4. **Lockfile Concurrency/ACL Flaws, `{{VariableName}}` Binding Gap & OpenAPI v2 Contract Mismatches (`F-07`, `F-08`, `F-09`, High)**: `Invoke-WithLevelScriptLock` disposes its exclusive file handle before running `$ScriptBlock` and defaults to user-writable `%ProgramData%`; blueprints omit mandatory script parameter bindings without documenting safe `{{VariableName}}` binding for `param()` scripts; and `LevelRmm.psm1` blocks webhook `additionalProperties` (breaking the repo's own `wake-on-lan.json` webhook), organization-global custom field mutations, and group unassignment (`null`).

---

## 2. Audit Coverage Accounting

| Audit Dimension | Total Count | Inspected Line-by-Line | Programmatically Verified | Unverifiable Offline (`Needs live verification`) |
| :--- | ---: | ---: | ---: | :--- |
| **All tracked repository files (`git ls-files`)** | **159** | **159 (100%)** | **159 (100%)** | **0** files skipped; 5 runtime behaviors flagged below |
| PowerShell endpoint scripts (`scripts/**/*.ps1`) | 46 | 46 | 46 (PS 5.1 AST + param/exit parity) | Live Windows Server/DC/Entra/non-EN OS behavior & PS 7 runtime (`pwsh` not installed on audit host) |
| Companion script metadata (`scripts/**/*.meta.json`) | 46 | 46 | 46 (strict JSON Schema + AST diff) | Level.io UI script parameter binding semantics |
| `LevelRmm` module, manifest, OpenAPI spec & updater (`api/`) | 5 | 5 | 5 (36 OpenAPI ops ↔ 35 functions + TCP loopback) | Live `api.level.io/v2` `DELETE`-body gateway behavior & remote spec drift |
| API CLI examples & MCP review (`api/examples/`, `api/mcp/`) | 7 | 7 | 7 (AST + `ConvertTo-Json` edge repros) | Live tenant pagination & `pbozzay/level-mcp` npm advisories |
| Declarative blueprints (`blueprints/**/*.json` + `README.md`) | 17 (`16` JSON + `1` MD) | 17 | 17 (strict JSON Schema + script param/timeout diff) | Level.io osquery stdout capture format & condition syntax |
| Knowledge base (`knowledge/*.md`) | 13 | 13 | 13 (link check + snippet repros) | Items explicitly marked `Verify in tenant` |
| Human guides & generated catalog (`docs/*.md`, root `*.md`) | 8 | 8 | 8 (`build_catalog.py --check` + link check) | — |
| Agent skills (`.agents/skills/*/SKILL.md`) | 3 | 3 | 3 (frontmatter + human-guide parity diff) | — |
| Tooling, schemas, CI & dotfiles (`tools/`, `schemas/`, `.github/`, root) | 14 | 14 | 14 (schema rule diff + scaffolder `-DryRun`) | Live GitHub Actions runner SHA-256 checkout & `v7` action tags |
| Git commit history (`git log --all -p`) | 7 commits | 7 commit diffs | 7 commits (12 secret/PII/title/SHA-1 regexes) | — |

---

## 3. Summary Findings Table

| ID | Severity | Category | Location (`file:line`) | One-Line Summary |
| :--- | :--- | :--- | :--- | :--- |
| `F-01` | **Critical** | Security / EoP | [Invoke-TempCleanup.ps1](../../scripts/windows/maintenance/Invoke-TempCleanup.ps1#L55) | `LOCAL SYSTEM` `Get-ChildItem -Recurse` traverses user-created NTFS junctions in `C:\Windows\Temp`, enabling arbitrary file deletion in PS 5.1. |
| `F-02` | **High** | Security / Safety Guard | [Clear-StaleUserProfile.ps1](../../scripts/windows/maintenance/Clear-StaleUserProfile.ps1#L33) | Protects built-in accounts by English folder/account name only (no SID/RID `-500` check), risking deletion/lockout of renamed or localized admins (also in [Disable-LocalUserAccount.ps1](../../scripts/windows/security/Disable-LocalUserAccount.ps1#L37)). |
| `F-03` | **High** | Security / Access Control | [Disable-LocalUserAccount.ps1](../../scripts/windows/security/Disable-LocalUserAccount.ps1#L72) | `Get-LocalGroupMember` throws on orphaned AD/Entra SIDs; silent catch leaves disabled user in `Administrators` and marks all users `is_admin: false` in [Get-UserAccountsReport.ps1](../../scripts/windows/diagnostics/Get-UserAccountsReport.ps1#L16). |
| `F-04` | **High** | Security / Compliance | [Get-RdpExposureStatus.ps1](../../scripts/windows/security/Get-RdpExposureStatus.ps1#L17) | Ignores GPO/Intune `Policies\...\Terminal Services` overrides, treats `$null` `UserAuthentication` as NLA-compliant (`exit 0`), and uses localized `'Remote Desktop'` group name. |
| `F-05` | **High** | Monitoring / Blueprints | [windows-admin-and-auth-security.json](../../blueprints/monitors/windows-admin-and-auth-security.json#L34) | Blueprints wire always-`exit 0` scripts (`Enable-MicrosoftDefender -DryRun`, `Get-SecurityPosture`, `Get-PowerShellLoggingStatus`) as monitors and monitor idle-stopped `wuauserv` in [windows-baseline-health.json](../../blueprints/monitors/windows-baseline-health.json#L34). |
| `F-06` | **High** | Reliability / Outage Risk | [Repair-WindowsService.ps1](../../scripts/windows/remediation/Repair-WindowsService.ps1#L87) | Force-restarts (`Restart-Service -Force`) services that are **already `Running`**, risking AD/Exchange outages and `ServiceName = 'Level'` agent self-termination. |
| `F-07` | **High** | Concurrency / Local DoS | [LevelScriptHelpers.ps1](../../tools/LevelScriptHelpers.ps1#L150) | `Invoke-WithLevelScriptLock` closes its exclusive file handle immediately (TOCTOU double-run race & 0-byte 30m wedge), skips PID start-time check, and uses user-writable `%ProgramData%`. |
| `F-08` | **High** | Architecture / Injection | [wake-on-lan.json](../../blueprints/automations/wake-on-lan.json#L35) | Blueprints omit mandatory script bindings (`-ServiceName`, `-MacAddress`, `-TargetCidr`), interpolate `'{{cf_wake_on_lan_subnet}}'` into raw osquery SQL, and lack safe `{{Variable}}` → `param()` guidance. |
| `F-09` | **High** | API Spec Parity | [LevelRmm.psm1](../../api/LevelRmm/LevelRmm.psm1#L447) | `Invoke-LevelAutomationWebhook` drops `additionalProperties` (cannot invoke `wake-on-lan.json`); `Set-`/`Remove-LevelCustomFieldValue` block org-global values; `Update-LevelDevice`/`Group` cannot pass `null`. |
| `F-10` | **Medium** | Security / Secret Exposure | [api/mcp/README.md](../../api/mcp/README.md#L18) | Read-Only Level.io API keys still expose plaintext BitLocker/FileVault recovery keys via `GET /v2/devices?include_recovery_keys=true` to MCP/LLM clients. |
| `F-11` | **Medium** | Reliability / Disk Space | [Reset-WindowsUpdate.ps1](../../scripts/windows/remediation/Reset-WindowsUpdate.ps1#L46) | Accumulates multi-GB `.bak-*` folders indefinitely, skips wait-for-stop before `Rename-Item`, starts `msiserver`, and exits `0` even if `wuauserv` fails to restart. |
| `F-12` | **Medium** | Locale / Drift Detection | [Set-AlwaysOnPowerPolicy.ps1](../../scripts/windows/maintenance/Set-AlwaysOnPowerPolicy.ps1#L88) | Parses English-only `powercfg` output (silently exiting `0` as compliant on non-English Windows), skips post-apply NIC verification, and misses `$null` `HiberbootEnabled`. |
| `F-13` | **Medium** | Locale / False Healthy | [Get-TimeSyncStatus.ps1](../../scripts/windows/diagnostics/Get-TimeSyncStatus.ps1#L33) | Parses English-only `w32tm` labels and reports `healthy: true` (`exit 0`) when unsynchronized on `Local CMOS Clock` or `Free-running System Clock`. |
| `F-14` | **Medium** | Software / WinGet | [Install-WingetPackage.ps1](../../scripts/windows/software/Install-WingetPackage.ps1#L43) | `PackageId` regex blocks `+` (`Notepad++.Notepad++`) and allows leading `-` (`--help` false-positives `Test-WingetPackage.ps1`); `winget list` column truncation & non-idempotent `0x8A15002B` exit. |
| `F-15` | **Medium** | Security / Event Log | [Get-AdminLogonEvents.ps1](../../scripts/windows/security/Get-AdminLogonEvents.ps1#L32) | Event `4672` includes `NT AUTHORITY\SYSTEM` logons (100% false-positive alerts), and hardcoded `-MaxEvents 200` makes `-Threshold` values `201..10000` unreachable. |
| `F-16` | **Medium** | Diagnostics / Event Log | [Get-BsodReport.ps1](../../scripts/windows/diagnostics/Get-BsodReport.ps1#L21) | `-MaxEvents` cap precedes provider/severity filtering (`Dhcp-Client` 1001 events hide BSODs; Level 3 disk retry warnings hide Critical/Error events in [Get-DiskErrors.ps1](../../scripts/windows/diagnostics/Get-DiskErrors.ps1#L21)). |
| `F-17` | **Medium** | Security / Regex & RATs | [Find-RemoteAccessTools.ps1](../../scripts/windows/security/Find-RemoteAccessTools.ps1#L23) | Unanchored `Rescue` pattern flags benign OEM/backup tools as `LogMeIn`; default `AllowedTools = 'Level'` is dead; [Get-InstalledSoftware.ps1](../../scripts/windows/inventory/Get-InstalledSoftware.ps1#L38) `-NameFilter` lacks regex timeout. |
| `F-18` | **Medium** | File Traversal / DLP | [Get-LargeFoldersReport.ps1](../../scripts/windows/inventory/Get-LargeFoldersReport.ps1#L42) | PS 5.1 `Get-ChildItem -Recurse` follows nested directory junctions; [Find-ExposedCredentialFile.ps1](../../scripts/windows/security/Find-ExposedCredentialFile.ps1#L39) misses OneDrive Known Folder Move and logs raw filenames. |
| `F-19` | **Medium** | API Examples / JSON | [Get-StaleDevicesReport.ps1](../../api/examples/Get-StaleDevicesReport.ps1#L57) | Piping `@()` / 1-item arrays to `ConvertTo-Json` across 5 `api/examples/*.ps1` scripts writes 0-byte invalid JSON files or unwraps `[{...}]` to `{...}`; `Disconnect-LevelApi` not in `finally`. |
| `F-20` | **Medium** | API Module / Edge Cases | [LevelRmm.psm1](../../api/LevelRmm/LevelRmm.psm1#L848) | `Test-LevelWebhookSignature -RawBodyBytes` throws on empty `byte[]`; `Get-LevelPagedList` silently truncates at 50 pages; `-Path` permits `../` traversal; HTTP-date `Retry-After` ignored; `ConfirmImpact` gap. |
| `F-21` | **Medium** | StrictMode / Native CLIs | [Set-WindowsLapsConfig.ps1](../../scripts/windows/security/Set-WindowsLapsConfig.ps1#L66) | Missing `finally` leaks `$ErrorActionPreference = 'Continue'`, allows Entra LAPS config on non-Entra hosts, forces 8h logoff (`PostAuthenticationActions=3`), and native wrappers don't reset `$LASTEXITCODE`. |
| `F-22` | **Medium** | Validator & Schemas | [validate_repo.py](../../tools/validate_repo.py#L58) | Misses 7 JSON Schema constraints, `LEVEL_WEBHOOK_SECRET`/`--key`/JWTs, `.env.example` & non-`TEXT_EXTS` force-added files, PS 7 syntax operators, and Markdown link edge cases. |
| `F-23` | **Low** | Human ↔ AI Parity | [AGENTS.md](../../AGENTS.md#L48) | `AGENTS.md` and all 3 `SKILL.md` files omit `tools/build_catalog.py`, while [CONTRIBUTING.md](../../CONTRIBUTING.md#L32) & [curating-knowledge.md](../../docs/curating-knowledge.md#L23) falsely state `validate_repo.py` checks catalog freshness. |
| `F-24` | **Low** | Scaffolding / Templates | [New-LevelScript.ps1](../../tools/New-LevelScript.ps1#L60) | Mangled acronym slugs (`Get-RDPStatus` → `get-rdpstatus`), empty `variables: []` vs copied `template.ps1`, missing `Get-Verb` check, and missing `DryRun` in [template.meta.json](../../scripts/_templates/template.meta.json#L16). |
| `F-25` | **Low** | CI/CD & Test Coverage | [ci.yml](../../.github/workflows/ci.yml#L17) | Mutable action tags (`@v7.0.1` / `@v7.1.0`), unpinned PSGallery `PSScriptAnalyzer`, no job `timeout-minutes`/`concurrency`, and 0 mocked unit tests for endpoint/example scripts in [Test-Repo.ps1](../../tools/Test-Repo.ps1#L40). |
| `F-26` | **Low** | Script Edge Cases (Ops) | [Get-DnsServers.ps1](../../scripts/windows/diagnostics/Get-DnsServers.ps1#L45) | Numeric `address_family` & IPv6 `fec0::` false failures; `Checkpoint-Computer` Server failure & 24h throttle no-op; `shutdown.exe` `1190`/`1116` & PS 5.1 empty-arg bugs; `Spooler` `finally` masking; AD `Rename-Computer` failure. |
| `F-27` | **Low** | Script Edge Cases (HW) | [Test-Win11Readiness.ps1](../../scripts/windows/diagnostics/Test-Win11Readiness.ps1#L24) | `60GB` binary check fails 64 GB drives + 1st-socket logical CPU check + English exception regex; UPS/multi-battery `[0]` mismatch; 0-OS-volume BitLocker pass; missing `PowerShellCore` logging key. |
| `F-28` | **Low** | Docs & Blueprint Drift | [agent-lifecycle.md](../../knowledge/agent-lifecycle.md#L49) | `Get-Process \| Wait-Process -Name Level` throws `InputObjectNotBound`; `patching-and-updates.md` misses OpenAPI `updates.status` enum; blueprint description/`cf_` drift; WoL `/0`,`/31`,`/32` & loose MAC separators. |
| `F-29` | **Low** | Licensing & `.gitignore` | [Invoke-WakeOnLan.ps1](../../scripts/windows/remediation/Invoke-WakeOnLan.ps1#L5) | Missing full MIT permission/warranty notice (`THIRD_PARTY_NOTICES.md`) for adapted `chucklesb/level_wake-on-lan` code; permissive GPL/AGPL note in `public-resources.md`; unignored custom `-OutputPath *.json`. |
| `F-30` | **Nit** | Metadata Semantics | [Invoke-UserRebootPrompt.meta.json](../../scripts/windows/maintenance/Invoke-UserRebootPrompt.meta.json#L13) | `Invoke-UserRebootPrompt` and `Invoke-WakeOnLan` expose `-DryRun` while declaring `"mutates_system": false` (external UI popup / LAN packet side effects). |
| `F-31` | **Nit** | Timeout Setup Guidance | [windows-onboarding.json](../../blueprints/automations/windows-onboarding.json#L76) | 10 scripts have `timeout_seconds > 100` (Level.io default), but `ui_setup_steps` in `windows-onboarding.json` and `windows-admin-and-auth-security.json` omit explicit timeout-override reminders. |
| `F-32` | **Nit** | HTTP / PS 5.1 Live Check | [LevelRmm.psm1](../../api/LevelRmm/LevelRmm.psm1#L260) | PS 5.1 `Invoke-RestMethod -Method DELETE -Body ...` sends `Expect: 100-continue` before JSON body; confirm live `api.level.io/v2` gateway acceptance. |

---

## 4. Detailed Findings

### `F-01` — Critical: Arbitrary File Deletion via NTFS Junction Traversal in `Invoke-TempCleanup.ps1`
- **Location**: [Invoke-TempCleanup.ps1](../../scripts/windows/maintenance/Invoke-TempCleanup.ps1#L55-L78), [Invoke-TempCleanup.meta.json](../../scripts/windows/maintenance/Invoke-TempCleanup.meta.json#L10)
- **Evidence / Repro**:
  `Invoke-TempCleanup.ps1` runs as `LOCAL SYSTEM` (`run_as: "system"`) and cleans `C:\Windows\Temp`, where standard `BUILTIN\Users` possess `CreateFolders` / `AppendData` permissions by default on Windows. Line 55 executes:
  ```powershell
  $items = @(Get-ChildItem -LiteralPath $Path -Recurse -Force -File -ErrorAction SilentlyContinue |
      Where-Object {
          (($_.Attributes -band [IO.FileAttributes]::ReparsePoint) -eq 0) -and
          ($_.LastWriteTimeUtc -lt $CutoffUtc)
      })
  ```
  In Windows PowerShell 5.1, `Get-ChildItem -Recurse` **unconditionally traverses NTFS directory junctions and directory symbolic links**, and `-File` outputs only the leaf files inside the target directory (which do **not** carry the `ReparsePoint` attribute). Any non-admin local user can run `cmd.exe /c mklink /J C:\Windows\Temp\pwn C:\TargetFolder` (creating a directory junction requires no administrative privileges); when the scheduled or low-disk remediation script runs (`windows-baseline-health.json:18`), `LOCAL SYSTEM` deletes every file older than `MaxAgeDays` inside `C:\TargetFolder`.
- **Impact**: Local Elevation of Privilege (EoP) to arbitrary `SYSTEM` file deletion / system denial-of-service.
- **Minimal Fix**: Replace `Get-ChildItem -Recurse` with an explicit queue/stack directory walk that checks `(($dir.Attributes -band [IO.FileAttributes]::ReparsePoint) -eq 0)` on each `DirectoryInfo` **before** enumerating its files or queuing child directories.
- **Confidence**: `Confirmed`.

### `F-02` — High: Built-in Account Safety-Guard Bypass via Renamed/Localized Names & Non-Preview Default
- **Location**: [Clear-StaleUserProfile.ps1](../../scripts/windows/maintenance/Clear-StaleUserProfile.ps1#L6-L63), [Disable-LocalUserAccount.ps1](../../scripts/windows/security/Disable-LocalUserAccount.ps1#L37-L53)
- **Evidence / Repro**:
  1. `Clear-StaleUserProfile.ps1:33` seeds `$excludes` only with English folder names `@('Administrator', 'Public', 'Default', 'Default User', 'All Users')`. In `Win32_UserProfile`, the built-in local Administrator (`S-1-5-21-*-500`) has `Special = $false`. If the RID `-500` account was renamed (e.g., CIS Benchmark `LocalAdmin`), localized (`Administrateur`, `Administrador`), or created a suffixed folder (`Administrator.DOMAIN`), and sits unused for `>= 90` days (standard for break-glass accounts), `Remove-CimInstance` deletes the profile. Additionally, line 6 says `"Defaults to safe preview (-DryRun recommended first)"`, yet `[switch]$DryRun` defaults to `$false` (live deletion), and uninitialized `FILETIME 0` (`1601-01-01`) satisfies `$lastUseUtc -lt $cutoff`.
  2. `Disable-LocalUserAccount.ps1:37-41` checks `$protected = @('Administrator', 'Guest', 'DefaultAccount', 'WDAGUtilityAccount', 'SYSTEM')` before `Get-LocalUser`, permitting a renamed or localized RID `-500`/`-501`/`-503`/`-504` account to be disabled and stripped from `Administrators`.
- **Impact**: Permanent deletion of break-glass Administrator profiles or lockout of renamed/non-English built-in accounts across managed fleets.
- **Minimal Fix**: Validate SIDs after querying CIM/`Get-LocalUser`: block SIDs matching `^S-1-5-(18|19|20|80-|82-|83-|90-|96-)` or `-(500|501|503|504)$`, skip `LastUseTime.Year -le 1601`, and fix the misleading docstring in `Clear-StaleUserProfile.ps1`.
- **Confidence**: `Confirmed`.

### `F-03` — High: Silent `Get-LocalGroupMember` Orphaned-SID Failures Cause False `is_admin: false` and Incomplete Offboarding
- **Location**: [Disable-LocalUserAccount.ps1](../../scripts/windows/security/Disable-LocalUserAccount.ps1#L71-L78), [Get-UserAccountsReport.ps1](../../scripts/windows/diagnostics/Get-UserAccountsReport.ps1#L15-L22), [Get-LocalAdminAudit.ps1](../../scripts/windows/security/Get-LocalAdminAudit.ps1#L27), [Get-SecurityPosture.ps1](../../scripts/windows/security/Get-SecurityPosture.ps1#L71)
- **Evidence / Repro**:
  Windows PowerShell 5.1's `Microsoft.PowerShell.LocalAccounts` `Get-LocalGroupMember -SID 'S-1-5-32-544'` throws an unhandled `PrincipalNotFoundException` / `Failed to compare two elements in the array` whenever local `Administrators` contains any deleted/unresolvable AD domain SID, Entra ID SID (`S-1-12-1-*`), or offline Microsoft Account SID:
  - In `Disable-LocalUserAccount.ps1:72`, `Get-LocalGroupMember -SID 'S-1-5-32-544' -ErrorAction SilentlyContinue` returns empty `@()`, skipping `Remove-LocalGroupMember` and exiting `0` while the target account **remains a member of `Administrators`**.
  - In `Get-UserAccountsReport.ps1:15-22`, the `catch` swallows the error and emits `"is_admin": false` for **all** local users (including `Administrator`) with `exit 0`.
  - Additionally, `Disable-LocalUserAccount.ps1:32` (`^[A-Za-z0-9_.\- ]{1,64}$`) rejects valid Unicode/accented local usernames, and `LocalAccounts` cmdlets throw `PSInvalidOperationException` on Domain Controllers.
- **Impact**: Offboarded accounts silently retain local Administrator membership; user inventory falsely reports zero local admins.
- **Minimal Fix**: In `Disable-LocalUserAccount.ps1`, call `Remove-LocalGroupMember -SID 'S-1-5-32-544' -Member $account.SID` directly inside `try/catch` (ignoring only "not a member" errors) or enumerate SIDs via `[ADSI]"WinNT://./Administrators,group"`; in `Get-UserAccountsReport.ps1`, fall back to ADSI and emit `admin_lookup_degraded = $true` rather than silently reporting `false`.
- **Confidence**: `Confirmed`.

### `F-04` — High: False-Green RDP & NLA Compliance via GPO Registry Bypass, `$null` NLA Check & Localized Firewall Group
- **Location**: [Get-RdpExposureStatus.ps1](../../scripts/windows/security/Get-RdpExposureStatus.ps1#L17-L48)
- **Evidence / Repro**:
  1. Reads only `HKLM:\System\CurrentControlSet\Control\Terminal Server`, ignoring `HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services` (`fDenyTSConnections` and `UserAuthentication`), which takes precedence when configured via Group Policy or Intune. If GPO forces `fDenyTSConnections = 0` or `UserAuthentication = 0`, the script can report `rdp_enabled: false` or `nla_required: true` and `exit 0`.
  2. Line 42 evaluates `if ($rdpEnabled -and $nlaVal -eq $false)`. When `UserAuthentication` is absent (`$nlaVal = $null`), `$null -eq $false` is **`$false`** in PowerShell, marking an RDP-enabled endpoint without NLA as `compliant: true` (`exit 0`).
  3. Line 37 filters `Get-NetFirewallRule -DisplayGroup 'Remote Desktop'`, which returns nothing on non-English Windows (`-Group '@FirewallAPI.dll,-28752'` is the invariant resource token).
- **Impact**: Endpoints with active, unauthenticated RDP exposed pass security compliance without alerting.
- **Minimal Fix**: Check `HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services` first (falling back to `Control\Terminal Server`), change line 42 to `if ($rdpEnabled -and $nlaVal -ne $true)`, and query `Get-NetFirewallRule -Group '@FirewallAPI.dll,-28752'`.
- **Confidence**: `Confirmed`.

### `F-05` — High: Dead Security Monitor Blueprints (Always `exit 0`) & Perpetual `wuauserv` Alert/Remediation Loop
- **Location**: [windows-admin-and-auth-security.json](../../blueprints/monitors/windows-admin-and-auth-security.json#L13-L39), [windows-mfa-and-security-center.json](../../blueprints/monitors/windows-mfa-and-security-center.json#L19-L28), [windows-baseline-health.json](../../blueprints/monitors/windows-baseline-health.json#L33-L37)
- **Evidence / Repro**:
  1. `windows-admin-and-auth-security.json:34-38` runs `Enable-MicrosoftDefender.ps1` with `{"DryRun": true}` as `defender_health`. In [Enable-MicrosoftDefender.ps1](../../scripts/windows/security/Enable-MicrosoftDefender.ps1#L28-L40), `-DryRun` **always exits `0`** even when `AntivirusEnabled` and `RealTimeProtectionEnabled` are `$false`.
  2. In the same file, `unauthorized_local_admins` (`lines 13-18`) passes no `AllowedPrincipals` (under empty allowlist, `Get-LocalAdminAudit.ps1` always exits `0`), while `privileged_logon_audit` (`lines 27-32`) sets `Threshold: 1` for Event `4672` without `alert_on_exit_code_nonzero` (and breaches 100% of runs due to `SYSTEM` `4672` events — see `F-15`).
  3. `windows-mfa-and-security-center.json:19-28` uses `Get-SecurityPosture.ps1` and `Get-PowerShellLoggingStatus.ps1` as monitor checks, both of which always `exit 0` regardless of disabled Firewall, Defender, BitLocker, or PowerShell logging.
  4. `windows-baseline-health.json:33-37` monitors `"services": ["wuauserv", "EventLog"]` as `windows_service_running` linked to `service-auto-remediation.json`. Because `wuauserv` is `Manual (Trigger Start)` on Windows 10/11/Server 2019+ and stops automatically when idle, every Windows endpoint will fire repeated service alerts and auto-remediation runs all day.
- **Impact**: Disabled Defender/Firewall/logging goes completely undetected while technicians are flooded by false-positive `wuauserv` and `4672` alerts.
- **Minimal Fix**: Add `-CheckOnly` (exiting `1` when disabled) to `Enable-MicrosoftDefender.ps1` and `Get-PowerShellLoggingStatus.ps1`, remove `wuauserv` from `windows_service_running` in `windows-baseline-health.json`, and clarify snapshot-only vs alerting checks in monitor blueprints.
- **Confidence**: `Confirmed`.

### `F-06` — High: `Repair-WindowsService.ps1` Force-Restarts Already-Running Services (AD/Exchange Outage & Self-Kill Risk)
- **Location**: [Repair-WindowsService.ps1](../../scripts/windows/remediation/Repair-WindowsService.ps1#L87-L92), [windows-domain-controller.json](../../blueprints/monitors/windows-domain-controller.json#L14-L18), [windows-exchange-services.json](../../blueprints/monitors/windows-exchange-services.json#L14-L26)
- **Evidence / Repro**:
  Lines 87–92 execute:
  ```powershell
  if ($svc.Status -eq 'Running') {
      Restart-Service -Name $svc.Name -Force -ErrorAction Stop
  }
  ```
  If Windows SCM recovery already brought a briefly stopped service back to `Running` before the Level.io alert trigger executed — or if the script is run twice — `Repair-WindowsService.ps1` is **not idempotent**: it executes `Restart-Service -Force`, killing the running service and all dependent services. This script is referenced as `remediation_ref` for `NTDS`, `DNS`, `Kdc`, `Netlogon`, `DFSR`, `LanmanServer` (`windows-domain-controller.json`) and `MSExchangeADTopology`, `MSExchangeIS` (`windows-exchange-services.json`). Passing `ServiceName = 'Level'` also terminates the Level agent mid-script, and `MaxAttempts=5` × `WaitSeconds=60` (>300s) exceeds `.meta.json`'s `timeout_seconds: 90`.
- **Impact**: Unnecessary production outages on Domain Controllers, Exchange servers, and file servers during transient blips.
- **Minimal Fix**: If `$svc.Status -eq 'Running'` and a new `[switch]$ForceRestart` is not set, emit JSON `"status": "already_running"` and `exit 0`; reject `ServiceName -ieq 'Level'`.
- **Confidence**: `Confirmed`.

### `F-07` — High: TOCTOU Double-Execution Race, 0-Byte Wedge & `%ProgramData%` Local DoS in `Invoke-WithLevelScriptLock`
- **Location**: [LevelScriptHelpers.ps1](../../tools/LevelScriptHelpers.ps1#L132-L216)
- **Evidence / Repro**:
  1. Line 150 opens `$lockPath` with `[FileMode]::CreateNew` and `[FileShare]::None`, writes JSON, and **disposes `$stream` on line 158** before invoking `& $ScriptBlock` (line 207). When an old lockfile is stale, two concurrent processes both catch `IOException`, both see `$isStale = $true`, Process B deletes and recreates `$lockPath` (closing its stream), and Process C immediately runs `Remove-Item -LiteralPath $lockPath -Force` (line 190) — deleting Process B's active unlocked file and entering `& $ScriptBlock` concurrently!
  2. If a process dies between `CreateNew` and `Write`, the 0-byte file parses to `$null` (PS 5.1) or throws (PS 7), leaving `$isStale = $false` and wedging the lock for `StaleAfterMinute` (30 min).
  3. Line 178 checks `Get-Process -Id ([int]$meta.pid)` without comparing `$holder.StartTime` against `$meta.started` (vulnerable to Windows PID recycling).
  4. Default `$LockDirectory` (`%ProgramData%\LevelRmm\locks`) inherits `BUILTIN\Users` write/create permissions from `C:\ProgramData`, allowing a non-admin local user to pre-create `<LockName>.lock` with `{"pid":4}` (permanent DoS against `SYSTEM` scripts) or plant a directory junction prior to first directory creation.
- **Impact**: Concurrent execution of mutually exclusive `SYSTEM` maintenance tasks or unprivileged local denial-of-service against RMM lock-guarded scripts.
- **Minimal Fix**: Keep `$stream = [IO.File]::Open($lockPath, [IO.FileMode]::OpenOrCreate, [IO.FileAccess]::ReadWrite, [IO.FileShare]::None)` open inside `try` until `finally { $stream.Dispose(); Remove-Item ... }` (eliminating stale-PID races via kernel handle locking), and default `$LockDirectory` to `$env:WINDIR\System32\config\systemprofile\AppData\Local\LevelRmm\locks` (or apply a `SYSTEM`/Admins-only ACL).
- **Confidence**: `Confirmed`.

### `F-08` — High: Missing Blueprint Parameter Bindings, osquery SQL Interpolation & Undocumented `{{Variable}}` → `param()` Pattern
- **Location**: [service-auto-remediation.json](../../blueprints/automations/service-auto-remediation.json#L19-L39), [wake-on-lan.json](../../blueprints/automations/wake-on-lan.json#L35-L57), [template.ps1](../../scripts/_templates/template.ps1#L25-L56), [scripting-and-variables.md](../../knowledge/scripting-and-variables.md#L23-L30)
- **Evidence / Repro**:
  - AST parity scan confirmed `service-auto-remediation.json` (`Repair-WindowsService.ps1`, mandatory `-ServiceName` vs blueprint snake_case variable `service_name`) and `wake-on-lan.json` (`Invoke-WakeOnLan.ps1`, mandatory `-MacAddress` and `-TargetCidr`) omit `"parameters"` on their `run_script` actions.
  - All 45 production scripts use PowerShell `param(...)` blocks with zero `{{...}}` placeholders and omit `Resolve-LevelVariable` from `template.ps1`. Because Level.io performs pre-execution text replacement of `{{variable_name}}` (`scripting-and-variables.md:25`), editing `param([string]$ServiceName = '{{service_name}}')` or running `.\Script.ps1 -ServiceName "{{service_name}}"` allows single quotes or `"$(...)"` in custom fields/webhook inputs to break out and execute arbitrary PowerShell **before** `param()` validation runs.
  - `wake-on-lan.json:35` (and [osquery.md](../../knowledge/osquery.md#L37)) interpolates `in_cidr_block('{{cf_wake_on_lan_subnet}}', ia.address)` directly into SQL (quote injection if `cf_wake_on_lan_subnet` contains `'`), and maps raw osquery stdout directly into `cf_mac_address` without verifying whether Level.io's osquery action outputs JSON/headers (`[{"mac":"..."}]`) that `Invoke-WakeOnLan.ps1` rejects.
- **Impact**: Broken out-of-the-box blueprint execution and pre-execution PowerShell/SQL injection hazard when technicians wire `{{...}}` variables into `param()` scripts.
- **Minimal Fix**: Add explicit `parameters` blocks to `service-auto-remediation.json` and `wake-on-lan.json`, document safe single-quoted here-string `@' ... '@` binding for Level.io `{{...}}` placeholders in `docs/authoring-scripts.md` and `scripting-and-variables.md`, and verify osquery output formatting in a live tenant.
- **Confidence**: `Confirmed` (missing bindings & SQL interpolation confirmed; Level.io UI parameter-binding & osquery stdout format `Needs live verification`).

### `F-09` — High: OpenAPI v2 Contract Mismatches in `LevelRmm.psm1` (Webhook Params, Global Custom Fields, Null Unassignment)
- **Location**: [LevelRmm.psm1](../../api/LevelRmm/LevelRmm.psm1#L447-L458), [LevelRmm.psm1](../../api/LevelRmm/LevelRmm.psm1#L534-L570), [LevelRmm.psm1](../../api/LevelRmm/LevelRmm.psm1#L607-L628), [LevelRmm.psm1](../../api/LevelRmm/LevelRmm.psm1#L674-L693)
- **Evidence / Repro**:
  Programmatic diff against [level-v2-rest-api.json](../../api/schema/level-v2-rest-api.json#L1) identified four contract gaps despite `LevelRmm.psd1` claiming full 36-operation coverage:
  1. `POST /v2/automations/webhooks/{token}` (`triggerWebhook`): OpenAPI makes `device_ids` optional, allows `additionalProperties: { type: "string" }` for mapped webhook variables, and declares `security: [{}, {"api_key": []}]` (unauthenticated webhooks supported). `Invoke-LevelAutomationWebhook` forces `[Parameter(Mandatory = $true)][string[]]$DeviceIds`, accepts **no additional parameters** (so it cannot invoke [wake-on-lan.json](../../blueprints/automations/wake-on-lan.json#L45-L49)'s `MacAddress`/`TargetCidr` payload!), and requires `Connect-LevelApi`.
  2. `PATCH` & `DELETE /v2/custom-field-values`: OpenAPI requires only `["custom_field_id", "value"]` (`PATCH`) and `["custom_field_id"]` (`DELETE`); omitting `assigned_to_id` (or passing `null`) targets **organization-global** custom field values. Both `Set-LevelCustomFieldValue` and `Remove-LevelCustomFieldValue` mark `-AssignedToId` as `Mandatory = $true`, blocking org-global writes/deletes.
  3. `PATCH /v2/devices/{id}` (`group_id: ["string", "null"]`) & `PATCH /v2/groups/{id}` (`parent_id: ["string", "null"]`): OpenAPI uses JSON `null` to unassign a device from its group or move a group to root. Typing `-GroupId` / `-ParentId` as `[string]` converts `$null` to `""`, preventing JSON `null` serialization.
- **Impact**: Callers cannot trigger parameterized webhooks, manage organization-level custom field values, or move devices/groups back to root via typed cmdlets.
- **Minimal Fix**: Add optional `[hashtable]$Parameters` and optional `-DeviceIds` to `Invoke-LevelAutomationWebhook`; make `-AssignedToId` optional on `Set-`/`Remove-LevelCustomFieldValue`; add `[switch]$ClearGroup` on `Update-LevelDevice` and `[switch]$RootGroup` on `Update-LevelGroup` setting `$body['group_id'] = $null` / `$body['parent_id'] = $null`.
- **Confidence**: `Confirmed`.

### `F-10` — Medium: Plaintext Disk Encryption Recovery Keys Exposed to Read-Only API Keys in MCP / `LevelRmm`
- **Location**: [api/mcp/README.md](../../api/mcp/README.md#L18-L25), [LevelRmm.psm1](../../api/LevelRmm/LevelRmm.psm1#L583), [level-v2-rest-api.json](../../api/schema/level-v2-rest-api.json#L1)
- **Evidence / Repro**:
  `api/mcp/README.md:19` recommends mitigating `pbozzay/level-mcp`'s 35-tool exposure by starting with a **Read-Only Level.io API key**. However, in `level-v2-rest-api.json`, `GET /v2/devices` and `GET /v2/devices/{id}` accept `include_recovery_keys=true`, returning `recovery_keys[*].recovery_key` (plaintext BitLocker/FileVault recovery passwords!). While [Get-BitLockerRecoveryStatus.ps1](../../scripts/windows/security/Get-BitLockerRecoveryStatus.ps1#L53) carefully avoids emitting recovery keys on endpoints, an AI agent connected via `level-mcp` with a Read-Only API key can still pull fleet-wide plaintext recovery keys into third-party LLM context.
- **Impact**: Unintended disclosure of fleet BitLocker/FileVault recovery passwords into AI/MCP logs and model prompts.
- **Minimal Fix**: Document the `include_recovery_keys` hazard prominently in `api/mcp/README.md` and `knowledge/security-and-rbac.md` (recommend stripping/blocking `include_recovery_keys` in any local `level-mcp` wrapper), and add a warning note to `Get-LevelDevice` help for `-Include recovery_keys`.
- **Confidence**: `Confirmed` (OpenAPI schema confirmed; Read-Only key access to `include_recovery_keys` `Needs live verification` in tenant RBAC).

### `F-11` — Medium: Unbounded Multi-GB `.bak-*` Disk Growth & Unchecked Service Stop/Restart in `Reset-WindowsUpdate.ps1`
- **Location**: [Reset-WindowsUpdate.ps1](../../scripts/windows/remediation/Reset-WindowsUpdate.ps1#L44-L75)
- **Evidence / Repro**:
  1. Every execution renames `C:\Windows\SoftwareDistribution` (commonly 2–15 GB) and `catroot2` to `.bak-yyyyMMdd-HHmmss` (`lines 51-57`) and never removes prior `.bak-*` folders, compounding low-disk failures.
  2. Line 47 calls `Stop-Service -Name $name -Force -ErrorAction SilentlyContinue` without waiting for `Stopped` status; locked handles cause `Rename-Item -ErrorAction Stop` to throw mid-rotation (leaving `SoftwareDistribution` renamed while `catroot2` fails).
  3. Lines 60–65 (`finally`) run `Start-Service -Name $name -ErrorAction SilentlyContinue` across all 4 services (starting `msiserver` even when originally `Stopped`) and silently ignore failures to restart `wuauserv`/`cryptSvc`, returning `"status": "reset_complete"` and `exit 0`.
- **Impact**: Disk exhaustion on repeated runs and silent false-green exit when Windows Update services fail to stop or restart.
- **Minimal Fix**: Wait for `Stopped` status (with timeout), restart only services that were running beforehand (plus `wuauserv`), verify `wuauserv` reaches `Running` (or exit `1`), and prune or provide `-RemovePreviousBackups` for old `.bak-*` folders.
- **Confidence**: `Confirmed`.

### `F-12` — Medium: English-Only `powercfg` Parsing Silently Marks Non-English Endpoints Compliant in `Set-AlwaysOnPowerPolicy.ps1`
- **Location**: [Set-AlwaysOnPowerPolicy.ps1](../../scripts/windows/maintenance/Set-AlwaysOnPowerPolicy.ps1#L88-L179) (`lines 88-98, 104, 144-147, 170-172, 266, 336-351`)
- **Evidence / Repro**:
  - `Get-PowerSettingIndex` (`lines 88-93`) matches `'Current AC Power Setting Index:\s*0x([0-9a-fA-F]+)'`. On non-English Windows (`powercfg.exe` localizes labels), `$ac` and `$dc` stay `$null`, `$state.available` becomes `$false`, **zero settings are enforced or flagged**, and the script exits `0` reporting `"compliant": true`.
  - `Test-ModernStandbyState` (`line 144`) and `Get-HibernateRegistryState` (`line 170`) likewise match English `'The following sleep states are available on this system:'` and `'\bHibernate\b'`, causing `-DisableHibernate` to skip `powercfg /hibernate off` on localized Windows.
  - Lines 336–351 re-verify `powercfg` indices and hibernate state after apply, but never re-verify NIC `AllowComputerToTurnOffDevice` after `Set-NetAdapterPowerManagement`; line 266 only treats `hiberboot_enabled -eq 1` (not missing/`$null` or non-zero) as drift; and internal `Set-PowerSettingIndex` has `SupportsShouldProcess = $true` without `[CmdletBinding(SupportsShouldProcess = $true)]` on the script entrypoint.
- **Impact**: Silent 100% enforcement/monitoring bypass on non-English Windows endpoints and unverified NIC power-save mutations.
- **Minimal Fix**: Match the last two `0x[0-9a-fA-F]{8}` lines emitted by `powercfg /qh <scheme> <subgroup> <setting>` (AC is always the penultimate hex index and DC the final hex index regardless of UI language, or fail closed with `exit 1` if zero core `SUB_SLEEP` settings parse as `available`), check `$hiberFilePresent` for hibernate state, and re-query NIC power management post-apply.
- **Confidence**: `Confirmed`.

### `F-13` — Medium: `Get-TimeSyncStatus.ps1` Reports Unsynchronized `Local CMOS Clock` Hosts as Healthy & Fails Non-English Parsing
- **Location**: [Get-TimeSyncStatus.ps1](../../scripts/windows/diagnostics/Get-TimeSyncStatus.ps1#L32-L56)
- **Evidence / Repro**:
  Lines 33–39 parse English prefixes (`^Source:`, `^Last Successful Sync Time:`, `^Stratum:`) and compute:
  ```powershell
  $isHealthy = ($svcStatus -eq 'Running') -and ($w32Exit -eq 0)
  ```
  `w32tm.exe /query /status` returns exit code `0` even when `Source` is `Local CMOS Clock` or `Free-running System Clock` (Stratum `0` or unsynchronized!) and on non-English Windows where all three regexes fail (`time_source = null, stratum = null`). Used in [windows-domain-controller.json](../../blueprints/monitors/windows-domain-controller.json#L20) and [system-time-and-dns.json](../../blueprints/monitors/system-time-and-dns.json#L14).
- **Impact**: Domain Controllers and endpoints with broken NTP synchronization report `healthy: true` (`exit 0`) until Kerberos skew breaks authentication.
- **Minimal Fix**: Read `HKLM:\SYSTEM\CurrentControlSet\Services\W32Time\Parameters` (`Type` / `NtpServer`) alongside `w32tm`, require `$null -ne $stratum -and $stratum -gt 0 -and $stratum -lt 16`, and mark `Source -match 'Free-running|Local CMOS'` as unhealthy (`exit 1`) on non-PDC-emulator hosts.
- **Confidence**: `Confirmed`.

### `F-14` — Medium: WinGet `PackageId` Rejects `+`, Permits Leading `-` Flag Injection, Truncates Long IDs & Fails Idempotency
- **Location**: [Install-WingetPackage.ps1](../../scripts/windows/software/Install-WingetPackage.ps1#L21-L98), [Test-WingetPackage.ps1](../../scripts/windows/software/Test-WingetPackage.ps1#L19-L88), [Invoke-WingetUpgradeAll.ps1](../../scripts/windows/software/Invoke-WingetUpgradeAll.ps1#L16-L80)
- **Evidence / Repro**:
  1. `^[A-Za-z0-9_.\-]{2,128}$` rejects valid WinGet package IDs containing `+` (e.g., `Notepad++.Notepad++`, `Microsoft.VCRedist.2015+.x64`) while allowing leading hyphens (`--help`, `--version`). Passing `-PackageId '--help'` to `Test-WingetPackage.ps1` runs `winget list --id --help ...`, which prints help text containing `--help` with exit code `0` — satisfying line 72 (`($wingetExit -eq 0) -and ($outText -match [regex]::Escape($trimmedId))`) and falsely returning `installed: true` (`exit 0`)!
  2. Under `LOCAL SYSTEM`'s non-interactive stdout pipe (default 80/120 columns), `winget list` truncates long `Id` columns (>~32 chars) with `…`, causing `$outText -match [regex]::Escape($trimmedId)` to return `$false` (`exit 1`) on installed packages.
  3. When a package is already installed at the latest version, `winget install` exits with `-1978335189` (`0x8A15002B`, `UPDATE_NOT_APPLICABLE`), causing `Install-WingetPackage.ps1` to fail (`exit 1`) on repeat runs.
  4. `Resolve-WingetPath` reads `$env:ProgramFiles` (which resolves to `C:\Program Files (x86)` if launched from 32-bit PowerShell) and does not filter `WindowsApps` candidates by native OS architecture (`x64`/`arm64`) or skip 0-byte `AppExecutionAlias` stubs.
- **Impact**: Common packages (`Notepad++`) cannot be deployed, repeat runs fail non-idempotently, and long package IDs fail detection.
- **Minimal Fix**: Validate `$trimmedId -match '^[A-Za-z0-9][A-Za-z0-9+_.\-]{1,127}$'`; treat `0x8A15002B` (`-1978335189`) as `already_installed` (`exit 0`) in `Install-WingetPackage.ps1`; rely on `winget list -e --id $trimmedId` exit code (`0` vs `0x8A150014` not-found) or `--accept-source-agreements` without narrow-column regex matching; and prefer `$env:ProgramW6432` filtered to native architecture.
- **Confidence**: `Confirmed`.

### `F-15` — Medium: Event `4672` `SYSTEM` Alert Storm & `-MaxEvents 200` Threshold Blindness in `Get-AdminLogonEvents.ps1`
- **Location**: [Get-AdminLogonEvents.ps1](../../scripts/windows/security/Get-AdminLogonEvents.ps1#L24-L63)
- **Evidence / Repro**:
  1. When `EventType = 'PrivilegedLogon'` (`4672`), Windows logs Event `4672` every time `NT AUTHORITY\SYSTEM` (`S-1-5-18`), `LOCAL SERVICE`, `NETWORK SERVICE`, `DWM-*`, `UMFD-*`, or the computer account (`HOST$`) starts a service or scheduled task — including **every Level.io RMM script run itself**. Because `Get-AdminLogonEvents.ps1` does not exclude service/system SIDs (`$ev.Properties[0].Value`), `PrivilegedLogon` breaches `Threshold` (`5` default, `1` in `windows-admin-and-auth-security.json:29`) on 100% of endpoints.
  2. Line 24 allows `[ValidateRange(1, 10000)][int]$Threshold`, while line 39 hardcodes `-MaxEvents 200` on `Get-WinEvent`. Any `Threshold > 200` can never breach (`$events.Count` maxes out at `200`).
- **Impact**: Unusable `4672` monitoring due to 100% false-positive rate, and complete blindness during brute-force attacks if `Threshold > 200`.
- **Minimal Fix**: Filter out system/service/machine accounts on `4672` (`SubjectUserSid` `S-1-5-18|19|20`, `S-1-5-90-*`, `S-1-5-96-*`, and `SubjectUserName -like '*$'`), and set `-MaxEvents ([math]::Max($Threshold, 200))` (or cap `ValidateRange` on `Threshold` to match `-MaxEvents`).
- **Confidence**: `Confirmed`.

### `F-16` — Medium: Pre-Filter `-MaxEvents` Caps Mask Real Crashes and Disk Errors in `Get-BsodReport.ps1` & `Get-DiskErrors.ps1`
- **Location**: [Get-BsodReport.ps1](../../scripts/windows/diagnostics/Get-BsodReport.ps1#L21-L28), [Get-DiskErrors.ps1](../../scripts/windows/diagnostics/Get-DiskErrors.ps1#L20-L37)
- **Evidence / Repro**:
  - `Get-BsodReport.ps1` queries `System` for `Id = @(41, 1001)` with `-MaxEvents 50` **before** piping to `Where-Object` to check `ProviderName`. Other noisy `System` providers use ID `1001` (e.g., `Microsoft-Windows-Dhcp-Client`), so 50 DHCP renewals push a genuine BSOD within `DaysBack` out of the 50-event slice.
  - `Get-DiskErrors.ps1` queries `Level = @(1, 2, 3)` (including Level `3` Warnings) with `-MaxEvents 100`, then alerts only if `@($events | Where-Object { $_.Level -le 2 }).Count -gt 0`. A failing disk frequently emits a single Level `2` Error followed by >100 Level `3` `disk` Event `153` retry warnings — pushing the Level `2` error past `-MaxEvents 100` and exiting `0`!
- **Impact**: Missed BSODs and missed failing disks in `endpoint-standards.json`, `windows-domain-controller.json`, and `veeam-backup-health.json`.
- **Minimal Fix**: Pass `ProviderName = @('Microsoft-Windows-Kernel-Power', 'Microsoft-Windows-WER-SystemErrorReporting')` directly inside `-FilterHashtable` in `Get-BsodReport.ps1`, and query `Level = @(1, 2)` separately (or alert on sustained Level 3 `disk` Event 153 bursts) in `Get-DiskErrors.ps1`.
- **Confidence**: `Confirmed`.

### `F-17` — Medium: `Find-RemoteAccessTools.ps1` `Rescue` False Positives / Dead `'Level'` Default & `Get-InstalledSoftware.ps1` Regex Timeout
- **Location**: [Find-RemoteAccessTools.ps1](../../scripts/windows/security/Find-RemoteAccessTools.ps1#L10-L62), [Get-InstalledSoftware.ps1](../../scripts/windows/inventory/Get-InstalledSoftware.ps1#L38)
- **Evidence / Repro**:
  1. `Find-RemoteAccessTools.ps1:23` maps `'LogMeIn' = 'LogMeIn|GoToAssist|Rescue'`. Because `-match` is an unanchored substring regex, any OEM/backup software or service containing `Rescue` (Lenovo Rescue and Recovery, Seagate Rescue, Macrium Rescue) triggers an unapproved `LogMeIn` RAT alert (`exit 1`).
  2. Default `$AllowedTools = 'Level'` (`line 10`, plus `remote-tools-detection.json:17`) has zero effect because `'Level'` is not in `$signatures`.
  3. `Get-InstalledSoftware.ps1:38` runs `$displayName -notmatch $NameFilter` inside a loop with no `[regex]` `matchTimeout` (ReDoS risk on backtracking patterns like `(a+)+$`) and never validates `$NameFilter` syntax if 0 apps are present.
- **Impact**: False-positive security incidents on OEM endpoints and potential 100s timeout hang on untrusted `NameFilter` regexes.
- **Minimal Fix**: Tighten `'LogMeIn'` pattern to `'\b(LogMeIn|GoToAssist|LogMeIn\s*Rescue)\b'` (add `'Level' = '^Level(\s+Agent\s+Service)?$'` to `$signatures`), and pre-compile `[regex]::new($NameFilter, 'IgnoreCase', [TimeSpan]::FromSeconds(2))` before the loop in `Get-InstalledSoftware.ps1`.
- **Confidence**: `Confirmed`.

### `F-18` — Medium: PS 5.1 Junction Recursion & OneDrive KFM / Filename DLP Gaps in `Get-LargeFoldersReport.ps1` & `Find-ExposedCredentialFile.ps1`
- **Location**: [Get-LargeFoldersReport.ps1](../../scripts/windows/inventory/Get-LargeFoldersReport.ps1#L42-L44), [Find-ExposedCredentialFile.ps1](../../scripts/windows/security/Find-ExposedCredentialFile.ps1#L33-L59)
- **Evidence / Repro**:
  1. Both scripts use `Get-ChildItem -Recurse -File | Where-Object { ($_.Attributes -band ReparsePoint) -eq 0 }`. In PS 5.1, `-Recurse` still traverses nested directory junctions (such as legacy `AppData` junctions or cross-volume mount points) before `Where-Object` inspects leaf files.
  2. `Find-ExposedCredentialFile.ps1` scans only `C:\Users\<user>\Desktop|Documents|Downloads`, missing `C:\Users\<user>\OneDrive*\Desktop|Documents` on Microsoft 365 endpoints with OneDrive Known Folder Move (KFM) enabled. It also prints raw `file_name` values to Level.io stdout (if a user named a file `MyPasswordIs_Winter2026!.txt`, the secret is captured in RMM logs).
- **Impact**: Miscounted/looping folder traversals, missed credential files on OneDrive KFM endpoints, and potential secret leakage via filenames in RMM stdout.
- **Minimal Fix**: Walk subdirectories explicitly skipping `ReparsePoint` containers, include `OneDrive*\Desktop` and `OneDrive*\Documents` roots in `Find-ExposedCredentialFile.ps1`, and add a `-RedactFileNames` option (or mask characters after the matched keyword).
- **Confidence**: `Confirmed`.

### `F-19` — Medium: `api/examples/*.ps1` Write 0-Byte Invalid JSON on Empty Results & Unwrap Single-Item Arrays
- **Location**: [Export-DeviceInventory.ps1](../../api/examples/Export-DeviceInventory.ps1#L38-L54), [Get-StaleDevicesReport.ps1](../../api/examples/Get-StaleDevicesReport.ps1#L56-L71), [Get-OpenAlertsReport.ps1](../../api/examples/Get-OpenAlertsReport.ps1#L29-L38), [Get-PendingUpdatesReport.ps1](../../api/examples/Get-PendingUpdatesReport.ps1#L31-L40), [Get-ActivityAuditReport.ps1](../../api/examples/Get-ActivityAuditReport.ps1#L33-L42)
- **Evidence / Repro**:
  Empirically reproduced in Windows PowerShell 5.1:
  - Piping an empty array `@() | ConvertTo-Json` evaluates to `$null`. In `Get-StaleDevicesReport.ps1:57` (where 0 stale devices is the normal healthy case!) and `Export-DeviceInventory.ps1:40`, `[IO.File]::WriteAllText($outPath, $null, $utf8NoBom)` creates a **0-byte invalid `.json` file**, while `ConvertTo-Csv` writes a blank newline `"\n"`. The three stdout report scripts print nothing instead of `[]`.
  - Piping a 1-element array `@($single) | ConvertTo-Json` unwraps to a JSON object `{...}` rather than a JSON array `[{...}]`.
  - All 5 scripts call `Disconnect-LevelApi` separately in `try` and `catch` instead of `finally`.
- **Impact**: Downstream JSON/CSV consumers break whenever a report returns `0` or `1` record.
- **Minimal Fix**: Serialize JSON arrays via `if ($rows.Count -eq 0) { '[]' } else { ConvertTo-Json -InputObject @($rows) -Depth ... }`, guard empty CSV exports, and move `Disconnect-LevelApi` into a `finally` block.
- **Confidence**: `Confirmed`.

### `F-20` — Medium: `LevelRmm.psm1` Empty-Byte Webhook Crash, Silent 50-Page Truncation, `-Path` Traversal & HTTP-Date `Retry-After`
- **Location**: [LevelRmm.psm1](../../api/LevelRmm/LevelRmm.psm1#L75-L109) (`lines 75-109, 214-228, 291-361, 555, 847-848`)
- **Evidence / Repro**:
  Empirically reproduced in PowerShell 5.1:
  1. `Test-LevelWebhookSignature -RawBodyBytes ([byte[]]@()) ...` throws `Cannot bind argument to parameter 'RawBodyBytes' because it is an empty array` (`line 848` lacks `[AllowEmptyCollection()]`, crashing [Test-WebhookPayload.ps1](../../api/examples/Test-WebhookPayload.ps1#L46) on 0-byte files).
  2. `Get-LevelPagedList` (`lines 317-360`) stops silently at `MaxPages = 50` even when `has_more` is still `$true` (no `Write-Warning`), does not expose `-MaxPages` or `ending_before` on `Get-Level*` wrappers, and treats `Get-LevelDevice -Limit 20` ([docs/api-and-blueprints.md](../../docs/api-and-blueprints.md#L13)) as per-page size (fetching up to `20 * 50 = 1,000` records across 50 requests rather than 20 total records!).
  3. `Invoke-LevelApiRequest` (`lines 214-228`): Passing `-Path '../v1/other'` resolves `UriBuilder` to `https://api.level.io/v1/other` (escaping `/v2` with the `Authorization` header attached), and passing `-Path 'devices?include_cpus=true'` alongside `-Query @{ limit = 10 }` overwrites `include_cpus=true`.
  4. `Get-RetryAfterSecond` (`lines 90-102`) ignores HTTP-date `Retry-After` values (`$ra.Date` / `[DateTimeOffset]::TryParse`).
  5. `Remove-LevelCustomFieldValue` (`line 555`, especially with `-Force` cascading deletes) omits `ConfirmImpact = 'High'`.
- **Impact**: Silent data truncation on >5,000-record tenants (or >500-record calls with `-Limit 10`), unhandled exception on empty webhook payloads, and path-normalization edge cases.
- **Minimal Fix**: Add `[AllowEmptyCollection()]` to `-RawBodyBytes`; emit `Write-Warning` when `$page -eq $MaxPages -and $hasMore` and expose `-MaxPages` / `-TotalLimit`; reject `..`, `?`, `#`, or `\` in `-Path`; parse HTTP-date `Retry-After`; add `ConfirmImpact = 'High'` to `Remove-LevelCustomFieldValue`.
- **Confidence**: `Confirmed`.

### `F-21` — Medium: `$ErrorActionPreference` Leak & Unchecked Entra Join in `Set-WindowsLapsConfig.ps1` + Unreset `$LASTEXITCODE`
- **Location**: [Set-WindowsLapsConfig.ps1](../../scripts/windows/security/Set-WindowsLapsConfig.ps1#L64-L122), [Repair-WindowsComponentStore.ps1](../../scripts/windows/remediation/Repair-WindowsComponentStore.ps1#L50-L61)
- **Evidence / Repro**:
  1. `Set-WindowsLapsConfig.ps1:64-73` sets `$ErrorActionPreference = 'Continue'` inside `try` without a `finally` block. If `dsregcmd.exe` throws, `$ErrorActionPreference` stays `'Continue'` for lines 103–115 (`New-Item` / `New-ItemProperty` lack `-ErrorAction Stop`).
  2. When `BackupDirectory = 1` (Entra ID, the default) and `$entraJoined -eq $false` (workgroup or AD-only host), `Set-WindowsLapsConfig.ps1` still writes `BackupDirectory = 1` and exits `0` (`configured`), even though cloud escrow cannot succeed. It also hardcodes `PostAuthenticationActions = 3` (reset password + forcibly log off active admin session after 8 hours) and `ADPasswordEncryptionEnabled = 1` without parameters or `.meta.json` warnings.
  3. Across native-CLI scripts wrapping `& <exe> 2>&1` under `$ErrorActionPreference = 'Continue'`, `$global:LASTEXITCODE` is not initialized/cleared beforehand. Under `Set-StrictMode -Version Latest`, if the executable fails to spawn (redirected as an `ErrorRecord` via `2>&1`), reading `$LASTEXITCODE` either throws `VariableIsUndefined` or reuses `0` from an earlier native command (e.g., `dism.exe` exit `0` masking a failed `sfc.exe` launch in `Repair-WindowsComponentStore.ps1:54-55`).
- **Impact**: Silent LAPS misconfiguration on non-Entra hosts, unexpected admin logoffs, and potential stale `$LASTEXITCODE` false greens.
- **Minimal Fix**: Restore `$ErrorActionPreference` in `finally`, fail (or require `-Force`) when `BackupDirectory -eq 1 -and $entraJoined -eq $false`, parameterize `PostAuthenticationActions`, and set `$global:LASTEXITCODE = -1` immediately before every `& <exe>` call.
- **Confidence**: `Confirmed`.

### `F-22` — Medium: Schema Enforcement, Secret Regex, PS 7 Syntax & Link-Checking Gaps in `tools/validate_repo.py`
- **Location**: [validate_repo.py](../../tools/validate_repo.py#L14-L88) (`lines 14-88, 118-127, 146-240, 300-344, 375-398`), [script-meta.schema.json](../../schemas/script-meta.schema.json#L1), [blueprint.schema.json](../../schemas/blueprint.schema.json#L1)
- **Evidence / Repro**:
  `validate_repo.py` uses custom stdlib checks rather than evaluating `schemas/*.schema.json`, leaving 4 classes of blind spots:
  1. **7 Schema rules unenforced by `validate_repo.py`**: (a) `maxLength` on script `name` (`100`), script `description` (`500`), blueprint `name` (`120`), blueprint `description` (`600`); (b) `requires_reboot_possible` boolean check; (c) `variables[*].default` type match and `variables[*].description` string `minLength: 3`; (d) `exit_codes` numeric key pattern and string value `minLength: 3`; (e) `script_path` matching its own companion `.ps1` (currently any existing file passes); (f) blueprint `platforms` enum list; (g) blueprint `tags` kebab-case list.
  2. **Secret-scan gaps**: Misses hardcoded `LEVEL_WEBHOOK_SECRET=...`, `level.exe --key <val>`, JWTs (`eyJ...`), and live `/v2/automations/webhooks/<token>` URLs; line 118 skips `.env.example` completely; `TEXT_EXTS` (`line 15`) skips `.env*`, `.csv`, `.txt`, `.xml`, `.gitignore`, `.editorconfig` even if force-tracked in Git (`iter_repo_files` walks disk rather than `git ls-files`!).
  3. **PS 5.1 check gaps**: `BANNED_PS_PATTERNS` checks 4 `.NET`/cmdlet strings but misses PS 7 operators/parameters (`&&`, `||`, `??`, `?.`, `-AsArray`, `-FollowSymlink`, `Test-Json`) when `PSScriptAnalyzer` is not installed locally.
  4. **Markdown link checker**: Does not `urllib.parse.unquote` `%20` paths, breaks on Markdown link titles `[x](a.md "title")` or parentheses in filenames, ignores reference-style links `[x][ref]`, and does not check `#anchor` headings or repo-root containment.
- **Impact**: Malformed metadata/blueprints or force-added `.env`/`.csv` secrets can pass `validate_repo.py` undetected.
- **Minimal Fix**: Enumerate tracked files via `git ls-files` in addition to `rglob`, close all 7 JSON Schema parity checks in `validate_repo.py`, add `LEVEL_WEBHOOK_SECRET` / `--key` / JWT / webhook-token patterns (scanning `.env.example` too), and harden `validate_markdown_links`.
- **Confidence**: `Confirmed`.

### `F-23` — Low: AI Skills & `AGENTS.md` Omit `build_catalog.py` While Human Docs Falsely Attribute It to `validate_repo.py`
- **Location**: [AGENTS.md](../../AGENTS.md#L47-L49), [level-script-author/SKILL.md](../../.agents/skills/level-script-author/SKILL.md#L32-L35), [level-api-and-blueprints/SKILL.md](../../.agents/skills/level-api-and-blueprints/SKILL.md#L31-L33), [CONTRIBUTING.md](../../CONTRIBUTING.md#L32), [curating-knowledge.md](../../docs/curating-knowledge.md#L23)
- **Evidence / Repro**:
  `AGENTS.md` ("5. Validation Before Finishing") and all 3 `.agents/skills/*/SKILL.md` files instruct agents to run only `validate_repo.py` and `Test-Repo.ps1`, omitting `tools/build_catalog.py`. Meanwhile, `CONTRIBUTING.md:32` and `docs/curating-knowledge.md:23` falsely state that `tools/validate_repo.py` fails if `docs/CATALOG.md` is out of date (actually enforced separately by `tools/build_catalog.py --check` in `ci.yml:28`).
- **Impact**: AI agents following `AGENTS.md` / `SKILL.md` leave `docs/CATALOG.md` stale, passing local checks and failing CI.
- **Minimal Fix**: Add `uv run --offline python tools/build_catalog.py` (or have `validate_repo.py` import and check `build_catalog.build_markdown()`) and update `AGENTS.md` + all 3 `SKILL.md` files.
- **Confidence**: `Confirmed`.

### `F-24` — Low: `New-LevelScript.ps1` Acronym Slug Bug & `template.meta.json` Missing `DryRun` Variable
- **Location**: [New-LevelScript.ps1](../../tools/New-LevelScript.ps1#L25-L106), [template.meta.json](../../scripts/_templates/template.meta.json#L16-L24)
- **Evidence / Repro**:
  1. Confirmed via `-DryRun`: `New-LevelScript.ps1 -Name 'Get-RDPStatus'` produces `"id": "get-rdpstatus"` instead of `"get-rdp-status"` because `([a-z0-9])([A-Z])` does not split `([A-Z]+)([A-Z][a-z])`.
  2. `New-LevelScript.ps1:82,98` copies `template.ps1` (which declares `$TargetValue` and `$DryRun`) while writing `"variables": []` in the generated `.meta.json`, and does not check the verb against `Get-Verb` (allowing unapproved verbs that fail `PSScriptAnalyzer` in CI).
  3. `template.meta.json` omits `template.ps1`'s `[switch]$DryRun` from `variables`.
- **Impact**: Newly scaffolded scripts start with mismatched `.meta.json` `variables` and malformed acronym IDs.
- **Minimal Fix**: Add `DryRun` to `template.meta.json`, chain `-creplace '([A-Z]+)([A-Z][a-z])', '$1-$2' -creplace '([a-z0-9])([A-Z])', '$1-$2'` in `New-LevelScript.ps1`, validate `(Get-Verb -Verb ($Name -split '-')[0])`, and seed `variables` matching the generated `.ps1`.
- **Confidence**: `Confirmed`.

### `F-25` — Low: CI Action Tag Pinning, Unpinned `PSScriptAnalyzer`, Missing Timeouts & Unit-Test Coverage Gaps
- **Location**: [ci.yml](../../.github/workflows/ci.yml#L12-L78), [Test-Repo.ps1](../../tools/Test-Repo.ps1#L40-L157)
- **Evidence / Repro**:
  1. `ci.yml` references mutable tags `actions/checkout@v7.0.1` and `actions/setup-python@v7.1.0` instead of immutable upstream commit SHAs (note: upstream `actions/*` repos use 40-char SHA-1 commits even when checking out a 64-char SHA-256 repo; verify `v7` tag existence and GitHub-hosted runner SHA-256 checkout compatibility live).
  2. `Install-Module -Name PSScriptAnalyzer -Force` pulls unpinned latest versions from PSGallery without `-RequiredVersion` / `-MaximumVersion`; jobs lack `timeout-minutes` (default 360m) and `concurrency`.
  3. `Test-Repo.ps1` executes runtime unit tests only for `Test-LevelWebhookSignature`, `Connect-LevelApi`, and `LevelScriptHelpers.ps1` — none of the 45 endpoint scripts (`-DryRun`), 6 `api/examples/` scripts, `Get-LevelPagedList`, `Invoke-LevelApiRequest`, or 2 scaffolders have offline unit tests.
- **Impact**: Supply-chain drift risk in CI and regressions in scripts/API pagination passing `Test-Repo.ps1` unnoticed.
- **Minimal Fix**: Pin GitHub Actions to full commit SHAs, pin `PSScriptAnalyzer` version, add `timeout-minutes: 15` and `concurrency`, and add `-DryRun` / mocked pagination tests to `Test-Repo.ps1`.
- **Confidence**: `Confirmed` (`actions/*@v7.*` & GitHub runner SHA-256 checkout `Needs live verification`).

### `F-26` — Low: Operational Edge Cases in `Get-DnsServers`, `New-SystemRestorePoint`, `Set-ScheduledReboot`, `Reset-PrintSpooler` & `Rename-Workstation`
- **Location**: [Get-DnsServers.ps1](../../scripts/windows/diagnostics/Get-DnsServers.ps1#L45-L53), [New-SystemRestorePoint.ps1](../../scripts/windows/maintenance/New-SystemRestorePoint.ps1#L43-L53), [Set-ScheduledReboot.ps1](../../scripts/windows/maintenance/Set-ScheduledReboot.ps1#L37-L76), [Reset-PrintSpooler.ps1](../../scripts/windows/remediation/Reset-PrintSpooler.ps1#L56-L60), [Rename-Workstation.ps1](../../scripts/windows/remediation/Rename-Workstation.ps1#L52)
- **Evidence / Repro**:
  1. `Get-DnsServers.ps1`: `[string]$cfg.AddressFamily` outputs `"2"` / `"23"` instead of `"IPv4"` / `"IPv6"`, does not normalize `$srv` via `[IPAddress]::TryParse` (IPv6 representation/scope `%id` mismatch), and flags Windows' default site-local IPv6 placeholders (`fec0:0:0:ffff::1..3`) when an admin supplies an IPv4-only allowlist.
  2. `New-SystemRestorePoint.ps1`: Fails (`exit 1`) on all Windows Server SKUs (where System Restore does not exist, breaking [windows-onboarding.json](../../blueprints/automations/windows-onboarding.json#L29) on servers), and falsely reports `"status": "created"` (`exit 0`) when called twice within 24 hours due to Windows' default 1440-minute `Checkpoint-Computer` throttle.
  3. `Set-ScheduledReboot.ps1` (and `Invoke-UserRebootPrompt.ps1:51`): Non-idempotent (`shutdown.exe` exits `1190` if a reboot is already pending, `1116` on `-Cancel` when none is pending), and PS 5.1 drops empty string `""` native arguments if sanitized `$cleanComment` / `$cleanMsg` reduces to `""`.
  4. `Reset-PrintSpooler.ps1:57`: `finally { Start-Service 'Spooler' -ErrorAction Stop }` throws on CIS-hardened servers where `Spooler` is `Disabled` and masks any prior exception from `try`.
  5. `Rename-Workstation.ps1:52`: `Rename-Computer` under `LOCAL SYSTEM` without `-DomainCredential` fails on AD domain-joined computers (undocumented in `.meta.json`).
- **Impact**: Predictable failures or false-success states across mixed Windows Client/Server and AD-joined fleets.
- **Minimal Fix**: Map `2 -> 'IPv4', 23 -> 'IPv6'` and optionally ignore `fec0:0:0:ffff::*` in `Get-DnsServers.ps1`; detect Server SKU & verify newest `Get-ComputerRestorePoint` timestamp in `New-SystemRestorePoint.ps1`; handle `shutdown.exe` `1190`/`1116` and fallback non-empty comment; guard `Spooler` `StartType -eq 'Disabled'`; document workgroup scope in `Rename-Workstation.meta.json`.
- **Confidence**: `Confirmed`.

### `F-27` — Low: Hardware & Logging Edge Cases in `Test-Win11Readiness`, `Get-BatteryHealth`, `Get-BitLockerRecoveryStatus` & `Get-PowerShellLoggingStatus`
- **Location**: [Test-Win11Readiness.ps1](../../scripts/windows/diagnostics/Test-Win11Readiness.ps1#L17-L61), [Get-BatteryHealth.ps1](../../scripts/windows/diagnostics/Get-BatteryHealth.ps1#L32-L41), [Get-BitLockerRecoveryStatus.ps1](../../scripts/windows/security/Get-BitLockerRecoveryStatus.ps1#L25-L35), [Get-PowerShellLoggingStatus.ps1](../../scripts/windows/security/Get-PowerShellLoggingStatus.ps1#L26-L28)
- **Evidence / Repro**:
  1. `Test-Win11Readiness.ps1`: `$sysDisk.Size -ge 60GB` (`64.42` decimal GB) fails genuine 64 GB SSD/eMMC devices (~`58.5 GiB` OS partition); inspects only `@(Get-CimInstance Win32_Processor) | Select-Object -First 1` and `NumberOfLogicalProcessors` instead of summing `NumberOfCores`; matches English `'not supported'` exception text instead of `[PlatformNotSupportedException]`; and checks `$tpm.TpmPresent` without `$tpm.TpmEnabled`.
  2. `Get-BatteryHealth.ps1`: Reads index `[0]` independently from `Win32_Battery` and `root\WMI` `Battery*` classes (mismatched on dual-battery laptops or desktops attached to a USB HID UPS) and exits `0` when WMI capacity returns `0` (`health_percent = null`).
  3. `Get-BitLockerRecoveryStatus.ps1`: If `Get-BitLockerVolume` returns 0 volumes with `VolumeType -eq 'OperatingSystem'`, `$allCompliant` remains vacuously `$true` (`exit 0`).
  4. `Get-PowerShellLoggingStatus.ps1`: Audits `HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\*` (PS 5.1) only, omitting `HKLM:\SOFTWARE\Policies\Microsoft\PowerShellCore\*` (PS 7+).
- **Impact**: Inaccurate hardware readiness, UPS desktop battery misreads, vacuous BitLocker passes, and incomplete PS 7 logging visibility.
- **Minimal Fix**: Lower `$sysDisk.Size` check to `52GB`, sum `NumberOfCores`, catch `[PlatformNotSupportedException]`, and check `$tpm.TpmEnabled`; correlate batteries by `Tag`/`InstanceName`; require `>= 1` `OperatingSystem` volume in `Get-BitLockerRecoveryStatus.ps1`; include `PowerShellCore` keys in `Get-PowerShellLoggingStatus.ps1`.
- **Confidence**: `Confirmed`.

### `F-28` — Low: Broken `Wait-Process` Command in `agent-lifecycle.md`, Blueprint Metadata Drift & WoL Input Edge Cases
- **Location**: [agent-lifecycle.md](../../knowledge/agent-lifecycle.md#L49), [patching-and-updates.md](../../knowledge/patching-and-updates.md#L9), [endpoint-standards.json](../../blueprints/monitors/endpoint-standards.json#L5), [Invoke-WakeOnLan.ps1](../../scripts/windows/remediation/Invoke-WakeOnLan.ps1#L74-L98)
- **Evidence / Repro**:
  1. Confirmed in PS 5.1: `Get-Process level -ErrorAction SilentlyContinue | Wait-Process -Name Level -Timeout 20` (`agent-lifecycle.md:49`) throws `InputObjectNotBound` whenever `level.exe` is running because pipeline `Process` objects collide with the `-Name` parameter set.
  2. `patching-and-updates.md:9` marks `GET /v2/updates` `status` enum values as unverified, whereas `api/schema/level-v2-rest-api.json` explicitly specifies `"enum": ["available", "installed"]`.
  3. `endpoint-standards.json:5` mentions `"pending reboots"` (not checked in `spec.checks`); `windows-admin-and-auth-security.json:5` mentions `"NTLMv1 posture"` (not checked in `spec.checks`); `windows-mfa-and-security-center.json` uses `mfa` in ID/filename without an MFA check; and blueprints mix `cf_`-prefixed custom field names (`cf_mac_address` in `wake-on-lan.json`) with unprefixed names (`last_inventory_utc` in `standard-schema.json`, which Level.io exposes in script references as `cf_last_inventory_utc` per OpenAPI `custom_field.reference`).
  4. `Invoke-WakeOnLan.ps1`: Accepts `/31` and `/32` prefixes (unicast IPs that fail to wake sleeping NICs once ARP expires) and `/0` (`255.255.255.255`), and `ConvertTo-MacByteArray` accepts malformed separator placement like `':::AA--BB..CC  DDEEFF---'`.
- **Impact**: Copy-pasting the deep-cleanup command fails when `level.exe` is active; minor operator confusion across docs/blueprints.
- **Minimal Fix**: Change `agent-lifecycle.md:49` to `Get-Process -Name 'level' -ErrorAction SilentlyContinue | Wait-Process -Timeout 20`; document `available`/`installed` in `patching-and-updates.md`; align blueprint descriptions and `cf_` reference notes; tighten `Invoke-WakeOnLan.ps1` CIDR range (`1..30` or explicit `255.255.255.255`) and MAC regex (`^([0-9A-Fa-f]{2}[:\-]){5}[0-9A-Fa-f]{2}$|^([0-9A-Fa-f]{4}\.){2}[0-9A-Fa-f]{4}$|^[0-9A-Fa-f]{12}$`).
- **Confidence**: `Confirmed`.

### `F-29` — Low: Missing Full MIT Permission Notice (`THIRD_PARTY_NOTICES.md`), Copyleft Policy Wording & `.gitignore` Export Scope
- **Location**: [Invoke-WakeOnLan.ps1](../../scripts/windows/remediation/Invoke-WakeOnLan.ps1#L5), [public-resources.md](../../knowledge/public-resources.md#L41), [.gitignore](../../.gitignore#L13-L19)
- **Evidence / Repro**:
  1. `Invoke-WakeOnLan.ps1` and `wake-on-lan.json` credit `chucklesb/level_wake-on-lan (MIT License, Copyright (c) 2025 chucklesb)`, but no `THIRD_PARTY_NOTICES.md` or header block includes the MIT permission and warranty-disclaimer text required by the MIT license.
  2. `public-resources.md:41` states `GPL-3.0 / GPL-2.0 / AGPL-3.0` is *"Acceptable only after explicit review for internal use"*, risking future copyleft contamination of a clean-room repo.
  3. `.gitignore` ignores `exports/` and `*.csv`, but custom JSON paths passed to `Export-DeviceInventory.ps1 -OutputPath .\devices.json` outside `exports/` are not ignored.
- **Impact**: Minor MIT attribution technicality and accidental JSON export commit risk.
- **Minimal Fix**: Add `THIRD_PARTY_NOTICES.md` containing the `chucklesb/level_wake-on-lan` MIT copyright + permission text, require clean-room rewrites (no direct `GPL`/`AGPL` code copying) in `public-resources.md`, and warn or default `-OutputPath` confinement to `exports/` (or ignore `devices-*.json` / `stale-devices-*.json`).
- **Confidence**: `Confirmed`.

### `F-30` — Nit: `mutates_system: false` Paired with `-DryRun` on Externally Visible Action Scripts
- **Location**: [Invoke-UserRebootPrompt.meta.json](../../scripts/windows/maintenance/Invoke-UserRebootPrompt.meta.json#L13), [Invoke-WakeOnLan.meta.json](../../scripts/windows/remediation/Invoke-WakeOnLan.meta.json#L13)
- **Evidence / Repro**: Both scripts declare `"mutates_system": false` while implementing `[switch]$DryRun` because they cause user-facing or network side effects (`msg.exe` desktop popup and UDP broadcast packet waking remote machines).
- **Impact**: Cosmetic metadata ambiguity when filtering scripts by `mutates_system`.
- **Minimal Fix**: Note external side effects in `.meta.json` `description` (or set `mutates_system: true` if filtering "safe unattended read-only checks" strictly by `mutates_system == false`).
- **Confidence**: `Confirmed`.

### `F-31` — Nit: Missing Explicit `>100s` UI Timeout Reminders in Two Blueprint `ui_setup_steps`
- **Location**: [windows-onboarding.json](../../blueprints/automations/windows-onboarding.json#L33), [windows-admin-and-auth-security.json](../../blueprints/monitors/windows-admin-and-auth-security.json#L35)
- **Evidence / Repro**: 10 scripts require `timeout_seconds > 100` (Level.io's 100s default): `Get-PendingWindowsUpdates` (`120s`), `New-SystemRestorePoint` (`120s`), `Get-LargeFoldersReport` (`180s`), `Invoke-TempCleanup` (`180s`), `Reset-WindowsUpdate` (`180s`), `Enable-MicrosoftDefender` (`180s`), `Clear-StaleUserProfile` (`300s`), `Install-WingetPackage` (`300s`), `Invoke-WingetUpgradeAll` (`600s`), and `Repair-WindowsComponentStore` (`900s`). While `service-auto-remediation.json:56` explicitly reminds operators to configure the timeout in the UI, `windows-onboarding.json:76` (`New-SystemRestorePoint`, `120s`) and `windows-admin-and-auth-security.json:42` (`Enable-MicrosoftDefender`, `180s`) omit that reminder in `ui_setup_steps`.
- **Impact**: Technicians accepting Level.io's default 100s UI timeout may see intermittent timeout failures on slow restore-point or Defender runs.
- **Minimal Fix**: Mention the `120s` / `180s` UI timeout setting in those two blueprints' `ui_setup_steps`.
- **Confidence**: `Confirmed`.

### `F-32` — Nit: Verify Live `api.level.io/v2` Acceptance of PS 5.1 `Expect: 100-continue` on `DELETE` Requests with JSON Bodies
- **Location**: [LevelRmm.psm1](../../api/LevelRmm/LevelRmm.psm1#L260) (`lines 260, 568, 729, 809`)
- **Evidence / Repro**: Local raw `TcpListener` verification confirmed that Windows PowerShell 5.1 (`HttpWebRequest`) **does** transmit JSON request bodies on `DELETE` (`Remove-LevelCustomFieldValue`, `Remove-LevelGroupDevice`, `Remove-LevelTagDevice`), attaching `Expect: 100-continue` and sending the payload cleanly. Some edge CDNs/proxies occasionally mishandle `DELETE` bodies with `Expect: 100-continue`.
- **Impact**: Potential latency (+350ms wait) or proxy rejection if upstream gateway mishandles `100-continue` on `DELETE`.
- **Minimal Fix**: Test `Remove-LevelTagDevice` once against a live test tag in Windows PowerShell 5.1; if needed, disable `Expect100Continue` on the target `ServicePoint` (`[System.Net.ServicePointManager]::FindServicePoint($uri).Expect100Continue = $false`) rather than mutating global process settings.
- **Confidence**: `Needs live verification`.

---

## 5. Complete Parity Matrices

### 5.1 OpenAPI v2 (`21` Paths / `36` Operations) ↔ `LevelRmm` (`35` Exported Functions)

All `21` OpenAPI paths (`36` HTTP operations) in [level-v2-rest-api.json](../../api/schema/level-v2-rest-api.json#L1) plus the `5` session/transport/webhook helper functions in [LevelRmm.psm1](../../api/LevelRmm/LevelRmm.psm1#L1) (`30` resource functions covering `36` operations, since `6` `Get-Level*` cmdlets handle both list and single-ID `GET` + `5` non-endpoint functions = `35` exported functions):

| Method & OpenAPI Path | `operationId` | `LevelRmm` Function | Path / Query / Body Parity Status | Notes / Findings |
| :--- | :--- | :--- | :--- | :--- |
| `GET /v2/activities` | `listActivities` | `Get-LevelActivity` | Partial (`ending_before` & `-MaxPages` omitted; no `[ValidateSet]` on `category`/`source_type`) | Truncates silently at 50 pages (`F-20`). |
| `GET /v2/alerts` | `listAlerts` | `Get-LevelAlert` | Partial (`ending_before` & `-MaxPages` omitted; no `[ValidateSet('active','resolved')]`) | Truncates silently at 50 pages (`F-20`). |
| `GET /v2/alerts/{id}` | `showAlert` | `Get-LevelAlert -Id` | Exact (`[Uri]::EscapeDataString($Id)`) | Clean. |
| `POST /v2/alerts/{id}/resolve` | `resolveAlert` | `Resolve-LevelAlert` | Exact (`SupportsShouldProcess`) | Clean. |
| `GET /v2/automation-runs/{id}` | `showAutomationRun` | `Get-LevelAutomationRun` | Exact (`id` escaped; `include_steps=true` query) | Clean. |
| `GET /v2/automations` | `listAutomations` | `Get-LevelAutomation` | Partial (`ending_before` & `-MaxPages` omitted) | Clean for <=5,000 automations (`F-20`). |
| `GET /v2/automations/webhooks` | `listAutomationWebhooks` | `Get-LevelAutomationWebhook` | Partial (`ending_before` & `-MaxPages` omitted) | Clean for <=5,000 webhooks (`F-20`). |
| `POST /v2/automations/webhooks/{token}` | `triggerWebhook` | `Invoke-LevelAutomationWebhook` | **Mismatch (`F-09`)** | `-DeviceIds` forced `Mandatory` (optional in spec); **`additionalProperties` missing** (breaks `wake-on-lan.json`); requires `Connect-LevelApi` even for unauthenticated webhooks. |
| `GET /v2/custom-field-values` | `listCustomFieldValues` | `Get-LevelCustomFieldValue` | Partial (`ending_before` & `-MaxPages` omitted) | Omitting `-AssignedToId` returns org-global values as documented. |
| `PATCH /v2/custom-field-values` | `updateCustomFieldValue` | `Set-LevelCustomFieldValue` | **Mismatch (`F-09`)** | `-AssignedToId` forced `Mandatory` (nullable/optional in spec — blocks setting org-global values). |
| `DELETE /v2/custom-field-values` | `deleteCustomFieldValue` | `Remove-LevelCustomFieldValue` | **Mismatch (`F-09`, `F-20`)** | `-AssignedToId` forced `Mandatory` (blocks deleting org-global values); missing `ConfirmImpact = 'High'`; `DELETE` w/ JSON body (`F-32`). |
| `GET /v2/custom-fields` | `listCustomFields` | `Get-LevelCustomField` | Partial (`ending_before` & `-MaxPages` omitted) | Clean for <=5,000 fields (`F-20`). |
| `POST /v2/custom-fields` | `createCustomField` | `New-LevelCustomField` | Exact (`name`, `admin_only`, `SupportsShouldProcess`) | Clean. |
| `GET /v2/custom-fields/{id}` | `showCustomField` | `Get-LevelCustomField -Id` | Exact (`[Uri]::EscapeDataString($Id)`) | Clean. |
| `PATCH /v2/custom-fields/{id}` | `updateCustomField` | `Update-LevelCustomField` | Exact (`-Name`, `[Nullable[bool]]-AdminOnly`, empty-body guard) | Clean. |
| `DELETE /v2/custom-fields/{id}` | `deleteCustomField` | `Remove-LevelCustomField` | Exact (`SupportsShouldProcess`, `ConfirmImpact = 'High'`) | Clean. |
| `GET /v2/devices` | `listDevices` | `Get-LevelDevice` | Partial (`ending_before` & `-MaxPages` omitted) | All 8 `include_*` flags & 5 filters match (`'null'` string supported for `-GroupId`); note `recovery_keys` sensitivity (`F-10`). |
| `GET /v2/devices/{id}` | `showDevice` | `Get-LevelDevice -Id` | Exact (supports all 8 `include_*` flags) | Clean (`F-10` recovery key note). |
| `PATCH /v2/devices/{id}` | `updateDevice` | `Update-LevelDevice` | **Mismatch (`F-09`)** | `[string]$GroupId` coerces `$null` to `""`; cannot send JSON `null` to unassign device from group. |
| `DELETE /v2/devices/{id}` | `deleteDevice` | `Remove-LevelDevice` | Exact (`SupportsShouldProcess`, `ConfirmImpact = 'High'`) | Clean. |
| `GET /v2/groups` | `listGroups` | `Get-LevelGroup` | Partial (`ending_before` & `-MaxPages` omitted) | Passing `-ParentId 'null'` queries root groups per spec. |
| `POST /v2/groups` | `createGroup` | `New-LevelGroup` | Exact (omitting `-ParentId` creates root group) | Clean. |
| `GET /v2/groups/{id}` | `showGroup` | `Get-LevelGroup -Id` | Exact (`[Uri]::EscapeDataString($Id)`) | Clean. |
| `PATCH /v2/groups/{id}` | `updateGroup` | `Update-LevelGroup` | **Mismatch (`F-09`)** | `[string]$ParentId` coerces `$null` to `""`; cannot send JSON `null` to move group to root when `-Name` is also passed or alone. |
| `DELETE /v2/groups/{id}` | `deleteGroup` | `Remove-LevelGroup` | Exact (`SupportsShouldProcess`, `ConfirmImpact = 'High'`) | Clean. |
| `POST /v2/groups/{id}/devices` | `assignGroupDevices` | `Add-LevelGroupDevice` | Exact (`@($DeviceIds)` array preservation) | Clean. |
| `DELETE /v2/groups/{id}/devices` | `removeGroupDevices` | `Remove-LevelGroupDevice` | Exact (`@($DeviceIds)` JSON body on `DELETE`) | PS 5.1 `DELETE` body verified locally (`F-32`). |
| `GET /v2/tags` | `listTags` | `Get-LevelTag` | Partial (`ending_before` & `-MaxPages` omitted) | Clean (`F-20`). |
| `POST /v2/tags` | `createTag` | `New-LevelTag` | Exact (`name`, `SupportsShouldProcess`) | Clean. |
| `GET /v2/tags/{id}` | `showTag` | `Get-LevelTag -Id` | Exact (`[Uri]::EscapeDataString($Id)`) | Clean. |
| `PATCH /v2/tags/{id}` | `updateTag` | `Update-LevelTag` | Exact (`name`, `SupportsShouldProcess`) | Clean. |
| `DELETE /v2/tags/{id}` | `deleteTag` | `Remove-LevelTag` | Exact (`SupportsShouldProcess`, `ConfirmImpact = 'High'`) | Clean. |
| `POST /v2/tags/{id}/devices` | `tagDevices` | `Add-LevelTagDevice` | Exact (`@($DeviceIds)` array preservation) | Clean. |
| `DELETE /v2/tags/{id}/devices` | `removeTagFromDevices` | `Remove-LevelTagDevice` | Exact (`@($DeviceIds)` JSON body on `DELETE`) | PS 5.1 `DELETE` body verified locally (`F-32`). |
| `GET /v2/updates` | `listUpdates` | `Get-LevelUpdate` | Partial (`ending_before` & `-MaxPages` omitted; no `[ValidateSet('available','installed')]`) | Truncates silently at 50 pages (`F-20`). |
| `GET /v2/updates/{id}` | `showUpdate` | `Get-LevelUpdate -Id` | Exact (`[Uri]::EscapeDataString($Id)`) | Clean. |
| *(Session helper)* | — | `Connect-LevelApi` | HTTPS enforced, TLS 1.2 enabled on Desktop, `SecureString` session | Clean. |
| *(Session helper)* | — | `Disconnect-LevelApi` | Clears `$script:LevelApiSession` | Clean. |
| *(Transport helper)* | — | `Invoke-LevelApiRequest` | Raw `Authorization` header cleared in `finally`; 429/5xx backoff | `-Path` `../` & `?query` overwrite (`F-20`); HTTP-date `Retry-After` (`F-20`). |
| *(Pagination helper)* | — | `Get-LevelPagedList` | Cursor loop (`limit`, `starting_after`, `has_more`, duplicate-cursor guard) | Silent `MaxPages = 50` cap (`F-20`). |
| *(Outbound webhooks: 8 events)* | `X-Level-Signature` | `Test-LevelWebhookSignature` | Raw UTF-8/byte HMAC-SHA256 + constant-time `sha256=<lowerhex>` check | `-RawBodyBytes` throws on empty `[byte[]]@()` (`F-20`). |

---

### 5.2 Endpoint Scripts (`46` `.ps1`) ↔ Companion Metadata (`46` `.meta.json`)

Programmatically verified via PowerShell AST (`ParamBlock` + `ExitStatementAst`) against every `.meta.json`:

| Category | Script (`scripts/...`) | `variables` Parity | `exit_codes` Parity | `mutates` / `-DryRun` | `timeout` (s) | Audit Status & Finding Refs |
| :--- | :--- | :--- | :--- | :--- | ---: | :--- |
| `template` | [template.ps1](../../scripts/_templates/template.ps1) | **Mismatch** (`DryRun` missing in `.meta.json`) | Exact (`0, 1`) | `false` (has `-DryRun`) | 60 | `F-08`, `F-24` |
| `diagnostics` | [Get-BatteryHealth.ps1](../../scripts/windows/diagnostics/Get-BatteryHealth.ps1) | Exact (`MinHealthPercent`) | Exact (`0, 1`) | `false` / no | 30 | `F-27` (multi-battery/UPS `[0]`, `0` capacity pass) |
| `diagnostics` | [Get-BsodReport.ps1](../../scripts/windows/diagnostics/Get-BsodReport.ps1) | Exact (`DaysBack`) | Exact (`0, 1`) | `false` / no | 60 | `F-16` (`-MaxEvents 50` before provider filter) |
| `diagnostics` | [Get-DiskErrors.ps1](../../scripts/windows/diagnostics/Get-DiskErrors.ps1) | Exact (`HoursBack`) | Exact (`0, 1`) | `false` / no | 60 | `F-16` (Level 3 warnings fill `-MaxEvents 100`) |
| `diagnostics` | [Get-DiskHealthSmart.ps1](../../scripts/windows/diagnostics/Get-DiskHealthSmart.ps1) | Exact (`[]`) | Exact (`0, 1`) | `false` / no | 60 | Clean (graceful reliability-counter fallback) |
| `diagnostics` | [Get-DnsServers.ps1](../../scripts/windows/diagnostics/Get-DnsServers.ps1) | Exact (`AllowedDnsServers`) | Exact (`0, 1`) | `false` / no | 60 | `F-26` (numeric `address_family`, IPv6 `fec0::`) |
| `diagnostics` | [Get-EventLogErrors.ps1](../../scripts/windows/diagnostics/Get-EventLogErrors.ps1) | Exact (`LogName, EventId, HoursBack, MaxEvents`) | Exact (`0, 1`) | `false` / no | 60 | Clean |
| `diagnostics` | [Get-LevelAgentHealth.ps1](../../scripts/windows/diagnostics/Get-LevelAgentHealth.ps1) | Exact (`SkipCliCheck`) | Exact (`0, 1, 2`) | `false` / no | 60 | `F-21` (`$LASTEXITCODE` init hygiene); no `--key` leak |
| `diagnostics` | [Get-NetworkDiagnostics.ps1](../../scripts/windows/diagnostics/Get-NetworkDiagnostics.ps1) | Exact (`TimeoutMs`) | Exact (`0, 1`) | `false` / no | 45 | Clean (bounded async TCP 443 socket connect) |
| `diagnostics` | [Get-TimeSyncStatus.ps1](../../scripts/windows/diagnostics/Get-TimeSyncStatus.ps1) | Exact (`[]`) | Exact (`0, 1`) | `false` / no | 30 | `F-13` (English `w32tm` regex & `Local CMOS Clock` exit `0`) |
| `diagnostics` | [Get-UserAccountsReport.ps1](../../scripts/windows/diagnostics/Get-UserAccountsReport.ps1) | Exact (`[]`) | Exact (`0, 1`) | `false` / no | 30 | `F-03` (silent orphaned-SID catch → all `is_admin: false`) |
| `diagnostics` | [Get-WindowsActivationStatus.ps1](../../scripts/windows/diagnostics/Get-WindowsActivationStatus.ps1) | Exact (`[]`) | Exact (`0, 1`) | `false` / no | 30 | Clean (emits 5-char `PartialProductKey` only; multi-SKU safe) |
| `diagnostics` | [Test-Win11Readiness.ps1](../../scripts/windows/diagnostics/Test-Win11Readiness.ps1) | Exact (`[]`) | Exact (`0, 1`) | `false` / no | 60 | `F-27` (`60GB` binary vs 64 GB drive, 1st CPU socket, EN catch) |
| `inventory` | [Get-DeviceSummary.ps1](../../scripts/windows/inventory/Get-DeviceSummary.ps1) | Exact (`[]`) | Exact (`0, 1`) | `false` / no | 60 | Clean |
| `inventory` | [Get-InstalledSoftware.ps1](../../scripts/windows/inventory/Get-InstalledSoftware.ps1) | Exact (`NameFilter, MaxItems`) | Exact (`0, 1`) | `false` / no | 60 | `F-17` (`NameFilter` regex lacks timeout / pre-check) |
| `inventory` | [Get-LargeFoldersReport.ps1](../../scripts/windows/inventory/Get-LargeFoldersReport.ps1) | Exact (`RootPath, TopCount, MaxFilesPerFolder`) | Exact (`0, 1`) | `false` / no | **180** | `F-18` (PS 5.1 nested junction traversal), `>100s` timeout |
| `inventory` | [Get-PendingWindowsUpdates.ps1](../../scripts/windows/inventory/Get-PendingWindowsUpdates.ps1) | Exact (`Online, MaxItems`) | Exact (`0, 1`) | `false` / no | **120** | Clean offline default (`>100s` timeout if `-Online`) |
| `maintenance` | [Clear-StaleUserProfile.ps1](../../scripts/windows/maintenance/Clear-StaleUserProfile.ps1) | Exact (`MinAgeDays, ExcludeName, DryRun`) | Exact (`0, 1`) | `true` / yes | **300** | `F-02` (missing RID `-500` SID guard & `1601` check; `>100s`) |
| `maintenance` | [Invoke-TempCleanup.ps1](../../scripts/windows/maintenance/Invoke-TempCleanup.ps1) | Exact (`MaxAgeDays, IncludeSoftwareDistribution, DryRun`) | Exact (`0, 1`) | `true` / yes | **180** | **`F-01` (Critical PS 5.1 junction traversal EoP)**; `>100s` |
| `maintenance` | [Invoke-UserRebootPrompt.ps1](../../scripts/windows/maintenance/Invoke-UserRebootPrompt.ps1) | Exact (`MinUptimeDays, Message, DryRun`) | Exact (`0, 1`) | `false` (has `-DryRun`) | 30 | `F-26` (empty `$cleanMsg` arg), `F-30` |
| `maintenance` | [New-SystemRestorePoint.ps1](../../scripts/windows/maintenance/New-SystemRestorePoint.ps1) | Exact (`Description, DryRun`) | Exact (`0, 1`) | `true` / yes | **120** | `F-26` (Server SKU failure & 24h throttle silent no-op), `F-31` |
| `maintenance` | [Set-AlwaysOnPowerPolicy.ps1](../../scripts/windows/maintenance/Set-AlwaysOnPowerPolicy.ps1) | Exact (all 8 boolean switches) | Exact (`0, 1`) | `true` / `-DryRun`+`-CheckOnly` | 60 | `F-12` (English `powercfg` regex silent pass, NIC re-verify) |
| `maintenance` | [Set-DisableSleepOnAC.ps1](../../scripts/windows/maintenance/Set-DisableSleepOnAC.ps1) | Exact (`DryRun`) | Exact (`0, 1`) | `true` / yes | 30 | `F-21` (`$LASTEXITCODE` init hygiene) |
| `maintenance` | [Set-ScheduledReboot.ps1](../../scripts/windows/maintenance/Set-ScheduledReboot.ps1) | Exact (`DelayMinutes, Comment, Cancel, DryRun`) | Exact (`0, 1`) | `true` / yes | 30 | `F-26` (`shutdown.exe` `1190`/`1116` non-idempotency & empty `/c`) |
| `remediation` | [Invoke-WakeOnLan.ps1](../../scripts/windows/remediation/Invoke-WakeOnLan.ps1) | Exact (`MacAddress, TargetCidr, Port, DryRun`) | Exact (`0, 1`) | `false` (has `-DryRun`) | 30 | `F-28` (`/0`,`/31`,`/32` & MAC separator regex), `F-29` (MIT notice), `F-30` |
| `remediation` | [Rename-Workstation.ps1](../../scripts/windows/remediation/Rename-Workstation.ps1) | Exact (`NewName, DryRun`) | Exact (`0, 1`) | `true` / yes | 30 | `F-26` (fails on AD-joined machines as `SYSTEM`) |
| `remediation` | [Repair-WindowsComponentStore.ps1](../../scripts/windows/remediation/Repair-WindowsComponentStore.ps1) | Exact (`Mode, DryRun`) | Exact (`0, 1`) | `true` / yes | **900** | `F-21` (`$LASTEXITCODE` reset before `sfc.exe`), `>100s` |
| `remediation` | [Repair-WindowsService.ps1](../../scripts/windows/remediation/Repair-WindowsService.ps1) | Exact (`ServiceName, MaxAttempts, WaitSeconds, DryRun`) | Exact (`0, 1, 2`) | `true` / yes | 90 | **`F-06` (force-restarts already-Running services; `Level` self-kill)** |
| `remediation` | [Reset-PrintSpooler.ps1](../../scripts/windows/remediation/Reset-PrintSpooler.ps1) | Exact (`DryRun`) | Exact (`0, 1`) | `true` / yes | 90 | `F-26` (`finally` `Start-Service` masks errors / fails if `Disabled`) |
| `remediation` | [Reset-WindowsUpdate.ps1](../../scripts/windows/remediation/Reset-WindowsUpdate.ps1) | Exact (`DryRun`) | Exact (`0, 1`) | `true` / yes | **180** | `F-11` (`.bak-*` disk growth, no stop-wait, silent restart failure) |
| `security` | [Disable-LocalUserAccount.ps1](../../scripts/windows/security/Disable-LocalUserAccount.ps1) | Exact (`UserName, RemoveFromAdministrators, DryRun`) | Exact (`0, 1, 2`) | `true` / yes | 30 | **`F-02` (English-only guard), `F-03` (orphaned-SID admin bypass)** |
| `security` | [Disable-Ntlmv1.ps1](../../scripts/windows/security/Disable-Ntlmv1.ps1) | Exact (`DryRun`) | Exact (`0, 1`) | `true` / yes | 30 | Clean (idempotent `LmCompatibilityLevel = 5` + verification) |
| `security` | [Enable-MicrosoftDefender.ps1](../../scripts/windows/security/Enable-MicrosoftDefender.ps1) | Exact (`UpdateSignatures, DryRun`) | Exact (`0, 1, 2`) | `true` / yes | **180** | `F-05` (`-DryRun` always exits `0`; needs `-CheckOnly`), `F-31` |
| `security` | [Find-ExposedCredentialFile.ps1](../../scripts/windows/security/Find-ExposedCredentialFile.ps1) | Exact (`MaxMatches`) | Exact (`0, 1`) | `false` / no | 90 | `F-18` (PS 5.1 junction traversal, misses OneDrive KFM, logs names) |
| `security` | [Find-RemoteAccessTools.ps1](../../scripts/windows/security/Find-RemoteAccessTools.ps1) | Exact (`AllowedTools`) | Exact (`0, 1`) | `false` / no | 60 | `F-17` (`Rescue` false positives; `'Level'` absent from `$signatures`) |
| `security` | [Get-AdminLogonEvents.ps1](../../scripts/windows/security/Get-AdminLogonEvents.ps1) | Exact (`EventType, HoursBack, Threshold`) | Exact (`0, 1`) | `false` / no | 60 | `F-15` (`4672` `SYSTEM` storm; `-MaxEvents 200` vs `Threshold`) |
| `security` | [Get-BitLockerRecoveryStatus.ps1](../../scripts/windows/security/Get-BitLockerRecoveryStatus.ps1) | Exact (`[]`) | Exact (`0, 1, 2`) | `false` / no | 60 | `F-27` (0-OS-volume vacuous pass); never leaks recovery keys |
| `security` | [Get-LocalAdminAudit.ps1](../../scripts/windows/security/Get-LocalAdminAudit.ps1) | Exact (`AllowedPrincipals`) | Exact (`0, 1`) | `false` / no | 30 | `F-03` (`Get-LocalGroupMember` fails on orphaned SIDs) |
| `security` | [Get-PersistenceAudit.ps1](../../scripts/windows/security/Get-PersistenceAudit.ps1) | Exact (`MaxTasks`) | Exact (`0, 1`) | `false` / no | 60 | Clean (matches HKLM + scheduled-task scope in `.meta.json`) |
| `security` | [Get-PowerShellLoggingStatus.ps1](../../scripts/windows/security/Get-PowerShellLoggingStatus.ps1) | Exact (`[]`) | Exact (`0, 1`) | `false` / no | 30 | `F-05` (always exits `0`), `F-27` (omits `PowerShellCore` GPO key) |
| `security` | [Get-RdpExposureStatus.ps1](../../scripts/windows/security/Get-RdpExposureStatus.ps1) | Exact (`AlertIfEnabled`) | Exact (`0, 1`) | `false` / no | 30 | **`F-04` (misses GPO key, `$null` NLA pass, EN firewall group)** |
| `security` | [Get-SecurityPosture.ps1](../../scripts/windows/security/Get-SecurityPosture.ps1) | Exact (`[]`) | Exact (`0, 1`) | `false` / no | 60 | `F-05` (snapshot script always exits `0` when wired in monitor) |
| `security` | [Set-WindowsLapsConfig.ps1](../../scripts/windows/security/Set-WindowsLapsConfig.ps1) | Exact (`PasswordLength, PasswordAgeDays, BackupDirectory, AdministratorAccountName, DryRun`) | Exact (`0, 1`) | `true` / yes | 60 | `F-21` (`$ErrorActionPreference` leak, non-Entra `BackupDirectory=1`, forced 8h logoff) |
| `software` | [Install-WingetPackage.ps1](../../scripts/windows/software/Install-WingetPackage.ps1) | Exact (`PackageId, DryRun`) | Exact (`0, 1, 2`) | `true` / yes | **300** | `F-14` (`+` blocked, `-` allowed, `0x8A15002B` non-idempotent) |
| `software` | [Invoke-WingetUpgradeAll.ps1](../../scripts/windows/software/Invoke-WingetUpgradeAll.ps1) | Exact (`DryRun`) | Exact (`0, 1, 2`) | `true` / yes | **600** | `F-14` (`$env:ProgramFiles` x86 redirection & arch selection) |
| `software` | [Test-WingetPackage.ps1](../../scripts/windows/software/Test-WingetPackage.ps1) | Exact (`PackageId`) | Exact (`0, 1, 2`) | `false` / no | 60 | `F-14` (`+` blocked, `--help` false positive, narrow-table `…` truncation) |

---

### 5.3 Declarative Blueprints (`16` `.json` Specs + `blueprints/README.md`) ↔ Referenced Scripts & Parameters

Note: There are **17 tracked files** under `blueprints/` (`16` `.json` blueprints as listed in `docs/CATALOG.md` + `1` `blueprints/README.md`).

| Blueprint (`blueprints/...`) | Kind | Referenced Scripts / Policies | Parameter & Timeout Parity | Operational / Loop / Alert-Fatigue Audit |
| :--- | :--- | :--- | :--- | :--- |
| [service-auto-remediation.json](../../blueprints/automations/service-auto-remediation.json) | `automation` | `Repair-WindowsService.ps1`, policy `windows-baseline-health` | **Missing `parameters`** (`-ServiceName` omitted; timeout `90s` matches) | `F-06`, `F-08`; writes `last_remediation_note` (`Set Custom Field`) on monitor alert trigger (no self-loop unless paired with `Custom Field Changed`). |
| [stale-device-tag.json](../../blueprints/automations/stale-device-tag.json) | `automation` | `Get-DeviceSummary.ps1` | Exact (`60s`, 0 mandatory params) | Correctly notes offline devices never run endpoint schedules (`Get-StaleDevicesReport.ps1` handles API side). |
| [wake-on-lan.json](../../blueprints/automations/wake-on-lan.json) | `automation` | `Invoke-WakeOnLan.ps1` | **Missing `parameters`** on Workflow 3 (`-MacAddress`, `-TargetCidr`); `30s` matches | `F-08` (osquery SQL quote interpolation + stdout format), `F-09` (`Invoke-LevelAutomationWebhook` cannot pass `MacAddress`/`TargetCidr`), `F-29` (MIT notice). |
| [windows-onboarding.json](../../blueprints/automations/windows-onboarding.json) | `automation` | `Get-DeviceSummary`, `New-SystemRestorePoint`, `Get-DiskHealthSmart`, `Test-Win11Readiness`, `Get-SecurityPosture` | Exact (`Description` & all 5 timeouts match `.meta.json`) | `F-26` (`New-SystemRestorePoint` fails on Windows Server; non-zero exits on `Test-Win11Readiness` may block tag completion without continue-on-error), `F-31` (`120s` UI note). |
| [standard-schema.json](../../blueprints/custom-fields/standard-schema.json) | `custom_fields` | — (6 org/group/device fields) | Valid against `blueprint.schema.json` | Properly marks `deployment_token` as `secret` + `admin_only: true` and warns against `Custom Field Changed` self-loops; note `cf_` reference prefix (`F-28`). |
| [tag-gate-schema.json](../../blueprints/custom-fields/tag-gate-schema.json) | `custom_fields` | Paired with `Resolve-LevelTagGate` (`LevelScriptHelpers.ps1`) | Valid against `blueprint.schema.json` | Priority order (`pin > reinstall > remove > install > fallback`) matches `Resolve-LevelTagGate` 100%. |
| [always-on-power-policy.json](../../blueprints/monitors/always-on-power-policy.json) | `monitor_policy` | `Set-AlwaysOnPowerPolicy.ps1` (check + remediation) | Exact (`CheckOnly, DisableHibernate, DisableLidSleep, DisableNicPowerSave`) | `F-12` (silent pass on non-English Windows). |
| [endpoint-standards.json](../../blueprints/monitors/endpoint-standards.json) | `monitor_policy` | `Get-DiskHealthSmart`, `Get-WindowsActivationStatus`, `Get-BsodReport`, `Get-BatteryHealth` | Exact (`DaysBack: 7`, `MinHealthPercent: 60`) | `F-28` (`description` claims pending-reboot monitoring, which is absent from `spec.checks`), `F-16`, `F-27`. |
| [remote-tools-detection.json](../../blueprints/monitors/remote-tools-detection.json) | `monitor_policy` | `Find-RemoteAccessTools.ps1` | Exact (`AllowedTools: "Level"`) | `F-17` (`Rescue` false positives; `"Level"` not in `$signatures`). |
| [system-time-and-dns.json](../../blueprints/monitors/system-time-and-dns.json) | `monitor_policy` | `Get-TimeSyncStatus.ps1`, `Get-DnsServers.ps1` | Exact (`AllowedDnsServers: ""`) | `F-13` (`Local CMOS Clock` passes), `F-26` (IPv6 `fec0::` fails once IPv4 allowlist is set). |
| [veeam-backup-health.json](../../blueprints/monitors/veeam-backup-health.json) | `monitor_policy` | `Repair-WindowsService.ps1`, `Get-DiskErrors.ps1` | Exact | `F-06` (`Repair-WindowsService` forced restart), `F-16` (`Get-DiskErrors` warning masking). |
| [windows-admin-and-auth-security.json](../../blueprints/monitors/windows-admin-and-auth-security.json) | `monitor_policy` | `Get-LocalAdminAudit`, `Get-AdminLogonEvents` (x2), `Enable-MicrosoftDefender` | Valid param names (`EventType, HoursBack, Threshold, DryRun`) | **`F-05` (`Enable-MicrosoftDefender -DryRun` never alerts; empty `AllowedPrincipals` never alerts; `4672` `Threshold: 1` always breaches)**, `F-28` (no NTLMv1 check), `F-31`. |
| [windows-baseline-health.json](../../blueprints/monitors/windows-baseline-health.json) | `monitor_policy` | `Invoke-TempCleanup.ps1`, `service-auto-remediation.json` | Valid refs (`remediation_ref` points to `.ps1` and `.json`) | **`F-01` (links `Invoke-TempCleanup.ps1`), `F-05` (`wuauserv` is trigger-start/stopped when idle → 24/7 false alert & remediation loop)**. |
| [windows-domain-controller.json](../../blueprints/monitors/windows-domain-controller.json) | `monitor_policy` | `Repair-WindowsService`, `Get-TimeSyncStatus`, `Get-DiskErrors` | Exact (`HoursBack: 24`) | **`F-06` (auto-restarting `NTDS`/`DNS`/`Kdc`/`DFSR`/`LanmanServer` with `Restart-Service -Force` if already recovered)**, `F-13`, `F-16`. |
| [windows-exchange-services.json](../../blueprints/monitors/windows-exchange-services.json) | `monitor_policy` | `Repair-WindowsService`, `Get-EventLogErrors` | Exact (`LogName: "Application", HoursBack: 1, MaxEvents: 20`) | **`F-06` (auto-restarting `MSExchangeADTopology`/`MSExchangeIS` with `-Force`)**; hourly Application log check (`EventId=0` = any Error) will be noisy on busy Exchange servers. |
| [windows-mfa-and-security-center.json](../../blueprints/monitors/windows-mfa-and-security-center.json) | `monitor_policy` | `Get-BitLockerRecoveryStatus`, `Get-SecurityPosture`, `Get-PowerShellLoggingStatus`, `Find-ExposedCredentialFile` | Exact (0 params) | **`F-05` (`Get-SecurityPosture` & `Get-PowerShellLoggingStatus` always `exit 0`)**, `F-18`, `F-28` (`mfa` in ID/filename with no MFA check). |

---

### 5.4 AI Rules & Skills ↔ Human Guides & CLI Tooling Parity

| AI Artifact | Human Guide & CLI Equivalent | Parity Assessment | Drift / Omissions Found |
| :--- | :--- | :--- | :--- |
| [AGENTS.md](../../AGENTS.md) | [CONTRIBUTING.md](../../CONTRIBUTING.md) + [README.md](../../README.md) | High structural parity (SHA-256 note, PS 5.1/7 rules, secrets hygiene, CI gates) | **`F-23`**: `AGENTS.md:48` omits `tools/build_catalog.py`; `CONTRIBUTING.md:32` inaccurately claims `validate_repo.py` checks `docs/CATALOG.md` freshness. |
| [level-script-author/SKILL.md](../../.agents/skills/level-script-author/SKILL.md) | [docs/authoring-scripts.md](../../docs/authoring-scripts.md) + [New-LevelScript.ps1](../../tools/New-LevelScript.ps1) | Matching workflow & safety rules (`docs/authoring-scripts.md:23` even adds `@($genericList)` DLR warning) | **`F-23`**: `SKILL.md` omits `build_catalog.py`. **`F-24`**: `New-LevelScript.ps1` mangles acronym IDs and writes `variables: []` vs `template.ps1`. **`F-08`**: Neither guide shows safe `{{Variable}}` → `param()` binding. |
| [level-api-and-blueprints/SKILL.md](../../.agents/skills/level-api-and-blueprints/SKILL.md) | [docs/api-and-blueprints.md](../../docs/api-and-blueprints.md) + [New-LevelBlueprint.ps1](../../tools/New-LevelBlueprint.ps1) + [Update-OpenApiSpec.ps1](../../api/schema/Update-OpenApiSpec.ps1) | Matching raw `Authorization` key, raw-byte webhook HMAC, and blueprint loop guidance | **`F-23`**: `SKILL.md` omits `build_catalog.py`. **`F-20`**: `docs/api-and-blueprints.md:13` demonstrates `Get-LevelDevice -Limit 20` as if it limits total returned devices rather than page size. |
| [level-knowledge-curator/SKILL.md](../../.agents/skills/level-knowledge-curator/SKILL.md) | [docs/curating-knowledge.md](../../docs/curating-knowledge.md) + [build_catalog.py](../../tools/build_catalog.py) | Matching primary-source citation, `Verify in tenant` labeling, and secret stripping | **`F-23`**: `SKILL.md` omits `build_catalog.py`; `curating-knowledge.md:23` falsely attributes catalog-freshness check to `validate_repo.py`. |
| [api/mcp/README.md](../../api/mcp/README.md) (`pbozzay/level-mcp` evaluation) | [api/README.md](../../api/README.md) + `api/examples/*.ps1` (6 CLIs) | Accurately flags `LEVEL_API_BASE_URL` `/v2` mismatch, 35-tool destructive exposure, and Read-Only key mitigation | **`F-10`**: `api/mcp/README.md` misses warning that `include_recovery_keys=true` exposes plaintext BitLocker/FileVault recovery keys even to Read-Only API keys. |

---

## 6. Verified Clean (Zero Issues Found)

The following audited subsystems passed exhaustive line-by-line and programmatic verification with **zero defects**:

1. **Git SHA-256 Repository & Commit History Hygiene**:
   - `git rev-parse --show-object-format` confirmed `sha256` (`HEAD` `4528d76f89cad0b75572bc8d2c63811770c4903841650f3ff3995a52563cbf1b`, 7 commits total, all 64-character commit IDs).
   - Programmatic scan of `git log --all -p` across all 7 commits returned **0 leaked API keys, 0 webhook secrets, 0 `downloads.level.io/install/` URLs, 0 `level.exe --key` values, 0 JWTs, 0 client hostnames/PII, 0 attribution title-policy violations, and 0 hardcoded 40-character SHA-1 regexes**.
2. **File Encoding, Line Endings & Trailing Newlines**:
   - Byte-level check of all **159 / 159 tracked files** confirmed **0 UTF-8 BOMs**, **0 CRLF (`\r\n`) line endings**, **0 invalid UTF-8 sequences**, and **0 files missing a trailing LF newline** — matching `.editorconfig` and `.gitattributes`.
3. **PowerShell 5.1 AST Parsing, Explicit Exit Codes & Generic-List DLR Safety**:
   - All **60 PowerShell files** (`.ps1`, `.psm1`, `.psd1`) parse with **0 AST errors** under Windows PowerShell `5.1.26100.10248`.
   - Every single one of the **46 endpoint scripts** sets `Set-StrictMode -Version Latest` and `$ErrorActionPreference = 'Stop'`, wraps execution in `try`/`catch`, calls `$list.ToArray()` (avoiding the PS 5.1 `@($genericList)` `PSEnumerableBinder.MaybeDebase` DLR bug), avoids `.PSObject.Properties.Count` (0 occurrences across 60 files), and emits **explicit `exit 0` / non-zero exit codes on every control-flow path**.
   - All **45 production scripts** (`scripts/windows/**`) achieved **100% exact AST parity** with their `.meta.json` `variables` (name, type, `Mandatory`/`required`) and `exit_codes` (only `scripts/_templates/template.meta.json` missed `DryRun`).
4. **Cryptographic & Secret-Handling Primitives in `LevelRmm.psm1`**:
   - `ConvertFrom-SecureStringToPlainText` (`lines 5-21`) properly allocates an unmanaged BSTR via `SecureStringToBSTR` and zeroes/frees it unconditionally via `ZeroFreeBSTR` in `finally`.
   - `Invoke-LevelApiRequest` (`lines 233-288`) sends the raw API key without `Bearer `, clears `$plainKey` and removes `$headers['Authorization']` in `finally`, and never embeds the `Authorization` header or secret in thrown error messages (`line 267`).
   - `Connect-LevelApi` (`lines 136, 156-159`) strictly enforces `https://` `BaseUrl` and enables `Tls12` on `.NET Framework` (`Desktop` edition) via bitwise `-bor` without downgrading TLS 1.3.
   - `Test-ConstantTimeEquality` (`lines 32-50`) and `Test-LevelWebhookSignature` (`lines 836-889`) perform PS 5.1-compatible constant-time byte comparison over raw UTF-8/byte payloads without JSON re-serialization and dispose `HMACSHA256` in `finally`.
5. **Endian-Safe `[uint32]` IPv4 Broadcast Math in `Invoke-WakeOnLan.ps1` & Tag-Gate Priority Logic**:
   - Empirically verified `Invoke-WakeOnLan.ps1 -DryRun` in PowerShell 5.1 across `/0`, `/1`, `/8`, `/24` (with and without non-zero host bits), `/31`, and `/32` — zero signed-integer shift overflow bugs, deterministic 102-byte magic-packet layout (`6x 0xFF` + `16x MAC`), and guaranteed `UdpClient.Close()` in `finally`.
   - `Resolve-LevelTagGate` (`tools/LevelScriptHelpers.ps1:14-119`) handles empty collections, case-insensitive whitespace-trimmed tags, `allow + block -> freeze`, safe `unverified -> skip` default, and `pin > reinstall > remove > install > fallback` priority cleanly.
6. **Clean-Room Copyleft Separation & Catalog Determinism**:
   - Confirmed clean-room implementation of `LevelScriptHelpers.ps1` and all 45 production scripts with zero copied `GPL-3.0`/`GPL-2.0`/`AGPL-3.0` code from `limehawk/rmm-scripts` or `coolnetworks/COOLForge`, and zero tracked binaries.
   - `tools/build_catalog.py --check` confirmed `docs/CATALOG.md` is byte-for-byte deterministic, UTF-8 LF encoded, and escapes Markdown table pipes properly.

---

## 7. Prioritized Remediation Roadmap

### `P0` — Immediate Blockers (Before Pilot Tenant Automation / Alerting Rollout) — ~2.5 Hours Total

| Priority & Scope | Target Findings | Patch Type & Effort | Action Summary |
| :--- | :--- | :--- | :--- |
| **`P0-1`: Eliminate `SYSTEM` Junction Traversal EoP** | `F-01` (`Invoke-TempCleanup.ps1`), `F-18` (`Get-LargeFoldersReport.ps1`, `Find-ExposedCredentialFile.ps1`) | Small patch (~30 min) | Replace `Get-ChildItem -Recurse` with a non-reparse-point directory queue walk so PS 5.1 never traverses NTFS junctions under `C:\Windows\Temp` or user profiles. |
| **`P0-2`: Fix Built-in SID Guards, Orphaned-SID Admin Lookup & RDP Compliance** | `F-02`, `F-03`, `F-04` (`Clear-StaleUserProfile`, `Disable-LocalUserAccount`, `Get-UserAccountsReport`, `Get-RdpExposureStatus`) | Small patch (~45 min) | Block well-known SIDs and RIDs `-(500\|501\|503\|504)$` + `Year <= 1601`; remove/enumerate local `Administrators` via direct SID/ADSI fallback when `Get-LocalGroupMember` hits orphaned SIDs; check GPO `Terminal Services` policy hive, `$nlaVal -ne $true`, and `@FirewallAPI.dll,-28752`. |
| **`P0-3`: Fix Service Restart Idempotency, Dead Monitors & `wuauserv`/`4672` Alert Storms** | `F-05`, `F-06`, `F-15` (`Repair-WindowsService`, `Enable-MicrosoftDefender`, `Get-AdminLogonEvents`, 4 monitor blueprints) | Small patch (~45 min) | Make `Repair-WindowsService.ps1` exit `0` when already `Running` (add optional `-ForceRestart`) and block `ServiceName -ieq 'Level'`; add `-CheckOnly` to `Enable-MicrosoftDefender.ps1`; exclude `SYSTEM`/service/machine `$` SIDs from Event `4672` and align `-MaxEvents` with `-Threshold`; remove trigger-start `wuauserv` from `windows-baseline-health.json`. |
| **`P0-4`: Harden `Invoke-WithLevelScriptLock` & Document `{{Variable}}` Binding** | `F-07`, `F-08` (`LevelScriptHelpers.ps1`, `service-auto-remediation.json`, `wake-on-lan.json`, `scripting-and-variables.md`) | Small patch (~30 min) | Keep the `[FileShare]::None` lock stream open across `& $ScriptBlock` under a `SYSTEM`-only lock directory; add explicit `parameters` blocks to `service-auto-remediation.json` and `wake-on-lan.json`; document injection-safe `{{Variable}}` binding and `api/mcp/README.md` `include_recovery_keys` risk (`F-10`). |

### `P1` — Next Engineering Pass (API Completeness, Locale Resilience, WinGet & Validator Parity) — ~3–4 Hours Total

| Priority & Scope | Target Findings | Patch Type & Effort | Action Summary |
| :--- | :--- | :--- | :--- |
| **`P1-1`: Close OpenAPI v2 & CLI Example Gaps** | `F-09`, `F-19`, `F-20` (`LevelRmm.psm1`, 5 `api/examples/*.ps1`) | Targeted module update (~60 min) | Add `-Parameters` (and optional `-DeviceIds`) to `Invoke-LevelAutomationWebhook`; make `-AssignedToId` optional on `Set-`/`Remove-LevelCustomFieldValue` (`ConfirmImpact='High'`); add `-ClearGroup`/`-RootGroup` null support; add `[AllowEmptyCollection()]` to `-RawBodyBytes`; warn on `MaxPages` truncation; reject `..` in `-Path`; parse HTTP-date `Retry-After`; fix empty/single-item `ConvertTo-Json` and `finally { Disconnect-LevelApi }` in examples. |
| **`P1-2`: Locale-Proof Power/NTP, Harden WinGet & Update Reset** | `F-11`, `F-12`, `F-13`, `F-14`, `F-16`, `F-17`, `F-21` | Targeted script patches (~90 min) | Parse `powercfg /qh` hex indices locale-independently + re-verify NICs; flag `Local CMOS Clock`/`Free-running` in `Get-TimeSyncStatus`; prune `.bak-*` & verify `wuauserv` restart in `Reset-WindowsUpdate`; allow `+`, block leading `-`, handle `0x8A15002B` & `$env:ProgramW6432` in WinGet scripts; move `ProviderName`/`Level` filters before `-MaxEvents`; anchor `Rescue` regex & add `[regex]` timeout; fix `Set-WindowsLapsConfig` `finally` & Entra guard + reset `$global:LASTEXITCODE`. |
| **`P1-3`: Enforce Full JSON Schema Parity & `git ls-files` Scanning in `validate_repo.py`** | `F-22`, `F-23`, `F-24` (`validate_repo.py`, `New-LevelScript.ps1`, `template.meta.json`, `AGENTS.md`, `SKILL.md`) | Small refactor (~45 min) | Close all 7 schema checks in `validate_repo.py`, scan `git ls-files` + `.env.example` with `LEVEL_WEBHOOK_SECRET`/`--key`/JWT patterns, verify catalog freshness (or add `build_catalog.py` to `AGENTS.md` and all 3 `SKILL.md` files), and fix `New-LevelScript.ps1` acronym slugging + `template.meta.json` `DryRun`. |

### `P2` — Polish, CI Hardening & Extended Fleet Edge Cases — ~2–3 Hours Total

| Priority & Scope | Target Findings | Patch Type & Effort | Action Summary |
| :--- | :--- | :--- | :--- |
| **`P2-1`: CI Supply-Chain Pinning & Offline Script Unit Tests** | `F-25`, `F-32` (`ci.yml`, `Test-Repo.ps1`) | Moderate test expansion (~90 min) | Pin GitHub Actions to commit SHAs, pin `PSScriptAnalyzer` version, add `timeout-minutes` & `concurrency`, add `-DryRun` smoke tests and mocked `Get-LevelPagedList` / `Invoke-LevelApiRequest` tests to `Test-Repo.ps1`, and live-verify PS 5.1 `DELETE` bodies + SHA-256 runner checkout. |
| **`P2-2`: Hardware/OS Edge Cases, Docs Polish & `THIRD_PARTY_NOTICES.md`** | `F-26`, `F-27`, `F-28`, `F-29`, `F-30`, `F-31` | Small patches (~60 min) | Fix `agent-lifecycle.md` `Wait-Process` pipeline, add `THIRD_PARTY_NOTICES.md` for `chucklesb/level_wake-on-lan` MIT text, refine `Test-Win11Readiness` (`52GB`, total cores, `[PlatformNotSupportedException]`), `Get-DnsServers` (`IPv4`/`IPv6` labels), `New-SystemRestorePoint` (Server SKU & 24h throttle check), `Set-ScheduledReboot` (`1190`/`1116`), `Get-BatteryHealth` (UPS/Tag match), and blueprint descriptions/`ui_setup_steps`. |
