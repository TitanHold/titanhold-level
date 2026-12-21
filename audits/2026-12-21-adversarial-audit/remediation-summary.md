# Remediation Summary — 2026-12-21 Adversarial Audit

- **Original Audit Report**: [REPORT.md](./REPORT.md) (baseline `4528d76f89cad0b75572bc8d2c63811770c4903841650f3ff3995a52563cbf1b`)
- **Independent Verification**: [independent-verification.md](./independent-verification.md) (supersedes `REPORT.md` on `F-01`, `F-14` `--help`, `F-23`, and `F-25`)
- **Companion Verification Output**: [verification-output.md](./verification-output.md)
- **Archive Integrity**: `REPORT.md`, `verification-output.md`, and `independent-verification.md` were preserved unmodified.

---

## Remediation Commits (Git SHA-256)

| Commit | Short SHA | Scope |
| :--- | :--- | :--- |
| `5582f7868c9c4e61a023b620e1007c6af4175deb3fb137b44c858df23918c698` | `5582f78` | Wave 1 `P0` blockers (`41` files): filesystem/account guards, service idempotency, `-CheckOnly` monitors, event log accuracy, lockfile kernel handle, blueprint bindings, safe `{{Variable}}` docs, MCP recovery-key warning. |
| `f72c4ac891492af23f8b2a23fc68afddc4f1cbefc3bb3e00df375b84a11f3500` | `f72c4ac` | Wave 2 `P1` hardening (`44` files): `LevelRmm` `0.3.0`, example JSON/CSV fixes, locale-proof `powercfg`/`w32tm`, `Reset-WindowsUpdate`, WinGet hardening, `validate_repo.py` parity, `New-LevelScript.ps1` acronym/verb fixes, `THIRD_PARTY_NOTICES.md`, `docs/CATALOG.md`. |
| `32a82ecd1d1b1e9dd001e73e35b8d0b5fe420c30b690c63b20d471729c928d82` | `32a82ec` | Wave 3 `P2` CI hardening (`2` files): immutable SHA pins for `actions/checkout` & `actions/setup-python`, pinned `PSScriptAnalyzer 1.25.0`, `concurrency`, `timeout-minutes: 15`, expanded `Test-Repo.ps1` offline unit/smoke tests. |
| `77e417360e3b5297152e4c538f87391c4df5b34e4252121059402e369bc6ac6c` | `77e4173` | Skip archived `audits/` harnesses in `PSScriptAnalyzer` loop (keeps AST parse across all PowerShell files; leaves `audits/` archive byte-for-byte untouched). |
| `830dfda79cbdad5849f9785023cd59f569aba1a7ac082130a9c5250bafcf2dba` | `830dfda` | Offline dummy Level.io REST API v2 loopback server (`tools/mock_level_api.py`), E2E harness (`tools/Test-LevelApiOffline.ps1`), `LevelRmm` `0.3.1` opt-in loopback guard, CI wiring, and docs (`11` files). |

## Verified CI Baseline (Pre-Mock-API Push `77e4173`)

- **GitHub Actions Run**: `50910869608` (`3/3` green, `0` warnings across all `59` active PowerShell files):
  - `Repo Schema, Hygiene & ShellCheck` (`9s`) — `success`
  - `Windows PowerShell 5.1 AST, Tests & PSScriptAnalyzer` (`1m3s`, `PSScriptAnalyzer 1.25.0`) — `success`
  - `PowerShell 7 AST, Tests & PSScriptAnalyzer` (`1m10s`, `PSScriptAnalyzer 1.25.0`) — `success`

*(Prior run `50910439892` on `32a82ec` also passed all unit/smoke tests and `PSScriptAnalyzer` across all `59` active files; it failed solely on 2 warnings inside archived `audits/2026-12-21-adversarial-audit/artifacts/Test-Ps51HttpAndStrictMode.ps1`, resolved by `77e4173`.)*

---

## Complete Finding Closure Matrix (`F-01`–`F-32`)

| ID | Status | Commit(s) | Remediation Summary |
| :--- | :--- | :--- | :--- |
| `F-01` | Downgraded & Hardened | `5582f78` | Refuted on PS 5.1 in `independent-verification.md`; added root `ReparsePoint` rejection, `DirectoryInfo` queue walk, pre-delete refresh, and `wuauserv` stop-wait / restore-only-if-running. |
| `F-02` | Fixed | `5582f78` | SID/RID (`-500/-501/-503/-504` + system SIDs) guards in `Clear-StaleUserProfile` and `Disable-LocalUserAccount`; `Year -le 1601` skip; docstring fixed; Unicode usernames accepted. |
| `F-03` | Fixed | `5582f78` | Direct `Remove-LocalGroupMember` + `MemberNotFound` handling and locale-independent ADSI fallback in `Disable-LocalUserAccount`, `Get-UserAccountsReport`, and `Get-LocalAdminAudit`. |
| `F-04` | Fixed | `5582f78` | GPO `Policies\...\Terminal Services` checked before local keys, `$nlaVal -ne $true` compliance check, and `-Group '@FirewallAPI.dll,-28752'`. |
| `F-05` | Fixed | `5582f78` | Added `-CheckOnly` to `Enable-MicrosoftDefender` & `Get-PowerShellLoggingStatus`; removed trigger-start `wuauserv` from `windows-baseline-health.json`; wired `alert_on_exit_code_nonzero` and snapshot notes. |
| `F-06` | Fixed | `5582f78` | `Repair-WindowsService` returns `already_running` (`exit 0`) unless `-ForceRestart`; blocks `Level`; capped retries (`1..3`, `5..25s`) within `90s` timeout. |
| `F-07` | Fixed | `5582f78` | `Invoke-WithLevelScriptLock` keeps `[FileShare]::None` handle open across `& $ScriptBlock`, defaults to `systemprofile\AppData\Local\LevelRmm\locks`, rejects reparse dirs, writes PID + start time. |
| `F-08` | Fixed (tenant note) | `5582f78` | Added `parameters` bindings in `service-auto-remediation.json` & `wake-on-lan.json`; documented safe `@' ... '@` binding & SQL quote warning; osquery stdout format marked **Verify in tenant**. |
| `F-09` | Fixed (mock-verified) | `f72c4ac`, `830dfda` | `LevelRmm` `0.3.x`: webhook `-Parameters`, optional `-DeviceIds`, `-Unauthenticated`; optional `-AssignedToId` (org-global); `-ClearGroup` / `-RootGroup` JSON `null` — verified live against `mock_level_api.py`. |
| `F-10` | Fixed (tenant note) | `5582f78`, `f72c4ac`, `830dfda` | Prominent `include_recovery_keys=true` Read-Only key warnings in `api/mcp/README.md`, `knowledge/security-and-rbac.md`, and `Get-LevelDevice` help; mock server supports `--ro-blocks-recovery-keys` simulation. |
| `F-11` | Fixed | `f72c4ac` | `Reset-WindowsUpdate` waits for `Stopped`, adds `-RemovePreviousBackups`, restarts only previously running services + `wuauserv`, and exits `1` if `wuauserv` fails to restart. |
| `F-12` | Fixed (caveat noted) | `f72c4ac` | `Set-AlwaysOnPowerPolicy` parses `powercfg /qh` hex indices locale-independently, fails closed on parse failure, checks `HibernateEnabled`/`hiberfil.sys`, and re-verifies NIC state (`powercfg /a` headers remain English-only). |
| `F-13` | Fixed (English-locale caveat) | `f72c4ac` | `Get-TimeSyncStatus` reads `W32Time\Parameters`, requires stratum `1..15`, and marks `Local CMOS`/`Free-running` unhealthy (`exit 1`); `w32tm` label parsing expects English OS output (documented in `.meta.json`). |
| `F-14` | Fixed (`--help` refuted) | `f72c4ac` | `--help` false-positive refuted on WinGet `1.30.320.0`; fixed `+` / leading-`-` regex, `ProgramW6432` + arch + non-zero stub resolution, `0x8A15002B` idempotency, and exit-code check. |
| `F-15` | Fixed | `5582f78` | `Get-AdminLogonEvents` filters `SYSTEM`/service/DWM/UMFD/machine-`$` accounts on `4672` and scales `-MaxEvents` dynamically with `-Threshold`. |
| `F-16` | Fixed | `5582f78` | `Get-BsodReport` filters `ProviderName` in `-FilterHashtable`; `Get-DiskErrors` queries Levels `1,2` separately from Level `3` warnings. |
| `F-17` | Fixed | `5582f78` | Tightened `LogMeIn` regex, added `Level` signature to `Find-RemoteAccessTools`, and pre-compiled `Get-InstalledSoftware` regex with 2s timeout. |
| `F-18` | Fixed | `5582f78` | Explicit non-reparse `DirectoryInfo` walks in `Get-LargeFoldersReport` & `Find-ExposedCredentialFile`, OneDrive KFM scanning, and `-RedactFileNames`. |
| `F-19` | Fixed (mock-verified) | `f72c4ac`, `830dfda` | All 5 `api/examples/` reports emit `'[]'` on empty results, preserve 1-item JSON arrays, guard empty CSVs, move `Disconnect-LevelApi` to `finally`, and warn outside `exports/` — verified against `mock_level_api.py`. |
| `F-20` | Fixed (mock-verified) | `f72c4ac`, `830dfda` | `[AllowEmptyCollection()]` on `-RawBodyBytes`, `MaxPages` warning + `-TotalLimit`/`-EndingBefore`, `-Path` traversal rejection, HTTP-date `Retry-After`, `ConfirmImpact = 'High'`, and doc fix. |
| `F-21` | Fixed | `5582f78`, `f72c4ac` | `Set-WindowsLapsConfig` restores `$ErrorActionPreference` in `finally`, guards non-Entra `BackupDirectory=1`, parameterizes `PostAuthenticationActions` (default `1`); `LASTEXITCODE` reset before native calls. |
| `F-22` | Fixed | `f72c4ac` | `validate_repo.py` merges `git ls-files`, scans `.env.example` & tracked text files, adds secret/PS7/link-containment checks, closes all 7 JSON Schema checks, and verifies catalog freshness. |
| `F-23` | Fixed | `f72c4ac` | Added `build_catalog.py` to `AGENTS.md` §5 and all 3 `SKILL.md` files; corrected `CONTRIBUTING.md` and `docs/curating-knowledge.md`. |
| `F-24` | Fixed | `f72c4ac` | Fixed `New-LevelScript.ps1` acronym slugging (`Get-RDPStatus` → `get-rdp-status`), added `Get-Verb` validation, and synced `variables` / `DryRun` in `template.meta.json`. |
| `F-25` | Fixed | `32a82ec`, `77e4173`, `830dfda` | Pinned `actions/checkout` & `actions/setup-python` to immutable SHAs, pinned `PSScriptAnalyzer` `1.25.0`, added `concurrency` & `timeout-minutes: 15`, expanded `Test-Repo.ps1`, and added `Test-LevelApiOffline.ps1` in CI. |
| `F-26` | Fixed | `f72c4ac` | `Get-DnsServers` (`IPv4`/`IPv6`, normalization, `-IgnoreSiteLocalIpv6`), `New-SystemRestorePoint` (Server SKU & 24h throttle), `Set-ScheduledReboot` (`1116`/`1190`), `Invoke-UserRebootPrompt`, `Reset-PrintSpooler`, `Rename-Workstation.meta.json`. |
| `F-27` | Fixed | `5582f78`, `f72c4ac` | `Test-Win11Readiness` (`52GB`, total cores, `PlatformNotSupportedException`, `TpmEnabled`), `Get-BatteryHealth` (`InstanceName` correlation + status), `Get-BitLockerRecoveryStatus` (0-OS fail-closed), `PowerShellCore` logging. |
| `F-28` | Fixed | `5582f78`, `f72c4ac` | Fixed `agent-lifecycle.md` `Wait-Process`, `patching-and-updates.md` `updates.status` enum, blueprint descriptions/`cf_` notes, and `Invoke-WakeOnLan` CIDR (`1..30` / `255.255.255.255`) + strict MAC regex. |
| `F-29` | Fixed | `5582f78`, `f72c4ac` | Added `THIRD_PARTY_NOTICES.md` (verbatim MIT text for `chucklesb/level_wake-on-lan`), linked from `README.md`, tightened copyleft policy, ignored `devices-*.json` / `stale-devices-*.json`. |
| `F-30` | Fixed | `f72c4ac` | Clarified external UI/UDP side effects in `Invoke-UserRebootPrompt.meta.json` and `Invoke-WakeOnLan.meta.json`. |
| `F-31` | Fixed | `5582f78` | Added `120s` and `180s` UI timeout reminders in `windows-onboarding.json` and `windows-admin-and-auth-security.json`. |
| `F-32` | Offline-tested; pending live tenant check | `f72c4ac`, `830dfda` | Verified `DELETE` JSON-body framing succeeds (`204 No Content`) against `tools/mock_level_api.py` (observed `Expect` header `(none)` on PS `5.1.26100.10248` loopback); live `api.level.io/v2` gateway acceptance remains pending live test. |

---

## Remaining Live-Tenant Verification Items

1. **`F-32`**: Verify `Remove-LevelTagDevice` (`DELETE` with JSON body) against a live test tag on `https://api.level.io/v2` from Windows PowerShell 5.1.
2. **`F-08`**: Confirm Level.io's osquery stdout format (raw string vs JSON/header table) for `blueprints/automations/wake-on-lan.json` Workflow 1.
3. **`F-10`**: Confirm whether Read-Only API keys in your tenant RBAC return `recovery_keys` when `?include_recovery_keys=true` is queried.
