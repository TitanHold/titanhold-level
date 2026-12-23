# Cross-Model Audit Synthesis — `titanhold-level`

## 1. Header Metadata

| Field | Value |
| :--- | :--- |
| **Audit Date** | `2026-12-22` |
| **Synthesis Verified** | `2026-12-23` |
| **Repository** | `adpaolucci/titanhold-level` |
| **Audited `HEAD` (SHA-256)** | `5d97bbd76e2c21fa40e215a9bc7a0c92280b1824726f98b6c67b80d0bac40717` |
| **Last Commit** | `5d97bbd` (`Merge pull request #1 from adpaolucci/feat/peripheral-inventory-script`) |
| **Participating Models** | 4 of 6 completed (`gemini-4-carbon-high`, `gemini-4-hydrogen-xhigh`, `gemini-4-neon-xhigh`, `gemini-helium-xhigh`); 2 pending due to Claude 5-hour third-party quota (`claude-opus-5-5-high`, `claude-sonnet-5-5-high`) |
| **Aggregate Consensus Verdict** | **CONDITIONAL GO** (4/4 completed models agree; score range `82–88`, mean `84.5/100`) |
| **Baseline Verification** | `tools/validate_repo.py`: `OK: validated 184 file(s) with 0 errors.` (`180` pre-swarm + `4` report files); `unittest`: `4/4 OK` (`0.258s`). Static PS review only (`pwsh`/`powershell.exe` unavailable on Linux VM). |

> **Quota Coverage Note:** Both `claude-opus-5-5-high` and `claude-sonnet-5-5-high` are **pending** on `titanhold-level` because the Claude 5-hour third-party quota was exhausted before either model wrote its `titanhold-level` report. Re-run those two independent audits against the same commit once quota resets to complete the 6-model matrix.

---

## 2. Verdict & Score Comparison Matrix

| Model ID | Status | Report File | Verdict | Score | C / H / M / L / I | Total |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| `claude-opus-5-5-high` | Pending (quota) | — | — | — | — | — |
| `claude-sonnet-5-5-high` | Pending (quota) | — | — | — | — | — |
| `gemini-4-carbon-high` | Complete | `gemini-4-carbon-high.md` | `CONDITIONAL GO` | `84/100` | `0 / 3 / 5 / 3 / 0` | `11` |
| `gemini-4-hydrogen-xhigh` | Complete | `gemini-4-hydrogen-xhigh.md` | `CONDITIONAL GO` | `88/100` | `0 / 0 / 3 / 6 / 1` | `10` |
| `gemini-4-neon-xhigh` | Complete | `gemini-4-neon-xhigh.md` | `CONDITIONAL GO` | `82/100` | `0 / 3 / 6 / 3 / 0` | `12` |
| `gemini-helium-xhigh` | Complete | `gemini-helium-xhigh.md` | `CONDITIONAL GO` | `84/100` | `0 / 0 / 4 / 7 / 1` | `12` |

---

## 3. High-Confidence Consensus Findings (2+ Models, Source-Verified)

All findings below were corroborated by two or more independent models and verified directly against `HEAD` source files.

1. **Mixed percent-encoded path traversal (`/.%2e/`, `/%2e./`), double-encoding, DEL (`\x7F`), and single-dot ID (`.`) bypass in `Invoke-LevelApiRequest`** — **4/4 models** (`carbon-4` `L-02` High; `hydrogen-4` `L-01` Medium; `neon-4` `L-01` High; `helium` `L-01` Medium)
   - **Verified source**: `api/LevelRmm/LevelRmm.psm1:279-282,325-326,354`.
   - **Confirmation**: Line `279` checks `(^|[\\/])\.\.([\\/]|$)`, `(?i)%2e%2e|%2f|%5c`, and `[\x00-\x1F]`. It misses mixed segments (`/.%2e/`, `/%2e./`), double-encoded `%252e%252e`, ASCII DEL (`\x7F`), and single-dot segments (`-Id '.'`), which `.NET` `System.UriBuilder` / `System.Uri` canonicalizes out of `/v2/` or into collection roots.
2. **`-BaseUrl` override sends the live raw session `Authorization` API key to arbitrary `https://` hosts** — **3/4 models** (`carbon-4` `L-01` High; `neon-4` `L-04` Medium; `helium` `L-02` Medium)
   - **Verified source**: `api/LevelRmm/LevelRmm.psm1:147-149,312-319,347-350,701-710`.
   - **Confirmation**: `Test-AllowedApiBaseUrl` returns `$true` for any `https://` URL without an `api.level.io` host allowlist. On an active session, both `Invoke-LevelApiRequest -BaseUrl <other>` and `Invoke-LevelAutomationWebhook -BaseUrl <other>` (line `701` sets `Unauthenticated = $true` only when `-Unauthenticated` is passed or `$script:LevelApiSession` is `$null`) attach the session's raw `Authorization` header to the overridden origin.
3. **Dead `-StaleAfterMinute` parameter in `Invoke-WithLevelScriptLock` and lock docs drift** — **3/4 models** (`carbon-4` `L-09` Low; `hydrogen-4` `L-04` Low; `neon-4` `L-12` Low)
   - **Verified source**: `tools/LevelScriptHelpers.ps1:134-136,158-181`, `knowledge/script-patterns.md:30-35`.
   - **Confirmation**: `-StaleAfterMinute` is validated and serialized into JSON (`line 179`), but `[IO.IOException]` (`line 167`) immediately returns `Acquired = $false` without reading lock age or PID liveness; `knowledge/script-patterns.md` still describes superseded `CreateNew` / `%ProgramData%` lock semantics.
4. **Incomplete `Protect-LevelErrorText` secret redaction (misses `$plainKey`)** — **3/4 models** (`carbon-4` `L-07` Medium; `neon-4` `L-04` Medium; `helium` `L-05` Low)
   - **Verified source**: `api/LevelRmm/LevelRmm.psm1:123-132,279-281,384-387`.
   - **Confirmation**: Line `386` does not pass `$plainKey` for scrubbing if a gateway/proxy echoes auth material, and `carbon-4` further notes unprefixed `automations/webhooks/{token}` escapes the leading-`/` regex on validation failures (`line 280`).
5. **Non-English Windows locale parsing failures (`w32tm.exe` / `powercfg.exe`)** — **3/4 models** (`carbon-4` `L-08` Medium; `neon-4` `L-08` Medium; `helium` `L-09` Low)
   - **Verified source**: `scripts/windows/diagnostics/Get-TimeSyncStatus.ps1:48-55`, `scripts/windows/maintenance/Set-AlwaysOnPowerPolicy.ps1:151-154,187-189`.
   - **Confirmation**: Both scripts match English-only stdout prefixes (`^Source:`, `^Stratum:`, `'The following sleep states are available on this system:'`), causing false `exit 1` alerts in `Get-TimeSyncStatus.ps1` and silent `false` Modern Standby / Hibernate detection in `Set-AlwaysOnPowerPolicy.ps1` on non-English OS locales.
6. **Parse-time `LOCAL SYSTEM` injection risk in documented `{{VariableName}}` `@' ... '@` here-string wrapper** — **2/4 models** (`carbon-4` `L-04` Medium; `neon-4` `L-03` High)
   - **Verified source**: `knowledge/scripting-and-variables.md:31-46`, `blueprints/automations/wake-on-lan.json`.
   - **Confirmation**: Because Level.io substitutes `{{...}}` before PowerShell parses the script, a newline followed by `'@` closes the single-quoted here-string at parse time and executes arbitrary PowerShell as `LOCAL SYSTEM` before the post-assignment `-notmatch` regex executes.
7. **Unconditional `SecurityProtocol -bor Tls12` overwrites `SystemDefault` (`0`) on Windows PS 5.1** — **2/4 models** (`hydrogen-4` `L-02` Medium; `helium` `L-06` Low)
   - **Verified source**: `api/LevelRmm/LevelRmm.psm1:216-219,302-305`, `api/schema/Update-OpenApiSpec.ps1:28-31`.
   - **Confirmation**: On modern .NET Framework 4.7+/4.8 hosts where `SecurityProtocol` defaults to `0` (`SystemDefault`), `0 -bor 3072` replaces `SystemDefault` with `Tls12` only, silently disabling TLS 1.3.
8. **`Update-OpenApiSpec.ps1` missing `-MaximumRedirection 0`, host allowlist, size cap, and raw UTF-8 decoding** — **3/4 models** (`carbon-4` `L-10` Low; `neon-4` `L-11` Low; `helium` `L-04` Medium)
   - **Verified source**: `api/schema/Update-OpenApiSpec.ps1:22-37`.
   - **Confirmation**: Accepts any `https://` URL, omits `-MaximumRedirection 0`, has no byte cap, and reads `$resp.Content` (charset-naive in PS 5.1).
9. **`Get-OpenAlertsReport.ps1` omits `-Status 'active'` filter** — **2/4 models** (`carbon-4` `L-06` Medium; `neon-4` `L-07` Medium)
   - **Verified source**: `api/examples/Get-OpenAlertsReport.ps1:23`.
   - **Confirmation**: Calls `@(Get-LevelAlert)` with no status filter, mixing resolved alerts with open alerts.
10. **`Get-LocalAdminAudit.ps1` bare `$leafName` cross-domain matching & fail-open empty allowlist** — **2/4 models** (`carbon-4` `L-05` Medium; `helium` `L-07` Low; also `hydrogen-4` `L-10` Info)
    - **Verified source**: `scripts/windows/security/Get-LocalAdminAudit.ps1:9-11,87-96`.
    - **Confirmation**: Empty `-AllowedPrincipals` marks all members allowed (`exit 0`); non-empty allowlist matches bare `$leafName` regardless of domain/source.
11. **Hardcoded `\` in `Join-Path`, `.venv` missing from `tools/Test-Repo.ps1` exclusions, and `Test-WingetPackage.ps1` stdout check** — **2/4 models each**
    - **Verified source**: `tools/Test-Repo.ps1:25` (excludes `exports|logs|secrets|\.git`, omits `\.venv` — `hydrogen-4` `L-03`, `neon-4` `L-11`); `api/examples/*.ps1` (`hydrogen-4` `L-08`, `neon-4` `L-11`); `scripts/windows/software/Test-WingetPackage.ps1:83` (`neon-4` `L-12`, `helium` `L-11`).
12. **CSV formula injection & `tags` array serialization in inventory exports; `Test-LevelWebhookSignature` `$keyBytes` not cleared** — **2/4 models each**
    - **Verified source**: `api/examples/Export-DeviceInventory.ps1:60-61` (`carbon-4` `L-10`, `helium` `L-12`); `api/LevelRmm/LevelRmm.psm1:1210-1224` (`carbon-4` `L-07`, `helium` `L-11`).
13. **Per-user `HKEY_USERS` blind spot in `Find-RemoteAccessTools.ps1` and `tools/validate_repo.py` PS7/hygiene gaps** — **2/4 models each**
    - **Verified source**: `scripts/windows/security/Find-RemoteAccessTools.ps1` (`carbon-4` `L-11`, `helium` `L-12`); `tools/validate_repo.py:116-125,182,554` (`carbon-4` `L-11`, `helium` `L-10`).

---

## 4. High-Value Unique Catches (Single-Model, Spot-Checked Against Source)

- **`gemini-4-neon-xhigh` `L-02` (High) — Real PowerShell 7+ breakage in `New-SystemRestorePoint.ps1`**:
  - **Verified source**: `scripts/windows/maintenance/New-SystemRestorePoint.ps1:55,56,64,66` and `New-SystemRestorePoint.meta.json:12`.
  - Declares `"powershell_versions": ["5.1", "7+"]`, yet calls `Enable-ComputerRestore`, `Get-ComputerRestorePoint`, and `Checkpoint-Computer`, all removed in PowerShell 6/7. Missed by all other models because `PSScriptAnalyzerSettings.psd1` checks `PSUseCompatibleSyntax` (grammar) rather than `PSUseCompatibleCommands` (removed cmdlets).
- **`gemini-4-carbon-high` `L-03` (High) — `C:\Windows\Temp` subdirectory junction TOCTOU in `Invoke-TempCleanup.ps1`**:
  - **Verified source**: `scripts/windows/maintenance/Invoke-TempCleanup.ps1:66-70,78,93-99,131`.
  - Checks `ReparsePoint` on `$dir` once before `EnumerateFiles()`, then calls `$file.Refresh()` and `Remove-Item -LiteralPath $file.FullName -Force` by full string path as `LOCAL SYSTEM`. Replacing the user-created subdirectory with an NTFS directory junction between checks bypasses `$file.Attributes` reparse checking and enables arbitrary file deletion as `LOCAL SYSTEM`.
- **`gemini-4-carbon-high` `L-06` (Medium) — `mock_level_api.py` schema drift vs `api/schema/level-v2-rest-api.json`**:
  - **Verified source**: `tools/mock_level_api.py:70-73,155-173,210-225,243-258,573-577` vs `api/schema/level-v2-rest-api.json`.
  - Mock payloads omit required OpenAPI v2 fields: `alert` emits `status`/`created_at` instead of `is_resolved`/`started_at`/`device_hostname`/`description`; `update` emits `status`/`title`/`created_at` instead of `name`/`is_available`/`size`/`kb_ids`/`device_hostname`; `automation_webhook` emits `token`/`requires_auth` instead of `name`/`automation_name`/`url`/`requires_authorization_header`; `tag` omits `device_count`; `alert_webhook_event` emits `event`/`timestamp`/`device_id`/`alert_id` instead of `event_type`/`event_id`/`occurred_at`/`data`.
- **`gemini-4-carbon-high` `L-05` (Medium) — Mutating `Enable-MicrosoftDefender.ps1` referenced in monitor blueprint**:
  - **Verified source**: `blueprints/monitors/windows-admin-and-auth-security.json:36-42`. Schedules `Enable-MicrosoftDefender.ps1` with `"CheckOnly": true` as a 6-hour monitor; if uploaded raw without a wrapper, `-CheckOnly` defaults to `$false`.
- **`gemini-4-neon-xhigh` `L-05` (Medium) — Unvalidated `-RootPath` in `Get-LargeFoldersReport.ps1`**:
  - **Verified source**: `scripts/windows/inventory/Get-LargeFoldersReport.ps1:14,29-37`. Accepts UNC paths (triggering `LOCAL SYSTEM` outbound SMB/NTLM coercion) and non-FileSystem PSDrives (`HKLM:\`).
- **`gemini-4-neon-xhigh` `L-09` (Medium) — `Get-PowerShellLoggingStatus.ps1` omits `ModuleNames` & PS7 policy inheritance; `Get-AdminLogonEvents.ps1` caps 4672 events pre-filter**:
  - **Verified source**: `scripts/windows/security/Get-PowerShellLoggingStatus.ps1:36-51`, `scripts/windows/security/Get-AdminLogonEvents.ps1:32-38,57-62`.
- **`gemini-4-neon-xhigh` `L-10` (Low) — Uninitialized `$mockPid` leaks mock server on startup timeout**:
  - **Verified source**: `tools/Test-LevelApiOffline.ps1:140-142,394-398`. Under `Set-StrictMode -Version Latest`, `$mockPid` is unset if ready-file polling times out, jumping to `catch` before `Stop-Process -Id $proc.Id`.
- **`gemini-4-hydrogen-xhigh` `L-05` (Low) — `msg.exe` leading `/` option smuggling**:
  - **Verified source**: `scripts/windows/maintenance/Invoke-UserRebootPrompt.ps1:40-41,56`. `'- /V'` strips `-` before `.Trim()`, leaving `'/V'` passed as a switch to `msg.exe`.
- **`gemini-4-hydrogen-xhigh` `L-06` (Low) — `Test-Win11Readiness.ps1` omits `$secureBoot` from `$checksPassed`**:
  - **Verified source**: `scripts/windows/diagnostics/Test-Win11Readiness.ps1:37-39,70`. Reports `checks_passed: true` (`exit 0`) on UEFI systems with Secure Boot disabled.
- **`gemini-helium-xhigh` `L-03` (Medium) — Lockfile `$lockPath` reparse check & broad `IOException` masking**:
  - **Verified source**: `tools/LevelScriptHelpers.ps1:139-173`. Checks `ReparsePoint` on `$LockDirectory` only, not `$lockPath`, and masks all `IOException` types (disk full, ACL errors) as `Acquired = $false`.
- **`gemini-helium-xhigh` `L-08` (Low) — False-healthy zero disks, partial BitLocker check & silent `wuauserv` restart**:
  - **Verified source**: `scripts/windows/diagnostics/Get-DiskHealthSmart.ps1:62` (`disk_count: 0` exits `0` healthy), `scripts/windows/security/Get-BitLockerRecoveryStatus.ps1:33-38` (does not check `FullyEncrypted`/`100%`), `scripts/windows/maintenance/Invoke-TempCleanup.ps1:160-162` (swallows `wuauserv` restart errors).
- **`gemini-4-neon-xhigh` `L-12` (Low) — `Get-SecurityPosture.ps1` missing ADSI fallback for orphaned SIDs**:
  - **Verified source**: `scripts/windows/security/Get-SecurityPosture.ps1:71`.
- **`gemini-4-carbon-high` `L-11` (Low) — `Set-WindowsLapsConfig.ps1` retains stale `AdministratorAccountName`**:
  - **Verified source**: `scripts/windows/security/Set-WindowsLapsConfig.ps1:138-140`.

---

## 5. Notable Divergences & Verified Factual Corrections

- **Production script count mismatch (ground truth verified on disk)**:
  - Actual count: **`46` production scripts** under `scripts/windows/**/*.ps1` (`diagnostics`: 12, `inventory`: 5, `maintenance`: 7, `remediation`: 6, `security`: 13, `software`: 3) + **`1` template** (`scripts/_templates/template.ps1`) = **`47` total** `.ps1` files under `scripts/`.
  - `gemini-4-hydrogen-xhigh` stated `46` production + `1` template (accurate).
  - `gemini-4-carbon-high` stated `47` production + `1` template (off by 1 — counted the template inside the production total).
  - `gemini-4-neon-xhigh` stated `38` production + `1` template (stale count — missed 8 scripts).
- **High vs Medium severity calibration**: `carbon-4` (`3H`) and `neon-4` (`3H`) scored `L-01`/`L-02` path traversal and `-BaseUrl` / `New-SystemRestorePoint` / `Invoke-TempCleanup` / here-string issues as `High`, while `hydrogen-4` (`0H`) and `helium` (`0H`) rated the API path traversal and `-BaseUrl` issues as `Medium`. All four independently arrived at `CONDITIONAL GO`.
- **Single-model `Find-ExposedCredentialFile.ps1` OneDrive cloud-filter note (`neon-4` `L-06`)**: Plausible Windows `cldflt.sys` behavior (`IO_REPARSE_TAG_CLOUD*` carries `FILE_ATTRIBUTE_REPARSE_POINT`), marked **needs live Windows 10/11 verification** against a real OneDrive KFM endpoint before relaxing reparse-point guards (must not allow junctions/symlinks).
- **Pending live verification**: Open note `F-32` (`api/LevelRmm/LevelRmm.psm1:377`, PS 5.1 `DELETE` with JSON body + `Expect: 100-continue`) remains unverified against live `api.level.io/v2`.
- **False-alarm check**: `carbon-4`'s `gemini-4-carbon-high.md` contained 4 literal mentions of the `file` URI scheme in prose (inside backticks describing validator gaps), **not** clickable links or actual URLs; `tools/validate_repo.py` passes cleanly (`0` errors).

---

## 6. Unified Prioritized Remediation Backlog

### `P0` — Fix Immediately (Before Broad Unattended Production Use)
1. **Path traversal & resource ID guard** (`api/LevelRmm/LevelRmm.psm1:279-282,325-326`): Iteratively URL-decode `$Path`, reject any `%2e`/`%2f`/`%5c`/`%7f`/control byte, reject `.`, `..`, and empty segments, validate post-canonicalization `AbsolutePath` stays within `/v2/`, and add `Assert-LevelResourceId`.
2. **`api.level.io` host allowlist & webhook header isolation** (`api/LevelRmm/LevelRmm.psm1:147-149,312-319,701-710`): Restrict `Test-AllowedApiBaseUrl` to `api.level.io` by default (opt-in `-AllowCustomHost`), block cross-origin `-BaseUrl` overrides on authenticated calls, and pass `Unauthenticated = $true` on cross-origin webhook calls.
3. **PowerShell 7+ restoration compatibility** (`scripts/windows/maintenance/New-SystemRestorePoint.ps1:55-66`): Migrate `Enable-ComputerRestore`, `Get-ComputerRestorePoint`, and `Checkpoint-Computer` to `root\default:SystemRestore` CIM calls; add `PSUseCompatibleCommands` (or explicit banned PS5.1-only cmdlet checks) in CI.
4. **`C:\Windows\Temp` junction TOCTOU mitigation** (`scripts/windows/maintenance/Invoke-TempCleanup.ps1:66-99,131`): Re-verify every ancestor component lacks `ReparsePoint` immediately prior to deletion (or unlink via handle-relative Win32 APIs with `FILE_FLAG_OPEN_REPARSE_POINT`).
5. **Pre-execution `{{VariableName}}` wrapper guidance** (`knowledge/scripting-and-variables.md:31-46`, `blueprints/automations/wake-on-lan.json`): Explicitly warn that `@' ... '@` is escapable at parse time by `\n'@`; require authenticated callers + upstream sanitization/Base64 encoding for webhook inputs, and address `Mandatory` `param()` Script Library UX.

### `P1` — High-Value Security, Correctness & API Contract Hardening
6. **Align `Get-OpenAlertsReport.ps1` & `mock_level_api.py` with OpenAPI v2**: Default `Get-OpenAlertsReport.ps1:23` to `-Status 'active'`, add `[ValidateSet(...)]` to `Get-LevelAlert`/`Get-LevelUpdate`, and sync `mock_level_api.py` schemas with `api/schema/level-v2-rest-api.json` with a schema-validation unit test.
7. **Complete error redaction, webhook hardening & PS 5.1 TLS 1.3 preservation**: Scrub `$plainKey` and unprefixed webhook paths in `Protect-LevelErrorText`, zero `$keyBytes` and cap `$SignatureHeader.Length` in `Test-LevelWebhookSignature`, reject control chars in `Connect-LevelApi`, and preserve `SystemDefault` (`0`) in `ServicePointManager.SecurityProtocol`.
8. **Harden security & inventory endpoint scripts**: Scope bare `$leafName` in `Get-LocalAdminAudit.ps1` to local accounts and avoid fail-open empty allowlists; separate read-only Defender monitoring from `Enable-MicrosoftDefender.ps1` in `windows-admin-and-auth-security.json`; reject UNC/non-FileSystem paths in `Get-LargeFoldersReport.ps1`; verify `ModuleNames` & PS7 policy inheritance in `Get-PowerShellLoggingStatus.ps1`; push 4672 SID filtering into `-FilterXml` with `truncated` output in `Get-AdminLogonEvents.ps1`; fix `msg.exe` leading `/` smuggling in `Invoke-UserRebootPrompt.ps1`; fix `$secureBoot` gating in `Test-Win11Readiness.ps1`.
9. **Fix `Update-OpenApiSpec.ps1`, `Invoke-WithLevelScriptLock`, and `Test-Repo.ps1`**: Add `-MaximumRedirection 0`, host allowlist, size cap, and raw UTF-8 decoding to `Update-OpenApiSpec.ps1`; check `$lockPath` reparse status and `IOException.HResult` in `LevelScriptHelpers.ps1`; exclude `\.venv` in `tools/Test-Repo.ps1:25`; initialize `$mockPid = $null` in `tools/Test-LevelApiOffline.ps1:140`.
10. **Verify live tenant behavior**: Test `F-32` (`DELETE` JSON body + `Expect: 100-continue` on PS 5.1) and OneDrive cloud-filter reparse behavior (`Find-ExposedCredentialFile.ps1`) against live Windows/Level.io test hosts.

### `P2` — Portability, Coverage & Validator Polish
11. **Locale-independent diagnostics**: Replace English-only `w32tm.exe` / `powercfg.exe` regex parsing in `Get-TimeSyncStatus.ps1` and `Set-AlwaysOnPowerPolicy.ps1`.
12. **Minor script & export hardening**: Fix CSV `tags` flattening & formula-prefix escaping (`Export-DeviceInventory.ps1`, `Get-StaleDevicesReport.ps1`); zero-disk `unknown` exit (`Get-DiskHealthSmart.ps1`), `100%` check (`Get-BitLockerRecoveryStatus.ps1`), verified `wuauserv` restart (`Invoke-TempCleanup.ps1`), ADSI fallback (`Get-SecurityPosture.ps1`), stdout ID check (`Test-WingetPackage.ps1`), `HKEY_USERS` coverage (`Find-RemoteAccessTools.ps1`, `Get-PersistenceAudit.ps1`), clearing omitted `AdministratorAccountName` (`Set-WindowsLapsConfig.ps1`), `NumberStyles.None` (`Invoke-WakeOnLan.ps1`), and `$null` edge-item guard (`Get-LevelPagedList`).
13. **Cross-platform `pwsh` paths, docs & validators**: Replace hardcoded `\` in `Join-Path` across `api/examples/*.ps1` and `tools/*.ps1`; sync `knowledge/script-patterns.md` with `LevelScriptHelpers.ps1`; expand `tools/validate_repo.py` for bare `\r`, file-URI link rejection, ternary `? :`, quoted `&&`/`||`, `plugin.json` unknown keys, and non-`.ps1` companion extensions.
