# Clean-Room Post-Remediation Audit: `levelioscripts`

- **Audit Date**: `2026-12-21`
- **Audited Commit (`HEAD`, SHA-256)**: `830dfda79cbdad5849f9785023cd59f569aba1a7ac082130a9c5250bafcf2dba` (plus surgical hardening fixes committed immediately after review)
- **Prior Baseline Audit**: [2026-12-21-adversarial-audit/REPORT.md](../2026-12-21-adversarial-audit/REPORT.md) (`74 / 100`, Conditional No-Go)
- **Remediation Record**: [2026-12-21-adversarial-audit/remediation-summary.md](../2026-12-21-adversarial-audit/remediation-summary.md)
- **Method**: Two independent read-only clean-room review passes (Core Repo & API/Mock/CI) + programmatic hygiene/schema/history checks + offline loopback E2E tests against `tools/mock_level_api.py`.

---

## Executive Verdict & Updated Readiness Score

> **Pilot Rollout Verdict: GO for controlled pilot rollout & read-only/lab automation testing (`Readiness Score: 92 / 100`, up from `74 / 100`)** — `0` Critical, `0` High defects remain after post-review surgical fixes. Three documented tenant-specific checks (`F-32`, `F-08` osquery format, `F-10` tenant Read-Only RBAC) remain pending live tenant access.

## Programmatic Verification Snapshot (at `830dfda`)

- **Git SHA-256 history**: `14` commits (`64`-char SHA-256 IDs), `0` private keys, `0` GitHub/AWS/JWT tokens, `0` live `downloads.level.io/install/` URLs, `0` hardcoded `LEVEL_API_KEY` / `LEVEL_WEBHOOK_SECRET` / webhook URL tokens, `0` hardcoded 40-char SHA-1 regexes.
- **File encoding & line endings**: `169 / 169` tracked files — `0` UTF-8 BOMs, `0` CRLF endings, `0` missing trailing LF newlines.
- **Strict JSON Schema parity**: `0` script `.meta.json` defects, `0` blueprint `.json` defects, `0` `script_ref` parameter/timeout drift across `16` blueprints.
- **OpenAPI v2 parity**: `21` paths / `36` operations covered by `LevelRmm` `v0.3.1` (`35` exported functions) and simulated by `tools/mock_level_api.py`.
- **Automated CI gates**: Verified green (`3/3` jobs, `0` `PSScriptAnalyzer 1.25.0` warnings across all active PowerShell files) on both Windows PowerShell `5.1` and PowerShell `7`.

---

## Clean-Room Findings Identified & Resolved Immediately

| Severity | Component | Finding Summary | Resolution |
| :--- | :--- | :--- | :--- |
| Medium | `api/LevelRmm/LevelRmm.psm1` & `tools/mock_level_api.py` | Webhook token echoed in `Invoke-LevelApiRequest` error messages and recorded in mock telemetry; `BaseUrl` echoed raw `UserInfo`. | Added `Protect-LevelErrorText` redacting `/automations/webhooks/{token}` and `UserInfo`; sanitized mock request telemetry path and suppressed webhook POST `body_json`. |
| Medium | `api/LevelRmm/LevelRmm.psm1` | `Test-AllowedApiBaseUrl` broke IPv6 `[::1]` on PS 5.1 (.NET Framework expands `.Host`) and accepted `UserInfo`/`Query`/`Fragment` in `BaseUrl`. | Rejected non-empty `UserInfo`, `Query`, and `Fragment`; parsed `DnsSafeHost` via `[Net.IPAddress]::TryParse` + `IsLoopback`. |
| Medium | `api/LevelRmm/LevelRmm.psm1` | `Get-LevelPagedList` lacked `HashSet` cycle guard (`A→B→A`), skipped truncation warning on early breaks, appended `-EndingBefore` pages in reverse order, and didn't strip opposite cursor keys. | Added `HashSet[string]` seen cursors, early-break warnings, page reversal for `-EndingBefore`, and opposite-cursor stripping. |
| Medium | `api/LevelRmm/LevelRmm.psm1` | `Invoke-LevelApiRequest` retried non-idempotent `POST` on `5xx`, omitted UTF-8 byte encoding on JSON bodies, allowed `%2e%2e`/`%2f`/`%5c`/control chars, left redirects enabled, and dropped `-BaseUrl` on authenticated calls. | Restricted `5xx` retries to idempotent methods (`429` still retries all), sent UTF-8 `byte[]` with `charset=utf-8`, blocked encoded traversal/control chars, set `MaximumRedirection = 0`, and honored `-BaseUrl`. |
| Medium | `tools/LevelScriptHelpers.ps1` | `finally` called `$stream.Dispose()` before `Remove-Item`, leaving a narrow post-release unlink race window. | Switched to 6-arg `IO.FileStream` with `[IO.FileOptions]::DeleteOnClose` for atomic kernel unlink on handle close. |
| Medium | `scripts/windows/security/Find-ExposedCredentialFile.ps1` | Regex `\b` boundaries missed underscore-delimited filenames (`my_passwords`, `user_credentials`, `my_api_key`). | Replaced `\b` with `(?<![A-Za-z0-9])` / `(?![A-Za-z0-9])`. |
| Medium | `tools/mock_level_api.py` | `Content-Length: 0` on `204`, unbounded body reads, `hmac.compare_digest` `TypeError` on non-ASCII `Authorization`, missing loopback `Host`/`Content-Type` checks on `/_mock/*`, unlocked `len(state.faults)`, unvalidated fault ints, fake `custom_field_value.id`. | Fixed all framing, DoS cap (`1 MiB`, reject chunked), byte-encoded `compare_digest`, loopback `Host` + JSON `Content-Type` guards, locked `fault_count`, validated faults, and aligned `custom_field_value` shape (removed fake `id`). |
| Medium (doc caveat) | `Get-TimeSyncStatus.ps1`, `Set-AlwaysOnPowerPolicy.ps1` | `w32tm` status label regexes and `powercfg /a` headers remain English-only (`powercfg /qh` hex parsing and `hiberfil.sys`/`HibernateEnabled` are locale-independent). | Documented English-locale requirement in `Get-TimeSyncStatus.meta.json` (`v1.1.0`) and `remediation-summary.md`. |
| Low | `Invoke-WingetUpgradeAll.ps1`, `Install-WingetPackage.ps1` | `0x8A15002B` (`UPDATE_NOT_APPLICABLE`) exited `1` when fully up to date; swapped code comment in `Install-WingetPackage.ps1`. | Handled `-1978335189` as `up_to_date` (`exit 0`) and corrected comment labels. |
| Low | `Get-AdminLogonEvents.ps1` | Event `4672` SID filter omitted `S-1-5-80-` (`NT SERVICE\*`). | Extended regex to `^S-1-5-(18\|19\|20)$\|^S-1-5-(80\|82\|83\|90\|96)-`. |
| Low | `Invoke-UserRebootPrompt.ps1`, `Get-BatteryHealth.ps1`, `New-LevelScript.ps1` | Leading `-`/`/` allowed in `msg.exe` text; `charge_percent` read battery `0` only; `[ValidatePattern]` allowed lowercase verb-noun. | Stripped leading `[-/]+`, reported minimum `EstimatedChargeRemaining` across batteries, enforced `-cnotmatch` PascalCase. |
| Low | `tools/Test-LevelApiOffline.ps1`, `tools/Test-Repo.ps1`, `api/examples/*.ps1`, `.github/workflows/ci.yml` | Whitespace quoting & `$readyInfo.pid` cleanup in offline harness; relative-path resolution vs `$PWD` & `InvariantCulture` in examples; missing `persist-credentials: false` in CI; missing `[::1]`/cycle/`UserInfo` unit tests. | Fixed all of the above (added `persist-credentials: false` to all 3 checkout steps). |

## Accepted / Remaining Low-Impact Notes

- **Remaining live-tenant checks** (cannot be verified offline):
  1. `F-32`: Confirm live `https://api.level.io/v2` accepts PS 5.1 `DELETE` requests with JSON bodies (`Expect: 100-continue`).
  2. `F-08`: Confirm Level.io osquery stdout format for `wake-on-lan.json` Workflow 1.
  3. `F-10`: Confirm tenant Read-Only API key RBAC behavior for `include_recovery_keys=true`.
- **Minor mock-server schema note**: `mock_level_api.py` implements core shapes and all `21` paths / `36` operations; optional/secondary response fields on `alert`, `update`, `automation`, `automation_run`, `tag`, and `device._includes` remain lightweight fixtures sufficient for `LevelRmm` integration tests.
- **Inherent pure-PowerShell caveat**: `Invoke-TempCleanup.ps1` retains a negligible path-based TOCTOU window between `$file.Refresh()` and `Remove-Item` in `C:\Windows\Temp` (avoidable only via native Win32 handle-relative unlink APIs).
- **Non-English OS caveat**: `w32tm` status parsing (`Get-TimeSyncStatus.ps1`) and `powercfg /a` headers (`Set-AlwaysOnPowerPolicy.ps1`) expect English Windows output.
