# Independent Verification of 2026-12-21 Adversarial Audit

- **Verified Report**: [REPORT.md](./REPORT.md) (companion run output: [verification-output.md](./verification-output.md))
- **Evaluated Code Commit (`SHA-256`)**: `4528d76f89cad0b75572bc8d2c63811770c4903841650f3ff3995a52563cbf1b`
- **Local Audit Commit (`SHA-256`)**: `9643485` (local `main` is ahead of `origin/main` `4528d76`; not yet pushed)
- **Verification Environment**: Windows 11 Pro, Windows PowerShell `5.1.26100.10248`, WinGet `v1.30.320.0` (`pwsh` 7+ not installed locally)
- **Mode**: Strictly read-only against production code (temporary junction repros run and deleted inside scratch storage)

---

## Summary Verdict

Carbon's adversarial audit is **high-quality and well-grounded**: **28 of 32 findings represent genuine defects** confirmed by direct code inspection, OpenAPI v2 JSON comparison, or live Windows PowerShell 5.1 reproduction.

Live testing **refuted the report's sole `Critical` finding (`F-01`)** on Windows PowerShell `5.1.26100.10248`, **refuted one sub-claim in `F-14`**, and flagged two minor staleness/wording discrepancies (`F-23`, `F-25`).

> **Adjusted Pilot Rollout Verdict**: Still **No-Go for unattended mutating automations / production alerting** until real `P0` fixes (`F-02`–`F-09`, `F-15`) land — adjusted peak severity is **High** rather than a confirmed `Critical` junction-traversal EoP on PS 5.1.

---

## Refuted, Partially Inaccurate, or Stale Claims (4)

| ID | Original Claim | Independent Result | Evidence |
| :--- | :--- | :--- | :--- |
| `F-01` (+ junction half of `F-18`) | `Get-ChildItem -Recurse -Force -File` traverses user-created NTFS directory junctions under `C:\Windows\Temp` in PS 5.1 (`Critical` EoP). | **Refuted on Windows PowerShell `5.1.26100.10248`**. Downgrade to `Medium`/`Low` defense-in-depth (check root `$Path` reparse attribute + mitigate `Get-ChildItem` → `Remove-Item` TOCTOU). `F-18`'s **OneDrive KFM gap and raw filename logging remain confirmed**. | Created real `mklink /J` junctions (`Directory, ReparsePoint`) at both depth 1 (`root\junc`) and depth 2 (`root\sub\junc`). Both `Get-ChildItem -LiteralPath root -Recurse -Force -File` and `-Path root -Recurse -Force -File` returned **0 files inside the junction target** (only `root\sub\real.txt`). Only passing `root\sub\junc` directly as `-LiteralPath` descended into it. (`pwsh` not installed locally to test PS 7.) |
| `F-14` (`--help` sub-claim) | `Test-WingetPackage.ps1 -PackageId '--help'` falsely returns `installed: true` (`exit 0`). | **Refuted on WinGet `v1.30.320.0`**. The other 3 sub-claims in `F-14` **remain confirmed**. | Live invocation returned `winget_exit_code: -1978335212`, `installed: false`, **`exit 1`**. Meanwhile, `Notepad++.Notepad++` failed live with `Invalid PackageId format`, leading `-` is still permitted by the regex, and `0x8A15002B` / table truncation / `$env:ProgramFiles` x86 redirection issues remain valid. |
| `F-25` (`v7` / SHA-256 note) | Marks `actions/*@v7.*` tag existence and GitHub runner SHA-256 checkout as `Needs live verification`. | **Stale / already verified live**. Remaining CI/test hardening recommendations stand. | GitHub Actions run `50899276926` checked out SHA-256 commit `4528d76f89cad0b75572bc8d2c63811770c4903841650f3ff3995a52563cbf1b` using `actions/checkout@v7.0.1` and `actions/setup-python@v7.1.0` (`3/3` green). |
| `F-23` (`AGENTS.md` wording) | States `AGENTS.md` omits `tools/build_catalog.py`. | **Minor nuance**. Core issue (`SKILL.md` + inaccurate docs) is confirmed. | [AGENTS.md](../../AGENTS.md) references `build_catalog.py` in Repository Layout (`line 15`), though omits it from Section 5 (*Validation Before Finishing*). All 3 `SKILL.md` files omit `build_catalog.py` completely; `CONTRIBUTING.md:32` and `docs/curating-knowledge.md:23` inaccurately attribute catalog-freshness checking to `validate_repo.py`. |

---

## Live-Reproduced Findings (Windows PowerShell `5.1.26100.10248`)

| ID | Verification Evidence |
| :--- | :--- |
| `F-04` | Confirmed `$null -eq $false` evaluates to `False` (missing `UserAuthentication` passes as compliant); `Get-NetFirewallRule -Group '@FirewallAPI.dll,-28752'` returned `3` rules live (confirming the locale-independent fix); GPO `Policies\Microsoft\Windows NT\Terminal Services` lookup is absent in [Get-RdpExposureStatus.ps1](../../scripts/windows/security/Get-RdpExposureStatus.ps1). |
| `F-05` | Live `Get-Service wuauserv` confirmed `Status = Stopped`, `StartType = Manual`; [windows-baseline-health.json](../../blueprints/monitors/windows-baseline-health.json) monitors `wuauserv` as running; [windows-admin-and-auth-security.json](../../blueprints/monitors/windows-admin-and-auth-security.json) runs `Enable-MicrosoftDefender` with `DryRun: true` and `privileged_logon_audit` with `Threshold: 1` (without `alert_on_exit_code_nonzero`). |
| `F-07` | Live `Get-Acl 'C:\ProgramData'` confirmed `BUILTIN\Users` holds **`Write` (`ContainerInherit`)**; [LevelScriptHelpers.ps1](../../tools/LevelScriptHelpers.ps1#L150-L158) disposes `$stream` before invoking `& $ScriptBlock`. |
| `F-12` | Live `powercfg /qh` output order confirmed (`Minimum`, `Maximum`, `increment`, then `Current AC`, then `Current DC` hex index lines); [Set-AlwaysOnPowerPolicy.ps1](../../scripts/windows/maintenance/Set-AlwaysOnPowerPolicy.ps1#L88-L93) matches English labels only. |
| `F-17` | `'Macrium Rescue Media Builder' -match 'LogMeIn|GoToAssist|Rescue'` returned **`True`**. |
| `F-19` | `@() \| ConvertTo-Json` evaluates to `$null` (`True`), and single-element `@(@{id='1'}) \| ConvertTo-Json` unwraps to `{"id":"1"}`. |
| `F-20` | `Test-LevelWebhookSignature -RawBodyBytes ([byte[]]@())` threw missing `[AllowEmptyCollection()]`; `UriBuilder` resolved `https://api.level.io/v2/../v1/other` to `https://api.level.io/v1/other`. |
| `F-24` | `New-LevelScript.ps1 -Name 'Get-RDPStatus' -DryRun` emitted `"id":"get-rdpstatus"`. |
| `F-28` | `Get-Process -Id $PID \| Wait-Process -Name 'powershell' -Timeout 1` threw `InputObjectNotBound`, matching [agent-lifecycle.md](../../knowledge/agent-lifecycle.md#L49). |

---

## Confirmed via Direct Source / OpenAPI v2 JSON Inspection

- **`F-02` (High)**: [Clear-StaleUserProfile.ps1](../../scripts/windows/maintenance/Clear-StaleUserProfile.ps1#L33) and [Disable-LocalUserAccount.ps1](../../scripts/windows/security/Disable-LocalUserAccount.ps1#L37) guard built-in accounts by English name only (missing SID/RID `-500`/`-501`/`-503`/`-504` checks); `Clear-StaleUserProfile` lacks a `Year <= 1601` guard and its docstring states *"Defaults to safe preview"* while `[switch]$DryRun` defaults to `$false`.
- **`F-03` (High)**: [Disable-LocalUserAccount.ps1](../../scripts/windows/security/Disable-LocalUserAccount.ps1#L72) silently swallows `Get-LocalGroupMember` failures (orphaned AD/Entra SID risk).
- **`F-06` (High)**: [Repair-WindowsService.ps1](../../scripts/windows/remediation/Repair-WindowsService.ps1#L87-L92) executes `Restart-Service -Force` on already-`Running` services and lacks a `Level` self-kill guard.
- **`F-08` (High)**: Verified missing `parameters` blocks on `service-auto-remediation.json` and `wake-on-lan.json`, plus direct `'{{cf_wake_on_lan_subnet}}'` SQL interpolation.
- **`F-09` (High) & `F-10` (Medium) & `F-28` (`updates.status`)**: Confirmed verbatim in [level-v2-rest-api.json](../../api/schema/level-v2-rest-api.json):
  - `POST /v2/automations/webhooks/{token}`: `security: [{}, {'api_key': []}]`, optional `device_ids`, `additionalProperties: string`.
  - `PATCH` / `DELETE /v2/custom-field-values`: `assigned_to_id` is nullable/optional (org-global values blocked by `Mandatory = $true`).
  - `PATCH /v2/devices/{id}` (`group_id`) and `PATCH /v2/groups/{id}` (`parent_id`): accept `null`.
  - `GET /v2/devices`: `include_recovery_keys` returns `recovery_key` (must be flagged in [api/mcp/README.md](../../api/mcp/README.md)).
  - `GET /v2/updates`: `status` enum explicitly specifies `["available", "installed"]`.
- **`F-11`, `F-13`, `F-15`, `F-16`, `F-21`, `F-22`, `F-26`, `F-27`, `F-29`, `F-30`, `F-31`**: All confirmed by direct inspection of the cited lines (note `F-32` requires live `api.level.io/v2` verification as Carbon stated).

---

## Accounting & Git-State Notes

- [verification-output.md](./verification-output.md) reports `165` validated files and `62` AST-parsed PowerShell files because it ran after `audits/` (`6` files, including `2` `.ps1` harness scripts) was created alongside the `159` tracked files (`60` PowerShell files) at `4528d76`.
- Local `main` contains commit `9643485` archiving `audits/`, while `origin/main` remains at `4528d76` (not yet pushed).
