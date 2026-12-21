# Repository Security & Architecture Audits

This directory archives point-in-time read-only adversarial security audits, architecture reviews, parity matrices, and reproducible verification harnesses for `levelioscripts`.

## Audit Archive

| Date | Commit (`SHA-256`) | Scope & Coverage | Verdict / Score | Folder |
| :--- | :--- | :--- | :--- | :--- |
| `2026-12-21` | `4528d76f89cad0b7...` | Full-repo adversarial audit (`159 / 159` tracked files: 46 scripts/metadata pairs, 35 `LevelRmm` functions vs 36 OpenAPI v2 operations, 16 blueprints, 13 knowledge docs, 3 skills, validators, CI, and 7-commit history) | Conditional No-Go for unattended mutating runs until `P0` fixes (`74 / 100`) | [2026-12-21-adversarial-audit/](./2026-12-21-adversarial-audit/REPORT.md) |
| `2026-12-21` | `830dfda79cbdad58...` (+ post-review fixes) | Fresh clean-room post-remediation audit across core repo (`45` scripts, `16` blueprints, tooling, docs) and API/mock/CI surface (`LevelRmm v0.3.1`, `mock_level_api.py`, `Test-LevelApiOffline.ps1`, `ci.yml`) | **GO for controlled pilot rollout** (`92 / 100`; pending 3 live-tenant checks) | [2026-12-21-post-remediation-audit/](./2026-12-21-post-remediation-audit/REPORT.md) |

## Contents of `2026-12-21-adversarial-audit/`

- [REPORT.md](./2026-12-21-adversarial-audit/REPORT.md) — Complete adversarial audit report (32 findings `F-01`..`F-32`, 4 full parity matrices, verified-clean inventory, and `P0`/`P1`/`P2` remediation roadmap).
- [verification-output.md](./2026-12-21-adversarial-audit/verification-output.md) — Sanitized execution output from baseline validators and the three read-only audit verification scripts at commit `4528d76f89cad0b75572bc8d2c63811770c4903841650f3ff3995a52563cbf1b`.
- [independent-verification.md](./2026-12-21-adversarial-audit/independent-verification.md) — Independent read-only verification of `F-01`..`F-32` on Windows PowerShell `5.1.26100.10248` (disproves `F-01` PS 5.1 junction traversal and `F-14` `--help` false-positive; confirms remaining 28 real defects).
- [remediation-summary.md](./2026-12-21-adversarial-audit/remediation-summary.md) — Complete remediation record mapping `F-01`..`F-32` to commits, CI run `50910869608`, offline mock API verification, and remaining live-tenant checks.
- [artifacts/run_full_audit.py](./2026-12-21-adversarial-audit/artifacts/run_full_audit.py) — Read-only Python audit script (Git history secret/PII/SHA-1 scan, UTF-8/LF hygiene check, OpenAPI v2 operation dump, strict JSON Schema cross-check).
- [artifacts/Invoke-EdgeCaseAudit.ps1](./2026-12-21-adversarial-audit/artifacts/Invoke-EdgeCaseAudit.ps1) — Read-only PowerShell AST parity (`param()` / `exit` vs `.meta.json` and blueprints) and PowerShell 5.1/7 edge-case reproduction runner.
- [artifacts/Test-Ps51HttpAndStrictMode.ps1](./2026-12-21-adversarial-audit/artifacts/Test-Ps51HttpAndStrictMode.ps1) — Read-only loopback TCP verification of PowerShell 5.1 `DELETE` requests with JSON bodies plus strict-mode `.PSObject.Properties.Count` scan.

## Re-Running the Read-Only Audit Harness

```powershell
uv run --offline python audits\2026-12-21-adversarial-audit\artifacts\run_full_audit.py
powershell.exe -NoProfile -ExecutionPolicy Bypass -File audits\2026-12-21-adversarial-audit\artifacts\Invoke-EdgeCaseAudit.ps1
powershell.exe -NoProfile -ExecutionPolicy Bypass -File audits\2026-12-21-adversarial-audit\artifacts\Test-Ps51HttpAndStrictMode.ps1
```
