# Patching, Third-Party Updates & Feature Upgrades

Last verified: **2026-12-21**.

## Patching Layers in Level.io

1. **OS Updates (Native)**: Managed through Level.io patch/update automations and queried programmatically via `GET /v2/updates` and `GET /v2/updates/{id}` (`Get-LevelUpdate` in `api/LevelRmm/`).
   - Filter params in OpenAPI v2: `device_id`, `status`, `category`.
   - OpenAPI v2 verified `status` enum: `["available", "installed"]`.
   - Exact enum strings for `category`: **Verify in tenant** via `Get-LevelUpdate -Limit 10`.
2. **Third-Party Windows Apps (WinGet)**:
   - See [Test-WingetPackage.ps1](../scripts/windows/software/Test-WingetPackage.ps1), [Install-WingetPackage.ps1](../scripts/windows/software/Install-WingetPackage.ps1), and [Invoke-WingetUpgradeAll.ps1](../scripts/windows/software/Invoke-WingetUpgradeAll.ps1).
   - All three resolve `winget.exe` dynamically under `C:\Program Files\WindowsApps\Microsoft.DesktopAppInstaller_*_8wekyb3d8bbwe\` so they work under `LOCAL SYSTEM`.
3. **Windows 11 Feature Upgrades (24H2 / 25H2 / 26H2)**:
   - Run [Test-Win11Readiness.ps1](../scripts/windows/diagnostics/Test-Win11Readiness.ps1) first to confirm 64-bit, RAM, disk, UEFI, and TPM 2.0 (also cross-check Microsoft's supported CPU list).
   - Take a restore point with [New-SystemRestorePoint.ps1](../scripts/windows/maintenance/New-SystemRestorePoint.ps1) before major changes.
4. **Update Cache & Component Store Remediation**:
   - [Reset-WindowsUpdate.ps1](../scripts/windows/remediation/Reset-WindowsUpdate.ps1) — rotates `SoftwareDistribution` and `catroot2` safely.
   - [Repair-WindowsComponentStore.ps1](../scripts/windows/remediation/Repair-WindowsComponentStore.ps1) — `DISM` + `SFC` (`CheckOnly` or `Repair`).

## Reboot Orchestration Best Practices

- Never force unannounced mid-day reboots on user workstations.
- Detect pending reboots with [Get-DeviceSummary.ps1](../scripts/windows/inventory/Get-DeviceSummary.ps1) or [Get-PendingWindowsUpdates.ps1](../scripts/windows/inventory/Get-PendingWindowsUpdates.ps1).
- Warn users gently with [Invoke-UserRebootPrompt.ps1](../scripts/windows/maintenance/Invoke-UserRebootPrompt.ps1) or schedule an off-hours graceful reboot with [Set-ScheduledReboot.ps1](../scripts/windows/maintenance/Set-ScheduledReboot.ps1) (supports `-Cancel`).
- Use maintenance-window custom fields (e.g., `maintenance_mode` in [standard-schema.json](../blueprints/custom-fields/standard-schema.json)) to suppress disruptive runs on sensitive servers.

## Primary Sources

- [Level.io Docs](https://level.io/docs)
- [Level.io API Reference (`updates`)](https://levelapi.readme.io/reference/)
