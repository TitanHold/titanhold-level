<#
.SYNOPSIS
    Collects a compact Windows hardware, OS, disk, uptime, IP, and pending-reboot summary.
.DESCRIPTION
    Read-only inventory script compatible with Windows PowerShell 5.1 and PowerShell 7+.
    Uses CIM cmdlets (Get-CimInstance) rather than legacy WMI cmdlets.
#>
[CmdletBinding()]
param()

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

function Test-PendingReboot {
    $reasons = New-Object System.Collections.Generic.List[string]

    if (Test-Path -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending') {
        $reasons.Add('CBS')
    }
    if (Test-Path -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired') {
        $reasons.Add('WindowsUpdate')
    }
    $sessionMgr = Get-ItemProperty -Path 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager' -Name 'PendingFileRenameOperations' -ErrorAction SilentlyContinue
    if ($null -ne $sessionMgr -and $null -ne $sessionMgr.PendingFileRenameOperations -and @($sessionMgr.PendingFileRenameOperations).Count -gt 0) {
        $reasons.Add('PendingFileRename')
    }

    return $reasons.ToArray()
}

try {
    $os = Get-CimInstance -ClassName Win32_OperatingSystem
    $cs = Get-CimInstance -ClassName Win32_ComputerSystem
    $bios = Get-CimInstance -ClassName Win32_BIOS
    $disks = @(Get-CimInstance -ClassName Win32_LogicalDisk -Filter 'DriveType = 3' | ForEach-Object {
            $sizeGb = if ($_.Size -gt 0) { [math]::Round($_.Size / 1GB, 2) } else { 0 }
            $freeGb = if ($_.FreeSpace -gt 0) { [math]::Round($_.FreeSpace / 1GB, 2) } else { 0 }
            $freePct = if ($_.Size -gt 0) { [math]::Round(($_.FreeSpace / $_.Size) * 100, 1) } else { 0 }
            [ordered]@{
                device_id = $_.DeviceID
                size_gb   = $sizeGb
                free_gb   = $freeGb
                free_pct  = $freePct
            }
        })

    $ipv4 = @(Get-NetIPAddress -AddressFamily IPv4 -ErrorAction SilentlyContinue |
        Where-Object { $_.IPAddress -notlike '127.*' -and $_.IPAddress -notlike '169.254.*' } |
        Select-Object -ExpandProperty IPAddress)

    $lastBoot = $os.LastBootUpTime.ToUniversalTime()
    $uptimeHours = [math]::Round(((Get-Date).ToUniversalTime() - $lastBoot).TotalHours, 2)
    $rebootReasons = @(Test-PendingReboot)

    $summary = [ordered]@{
        timestamp              = (Get-Date).ToUniversalTime().ToString('o')
        hostname               = $cs.Name
        domain                 = $cs.Domain
        manufacturer           = $cs.Manufacturer
        model                  = $cs.Model
        serial_number          = $bios.SerialNumber
        os_caption             = $os.Caption
        os_version             = $os.Version
        os_build               = $os.BuildNumber
        memory_gb              = [math]::Round($cs.TotalPhysicalMemory / 1GB, 2)
        last_boot_utc          = $lastBoot.ToString('o')
        uptime_hours           = $uptimeHours
        ipv4_addresses         = $ipv4
        fixed_disks            = $disks
        pending_reboot         = ($rebootReasons.Count -gt 0)
        pending_reboot_reasons = $rebootReasons
    }

    $summary | ConvertTo-Json -Depth 5 -Compress
    exit 0
}
catch {
    Write-Error "Device summary collection failed: $($_.Exception.Message)"
    exit 1
}
