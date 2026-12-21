<#
.SYNOPSIS
    Reports laptop battery charge, cycle count, and wear percentage (if a battery is present).
.DESCRIPTION
    Exits 0 with battery_present=false on desktops/VMs so it is safe across mixed fleets.
.PARAMETER MinHealthPercent
    Minimum acceptable FullCharge/Design capacity percentage (10..100, default: 60).
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $false)]
    [ValidateRange(10, 100)]
    [int]$MinHealthPercent = 60
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

try {
    $batteries = @(Get-CimInstance -ClassName 'Win32_Battery' -ErrorAction SilentlyContinue)
    if ($batteries.Count -eq 0) {
        $none = [ordered]@{
            timestamp       = (Get-Date).ToUniversalTime().ToString('o')
            hostname        = $env:COMPUTERNAME
            battery_present = $false
            status          = 'no_battery'
        }
        $none | ConvertTo-Json -Depth 4 -Compress
        exit 0
    }

    $staticData = @(Get-CimInstance -Namespace 'root\WMI' -ClassName 'BatteryStaticData' -ErrorAction SilentlyContinue)
    $fullCharge = @(Get-CimInstance -Namespace 'root\WMI' -ClassName 'BatteryFullChargedCapacity' -ErrorAction SilentlyContinue)
    $cycles = @(Get-CimInstance -Namespace 'root\WMI' -ClassName 'BatteryCycleCount' -ErrorAction SilentlyContinue)

    $designMah = if ($staticData.Count -gt 0) { [int64]$staticData[0].DesignedCapacity } else { 0 }
    $fullMah = if ($fullCharge.Count -gt 0) { [int64]$fullCharge[0].FullChargedCapacity } else { 0 }
    $cycleCount = if ($cycles.Count -gt 0) { [int]$cycles[0].CycleCount } else { $null }
    $healthPct = if ($designMah -gt 0 -and $fullMah -gt 0) { [math]::Round(($fullMah / $designMah) * 100, 1) } else { $null }
    $degraded = ($null -ne $healthPct -and $healthPct -lt $MinHealthPercent)

    $report = [ordered]@{
        timestamp          = (Get-Date).ToUniversalTime().ToString('o')
        hostname           = $env:COMPUTERNAME
        battery_present    = $true
        charge_percent     = $batteries[0].EstimatedChargeRemaining
        design_capacity    = $designMah
        full_charge_cap    = $fullMah
        health_percent     = $healthPct
        cycle_count        = $cycleCount
        min_health_percent = $MinHealthPercent
        degraded           = $degraded
    }

    $report | ConvertTo-Json -Depth 4 -Compress
    if ($degraded) {
        exit 1
    }
    exit 0
}
catch {
    Write-Error "Battery health check failed: $($_.Exception.Message)"
    exit 1
}
