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

    $staticByName = @{}
    foreach ($s in $staticData) {
        $key = if ($null -ne $s.PSObject.Properties['InstanceName']) { [string]$s.InstanceName } else { '' }
        if (-not [string]::IsNullOrWhiteSpace($key)) {
            $staticByName[$key] = $s
        }
    }
    $fullByName = @{}
    foreach ($f in $fullCharge) {
        $key = if ($null -ne $f.PSObject.Properties['InstanceName']) { [string]$f.InstanceName } else { '' }
        if (-not [string]::IsNullOrWhiteSpace($key)) {
            $fullByName[$key] = $f
        }
    }
    $cycleByName = @{}
    foreach ($c in $cycles) {
        $key = if ($null -ne $c.PSObject.Properties['InstanceName']) { [string]$c.InstanceName } else { '' }
        if (-not [string]::IsNullOrWhiteSpace($key)) {
            $cycleByName[$key] = $c
        }
    }

    $allKeys = New-Object System.Collections.Generic.HashSet[string] ([StringComparer]::OrdinalIgnoreCase)
    foreach ($k in $staticByName.Keys) { $null = $allKeys.Add($k) }
    foreach ($k in $fullByName.Keys) { $null = $allKeys.Add($k) }
    foreach ($k in $cycleByName.Keys) { $null = $allKeys.Add($k) }

    $designMah = [int64]0
    $fullMah = [int64]0
    $cycleCount = $null
    $healthPct = $null

    if ($allKeys.Count -gt 0) {
        $bestValidHealth = $null
        $firstRecord = $null
        foreach ($k in $allKeys) {
            $d = if ($staticByName.ContainsKey($k)) { [int64]$staticByName[$k].DesignedCapacity } else { [int64]0 }
            $fc = if ($fullByName.ContainsKey($k)) { [int64]$fullByName[$k].FullChargedCapacity } else { [int64]0 }
            $cy = if ($cycleByName.ContainsKey($k)) { [int]$cycleByName[$k].CycleCount } else { $null }
            $hp = if ($d -gt 0 -and $fc -gt 0) { [math]::Round(($fc / $d) * 100, 1) } else { $null }
            $rec = [ordered]@{ design = $d; full = $fc; cycle = $cy; health = $hp }
            if ($null -eq $firstRecord) {
                $firstRecord = $rec
            }
            if ($null -ne $hp -and ($null -eq $bestValidHealth -or $hp -lt $bestValidHealth.health)) {
                $bestValidHealth = $rec
            }
        }
        $chosen = if ($null -ne $bestValidHealth) { $bestValidHealth } else { $firstRecord }
        if ($null -ne $chosen) {
            $designMah = $chosen.design
            $fullMah = $chosen.full
            $cycleCount = $chosen.cycle
            $healthPct = $chosen.health
        }
    }
    else {
        $designMah = if ($staticData.Count -gt 0) { [int64]$staticData[0].DesignedCapacity } else { [int64]0 }
        $fullMah = if ($fullCharge.Count -gt 0) { [int64]$fullCharge[0].FullChargedCapacity } else { [int64]0 }
        $cycleCount = if ($cycles.Count -gt 0) { [int]$cycles[0].CycleCount } else { $null }
        $healthPct = if ($designMah -gt 0 -and $fullMah -gt 0) { [math]::Round(($fullMah / $designMah) * 100, 1) } else { $null }
    }

    $degraded = ($null -ne $healthPct -and $healthPct -lt $MinHealthPercent)
    $status = if ($null -eq $healthPct) {
        'capacity_unavailable'
    }
    elseif ($degraded) {
        'degraded'
    }
    else {
        'healthy'
    }

    $chargePct = [int](($batteries | Measure-Object -Property EstimatedChargeRemaining -Minimum).Minimum)
    $report = [ordered]@{
        timestamp          = (Get-Date).ToUniversalTime().ToString('o')
        hostname           = $env:COMPUTERNAME
        battery_present    = $true
        battery_count      = $batteries.Count
        charge_percent     = $chargePct
        design_capacity    = $designMah
        full_charge_cap    = $fullMah
        health_percent     = $healthPct
        cycle_count        = $cycleCount
        min_health_percent = $MinHealthPercent
        degraded           = $degraded
        status             = $status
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
