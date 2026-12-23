<#
.SYNOPSIS
    Reports physical disk health and SMART/reliability counters via Storage cmdlets.
.DESCRIPTION
    Read-only diagnostic script compatible with Windows PowerShell 5.1 and PowerShell 7+.
    Requires elevation for full StorageReliabilityCounter metrics (degrades gracefully otherwise).
#>
[CmdletBinding()]
param()

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

try {
    $disks = @(Get-PhysicalDisk -ErrorAction Stop)
    $rows = New-Object System.Collections.Generic.List[object]
    $hasUnhealthy = $false

    foreach ($d in $disks) {
        $health = [string]$d.HealthStatus
        if ($health -ne 'Healthy') {
            $hasUnhealthy = $true
        }

        $tempC = $null
        $wear = $null
        $readErrors = $null
        $writeErrors = $null
        $powerOnHours = $null

        try {
            $rel = Get-StorageReliabilityCounter -PhysicalDisk $d -ErrorAction Stop
            $tempC = $rel.Temperature
            $wear = $rel.Wear
            $readErrors = $rel.ReadErrorsTotal
            $writeErrors = $rel.WriteErrorsTotal
            $powerOnHours = $rel.PowerOnHours
        }
        catch {
            $null = $_
        }

        $rows.Add([ordered]@{
                friendly_name  = $d.FriendlyName
                media_type     = [string]$d.MediaType
                bus_type       = [string]$d.BusType
                size_gb        = [math]::Round($d.Size / 1GB, 2)
                health_status  = $health
                operational    = (@($d.OperationalStatus) -join ',')
                temperature_c  = $tempC
                wear_pct       = $wear
                read_errors    = $readErrors
                write_errors   = $writeErrors
                power_on_hours = $powerOnHours
            })
    }

    $diskCount = $rows.Count
    $status = if ($diskCount -eq 0) {
        'unknown'
    }
    elseif ($hasUnhealthy) {
        'unhealthy'
    }
    else {
        'healthy'
    }
    $isHealthy = ($diskCount -gt 0) -and (-not $hasUnhealthy)

    $result = [ordered]@{
        timestamp  = (Get-Date).ToUniversalTime().ToString('o')
        hostname   = $env:COMPUTERNAME
        status     = $status
        disk_count = $diskCount
        healthy    = $isHealthy
        disks      = $rows.ToArray()
    }

    $result | ConvertTo-Json -Depth 5 -Compress
    if (-not $isHealthy) {
        exit 1
    }
    exit 0
}
catch {
    Write-Error "SMART disk health check failed: $($_.Exception.Message)"
    exit 1
}
