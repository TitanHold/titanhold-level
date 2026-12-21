<#
.SYNOPSIS
    Checks the System Event Log for recent NTFS, disk, StorAHCI, and volmgr errors.
.PARAMETER HoursBack
    Lookback window in hours (1..720, default: 24).
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $false)]
    [ValidateRange(1, 720)]
    [int]$HoursBack = 24
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

try {
    $startTime = (Get-Date).AddHours(-$HoursBack)
    $providers = @('disk', 'Ntfs', 'Microsoft-Windows-Ntfs', 'storahci', 'stornvme', 'volmgr', 'partmgr')
    $errorFilter = @{
        LogName      = 'System'
        Level        = @(1, 2)
        ProviderName = $providers
        StartTime    = $startTime
    }
    $warningFilter = @{
        LogName      = 'System'
        Level        = @(3)
        ProviderName = $providers
        StartTime    = $startTime
    }

    $errorEvents = @()
    try {
        $errorEvents = @(Get-WinEvent -FilterHashtable $errorFilter -MaxEvents 100 -ErrorAction Stop)
    }
    catch {
        if ($_.FullyQualifiedErrorId -notmatch 'NoMatchingEventsFound') {
            throw
        }
    }

    $warningEvents = @()
    try {
        $warningEvents = @(Get-WinEvent -FilterHashtable $warningFilter -MaxEvents 100 -ErrorAction Stop)
    }
    catch {
        if ($_.FullyQualifiedErrorId -notmatch 'NoMatchingEventsFound') {
            throw
        }
    }

    $combined = @($errorEvents) + @($warningEvents)
    $sample = New-Object System.Collections.Generic.List[object]
    foreach ($ev in ($combined | Select-Object -First 10)) {
        $msg = ([string]$ev.Message -replace '\s+', ' ').Trim()
        if ($msg.Length -gt 240) {
            $msg = $msg.Substring(0, 240) + '...'
        }
        $sample.Add([ordered]@{
                time_utc = $ev.TimeCreated.ToUniversalTime().ToString('o')
                id       = $ev.Id
                level    = $ev.LevelDisplayName
                provider = $ev.ProviderName
                message  = $msg
            })
    }

    $report = [ordered]@{
        timestamp     = (Get-Date).ToUniversalTime().ToString('o')
        hostname      = $env:COMPUTERNAME
        hours_back    = $HoursBack
        total_found   = $errorEvents.Count + $warningEvents.Count
        error_count   = $errorEvents.Count
        warning_count = $warningEvents.Count
        sample        = $sample.ToArray()
    }

    $report | ConvertTo-Json -Depth 5 -Compress
    if ($errorEvents.Count -gt 0) {
        exit 1
    }
    exit 0
}
catch {
    Write-Error "Disk error event check failed: $($_.Exception.Message)"
    exit 1
}
