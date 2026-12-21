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
    $filter = @{
        LogName      = 'System'
        Level        = @(1, 2, 3)
        ProviderName = $providers
        StartTime    = $startTime
    }

    $events = @()
    try {
        $events = @(Get-WinEvent -FilterHashtable $filter -MaxEvents 100 -ErrorAction Stop)
    }
    catch {
        if ($_.FullyQualifiedErrorId -notmatch 'NoMatchingEventsFound') {
            throw
        }
    }

    $errorCount = @($events | Where-Object { $_.Level -le 2 }).Count
    $sample = New-Object System.Collections.Generic.List[object]
    foreach ($ev in ($events | Select-Object -First 10)) {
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
        timestamp   = (Get-Date).ToUniversalTime().ToString('o')
        hostname    = $env:COMPUTERNAME
        hours_back  = $HoursBack
        total_found = $events.Count
        error_count = $errorCount
        sample      = $sample.ToArray()
    }

    $report | ConvertTo-Json -Depth 5 -Compress
    if ($errorCount -gt 0) {
        exit 1
    }
    exit 0
}
catch {
    Write-Error "Disk error event check failed: $($_.Exception.Message)"
    exit 1
}
