<#
.SYNOPSIS
    Queries a Windows Event Log for recent Critical/Error events with validated inputs.
.PARAMETER LogName
    Allowed Windows Event Log name (System, Application, Security, Setup).
.PARAMETER EventId
    Optional Event ID filter (0 means any Event ID).
.PARAMETER HoursBack
    Lookback window in hours (1..720, default: 24).
.PARAMETER MaxEvents
    Maximum events to inspect (1..100, default: 25).
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $false)]
    [ValidateSet('System', 'Application', 'Security', 'Setup')]
    [string]$LogName = 'System',

    [Parameter(Mandatory = $false)]
    [ValidateRange(0, 65535)]
    [int]$EventId = 0,

    [Parameter(Mandatory = $false)]
    [ValidateRange(1, 720)]
    [int]$HoursBack = 24,

    [Parameter(Mandatory = $false)]
    [ValidateRange(1, 100)]
    [int]$MaxEvents = 25
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

try {
    $filter = @{
        LogName   = $LogName
        StartTime = (Get-Date).AddHours(-$HoursBack)
    }
    if ($EventId -gt 0) {
        $filter['Id'] = $EventId
    }
    else {
        $filter['Level'] = @(1, 2)
    }

    $events = @()
    try {
        $events = @(Get-WinEvent -FilterHashtable $filter -MaxEvents $MaxEvents -ErrorAction Stop)
    }
    catch {
        if ($_.FullyQualifiedErrorId -notmatch 'NoMatchingEventsFound') {
            throw
        }
    }

    $items = New-Object System.Collections.Generic.List[object]
    foreach ($ev in $events) {
        $msg = ([string]$ev.Message -replace '\s+', ' ').Trim()
        if ($msg.Length -gt 240) {
            $msg = $msg.Substring(0, 240) + '...'
        }
        $items.Add([ordered]@{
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
        log_name    = $LogName
        event_id    = $EventId
        hours_back  = $HoursBack
        match_count = $items.Count
        events      = $items.ToArray()
    }

    $report | ConvertTo-Json -Depth 5 -Compress
    if ($items.Count -gt 0) {
        exit 1
    }
    exit 0
}
catch {
    Write-Error "Event log query failed: $($_.Exception.Message)"
    exit 1
}
