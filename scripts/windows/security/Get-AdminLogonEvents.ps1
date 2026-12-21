<#
.SYNOPSIS
    Summarizes recent Windows Security Event Log failed logons (4625) or privileged logons (4672).
.DESCRIPTION
    Requires elevation / LOCAL SYSTEM to read the Security Event Log.
.PARAMETER EventType
    FailedLogon (4625) or PrivilegedLogon (4672).
.PARAMETER HoursBack
    Lookback window in hours (1..168, default: 24).
.PARAMETER Threshold
    Alert (exit 1) when matched event count reaches or exceeds this number (default: 5).
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $false)]
    [ValidateSet('FailedLogon', 'PrivilegedLogon')]
    [string]$EventType = 'FailedLogon',

    [Parameter(Mandatory = $false)]
    [ValidateRange(1, 168)]
    [int]$HoursBack = 24,

    [Parameter(Mandatory = $false)]
    [ValidateRange(1, 10000)]
    [int]$Threshold = 5
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

try {
    $eventId = if ($EventType -eq 'FailedLogon') { 4625 } else { 4672 }
    $maxEvents = if ($EventType -eq 'FailedLogon') {
        [math]::Max($Threshold, 200)
    }
    else {
        [math]::Min([math]::Max($Threshold * 10, 2000), 50000)
    }

    $events = @()
    try {
        $events = @(Get-WinEvent -FilterHashtable @{
                LogName   = 'Security'
                Id        = $eventId
                StartTime = (Get-Date).AddHours(-$HoursBack)
            } -MaxEvents $maxEvents -ErrorAction Stop)
    }
    catch {
        if ($_.FullyQualifiedErrorId -notmatch 'NoMatchingEventsFound') {
            throw
        }
    }

    $filteredEvents = New-Object System.Collections.Generic.List[object]
    $filteredSystemCount = 0
    foreach ($ev in $events) {
        if ($EventType -eq 'PrivilegedLogon') {
            $sid = ''
            $subjectUser = ''
            if ($null -ne $ev.Properties) {
                if ($ev.Properties.Count -gt 0) {
                    $sid = [string]$ev.Properties[0].Value
                }
                if ($ev.Properties.Count -gt 1) {
                    $subjectUser = [string]$ev.Properties[1].Value
                }
            }
            if ($sid -match '^S-1-5-(18|19|20)$|^S-1-5-(80|82|83|90|96)-' -or $subjectUser -match '\$$') {
                $filteredSystemCount++
                continue
            }
        }
        $filteredEvents.Add($ev)
    }

    $samples = New-Object System.Collections.Generic.List[object]
    foreach ($ev in ($filteredEvents.ToArray() | Select-Object -First 10)) {
        $account = ''
        if ($null -ne $ev.Properties) {
            if ($ev.Properties.Count -gt 5 -and $EventType -eq 'FailedLogon') {
                $account = [string]$ev.Properties[5].Value
            }
            elseif ($ev.Properties.Count -gt 1 -and $EventType -eq 'PrivilegedLogon') {
                $account = [string]$ev.Properties[1].Value
            }
        }
        $samples.Add([ordered]@{
                time_utc = $ev.TimeCreated.ToUniversalTime().ToString('o')
                event_id = $ev.Id
                account  = $account
            })
    }

    $matchCount = $filteredEvents.Count
    $breached = ($matchCount -ge $Threshold)
    [ordered]@{
        timestamp             = (Get-Date).ToUniversalTime().ToString('o')
        hostname              = $env:COMPUTERNAME
        event_type            = $EventType
        event_id              = $eventId
        hours_back            = $HoursBack
        threshold             = $Threshold
        match_count           = $matchCount
        filtered_system_count = $filteredSystemCount
        breached              = $breached
        sample                = $samples.ToArray()
    } | ConvertTo-Json -Depth 5 -Compress

    if ($breached) {
        exit 1
    }
    exit 0
}
catch {
    Write-Error "Security logon event check failed: $($_.Exception.Message)"
    exit 1
}
