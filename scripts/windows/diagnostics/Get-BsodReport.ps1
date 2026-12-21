<#
.SYNOPSIS
    Reports recent Windows crash/BSOD indicators (Event ID 41, 1001, and Minidump files).
.PARAMETER DaysBack
    Lookback window in days (1..90, default: 14).
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $false)]
    [ValidateRange(1, 90)]
    [int]$DaysBack = 14
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

try {
    $cutoff = (Get-Date).AddDays(-$DaysBack)
    $crashEvents = @()
    try {
        $crashEvents = @(Get-WinEvent -FilterHashtable @{
                LogName      = 'System'
                ProviderName = @('Microsoft-Windows-Kernel-Power', 'Microsoft-Windows-WER-SystemErrorReporting')
                Id           = @(41, 1001)
                StartTime    = $cutoff
            } -MaxEvents 50 -ErrorAction Stop | Where-Object {
                ($_.Id -eq 41 -and $_.ProviderName -eq 'Microsoft-Windows-Kernel-Power') -or
                ($_.Id -eq 1001 -and $_.ProviderName -eq 'Microsoft-Windows-WER-SystemErrorReporting')
            })
    }
    catch {
        if ($_.FullyQualifiedErrorId -notmatch 'NoMatchingEventsFound') {
            throw
        }
    }

    $dumpDir = Join-Path -Path $env:WINDIR -ChildPath 'Minidump'
    $dumps = @()
    if (Test-Path -LiteralPath $dumpDir -PathType Container) {
        $dumps = @(Get-ChildItem -LiteralPath $dumpDir -Filter '*.dmp' -File -ErrorAction SilentlyContinue |
            Where-Object { $_.LastWriteTime -ge $cutoff })
    }

    $eventSummary = New-Object System.Collections.Generic.List[object]
    foreach ($ev in ($crashEvents | Select-Object -First 10)) {
        $msg = ([string]$ev.Message -replace '\s+', ' ').Trim()
        if ($msg.Length -gt 200) { $msg = $msg.Substring(0, 200) + '...' }
        $eventSummary.Add([ordered]@{
                time_utc = $ev.TimeCreated.ToUniversalTime().ToString('o')
                id       = $ev.Id
                provider = $ev.ProviderName
                message  = $msg
            })
    }

    $dumpSummary = New-Object System.Collections.Generic.List[object]
    foreach ($dmp in ($dumps | Select-Object -First 10)) {
        $dumpSummary.Add([ordered]@{
                name     = $dmp.Name
                time_utc = $dmp.LastWriteTimeUtc.ToString('o')
                size_kb  = [math]::Round($dmp.Length / 1KB, 1)
            })
    }

    $hasCrashes = ($crashEvents.Count -gt 0 -or $dumps.Count -gt 0)
    $report = [ordered]@{
        timestamp       = (Get-Date).ToUniversalTime().ToString('o')
        hostname        = $env:COMPUTERNAME
        days_back       = $DaysBack
        crash_events    = $crashEvents.Count
        minidump_count  = $dumps.Count
        events          = $eventSummary.ToArray()
        minidumps       = $dumpSummary.ToArray()
    }

    $report | ConvertTo-Json -Depth 5 -Compress
    if ($hasCrashes) {
        exit 1
    }
    exit 0
}
catch {
    Write-Error "BSOD report failed: $($_.Exception.Message)"
    exit 1
}
