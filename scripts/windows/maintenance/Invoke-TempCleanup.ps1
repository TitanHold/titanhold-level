<#
.SYNOPSIS
    Removes aged temporary files from Windows Temp and optional Windows Update download cache.
.DESCRIPTION
    Safe cleanup script compatible with Windows PowerShell 5.1 and PowerShell 7+.
    Skips reparse points and locked files cleanly. Supports -DryRun for previewing impact.
.PARAMETER MaxAgeDays
    Only delete files whose LastWriteTime is older than this many days (default: 7).
.PARAMETER IncludeSoftwareDistribution
    Also clear C:\Windows\SoftwareDistribution\Download (stops/restarts wuauserv briefly).
.PARAMETER DryRun
    Calculate reclaimable files and bytes without deleting anything.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $false)]
    [ValidateRange(0, 365)]
    [int]$MaxAgeDays = 7,

    [Parameter(Mandatory = $false)]
    [switch]$IncludeSoftwareDistribution,

    [Parameter(Mandatory = $false)]
    [switch]$DryRun
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

function Clear-TargetDirectory {
    param(
        [Parameter(Mandatory = $true)]
        [string]$Path,

        [Parameter(Mandatory = $true)]
        [datetime]$CutoffUtc,

        [Parameter(Mandatory = $true)]
        [bool]$PreviewOnly
    )

    $stats = [ordered]@{
        path           = $Path
        files_matched  = 0
        files_deleted  = 0
        files_skipped  = 0
        bytes_matched  = [int64]0
        bytes_reclaimed = [int64]0
    }

    if (-not (Test-Path -LiteralPath $Path -PathType Container)) {
        return $stats
    }

    $items = @(Get-ChildItem -LiteralPath $Path -Recurse -Force -File -ErrorAction SilentlyContinue |
        Where-Object {
            (($_.Attributes -band [IO.FileAttributes]::ReparsePoint) -eq 0) -and
            ($_.LastWriteTimeUtc -lt $CutoffUtc)
        })

    foreach ($item in $items) {
        $stats.files_matched++
        $size = [int64]$item.Length
        $stats.bytes_matched += $size

        if ($PreviewOnly) {
            continue
        }

        try {
            Remove-Item -LiteralPath $item.FullName -Force -ErrorAction Stop
            $stats.files_deleted++
            $stats.bytes_reclaimed += $size
        }
        catch {
            $stats.files_skipped++
        }
    }

    return $stats
}

try {
    $cutoffUtc = (Get-Date).ToUniversalTime().AddDays(-$MaxAgeDays)
    $targets = New-Object System.Collections.Generic.List[string]
    $targets.Add((Join-Path -Path $env:WINDIR -ChildPath 'Temp'))

    $wuaStopped = $false
    $sdDownload = Join-Path -Path $env:WINDIR -ChildPath 'SoftwareDistribution\Download'
    if ($IncludeSoftwareDistribution -and (Test-Path -LiteralPath $sdDownload -PathType Container)) {
        $targets.Add($sdDownload)
        if (-not $DryRun) {
            $wua = Get-Service -Name 'wuauserv' -ErrorAction SilentlyContinue
            if ($null -ne $wua -and $wua.Status -eq 'Running') {
                Stop-Service -Name 'wuauserv' -Force -ErrorAction Stop
                $wuaStopped = $true
            }
        }
    }

    $results = New-Object System.Collections.Generic.List[object]
    $totalReclaimed = [int64]0
    $totalMatched = [int64]0
    try {
        foreach ($dir in $targets) {
            $entry = Clear-TargetDirectory -Path $dir -CutoffUtc $cutoffUtc -PreviewOnly ([bool]$DryRun)
            $results.Add($entry)
            $totalReclaimed += [int64]$entry.bytes_reclaimed
            $totalMatched += [int64]$entry.bytes_matched
        }
    }
    finally {
        if ($wuaStopped) {
            Start-Service -Name 'wuauserv' -ErrorAction SilentlyContinue
        }
    }

    $summary = [ordered]@{
        timestamp       = (Get-Date).ToUniversalTime().ToString('o')
        hostname        = $env:COMPUTERNAME
        dry_run         = [bool]$DryRun
        max_age_days    = $MaxAgeDays
        matched_mb      = [math]::Round($totalMatched / 1MB, 2)
        reclaimed_mb    = [math]::Round($totalReclaimed / 1MB, 2)
        targets         = $results.ToArray()
    }

    $summary | ConvertTo-Json -Depth 5 -Compress
    exit 0
}
catch {
    Write-Error "Temp cleanup failed: $($_.Exception.Message)"
    exit 1
}
