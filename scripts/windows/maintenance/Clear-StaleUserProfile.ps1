<#
.SYNOPSIS
    Audits or removes stale Windows user profiles natively via Win32_UserProfile (no external tools).
.DESCRIPTION
    Always skips Special, Loaded, Administrator, and explicitly excluded profile names.
    Pass -DryRun first to preview eligible profiles without deleting them (live deletion runs when -DryRun is omitted).
.PARAMETER MinAgeDays
    Only target profiles whose LastUseTime is older than this many days (default: 90, min: 7).
.PARAMETER ExcludeName
    Optional comma-separated profile folder names to exclude.
.PARAMETER DryRun
    List eligible stale profiles without deleting them.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $false)]
    [ValidateRange(7, 3650)]
    [int]$MinAgeDays = 90,

    [Parameter(Mandatory = $false)]
    [string]$ExcludeName = '',

    [Parameter(Mandatory = $false)]
    [switch]$DryRun
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

try {
    $cutoff = (Get-Date).ToUniversalTime().AddDays(-$MinAgeDays)
    $excludes = New-Object System.Collections.Generic.HashSet[string] ([StringComparer]::OrdinalIgnoreCase)
    foreach ($base in @('Administrator', 'Public', 'Default', 'Default User', 'All Users')) {
        $null = $excludes.Add($base)
    }
    if (-not [string]::IsNullOrWhiteSpace($ExcludeName)) {
        foreach ($entry in ($ExcludeName -split ',')) {
            $e = $entry.Trim()
            if ($e -ne '') { $null = $excludes.Add($e) }
        }
    }

    $profiles = @(Get-CimInstance -ClassName 'Win32_UserProfile' -ErrorAction Stop)
    $candidates = New-Object System.Collections.Generic.List[object]
    $deleted = 0
    $failed = 0

    foreach ($prof in $profiles) {
        if ($prof.Special -or $prof.Loaded -or [string]::IsNullOrWhiteSpace($prof.LocalPath)) {
            continue
        }
        $sid = [string]$prof.SID
        if ([string]::IsNullOrWhiteSpace($sid) -or
            $sid -match '^S-1-5-(18|19|20|80-|82-|83-|90-|96-)' -or
            $sid -match '-(500|501|503|504)$') {
            continue
        }
        $leaf = Split-Path -Path $prof.LocalPath -Leaf
        if ($excludes.Contains($leaf)) {
            continue
        }
        if ($null -eq $prof.LastUseTime) {
            continue
        }
        $lastUseUtc = $prof.LastUseTime.ToUniversalTime()
        if ($lastUseUtc.Year -le 1601) {
            continue
        }
        if ($lastUseUtc -ge $cutoff) {
            continue
        }

        $action = 'would_delete'
        if (-not $DryRun) {
            try {
                Remove-CimInstance -InputObject $prof -ErrorAction Stop
                $deleted++
                $action = 'deleted'
            }
            catch {
                $failed++
                $action = 'failed'
            }
        }

        $candidates.Add([ordered]@{
                profile_leaf  = $leaf
                sid           = $prof.SID
                last_use_utc  = $lastUseUtc.ToString('o')
                action        = $action
            })
    }

    [ordered]@{
        timestamp       = (Get-Date).ToUniversalTime().ToString('o')
        hostname        = $env:COMPUTERNAME
        min_age_days    = $MinAgeDays
        matched_count   = $candidates.Count
        deleted_count   = $deleted
        failed_count    = $failed
        dry_run         = [bool]$DryRun
        profiles        = $candidates.ToArray()
    } | ConvertTo-Json -Depth 5 -Compress

    if ($failed -gt 0) {
        exit 1
    }
    exit 0
}
catch {
    Write-Error "Stale user profile cleanup failed: $($_.Exception.Message)"
    exit 1
}
