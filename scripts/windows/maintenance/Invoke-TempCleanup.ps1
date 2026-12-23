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

function Test-PathHasReparseAncestor {
    param(
        [Parameter(Mandatory = $true)]
        [string]$RootPath,

        [Parameter(Mandatory = $true)]
        [string]$CandidatePath
    )

    $normalizedRoot = [IO.Path]::GetFullPath($RootPath).TrimEnd('\', '/')
    if ($normalizedRoot.Length -eq 2 -and $normalizedRoot[1] -eq ':') {
        $normalizedRoot = $normalizedRoot + [IO.Path]::DirectorySeparatorChar
    }
    $normalizedCandidate = [IO.Path]::GetFullPath($CandidatePath).TrimEnd('\', '/')
    if ($normalizedCandidate.Length -eq 2 -and $normalizedCandidate[1] -eq ':') {
        $normalizedCandidate = $normalizedCandidate + [IO.Path]::DirectorySeparatorChar
    }

    $rootPrefix = if ($normalizedRoot.EndsWith([string][IO.Path]::DirectorySeparatorChar)) {
        $normalizedRoot
    }
    else {
        $normalizedRoot + [IO.Path]::DirectorySeparatorChar
    }

    if (-not $normalizedCandidate.Equals($normalizedRoot, [StringComparison]::OrdinalIgnoreCase) -and
        -not $normalizedCandidate.StartsWith($rootPrefix, [StringComparison]::OrdinalIgnoreCase)) {
        return $true
    }

    $current = $normalizedCandidate
    while ($true) {
        $attrs = [IO.File]::GetAttributes($current)
        if (($attrs -band [IO.FileAttributes]::ReparsePoint) -ne 0) {
            return $true
        }
        if ($current.Equals($normalizedRoot, [StringComparison]::OrdinalIgnoreCase)) {
            break
        }
        $parent = [IO.Path]::GetDirectoryName($current)
        if ([string]::IsNullOrEmpty($parent) -or $parent.Equals($current, [StringComparison]::OrdinalIgnoreCase)) {
            return $true
        }
        $current = $parent.TrimEnd('\', '/')
        if ($current.Length -eq 2 -and $current[1] -eq ':') {
            $current = $current + [IO.Path]::DirectorySeparatorChar
        }
    }

    return $false
}

function Clear-TargetDirectory {
    [CmdletBinding(SupportsShouldProcess = $true)]
    param(
        [Parameter(Mandatory = $true)]
        [string]$Path,

        [Parameter(Mandatory = $true)]
        [datetime]$CutoffUtc,

        [Parameter(Mandatory = $true)]
        [bool]$PreviewOnly
    )

    $stats = [ordered]@{
        path            = $Path
        files_matched   = 0
        files_deleted   = 0
        files_skipped   = 0
        reparse_skipped = 0
        bytes_matched   = [int64]0
        bytes_reclaimed = [int64]0
    }

    if (-not (Test-Path -LiteralPath $Path -PathType Container)) {
        return $stats
    }

    $rootItem = Get-Item -LiteralPath $Path -Force -ErrorAction Stop
    if (($rootItem.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) {
        throw "Refusing to clean reparse-point target root: '$Path'."
    }
    $rootFullPath = $rootItem.FullName

    $queue = New-Object 'System.Collections.Generic.Queue[System.IO.DirectoryInfo]'
    $queue.Enqueue([System.IO.DirectoryInfo]$rootItem)

    while ($queue.Count -gt 0) {
        $dir = $queue.Dequeue()
        try {
            if (Test-PathHasReparseAncestor -RootPath $rootFullPath -CandidatePath $dir.FullName) {
                $stats.reparse_skipped++
                continue
            }
        }
        catch {
            $stats.files_skipped++
            continue
        }

        try {
            foreach ($file in $dir.EnumerateFiles()) {
                if ((($file.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) -or
                    ($file.LastWriteTimeUtc -ge $CutoffUtc)) {
                    continue
                }

                $stats.files_matched++
                $size = [int64]$file.Length
                $stats.bytes_matched += $size

                if ($PreviewOnly) {
                    continue
                }

                try {
                    if (Test-PathHasReparseAncestor -RootPath $rootFullPath -CandidatePath $file.FullName) {
                        $stats.reparse_skipped++
                        $stats.files_skipped++
                        continue
                    }
                    if ($PSCmdlet.ShouldProcess($file.FullName, 'Remove aged temp file')) {
                        Remove-Item -LiteralPath $file.FullName -Force -ErrorAction Stop
                        $stats.files_deleted++
                        $stats.bytes_reclaimed += $size
                    }
                }
                catch {
                    $stats.files_skipped++
                }
            }
        }
        catch {
            $stats.files_skipped++
        }

        try {
            foreach ($child in $dir.EnumerateDirectories()) {
                if (($child.Attributes -band [IO.FileAttributes]::ReparsePoint) -eq 0) {
                    if (-not (Test-PathHasReparseAncestor -RootPath $rootFullPath -CandidatePath $child.FullName)) {
                        $queue.Enqueue($child)
                    }
                    else {
                        $stats.reparse_skipped++
                    }
                }
                else {
                    $stats.reparse_skipped++
                }
            }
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
    $wuaRestartFailed = $false
    $wuaRestartError = $null
    $sdDownload = Join-Path -Path $env:WINDIR -ChildPath 'SoftwareDistribution\Download'
    $results = New-Object System.Collections.Generic.List[object]
    $totalReclaimed = [int64]0
    $totalMatched = [int64]0
    try {
        if ($IncludeSoftwareDistribution -and (Test-Path -LiteralPath $sdDownload -PathType Container)) {
            $targets.Add($sdDownload)
            if (-not $DryRun) {
                $wua = Get-Service -Name 'wuauserv' -ErrorAction SilentlyContinue
                if ($null -ne $wua -and $wua.Status -eq [System.ServiceProcess.ServiceControllerStatus]::Running) {
                    Stop-Service -Name 'wuauserv' -Force -ErrorAction Stop
                    $wuaStopped = $true
                    $wua.Refresh()
                    $wua.WaitForStatus([System.ServiceProcess.ServiceControllerStatus]::Stopped, (New-TimeSpan -Seconds 30))
                }
            }
        }

        foreach ($dir in $targets) {
            $entry = Clear-TargetDirectory -Path $dir -CutoffUtc $cutoffUtc -PreviewOnly ([bool]$DryRun) -WhatIf:$false -Confirm:$false
            $results.Add($entry)
            $totalReclaimed += [int64]$entry.bytes_reclaimed
            $totalMatched += [int64]$entry.bytes_matched
        }
    }
    finally {
        if ($wuaStopped) {
            try {
                Start-Service -Name 'wuauserv' -ErrorAction Stop
                $wuaCheck = Get-Service -Name 'wuauserv' -ErrorAction Stop
                $wuaCheck.WaitForStatus([System.ServiceProcess.ServiceControllerStatus]::Running, (New-TimeSpan -Seconds 30))
            }
            catch {
                $wuaRestartFailed = $true
                $wuaRestartError = $_.Exception.Message
                Write-Error -Message "Failed to restart wuauserv: $wuaRestartError" -ErrorAction Continue
            }
        }
    }

    $summary = [ordered]@{
        timestamp               = (Get-Date).ToUniversalTime().ToString('o')
        hostname                = $env:COMPUTERNAME
        dry_run                 = [bool]$DryRun
        max_age_days            = $MaxAgeDays
        matched_mb              = [math]::Round($totalMatched / 1MB, 2)
        reclaimed_mb            = [math]::Round($totalReclaimed / 1MB, 2)
        wuauserv_restart_failed = $wuaRestartFailed
        targets                 = $results.ToArray()
    }
    if ($null -ne $wuaRestartError) {
        $summary['wuauserv_restart_error'] = $wuaRestartError
    }

    $summary | ConvertTo-Json -Depth 5 -Compress
    if ($wuaRestartFailed) {
        exit 1
    }
    exit 0
}
catch {
    Write-Error "Temp cleanup failed: $($_.Exception.Message)"
    exit 1
}
