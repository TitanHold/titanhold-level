<#
.SYNOPSIS
    Resets Windows Update client services and rotates SoftwareDistribution and catroot2 caches.
.PARAMETER DryRun
    Report current service states and target cache folders without modifying anything.
.PARAMETER RemovePreviousBackups
    Remove prior non-reparse SoftwareDistribution.bak-* and catroot2.bak-* backup directories.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $false)]
    [switch]$DryRun,

    [Parameter(Mandatory = $false)]
    [switch]$RemovePreviousBackups
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

try {
    $services = @('wuauserv', 'cryptSvc', 'bits', 'msiserver')
    $sdPath = Join-Path -Path $env:WINDIR -ChildPath 'SoftwareDistribution'
    $catPath = Join-Path -Path $env:WINDIR -ChildPath 'System32\catroot2'

    $before = New-Object System.Collections.Generic.List[object]
    foreach ($name in $services) {
        $svc = Get-Service -Name $name -ErrorAction SilentlyContinue
        $before.Add([ordered]@{
                name   = $name
                status = if ($null -ne $svc) { $svc.Status.ToString() } else { 'NotFound' }
            })
    }

    $backupSpecs = @(
        [ordered]@{ root = $env:WINDIR; filter = 'SoftwareDistribution.bak-*' },
        [ordered]@{ root = (Join-Path -Path $env:WINDIR -ChildPath 'System32'); filter = 'catroot2.bak-*' }
    )

    if ($DryRun) {
        $existingBackups = New-Object System.Collections.Generic.List[string]
        if ($RemovePreviousBackups) {
            foreach ($spec in $backupSpecs) {
                if (Test-Path -LiteralPath $spec.root -PathType Container) {
                    foreach ($dir in @(Get-ChildItem -LiteralPath $spec.root -Directory -Filter $spec.filter -ErrorAction SilentlyContinue)) {
                        if (($dir.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -eq 0) {
                            $existingBackups.Add($dir.FullName)
                        }
                    }
                }
            }
        }
        [ordered]@{
            timestamp                  = (Get-Date).ToUniversalTime().ToString('o')
            hostname                   = $env:COMPUTERNAME
            services                   = $before.ToArray()
            targets                    = @($sdPath, $catPath)
            remove_previous_backups    = [bool]$RemovePreviousBackups
            previous_backups_to_remove = $existingBackups.ToArray()
            dry_run                    = $true
        } | ConvertTo-Json -Depth 4 -Compress
        exit 0
    }

    $stamp = (Get-Date).ToUniversalTime().ToString('yyyyMMdd-HHmmss')
    $rotated = New-Object System.Collections.Generic.List[string]
    $removedBackups = New-Object System.Collections.Generic.List[string]
    $wasRunning = New-Object System.Collections.Generic.HashSet[string] ([StringComparer]::OrdinalIgnoreCase)
    try {
        foreach ($name in $services) {
            $svc = Get-Service -Name $name -ErrorAction SilentlyContinue
            if ($null -ne $svc -and $svc.Status -eq 'Running') {
                $null = $wasRunning.Add($name)
                Stop-Service -Name $name -Force -ErrorAction SilentlyContinue
                $svc.Refresh()
                $svc.WaitForStatus([System.ServiceProcess.ServiceControllerStatus]::Stopped, (New-TimeSpan -Seconds 30))
            }
        }

        foreach ($folder in @($sdPath, $catPath)) {
            if (Test-Path -LiteralPath $folder -PathType Container) {
                $backupName = (Split-Path -Path $folder -Leaf) + ".bak-$stamp"
                Rename-Item -LiteralPath $folder -NewName $backupName -Force -ErrorAction Stop
                $rotated.Add($backupName)
            }
        }

        if ($RemovePreviousBackups) {
            foreach ($spec in $backupSpecs) {
                if (Test-Path -LiteralPath $spec.root -PathType Container) {
                    foreach ($dir in @(Get-ChildItem -LiteralPath $spec.root -Directory -Filter $spec.filter -ErrorAction SilentlyContinue)) {
                        if ($rotated.Contains($dir.Name)) {
                            continue
                        }
                        if (($dir.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) {
                            continue
                        }
                        Remove-Item -LiteralPath $dir.FullName -Recurse -Force -ErrorAction Stop
                        $removedBackups.Add($dir.FullName)
                    }
                }
            }
        }
    }
    finally {
        foreach ($name in @('cryptSvc', 'bits', 'msiserver', 'wuauserv')) {
            if ($wasRunning.Contains($name) -or $name -eq 'wuauserv') {
                $svc = Get-Service -Name $name -ErrorAction SilentlyContinue
                if ($null -ne $svc -and $svc.StartType -ne 'Disabled') {
                    Start-Service -Name $name -ErrorAction SilentlyContinue
                }
            }
        }
    }

    $wuSvc = Get-Service -Name 'wuauserv' -ErrorAction SilentlyContinue
    if ($null -ne $wuSvc -and $wuSvc.StartType -ne 'Disabled') {
        $wuRunning = $false
        try {
            $wuSvc.Refresh()
            $wuSvc.WaitForStatus([System.ServiceProcess.ServiceControllerStatus]::Running, (New-TimeSpan -Seconds 30))
            $wuRunning = $true
        }
        catch {
            $wuRunning = $false
        }
        if (-not $wuRunning) {
            [ordered]@{
                timestamp       = (Get-Date).ToUniversalTime().ToString('o')
                hostname        = $env:COMPUTERNAME
                rotated         = $rotated.ToArray()
                removed_backups = $removedBackups.ToArray()
                status          = 'wuauserv_restart_failed'
            } | ConvertTo-Json -Depth 4 -Compress
            exit 1
        }
    }

    [ordered]@{
        timestamp       = (Get-Date).ToUniversalTime().ToString('o')
        hostname        = $env:COMPUTERNAME
        rotated         = $rotated.ToArray()
        removed_backups = $removedBackups.ToArray()
        status          = 'reset_complete'
    } | ConvertTo-Json -Depth 4 -Compress
    exit 0
}
catch {
    Write-Error "Windows Update reset failed: $($_.Exception.Message)"
    exit 1
}
