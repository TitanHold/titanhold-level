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

function Remove-DirectoryNoReparse {
    [CmdletBinding(SupportsShouldProcess = $true)]
    param([Parameter(Mandatory = $true)][string]$Path)

    $rootItem = Get-Item -LiteralPath $Path -Force -ErrorAction Stop
    if (($rootItem.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) {
        return $false
    }

    $stack = New-Object 'System.Collections.Generic.Stack[System.IO.DirectoryInfo]'
    $dirsPostOrder = New-Object 'System.Collections.Generic.List[System.IO.DirectoryInfo]'
    $stack.Push([System.IO.DirectoryInfo]$rootItem)
    $skippedReparse = $false

    while ($stack.Count -gt 0) {
        $current = $stack.Pop()
        if (($current.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) {
            $skippedReparse = $true
            continue
        }
        $dirsPostOrder.Add($current)

        foreach ($file in $current.EnumerateFiles()) {
            if (($file.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) {
                $skippedReparse = $true
                continue
            }
            if ($PSCmdlet.ShouldProcess($file.FullName, 'Remove previous Windows Update backup file')) {
                Remove-Item -LiteralPath $file.FullName -Force -ErrorAction Stop
            }
        }

        foreach ($child in $current.EnumerateDirectories()) {
            if (($child.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) {
                $skippedReparse = $true
                continue
            }
            $stack.Push($child)
        }
    }

    for ($i = $dirsPostOrder.Count - 1; $i -ge 0; $i--) {
        $dir = $dirsPostOrder[$i]
        if (@($dir.EnumerateFileSystemInfos()).Count -eq 0) {
            if ($PSCmdlet.ShouldProcess($dir.FullName, 'Remove empty previous Windows Update backup directory')) {
                Remove-Item -LiteralPath $dir.FullName -Force -ErrorAction Stop
            }
        }
    }

    return (-not $skippedReparse)
}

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

    $stamp = (Get-Date).ToUniversalTime().ToString('yyyyMMdd-HHmmss-fff')
    $rotated = New-Object System.Collections.Generic.List[string]
    $removedBackups = New-Object System.Collections.Generic.List[string]
    $skippedReparse = New-Object System.Collections.Generic.List[string]
    $restartErrors = [ordered]@{}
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
                $folderItem = Get-Item -LiteralPath $folder -Force -ErrorAction Stop
                if (($folderItem.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) {
                    $skippedReparse.Add($folder)
                    continue
                }
                $parentDir = Split-Path -Path $folder -Parent
                $leaf = Split-Path -Path $folder -Leaf
                $backupName = "$leaf.bak-$stamp"
                $suffix = 1
                while (Test-Path -LiteralPath (Join-Path -Path $parentDir -ChildPath $backupName)) {
                    $backupName = "$leaf.bak-$stamp-$suffix"
                    $suffix++
                }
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
                            $skippedReparse.Add($dir.FullName)
                            continue
                        }
                        $fullyRemoved = Remove-DirectoryNoReparse -Path $dir.FullName -Confirm:$false -WhatIf:$false
                        if ($fullyRemoved) {
                            $removedBackups.Add($dir.FullName)
                        }
                        else {
                            $skippedReparse.Add($dir.FullName)
                        }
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
                    try {
                        Start-Service -Name $name -ErrorAction Stop
                    }
                    catch {
                        $restartErrors[$name] = $_.Exception.Message
                    }
                }
            }
        }
    }

    $failedServices = New-Object System.Collections.Generic.List[string]
    foreach ($name in @('cryptSvc', 'bits', 'msiserver', 'wuauserv')) {
        if (-not ($wasRunning.Contains($name) -or $name -eq 'wuauserv')) {
            continue
        }
        $svc = Get-Service -Name $name -ErrorAction SilentlyContinue
        if ($null -eq $svc -or $svc.StartType -eq 'Disabled') {
            continue
        }
        $isRunning = $false
        try {
            $svc.Refresh()
            $svc.WaitForStatus([System.ServiceProcess.ServiceControllerStatus]::Running, (New-TimeSpan -Seconds 30))
            $isRunning = $true
        }
        catch {
            $isRunning = $false
            if (-not $restartErrors.Contains($name)) {
                $restartErrors[$name] = $_.Exception.Message
            }
        }
        if (-not $isRunning) {
            $failedServices.Add($name)
        }
    }

    if ($failedServices.Count -gt 0) {
        [ordered]@{
            timestamp       = (Get-Date).ToUniversalTime().ToString('o')
            hostname        = $env:COMPUTERNAME
            rotated         = $rotated.ToArray()
            removed_backups = $removedBackups.ToArray()
            skipped_reparse = $skippedReparse.ToArray()
            failed_services = $failedServices.ToArray()
            restart_errors  = $restartErrors
            status          = 'service_restart_failed'
        } | ConvertTo-Json -Depth 4 -Compress
        exit 1
    }

    [ordered]@{
        timestamp       = (Get-Date).ToUniversalTime().ToString('o')
        hostname        = $env:COMPUTERNAME
        rotated         = $rotated.ToArray()
        removed_backups = $removedBackups.ToArray()
        skipped_reparse = $skippedReparse.ToArray()
        status          = 'reset_complete'
    } | ConvertTo-Json -Depth 4 -Compress
    exit 0
}
catch {
    Write-Error "Windows Update reset failed: $($_.Exception.Message)"
    exit 1
}
