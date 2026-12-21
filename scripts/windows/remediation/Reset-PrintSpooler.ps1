<#
.SYNOPSIS
    Stops the Windows Print Spooler, clears queued spool files, and restarts the service.
.PARAMETER DryRun
    Report queued spool file count without stopping Spooler or deleting jobs.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $false)]
    [switch]$DryRun
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

try {
    $spoolDir = Join-Path -Path $env:WINDIR -ChildPath 'System32\spool\PRINTERS'
    $svc = Get-Service -Name 'Spooler' -ErrorAction Stop
    $queued = @()
    if (Test-Path -LiteralPath $spoolDir -PathType Container) {
        $queued = @(Get-ChildItem -LiteralPath $spoolDir -File -ErrorAction SilentlyContinue)
    }

    if ($DryRun) {
        [ordered]@{
            timestamp    = (Get-Date).ToUniversalTime().ToString('o')
            hostname     = $env:COMPUTERNAME
            spooler      = $svc.Status.ToString()
            queued_files = $queued.Count
            dry_run      = $true
        } | ConvertTo-Json -Depth 4 -Compress
        exit 0
    }

    $deleted = 0
    $skipped = 0
    try {
        if ($svc.Status -eq 'Running') {
            Stop-Service -Name 'Spooler' -Force -ErrorAction Stop
            $svc.Refresh()
            $svc.WaitForStatus([System.ServiceProcess.ServiceControllerStatus]::Stopped, (New-TimeSpan -Seconds 20))
        }

        if (Test-Path -LiteralPath $spoolDir -PathType Container) {
            foreach ($file in @(Get-ChildItem -LiteralPath $spoolDir -File -ErrorAction SilentlyContinue)) {
                try {
                    Remove-Item -LiteralPath $file.FullName -Force -ErrorAction Stop
                    $deleted++
                }
                catch {
                    $skipped++
                }
            }
        }
    }
    finally {
        Start-Service -Name 'Spooler' -ErrorAction Stop
        $svc.Refresh()
        $svc.WaitForStatus([System.ServiceProcess.ServiceControllerStatus]::Running, (New-TimeSpan -Seconds 20))
    }

    [ordered]@{
        timestamp     = (Get-Date).ToUniversalTime().ToString('o')
        hostname      = $env:COMPUTERNAME
        spooler       = $svc.Status.ToString()
        files_deleted = $deleted
        files_skipped = $skipped
        dry_run       = $false
    } | ConvertTo-Json -Depth 4 -Compress
    exit 0
}
catch {
    Write-Error "Print spooler reset failed: $($_.Exception.Message)"
    exit 1
}
