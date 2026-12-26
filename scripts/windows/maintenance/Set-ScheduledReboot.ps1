<#
.SYNOPSIS
    Schedules or cancels a graceful Windows restart using shutdown.exe with user notification.
.PARAMETER DelayMinutes
    Minutes until restart (1..1440, default: 60).
.PARAMETER Comment
    Plain-text notice shown to users (sanitized before passing to shutdown.exe).
.PARAMETER Cancel
    Abort a previously scheduled restart (`shutdown.exe /a`).
.PARAMETER DryRun
    Preview the shutdown.exe command without scheduling or cancelling.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $false)]
    [ValidateRange(1, 1440)]
    [int]$DelayMinutes = 60,

    [Parameter(Mandatory = $false)]
    [string]$Comment = 'IT Maintenance: Your computer is scheduled to restart. Please save your work.',

    [Parameter(Mandatory = $false)]
    [switch]$Cancel,

    [Parameter(Mandatory = $false)]
    [switch]$DryRun
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

try {
    $cleanComment = ($Comment -replace '[^A-Za-z0-9 .,:\-_!?()]', '').Trim()
    if ([string]::IsNullOrWhiteSpace($cleanComment)) {
        $cleanComment = 'IT Maintenance: Scheduled system restart.'
    }
    if ($cleanComment.Length -gt 200) { $cleanComment = $cleanComment.Substring(0, 200) }
    $delaySeconds = $DelayMinutes * 60

    $cmdArgs = if ($Cancel) {
        @('/a')
    }
    else {
        @('/r', '/t', "$delaySeconds", '/c', $cleanComment)
    }

    if ($DryRun) {
        [ordered]@{
            timestamp = (Get-Date).ToUniversalTime().ToString('o')
            hostname  = $env:COMPUTERNAME
            action    = if ($Cancel) { 'cancel' } else { 'schedule' }
            command   = "shutdown.exe $($cmdArgs -join ' ')"
            dry_run   = $true
            status    = 'dry_run'
        } | ConvertTo-Json -Depth 4 -Compress
        exit 0
    }

    $prevEap = $ErrorActionPreference
    try {
        $ErrorActionPreference = 'Continue'
        Set-Variable -Name 'LASTEXITCODE' -Scope Global -Value -1
        $sysRoot = if ($env:SystemRoot) { $env:SystemRoot } else { $env:WINDIR }
        $shutdownExe = Join-Path -Path $sysRoot -ChildPath 'System32\shutdown.exe'
        $out = ((@(& $shutdownExe @cmdArgs 2>&1 | ForEach-Object { "$_" }) -join ' ').Trim())
        $code = $LASTEXITCODE
    }
    finally {
        $ErrorActionPreference = $prevEap
    }

    $status = 'failed'
    $exitCode = 1
    if ($code -eq 0) {
        $status = if ($Cancel) { 'cancelled' } else { 'scheduled' }
        $exitCode = 0
    }
    elseif ($Cancel -and $code -eq 1116) {
        $status = 'no_reboot_pending'
        $exitCode = 0
    }
    elseif (-not $Cancel -and $code -eq 1190) {
        $status = 'already_scheduled'
        $exitCode = 0
    }

    [ordered]@{
        timestamp = (Get-Date).ToUniversalTime().ToString('o')
        hostname  = $env:COMPUTERNAME
        action    = if ($Cancel) { 'cancel' } else { 'schedule' }
        exit_code = $code
        output    = $out
        status    = $status
    } | ConvertTo-Json -Depth 4 -Compress

    if ($exitCode -eq 0) {
        exit 0
    }
    exit 1
}
catch {
    Write-Error "Scheduled reboot command failed: $($_.Exception.Message)"
    exit 1
}
