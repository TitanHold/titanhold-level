<#
.SYNOPSIS
    Restarts or starts a target Windows service with bounded retries and explicit exit codes.
.DESCRIPTION
    Remediation script compatible with Windows PowerShell 5.1 and PowerShell 7+.
    Validates ServiceName against a strict pattern to stay safe when bound from Level.io variables.
.PARAMETER ServiceName
    Internal Windows service name (not display name), e.g., Spooler.
.PARAMETER MaxAttempts
    Maximum start/restart attempts (1..5, default: 2).
.PARAMETER WaitSeconds
    Seconds to wait for Running status per attempt (5..60, default: 20).
.PARAMETER DryRun
    Report current service status without restarting or starting it.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [string]$ServiceName,

    [Parameter(Mandatory = $false)]
    [ValidateRange(1, 5)]
    [int]$MaxAttempts = 2,

    [Parameter(Mandatory = $false)]
    [ValidateRange(5, 60)]
    [int]$WaitSeconds = 20,

    [Parameter(Mandatory = $false)]
    [switch]$DryRun
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

try {
    $trimmedName = $ServiceName.Trim()
    if ($trimmedName -notmatch '^[A-Za-z0-9_.\-]{1,128}$') {
        Write-Error "Invalid ServiceName format: '$trimmedName'."
        exit 1
    }

    $svc = Get-Service -Name $trimmedName -ErrorAction SilentlyContinue
    if ($null -eq $svc) {
        $missing = [ordered]@{
            timestamp    = (Get-Date).ToUniversalTime().ToString('o')
            hostname     = $env:COMPUTERNAME
            service_name = $trimmedName
            status       = 'not_found'
        }
        $missing | ConvertTo-Json -Depth 4 -Compress
        exit 2
    }

    if ($DryRun) {
        $preview = [ordered]@{
            timestamp    = (Get-Date).ToUniversalTime().ToString('o')
            hostname     = $env:COMPUTERNAME
            service_name = $svc.Name
            current      = $svc.Status.ToString()
            start_type   = $svc.StartType.ToString()
            dry_run      = $true
        }
        $preview | ConvertTo-Json -Depth 4 -Compress
        exit 0
    }

    if ($svc.StartType -eq 'Disabled') {
        $disabled = [ordered]@{
            timestamp    = (Get-Date).ToUniversalTime().ToString('o')
            hostname     = $env:COMPUTERNAME
            service_name = $svc.Name
            status       = 'disabled'
        }
        $disabled | ConvertTo-Json -Depth 4 -Compress
        exit 1
    }

    $attempt = 0
    $lastError = $null
    $timeout = New-TimeSpan -Seconds $WaitSeconds

    while ($attempt -lt $MaxAttempts) {
        $attempt++
        try {
            $svc.Refresh()
            if ($svc.Status -eq 'Running') {
                Restart-Service -Name $svc.Name -Force -ErrorAction Stop
            }
            else {
                Start-Service -Name $svc.Name -ErrorAction Stop
            }

            $svc.Refresh()
            $svc.WaitForStatus([System.ServiceProcess.ServiceControllerStatus]::Running, $timeout)
            $svc.Refresh()

            $ok = [ordered]@{
                timestamp    = (Get-Date).ToUniversalTime().ToString('o')
                hostname     = $env:COMPUTERNAME
                service_name = $svc.Name
                attempts     = $attempt
                status       = $svc.Status.ToString()
            }
            $ok | ConvertTo-Json -Depth 4 -Compress
            exit 0
        }
        catch {
            $lastError = $_.Exception.Message
            if ($attempt -lt $MaxAttempts) {
                Start-Sleep -Seconds 3
            }
        }
    }

    $failed = [ordered]@{
        timestamp    = (Get-Date).ToUniversalTime().ToString('o')
        hostname     = $env:COMPUTERNAME
        service_name = $svc.Name
        attempts     = $attempt
        status       = 'failed'
        error        = $lastError
    }
    $failed | ConvertTo-Json -Depth 4 -Compress
    exit 1
}
catch {
    Write-Error "Service remediation failed: $($_.Exception.Message)"
    exit 1
}
