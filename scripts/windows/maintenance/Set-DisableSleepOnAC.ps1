<#
.SYNOPSIS
    Disables standby and hibernate idle timeouts when running on AC power using powercfg.
.PARAMETER DryRun
    Report powercfg commands without modifying the active power scheme.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $false)]
    [switch]$DryRun
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

try {
    if ($DryRun) {
        [ordered]@{
            timestamp = (Get-Date).ToUniversalTime().ToString('o')
            hostname  = $env:COMPUTERNAME
            commands  = @('powercfg /change standby-timeout-ac 0', 'powercfg /change hibernate-timeout-ac 0')
            dry_run   = $true
        } | ConvertTo-Json -Depth 4 -Compress
        exit 0
    }

    $prevEap = $ErrorActionPreference
    try {
        $ErrorActionPreference = 'Continue'
        $sysRoot = if ($env:SystemRoot) { $env:SystemRoot } else { $env:WINDIR }
        $powerCfgExe = Join-Path -Path $sysRoot -ChildPath 'System32\powercfg.exe'
        Set-Variable -Name 'LASTEXITCODE' -Scope Global -Value -1
        $null = & $powerCfgExe /change standby-timeout-ac 0 2>&1
        $standbyExit = $LASTEXITCODE
        Set-Variable -Name 'LASTEXITCODE' -Scope Global -Value -1
        $null = & $powerCfgExe /change hibernate-timeout-ac 0 2>&1
        $hibernateExit = $LASTEXITCODE
    }
    finally {
        $ErrorActionPreference = $prevEap
    }

    $ok = ($standbyExit -eq 0 -and $hibernateExit -eq 0)
    [ordered]@{
        timestamp           = (Get-Date).ToUniversalTime().ToString('o')
        hostname            = $env:COMPUTERNAME
        standby_exit_code   = $standbyExit
        hibernate_exit_code = $hibernateExit
        status              = if ($ok) { 'configured' } else { 'failed' }
    } | ConvertTo-Json -Depth 4 -Compress

    if ($ok) {
        exit 0
    }
    exit 1
}
catch {
    Write-Error "Power configuration failed: $($_.Exception.Message)"
    exit 1
}
