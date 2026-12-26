<#
.SYNOPSIS
    Runs DISM component store health check/repair and optional SFC verification/scan.
.PARAMETER Mode
    CheckOnly (fast CheckHealth + sfc /verifyonly) or Repair (RestoreHealth + sfc /scannow).
.PARAMETER DryRun
    Report commands that would be executed without invoking DISM/SFC.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $false)]
    [ValidateSet('CheckOnly', 'Repair')]
    [string]$Mode = 'CheckOnly',

    [Parameter(Mandatory = $false)]
    [switch]$DryRun
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

try {
    $dismArgs = if ($Mode -eq 'Repair') {
        @('/Online', '/Cleanup-Image', '/RestoreHealth')
    }
    else {
        @('/Online', '/Cleanup-Image', '/CheckHealth')
    }

    $sfcArgs = if ($Mode -eq 'Repair') {
        @('/scannow')
    }
    else {
        @('/verifyonly')
    }

    if ($DryRun) {
        [ordered]@{
            timestamp = (Get-Date).ToUniversalTime().ToString('o')
            hostname  = $env:COMPUTERNAME
            mode      = $Mode
            dism_args = ($dismArgs -join ' ')
            sfc_args  = ($sfcArgs -join ' ')
            dry_run   = $true
        } | ConvertTo-Json -Depth 4 -Compress
        exit 0
    }

    $prevEap = $ErrorActionPreference
    try {
        $ErrorActionPreference = 'Continue'
        $sysRoot = if ($env:SystemRoot) { $env:SystemRoot } else { $env:WINDIR }
        $dismExe = Join-Path -Path $sysRoot -ChildPath 'System32\dism.exe'
        $sfcExe = Join-Path -Path $sysRoot -ChildPath 'System32\sfc.exe'
        Set-Variable -Name 'LASTEXITCODE' -Scope Global -Value -1
        $dismOut = ((& $dismExe @dismArgs 2>&1 | ForEach-Object { "$_" }) -join "`n").Trim()
        $dismCode = $LASTEXITCODE
        Set-Variable -Name 'LASTEXITCODE' -Scope Global -Value -1
        $sfcRaw = & $sfcExe @sfcArgs 2>&1
        $sfcCode = $LASTEXITCODE
        # SFC emits UTF-16LE-style null bytes on some consoles; strip \0 cleanly.
        $sfcOut = (((@($sfcRaw) | ForEach-Object { "$_" }) -join "`n") -replace "`0", '').Trim()
    }
    finally {
        $ErrorActionPreference = $prevEap
    }

    if ($dismOut.Length -gt 1000) { $dismOut = $dismOut.Substring($dismOut.Length - 1000) }
    if ($sfcOut.Length -gt 1000) { $sfcOut = $sfcOut.Substring($sfcOut.Length - 1000) }

    $ok = ($dismCode -eq 0 -and $sfcCode -eq 0)
    [ordered]@{
        timestamp      = (Get-Date).ToUniversalTime().ToString('o')
        hostname       = $env:COMPUTERNAME
        mode           = $Mode
        dism_exit_code = $dismCode
        dism_tail      = $dismOut
        sfc_exit_code  = $sfcCode
        sfc_tail       = $sfcOut
        healthy        = $ok
    } | ConvertTo-Json -Depth 4 -Compress

    if ($ok) {
        exit 0
    }
    exit 1
}
catch {
    Write-Error "Component store check/repair failed: $($_.Exception.Message)"
    exit 1
}
