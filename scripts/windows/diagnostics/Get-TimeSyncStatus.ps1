<#
.SYNOPSIS
    Checks Windows Time (w32time) service status and parses `w32tm /query /status`.
.DESCRIPTION
    Read-only diagnostic script compatible with Windows PowerShell 5.1 and PowerShell 7+.
#>
[CmdletBinding()]
param()

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

try {
    $svc = Get-Service -Name 'W32Time' -ErrorAction SilentlyContinue
    $svcStatus = if ($null -ne $svc) { $svc.Status.ToString() } else { 'NotFound' }
    $source = $null
    $lastSync = $null
    $stratum = $null
    $w32Exit = $null

    if ($svcStatus -eq 'Running') {
        $prevEap = $ErrorActionPreference
        try {
            $ErrorActionPreference = 'Continue'
            $lines = @(& w32tm.exe /query /status 2>&1 | ForEach-Object { "$_" })
            $w32Exit = $LASTEXITCODE
        }
        finally {
            $ErrorActionPreference = $prevEap
        }

        foreach ($line in $lines) {
            if ($line -match '^Source:\s*(.+)$') { $source = $Matches[1].Trim() }
            elseif ($line -match '^Last Successful Sync Time:\s*(.+)$') { $lastSync = $Matches[1].Trim() }
            elseif ($line -match '^Stratum:\s*(\d+)') { $stratum = [int]$Matches[1] }
        }
    }

    $isHealthy = ($svcStatus -eq 'Running') -and ($w32Exit -eq 0)
    $report = [ordered]@{
        timestamp        = (Get-Date).ToUniversalTime().ToString('o')
        hostname         = $env:COMPUTERNAME
        timezone         = (Get-TimeZone).Id
        w32time_status   = $svcStatus
        w32tm_exit_code  = $w32Exit
        time_source      = $source
        last_sync        = $lastSync
        stratum          = $stratum
        healthy          = $isHealthy
    }

    $report | ConvertTo-Json -Depth 4 -Compress
    if ($isHealthy) {
        exit 0
    }
    exit 1
}
catch {
    Write-Error "Time sync check failed: $($_.Exception.Message)"
    exit 1
}
