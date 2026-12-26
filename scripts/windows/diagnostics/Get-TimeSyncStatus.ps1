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
    $refId = $null
    $leapIndicator = $null
    $parseMethod = 'unavailable'
    $w32Exit = $null

    $w32TimeType = $null
    $ntpServer = $null
    $w32ParamsKey = 'HKLM:\SYSTEM\CurrentControlSet\Services\W32Time\Parameters'
    if (Test-Path -LiteralPath $w32ParamsKey) {
        $params = Get-ItemProperty -LiteralPath $w32ParamsKey -ErrorAction SilentlyContinue
        if ($null -ne $params) {
            if ($null -ne $params.PSObject.Properties['Type']) {
                $w32TimeType = [string]$params.Type
            }
            if ($null -ne $params.PSObject.Properties['NtpServer']) {
                $ntpServer = [string]$params.NtpServer
            }
        }
    }

    if ($svcStatus -eq 'Running') {
        $prevEap = $ErrorActionPreference
        try {
            $ErrorActionPreference = 'Continue'
            Set-Variable -Name 'LASTEXITCODE' -Scope Global -Value -1
            $sysRoot = if ($env:SystemRoot) { $env:SystemRoot } else { $env:WINDIR }
            $w32tmExe = Join-Path -Path $sysRoot -ChildPath 'System32\w32tm.exe'
            $lines = @(& $w32tmExe /query /status 2>&1 | ForEach-Object { "$_" })
            $w32Exit = $LASTEXITCODE
        }
        finally {
            $ErrorActionPreference = $prevEap
        }

        $kvValues = New-Object System.Collections.Generic.List[string]
        foreach ($line in $lines) {
            $trimmedLine = $line.Trim()
            if ([string]::IsNullOrEmpty($trimmedLine)) {
                continue
            }
            if ($trimmedLine -match '^Leap Indicator:\s*(\d+)') { $leapIndicator = [int]$Matches[1] }
            elseif ($trimmedLine -match '^Stratum:\s*(\d+)') { $stratum = [int]$Matches[1] }
            elseif ($trimmedLine -match '^ReferenceId:\s*(0x[0-9A-Fa-f]{8})') { $refId = $Matches[1].ToUpperInvariant() }
            elseif ($trimmedLine -match '^Last Successful Sync Time:\s*(.+)$') { $lastSync = $Matches[1].Trim() }
            elseif ($trimmedLine -match '^Source:\s*(.+)$') { $source = $Matches[1].Trim() }

            if ($trimmedLine -match '^[^:\uFF1A]+[:\uFF1A]\s*(.+)$') {
                $kvValues.Add($Matches[1].Trim())
            }
        }

        if ($null -ne $stratum -and -not [string]::IsNullOrWhiteSpace($source)) {
            $parseMethod = 'english_labels'
        }
        elseif ($w32Exit -eq 0 -and $kvValues.Count -ge 9 -and $kvValues[1] -match '^\d+' -and $kvValues[5] -match '0x[0-9A-Fa-f]{8}') {
            # Standard w32tm /query /status outputs 9 localized Label: Value lines in fixed order:
            # 0=Leap Indicator, 1=Stratum, 2=Precision, 3=Root Delay, 4=Root Dispersion,
            # 5=ReferenceId, 6=Last Successful Sync Time, 7=Source, 8=Poll Interval.
            if ($null -eq $leapIndicator -and $kvValues[0] -match '^(\d+)') {
                $leapIndicator = [int]$Matches[1]
            }
            if ($null -eq $stratum -and $kvValues[1] -match '^(\d+)') {
                $stratum = [int]$Matches[1]
            }
            if ($null -eq $refId -and $kvValues[5] -match '(0x[0-9A-Fa-f]{8})') {
                $refId = $Matches[1].ToUpperInvariant()
            }
            if ([string]::IsNullOrWhiteSpace($lastSync)) {
                $lastSync = $kvValues[6]
            }
            if ([string]::IsNullOrWhiteSpace($source)) {
                $source = $kvValues[7]
            }
            $parseMethod = 'positional_fallback'
        }
    }

    # 0x00000000 = unspecified/unsynced; 0x4C4F434C ('LOCL') = Local CMOS Clock.
    $refIdUnsynced = ($null -ne $refId) -and ($refId -ieq '0x00000000' -or $refId -ieq '0x4C4F434C')
    $leapUnsynced = ($null -ne $leapIndicator) -and ($leapIndicator -eq 3)
    $isHealthy = ($svcStatus -eq 'Running') -and ($w32Exit -eq 0) -and ($null -ne $stratum) -and ($stratum -gt 0) -and ($stratum -lt 16) -and (-not [string]::IsNullOrWhiteSpace($source)) -and ($source -notmatch 'Free-running|Local CMOS') -and (-not $refIdUnsynced) -and (-not $leapUnsynced)
    $report = [ordered]@{
        timestamp       = (Get-Date).ToUniversalTime().ToString('o')
        hostname        = $env:COMPUTERNAME
        timezone        = (Get-TimeZone).Id
        w32time_status  = $svcStatus
        w32time_type    = $w32TimeType
        ntp_server      = $ntpServer
        w32tm_exit_code = $w32Exit
        parse_method    = $parseMethod
        leap_indicator  = $leapIndicator
        reference_id    = $refId
        time_source     = $source
        last_sync       = $lastSync
        stratum         = $stratum
        healthy         = $isHealthy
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
