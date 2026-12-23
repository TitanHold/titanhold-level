<#
.SYNOPSIS
    Read-only health check for Microsoft Defender antivirus and real-time protection status.
.DESCRIPTION
    Pure monitoring script compatible with Windows PowerShell 5.1 and PowerShell 7+.
    Never modifies Defender preferences or updates signatures. Use Enable-MicrosoftDefender.ps1
    for remediation.
.PARAMETER MaxSignatureAgeDays
    Optional maximum allowed antivirus signature age in days (0 disables age gating; default: 0).
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $false)]
    [ValidateRange(0, 365)]
    [int]$MaxSignatureAgeDays = 0
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

try {
    if (-not (Get-Command -Name 'Get-MpComputerStatus' -ErrorAction SilentlyContinue)) {
        Write-Error 'Microsoft Defender PowerShell cmdlets are not available on this host.'
        exit 2
    }

    $status = Get-MpComputerStatus -ErrorAction Stop
    $amEnabled = [bool]$status.AMServiceEnabled
    $avEnabled = [bool]$status.AntivirusEnabled
    $rtEnabled = [bool]$status.RealTimeProtectionEnabled

    $antispywareEnabled = if ($null -ne $status.PSObject.Properties['AntispywareEnabled']) {
        [bool]$status.AntispywareEnabled
    }
    else {
        $null
    }
    $behaviorMonitorEnabled = if ($null -ne $status.PSObject.Properties['BehaviorMonitorEnabled']) {
        [bool]$status.BehaviorMonitorEnabled
    }
    else {
        $null
    }
    $tamperProtected = if ($null -ne $status.PSObject.Properties['IsTamperProtected']) {
        [bool]$status.IsTamperProtected
    }
    else {
        $null
    }

    $sigAgeDays = $null
    if ($null -ne $status.PSObject.Properties['AntivirusSignatureAge'] -and $null -ne $status.AntivirusSignatureAge) {
        $sigAgeDays = [int]$status.AntivirusSignatureAge
    }

    $signatureFresh = if ($MaxSignatureAgeDays -gt 0) {
        ($null -ne $sigAgeDays) -and ($sigAgeDays -le $MaxSignatureAgeDays)
    }
    else {
        $true
    }

    $healthy = $amEnabled -and $avEnabled -and $rtEnabled -and $signatureFresh

    [ordered]@{
        timestamp                = (Get-Date).ToUniversalTime().ToString('o')
        hostname                 = $env:COMPUTERNAME
        am_service_enabled       = $amEnabled
        antivirus_enabled        = $avEnabled
        realtime_enabled         = $rtEnabled
        antispyware_enabled      = $antispywareEnabled
        behavior_monitor_enabled = $behaviorMonitorEnabled
        tamper_protected         = $tamperProtected
        signature_age_days       = $sigAgeDays
        max_signature_age_days   = $MaxSignatureAgeDays
        signature_fresh          = $signatureFresh
        healthy                  = $healthy
    } | ConvertTo-Json -Depth 4 -Compress

    if ($healthy) {
        exit 0
    }
    exit 1
}
catch {
    Write-Error "Microsoft Defender status check failed: $($_.Exception.Message)"
    exit 1
}
