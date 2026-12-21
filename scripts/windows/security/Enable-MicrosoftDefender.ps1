<#
.SYNOPSIS
    Ensures Microsoft Defender real-time protection is enabled and optionally updates signatures.
.PARAMETER UpdateSignatures
    Also invoke Update-MpSignature after verifying real-time protection.
.PARAMETER DryRun
    Report current Defender state without modifying preferences or updating signatures.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $false)]
    [switch]$UpdateSignatures,

    [Parameter(Mandatory = $false)]
    [switch]$DryRun
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

try {
    if (-not (Get-Command -Name 'Get-MpComputerStatus' -ErrorAction SilentlyContinue)) {
        Write-Error 'Microsoft Defender PowerShell cmdlets are not available on this host.'
        exit 2
    }

    $before = Get-MpComputerStatus -ErrorAction Stop
    if ($DryRun) {
        [ordered]@{
            timestamp          = (Get-Date).ToUniversalTime().ToString('o')
            hostname           = $env:COMPUTERNAME
            am_service_enabled = $before.AMServiceEnabled
            antivirus_enabled  = $before.AntivirusEnabled
            realtime_enabled   = $before.RealTimeProtectionEnabled
            signature_age_days = $before.AntivirusSignatureAge
            would_update_sigs  = [bool]$UpdateSignatures
            dry_run            = $true
        } | ConvertTo-Json -Depth 4 -Compress
        exit 0
    }

    if (-not $before.RealTimeProtectionEnabled) {
        Set-MpPreference -DisableRealtimeMonitoring $false -ErrorAction Stop
    }

    if ($UpdateSignatures) {
        Update-MpSignature -ErrorAction Stop
    }

    $after = Get-MpComputerStatus -ErrorAction Stop
    $ok = [bool]$after.RealTimeProtectionEnabled -and [bool]$after.AntivirusEnabled
    [ordered]@{
        timestamp          = (Get-Date).ToUniversalTime().ToString('o')
        hostname           = $env:COMPUTERNAME
        am_service_enabled = $after.AMServiceEnabled
        antivirus_enabled  = $after.AntivirusEnabled
        realtime_enabled   = $after.RealTimeProtectionEnabled
        signature_age_days = $after.AntivirusSignatureAge
        updated_sigs       = [bool]$UpdateSignatures
        healthy            = $ok
    } | ConvertTo-Json -Depth 4 -Compress

    if ($ok) {
        exit 0
    }
    exit 1
}
catch {
    Write-Error "Microsoft Defender remediation failed: $($_.Exception.Message)"
    exit 1
}
