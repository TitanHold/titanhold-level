<#
.SYNOPSIS
    Ensures Microsoft Defender real-time protection is enabled and optionally updates signatures.
.PARAMETER UpdateSignatures
    Also invoke Update-MpSignature after verifying real-time protection.
.PARAMETER CheckOnly
    Read-only health check: exit 0 when Defender is healthy, exit 1 when unhealthy.
.PARAMETER DryRun
    Report current Defender state without modifying preferences or updating signatures.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $false)]
    [switch]$UpdateSignatures,

    [Parameter(Mandatory = $false)]
    [switch]$CheckOnly,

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
    $beforeHealthy = [bool]$before.AMServiceEnabled -and [bool]$before.AntivirusEnabled -and [bool]$before.RealTimeProtectionEnabled

    if ($DryRun) {
        [ordered]@{
            timestamp          = (Get-Date).ToUniversalTime().ToString('o')
            hostname           = $env:COMPUTERNAME
            am_service_enabled = $before.AMServiceEnabled
            antivirus_enabled  = $before.AntivirusEnabled
            realtime_enabled   = $before.RealTimeProtectionEnabled
            signature_age_days = $before.AntivirusSignatureAge
            would_update_sigs  = [bool]$UpdateSignatures
            healthy            = $beforeHealthy
            dry_run            = $true
        } | ConvertTo-Json -Depth 4 -Compress
        exit 0
    }

    if ($CheckOnly) {
        [ordered]@{
            timestamp          = (Get-Date).ToUniversalTime().ToString('o')
            hostname           = $env:COMPUTERNAME
            am_service_enabled = $before.AMServiceEnabled
            antivirus_enabled  = $before.AntivirusEnabled
            realtime_enabled   = $before.RealTimeProtectionEnabled
            signature_age_days = $before.AntivirusSignatureAge
            healthy            = $beforeHealthy
            check_only         = $true
        } | ConvertTo-Json -Depth 4 -Compress
        if ($beforeHealthy) {
            exit 0
        }
        exit 1
    }

    if (-not $before.RealTimeProtectionEnabled) {
        Set-MpPreference -DisableRealtimeMonitoring $false -ErrorAction Stop
    }

    if ($UpdateSignatures) {
        Update-MpSignature -ErrorAction Stop
    }

    $after = Get-MpComputerStatus -ErrorAction Stop
    $ok = [bool]$after.AMServiceEnabled -and [bool]$after.AntivirusEnabled -and [bool]$after.RealTimeProtectionEnabled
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
