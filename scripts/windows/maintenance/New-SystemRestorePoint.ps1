<#
.SYNOPSIS
    Enables System Restore on the system drive if needed and creates a restore point.
.PARAMETER Description
    Restore point description label (validated safe characters).
.PARAMETER DryRun
    Report planned action without changing System Restore state.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $false)]
    [string]$Description = 'Level.io Pre-Maintenance Restore Point',

    [Parameter(Mandatory = $false)]
    [switch]$DryRun
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

try {
    $cleanDesc = ($Description -replace '[^A-Za-z0-9 _.\-]', '').Trim()
    if ([string]::IsNullOrWhiteSpace($cleanDesc)) {
        Write-Error 'Description must contain alphanumeric characters.'
        exit 1
    }
    if ($cleanDesc.Length -gt 80) {
        $cleanDesc = $cleanDesc.Substring(0, 80)
    }

    $driveRoot = "$($env:SystemDrive)\"
    $productType = (Get-CimInstance -ClassName 'Win32_OperatingSystem' -ErrorAction Stop).ProductType
    if ($productType -ne 1) {
        [ordered]@{
            timestamp = (Get-Date).ToUniversalTime().ToString('o')
            hostname  = $env:COMPUTERNAME
            drive     = $driveRoot
            supported = $false
            status    = 'unsupported_on_server'
        } | ConvertTo-Json -Depth 4 -Compress
        exit 0
    }

    if ($DryRun) {
        [ordered]@{
            timestamp   = (Get-Date).ToUniversalTime().ToString('o')
            hostname    = $env:COMPUTERNAME
            drive       = $driveRoot
            description = $cleanDesc
            dry_run     = $true
        } | ConvertTo-Json -Depth 4 -Compress
        exit 0
    }

    Enable-ComputerRestore -Drive $driveRoot -ErrorAction Stop
    $beforePoints = @(Get-ComputerRestorePoint -ErrorAction SilentlyContinue)
    $maxBefore = 0
    foreach ($pt in $beforePoints) {
        if ($null -ne $pt -and [int]$pt.SequenceNumber -gt $maxBefore) {
            $maxBefore = [int]$pt.SequenceNumber
        }
    }

    Checkpoint-Computer -Description $cleanDesc -RestorePointType 'MODIFY_SETTINGS' -ErrorAction Stop

    $afterPoints = @(Get-ComputerRestorePoint -ErrorAction SilentlyContinue)
    $maxAfter = $maxBefore
    foreach ($pt in $afterPoints) {
        if ($null -ne $pt -and [int]$pt.SequenceNumber -gt $maxAfter) {
            $maxAfter = [int]$pt.SequenceNumber
        }
    }
    $rpStatus = if ($maxAfter -gt $maxBefore) { 'created' } else { 'throttled_24h_limit' }

    [ordered]@{
        timestamp   = (Get-Date).ToUniversalTime().ToString('o')
        hostname    = $env:COMPUTERNAME
        drive       = $driveRoot
        description = $cleanDesc
        supported   = $true
        status      = $rpStatus
    } | ConvertTo-Json -Depth 4 -Compress
    exit 0
}
catch {
    Write-Error "System restore point creation failed: $($_.Exception.Message)"
    exit 1
}
