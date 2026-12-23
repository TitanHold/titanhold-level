<#
.SYNOPSIS
    Audits BitLocker volume protection and key protector TYPES without printing recovery passwords.
.DESCRIPTION
    Never emits plaintext recovery passwords to stdout/logs. Verifies encryption percentage,
    protection status, and presence of a RecoveryPassword protector.
#>
[CmdletBinding()]
param()

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

try {
    if (-not (Get-Command -Name 'Get-BitLockerVolume' -ErrorAction SilentlyContinue)) {
        [ordered]@{
            timestamp = (Get-Date).ToUniversalTime().ToString('o')
            hostname  = $env:COMPUTERNAME
            available = $false
            reason    = 'Get-BitLockerVolume cmdlet unavailable'
        } | ConvertTo-Json -Depth 4 -Compress
        exit 2
    }

    $vols = @(Get-BitLockerVolume -ErrorAction Stop)
    $rows = New-Object System.Collections.Generic.List[object]
    $allCompliant = $true
    $osVolumeCount = 0

    foreach ($v in $vols) {
        $types = @($v.KeyProtector | ForEach-Object { [string]$_.KeyProtectorType })
        $hasRecovery = ($types -contains 'RecoveryPassword')
        $isProtected = ([string]$v.ProtectionStatus -eq 'On')
        $isFullyEncrypted = ([string]$v.VolumeStatus -eq 'FullyEncrypted') -and ($null -ne $v.EncryptionPercentage) -and ([double]$v.EncryptionPercentage -eq 100)
        if ($v.VolumeType -eq 'OperatingSystem') {
            $osVolumeCount++
            if (-not $isProtected -or -not $hasRecovery -or -not $isFullyEncrypted) {
                $allCompliant = $false
            }
        }
        $rows.Add([ordered]@{
                mount_point             = $v.MountPoint
                volume_type             = [string]$v.VolumeType
                protection_status       = [string]$v.ProtectionStatus
                volume_status           = [string]$v.VolumeStatus
                encryption_pct          = $v.EncryptionPercentage
                fully_encrypted         = $isFullyEncrypted
                protector_types         = $types
                has_recovery_protector  = $hasRecovery
            })
    }

    $reason = $null
    if ($osVolumeCount -eq 0) {
        $allCompliant = $false
        $reason = 'No OperatingSystem volume returned by Get-BitLockerVolume'
    }

    $report = [ordered]@{
        timestamp = (Get-Date).ToUniversalTime().ToString('o')
        hostname  = $env:COMPUTERNAME
        available = $true
        compliant = $allCompliant
        volumes   = $rows.ToArray()
        note      = 'Recovery key passwords are intentionally never emitted.'
    }
    if ($null -ne $reason) {
        $report['reason'] = $reason
    }
    $report | ConvertTo-Json -Depth 5 -Compress

    if ($allCompliant) {
        exit 0
    }
    exit 1
}
catch {
    Write-Error "BitLocker recovery status check failed: $($_.Exception.Message)"
    exit 1
}
