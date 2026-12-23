<#
.SYNOPSIS
    Audits baseline Windows security posture (BitLocker, Defender, Firewall, local Administrators).
.DESCRIPTION
    Read-only security audit script compatible with Windows PowerShell 5.1 and PowerShell 7+.
    Never prints recovery keys, passwords, or secrets. Handles missing modules gracefully.
#>
[CmdletBinding()]
param()

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

try {
    $bitlocker = $null
    try {
        if (Get-Command -Name 'Get-BitLockerVolume' -ErrorAction SilentlyContinue) {
            $bitlocker = @(Get-BitLockerVolume -ErrorAction Stop | ForEach-Object {
                    [ordered]@{
                        mount_point       = $_.MountPoint
                        protection_status = $_.ProtectionStatus.ToString()
                        volume_status     = $_.VolumeStatus.ToString()
                        encryption_pct    = $_.EncryptionPercentage
                    }
                })
        }
        else {
            $bitlocker = [ordered]@{ available = $false; reason = 'Get-BitLockerVolume cmdlet unavailable' }
        }
    }
    catch {
        $bitlocker = [ordered]@{ available = $false; error = $_.Exception.Message }
    }

    $defender = $null
    try {
        if (Get-Command -Name 'Get-MpComputerStatus' -ErrorAction SilentlyContinue) {
            $mp = Get-MpComputerStatus -ErrorAction Stop
            $defender = [ordered]@{
                available             = $true
                am_service_enabled    = $mp.AMServiceEnabled
                antivirus_enabled     = $mp.AntivirusEnabled
                realtime_enabled      = $mp.RealTimeProtectionEnabled
                signature_age_days    = $mp.AntivirusSignatureAge
                signature_last_update = if ($null -ne $mp.AntivirusSignatureLastUpdated) { $mp.AntivirusSignatureLastUpdated.ToUniversalTime().ToString('o') } else { $null }
            }
        }
        else {
            $defender = [ordered]@{ available = $false; reason = 'Get-MpComputerStatus cmdlet unavailable' }
        }
    }
    catch {
        $defender = [ordered]@{ available = $false; error = $_.Exception.Message }
    }

    $firewall = $null
    try {
        $firewall = @(Get-NetFirewallProfile -ErrorAction Stop | ForEach-Object {
                [ordered]@{
                    name    = $_.Name
                    enabled = [bool]$_.Enabled
                }
            })
    }
    catch {
        $firewall = [ordered]@{ available = $false; error = $_.Exception.Message }
    }

    $localAdmins = $null
    try {
        $members = @(Get-LocalGroupMember -SID 'S-1-5-32-544' -ErrorAction Stop)
        $localAdmins = [ordered]@{
            available     = $true
            lookup_method = 'LocalAccounts'
            member_count  = $members.Count
            principals    = @($members | ForEach-Object { $_.ObjectClass.ToString() + ':' + $_.PrincipalSource.ToString() })
        }
    }
    catch {
        $primaryErr = $_.Exception.Message
        try {
            $adminSidObj = New-Object System.Security.Principal.SecurityIdentifier('S-1-5-32-544')
            $adminGroupName = $adminSidObj.Translate([System.Security.Principal.NTAccount]).Value -replace '^[^\\]+\\', ''
            $adsiGroup = [ADSI]("WinNT://./$adminGroupName,group")
            $principals = New-Object System.Collections.Generic.List[string]
            $unresolvedCount = 0

            foreach ($m in @($adsiGroup.psbase.Invoke('Members'))) {
                $sidBytes = $m.GetType().InvokeMember('objectSid', 'GetProperty', $null, $m, $null)
                $sidObj = New-Object System.Security.Principal.SecurityIdentifier($sidBytes, 0)
                $memberClass = 'Unknown'
                try {
                    $memberClass = [string]($m.GetType().InvokeMember('Class', 'GetProperty', $null, $m, $null))
                }
                catch {
                    $null = $_
                }
                $principalSource = 'UnresolvedSID'
                try {
                    $null = $sidObj.Translate([System.Security.Principal.NTAccount]).Value
                    $principalSource = 'ADSI'
                }
                catch {
                    $null = $_
                    $unresolvedCount++
                }
                $principals.Add($memberClass + ':' + $principalSource)
            }

            $localAdmins = [ordered]@{
                available            = $true
                lookup_method        = 'ADSI_Fallback'
                unresolved_sid_count = $unresolvedCount
                member_count         = $principals.Count
                principals           = $principals.ToArray()
            }
        }
        catch {
            $localAdmins = [ordered]@{
                available = $false
                error     = "$primaryErr; ADSI fallback failed: $($_.Exception.Message)"
            }
        }
    }

    $posture = [ordered]@{
        timestamp    = (Get-Date).ToUniversalTime().ToString('o')
        hostname     = $env:COMPUTERNAME
        bitlocker    = $bitlocker
        defender     = $defender
        firewall     = $firewall
        local_admins = $localAdmins
    }

    $posture | ConvertTo-Json -Depth 6 -Compress
    exit 0
}
catch {
    Write-Error "Security posture audit failed: $($_.Exception.Message)"
    exit 1
}
