<#
.SYNOPSIS
    Reports local Windows user accounts, enabled status, password settings, and last logon.
.DESCRIPTION
    Read-only inventory script compatible with Windows PowerShell 5.1 and 7+.
#>
[CmdletBinding()]
param()

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

try {
    $adminSids = New-Object System.Collections.Generic.HashSet[string] ([StringComparer]::OrdinalIgnoreCase)
    $adminLookupMethod = 'LocalAccounts'
    $adminLookupDegraded = $false
    try {
        foreach ($m in @(Get-LocalGroupMember -SID 'S-1-5-32-544' -ErrorAction Stop)) {
            $null = $adminSids.Add([string]$m.SID)
        }
    }
    catch {
        $null = $_
        $adminSids.Clear()
        try {
            $adminSidObj = New-Object System.Security.Principal.SecurityIdentifier('S-1-5-32-544')
            $adminGroupName = $adminSidObj.Translate([System.Security.Principal.NTAccount]).Value -replace '^[^\\]+\\', ''
            $adsiGroup = [ADSI]("WinNT://./$adminGroupName,group")
            foreach ($m in @($adsiGroup.psbase.Invoke('Members'))) {
                $sidBytes = $m.GetType().InvokeMember('objectSid', 'GetProperty', $null, $m, $null)
                $mSid = (New-Object System.Security.Principal.SecurityIdentifier($sidBytes, 0)).Value
                $null = $adminSids.Add($mSid)
            }
            $adminLookupMethod = 'ADSI_Fallback'
        }
        catch {
            $null = $_
            $adminLookupMethod = 'Failed'
            $adminLookupDegraded = $true
        }
    }

    $users = @(Get-LocalUser -ErrorAction Stop)
    $rows = New-Object System.Collections.Generic.List[object]
    foreach ($u in $users) {
        $rows.Add([ordered]@{
                name                 = $u.Name
                enabled              = [bool]$u.Enabled
                is_admin             = if ($adminLookupDegraded) { $null } else { $adminSids.Contains([string]$u.SID) }
                password_required    = [bool]$u.PasswordRequired
                password_expires     = if ($null -ne $u.PasswordExpires) { $u.PasswordExpires.ToUniversalTime().ToString('o') } else { $null }
                last_logon           = if ($null -ne $u.LastLogon) { $u.LastLogon.ToUniversalTime().ToString('o') } else { $null }
                principal_source     = [string]$u.PrincipalSource
            })
    }

    [ordered]@{
        timestamp             = (Get-Date).ToUniversalTime().ToString('o')
        hostname              = $env:COMPUTERNAME
        admin_lookup_method   = $adminLookupMethod
        admin_lookup_degraded = $adminLookupDegraded
        user_count            = $rows.Count
        users                 = $rows.ToArray()
    } | ConvertTo-Json -Depth 5 -Compress
    exit 0
}
catch {
    Write-Error "Local user report failed: $($_.Exception.Message)"
    exit 1
}
