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
    try {
        foreach ($m in @(Get-LocalGroupMember -SID 'S-1-5-32-544' -ErrorAction Stop)) {
            $null = $adminSids.Add([string]$m.SID)
        }
    }
    catch {
        $null = $_
    }

    $users = @(Get-LocalUser -ErrorAction Stop)
    $rows = New-Object System.Collections.Generic.List[object]
    foreach ($u in $users) {
        $rows.Add([ordered]@{
                name                 = $u.Name
                enabled              = [bool]$u.Enabled
                is_admin             = $adminSids.Contains([string]$u.SID)
                password_required    = [bool]$u.PasswordRequired
                password_expires     = if ($null -ne $u.PasswordExpires) { $u.PasswordExpires.ToUniversalTime().ToString('o') } else { $null }
                last_logon           = if ($null -ne $u.LastLogon) { $u.LastLogon.ToUniversalTime().ToString('o') } else { $null }
                principal_source     = [string]$u.PrincipalSource
            })
    }

    [ordered]@{
        timestamp  = (Get-Date).ToUniversalTime().ToString('o')
        hostname   = $env:COMPUTERNAME
        user_count = $rows.Count
        users      = $rows.ToArray()
    } | ConvertTo-Json -Depth 5 -Compress
    exit 0
}
catch {
    Write-Error "Local user report failed: $($_.Exception.Message)"
    exit 1
}
