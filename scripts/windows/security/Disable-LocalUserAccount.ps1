<#
.SYNOPSIS
    Disables a specified local Windows user account with built-in safety guards.
.DESCRIPTION
    Refuses to disable protected built-in accounts by name and SID/RID (S-1-5-18/19/20,
    service/virtual SID prefixes, and RIDs 500/501/503/504). Accepts Unicode/accented local
    usernames while blocking invalid SAM characters. Optionally removes the user from local
    Administrators (S-1-5-32-544) with an ADSI fallback when orphaned principals prevent
    Remove-LocalGroupMember from succeeding.
.PARAMETER UserName
    Local account name to disable.
.PARAMETER RemoveFromAdministrators
    Also remove the account from the local Administrators group if present.
.PARAMETER DryRun
    Report current account state without modifying it.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [string]$UserName,

    [Parameter(Mandatory = $false)]
    [switch]$RemoveFromAdministrators,

    [Parameter(Mandatory = $false)]
    [switch]$DryRun
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

try {
    $cleanUser = $UserName.Trim()
    if ([string]::IsNullOrWhiteSpace($cleanUser) -or $cleanUser.Length -gt 64 -or $cleanUser -match '[\x00-\x1F"/\\\[\]:;\|=,\+\*\?<>]') {
        Write-Error "Invalid UserName format: '$cleanUser'."
        exit 1
    }

    $protected = @('Administrator', 'Guest', 'DefaultAccount', 'WDAGUtilityAccount', 'SYSTEM')
    if ($protected -contains $cleanUser) {
        Write-Error "Refusing to disable protected built-in account '$cleanUser'."
        exit 1
    }

    $account = Get-LocalUser -Name $cleanUser -ErrorAction SilentlyContinue
    if ($null -eq $account) {
        [ordered]@{
            timestamp = (Get-Date).ToUniversalTime().ToString('o')
            hostname  = $env:COMPUTERNAME
            user_name = $cleanUser
            status    = 'not_found'
        } | ConvertTo-Json -Depth 4 -Compress
        exit 2
    }

    $acctSid = [string]$account.SID
    if ($acctSid -match '^S-1-5-(18|19|20|80-|82-|83-|90-|96-)' -or $acctSid -match '-(500|501|503|504)$') {
        Write-Error "Refusing to disable protected built-in account '$($account.Name)' (SID: $acctSid)."
        exit 1
    }

    if ($DryRun) {
        [ordered]@{
            timestamp = (Get-Date).ToUniversalTime().ToString('o')
            hostname  = $env:COMPUTERNAME
            user_name = $account.Name
            enabled   = [bool]$account.Enabled
            dry_run   = $true
        } | ConvertTo-Json -Depth 4 -Compress
        exit 0
    }

    $wasEnabled = [bool]$account.Enabled
    if ($wasEnabled) {
        Disable-LocalUser -Name $account.Name -ErrorAction Stop
    }

    $removedFromAdmin = $false
    if ($RemoveFromAdministrators) {
        try {
            Remove-LocalGroupMember -SID 'S-1-5-32-544' -Member $account.SID -ErrorAction Stop
            $removedFromAdmin = $true
        }
        catch {
            $exType = $_.Exception.GetType().FullName
            $fqId = [string]$_.FullyQualifiedErrorId
            if ($exType -eq 'Microsoft.PowerShell.Commands.MemberNotFoundException' -or $fqId -match 'MemberNotFound') {
                $removedFromAdmin = $false
            }
            else {
                $adminSidObj = New-Object System.Security.Principal.SecurityIdentifier('S-1-5-32-544')
                $adminGroupName = $adminSidObj.Translate([System.Security.Principal.NTAccount]).Value -replace '^[^\\]+\\', ''
                $adsiGroup = [ADSI]("WinNT://./$adminGroupName,group")
                foreach ($m in @($adsiGroup.psbase.Invoke('Members'))) {
                    $sidBytes = $m.GetType().InvokeMember('objectSid', 'GetProperty', $null, $m, $null)
                    $mSid = (New-Object System.Security.Principal.SecurityIdentifier($sidBytes, 0)).Value
                    if ($mSid -eq $acctSid) {
                        $mPath = $m.GetType().InvokeMember('ADsPath', 'GetProperty', $null, $m, $null)
                        $null = $adsiGroup.psbase.Invoke('Remove', @($mPath))
                        $removedFromAdmin = $true
                        break
                    }
                }
            }
        }
    }

    $after = Get-LocalUser -Name $account.Name -ErrorAction Stop
    [ordered]@{
        timestamp          = (Get-Date).ToUniversalTime().ToString('o')
        hostname           = $env:COMPUTERNAME
        user_name          = $after.Name
        was_enabled        = $wasEnabled
        enabled            = [bool]$after.Enabled
        removed_from_admin = $removedFromAdmin
        status             = 'disabled'
    } | ConvertTo-Json -Depth 4 -Compress
    exit 0
}
catch {
    Write-Error "Local account disable failed: $($_.Exception.Message)"
    exit 1
}
