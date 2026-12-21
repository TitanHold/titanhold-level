<#
.SYNOPSIS
    Disables a specified local Windows user account with built-in safety guards.
.DESCRIPTION
    Refuses to disable protected built-in accounts (Administrator, Guest, DefaultAccount,
    WDAGUtilityAccount, SYSTEM) unless handled out-of-band. Optionally removes the user
    from local Administrators (S-1-5-32-544).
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
    if ($cleanUser -notmatch '^[A-Za-z0-9_.\- ]{1,64}$') {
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
        $adminMatch = @(Get-LocalGroupMember -SID 'S-1-5-32-544' -ErrorAction SilentlyContinue |
            Where-Object { $_.SID -eq $account.SID })
        if ($adminMatch.Count -gt 0) {
            Remove-LocalGroupMember -SID 'S-1-5-32-544' -Member $account.SID -ErrorAction Stop
            $removedFromAdmin = $true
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
