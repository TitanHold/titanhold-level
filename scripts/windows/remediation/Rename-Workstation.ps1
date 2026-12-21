<#
.SYNOPSIS
    Validates and renames a Windows workstation without forcing an immediate reboot.
.PARAMETER NewName
    Target NetBIOS-compliant computer name (1-15 alphanumeric/hyphen chars, not all digits, no leading/trailing hyphen).
.PARAMETER DryRun
    Validate target name and report whether a rename would occur.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [string]$NewName,

    [Parameter(Mandatory = $false)]
    [switch]$DryRun
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

try {
    $target = $NewName.Trim().ToUpperInvariant()
    if ($target -notmatch '^[A-Z0-9]([A-Z0-9\-]{0,13}[A-Z0-9])?$' -or $target -match '^[0-9]+$') {
        Write-Error "Invalid Windows hostname '$NewName'. Must be 1-15 chars (A-Z, 0-9, hyphen), not all numeric."
        exit 1
    }

    $current = $env:COMPUTERNAME.ToUpperInvariant()
    if ($current -eq $target) {
        [ordered]@{
            timestamp       = (Get-Date).ToUniversalTime().ToString('o')
            current_name    = $current
            target_name     = $target
            reboot_required = $false
            status          = 'already_named'
        } | ConvertTo-Json -Depth 4 -Compress
        exit 0
    }

    if ($DryRun) {
        [ordered]@{
            timestamp       = (Get-Date).ToUniversalTime().ToString('o')
            current_name    = $current
            target_name     = $target
            would_rename    = $true
            reboot_required = $true
            dry_run         = $true
        } | ConvertTo-Json -Depth 4 -Compress
        exit 0
    }

    Rename-Computer -NewName $target -Force -ErrorAction Stop
    [ordered]@{
        timestamp       = (Get-Date).ToUniversalTime().ToString('o')
        previous_name   = $current
        target_name     = $target
        reboot_required = $true
        status          = 'renamed_pending_reboot'
    } | ConvertTo-Json -Depth 4 -Compress
    exit 0
}
catch {
    Write-Error "Workstation rename failed: $($_.Exception.Message)"
    exit 1
}
