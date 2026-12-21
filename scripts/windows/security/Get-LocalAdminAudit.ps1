<#
.SYNOPSIS
    Audits local Administrators group (SID S-1-5-32-544) and flags unexpected principals.
.PARAMETER AllowedPrincipals
    Optional comma-separated allowlist of permitted principal names (case-insensitive substring/exact match on leaf name or full name).
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $false)]
    [string]$AllowedPrincipals = ''
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

try {
    $allowed = New-Object System.Collections.Generic.HashSet[string] ([StringComparer]::OrdinalIgnoreCase)
    if (-not [string]::IsNullOrWhiteSpace($AllowedPrincipals)) {
        foreach ($entry in ($AllowedPrincipals -split ',')) {
            $trimmed = $entry.Trim()
            if ($trimmed -ne '') {
                $null = $allowed.Add($trimmed)
            }
        }
    }

    $members = @(Get-LocalGroupMember -SID 'S-1-5-32-544' -ErrorAction Stop)
    $list = New-Object System.Collections.Generic.List[object]
    $unauthorized = New-Object System.Collections.Generic.List[string]

    foreach ($m in $members) {
        $fullName = [string]$m.Name
        $leafName = if ($fullName -match '\\([^\\]+)$') { $Matches[1] } else { $fullName }
        $isAllowed = $true
        if ($allowed.Count -gt 0) {
            $isAllowed = $allowed.Contains($fullName) -or $allowed.Contains($leafName) -or $allowed.Contains([string]$m.SID)
            if (-not $isAllowed) {
                $unauthorized.Add($fullName)
            }
        }

        $list.Add([ordered]@{
                name             = $fullName
                object_class     = [string]$m.ObjectClass
                principal_source = [string]$m.PrincipalSource
                sid              = [string]$m.SID
                allowed          = $isAllowed
            })
    }

    $report = [ordered]@{
        timestamp          = (Get-Date).ToUniversalTime().ToString('o')
        hostname           = $env:COMPUTERNAME
        member_count       = $list.Count
        members            = $list.ToArray()
        unauthorized_count = $unauthorized.Count
        unauthorized       = $unauthorized.ToArray()
        compliant          = ($unauthorized.Count -eq 0)
    }

    $report | ConvertTo-Json -Depth 5 -Compress
    if ($unauthorized.Count -gt 0) {
        exit 1
    }
    exit 0
}
catch {
    Write-Error "Local admin audit failed: $($_.Exception.Message)"
    exit 1
}
