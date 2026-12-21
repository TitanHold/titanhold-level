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

    $lookupMethod = 'LocalAccounts'
    $unresolvedCount = 0
    $rawMembers = New-Object System.Collections.Generic.List[object]

    try {
        foreach ($m in @(Get-LocalGroupMember -SID 'S-1-5-32-544' -ErrorAction Stop)) {
            $rawMembers.Add([pscustomobject]@{
                    Name            = [string]$m.Name
                    ObjectClass     = [string]$m.ObjectClass
                    PrincipalSource = [string]$m.PrincipalSource
                    SID             = [string]$m.SID
                    Unresolved      = $false
                })
        }
    }
    catch {
        $null = $_
        $rawMembers.Clear()
        $adminSidObj = New-Object System.Security.Principal.SecurityIdentifier('S-1-5-32-544')
        $adminGroupName = $adminSidObj.Translate([System.Security.Principal.NTAccount]).Value -replace '^[^\\]+\\', ''
        $adsiGroup = [ADSI]("WinNT://./$adminGroupName,group")
        $lookupMethod = 'ADSI_Fallback'

        foreach ($m in @($adsiGroup.psbase.Invoke('Members'))) {
            $sidBytes = $m.GetType().InvokeMember('objectSid', 'GetProperty', $null, $m, $null)
            $sidObj = New-Object System.Security.Principal.SecurityIdentifier($sidBytes, 0)
            $sidStr = $sidObj.Value
            $memberClass = 'Unknown'
            try {
                $memberClass = [string]($m.GetType().InvokeMember('Class', 'GetProperty', $null, $m, $null))
            }
            catch {
                $null = $_
            }
            $resolvedName = $sidStr
            $principalSource = 'UnresolvedSID'
            $isUnresolved = $true
            try {
                $resolvedName = $sidObj.Translate([System.Security.Principal.NTAccount]).Value
                $principalSource = 'ADSI'
                $isUnresolved = $false
            }
            catch {
                $null = $_
                $unresolvedCount++
            }

            $rawMembers.Add([pscustomobject]@{
                    Name            = $resolvedName
                    ObjectClass     = $memberClass
                    PrincipalSource = $principalSource
                    SID             = $sidStr
                    Unresolved      = $isUnresolved
                })
        }
    }

    $list = New-Object System.Collections.Generic.List[object]
    $unauthorized = New-Object System.Collections.Generic.List[string]

    foreach ($m in $rawMembers) {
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
                unresolved       = [bool]$m.Unresolved
                allowed          = $isAllowed
            })
    }

    $report = [ordered]@{
        timestamp            = (Get-Date).ToUniversalTime().ToString('o')
        hostname             = $env:COMPUTERNAME
        lookup_method        = $lookupMethod
        unresolved_sid_count = $unresolvedCount
        member_count         = $list.Count
        members              = $list.ToArray()
        unauthorized_count   = $unauthorized.Count
        unauthorized         = $unauthorized.ToArray()
        compliant            = ($unauthorized.Count -eq 0)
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
