<#
.SYNOPSIS
    Audits local Administrators group (SID S-1-5-32-544) and flags unexpected principals.
.PARAMETER AllowedPrincipals
    Comma-separated allowlist of permitted principal names (case-insensitive exact match on DOMAIN\Account or SID; bare leaf name matches local accounts only).
.PARAMETER AllowEmptyBaseline
    Allow inventory-only execution (exit 0) when -AllowedPrincipals is omitted or empty; otherwise fails closed with exit 1.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $false)]
    [string]$AllowedPrincipals = '',

    [Parameter(Mandatory = $false)]
    [switch]$AllowEmptyBaseline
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

    $baselineConfigured = ($allowed.Count -gt 0)
    $localPrefixPattern = '^' + [regex]::Escape($env:COMPUTERNAME) + '\\'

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
        $sourceStr = [string]$m.PrincipalSource
        $isLocalAccount = (-not [bool]$m.Unresolved) -and (
            ($sourceStr -ieq 'Local') -or
            (($sourceStr -ieq 'ADSI') -and ($fullName -match $localPrefixPattern -or (-not $fullName.Contains('\'))))
        )

        $isAllowed = $false
        if ($baselineConfigured) {
            # Domain/AzureAD/MicrosoftAccount/unresolved principals must match exact DOMAIN\Account or SID.
            $isAllowed = $allowed.Contains($fullName) -or $allowed.Contains([string]$m.SID) -or ($isLocalAccount -and $allowed.Contains($leafName))
            if (-not $isAllowed) {
                $unauthorized.Add($fullName)
            }
        }
        elseif ($AllowEmptyBaseline) {
            $isAllowed = $null
        }

        $list.Add([ordered]@{
                name             = $fullName
                object_class     = [string]$m.ObjectClass
                principal_source = $sourceStr
                is_local         = $isLocalAccount
                sid              = [string]$m.SID
                unresolved       = [bool]$m.Unresolved
                allowed          = $isAllowed
            })
    }

    $compliant = if ($baselineConfigured) {
        ($unauthorized.Count -eq 0)
    }
    elseif ($AllowEmptyBaseline) {
        $null
    }
    else {
        $false
    }

    if (-not $baselineConfigured -and -not $AllowEmptyBaseline) {
        Write-Warning 'No -AllowedPrincipals baseline configured; failing closed (pass -AllowEmptyBaseline for inventory-only runs).'
    }

    $report = [ordered]@{
        timestamp            = (Get-Date).ToUniversalTime().ToString('o')
        hostname             = $env:COMPUTERNAME
        lookup_method        = $lookupMethod
        baseline_configured  = $baselineConfigured
        allow_empty_baseline = [bool]$AllowEmptyBaseline
        unresolved_sid_count = $unresolvedCount
        member_count         = $list.Count
        members              = $list.ToArray()
        unauthorized_count   = $unauthorized.Count
        unauthorized         = $unauthorized.ToArray()
        compliant            = $compliant
    }

    $report | ConvertTo-Json -Depth 5 -Compress
    if (-not $baselineConfigured -and -not $AllowEmptyBaseline) {
        exit 1
    }
    if ($unauthorized.Count -gt 0) {
        exit 1
    }
    exit 0
}
catch {
    Write-Error "Local admin audit failed: $($_.Exception.Message)"
    exit 1
}
