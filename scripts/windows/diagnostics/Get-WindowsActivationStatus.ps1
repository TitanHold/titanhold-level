<#
.SYNOPSIS
    Checks Windows OS license activation status via SoftwareLicensingProduct CIM class.
.DESCRIPTION
    Read-only diagnostic script compatible with Windows PowerShell 5.1 and 7+.
#>
[CmdletBinding()]
param()

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

try {
    $products = @(Get-CimInstance -ClassName 'SoftwareLicensingProduct' `
            -Filter "ApplicationID = '55c92734-d682-4d71-983e-d6ec3f16059f' AND PartialProductKey IS NOT NULL" `
            -ErrorAction Stop)

    $statusMap = @{
        0 = 'Unlicensed'
        1 = 'Licensed'
        2 = 'OOBGrace'
        3 = 'OOTGrace'
        4 = 'NonGenuineGrace'
        5 = 'Notification'
        6 = 'ExtendedGrace'
    }

    $items = New-Object System.Collections.Generic.List[object]
    $isActivated = $false

    foreach ($p in $products) {
        $code = [int]$p.LicenseStatus
        $label = if ($statusMap.ContainsKey($code)) { $statusMap[$code] } else { "Unknown($code)" }
        if ($code -eq 1) {
            $isActivated = $true
        }
        $items.Add([ordered]@{
                name                = $p.Name
                license_status_code = $code
                license_status      = $label
                partial_key         = $p.PartialProductKey
            })
    }

    [ordered]@{
        timestamp = (Get-Date).ToUniversalTime().ToString('o')
        hostname  = $env:COMPUTERNAME
        activated = $isActivated
        licenses  = $items.ToArray()
    } | ConvertTo-Json -Depth 5 -Compress

    if ($isActivated) {
        exit 0
    }
    exit 1
}
catch {
    Write-Error "Windows activation check failed: $($_.Exception.Message)"
    exit 1
}
