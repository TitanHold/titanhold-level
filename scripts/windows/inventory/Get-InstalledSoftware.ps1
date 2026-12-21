<#
.SYNOPSIS
    Inventories installed Windows software from 64-bit and 32-bit HKLM Uninstall registry keys.
.PARAMETER NameFilter
    Optional case-insensitive regex filter against DisplayName.
.PARAMETER MaxItems
    Maximum rows returned (1..1000, default: 200).
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $false)]
    [string]$NameFilter = '',

    [Parameter(Mandatory = $false)]
    [ValidateRange(1, 1000)]
    [int]$MaxItems = 200
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

try {
    $nameRegex = $null
    if ($NameFilter -ne '') {
        try {
            $nameRegex = New-Object System.Text.RegularExpressions.Regex($NameFilter, [System.Text.RegularExpressions.RegexOptions]::IgnoreCase, [TimeSpan]::FromSeconds(2))
        }
        catch {
            Write-Error "Invalid NameFilter regex '$NameFilter': $($_.Exception.Message)"
            exit 1
        }
    }

    $regPaths = @(
        'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*',
        'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*'
    )

    $seen = New-Object System.Collections.Generic.HashSet[string] ([StringComparer]::OrdinalIgnoreCase)
    $rows = New-Object System.Collections.Generic.List[object]

    $raw = @(Get-ItemProperty -Path $regPaths -ErrorAction SilentlyContinue)
    foreach ($item in $raw) {
        $nameProp = $item.PSObject.Properties['DisplayName']
        if ($null -eq $nameProp -or [string]::IsNullOrWhiteSpace([string]$nameProp.Value)) {
            continue
        }
        $displayName = ([string]$nameProp.Value).Trim()
        if ($null -ne $nameRegex -and -not $nameRegex.IsMatch($displayName)) {
            continue
        }
        $verProp = $item.PSObject.Properties['DisplayVersion']
        $pubProp = $item.PSObject.Properties['Publisher']
        $dateProp = $item.PSObject.Properties['InstallDate']
        $version = if ($null -ne $verProp) { [string]$verProp.Value } else { '' }
        $key = "$displayName|$version"
        if (-not $seen.Add($key)) {
            continue
        }

        $rows.Add([ordered]@{
                name         = $displayName
                version      = $version
                publisher    = if ($null -ne $pubProp) { [string]$pubProp.Value } else { '' }
                install_date = if ($null -ne $dateProp) { [string]$dateProp.Value } else { '' }
            })
    }

    $sorted = @($rows.ToArray() | Sort-Object -Property { $_.name })
    $limited = @($sorted | Select-Object -First $MaxItems)

    [ordered]@{
        timestamp   = (Get-Date).ToUniversalTime().ToString('o')
        hostname    = $env:COMPUTERNAME
        total_found = $sorted.Count
        returned    = $limited.Count
        software    = $limited
    } | ConvertTo-Json -Depth 5 -Compress
    exit 0
}
catch {
    Write-Error "Installed software inventory failed: $($_.Exception.Message)"
    exit 1
}
