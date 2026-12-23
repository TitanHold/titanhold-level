<#
.SYNOPSIS
    Lists Level.io alerts via REST API v2 and prints a compact summary.
.DESCRIPTION
    Reads LEVEL_API_KEY from the environment and prints alerts (default: active) as JSON (default) or table.
.PARAMETER Status
    Alert status filter: active (default) or resolved.
.PARAMETER Format
    Output format: json (default) or table.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $false)]
    [ValidateSet('active', 'resolved')]
    [string]$Status = 'active',

    [Parameter(Mandatory = $false)]
    [ValidateSet('json', 'table')]
    [string]$Format = 'json'
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

try {
    $repoRoot = Split-Path -Path (Split-Path -Path $PSScriptRoot -Parent) -Parent
    $modulePath = Join-Path -Path $repoRoot -ChildPath 'api\LevelRmm\LevelRmm.psd1'
    Import-Module -Name $modulePath -Force

    Connect-LevelApi
    $alerts = @(Get-LevelAlert -Status $Status)

    if ($Format -eq 'table') {
        $alerts | Format-Table -AutoSize
    }
    else {
        if ($alerts.Count -eq 0) {
            '[]'
        }
        else {
            ConvertTo-Json -InputObject @($alerts) -Depth 6
        }
    }

    exit 0
}
catch {
    Write-Error "Alert report failed: $($_.Exception.Message)"
    exit 1
}
finally {
    if (Get-Command -Name 'Disconnect-LevelApi' -ErrorAction SilentlyContinue) {
        Disconnect-LevelApi
    }
}
