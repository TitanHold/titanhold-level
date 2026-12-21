<#
.SYNOPSIS
    Lists Level.io OS updates/patches via REST API v2 (/v2/updates).
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $false)][string]$DeviceId,
    [Parameter(Mandatory = $false)][string]$Status,
    [Parameter(Mandatory = $false)][string]$Category,
    [Parameter(Mandatory = $false)][ValidateSet('json', 'table')][string]$Format = 'json'
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

try {
    $repoRoot = Split-Path -Path (Split-Path -Path $PSScriptRoot -Parent) -Parent
    Import-Module -Name (Join-Path -Path $repoRoot -ChildPath 'api\LevelRmm\LevelRmm.psd1') -Force

    Connect-LevelApi
    $params = @{}
    if ($DeviceId) { $params['DeviceId'] = $DeviceId }
    if ($Status) { $params['Status'] = $Status }
    if ($Category) { $params['Category'] = $Category }
    $updates = @(Get-LevelUpdate @params)

    if ($Format -eq 'table') {
        $updates | Format-Table -AutoSize
    }
    else {
        if ($updates.Count -eq 0) {
            '[]'
        }
        else {
            ConvertTo-Json -InputObject @($updates) -Depth 6
        }
    }

    exit 0
}
catch {
    Write-Error "Updates report failed: $($_.Exception.Message)"
    exit 1
}
finally {
    if (Get-Command -Name 'Disconnect-LevelApi' -ErrorAction SilentlyContinue) {
        Disconnect-LevelApi
    }
}
