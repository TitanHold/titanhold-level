<#
.SYNOPSIS
    Queries Level.io tenant audit activities via REST API v2 (/v2/activities).
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $false)][string]$Category,
    [Parameter(Mandatory = $false)][string]$SourceType,
    [Parameter(Mandatory = $false)][string]$DateFrom,
    [Parameter(Mandatory = $false)][string]$DateTo,
    [Parameter(Mandatory = $false)][ValidateSet('json', 'table')][string]$Format = 'json'
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

try {
    $repoRoot = Split-Path -Path (Split-Path -Path $PSScriptRoot -Parent) -Parent
    Import-Module -Name ([IO.Path]::Combine($repoRoot, 'api', 'LevelRmm', 'LevelRmm.psd1')) -Force

    Connect-LevelApi
    $params = @{}
    if ($Category) { $params['Category'] = $Category }
    if ($SourceType) { $params['SourceType'] = $SourceType }
    if ($DateFrom) { $params['DateFrom'] = $DateFrom }
    if ($DateTo) { $params['DateTo'] = $DateTo }
    $activities = @(Get-LevelActivity @params)

    if ($Format -eq 'table') {
        $activities | Format-Table -AutoSize
    }
    else {
        if ($activities.Count -eq 0) {
            '[]'
        }
        else {
            ConvertTo-Json -InputObject @($activities) -Depth 6
        }
    }

    exit 0
}
catch {
    Write-Error "Activity audit report failed: $($_.Exception.Message)"
    exit 1
}
finally {
    if (Get-Command -Name 'Disconnect-LevelApi' -ErrorAction SilentlyContinue) {
        Disconnect-LevelApi
    }
}
