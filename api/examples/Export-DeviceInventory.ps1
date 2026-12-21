<#
.SYNOPSIS
    Exports Level.io device inventory to the gitignored exports/ directory.
.DESCRIPTION
    Reads LEVEL_API_KEY from the environment, paginates /v2/devices, and writes JSON or CSV.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $false)]
    [ValidateSet('json', 'csv')]
    [string]$Format = 'json',

    [Parameter(Mandatory = $false)]
    [string]$OutputPath
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

try {
    $repoRoot = Split-Path -Path (Split-Path -Path $PSScriptRoot -Parent) -Parent
    $modulePath = Join-Path -Path $repoRoot -ChildPath 'api\LevelRmm\LevelRmm.psd1'
    Import-Module -Name $modulePath -Force

    Connect-LevelApi
    $devices = @(Get-LevelDevice)

    if ([string]::IsNullOrWhiteSpace($OutputPath)) {
        $exportDir = Join-Path -Path $repoRoot -ChildPath 'exports'
        if (-not (Test-Path -LiteralPath $exportDir -PathType Container)) {
            $null = New-Item -ItemType Directory -Path $exportDir -Force
        }
        $stamp = (Get-Date).ToUniversalTime().ToString('yyyyMMdd-HHmmss')
        $OutputPath = Join-Path -Path $exportDir -ChildPath "devices-$stamp.$Format"
    }

    $utf8NoBom = New-Object System.Text.UTF8Encoding ($false)
    if ($Format -eq 'json') {
        $json = $devices | ConvertTo-Json -Depth 8
        [IO.File]::WriteAllText($OutputPath, $json, $utf8NoBom)
    }
    else {
        $csvLines = $devices | ConvertTo-Csv -NoTypeInformation
        [IO.File]::WriteAllText($OutputPath, ($csvLines -join "`n") + "`n", $utf8NoBom)
    }

    Write-Output "Exported $($devices.Count) device(s) to $OutputPath"
    Disconnect-LevelApi
    exit 0
}
catch {
    Disconnect-LevelApi
    Write-Error "Device export failed: $($_.Exception.Message)"
    exit 1
}
