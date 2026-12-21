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
    else {
        $exportsRoot = [IO.Path]::GetFullPath((Join-Path -Path $repoRoot -ChildPath 'exports'))
        $exportsPrefix = $exportsRoot.TrimEnd([IO.Path]::DirectorySeparatorChar, [IO.Path]::AltDirectorySeparatorChar) + [IO.Path]::DirectorySeparatorChar
        $resolvedOut = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($OutputPath)
        $parentDir = Split-Path -Path $resolvedOut -Parent
        if (-not [string]::IsNullOrWhiteSpace($parentDir) -and -not (Test-Path -LiteralPath $parentDir -PathType Container)) {
            $null = New-Item -ItemType Directory -Path $parentDir -Force
        }
        if (-not $resolvedOut.StartsWith($exportsPrefix, [System.StringComparison]::OrdinalIgnoreCase)) {
            Write-Warning "OutputPath '$resolvedOut' is outside gitignored exports/; ensure exported device data is not committed to git."
        }
        $OutputPath = $resolvedOut
    }

    $utf8NoBom = New-Object System.Text.UTF8Encoding ($false)
    if ($Format -eq 'json') {
        $json = if ($devices.Count -eq 0) { '[]' } else { ConvertTo-Json -InputObject @($devices) -Depth 8 }
        [IO.File]::WriteAllText($OutputPath, $json, $utf8NoBom)
    }
    else {
        if ($devices.Count -eq 0) {
            [IO.File]::WriteAllText($OutputPath, '', $utf8NoBom)
        }
        else {
            $csvLines = $devices | ConvertTo-Csv -NoTypeInformation
            [IO.File]::WriteAllText($OutputPath, ($csvLines -join "`n") + "`n", $utf8NoBom)
        }
    }

    Write-Output "Exported $($devices.Count) device(s) to $OutputPath"
    exit 0
}
catch {
    Write-Error "Device export failed: $($_.Exception.Message)"
    exit 1
}
finally {
    if (Get-Command -Name 'Disconnect-LevelApi' -ErrorAction SilentlyContinue) {
        Disconnect-LevelApi
    }
}
