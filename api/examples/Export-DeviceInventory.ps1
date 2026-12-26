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

function ConvertTo-SafeCsvRow {
    param([Parameter(Mandatory = $true)]$InputObject)

    $row = [ordered]@{}
    foreach ($prop in $InputObject.PSObject.Properties) {
        $val = $prop.Value
        $strVal = if ($null -eq $val) {
            ''
        }
        elseif (($val -is [System.Collections.IEnumerable]) -and -not ($val -is [string]) -and -not ($val -is [System.Collections.IDictionary])) {
            $items = New-Object System.Collections.Generic.List[string]
            foreach ($entry in @($val)) {
                if ($null -eq $entry) {
                    continue
                }
                if (($entry -is [string]) -or $entry.GetType().IsPrimitive -or ($entry -is [decimal])) {
                    $items.Add([string]$entry)
                }
                elseif ($null -ne $entry.PSObject.Properties['name'] -and -not [string]::IsNullOrWhiteSpace([string]$entry.name)) {
                    $items.Add([string]$entry.name)
                }
                else {
                    $items.Add(($entry | ConvertTo-Json -Depth 4 -Compress))
                }
            }
            $items.ToArray() -join ';'
        }
        elseif (($val -is [string]) -or $val.GetType().IsPrimitive -or ($val -is [decimal]) -or ($val -is [datetime]) -or ($val -is [datetimeoffset])) {
            [string]$val
        }
        else {
            $val | ConvertTo-Json -Depth 4 -Compress
        }

        if ($strVal -match '^[\s]*[=+\-@|]' -or $strVal -match '[\r\n][\s]*[=+\-@|]') {
            $strVal = "'" + $strVal
        }
        $row[$prop.Name] = $strVal
    }
    return [pscustomobject]$row
}

try {
    $repoRoot = Split-Path -Path (Split-Path -Path $PSScriptRoot -Parent) -Parent
    $modulePath = [IO.Path]::Combine($repoRoot, 'api', 'LevelRmm', 'LevelRmm.psd1')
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
            $csvRows = @($devices | ForEach-Object { ConvertTo-SafeCsvRow -InputObject $_ })
            $allColumns = New-Object 'System.Collections.Generic.List[string]'
            $seenColumns = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::Ordinal)
            foreach ($r in $csvRows) {
                foreach ($p in $r.PSObject.Properties) {
                    if ($seenColumns.Add($p.Name)) {
                        $allColumns.Add($p.Name)
                    }
                }
            }
            $normalizedRows = @(foreach ($r in $csvRows) {
                    $ordered = [ordered]@{}
                    foreach ($col in $allColumns) {
                        $prop = $r.PSObject.Properties[$col]
                        $ordered[$col] = if ($null -ne $prop) { $prop.Value } else { '' }
                    }
                    [pscustomobject]$ordered
                })
            $csvLines = $normalizedRows | ConvertTo-Csv -NoTypeInformation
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
