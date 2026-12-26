<#
.SYNOPSIS
    Reports Level.io devices whose last_seen_at timestamp is older than DaysStale days.
.DESCRIPTION
    Solves stale-endpoint detection externally for devices that remain offline and never
    run scheduled endpoint automations. Writes JSON or CSV to gitignored exports/.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $false)]
    [ValidateRange(1, 3650)]
    [int]$DaysStale = 30,

    [Parameter(Mandatory = $false)]
    [ValidateSet('json', 'csv')]
    [string]$Format = 'json'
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
    Import-Module -Name ([IO.Path]::Combine($repoRoot, 'api', 'LevelRmm', 'LevelRmm.psd1')) -Force

    Connect-LevelApi
    $devices = @(Get-LevelDevice)
    $cutoff = (Get-Date).ToUniversalTime().AddDays(-$DaysStale)

    $stale = New-Object System.Collections.Generic.List[object]
    foreach ($d in $devices) {
        $seenProp = $d.PSObject.Properties['last_seen_at']
        if ($null -eq $seenProp -or [string]::IsNullOrWhiteSpace([string]$seenProp.Value)) {
            continue
        }
        $seenDto = [DateTimeOffset]::MinValue
        if ([DateTimeOffset]::TryParse([string]$seenProp.Value, [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::AssumeUniversal, [ref]$seenDto) -and $seenDto.UtcDateTime -lt $cutoff) {
            $tagsProp = $d.PSObject.Properties['tags']
            $tagList = if ($null -ne $tagsProp -and $null -ne $tagsProp.Value) { @($tagsProp.Value) } else { @() }
            $idProp = $d.PSObject.Properties['id']
            $hostProp = $d.PSObject.Properties['hostname']
            $stale.Add([pscustomobject]@{
                    id           = if ($null -ne $idProp) { $idProp.Value } else { $null }
                    hostname     = if ($null -ne $hostProp) { $hostProp.Value } else { $null }
                    last_seen_at = $seenDto.UtcDateTime.ToString('o')
                    days_offline = [math]::Round(((Get-Date).ToUniversalTime() - $seenDto.UtcDateTime).TotalDays, 1)
                    tags         = $tagList
                })
        }
    }

    $exportDir = Join-Path -Path $repoRoot -ChildPath 'exports'
    if (-not (Test-Path -LiteralPath $exportDir -PathType Container)) {
        $null = New-Item -ItemType Directory -Path $exportDir -Force
    }
    $stamp = (Get-Date).ToUniversalTime().ToString('yyyyMMdd-HHmmss')
    $outPath = Join-Path -Path $exportDir -ChildPath "stale-devices-$stamp.$Format"
    $utf8NoBom = New-Object System.Text.UTF8Encoding ($false)

    $rows = $stale.ToArray()
    if ($Format -eq 'json') {
        $json = if ($rows.Count -eq 0) { '[]' } else { ConvertTo-Json -InputObject @($rows) -Depth 4 }
        [IO.File]::WriteAllText($outPath, $json, $utf8NoBom)
    }
    else {
        if ($rows.Count -eq 0) {
            [IO.File]::WriteAllText($outPath, "id,hostname,last_seen_at,days_offline,tags`n", $utf8NoBom)
        }
        else {
            $csvRows = @($rows | ForEach-Object { ConvertTo-SafeCsvRow -InputObject $_ })
            $csv = $csvRows | ConvertTo-Csv -NoTypeInformation
            [IO.File]::WriteAllText($outPath, (($csv -join "`n") + "`n"), $utf8NoBom)
        }
    }

    Write-Output "Found $($rows.Count) stale device(s) (>= $DaysStale days). Exported to $outPath"
    exit 0
}
catch {
    Write-Error "Stale device report failed: $($_.Exception.Message)"
    exit 1
}
finally {
    if (Get-Command -Name 'Disconnect-LevelApi' -ErrorAction SilentlyContinue) {
        Disconnect-LevelApi
    }
}
