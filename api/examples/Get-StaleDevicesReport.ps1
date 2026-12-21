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

try {
    $repoRoot = Split-Path -Path (Split-Path -Path $PSScriptRoot -Parent) -Parent
    Import-Module -Name (Join-Path -Path $repoRoot -ChildPath 'api\LevelRmm\LevelRmm.psd1') -Force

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
            $stale.Add([pscustomobject]@{
                    id           = $d.id
                    hostname     = $d.hostname
                    last_seen_at = $seenDto.UtcDateTime.ToString('o')
                    days_offline = [math]::Round(((Get-Date).ToUniversalTime() - $seenDto.UtcDateTime).TotalDays, 1)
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
            [IO.File]::WriteAllText($outPath, "id,hostname,last_seen_at,days_offline`n", $utf8NoBom)
        }
        else {
            $csv = $rows | ConvertTo-Csv -NoTypeInformation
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
