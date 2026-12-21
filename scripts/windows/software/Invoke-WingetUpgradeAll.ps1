<#
.SYNOPSIS
    Lists or upgrades outdated WinGet packages, resolving winget.exe cleanly under LOCAL SYSTEM.
.PARAMETER DryRun
    List available upgrades without installing updates (recommended before unattended runs).
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $false)]
    [switch]$DryRun
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

function Resolve-WingetPath {
    $cmd = Get-Command -Name 'winget.exe' -ErrorAction SilentlyContinue
    if ($null -ne $cmd -and (Test-Path -LiteralPath $cmd.Source -PathType Leaf)) {
        return $cmd.Source
    }

    $windowsAppsRoot = Join-Path -Path $env:ProgramFiles -ChildPath 'WindowsApps'
    if (Test-Path -LiteralPath $windowsAppsRoot -PathType Container) {
        $candidates = @(Get-ChildItem -LiteralPath $windowsAppsRoot -Directory -Filter 'Microsoft.DesktopAppInstaller_*_8wekyb3d8bbwe' -ErrorAction SilentlyContinue |
            Sort-Object -Property LastWriteTime -Descending)
        foreach ($dir in $candidates) {
            $exe = Join-Path -Path $dir.FullName -ChildPath 'winget.exe'
            if (Test-Path -LiteralPath $exe -PathType Leaf) {
                return $exe
            }
        }
    }
    return $null
}

try {
    $winget = Resolve-WingetPath
    if ($null -eq $winget) {
        [ordered]@{
            timestamp = (Get-Date).ToUniversalTime().ToString('o')
            hostname  = $env:COMPUTERNAME
            status    = 'winget_unavailable'
        } | ConvertTo-Json -Depth 4 -Compress
        exit 2
    }

    $prevEap = $ErrorActionPreference
    try {
        $ErrorActionPreference = 'Continue'
        if ($DryRun) {
            $raw = & $winget upgrade --accept-source-agreements --disable-interactivity 2>&1
        }
        else {
            $raw = & $winget upgrade --all --silent --accept-package-agreements --accept-source-agreements --disable-interactivity 2>&1
        }
        $code = $LASTEXITCODE
        $out = ((@($raw) | ForEach-Object { "$_" }) -join "`n").Trim()
    }
    finally {
        $ErrorActionPreference = $prevEap
    }

    if ($out.Length -gt 2000) {
        $out = $out.Substring($out.Length - 2000)
    }

    [ordered]@{
        timestamp        = (Get-Date).ToUniversalTime().ToString('o')
        hostname         = $env:COMPUTERNAME
        winget_path      = $winget
        dry_run          = [bool]$DryRun
        winget_exit_code = $code
        output_tail      = $out
    } | ConvertTo-Json -Depth 4 -Compress

    if ($code -eq 0) {
        exit 0
    }
    exit 1
}
catch {
    Write-Error "WinGet upgrade failed: $($_.Exception.Message)"
    exit 1
}
