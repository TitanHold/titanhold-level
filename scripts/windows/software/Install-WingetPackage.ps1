<#
.SYNOPSIS
    Installs an exact WinGet package ID silently, resolving winget.exe cleanly under LOCAL SYSTEM.
.PARAMETER PackageId
    Exact WinGet package ID (e.g., 7zip.7zip, Microsoft.VisualStudioCode).
.PARAMETER DryRun
    Validate PackageId and locate winget.exe without installing.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [string]$PackageId,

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
    $trimmedId = $PackageId.Trim()
    if ($trimmedId -notmatch '^[A-Za-z0-9_.\-]{2,128}$') {
        Write-Error "Invalid PackageId format: '$trimmedId'."
        exit 1
    }

    $winget = Resolve-WingetPath
    if ($null -eq $winget) {
        [ordered]@{
            timestamp  = (Get-Date).ToUniversalTime().ToString('o')
            hostname   = $env:COMPUTERNAME
            package_id = $trimmedId
            status     = 'winget_unavailable'
        } | ConvertTo-Json -Depth 4 -Compress
        exit 2
    }

    if ($DryRun) {
        [ordered]@{
            timestamp   = (Get-Date).ToUniversalTime().ToString('o')
            hostname    = $env:COMPUTERNAME
            package_id  = $trimmedId
            winget_path = $winget
            dry_run     = $true
            status      = 'would_install'
        } | ConvertTo-Json -Depth 4 -Compress
        exit 0
    }

    $prevEap = $ErrorActionPreference
    try {
        $ErrorActionPreference = 'Continue'
        $raw = & $winget install --id $trimmedId --exact --silent --scope machine --accept-package-agreements --accept-source-agreements --disable-interactivity 2>&1
        $code = $LASTEXITCODE
        $out = ((@($raw) | ForEach-Object { "$_" }) -join "`n").Trim()
    }
    finally {
        $ErrorActionPreference = $prevEap
    }

    if ($out.Length -gt 1500) {
        $out = $out.Substring($out.Length - 1500)
    }

    [ordered]@{
        timestamp        = (Get-Date).ToUniversalTime().ToString('o')
        hostname         = $env:COMPUTERNAME
        package_id       = $trimmedId
        winget_exit_code = $code
        output_tail      = $out
        status           = if ($code -eq 0) { 'installed' } else { 'failed' }
    } | ConvertTo-Json -Depth 4 -Compress

    if ($code -eq 0) {
        exit 0
    }
    exit 1
}
catch {
    Write-Error "WinGet package install failed: $($_.Exception.Message)"
    exit 1
}
