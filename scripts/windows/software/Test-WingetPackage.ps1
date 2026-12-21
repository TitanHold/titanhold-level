<#
.SYNOPSIS
    Locates winget.exe (including under LOCAL SYSTEM) and checks whether a package ID is installed.
.DESCRIPTION
    Read-only software check compatible with Windows PowerShell 5.1 and PowerShell 7+.
    Handles the common Windows RMM gotcha where winget.exe is absent from SYSTEM PATH.
.PARAMETER PackageId
    Exact WinGet package identifier, e.g., Microsoft.VisualStudioCode or 7zip.7zip.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [string]$PackageId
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

    $wingetPath = Resolve-WingetPath
    if ($null -eq $wingetPath) {
        $missing = [ordered]@{
            timestamp  = (Get-Date).ToUniversalTime().ToString('o')
            hostname   = $env:COMPUTERNAME
            package_id = $trimmedId
            winget     = $null
            installed  = $false
            status     = 'winget_unavailable'
        }
        $missing | ConvertTo-Json -Depth 4 -Compress
        exit 2
    }

    $prevEap = $ErrorActionPreference
    try {
        $ErrorActionPreference = 'Continue'
        $rawOut = & $wingetPath list --id $trimmedId --exact --accept-source-agreements --disable-interactivity 2>&1
        $wingetExit = $LASTEXITCODE
        $outText = (($rawOut | ForEach-Object { "$_" }) -join "`n").Trim()
    }
    finally {
        $ErrorActionPreference = $prevEap
    }

    $isInstalled = ($wingetExit -eq 0) -and ($outText -match [regex]::Escape($trimmedId))
    $report = [ordered]@{
        timestamp        = (Get-Date).ToUniversalTime().ToString('o')
        hostname         = $env:COMPUTERNAME
        package_id       = $trimmedId
        winget_path      = $wingetPath
        winget_exit_code = $wingetExit
        installed        = $isInstalled
        status           = if ($isInstalled) { 'installed' } else { 'not_installed' }
    }

    $report | ConvertTo-Json -Depth 4 -Compress
    if ($isInstalled) {
        exit 0
    }
    exit 1
}
catch {
    Write-Error "WinGet package check failed: $($_.Exception.Message)"
    exit 1
}
