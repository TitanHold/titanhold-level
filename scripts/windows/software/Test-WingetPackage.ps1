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
    $programFilesDir = if ($env:ProgramW6432) { $env:ProgramW6432 } else { $env:ProgramFiles }
    $windowsAppsRoot = Join-Path -Path $programFilesDir -ChildPath 'WindowsApps'
    if (Test-Path -LiteralPath $windowsAppsRoot -PathType Container) {
        $rootAttrs = [IO.File]::GetAttributes($windowsAppsRoot)
        if (($rootAttrs -band [IO.FileAttributes]::ReparsePoint) -ne 0) {
            return $null
        }
        $preferredPattern = if ($env:PROCESSOR_ARCHITECTURE -eq 'ARM64') { '*_arm64__*' } else { '*_x64__*' }
        $allDirs = @(Get-ChildItem -LiteralPath $windowsAppsRoot -Directory -Filter 'Microsoft.DesktopAppInstaller_*_8wekyb3d8bbwe' -ErrorAction SilentlyContinue |
            Where-Object { ($_.Attributes -band [IO.FileAttributes]::ReparsePoint) -eq 0 } |
            Sort-Object -Property LastWriteTime -Descending)
        $preferredDirs = @($allDirs | Where-Object { $_.Name -like $preferredPattern })
        $otherDirs = @($allDirs | Where-Object { $_.Name -notlike $preferredPattern })
        foreach ($dir in @($preferredDirs) + @($otherDirs)) {
            $exe = Join-Path -Path $dir.FullName -ChildPath 'winget.exe'
            if (Test-Path -LiteralPath $exe -PathType Leaf) {
                $exeItem = Get-Item -LiteralPath $exe -Force -ErrorAction SilentlyContinue
                if ($null -ne $exeItem -and $exeItem.Length -gt 0 -and (($exeItem.Attributes -band [IO.FileAttributes]::ReparsePoint) -eq 0)) {
                    $sig = Get-AuthenticodeSignature -LiteralPath $exe -ErrorAction SilentlyContinue
                    if ($null -ne $sig -and $sig.Status -eq 'Valid' -and $null -ne $sig.SignerCertificate -and $sig.SignerCertificate.Subject -match 'CN=Microsoft Corporation\b') {
                        return $exe
                    }
                }
            }
        }
    }

    return $null
}

try {
    $trimmedId = $PackageId.Trim()
    if ($trimmedId -notmatch '^[A-Za-z0-9][A-Za-z0-9+_.\-]{1,127}$') {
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
        Set-Variable -Name 'LASTEXITCODE' -Scope Global -Value -1
        $rawOut = & $wingetPath list --id $trimmedId --exact --accept-source-agreements --disable-interactivity 2>&1
        $wingetExit = $LASTEXITCODE
        $outText = (($rawOut | ForEach-Object { "$_" }) -join "`n").Trim()
    }
    finally {
        $ErrorActionPreference = $prevEap
    }

    $idPattern = '(?i)(?:^|\s)' + [regex]::Escape($trimmedId) + '(?:\s|$)'
    $seenSeparator = $false
    $idMatched = $false
    foreach ($line in ($outText -split '\r?\n')) {
        $trimmedLine = $line.Trim()
        if ($trimmedLine -match '^-{3,}$') {
            $seenSeparator = $true
            continue
        }
        if ($seenSeparator -and -not [string]::IsNullOrWhiteSpace($trimmedLine) -and ($trimmedLine -match $idPattern)) {
            $idMatched = $true
            break
        }
    }

    $isInstalled = ($wingetExit -eq 0) -and $idMatched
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
