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
        Set-Variable -Name 'LASTEXITCODE' -Scope Global -Value -1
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

    # 0x8A15002B (-1978335189) = UPDATE_NOT_APPLICABLE (no applicable update); 0x8A150061 (-1978335135) = PACKAGE_ALREADY_INSTALLED
    $alreadyInstalledCodes = @(-1978335189, -1978335135)
    $status = if ($code -eq 0) {
        'installed'
    }
    elseif ($code -in $alreadyInstalledCodes) {
        'already_installed'
    }
    else {
        'failed'
    }

    [ordered]@{
        timestamp        = (Get-Date).ToUniversalTime().ToString('o')
        hostname         = $env:COMPUTERNAME
        package_id       = $trimmedId
        winget_exit_code = $code
        output_tail      = $out
        status           = $status
    } | ConvertTo-Json -Depth 4 -Compress

    if ($code -eq 0 -or $code -in $alreadyInstalledCodes) {
        exit 0
    }
    exit 1
}
catch {
    Write-Error "WinGet package install failed: $($_.Exception.Message)"
    exit 1
}
