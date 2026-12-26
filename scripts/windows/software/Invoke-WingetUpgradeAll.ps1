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
            Set-Variable -Name 'LASTEXITCODE' -Scope Global -Value -1
            $raw = & $winget upgrade --accept-source-agreements --disable-interactivity 2>&1
        }
        else {
            Set-Variable -Name 'LASTEXITCODE' -Scope Global -Value -1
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

    # 0x8A15002B (-1978335189) = UPDATE_NOT_APPLICABLE (all packages up to date)
    $status = if ($code -eq 0) {
        'completed'
    }
    elseif ($code -eq -1978335189) {
        'up_to_date'
    }
    else {
        'failed'
    }

    [ordered]@{
        timestamp        = (Get-Date).ToUniversalTime().ToString('o')
        hostname         = $env:COMPUTERNAME
        winget_path      = $winget
        dry_run          = [bool]$DryRun
        winget_exit_code = $code
        status           = $status
        output_tail      = $out
    } | ConvertTo-Json -Depth 4 -Compress

    if ($code -eq 0 -or $code -eq -1978335189) {
        exit 0
    }
    exit 1
}
catch {
    Write-Error "WinGet upgrade failed: $($_.Exception.Message)"
    exit 1
}
