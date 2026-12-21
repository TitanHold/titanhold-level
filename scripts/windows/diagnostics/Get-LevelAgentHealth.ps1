<#
.SYNOPSIS
    Checks local Level.io Windows agent installation, process, service, and --check diagnostics.
.DESCRIPTION
    Read-only diagnostic script compatible with Windows PowerShell 5.1 and PowerShell 7+.
    Emits compact JSON suitable for Level.io output capture or technician troubleshooting.
.PARAMETER SkipCliCheck
    Skip invoking `level.exe --check` (useful for fast offline inventory checks).
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $false)]
    [switch]$SkipCliCheck
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

try {
    $installDir = 'C:\Program Files\Level'
    $exePath = Join-Path -Path $installDir -ChildPath 'level.exe'
    $isInstalled = Test-Path -LiteralPath $exePath -PathType Leaf

    if (-not $isInstalled) {
        $missing = [ordered]@{
            timestamp    = (Get-Date).ToUniversalTime().ToString('o')
            hostname     = $env:COMPUTERNAME
            installed    = $false
            exe_path     = $exePath
            status       = 'not_installed'
        }
        $missing | ConvertTo-Json -Depth 4 -Compress
        exit 2
    }

    $fileItem = Get-Item -LiteralPath $exePath
    $processes = @(Get-Process -Name 'level' -ErrorAction SilentlyContinue)
    $services = @(Get-Service -ErrorAction SilentlyContinue | Where-Object {
            $_.Name -eq 'Level' -or $_.DisplayName -eq 'Level Agent Service'
        })

    $serviceSummary = @($services | ForEach-Object {
            [ordered]@{
                name   = $_.Name
                status = $_.Status.ToString()
                start  = $_.StartType.ToString()
            }
        })

    $checkExitCode = $null
    $checkOutput = $null
    if (-not $SkipCliCheck) {
        $prevEap = $ErrorActionPreference
        try {
            $ErrorActionPreference = 'Continue'
            Set-Variable -Name 'LASTEXITCODE' -Scope Global -Value -1
            $rawCheck = & $exePath --check 2>&1
            $checkExitCode = $LASTEXITCODE
            $checkOutput = (($rawCheck | ForEach-Object { "$_" }) -join "`n").Trim()
            if ($checkOutput.Length -gt 2000) {
                $checkOutput = $checkOutput.Substring(0, 2000) + '...[truncated]'
            }
        }
        finally {
            $ErrorActionPreference = $prevEap
        }
    }

    $anyRunningService = @($services | Where-Object { $_.Status -eq 'Running' }).Count -gt 0
    $isHealthy = ($processes.Count -gt 0 -or $anyRunningService) -and ($SkipCliCheck -or $checkExitCode -eq 0)

    $report = [ordered]@{
        timestamp       = (Get-Date).ToUniversalTime().ToString('o')
        hostname        = $env:COMPUTERNAME
        installed       = $true
        exe_path        = $exePath
        file_version    = $fileItem.VersionInfo.FileVersion
        process_count   = $processes.Count
        services        = $serviceSummary
        check_exit_code = $checkExitCode
        check_output    = $checkOutput
        status          = if ($isHealthy) { 'healthy' } else { 'degraded' }
    }

    $report | ConvertTo-Json -Depth 5 -Compress
    if ($isHealthy) {
        exit 0
    }
    exit 1
}
catch {
    Write-Error "Level agent health check failed: $($_.Exception.Message)"
    exit 1
}
