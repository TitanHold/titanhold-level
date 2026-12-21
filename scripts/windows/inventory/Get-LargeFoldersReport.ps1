<#
.SYNOPSIS
    Reports top-level subdirectory sizes under a target root path for low-disk triage.
.PARAMETER RootPath
    Directory to inspect (defaults to system drive root, e.g., C:\).
.PARAMETER TopCount
    Number of largest child directories to return (1..30, default: 10).
.PARAMETER MaxFilesPerFolder
    Per-folder file cap to keep execution comfortably under Level.io timeouts (default: 20000).
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $false)]
    [string]$RootPath = "$($env:SystemDrive)\",

    [Parameter(Mandatory = $false)]
    [ValidateRange(1, 30)]
    [int]$TopCount = 10,

    [Parameter(Mandatory = $false)]
    [ValidateRange(100, 100000)]
    [int]$MaxFilesPerFolder = 20000
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

try {
    if (-not (Test-Path -LiteralPath $RootPath -PathType Container)) {
        Write-Error "RootPath does not exist: '$RootPath'."
        exit 1
    }

    $rootItem = Get-Item -LiteralPath $RootPath -Force -ErrorAction Stop
    if (($rootItem.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) {
        Write-Error "Refusing to traverse reparse point RootPath: '$RootPath'."
        exit 1
    }

    $dirs = @(Get-ChildItem -LiteralPath $RootPath -Directory -Force -ErrorAction SilentlyContinue |
        Where-Object { ($_.Attributes -band [IO.FileAttributes]::ReparsePoint) -eq 0 })

    $results = New-Object System.Collections.Generic.List[object]
    foreach ($d in $dirs) {
        [int64]$bytes = 0
        $count = 0
        $truncated = $false

        $queue = New-Object 'System.Collections.Generic.Queue[System.IO.DirectoryInfo]'
        $queue.Enqueue([System.IO.DirectoryInfo]$d)

        while ($queue.Count -gt 0 -and -not $truncated) {
            $currentDir = $queue.Dequeue()
            try {
                if (($currentDir.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) {
                    continue
                }
            }
            catch {
                $null = $_
                continue
            }

            try {
                foreach ($f in $currentDir.EnumerateFiles()) {
                    if (($f.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) {
                        continue
                    }
                    $count++
                    if ($count -gt $MaxFilesPerFolder) {
                        $truncated = $true
                        break
                    }
                    $bytes += [int64]$f.Length
                }
            }
            catch {
                $null = $_
            }

            if ($truncated) {
                break
            }

            try {
                foreach ($child in $currentDir.EnumerateDirectories()) {
                    if (($child.Attributes -band [IO.FileAttributes]::ReparsePoint) -eq 0) {
                        $queue.Enqueue($child)
                    }
                }
            }
            catch {
                $null = $_
            }
        }

        $results.Add([ordered]@{
                path      = $d.FullName
                size_mb   = [math]::Round($bytes / 1MB, 2)
                files     = [math]::Min($count, $MaxFilesPerFolder)
                truncated = $truncated
            })
    }

    $top = @($results.ToArray() | Sort-Object -Property { $_.size_mb } -Descending | Select-Object -First $TopCount)
    [ordered]@{
        timestamp   = (Get-Date).ToUniversalTime().ToString('o')
        hostname    = $env:COMPUTERNAME
        root_path   = $RootPath
        top_folders = $top
    } | ConvertTo-Json -Depth 5 -Compress
    exit 0
}
catch {
    Write-Error "Large folder report failed: $($_.Exception.Message)"
    exit 1
}
