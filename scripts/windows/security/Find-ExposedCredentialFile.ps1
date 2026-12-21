<#
.SYNOPSIS
    Scans user profile folders for filenames suggesting plaintext password/credential storage.
.DESCRIPTION
    Read-only metadata-only audit. Never reads, hashes, or prints file contents.
    Skips reparse points, includes OneDrive Known Folder Move paths (OneDrive*\Desktop and
    OneDrive*\Documents), and optionally redacts trailing characters after matched keywords.
.PARAMETER MaxMatches
    Maximum file metadata entries to return (1..100, default: 25).
.PARAMETER RedactFileNames
    Mask characters after the matched keyword in BaseName while keeping the file extension.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $false)]
    [ValidateRange(1, 100)]
    [int]$MaxMatches = 25,

    [Parameter(Mandatory = $false)]
    [switch]$RedactFileNames
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

function Get-NonReparseMatchingFile {
    param(
        [Parameter(Mandatory = $true)]
        [string]$RootPath,

        [Parameter(Mandatory = $true)]
        [string[]]$AllowedExtensions,

        [Parameter(Mandatory = $true)]
        [string]$NamePattern
    )

    $found = New-Object System.Collections.Generic.List[System.IO.FileInfo]
    if (-not (Test-Path -LiteralPath $RootPath -PathType Container)) {
        return $found.ToArray()
    }

    try {
        $rootItem = Get-Item -LiteralPath $RootPath -Force -ErrorAction Stop
    }
    catch {
        $null = $_
        return $found.ToArray()
    }

    if (($rootItem.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) {
        return $found.ToArray()
    }

    $queue = New-Object 'System.Collections.Generic.Queue[System.IO.DirectoryInfo]'
    $queue.Enqueue([System.IO.DirectoryInfo]$rootItem)

    while ($queue.Count -gt 0) {
        $dir = $queue.Dequeue()
        try {
            if (($dir.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) {
                continue
            }
        }
        catch {
            $null = $_
            continue
        }

        try {
            foreach ($file in $dir.EnumerateFiles()) {
                if ((($file.Attributes -band [IO.FileAttributes]::ReparsePoint) -eq 0) -and
                    ($AllowedExtensions -contains $file.Extension.ToLowerInvariant()) -and
                    ($file.BaseName -match $NamePattern)) {
                    $found.Add($file)
                }
            }
        }
        catch {
            $null = $_
        }

        try {
            foreach ($child in $dir.EnumerateDirectories()) {
                if (($child.Attributes -band [IO.FileAttributes]::ReparsePoint) -eq 0) {
                    $queue.Enqueue($child)
                }
            }
        }
        catch {
            $null = $_
        }
    }

    return $found.ToArray()
}

try {
    $namePattern = '(?i)(?<![A-Za-z0-9])(passwords?|passwds?|logins?|credentials?|creds?|secrets?|api[_\-]?keys?|recovery[_\-]?keys?)(?![A-Za-z0-9])'
    $allowedExts = @('.txt', '.csv', '.doc', '.docx', '.xls', '.xlsx', '.pdf', '.md', '.rtf', '.kdb', '.json', '.ini')
    $subFolders = @('Desktop', 'Documents', 'Downloads')
    $usersRoot = Join-Path -Path $env:SystemDrive -ChildPath 'Users'

    $matchesList = New-Object System.Collections.Generic.List[object]
    $totalFound = 0

    if (Test-Path -LiteralPath $usersRoot -PathType Container) {
        $usersRootItem = Get-Item -LiteralPath $usersRoot -Force -ErrorAction Stop
        if (($usersRootItem.Attributes -band [IO.FileAttributes]::ReparsePoint) -eq 0) {
            $profiles = @(Get-ChildItem -LiteralPath $usersRoot -Directory -ErrorAction SilentlyContinue |
                Where-Object {
                    ($_.Name -notin @('Public', 'Default', 'Default User', 'All Users')) -and
                    (($_.Attributes -band [IO.FileAttributes]::ReparsePoint) -eq 0)
                })

            foreach ($prof in $profiles) {
                $scanTargets = New-Object System.Collections.Generic.List[object]
                $seenTargets = New-Object System.Collections.Generic.HashSet[string] ([StringComparer]::OrdinalIgnoreCase)

                foreach ($sub in $subFolders) {
                    $targetPath = Join-Path -Path $prof.FullName -ChildPath $sub
                    if ((Test-Path -LiteralPath $targetPath -PathType Container) -and $seenTargets.Add($targetPath)) {
                        $scanTargets.Add([pscustomobject]@{
                                SubfolderLabel = $sub
                                FullPath       = $targetPath
                            })
                    }
                }

                $oneDriveDirs = @(Get-ChildItem -LiteralPath $prof.FullName -Directory -Filter 'OneDrive*' -ErrorAction SilentlyContinue |
                    Where-Object { ($_.Attributes -band [IO.FileAttributes]::ReparsePoint) -eq 0 })

                foreach ($od in $oneDriveDirs) {
                    foreach ($odSub in @('Desktop', 'Documents')) {
                        $odTargetPath = Join-Path -Path $od.FullName -ChildPath $odSub
                        if ((Test-Path -LiteralPath $odTargetPath -PathType Container) -and $seenTargets.Add($odTargetPath)) {
                            $scanTargets.Add([pscustomobject]@{
                                    SubfolderLabel = "$($od.Name)\$odSub"
                                    FullPath       = $odTargetPath
                                })
                        }
                    }
                }

                foreach ($scanTarget in $scanTargets) {
                    $files = @(Get-NonReparseMatchingFile -RootPath $scanTarget.FullPath -AllowedExtensions $allowedExts -NamePattern $namePattern)

                    foreach ($f in $files) {
                        $totalFound++
                        if ($matchesList.Count -lt $MaxMatches) {
                            $reportedName = $f.Name
                            if ($RedactFileNames) {
                                $m = [regex]::Match($f.BaseName, $namePattern)
                                if ($m.Success) {
                                    $keepLen = $m.Index + $m.Length
                                    $suffix = if ($f.BaseName.Length -gt $keepLen) { '***' } else { '' }
                                    $reportedName = $f.BaseName.Substring(0, $keepLen) + $suffix + $f.Extension
                                }
                                else {
                                    $reportedName = '[REDACTED]' + $f.Extension
                                }
                            }

                            $matchesList.Add([ordered]@{
                                    user_folder = $prof.Name
                                    subfolder   = $scanTarget.SubfolderLabel
                                    file_name   = $reportedName
                                    size_bytes  = [int64]$f.Length
                                    modified    = $f.LastWriteTimeUtc.ToString('o')
                                })
                        }
                    }
                }
            }
        }
    }

    [ordered]@{
        timestamp   = (Get-Date).ToUniversalTime().ToString('o')
        hostname    = $env:COMPUTERNAME
        total_found = $totalFound
        matches     = $matchesList.ToArray()
        note        = 'Filename-only audit; file contents are never read.'
    } | ConvertTo-Json -Depth 5 -Compress

    if ($totalFound -gt 0) {
        exit 1
    }
    exit 0
}
catch {
    Write-Error "Exposed credential filename scan failed: $($_.Exception.Message)"
    exit 1
}
