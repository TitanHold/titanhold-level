<#
.SYNOPSIS
    Scans user profile folders for filenames suggesting plaintext password/credential storage.
.DESCRIPTION
    Read-only metadata-only audit. Never reads, hashes, or prints file contents.
    Skips reparse points and caps reported paths to avoid leaking excessive PII.
.PARAMETER MaxMatches
    Maximum file metadata entries to return (1..100, default: 25).
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $false)]
    [ValidateRange(1, 100)]
    [int]$MaxMatches = 25
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

try {
    $namePattern = '(?i)\b(passwords?|passwds?|logins?|credentials?|creds?|secrets?|api[_\-]?keys?|recovery[_\-]?keys?)\b'
    $allowedExts = @('.txt', '.csv', '.doc', '.docx', '.xls', '.xlsx', '.pdf', '.md', '.rtf', '.kdb', '.json', '.ini')
    $subFolders = @('Desktop', 'Documents', 'Downloads')
    $usersRoot = Join-Path -Path $env:SystemDrive -ChildPath 'Users'

    $matchesList = New-Object System.Collections.Generic.List[object]
    $totalFound = 0

    if (Test-Path -LiteralPath $usersRoot -PathType Container) {
        $profiles = @(Get-ChildItem -LiteralPath $usersRoot -Directory -ErrorAction SilentlyContinue |
            Where-Object { $_.Name -notin @('Public', 'Default', 'Default User', 'All Users') })

        foreach ($prof in $profiles) {
            foreach ($sub in $subFolders) {
                $target = Join-Path -Path $prof.FullName -ChildPath $sub
                if (-not (Test-Path -LiteralPath $target -PathType Container)) {
                    continue
                }
                $files = @(Get-ChildItem -LiteralPath $target -Recurse -File -ErrorAction SilentlyContinue |
                    Where-Object {
                        (($_.Attributes -band [IO.FileAttributes]::ReparsePoint) -eq 0) -and
                        ($allowedExts -contains $_.Extension.ToLowerInvariant()) -and
                        ($_.BaseName -match $namePattern)
                    })

                foreach ($f in $files) {
                    $totalFound++
                    if ($matchesList.Count -lt $MaxMatches) {
                        $matchesList.Add([ordered]@{
                                user_folder = $prof.Name
                                subfolder   = $sub
                                file_name   = $f.Name
                                size_bytes  = [int64]$f.Length
                                modified    = $f.LastWriteTimeUtc.ToString('o')
                            })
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
