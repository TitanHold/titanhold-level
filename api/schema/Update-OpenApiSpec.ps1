<#
.SYNOPSIS
    Downloads or checks drift against Level.io's official OpenAPI v2 specification JSON.
.PARAMETER SourceUrl
    Official Level.io OpenAPI v2 JSON URL.
.PARAMETER CheckOnly
    Compare remote path count/SHA-256 against the local copy without overwriting it.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $false)]
    [string]$SourceUrl = 'https://levelapi.readme.io/openapi/level-v2-rest-api.json',

    [Parameter(Mandatory = $false)]
    [switch]$CheckOnly
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

try {
    $uri = $null
    if (-not [Uri]::TryCreate($SourceUrl, [UriKind]::Absolute, [ref]$uri) -or $uri.Scheme -ne 'https') {
        Write-Error "SourceUrl must be a valid https:// URL: '$SourceUrl'."
        exit 1
    }

    if ($PSVersionTable.PSEdition -eq 'Desktop') {
        [System.Net.ServicePointManager]::SecurityProtocol =
            [System.Net.ServicePointManager]::SecurityProtocol -bor [System.Net.SecurityProtocolType]::Tls12
    }

    $targetPath = Join-Path -Path $PSScriptRoot -ChildPath 'level-v2-rest-api.json'
    $resp = Invoke-WebRequest -Uri $SourceUrl -UseBasicParsing -TimeoutSec 30 -ErrorAction Stop
    $normalized = ($resp.Content -replace "`r`n", "`n").TrimEnd() + "`n"
    $spec = $normalized | ConvertFrom-Json
    $pathCount = @($spec.paths.PSObject.Properties).Count

    $utf8NoBom = New-Object System.Text.UTF8Encoding ($false)
    $sha = [System.Security.Cryptography.SHA256]::Create()
    try {
        $remoteHash = (($sha.ComputeHash($utf8NoBom.GetBytes($normalized)) | ForEach-Object { $_.ToString('x2') }) -join '')
        $localHash = if (Test-Path -LiteralPath $targetPath -PathType Leaf) {
            (($sha.ComputeHash([IO.File]::ReadAllBytes($targetPath)) | ForEach-Object { $_.ToString('x2') }) -join '')
        }
        else {
            ''
        }
    }
    finally {
        $sha.Dispose()
    }

    $matchesLocal = ($remoteHash -eq $localHash)
    if ($CheckOnly) {
        [ordered]@{
            source_url    = $SourceUrl
            paths         = $pathCount
            in_sync       = $matchesLocal
            local_sha256  = $localHash
            remote_sha256 = $remoteHash
        } | ConvertTo-Json -Depth 3 -Compress
        if ($matchesLocal) { exit 0 }
        exit 1
    }

    [IO.File]::WriteAllText($targetPath, $normalized, $utf8NoBom)
    [ordered]@{
        source_url = $SourceUrl
        paths      = $pathCount
        sha256     = $remoteHash
        updated    = (-not $matchesLocal)
    } | ConvertTo-Json -Depth 3 -Compress
    exit 0
}
catch {
    Write-Error "OpenAPI spec update failed: $($_.Exception.Message)"
    exit 1
}
