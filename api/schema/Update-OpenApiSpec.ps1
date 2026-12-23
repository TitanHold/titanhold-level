<#
.SYNOPSIS
    Downloads or checks drift against Level.io's official OpenAPI v2 specification JSON.
.PARAMETER SourceUrl
    Official Level.io OpenAPI v2 JSON URL (must be on levelapi.readme.io, developers.level.io, or api.level.io unless -AllowCustomHost is set).
.PARAMETER AllowCustomHost
    Allow downloading from an HTTPS host outside the default allowlist.
.PARAMETER MaxBytes
    Maximum allowed response size in bytes (default: 10 MB).
.PARAMETER CheckOnly
    Compare remote path count/SHA-256 against the local copy without overwriting it.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $false)]
    [string]$SourceUrl = 'https://levelapi.readme.io/openapi/level-v2-rest-api.json',

    [Parameter(Mandatory = $false)]
    [switch]$AllowCustomHost,

    [Parameter(Mandatory = $false)]
    [ValidateRange(1024, 52428800)]
    [int]$MaxBytes = 10485760,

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
    if (-not [string]::IsNullOrEmpty($uri.UserInfo) -or -not [string]::IsNullOrEmpty($uri.Fragment)) {
        Write-Error "SourceUrl must not contain UserInfo or fragments: '$SourceUrl'."
        exit 1
    }
    $allowedHosts = @('developers.level.io', 'api.level.io', 'levelapi.readme.io')
    if (-not $AllowCustomHost -and ($allowedHosts -notcontains $uri.DnsSafeHost.ToLowerInvariant())) {
        Write-Error "SourceUrl host '$($uri.DnsSafeHost)' is not in the default allowlist ($($allowedHosts -join ', ')). Pass -AllowCustomHost to override."
        exit 1
    }

    if ($PSVersionTable.PSEdition -eq 'Desktop') {
        $currentProto = [int][System.Net.ServicePointManager]::SecurityProtocol
        if ($currentProto -ne 0) {
            $desiredProto = [System.Net.SecurityProtocolType]::Tls12
            if ([Enum]::IsDefined([System.Net.SecurityProtocolType], 'Tls13')) {
                $tls13 = [System.Net.SecurityProtocolType]([Enum]::Parse([System.Net.SecurityProtocolType], 'Tls13'))
                $desiredProto = $desiredProto -bor $tls13
            }
            [System.Net.ServicePointManager]::SecurityProtocol = [System.Net.ServicePointManager]::SecurityProtocol -bor $desiredProto
        }
    }

    $targetPath = Join-Path -Path $PSScriptRoot -ChildPath 'level-v2-rest-api.json'
    $resp = Invoke-WebRequest -Uri $uri.AbsoluteUri -UseBasicParsing -MaximumRedirection 0 -TimeoutSec 30 -ErrorAction Stop

    $utf8NoBom = New-Object System.Text.UTF8Encoding ($false)
    [byte[]]$rawBytes = $null
    $streamProp = $resp.PSObject.Properties['RawContentStream']
    if ($null -ne $streamProp -and $null -ne $streamProp.Value) {
        $srcStream = $streamProp.Value
        if ($srcStream.CanSeek) {
            if ($srcStream.Length -gt $MaxBytes) {
                throw "Response exceeded maximum allowed size of $MaxBytes bytes."
            }
            $srcStream.Position = 0
        }
        $ms = New-Object System.IO.MemoryStream
        try {
            $buf = New-Object byte[] 8192
            $total = 0
            while (($read = $srcStream.Read($buf, 0, $buf.Length)) -gt 0) {
                $total += $read
                if ($total -gt $MaxBytes) {
                    throw "Response exceeded maximum allowed size of $MaxBytes bytes."
                }
                $ms.Write($buf, 0, $read)
            }
            $rawBytes = $ms.ToArray()
        }
        finally {
            $ms.Dispose()
        }
    }
    elseif ($resp.Content -is [byte[]]) {
        if ($resp.Content.Length -gt $MaxBytes) {
            throw "Response exceeded maximum allowed size of $MaxBytes bytes."
        }
        $rawBytes = [byte[]]$resp.Content
    }
    else {
        $fallbackText = [string]$resp.Content
        $rawBytes = $utf8NoBom.GetBytes($fallbackText)
        if ($rawBytes.Length -gt $MaxBytes) {
            throw "Response exceeded maximum allowed size of $MaxBytes bytes."
        }
    }

    $decodedText = $utf8NoBom.GetString($rawBytes)
    if ($decodedText.Length -gt 0 -and $decodedText[0] -eq [char]0xFEFF) {
        $decodedText = $decodedText.Substring(1)
    }
    $normalized = ($decodedText -replace "`r`n", "`n" -replace "`r", "`n").TrimEnd() + "`n"
    $spec = $normalized | ConvertFrom-Json
    $pathCount = @($spec.paths.PSObject.Properties).Count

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
