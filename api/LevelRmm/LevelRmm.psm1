Set-StrictMode -Version Latest

$script:LevelApiSession = $null

function ConvertFrom-SecureStringToPlainText {
    param(
        [Parameter(Mandatory = $true)]
        [System.Security.SecureString]$SecureValue
    )

    $bstr = [IntPtr]::Zero
    try {
        $bstr = [System.Runtime.InteropServices.Marshal]::SecureStringToBSTR($SecureValue)
        return [System.Runtime.InteropServices.Marshal]::PtrToStringBSTR($bstr)
    }
    finally {
        if ($bstr -ne [IntPtr]::Zero) {
            [System.Runtime.InteropServices.Marshal]::ZeroFreeBSTR($bstr)
        }
    }
}

function ConvertTo-LowerHex {
    param(
        [Parameter(Mandatory = $true)]
        [byte[]]$Bytes
    )

    return (($Bytes | ForEach-Object { $_.ToString('x2') }) -join '')
}

function Test-ConstantTimeEquality {
    param(
        [Parameter(Mandatory = $true)]
        [byte[]]$Left,

        [Parameter(Mandatory = $true)]
        [byte[]]$Right
    )

    $diff = $Left.Length -bxor $Right.Length
    $maxLen = if ($Left.Length -gt $Right.Length) { $Left.Length } else { $Right.Length }
    for ($i = 0; $i -lt $maxLen; $i++) {
        $l = if ($i -lt $Left.Length) { $Left[$i] } else { [byte]0 }
        $r = if ($i -lt $Right.Length) { $Right[$i] } else { [byte]0 }
        $diff = $diff -bor ($l -bxor $r)
    }

    return ($diff -eq 0)
}

function Get-HttpStatusCode {
    param($ErrorRecord)

    $response = $null
    if ($null -ne $ErrorRecord -and $null -ne $ErrorRecord.Exception) {
        $prop = $ErrorRecord.Exception.PSObject.Properties['Response']
        if ($null -ne $prop) {
            $response = $prop.Value
        }
    }

    if ($null -eq $response) {
        return $null
    }

    $statusProp = $response.PSObject.Properties['StatusCode']
    if ($null -eq $statusProp -or $null -eq $statusProp.Value) {
        return $null
    }

    return [int]$statusProp.Value
}

function Get-RetryAfterSecond {
    param($ErrorRecord)

    $defaultSeconds = $null
    if ($null -eq $ErrorRecord -or $null -eq $ErrorRecord.Exception) {
        return $defaultSeconds
    }

    $prop = $ErrorRecord.Exception.PSObject.Properties['Response']
    if ($null -eq $prop -or $null -eq $prop.Value) {
        return $defaultSeconds
    }

    $response = $prop.Value
    try {
        if ($null -ne $response.Headers -and $null -ne $response.Headers.PSObject.Properties['RetryAfter']) {
            $ra = $response.Headers.RetryAfter
            if ($null -ne $ra -and $null -ne $ra.Delta) {
                return [math]::Max(0, [int][math]::Ceiling($ra.Delta.TotalSeconds))
            }
            if ($null -ne $ra -and $null -ne $ra.PSObject.Properties['Date'] -and $null -ne $ra.Date) {
                $deltaSeconds = ($ra.Date.UtcDateTime - [DateTime]::UtcNow).TotalSeconds
                return [math]::Max(0, [int][math]::Ceiling($deltaSeconds))
            }
        }
        if ($null -ne $response.Headers) {
            $raw = $response.Headers['Retry-After']
            $parsed = 0
            if ($null -ne $raw -and [int]::TryParse([string]$raw, [ref]$parsed) -and $parsed -ge 0) {
                return $parsed
            }
            $dto = [DateTimeOffset]::MinValue
            if ($null -ne $raw -and [DateTimeOffset]::TryParse(
                    [string]$raw,
                    [Globalization.CultureInfo]::InvariantCulture,
                    [Globalization.DateTimeStyles]::AssumeUniversal,
                    [ref]$dto)) {
                return [math]::Max(0, [int][math]::Ceiling(($dto.UtcDateTime - [DateTime]::UtcNow).TotalSeconds))
            }
        }
    }
    catch {
        return $defaultSeconds
    }

    return $defaultSeconds
}

function Protect-LevelErrorText {
    param(
        [Parameter(Mandatory = $false)][AllowEmptyString()][string]$Text,
        [Parameter(Mandatory = $false)][AllowEmptyString()][string]$Secret
    )

    if ([string]::IsNullOrEmpty($Text)) {
        return ''
    }
    $safe = $Text
    if (-not [string]::IsNullOrEmpty($Secret)) {
        $safe = $safe.Replace($Secret, '{redacted}')
    }
    $safe = $safe -replace '(?i)(/?automations/webhooks/)[^/?#\s"'']+', '$1{token}'
    $safe = $safe -replace '(https?://)[^/@\s]+@', '$1***@'
    return $safe
}

function Initialize-LevelTlsPolicy {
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
}

function Test-SameOrigin {
    param(
        [Parameter(Mandatory = $true)][System.Uri]$LeftUri,
        [Parameter(Mandatory = $true)][System.Uri]$RightUri
    )

    return (
        [string]::Equals($LeftUri.Scheme, $RightUri.Scheme, [StringComparison]::OrdinalIgnoreCase) -and
        [string]::Equals($LeftUri.DnsSafeHost, $RightUri.DnsSafeHost, [StringComparison]::OrdinalIgnoreCase) -and
        ($LeftUri.Port -eq $RightUri.Port)
    )
}

function Assert-LevelResourceId {
    param(
        [Parameter(Mandatory = $true)][AllowEmptyString()][string]$Value,
        [Parameter(Mandatory = $false)][string]$ParameterName = 'Id',
        [Parameter(Mandatory = $false)][switch]$RedactValue
    )

    $invalid = (
        [string]::IsNullOrWhiteSpace($Value) -or
        ($Value -ne $Value.Trim()) -or
        ($Value -eq '.') -or
        ($Value -eq '..') -or
        ($Value -match '[\x00-\x1F\x7F/\\?#%]')
    )
    if ($invalid) {
        if ($RedactValue) {
            throw "Invalid $ParameterName value. Value must not be empty, contain surrounding whitespace, be '.' or '..', or include control characters, '/', '\', '?', '#', or '%'."
        }
        $safeVal = Protect-LevelErrorText -Text $Value
        throw "Invalid $ParameterName '$safeVal'. Value must not be empty, contain surrounding whitespace, be '.' or '..', or include control characters, '/', '\', '?', '#', or '%'."
    }
}

function Test-AllowedApiBaseUrl {
    param(
        [Parameter(Mandatory = $true)][string]$Url,
        [Parameter(Mandatory = $false)][bool]$AllowInsecureLoopback = $false,
        [Parameter(Mandatory = $false)][bool]$AllowCustomHost = $false
    )

    $uri = $null
    if (-not [Uri]::TryCreate($Url, [UriKind]::Absolute, [ref]$uri)) {
        return $false
    }
    if (-not [string]::IsNullOrEmpty($uri.UserInfo) -or -not [string]::IsNullOrEmpty($uri.Query) -or -not [string]::IsNullOrEmpty($uri.Fragment)) {
        return $false
    }
    $dnsHost = $uri.DnsSafeHost
    $customHostEnabled = $AllowCustomHost -or ($env:LEVEL_API_ALLOW_CUSTOM_HOST -eq '1')
    if ($uri.Scheme -eq 'https') {
        if (($dnsHost -ieq 'api.level.io' -and $uri.Port -eq 443) -or $customHostEnabled) {
            return $true
        }
        return $false
    }
    $loopbackEnabled = $AllowInsecureLoopback -or ($env:LEVEL_API_ALLOW_INSECURE_LOOPBACK -eq '1')
    if ($uri.Scheme -eq 'http' -and $loopbackEnabled -and $uri.IsLoopback) {
        if ($dnsHost -ieq 'localhost') {
            return $true
        }
        $parsedIp = $null
        if ([System.Net.IPAddress]::TryParse($dnsHost, [ref]$parsedIp) -and [System.Net.IPAddress]::IsLoopback($parsedIp)) {
            return $true
        }
    }
    return $false
}

function Connect-LevelApi {
    <#
    .SYNOPSIS
        Configures the module session for Level.io Public REST API v2.
    .DESCRIPTION
        Requires https://api.level.io by default. Custom HTTPS hosts require
        -AllowCustomHost (or $env:LEVEL_API_ALLOW_CUSTOM_HOST = '1'). Plain HTTP is
        accepted only for explicit loopback testing (127.0.0.1, localhost, or ::1)
        when -AllowInsecureLoopback is passed or $env:LEVEL_API_ALLOW_INSECURE_LOOPBACK is '1'.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $false)]
        [System.Security.SecureString]$ApiKey,

        [Parameter(Mandatory = $false)]
        [string]$BaseUrl,

        [Parameter(Mandatory = $false)]
        [switch]$AllowInsecureLoopback,

        [Parameter(Mandatory = $false)]
        [switch]$AllowCustomHost
    )

    if ([string]::IsNullOrWhiteSpace($BaseUrl)) {
        if (-not [string]::IsNullOrWhiteSpace($env:LEVEL_API_BASE_URL)) {
            $BaseUrl = $env:LEVEL_API_BASE_URL
        }
        else {
            $BaseUrl = 'https://api.level.io/v2'
        }
    }

    $normalizedUrl = $BaseUrl.Trim().TrimEnd('/')
    if (-not (Test-AllowedApiBaseUrl -Url $normalizedUrl -AllowInsecureLoopback ([bool]$AllowInsecureLoopback) -AllowCustomHost ([bool]$AllowCustomHost))) {
        $safeBase = Protect-LevelErrorText -Text $BaseUrl
        throw "Invalid BaseUrl '$safeBase'. Level.io API base URL must target https://api.level.io without UserInfo/query/fragment (custom HTTPS hosts require -AllowCustomHost / LEVEL_API_ALLOW_CUSTOM_HOST=1; http:// loopback requires -AllowInsecureLoopback / LEVEL_API_ALLOW_INSECURE_LOOPBACK=1)."
    }

    $resolvedKey = $ApiKey
    if ($null -eq $resolvedKey) {
        if ([string]::IsNullOrWhiteSpace($env:LEVEL_API_KEY)) {
            throw 'No API key supplied. Pass -ApiKey (SecureString) or set $env:LEVEL_API_KEY.'
        }
        if ($env:LEVEL_API_KEY -match '[\x00-\x1F\x7F]') {
            throw 'API key must not contain control characters.'
        }
        $resolvedKey = New-Object System.Security.SecureString
        foreach ($ch in $env:LEVEL_API_KEY.ToCharArray()) {
            $resolvedKey.AppendChar($ch)
        }
        $resolvedKey.MakeReadOnly()
    }
    else {
        $candidateKey = $null
        try {
            $candidateKey = ConvertFrom-SecureStringToPlainText -SecureValue $resolvedKey
            if ([string]::IsNullOrWhiteSpace($candidateKey)) {
                throw 'API key must not be empty.'
            }
            if ($candidateKey -match '[\x00-\x1F\x7F]') {
                throw 'API key must not contain control characters.'
            }
        }
        finally {
            $candidateKey = $null
        }
    }

    if ($resolvedKey.Length -eq 0) {
        throw 'API key must not be empty.'
    }

    Initialize-LevelTlsPolicy

    $script:LevelApiSession = [pscustomobject]@{
        BaseUrl      = $normalizedUrl
        ApiKeySecure = $resolvedKey
    }
}

function Disconnect-LevelApi {
    <#
    .SYNOPSIS
        Clears the in-memory Level.io API session.
    #>
    [CmdletBinding()]
    param()

    $script:LevelApiSession = $null
}

function Invoke-LevelApiRequest {
    <#
    .SYNOPSIS
        Sends an authenticated HTTPS request to Level.io REST API v2 with retry/backoff.
    .DESCRIPTION
        Passes the raw API key in the Authorization header (NO "Bearer " prefix).
        Retries 429 and transient 5xx responses with bounded exponential backoff.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [ValidateSet('GET', 'POST', 'PUT', 'PATCH', 'DELETE')]
        [string]$Method,

        [Parameter(Mandatory = $true)]
        [string]$Path,

        [Parameter(Mandatory = $false)]
        [hashtable]$Query,

        [Parameter(Mandatory = $false)]
        $Body,

        [Parameter(Mandatory = $false)]
        [ValidateRange(0, 6)]
        [int]$MaxRetries = 3,

        [Parameter(Mandatory = $false)]
        [ValidateRange(5, 120)]
        [int]$TimeoutSeconds = 30,

        [Parameter(Mandatory = $false)]
        [switch]$Unauthenticated,

        [Parameter(Mandatory = $false)]
        [string]$BaseUrl,

        [Parameter(Mandatory = $false)]
        [switch]$AllowInsecureLoopback,

        [Parameter(Mandatory = $false)]
        [switch]$AllowCustomHost
    )

    if ([string]::IsNullOrWhiteSpace($Path) -or $Path -match '(?i)%2e|%2f|%5c|%7f' -or $Path -match '[\x00-\x1F\x7F]' -or $Path.Contains('\') -or $Path.Contains('?') -or $Path.Contains('#')) {
        $safeBadPath = Protect-LevelErrorText -Text $Path
        throw "Invalid API path '$safeBadPath'. Path must not be empty or contain encoded traversal/separator characters, control characters, backslashes, '?', or '#'."
    }

    $decodedPath = $Path
    for ($round = 0; $round -lt 8; $round++) {
        $nextDecoded = [Uri]::UnescapeDataString($decodedPath)
        if ($nextDecoded -match '(?i)%2e|%2f|%5c|%7f' -or $nextDecoded -match '[\x00-\x1F\x7F]' -or $nextDecoded.Contains('\') -or $nextDecoded.Contains('?') -or $nextDecoded.Contains('#')) {
            $safeBadPath = Protect-LevelErrorText -Text $Path
            throw "Invalid API path '$safeBadPath'. Path must not contain encoded traversal/separator or control characters."
        }
        if ($nextDecoded -eq $decodedPath) {
            break
        }
        $decodedPath = $nextDecoded
    }
    if ([Uri]::UnescapeDataString($decodedPath) -ne $decodedPath) {
        $safeBadPath = Protect-LevelErrorText -Text $Path
        throw "Invalid API path '$safeBadPath'. Path contains excessively nested percent-encoding."
    }

    foreach ($candidatePath in @($Path, $decodedPath)) {
        $noLead = if ($candidatePath.StartsWith('/')) { $candidatePath.Substring(1) } else { $candidatePath }
        if ([string]::IsNullOrEmpty($noLead)) {
            $safeBadPath = Protect-LevelErrorText -Text $Path
            throw "Invalid API path '$safeBadPath'. Path must not be empty."
        }
        foreach ($seg in $noLead.Split('/')) {
            if ($seg -eq '' -or $seg -eq '.' -or $seg -eq '..') {
                $safeBadPath = Protect-LevelErrorText -Text $Path
                throw "Invalid API path '$safeBadPath'. Path must not contain empty, '.', or '..' segments."
            }
        }
    }

    $resolvedBaseUrl = if ($Unauthenticated) {
        $candidateUrl = if (-not [string]::IsNullOrWhiteSpace($BaseUrl)) {
            $BaseUrl
        }
        elseif ($null -ne $script:LevelApiSession -and -not [string]::IsNullOrWhiteSpace($script:LevelApiSession.BaseUrl)) {
            $script:LevelApiSession.BaseUrl
        }
        elseif (-not [string]::IsNullOrWhiteSpace($env:LEVEL_API_BASE_URL)) {
            $env:LEVEL_API_BASE_URL
        }
        else {
            'https://api.level.io/v2'
        }
        $normalizedUrl = $candidateUrl.Trim().TrimEnd('/')
        if (-not (Test-AllowedApiBaseUrl -Url $normalizedUrl -AllowInsecureLoopback ([bool]$AllowInsecureLoopback) -AllowCustomHost ([bool]$AllowCustomHost))) {
            $safeCandidate = Protect-LevelErrorText -Text $candidateUrl
            throw "Invalid BaseUrl '$safeCandidate'. Level.io API base URL must target https://api.level.io without UserInfo/query/fragment (custom HTTPS hosts require -AllowCustomHost / LEVEL_API_ALLOW_CUSTOM_HOST=1; http:// loopback requires -AllowInsecureLoopback / LEVEL_API_ALLOW_INSECURE_LOOPBACK=1)."
        }
        Initialize-LevelTlsPolicy
        $normalizedUrl
    }
    else {
        if ($null -eq $script:LevelApiSession) {
            throw 'Not connected. Call Connect-LevelApi first.'
        }
        if (-not [string]::IsNullOrWhiteSpace($BaseUrl)) {
            $normalizedOverride = $BaseUrl.Trim().TrimEnd('/')
            if (-not (Test-AllowedApiBaseUrl -Url $normalizedOverride -AllowInsecureLoopback ([bool]$AllowInsecureLoopback) -AllowCustomHost ([bool]$AllowCustomHost))) {
                $safeOverride = Protect-LevelErrorText -Text $BaseUrl
                throw "Invalid BaseUrl '$safeOverride'. Level.io API base URL must target https://api.level.io without UserInfo/query/fragment (custom HTTPS hosts require -AllowCustomHost / LEVEL_API_ALLOW_CUSTOM_HOST=1; http:// loopback requires -AllowInsecureLoopback / LEVEL_API_ALLOW_INSECURE_LOOPBACK=1)."
            }
            $sessionUri = New-Object System.Uri ($script:LevelApiSession.BaseUrl)
            $overrideUri = New-Object System.Uri ($normalizedOverride)
            if (-not (Test-SameOrigin -LeftUri $sessionUri -RightUri $overrideUri)) {
                $safeOverride = Protect-LevelErrorText -Text $normalizedOverride
                throw "Refusing cross-origin BaseUrl override '$safeOverride' on an authenticated request. Pass -Unauthenticated or reconnect with Connect-LevelApi."
            }
            $normalizedOverride
        }
        else {
            $script:LevelApiSession.BaseUrl
        }
    }

    $baseUri = New-Object System.Uri ($resolvedBaseUrl)
    $relativePath = '/' + $Path.TrimStart('/')
    $uriBuilder = New-Object System.UriBuilder ($resolvedBaseUrl + $relativePath)

    $basePathPrefix = $baseUri.AbsolutePath.TrimEnd('/')
    $expectedPrefix = if ([string]::IsNullOrEmpty($basePathPrefix)) { '/' } else { $basePathPrefix + '/' }
    if (-not (Test-SameOrigin -LeftUri $baseUri -RightUri $uriBuilder.Uri) -or
        -not $uriBuilder.Uri.AbsolutePath.StartsWith($expectedPrefix, [StringComparison]::Ordinal)) {
        $safeBadPath = Protect-LevelErrorText -Text $Path
        throw "Invalid API path '$safeBadPath'. Resolved URI escapes base URL origin or path prefix."
    }

    if ($null -ne $Query -and $Query.Count -gt 0) {
        $pairs = New-Object System.Collections.Generic.List[string]
        foreach ($key in ($Query.Keys | Sort-Object)) {
            $val = $Query[$key]
            if ($null -ne $val -and "$val" -ne '') {
                $encKey = [Uri]::EscapeDataString([string]$key)
                $encVal = [Uri]::EscapeDataString([string]$val)
                $pairs.Add("${encKey}=${encVal}")
            }
        }
        $uriBuilder.Query = ($pairs -join '&')
    }

    $plainKey = $null
    $headers = $null
    try {
        $headers = @{
            Accept = 'application/json'
        }
        if (-not $Unauthenticated) {
            $plainKey = ConvertFrom-SecureStringToPlainText -SecureValue $script:LevelApiSession.ApiKeySecure
            $headers['Authorization'] = $plainKey
        }

        $params = @{
            Method             = $Method
            Uri                = $uriBuilder.Uri.AbsoluteUri
            Headers            = $headers
            TimeoutSec         = $TimeoutSeconds
            MaximumRedirection = 0
            ErrorAction        = 'Stop'
        }

        if ($null -ne $Body) {
            $utf8NoBom = New-Object System.Text.UTF8Encoding ($false)
            $jsonBody = if ($Body -is [string]) {
                $Body
            }
            else {
                $Body | ConvertTo-Json -Depth 10 -Compress
            }
            $params.ContentType = 'application/json; charset=utf-8'
            $params.Body = $utf8NoBom.GetBytes($jsonBody)
        }

        $isIdempotent = $Method -in @('GET', 'PUT', 'DELETE', 'PATCH')
        $attempt = 0
        while ($true) {
            try {
                # F-32: PS 5.1 DELETE with JSON body may send Expect: 100-continue; pending live api.level.io/v2 gateway verification.
                return Invoke-RestMethod @params
            }
            catch {
                $statusCode = Get-HttpStatusCode -ErrorRecord $_
                $isRetryable = ($statusCode -eq 429) -or ($isIdempotent -and ($statusCode -in @(500, 502, 503, 504)))
                if (-not $isRetryable -or $attempt -ge $MaxRetries) {
                    $safeStatus = if ($null -ne $statusCode) { "HTTP $statusCode" } else { 'Request error' }
                    $safePath = Protect-LevelErrorText -Text $relativePath -Secret $plainKey
                    $safeMsg = Protect-LevelErrorText -Text $_.Exception.Message -Secret $plainKey
                    throw "Level API $Method $safePath failed ($safeStatus): $safeMsg"
                }

                $retryAfter = Get-RetryAfterSecond -ErrorRecord $_
                $delaySeconds = if ($null -ne $retryAfter) {
                    [math]::Min([math]::Max($retryAfter, 1), 60)
                }
                else {
                    [int][math]::Min([math]::Pow(2, $attempt + 1), 30)
                }

                $attempt++
                Start-Sleep -Seconds $delaySeconds
            }
        }
    }
    finally {
        $plainKey = $null
        if ($null -ne $headers -and $headers.ContainsKey('Authorization')) {
            $headers.Remove('Authorization')
        }
    }
}

function Get-LevelPagedList {
    <#
    .SYNOPSIS
        Retrieves all items across cursor-paginated Level.io v2 list endpoints.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [string]$Path,

        [Parameter(Mandatory = $false)]
        [hashtable]$Query = @{},

        [Parameter(Mandatory = $false)]
        [ValidateRange(1, 100)]
        [int]$Limit = 100,

        [Parameter(Mandatory = $false)]
        [ValidateRange(1, 500)]
        [int]$MaxPages = 50,

        [Parameter(Mandatory = $false)]
        [string]$EndingBefore,

        [Parameter(Mandatory = $false)]
        [ValidateRange(0, 100000)]
        [int]$TotalLimit = 0
    )

    $pages = New-Object System.Collections.Generic.List[object]
    $seenCursors = New-Object System.Collections.Generic.HashSet[string] ([StringComparer]::Ordinal)
    $totalCollected = 0
    $useBackward = -not [string]::IsNullOrWhiteSpace($EndingBefore)
    $cursorParam = if ($useBackward) { 'ending_before' } else { 'starting_after' }
    $oppositeCursorParam = if ($useBackward) { 'starting_after' } else { 'ending_before' }
    $cursor = if ($useBackward) { $EndingBefore } else { $null }
    if ($null -ne $cursor) {
        $null = $seenCursors.Add($cursor)
    }
    $page = 0
    $hasMore = $false
    $stoppedEarlyWithMore = $false

    while ($page -lt $MaxPages) {
        $pageLimit = $Limit
        if ($TotalLimit -gt 0) {
            $remaining = $TotalLimit - $totalCollected
            if ($remaining -le 0) {
                break
            }
            $pageLimit = [math]::Min($Limit, $remaining)
        }

        $page++
        $pageQuery = @{}
        foreach ($k in $Query.Keys) {
            if ($k -ne $cursorParam -and $k -ne $oppositeCursorParam) {
                $pageQuery[$k] = $Query[$k]
            }
        }
        $pageQuery['limit'] = $pageLimit
        if (-not [string]::IsNullOrWhiteSpace($cursor)) {
            $pageQuery[$cursorParam] = $cursor
        }

        $response = Invoke-LevelApiRequest -Method 'GET' -Path $Path -Query $pageQuery
        $dataItems = @()
        if ($null -ne $response -and $null -ne $response.PSObject.Properties['data'] -and $null -ne $response.data) {
            $dataItems = @($response.data)
        }

        if ($dataItems.Count -gt 0) {
            [object[]]$pageSlice = if ($TotalLimit -gt 0 -and ($totalCollected + $dataItems.Count) -gt $TotalLimit) {
                $take = $TotalLimit - $totalCollected
                if ($useBackward) {
                    @($dataItems[($dataItems.Count - $take)..($dataItems.Count - 1)])
                }
                else {
                    @($dataItems[0..($take - 1)])
                }
            }
            else {
                @($dataItems)
            }
            $pages.Add($pageSlice)
            $totalCollected += $pageSlice.Length
        }

        $hasMore = $false
        if ($null -ne $response -and $null -ne $response.PSObject.Properties['has_more']) {
            $hasMore = [bool]$response.has_more
        }

        if ($TotalLimit -gt 0 -and $totalCollected -ge $TotalLimit) {
            break
        }

        if (-not $hasMore -or $dataItems.Count -eq 0) {
            break
        }

        $edgeItem = if ($useBackward) { $dataItems[0] } else { $dataItems[$dataItems.Count - 1] }
        if ($null -eq $edgeItem) {
            $stoppedEarlyWithMore = $true
            break
        }
        $idProp = $edgeItem.PSObject.Properties['id']
        if ($null -eq $idProp -or [string]::IsNullOrWhiteSpace([string]$idProp.Value)) {
            $stoppedEarlyWithMore = $true
            break
        }

        $nextCursor = [string]$idProp.Value
        if (-not $seenCursors.Add($nextCursor)) {
            $stoppedEarlyWithMore = $true
            break
        }
        $cursor = $nextCursor
    }

    $allItems = New-Object System.Collections.Generic.List[object]
    if ($useBackward) {
        for ($idx = $pages.Count - 1; $idx -ge 0; $idx--) {
            foreach ($entry in $pages[$idx]) {
                $allItems.Add($entry)
            }
        }
    }
    else {
        foreach ($pageArr in $pages) {
            foreach ($entry in $pageArr) {
                $allItems.Add($entry)
            }
        }
    }

    if (($stoppedEarlyWithMore -or $page -eq $MaxPages) -and $hasMore -and ($TotalLimit -eq 0 -or $allItems.Count -lt $TotalLimit)) {
        Write-Warning "Results for '$Path' were truncated after $page page(s) ($($allItems.Count) item(s) retrieved). Pass a higher -MaxPages or filter query."
    }

    return $allItems.ToArray()
}

# --- Activities ---
function Get-LevelActivity {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $false)][string]$Category,
        [Parameter(Mandatory = $false)][string]$SourceType,
        [Parameter(Mandatory = $false)][string]$InvolvingId,
        [Parameter(Mandatory = $false)][string]$DateFrom,
        [Parameter(Mandatory = $false)][string]$DateTo,
        [Parameter(Mandatory = $false)][ValidateRange(1, 100)][int]$Limit = 100,
        [Parameter(Mandatory = $false)][ValidateRange(1, 500)][int]$MaxPages = 50,
        [Parameter(Mandatory = $false)][ValidateRange(0, 100000)][int]$TotalLimit = 0,
        [Parameter(Mandatory = $false)][string]$EndingBefore
    )

    $q = @{}
    if ($Category) { $q['category'] = $Category }
    if ($SourceType) { $q['source_type'] = $SourceType }
    if ($InvolvingId) { $q['involving_id'] = $InvolvingId }
    if ($DateFrom) { $q['date_from'] = $DateFrom }
    if ($DateTo) { $q['date_to'] = $DateTo }
    $pagedParams = @{ Path = '/activities'; Query = $q; Limit = $Limit }
    if ($PSBoundParameters.ContainsKey('MaxPages')) { $pagedParams['MaxPages'] = $MaxPages }
    if ($PSBoundParameters.ContainsKey('TotalLimit')) { $pagedParams['TotalLimit'] = $TotalLimit }
    if (-not [string]::IsNullOrWhiteSpace($EndingBefore)) { $pagedParams['EndingBefore'] = $EndingBefore }
    return Get-LevelPagedList @pagedParams
}

# --- Alerts ---
function Get-LevelAlert {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $false)][string]$Id,
        [Parameter(Mandatory = $false)][string]$DeviceId,
        [Parameter(Mandatory = $false)][ValidateSet('active', 'resolved')][string]$Status,
        [Parameter(Mandatory = $false)][ValidateRange(1, 100)][int]$Limit = 100,
        [Parameter(Mandatory = $false)][ValidateRange(1, 500)][int]$MaxPages = 50,
        [Parameter(Mandatory = $false)][ValidateRange(0, 100000)][int]$TotalLimit = 0,
        [Parameter(Mandatory = $false)][string]$EndingBefore
    )

    if (-not [string]::IsNullOrWhiteSpace($Id)) {
        Assert-LevelResourceId -Value $Id -ParameterName 'Id'
        return Invoke-LevelApiRequest -Method 'GET' -Path ('/alerts/' + [Uri]::EscapeDataString($Id))
    }

    $q = @{}
    if ($DeviceId) { $q['device_id'] = $DeviceId }
    if ($Status) { $q['status'] = $Status }
    $pagedParams = @{ Path = '/alerts'; Query = $q; Limit = $Limit }
    if ($PSBoundParameters.ContainsKey('MaxPages')) { $pagedParams['MaxPages'] = $MaxPages }
    if ($PSBoundParameters.ContainsKey('TotalLimit')) { $pagedParams['TotalLimit'] = $TotalLimit }
    if (-not [string]::IsNullOrWhiteSpace($EndingBefore)) { $pagedParams['EndingBefore'] = $EndingBefore }
    return Get-LevelPagedList @pagedParams
}

function Resolve-LevelAlert {
    [CmdletBinding(SupportsShouldProcess = $true)]
    param(
        [Parameter(Mandatory = $true)][string]$Id
    )

    Assert-LevelResourceId -Value $Id -ParameterName 'Id'
    $path = '/alerts/' + [Uri]::EscapeDataString($Id) + '/resolve'
    if ($PSCmdlet.ShouldProcess("Level alert '$Id'", "POST $path")) {
        return Invoke-LevelApiRequest -Method 'POST' -Path $path
    }
}

# --- Automations & Webhooks ---
function Get-LevelAutomation {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $false)][ValidateRange(1, 100)][int]$Limit = 100,
        [Parameter(Mandatory = $false)][ValidateRange(1, 500)][int]$MaxPages = 50,
        [Parameter(Mandatory = $false)][ValidateRange(0, 100000)][int]$TotalLimit = 0,
        [Parameter(Mandatory = $false)][string]$EndingBefore
    )

    $pagedParams = @{ Path = '/automations'; Limit = $Limit }
    if ($PSBoundParameters.ContainsKey('MaxPages')) { $pagedParams['MaxPages'] = $MaxPages }
    if ($PSBoundParameters.ContainsKey('TotalLimit')) { $pagedParams['TotalLimit'] = $TotalLimit }
    if (-not [string]::IsNullOrWhiteSpace($EndingBefore)) { $pagedParams['EndingBefore'] = $EndingBefore }
    return Get-LevelPagedList @pagedParams
}

function Get-LevelAutomationRun {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][string]$Id,
        [Parameter(Mandatory = $false)][switch]$IncludeSteps
    )

    Assert-LevelResourceId -Value $Id -ParameterName 'Id'
    $q = @{}
    if ($IncludeSteps) { $q['include_steps'] = 'true' }
    return Invoke-LevelApiRequest -Method 'GET' -Path ('/automation-runs/' + [Uri]::EscapeDataString($Id)) -Query $q
}

function Get-LevelAutomationWebhook {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $false)][ValidateRange(1, 100)][int]$Limit = 100,
        [Parameter(Mandatory = $false)][ValidateRange(1, 500)][int]$MaxPages = 50,
        [Parameter(Mandatory = $false)][ValidateRange(0, 100000)][int]$TotalLimit = 0,
        [Parameter(Mandatory = $false)][string]$EndingBefore
    )

    $pagedParams = @{ Path = '/automations/webhooks'; Limit = $Limit }
    if ($PSBoundParameters.ContainsKey('MaxPages')) { $pagedParams['MaxPages'] = $MaxPages }
    if ($PSBoundParameters.ContainsKey('TotalLimit')) { $pagedParams['TotalLimit'] = $TotalLimit }
    if (-not [string]::IsNullOrWhiteSpace($EndingBefore)) { $pagedParams['EndingBefore'] = $EndingBefore }
    return Get-LevelPagedList @pagedParams
}

function Invoke-LevelAutomationWebhook {
    [CmdletBinding(SupportsShouldProcess = $true)]
    param(
        [Parameter(Mandatory = $true)][string]$Token,
        [Parameter(Mandatory = $false)][AllowEmptyCollection()][string[]]$DeviceIds,
        [Parameter(Mandatory = $false)][hashtable]$Parameters,
        [Parameter(Mandatory = $false)][switch]$Unauthenticated,
        [Parameter(Mandatory = $false)][string]$BaseUrl,
        [Parameter(Mandatory = $false)][switch]$AllowInsecureLoopback,
        [Parameter(Mandatory = $false)][switch]$AllowCustomHost
    )

    Assert-LevelResourceId -Value $Token -ParameterName 'Token' -RedactValue

    $hasDeviceIds = ($null -ne $DeviceIds -and $DeviceIds.Count -gt 0)
    if ($null -ne $Parameters -and $hasDeviceIds) {
        foreach ($k in $Parameters.Keys) {
            if ([string]$k -ieq 'device_ids') {
                throw "Do not specify 'device_ids' in -Parameters when -DeviceIds is also provided."
            }
        }
    }

    $body = @{}
    if ($hasDeviceIds) {
        $body['device_ids'] = @($DeviceIds)
    }
    if ($null -ne $Parameters) {
        foreach ($k in $Parameters.Keys) {
            $body[[string]$k] = [string]$Parameters[$k]
        }
    }
    $payload = if ($body.Count -eq 0) { '{}' } else { $body }

    $deviceCount = if ($hasDeviceIds) { $DeviceIds.Count } else { 0 }
    $path = '/automations/webhooks/' + [Uri]::EscapeDataString($Token)
    if ($PSCmdlet.ShouldProcess("Level webhook token (redacted) targeting $deviceCount device(s)", 'POST /automations/webhooks/{token}')) {
        $reqParams = @{
            Method = 'POST'
            Path   = $path
            Body   = $payload
        }
        $isCrossOrigin = $false
        if ($null -ne $script:LevelApiSession -and -not [string]::IsNullOrWhiteSpace($BaseUrl)) {
            $overrideUri = $null
            $sessionUri = $null
            $normOverride = $BaseUrl.Trim().TrimEnd('/')
            if ([Uri]::TryCreate($normOverride, [UriKind]::Absolute, [ref]$overrideUri) -and
                [Uri]::TryCreate($script:LevelApiSession.BaseUrl, [UriKind]::Absolute, [ref]$sessionUri)) {
                $isCrossOrigin = -not (Test-SameOrigin -LeftUri $sessionUri -RightUri $overrideUri)
            }
            else {
                $isCrossOrigin = $true
            }
        }
        if ($Unauthenticated -or $null -eq $script:LevelApiSession -or $isCrossOrigin) {
            $reqParams['Unauthenticated'] = $true
        }
        if (-not [string]::IsNullOrWhiteSpace($BaseUrl)) {
            $reqParams['BaseUrl'] = $BaseUrl
        }
        if ($AllowInsecureLoopback) {
            $reqParams['AllowInsecureLoopback'] = $true
        }
        if ($AllowCustomHost) {
            $reqParams['AllowCustomHost'] = $true
        }
        return Invoke-LevelApiRequest @reqParams
    }
}

# --- Custom Fields & Values ---
function Get-LevelCustomField {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $false)][string]$Id,
        [Parameter(Mandatory = $false)][ValidateRange(1, 100)][int]$Limit = 100,
        [Parameter(Mandatory = $false)][ValidateRange(1, 500)][int]$MaxPages = 50,
        [Parameter(Mandatory = $false)][ValidateRange(0, 100000)][int]$TotalLimit = 0,
        [Parameter(Mandatory = $false)][string]$EndingBefore
    )

    if (-not [string]::IsNullOrWhiteSpace($Id)) {
        Assert-LevelResourceId -Value $Id -ParameterName 'Id'
        return Invoke-LevelApiRequest -Method 'GET' -Path ('/custom-fields/' + [Uri]::EscapeDataString($Id))
    }
    $pagedParams = @{ Path = '/custom-fields'; Limit = $Limit }
    if ($PSBoundParameters.ContainsKey('MaxPages')) { $pagedParams['MaxPages'] = $MaxPages }
    if ($PSBoundParameters.ContainsKey('TotalLimit')) { $pagedParams['TotalLimit'] = $TotalLimit }
    if (-not [string]::IsNullOrWhiteSpace($EndingBefore)) { $pagedParams['EndingBefore'] = $EndingBefore }
    return Get-LevelPagedList @pagedParams
}

function New-LevelCustomField {
    [CmdletBinding(SupportsShouldProcess = $true)]
    param(
        [Parameter(Mandatory = $true)][string]$Name,
        [Parameter(Mandatory = $false)][switch]$AdminOnly
    )

    $body = @{ name = $Name; admin_only = [bool]$AdminOnly }
    if ($PSCmdlet.ShouldProcess("Custom field '$Name'", 'POST /custom-fields')) {
        return Invoke-LevelApiRequest -Method 'POST' -Path '/custom-fields' -Body $body
    }
}

function Update-LevelCustomField {
    [CmdletBinding(SupportsShouldProcess = $true)]
    param(
        [Parameter(Mandatory = $true)][string]$Id,
        [Parameter(Mandatory = $false)][string]$Name,
        [Parameter(Mandatory = $false)][Nullable[bool]]$AdminOnly
    )

    Assert-LevelResourceId -Value $Id -ParameterName 'Id'
    $body = @{}
    if ($PSBoundParameters.ContainsKey('Name')) { $body['name'] = $Name }
    if ($PSBoundParameters.ContainsKey('AdminOnly') -and $null -ne $AdminOnly) { $body['admin_only'] = [bool]$AdminOnly }
    if ($body.Count -eq 0) {
        throw 'Specify at least -Name or -AdminOnly.'
    }

    $path = '/custom-fields/' + [Uri]::EscapeDataString($Id)
    if ($PSCmdlet.ShouldProcess("Custom field '$Id'", "PATCH $path")) {
        return Invoke-LevelApiRequest -Method 'PATCH' -Path $path -Body $body
    }
}

function Remove-LevelCustomField {
    [CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'High')]
    param(
        [Parameter(Mandatory = $true)][string]$Id
    )

    Assert-LevelResourceId -Value $Id -ParameterName 'Id'
    $path = '/custom-fields/' + [Uri]::EscapeDataString($Id)
    if ($PSCmdlet.ShouldProcess("Custom field '$Id'", "DELETE $path")) {
        return Invoke-LevelApiRequest -Method 'DELETE' -Path $path
    }
}

function Get-LevelCustomFieldValue {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $false)][string]$AssignedToId,
        [Parameter(Mandatory = $false)][string]$CustomFieldId,
        [Parameter(Mandatory = $false)][ValidateRange(1, 100)][int]$Limit = 100,
        [Parameter(Mandatory = $false)][ValidateRange(1, 500)][int]$MaxPages = 50,
        [Parameter(Mandatory = $false)][ValidateRange(0, 100000)][int]$TotalLimit = 0,
        [Parameter(Mandatory = $false)][string]$EndingBefore
    )

    $q = @{}
    if ($AssignedToId) { $q['assigned_to_id'] = $AssignedToId }
    if ($CustomFieldId) { $q['custom_field_id'] = $CustomFieldId }
    $pagedParams = @{ Path = '/custom-field-values'; Query = $q; Limit = $Limit }
    if ($PSBoundParameters.ContainsKey('MaxPages')) { $pagedParams['MaxPages'] = $MaxPages }
    if ($PSBoundParameters.ContainsKey('TotalLimit')) { $pagedParams['TotalLimit'] = $TotalLimit }
    if (-not [string]::IsNullOrWhiteSpace($EndingBefore)) { $pagedParams['EndingBefore'] = $EndingBefore }
    return Get-LevelPagedList @pagedParams
}

function Set-LevelCustomFieldValue {
    [CmdletBinding(SupportsShouldProcess = $true)]
    param(
        [Parameter(Mandatory = $true)][string]$CustomFieldId,
        [Parameter(Mandatory = $false)][string]$AssignedToId,
        [Parameter(Mandatory = $true)][AllowEmptyString()][string]$Value,
        [Parameter(Mandatory = $false)][switch]$Force
    )

    $body = @{
        custom_field_id = $CustomFieldId
        value           = $Value
    }
    $targetLabel = 'organization (global)'
    if (-not [string]::IsNullOrWhiteSpace($AssignedToId)) {
        $body['assigned_to_id'] = $AssignedToId
        $targetLabel = "'$AssignedToId'"
    }
    if ($Force) { $body['force'] = $true }
    if ($PSCmdlet.ShouldProcess("Custom field '$CustomFieldId' on $targetLabel", 'PATCH /custom-field-values')) {
        return Invoke-LevelApiRequest -Method 'PATCH' -Path '/custom-field-values' -Body $body
    }
}

function Remove-LevelCustomFieldValue {
    [CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'High')]
    param(
        [Parameter(Mandatory = $true)][string]$CustomFieldId,
        [Parameter(Mandatory = $false)][string]$AssignedToId,
        [Parameter(Mandatory = $false)][switch]$Force
    )

    $body = @{
        custom_field_id = $CustomFieldId
    }
    $targetLabel = 'organization (global)'
    if (-not [string]::IsNullOrWhiteSpace($AssignedToId)) {
        $body['assigned_to_id'] = $AssignedToId
        $targetLabel = "'$AssignedToId'"
    }
    if ($Force) { $body['force'] = $true }
    if ($PSCmdlet.ShouldProcess("Custom field value '$CustomFieldId' on $targetLabel", 'DELETE /custom-field-values')) {
        return Invoke-LevelApiRequest -Method 'DELETE' -Path '/custom-field-values' -Body $body
    }
}

# --- Devices ---
function Get-LevelDevice {
    <#
    .SYNOPSIS
        Retrieves one or more devices from Level.io REST API v2.
    .DESCRIPTION
        WARNING (F-10): Specifying -Include 'recovery_keys' returns plaintext BitLocker
        or FileVault recovery passwords. Handle responses as sensitive secrets and avoid
        logging them or exposing them to LLM/MCP contexts.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $false)][string]$Id,
        [Parameter(Mandatory = $false)][string]$GroupId,
        [Parameter(Mandatory = $false)][string]$AncestorGroupId,
        [Parameter(Mandatory = $false)][string]$TagId,
        [Parameter(Mandatory = $false)][string]$Hostname,
        [Parameter(Mandatory = $false)][string]$SerialNumber,
        [Parameter(Mandatory = $false)]
        [ValidateSet('operating_system', 'cpus', 'memory', 'disks', 'recovery_keys', 'network_interfaces', 'motherboard', 'security')]
        [string[]]$Include,
        [Parameter(Mandatory = $false)][ValidateRange(1, 100)][int]$Limit = 100,
        [Parameter(Mandatory = $false)][ValidateRange(1, 500)][int]$MaxPages = 50,
        [Parameter(Mandatory = $false)][ValidateRange(0, 100000)][int]$TotalLimit = 0,
        [Parameter(Mandatory = $false)][string]$EndingBefore
    )

    $q = @{}
    if ($null -ne $Include) {
        foreach ($item in $Include) {
            $q["include_$item"] = 'true'
        }
    }

    if (-not [string]::IsNullOrWhiteSpace($Id)) {
        Assert-LevelResourceId -Value $Id -ParameterName 'Id'
        return Invoke-LevelApiRequest -Method 'GET' -Path ('/devices/' + [Uri]::EscapeDataString($Id)) -Query $q
    }

    if ($GroupId) { $q['group_id'] = $GroupId }
    if ($AncestorGroupId) { $q['ancestor_group_id'] = $AncestorGroupId }
    if ($TagId) { $q['tag_id'] = $TagId }
    if ($Hostname) { $q['hostname'] = $Hostname }
    if ($SerialNumber) { $q['serial_number'] = $SerialNumber }
    $pagedParams = @{ Path = '/devices'; Query = $q; Limit = $Limit }
    if ($PSBoundParameters.ContainsKey('MaxPages')) { $pagedParams['MaxPages'] = $MaxPages }
    if ($PSBoundParameters.ContainsKey('TotalLimit')) { $pagedParams['TotalLimit'] = $TotalLimit }
    if (-not [string]::IsNullOrWhiteSpace($EndingBefore)) { $pagedParams['EndingBefore'] = $EndingBefore }
    return Get-LevelPagedList @pagedParams
}

function Update-LevelDevice {
    [CmdletBinding(SupportsShouldProcess = $true)]
    param(
        [Parameter(Mandatory = $true)][string]$Id,
        [Parameter(Mandatory = $false)][string]$Name,
        [Parameter(Mandatory = $false)][AllowEmptyString()][string]$Notes,
        [Parameter(Mandatory = $false)][string]$GroupId,
        [Parameter(Mandatory = $false)][switch]$ClearGroup
    )

    Assert-LevelResourceId -Value $Id -ParameterName 'Id'
    if ($PSBoundParameters.ContainsKey('GroupId') -and $ClearGroup) {
        throw 'Cannot specify both -GroupId and -ClearGroup.'
    }

    $body = @{}
    if ($PSBoundParameters.ContainsKey('Name')) { $body['name'] = $Name }
    if ($PSBoundParameters.ContainsKey('Notes')) { $body['notes'] = $Notes }
    if ($ClearGroup) {
        $body['group_id'] = $null
    }
    elseif ($PSBoundParameters.ContainsKey('GroupId')) {
        $body['group_id'] = $GroupId
    }
    if ($body.Count -eq 0) {
        throw 'Specify at least one of -Name, -Notes, -GroupId, or -ClearGroup.'
    }

    $path = '/devices/' + [Uri]::EscapeDataString($Id)
    if ($PSCmdlet.ShouldProcess("Device '$Id'", "PATCH $path")) {
        return Invoke-LevelApiRequest -Method 'PATCH' -Path $path -Body $body
    }
}

function Remove-LevelDevice {
    [CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'High')]
    param(
        [Parameter(Mandatory = $true)][string]$Id
    )

    Assert-LevelResourceId -Value $Id -ParameterName 'Id'
    $path = '/devices/' + [Uri]::EscapeDataString($Id)
    if ($PSCmdlet.ShouldProcess("Device '$Id'", "DELETE $path")) {
        return Invoke-LevelApiRequest -Method 'DELETE' -Path $path
    }
}

# --- Groups ---
function Get-LevelGroup {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $false)][string]$Id,
        [Parameter(Mandatory = $false)][string]$ParentId,
        [Parameter(Mandatory = $false)][ValidateRange(1, 100)][int]$Limit = 100,
        [Parameter(Mandatory = $false)][ValidateRange(1, 500)][int]$MaxPages = 50,
        [Parameter(Mandatory = $false)][ValidateRange(0, 100000)][int]$TotalLimit = 0,
        [Parameter(Mandatory = $false)][string]$EndingBefore
    )

    if (-not [string]::IsNullOrWhiteSpace($Id)) {
        Assert-LevelResourceId -Value $Id -ParameterName 'Id'
        return Invoke-LevelApiRequest -Method 'GET' -Path ('/groups/' + [Uri]::EscapeDataString($Id))
    }

    $q = @{}
    if ($ParentId) { $q['parent_id'] = $ParentId }
    $pagedParams = @{ Path = '/groups'; Query = $q; Limit = $Limit }
    if ($PSBoundParameters.ContainsKey('MaxPages')) { $pagedParams['MaxPages'] = $MaxPages }
    if ($PSBoundParameters.ContainsKey('TotalLimit')) { $pagedParams['TotalLimit'] = $TotalLimit }
    if (-not [string]::IsNullOrWhiteSpace($EndingBefore)) { $pagedParams['EndingBefore'] = $EndingBefore }
    return Get-LevelPagedList @pagedParams
}

function New-LevelGroup {
    [CmdletBinding(SupportsShouldProcess = $true)]
    param(
        [Parameter(Mandatory = $true)][string]$Name,
        [Parameter(Mandatory = $false)][string]$ParentId
    )

    $body = @{ name = $Name }
    if ($ParentId) { $body['parent_id'] = $ParentId }
    if ($PSCmdlet.ShouldProcess("Group '$Name'", 'POST /groups')) {
        return Invoke-LevelApiRequest -Method 'POST' -Path '/groups' -Body $body
    }
}

function Update-LevelGroup {
    [CmdletBinding(SupportsShouldProcess = $true)]
    param(
        [Parameter(Mandatory = $true)][string]$Id,
        [Parameter(Mandatory = $false)][string]$Name,
        [Parameter(Mandatory = $false)][string]$ParentId,
        [Parameter(Mandatory = $false)][switch]$RootGroup
    )

    Assert-LevelResourceId -Value $Id -ParameterName 'Id'
    if ($PSBoundParameters.ContainsKey('ParentId') -and $RootGroup) {
        throw 'Cannot specify both -ParentId and -RootGroup.'
    }

    $body = @{}
    if ($PSBoundParameters.ContainsKey('Name')) { $body['name'] = $Name }
    if ($RootGroup) {
        $body['parent_id'] = $null
    }
    elseif ($PSBoundParameters.ContainsKey('ParentId')) {
        $body['parent_id'] = $ParentId
    }
    if ($body.Count -eq 0) {
        throw 'Specify at least one of -Name, -ParentId, or -RootGroup.'
    }

    $path = '/groups/' + [Uri]::EscapeDataString($Id)
    if ($PSCmdlet.ShouldProcess("Group '$Id'", "PATCH $path")) {
        return Invoke-LevelApiRequest -Method 'PATCH' -Path $path -Body $body
    }
}

function Remove-LevelGroup {
    [CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'High')]
    param(
        [Parameter(Mandatory = $true)][string]$Id
    )

    Assert-LevelResourceId -Value $Id -ParameterName 'Id'
    $path = '/groups/' + [Uri]::EscapeDataString($Id)
    if ($PSCmdlet.ShouldProcess("Group '$Id'", "DELETE $path")) {
        return Invoke-LevelApiRequest -Method 'DELETE' -Path $path
    }
}

function Add-LevelGroupDevice {
    [CmdletBinding(SupportsShouldProcess = $true)]
    param(
        [Parameter(Mandatory = $true)][string]$Id,
        [Parameter(Mandatory = $true)][string[]]$DeviceIds
    )

    Assert-LevelResourceId -Value $Id -ParameterName 'Id'
    $path = '/groups/' + [Uri]::EscapeDataString($Id) + '/devices'
    if ($PSCmdlet.ShouldProcess("Assign $($DeviceIds.Count) device(s) to group '$Id'", "POST $path")) {
        return Invoke-LevelApiRequest -Method 'POST' -Path $path -Body @{ device_ids = @($DeviceIds) }
    }
}

function Remove-LevelGroupDevice {
    [CmdletBinding(SupportsShouldProcess = $true)]
    param(
        [Parameter(Mandatory = $true)][string]$Id,
        [Parameter(Mandatory = $true)][string[]]$DeviceIds
    )

    Assert-LevelResourceId -Value $Id -ParameterName 'Id'
    $path = '/groups/' + [Uri]::EscapeDataString($Id) + '/devices'
    if ($PSCmdlet.ShouldProcess("Remove $($DeviceIds.Count) device(s) from group '$Id'", "DELETE $path")) {
        return Invoke-LevelApiRequest -Method 'DELETE' -Path $path -Body @{ device_ids = @($DeviceIds) }
    }
}

# --- Tags ---
function Get-LevelTag {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $false)][string]$Id,
        [Parameter(Mandatory = $false)][string]$DeviceId,
        [Parameter(Mandatory = $false)][ValidateRange(1, 100)][int]$Limit = 100,
        [Parameter(Mandatory = $false)][ValidateRange(1, 500)][int]$MaxPages = 50,
        [Parameter(Mandatory = $false)][ValidateRange(0, 100000)][int]$TotalLimit = 0,
        [Parameter(Mandatory = $false)][string]$EndingBefore
    )

    if (-not [string]::IsNullOrWhiteSpace($Id)) {
        Assert-LevelResourceId -Value $Id -ParameterName 'Id'
        return Invoke-LevelApiRequest -Method 'GET' -Path ('/tags/' + [Uri]::EscapeDataString($Id))
    }

    $q = @{}
    if ($DeviceId) { $q['device_id'] = $DeviceId }
    $pagedParams = @{ Path = '/tags'; Query = $q; Limit = $Limit }
    if ($PSBoundParameters.ContainsKey('MaxPages')) { $pagedParams['MaxPages'] = $MaxPages }
    if ($PSBoundParameters.ContainsKey('TotalLimit')) { $pagedParams['TotalLimit'] = $TotalLimit }
    if (-not [string]::IsNullOrWhiteSpace($EndingBefore)) { $pagedParams['EndingBefore'] = $EndingBefore }
    return Get-LevelPagedList @pagedParams
}

function New-LevelTag {
    [CmdletBinding(SupportsShouldProcess = $true)]
    param(
        [Parameter(Mandatory = $true)][string]$Name
    )

    if ($PSCmdlet.ShouldProcess("Tag '$Name'", 'POST /tags')) {
        return Invoke-LevelApiRequest -Method 'POST' -Path '/tags' -Body @{ name = $Name }
    }
}

function Update-LevelTag {
    [CmdletBinding(SupportsShouldProcess = $true)]
    param(
        [Parameter(Mandatory = $true)][string]$Id,
        [Parameter(Mandatory = $true)][string]$Name
    )

    Assert-LevelResourceId -Value $Id -ParameterName 'Id'
    $path = '/tags/' + [Uri]::EscapeDataString($Id)
    if ($PSCmdlet.ShouldProcess("Tag '$Id'", "PATCH $path")) {
        return Invoke-LevelApiRequest -Method 'PATCH' -Path $path -Body @{ name = $Name }
    }
}

function Remove-LevelTag {
    [CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'High')]
    param(
        [Parameter(Mandatory = $true)][string]$Id
    )

    Assert-LevelResourceId -Value $Id -ParameterName 'Id'
    $path = '/tags/' + [Uri]::EscapeDataString($Id)
    if ($PSCmdlet.ShouldProcess("Tag '$Id'", "DELETE $path")) {
        return Invoke-LevelApiRequest -Method 'DELETE' -Path $path
    }
}

function Add-LevelTagDevice {
    [CmdletBinding(SupportsShouldProcess = $true)]
    param(
        [Parameter(Mandatory = $true)][string]$Id,
        [Parameter(Mandatory = $true)][string[]]$DeviceIds
    )

    Assert-LevelResourceId -Value $Id -ParameterName 'Id'
    $path = '/tags/' + [Uri]::EscapeDataString($Id) + '/devices'
    if ($PSCmdlet.ShouldProcess("Tag $($DeviceIds.Count) device(s) with '$Id'", "POST $path")) {
        return Invoke-LevelApiRequest -Method 'POST' -Path $path -Body @{ device_ids = @($DeviceIds) }
    }
}

function Remove-LevelTagDevice {
    [CmdletBinding(SupportsShouldProcess = $true)]
    param(
        [Parameter(Mandatory = $true)][string]$Id,
        [Parameter(Mandatory = $true)][string[]]$DeviceIds
    )

    Assert-LevelResourceId -Value $Id -ParameterName 'Id'
    $path = '/tags/' + [Uri]::EscapeDataString($Id) + '/devices'
    if ($PSCmdlet.ShouldProcess("Untag $($DeviceIds.Count) device(s) from '$Id'", "DELETE $path")) {
        return Invoke-LevelApiRequest -Method 'DELETE' -Path $path -Body @{ device_ids = @($DeviceIds) }
    }
}

# --- Updates ---
function Get-LevelUpdate {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $false)][string]$Id,
        [Parameter(Mandatory = $false)][string]$DeviceId,
        [Parameter(Mandatory = $false)][ValidateSet('available', 'installed')][string]$Status,
        [Parameter(Mandatory = $false)][string]$Category,
        [Parameter(Mandatory = $false)][ValidateRange(1, 100)][int]$Limit = 100,
        [Parameter(Mandatory = $false)][ValidateRange(1, 500)][int]$MaxPages = 50,
        [Parameter(Mandatory = $false)][ValidateRange(0, 100000)][int]$TotalLimit = 0,
        [Parameter(Mandatory = $false)][string]$EndingBefore
    )

    if (-not [string]::IsNullOrWhiteSpace($Id)) {
        Assert-LevelResourceId -Value $Id -ParameterName 'Id'
        return Invoke-LevelApiRequest -Method 'GET' -Path ('/updates/' + [Uri]::EscapeDataString($Id))
    }

    $q = @{}
    if ($DeviceId) { $q['device_id'] = $DeviceId }
    if ($Status) { $q['status'] = $Status }
    if ($Category) { $q['category'] = $Category }
    $pagedParams = @{ Path = '/updates'; Query = $q; Limit = $Limit }
    if ($PSBoundParameters.ContainsKey('MaxPages')) { $pagedParams['MaxPages'] = $MaxPages }
    if ($PSBoundParameters.ContainsKey('TotalLimit')) { $pagedParams['TotalLimit'] = $TotalLimit }
    if (-not [string]::IsNullOrWhiteSpace($EndingBefore)) { $pagedParams['EndingBefore'] = $EndingBefore }
    return Get-LevelPagedList @pagedParams
}

# --- Webhooks ---
function Test-LevelWebhookSignature {
    <#
    .SYNOPSIS
        Verifies a Level.io webhook X-Level-Signature header using HMAC-SHA256.
    #>
    [CmdletBinding(DefaultParameterSetName = 'StringBody')]
    param(
        [Parameter(Mandatory = $true, ParameterSetName = 'StringBody')]
        [AllowEmptyString()]
        [string]$RawBody,

        [Parameter(Mandatory = $true, ParameterSetName = 'ByteBody')]
        [AllowEmptyCollection()]
        [byte[]]$RawBodyBytes,

        [Parameter(Mandatory = $true)]
        [AllowEmptyString()]
        [string]$SignatureHeader,

        [Parameter(Mandatory = $true)]
        [System.Security.SecureString]$Secret
    )

    if ([string]::IsNullOrWhiteSpace($SignatureHeader) -or $SignatureHeader.Length -gt 256 -or $Secret.Length -eq 0) {
        return $false
    }

    $utf8NoBom = New-Object System.Text.UTF8Encoding ($false)
    [byte[]]$bodyBytes = @()
    if ($PSCmdlet.ParameterSetName -eq 'ByteBody') {
        if ($null -ne $RawBodyBytes) {
            $bodyBytes = $RawBodyBytes
        }
    }
    else {
        $bodyBytes = $utf8NoBom.GetBytes($RawBody)
    }

    $plainSecret = $null
    $keyBytes = $null
    $hmac = $null
    try {
        $plainSecret = ConvertFrom-SecureStringToPlainText -SecureValue $Secret
        $keyBytes = $utf8NoBom.GetBytes($plainSecret)
        $hmac = New-Object System.Security.Cryptography.HMACSHA256 (, $keyBytes)
        $digest = $hmac.ComputeHash($bodyBytes)
        $expected = 'sha256=' + (ConvertTo-LowerHex -Bytes $digest)

        $expectedBytes = $utf8NoBom.GetBytes($expected)
        $actualBytes = $utf8NoBom.GetBytes($SignatureHeader.Trim())
        return Test-ConstantTimeEquality -Left $actualBytes -Right $expectedBytes
    }
    finally {
        $plainSecret = $null
        if ($null -ne $keyBytes) {
            [Array]::Clear($keyBytes, 0, $keyBytes.Length)
            $keyBytes = $null
        }
        if ($null -ne $hmac) {
            $hmac.Dispose()
        }
    }
}

Export-ModuleMember -Function @(
    'Connect-LevelApi',
    'Disconnect-LevelApi',
    'Invoke-LevelApiRequest',
    'Get-LevelPagedList',
    'Get-LevelActivity',
    'Get-LevelAlert',
    'Resolve-LevelAlert',
    'Get-LevelAutomation',
    'Get-LevelAutomationRun',
    'Get-LevelAutomationWebhook',
    'Invoke-LevelAutomationWebhook',
    'Get-LevelCustomField',
    'New-LevelCustomField',
    'Update-LevelCustomField',
    'Remove-LevelCustomField',
    'Get-LevelCustomFieldValue',
    'Set-LevelCustomFieldValue',
    'Remove-LevelCustomFieldValue',
    'Get-LevelDevice',
    'Update-LevelDevice',
    'Remove-LevelDevice',
    'Get-LevelGroup',
    'New-LevelGroup',
    'Update-LevelGroup',
    'Remove-LevelGroup',
    'Add-LevelGroupDevice',
    'Remove-LevelGroupDevice',
    'Get-LevelTag',
    'New-LevelTag',
    'Update-LevelTag',
    'Remove-LevelTag',
    'Add-LevelTagDevice',
    'Remove-LevelTagDevice',
    'Get-LevelUpdate',
    'Test-LevelWebhookSignature'
)
