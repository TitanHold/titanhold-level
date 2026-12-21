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

function Test-ConstantTimeEquals {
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

function Get-RetryAfterSeconds {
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
        # PowerShell 7+ (HttpResponseMessage)
        if ($null -ne $response.Headers -and $null -ne $response.Headers.PSObject.Properties['RetryAfter']) {
            $ra = $response.Headers.RetryAfter
            if ($null -ne $ra -and $null -ne $ra.Delta) {
                return [int][math]::Ceiling($ra.Delta.TotalSeconds)
            }
        }
        # Windows PowerShell 5.1 (HttpWebResponse)
        if ($null -ne $response.Headers) {
            $raw = $response.Headers['Retry-After']
            $parsed = 0
            if ($null -ne $raw -and [int]::TryParse([string]$raw, [ref]$parsed) -and $parsed -ge 0) {
                return $parsed
            }
        }
    }
    catch {
        return $defaultSeconds
    }

    return $defaultSeconds
}

function Connect-LevelApi {
    <#
    .SYNOPSIS
        Configures the module session for Level.io Public REST API v2.
    .DESCRIPTION
        Reads the API key from -ApiKey (SecureString) or the LEVEL_API_KEY environment variable.
        Requires HTTPS base URLs and stores only a SecureString in session state.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $false)]
        [System.Security.SecureString]$ApiKey,

        [Parameter(Mandatory = $false)]
        [string]$BaseUrl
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
    $uri = $null
    if (-not [Uri]::TryCreate($normalizedUrl, [UriKind]::Absolute, [ref]$uri) -or $uri.Scheme -ne 'https') {
        throw "Invalid BaseUrl '$BaseUrl'. Level.io API base URL must be a valid https:// URL."
    }

    $resolvedKey = $ApiKey
    if ($null -eq $resolvedKey) {
        if ([string]::IsNullOrWhiteSpace($env:LEVEL_API_KEY)) {
            throw 'No API key supplied. Pass -ApiKey (SecureString) or set $env:LEVEL_API_KEY.'
        }
        $resolvedKey = New-Object System.Security.SecureString
        foreach ($ch in $env:LEVEL_API_KEY.ToCharArray()) {
            $resolvedKey.AppendChar($ch)
        }
        $resolvedKey.MakeReadOnly()
    }

    if ($resolvedKey.Length -eq 0) {
        throw 'API key must not be empty.'
    }

    if ($PSVersionTable.PSEdition -eq 'Desktop') {
        [System.Net.ServicePointManager]::SecurityProtocol =
            [System.Net.ServicePointManager]::SecurityProtocol -bor [System.Net.SecurityProtocolType]::Tls12
    }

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
        [int]$TimeoutSeconds = 30
    )

    if ($null -eq $script:LevelApiSession) {
        throw 'Not connected. Call Connect-LevelApi first.'
    }

    $relativePath = '/' + $Path.TrimStart('/')
    $uriBuilder = New-Object System.UriBuilder ($script:LevelApiSession.BaseUrl + $relativePath)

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
        $plainKey = ConvertFrom-SecureStringToPlainText -SecureValue $script:LevelApiSession.ApiKeySecure
        $headers = @{
            Authorization = $plainKey
            Accept        = 'application/json'
        }

        $params = @{
            Method      = $Method
            Uri         = $uriBuilder.Uri.AbsoluteUri
            Headers     = $headers
            TimeoutSec  = $TimeoutSeconds
            ErrorAction = 'Stop'
        }

        if ($null -ne $Body) {
            $params.ContentType = 'application/json'
            if ($Body -is [string]) {
                $params.Body = $Body
            }
            else {
                $params.Body = ($Body | ConvertTo-Json -Depth 10 -Compress)
            }
        }

        $attempt = 0
        while ($true) {
            try {
                return Invoke-RestMethod @params
            }
            catch {
                $statusCode = Get-HttpStatusCode -ErrorRecord $_
                $isRetryable = ($statusCode -eq 429) -or ($statusCode -in @(500, 502, 503, 504))
                if (-not $isRetryable -or $attempt -ge $MaxRetries) {
                    $safeStatus = if ($null -ne $statusCode) { "HTTP $statusCode" } else { 'Request error' }
                    throw "Level API $Method $relativePath failed ($safeStatus): $($_.Exception.Message)"
                }

                $retryAfter = Get-RetryAfterSeconds -ErrorRecord $_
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
        if ($null -ne $headers) {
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
        [int]$MaxPages = 50
    )

    $allItems = New-Object System.Collections.Generic.List[object]
    $cursor = $null
    $page = 0

    while ($page -lt $MaxPages) {
        $page++
        $pageQuery = @{}
        foreach ($k in $Query.Keys) {
            $pageQuery[$k] = $Query[$k]
        }
        $pageQuery['limit'] = $Limit
        if (-not [string]::IsNullOrWhiteSpace($cursor)) {
            $pageQuery['starting_after'] = $cursor
        }

        $response = Invoke-LevelApiRequest -Method 'GET' -Path $Path -Query $pageQuery
        $dataItems = @()
        if ($null -ne $response -and $null -ne $response.PSObject.Properties['data'] -and $null -ne $response.data) {
            $dataItems = @($response.data)
        }

        foreach ($item in $dataItems) {
            $allItems.Add($item)
        }

        $hasMore = $false
        if ($null -ne $response -and $null -ne $response.PSObject.Properties['has_more']) {
            $hasMore = [bool]$response.has_more
        }

        if (-not $hasMore -or $dataItems.Count -eq 0) {
            break
        }

        $lastItem = $dataItems[$dataItems.Count - 1]
        $idProp = $lastItem.PSObject.Properties['id']
        if ($null -eq $idProp -or [string]::IsNullOrWhiteSpace([string]$idProp.Value)) {
            break
        }

        $nextCursor = [string]$idProp.Value
        if ($nextCursor -eq $cursor) {
            break
        }
        $cursor = $nextCursor
    }

    return $allItems.ToArray()
}

function Get-LevelDevice {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $false)]
        [string]$Id,

        [Parameter(Mandatory = $false)]
        [ValidateRange(1, 100)]
        [int]$Limit = 100
    )

    if (-not [string]::IsNullOrWhiteSpace($Id)) {
        return Invoke-LevelApiRequest -Method 'GET' -Path ("/devices/" + [Uri]::EscapeDataString($Id))
    }
    return Get-LevelPagedList -Path '/devices' -Limit $Limit
}

function Get-LevelGroup {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $false)]
        [string]$Id,

        [Parameter(Mandatory = $false)]
        [ValidateRange(1, 100)]
        [int]$Limit = 100
    )

    if (-not [string]::IsNullOrWhiteSpace($Id)) {
        return Invoke-LevelApiRequest -Method 'GET' -Path ("/groups/" + [Uri]::EscapeDataString($Id))
    }
    return Get-LevelPagedList -Path '/groups' -Limit $Limit
}

function Get-LevelAlert {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $false)]
        [string]$Id,

        [Parameter(Mandatory = $false)]
        [ValidateRange(1, 100)]
        [int]$Limit = 100
    )

    if (-not [string]::IsNullOrWhiteSpace($Id)) {
        return Invoke-LevelApiRequest -Method 'GET' -Path ("/alerts/" + [Uri]::EscapeDataString($Id))
    }
    return Get-LevelPagedList -Path '/alerts' -Limit $Limit
}

function Get-LevelTag {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $false)]
        [ValidateRange(1, 100)]
        [int]$Limit = 100
    )

    return Get-LevelPagedList -Path '/tags' -Limit $Limit
}

function Get-LevelCustomField {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $false)]
        [ValidateRange(1, 100)]
        [int]$Limit = 100
    )

    return Get-LevelPagedList -Path '/custom-fields' -Limit $Limit
}

function Get-LevelAutomation {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $false)]
        [ValidateRange(1, 100)]
        [int]$Limit = 100
    )

    return Get-LevelPagedList -Path '/automations' -Limit $Limit
}

function Resolve-LevelAlert {
    <#
    .SYNOPSIS
        Resolves a Level.io alert by ID.
    .NOTES
        Confirm exact resolve endpoint verb/path against https://developers.level.io
        in your tenant before enabling automated bulk alert resolution.
    #>
    [CmdletBinding(SupportsShouldProcess = $true)]
    param(
        [Parameter(Mandatory = $true)]
        [string]$Id
    )

    $encodedId = [Uri]::EscapeDataString($Id)
    $path = "/alerts/$encodedId/resolve"
    if ($PSCmdlet.ShouldProcess("Level alert '$Id'", "POST $path")) {
        return Invoke-LevelApiRequest -Method 'POST' -Path $path
    }
}

function Test-LevelWebhookSignature {
    <#
    .SYNOPSIS
        Verifies a Level.io webhook X-Level-Signature header using HMAC-SHA256.
    .DESCRIPTION
        Computes HMAC-SHA256 over the exact raw request body bytes (UTF-8 when passed as string)
        and compares `sha256=<lowercase hex>` using a constant-time comparison compatible with
        Windows PowerShell 5.1 (.NET Framework) and PowerShell 7+.
    #>
    [CmdletBinding(DefaultParameterSetName = 'StringBody')]
    param(
        [Parameter(Mandatory = $true, ParameterSetName = 'StringBody')]
        [AllowEmptyString()]
        [string]$RawBody,

        [Parameter(Mandatory = $true, ParameterSetName = 'ByteBody')]
        [byte[]]$RawBodyBytes,

        [Parameter(Mandatory = $true)]
        [AllowEmptyString()]
        [string]$SignatureHeader,

        [Parameter(Mandatory = $true)]
        [System.Security.SecureString]$Secret
    )

    if ([string]::IsNullOrWhiteSpace($SignatureHeader) -or $Secret.Length -eq 0) {
        return $false
    }

    $utf8NoBom = New-Object System.Text.UTF8Encoding ($false)
    $bodyBytes = if ($PSCmdlet.ParameterSetName -eq 'ByteBody') {
        $RawBodyBytes
    }
    else {
        $utf8NoBom.GetBytes($RawBody)
    }

    $plainSecret = $null
    $hmac = $null
    try {
        $plainSecret = ConvertFrom-SecureStringToPlainText -SecureValue $Secret
        $keyBytes = $utf8NoBom.GetBytes($plainSecret)
        $hmac = New-Object System.Security.Cryptography.HMACSHA256 (, $keyBytes)
        $digest = $hmac.ComputeHash($bodyBytes)
        $expected = 'sha256=' + (ConvertTo-LowerHex -Bytes $digest)

        $expectedBytes = $utf8NoBom.GetBytes($expected)
        $actualBytes = $utf8NoBom.GetBytes($SignatureHeader.Trim())
        return Test-ConstantTimeEquals -Left $actualBytes -Right $expectedBytes
    }
    finally {
        $plainSecret = $null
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
    'Get-LevelDevice',
    'Get-LevelGroup',
    'Get-LevelAlert',
    'Get-LevelTag',
    'Get-LevelCustomField',
    'Get-LevelAutomation',
    'Resolve-LevelAlert',
    'Test-LevelWebhookSignature'
)
