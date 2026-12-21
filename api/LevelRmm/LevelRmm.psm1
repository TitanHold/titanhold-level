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
                return [int][math]::Ceiling($ra.Delta.TotalSeconds)
            }
        }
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

# --- Activities ---
function Get-LevelActivity {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $false)][string]$Category,
        [Parameter(Mandatory = $false)][string]$SourceType,
        [Parameter(Mandatory = $false)][string]$InvolvingId,
        [Parameter(Mandatory = $false)][string]$DateFrom,
        [Parameter(Mandatory = $false)][string]$DateTo,
        [Parameter(Mandatory = $false)][ValidateRange(1, 100)][int]$Limit = 100
    )

    $q = @{}
    if ($Category) { $q['category'] = $Category }
    if ($SourceType) { $q['source_type'] = $SourceType }
    if ($InvolvingId) { $q['involving_id'] = $InvolvingId }
    if ($DateFrom) { $q['date_from'] = $DateFrom }
    if ($DateTo) { $q['date_to'] = $DateTo }
    return Get-LevelPagedList -Path '/activities' -Query $q -Limit $Limit
}

# --- Alerts ---
function Get-LevelAlert {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $false)][string]$Id,
        [Parameter(Mandatory = $false)][string]$DeviceId,
        [Parameter(Mandatory = $false)][string]$Status,
        [Parameter(Mandatory = $false)][ValidateRange(1, 100)][int]$Limit = 100
    )

    if (-not [string]::IsNullOrWhiteSpace($Id)) {
        return Invoke-LevelApiRequest -Method 'GET' -Path ('/alerts/' + [Uri]::EscapeDataString($Id))
    }

    $q = @{}
    if ($DeviceId) { $q['device_id'] = $DeviceId }
    if ($Status) { $q['status'] = $Status }
    return Get-LevelPagedList -Path '/alerts' -Query $q -Limit $Limit
}

function Resolve-LevelAlert {
    [CmdletBinding(SupportsShouldProcess = $true)]
    param(
        [Parameter(Mandatory = $true)][string]$Id
    )

    $path = '/alerts/' + [Uri]::EscapeDataString($Id) + '/resolve'
    if ($PSCmdlet.ShouldProcess("Level alert '$Id'", "POST $path")) {
        return Invoke-LevelApiRequest -Method 'POST' -Path $path
    }
}

# --- Automations & Webhooks ---
function Get-LevelAutomation {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $false)][ValidateRange(1, 100)][int]$Limit = 100
    )

    return Get-LevelPagedList -Path '/automations' -Limit $Limit
}

function Get-LevelAutomationRun {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][string]$Id,
        [Parameter(Mandatory = $false)][switch]$IncludeSteps
    )

    $q = @{}
    if ($IncludeSteps) { $q['include_steps'] = 'true' }
    return Invoke-LevelApiRequest -Method 'GET' -Path ('/automation-runs/' + [Uri]::EscapeDataString($Id)) -Query $q
}

function Get-LevelAutomationWebhook {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $false)][ValidateRange(1, 100)][int]$Limit = 100
    )

    return Get-LevelPagedList -Path '/automations/webhooks' -Limit $Limit
}

function Invoke-LevelAutomationWebhook {
    [CmdletBinding(SupportsShouldProcess = $true)]
    param(
        [Parameter(Mandatory = $true)][string]$Token,
        [Parameter(Mandatory = $true)][string[]]$DeviceIds
    )

    $path = '/automations/webhooks/' + [Uri]::EscapeDataString($Token)
    if ($PSCmdlet.ShouldProcess("Level webhook token (redacted) targeting $($DeviceIds.Count) device(s)", 'POST /automations/webhooks/{token}')) {
        return Invoke-LevelApiRequest -Method 'POST' -Path $path -Body @{ device_ids = @($DeviceIds) }
    }
}

# --- Custom Fields & Values ---
function Get-LevelCustomField {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $false)][string]$Id,
        [Parameter(Mandatory = $false)][ValidateRange(1, 100)][int]$Limit = 100
    )

    if (-not [string]::IsNullOrWhiteSpace($Id)) {
        return Invoke-LevelApiRequest -Method 'GET' -Path ('/custom-fields/' + [Uri]::EscapeDataString($Id))
    }
    return Get-LevelPagedList -Path '/custom-fields' -Limit $Limit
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
        [Parameter(Mandatory = $false)][ValidateRange(1, 100)][int]$Limit = 100
    )

    $q = @{}
    if ($AssignedToId) { $q['assigned_to_id'] = $AssignedToId }
    if ($CustomFieldId) { $q['custom_field_id'] = $CustomFieldId }
    return Get-LevelPagedList -Path '/custom-field-values' -Query $q -Limit $Limit
}

function Set-LevelCustomFieldValue {
    [CmdletBinding(SupportsShouldProcess = $true)]
    param(
        [Parameter(Mandatory = $true)][string]$CustomFieldId,
        [Parameter(Mandatory = $true)][string]$AssignedToId,
        [Parameter(Mandatory = $true)][AllowEmptyString()][string]$Value,
        [Parameter(Mandatory = $false)][switch]$Force
    )

    $body = @{
        custom_field_id = $CustomFieldId
        assigned_to_id  = $AssignedToId
        value           = $Value
    }
    if ($Force) { $body['force'] = $true }
    if ($PSCmdlet.ShouldProcess("Custom field '$CustomFieldId' on '$AssignedToId'", 'PATCH /custom-field-values')) {
        return Invoke-LevelApiRequest -Method 'PATCH' -Path '/custom-field-values' -Body $body
    }
}

function Remove-LevelCustomFieldValue {
    [CmdletBinding(SupportsShouldProcess = $true)]
    param(
        [Parameter(Mandatory = $true)][string]$CustomFieldId,
        [Parameter(Mandatory = $true)][string]$AssignedToId,
        [Parameter(Mandatory = $false)][switch]$Force
    )

    $body = @{
        custom_field_id = $CustomFieldId
        assigned_to_id  = $AssignedToId
    }
    if ($Force) { $body['force'] = $true }
    if ($PSCmdlet.ShouldProcess("Custom field value '$CustomFieldId' on '$AssignedToId'", 'DELETE /custom-field-values')) {
        return Invoke-LevelApiRequest -Method 'DELETE' -Path '/custom-field-values' -Body $body
    }
}

# --- Devices ---
function Get-LevelDevice {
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
        [Parameter(Mandatory = $false)][ValidateRange(1, 100)][int]$Limit = 100
    )

    $q = @{}
    if ($null -ne $Include) {
        foreach ($item in $Include) {
            $q["include_$item"] = 'true'
        }
    }

    if (-not [string]::IsNullOrWhiteSpace($Id)) {
        return Invoke-LevelApiRequest -Method 'GET' -Path ('/devices/' + [Uri]::EscapeDataString($Id)) -Query $q
    }

    if ($GroupId) { $q['group_id'] = $GroupId }
    if ($AncestorGroupId) { $q['ancestor_group_id'] = $AncestorGroupId }
    if ($TagId) { $q['tag_id'] = $TagId }
    if ($Hostname) { $q['hostname'] = $Hostname }
    if ($SerialNumber) { $q['serial_number'] = $SerialNumber }
    return Get-LevelPagedList -Path '/devices' -Query $q -Limit $Limit
}

function Update-LevelDevice {
    [CmdletBinding(SupportsShouldProcess = $true)]
    param(
        [Parameter(Mandatory = $true)][string]$Id,
        [Parameter(Mandatory = $false)][string]$Name,
        [Parameter(Mandatory = $false)][AllowEmptyString()][string]$Notes,
        [Parameter(Mandatory = $false)][string]$GroupId
    )

    $body = @{}
    if ($PSBoundParameters.ContainsKey('Name')) { $body['name'] = $Name }
    if ($PSBoundParameters.ContainsKey('Notes')) { $body['notes'] = $Notes }
    if ($PSBoundParameters.ContainsKey('GroupId')) { $body['group_id'] = $GroupId }
    if ($body.Count -eq 0) {
        throw 'Specify at least one of -Name, -Notes, or -GroupId.'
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
        [Parameter(Mandatory = $false)][ValidateRange(1, 100)][int]$Limit = 100
    )

    if (-not [string]::IsNullOrWhiteSpace($Id)) {
        return Invoke-LevelApiRequest -Method 'GET' -Path ('/groups/' + [Uri]::EscapeDataString($Id))
    }

    $q = @{}
    if ($ParentId) { $q['parent_id'] = $ParentId }
    return Get-LevelPagedList -Path '/groups' -Query $q -Limit $Limit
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
        [Parameter(Mandatory = $false)][string]$ParentId
    )

    $body = @{}
    if ($PSBoundParameters.ContainsKey('Name')) { $body['name'] = $Name }
    if ($PSBoundParameters.ContainsKey('ParentId')) { $body['parent_id'] = $ParentId }
    if ($body.Count -eq 0) {
        throw 'Specify at least -Name or -ParentId.'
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
        [Parameter(Mandatory = $false)][ValidateRange(1, 100)][int]$Limit = 100
    )

    if (-not [string]::IsNullOrWhiteSpace($Id)) {
        return Invoke-LevelApiRequest -Method 'GET' -Path ('/tags/' + [Uri]::EscapeDataString($Id))
    }

    $q = @{}
    if ($DeviceId) { $q['device_id'] = $DeviceId }
    return Get-LevelPagedList -Path '/tags' -Query $q -Limit $Limit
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
        [Parameter(Mandatory = $false)][string]$Status,
        [Parameter(Mandatory = $false)][string]$Category,
        [Parameter(Mandatory = $false)][ValidateRange(1, 100)][int]$Limit = 100
    )

    if (-not [string]::IsNullOrWhiteSpace($Id)) {
        return Invoke-LevelApiRequest -Method 'GET' -Path ('/updates/' + [Uri]::EscapeDataString($Id))
    }

    $q = @{}
    if ($DeviceId) { $q['device_id'] = $DeviceId }
    if ($Status) { $q['status'] = $Status }
    if ($Category) { $q['category'] = $Category }
    return Get-LevelPagedList -Path '/updates' -Query $q -Limit $Limit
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
        return Test-ConstantTimeEquality -Left $actualBytes -Right $expectedBytes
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
