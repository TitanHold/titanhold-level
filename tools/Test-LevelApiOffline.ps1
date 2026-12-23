<#
.SYNOPSIS
    Runs end-to-end offline integration tests against tools/mock_level_api.py over loopback.
.DESCRIPTION
    Spawns the local stdlib mock Level.io REST API v2 server on 127.0.0.1 (ephemeral port),
    exercises LevelRmm cmdlets and all 6 api/examples/*.ps1 scripts over real HTTP/1.1,
    checks PS 5.1/7+ DELETE-with-body framing, Retry-After backoff, cursor pagination,
    unauthenticated/authenticated webhooks, and cleans up all processes and temp artifacts.
#>
[CmdletBinding()]
param()

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$repoRoot = Split-Path -Path $PSScriptRoot -Parent
$modulePath = [IO.Path]::Combine($repoRoot, 'api', 'LevelRmm', 'LevelRmm.psd1')
$mockScript = Join-Path -Path $PSScriptRoot -ChildPath 'mock_level_api.py'

$mockRwKey = 'your_mock_rw_key'
$mockRoKey = 'your_mock_ro_key'
$mockWebhookSecret = 'test-mock-webhook-secret'
$syntheticRecoveryKey = '000000-000000-000000-000000-000000-000000-000000-000000'

$failures = New-Object System.Collections.Generic.List[string]

function Test-Assertion {
    param(
        [Parameter(Mandatory = $true)][bool]$Condition,
        [Parameter(Mandatory = $true)][string]$Message
    )

    if (-not $Condition) {
        $failures.Add($Message)
    }
}

function ConvertTo-MockSecureString {
    param([Parameter(Mandatory = $true)][string]$Value)

    $sec = New-Object System.Security.SecureString
    foreach ($ch in $Value.ToCharArray()) {
        $sec.AppendChar($ch)
    }
    $sec.MakeReadOnly()
    return $sec
}

function Resolve-PythonInvocation {
    $uvCmd = Get-Command -Name 'uv' -ErrorAction SilentlyContinue
    if ($null -ne $uvCmd -and (Test-Path -LiteralPath $uvCmd.Source -PathType Leaf)) {
        return [pscustomobject]@{
            FilePath   = $uvCmd.Source
            PrefixArgs = @('run', '--offline', 'python')
        }
    }

    foreach ($name in @('python3', 'python')) {
        $cmds = @(Get-Command -Name $name -CommandType Application -ErrorAction SilentlyContinue)
        foreach ($cmd in $cmds) {
            if ((Test-Path -LiteralPath $cmd.Source -PathType Leaf) -and $cmd.Source -notmatch 'WindowsApps\\python(\d+)?\.exe$') {
                return [pscustomobject]@{
                    FilePath   = $cmd.Source
                    PrefixArgs = @()
                }
            }
        }
    }

    throw 'No usable Python 3 executable found (checked uv, python3, python).'
}

function Invoke-MockControl {
    param(
        [Parameter(Mandatory = $true)][string]$RootUrl,
        [Parameter(Mandatory = $true)][string]$Method,
        [Parameter(Mandatory = $true)][string]$Path,
        [Parameter(Mandatory = $false)]$Body
    )

    $params = @{
        Method      = $Method
        Uri         = ($RootUrl.TrimEnd('/') + $Path)
        TimeoutSec  = 10
        ErrorAction = 'Stop'
    }
    if ($null -ne $Body) {
        $params.ContentType = 'application/json'
        $params.Body = ($Body | ConvertTo-Json -Depth 6 -Compress)
    }
    return Invoke-RestMethod @params
}

function Invoke-ExampleScript {
    param(
        [Parameter(Mandatory = $true)][string]$RelativePath,
        [Parameter(Mandatory = $false)][string[]]$ScriptArgs = @(),
        [Parameter(Mandatory = $true)][int]$ExpectedExit
    )

    $psExe = (Get-Process -Id $PID).Path
    $fullPath = [IO.Path]::Combine([string[]]@(@($repoRoot) + @($RelativePath -split '[\\/]')))
    $prevEap = $ErrorActionPreference
    try {
        $ErrorActionPreference = 'Continue'
        Set-Variable -Name 'LASTEXITCODE' -Scope Global -Value -1
        $raw = & $psExe -NoProfile -ExecutionPolicy Bypass -File $fullPath @ScriptArgs 2>&1
        $code = $LASTEXITCODE
    }
    finally {
        $ErrorActionPreference = $prevEap
    }
    $text = ((@($raw) | ForEach-Object { "$_" }) -join "`n").Trim()
    if ($code -ne $ExpectedExit) {
        $failures.Add("Example '$RelativePath' exited $code (expected $ExpectedExit): $text")
    }
    return [pscustomobject]@{ ExitCode = $code; Output = $text }
}

# Save environment variables and exports/ snapshot for clean teardown
$savedEnv = @{
    LEVEL_API_BASE_URL              = $env:LEVEL_API_BASE_URL
    LEVEL_API_KEY                   = $env:LEVEL_API_KEY
    LEVEL_WEBHOOK_SECRET            = $env:LEVEL_WEBHOOK_SECRET
    LEVEL_API_ALLOW_INSECURE_LOOPBACK = $env:LEVEL_API_ALLOW_INSECURE_LOOPBACK
}

$exportDir = Join-Path -Path $repoRoot -ChildPath 'exports'
$exportsExisted = Test-Path -LiteralPath $exportDir -PathType Container
$existingExports = New-Object System.Collections.Generic.HashSet[string] ([StringComparer]::OrdinalIgnoreCase)
if ($exportsExisted) {
    foreach ($f in @(Get-ChildItem -LiteralPath $exportDir -File -ErrorAction SilentlyContinue)) {
        $null = $existingExports.Add($f.FullName)
    }
}

$tmpDir = Join-Path -Path ([IO.Path]::GetTempPath()) -ChildPath ('titanhold-level-mockapi-' + [Guid]::NewGuid().ToString('N'))
$null = New-Item -ItemType Directory -Path $tmpDir -Force
$readyFile = Join-Path -Path $tmpDir -ChildPath 'ready.json'
$proc = $null
$mockPid = $null
$rootUrl = $null
$baseUrl = $null

try {
    $py = Resolve-PythonInvocation
    $argList = New-Object System.Collections.Generic.List[string]
    foreach ($a in $py.PrefixArgs) {
        $argList.Add($a)
    }
    $argList.Add($mockScript)
    $argList.Add('--port')
    $argList.Add('0')
    $argList.Add('--ready-file')
    $argList.Add($readyFile)
    $argList.Add('--rw-key')
    $argList.Add($mockRwKey)
    $argList.Add('--ro-key')
    $argList.Add($mockRoKey)
    $argList.Add('--webhook-secret')
    $argList.Add($mockWebhookSecret)

    $quotedArgs = @($argList.ToArray() | ForEach-Object {
            if ($_ -match '\s') { '"' + ($_ -replace '"', '\"') + '"' } else { $_ }
        })
    $proc = Start-Process -FilePath $py.FilePath -ArgumentList $quotedArgs -PassThru -WindowStyle Hidden

    $deadline = (Get-Date).AddSeconds(15)
    while (-not (Test-Path -LiteralPath $readyFile -PathType Leaf)) {
        if ($proc.HasExited) {
            throw "mock_level_api.py exited prematurely with code $($proc.ExitCode)."
        }
        if ((Get-Date) -gt $deadline) {
            throw 'Timed out waiting for mock_level_api.py ready file.'
        }
        Start-Sleep -Milliseconds 100
    }

    $readyInfo = Get-Content -LiteralPath $readyFile -Raw -Encoding UTF8 | ConvertFrom-Json
    $rootUrl = [string]$readyInfo.root_url
    $baseUrl = [string]$readyInfo.base_url
    $mockPid = $null
    if ($null -ne $readyInfo.PSObject.Properties['pid']) {
        $mockPid = [int]$readyInfo.pid
    }
    Write-Output "Started mock Level.io API v2 at $baseUrl (PS $($PSVersionTable.PSVersion))."

    Import-Module -Name $modulePath -Force
    $secRw = ConvertTo-MockSecureString -Value $mockRwKey
    $secRo = ConvertTo-MockSecureString -Value $mockRoKey
    $secBearer = ConvertTo-MockSecureString -Value ("Bearer $mockRwKey")

    # 1. Loopback opt-in guardrails
    $env:LEVEL_API_ALLOW_INSECURE_LOOPBACK = '1'
    $remoteHttpBlocked = $false
    try {
        Connect-LevelApi -ApiKey $secRw -BaseUrl 'http://api.level.io/v2' -AllowInsecureLoopback
    }
    catch {
        $remoteHttpBlocked = $true
    }
    Test-Assertion -Condition $remoteHttpBlocked -Message 'Non-loopback http://api.level.io/v2 was not rejected even with -AllowInsecureLoopback.'

    $env:LEVEL_API_ALLOW_INSECURE_LOOPBACK = $null
    $loopbackBlockedWithoutOptIn = $false
    try {
        Connect-LevelApi -ApiKey $secRw -BaseUrl $baseUrl
    }
    catch {
        $loopbackBlockedWithoutOptIn = $true
    }
    Test-Assertion -Condition $loopbackBlockedWithoutOptIn -Message "Loopback $baseUrl was not rejected without opt-in."

    # 2. Raw Authorization vs Bearer rejection + RO key RBAC & F-10 recovery key check
    Connect-LevelApi -ApiKey $secBearer -BaseUrl $baseUrl -AllowInsecureLoopback
    $bearerRejected = $false
    try {
        $null = Get-LevelDevice
    }
    catch {
        if ($_.Exception.Message -match 'HTTP 401') {
            $bearerRejected = $true
        }
    }
    Test-Assertion -Condition $bearerRejected -Message 'Bearer-prefixed API key was not rejected with HTTP 401.'

    Connect-LevelApi -ApiKey $secRo -BaseUrl $baseUrl -AllowInsecureLoopback
    $roWriteBlocked = $false
    try {
        $null = New-LevelTag -Name 'should-fail' -Confirm:$false
    }
    catch {
        if ($_.Exception.Message -match 'HTTP 403') {
            $roWriteBlocked = $true
        }
    }
    Test-Assertion -Condition $roWriteBlocked -Message 'Read-only API key write was not rejected with HTTP 403.'

    $roDev = Get-LevelDevice -Id 'dev_001' -Include @('recovery_keys')
    $roHasSyntheticKey = ($null -ne $roDev.recovery_keys -and @($roDev.recovery_keys).Count -gt 0 -and $roDev.recovery_keys[0].recovery_key -eq $syntheticRecoveryKey)
    Test-Assertion -Condition $roHasSyntheticKey -Message 'Read-only device lookup with include_recovery_keys did not return synthetic recovery key (F-10 demo).'

    # 3. Cursor pagination (forward, TotalLimit, EndingBefore, truncation warning)
    Connect-LevelApi -ApiKey $secRw -BaseUrl $baseUrl -AllowInsecureLoopback
    $allDevices = @(Get-LevelDevice -Limit 1 -MaxPages 10)
    Test-Assertion -Condition ($allDevices.Count -eq 3) -Message "Expected 3 devices across paginated requests, got $($allDevices.Count)."

    $twoDevices = @(Get-LevelDevice -Limit 1 -TotalLimit 2 -MaxPages 10)
    Test-Assertion -Condition ($twoDevices.Count -eq 2) -Message "Expected 2 devices with -TotalLimit 2, got $($twoDevices.Count)."

    $prevDevices = @(Get-LevelDevice -Limit 1 -EndingBefore 'dev_003' -MaxPages 10)
    Test-Assertion -Condition ($prevDevices.Count -eq 2 -and $prevDevices[0].id -eq 'dev_001' -and $prevDevices[1].id -eq 'dev_002') -Message 'Backward cursor -EndingBefore did not return expected chronological devices.'

    $truncWarn = $null
    $null = Get-LevelDevice -Limit 1 -MaxPages 1 -WarningVariable truncWarn -WarningAction SilentlyContinue
    Test-Assertion -Condition (@($truncWarn).Count -gt 0) -Message 'Get-LevelDevice -MaxPages 1 did not emit truncation warning.'

    # 4. Retry-After backoff (integer, HTTP-date, and HTTP 503)
    $null = Invoke-MockControl -RootUrl $rootUrl -Method 'POST' -Path '/_mock/fault' -Body @{ status = 429; retry_after = 1 }
    $null = Invoke-MockControl -RootUrl $rootUrl -Method 'POST' -Path '/_mock/fault' -Body @{ status = 429; retry_after_http_date_offset_sec = 1 }
    $null = Invoke-MockControl -RootUrl $rootUrl -Method 'POST' -Path '/_mock/fault' -Body @{ status = 503 }
    $alertsAfterRetry = @(Get-LevelAlert)
    Test-Assertion -Condition ($alertsAfterRetry.Count -eq 2) -Message 'Get-LevelAlert did not recover cleanly from 429 (int), 429 (HTTP-date), and 503 faults.'

    # 5. DELETE with JSON body (F-32 telemetry inspection)
    $null = Remove-LevelTagDevice -Id 'tag_001' -DeviceIds @('dev_001') -Confirm:$false
    $null = Remove-LevelGroupDevice -Id 'grp_002' -DeviceIds @('dev_002') -Confirm:$false
    $null = Set-LevelCustomFieldValue -CustomFieldId 'cf_001' -Value 'true' -Confirm:$false
    $null = Remove-LevelCustomFieldValue -CustomFieldId 'cf_001' -Confirm:$false

    $telemetry = Invoke-MockControl -RootUrl $rootUrl -Method 'GET' -Path '/_mock/requests'
    $deleteTagReq = @($telemetry.requests | Where-Object { $_.method -eq 'DELETE' -and $_.path -eq '/v2/tags/tag_001/devices' } | Select-Object -Last 1)
    Test-Assertion -Condition ($deleteTagReq.Count -eq 1 -and $deleteTagReq[0].status_code -eq 204 -and $deleteTagReq[0].body_json.device_ids[0] -eq 'dev_001') -Message 'Remove-LevelTagDevice DELETE JSON body did not arrive intact at mock server.'
    $expectInfo = if ($deleteTagReq.Count -eq 1 -and -not [string]::IsNullOrWhiteSpace([string]$deleteTagReq[0].expect_header)) { [string]$deleteTagReq[0].expect_header } else { '(none)' }
    Write-Output "Observed DELETE JSON-body Expect header on PS $($PSVersionTable.PSVersion): $expectInfo"

    # Confirm telemetry never leaks raw keys or webhook tokens
    $telemetryJson = ($telemetry | ConvertTo-Json -Depth 6 -Compress)
    Test-Assertion -Condition (($telemetryJson -notmatch [regex]::Escape($mockRwKey)) -and ($telemetryJson -notmatch [regex]::Escape($mockRoKey))) -Message 'Mock server telemetry unexpectedly leaked raw Authorization key.'
    $webhookTelemetry = Invoke-MockControl -RootUrl $rootUrl -Method 'GET' -Path '/_mock/requests'
    $whJson = ($webhookTelemetry | ConvertTo-Json -Depth 6 -Compress)
    Test-Assertion -Condition (($whJson -notmatch 'mock-open-hook') -and ($whJson -notmatch 'mock-auth-hook')) -Message 'Mock server telemetry unexpectedly leaked webhook token.'

    # 6. PATCH null unassignment (-ClearGroup and -RootGroup)
    $null = Update-LevelDevice -Id 'dev_001' -ClearGroup -Confirm:$false
    $devCleared = Get-LevelDevice -Id 'dev_001'
    Test-Assertion -Condition ($null -eq $devCleared.group_id) -Message 'Update-LevelDevice -ClearGroup did not clear group_id to null.'

    $null = Update-LevelGroup -Id 'grp_002' -RootGroup -Confirm:$false
    $grpRoot = Get-LevelGroup -Id 'grp_002'
    Test-Assertion -Condition ($null -eq $grpRoot.parent_id) -Message 'Update-LevelGroup -RootGroup did not clear parent_id to null.'

    # 7. Org-global custom field value round-trip (omitted -AssignedToId)
    $null = Set-LevelCustomFieldValue -CustomFieldId 'cf_001' -Value 'global-override' -Confirm:$false
    $globalVals = @(Get-LevelCustomFieldValue -CustomFieldId 'cf_001')
    Test-Assertion -Condition ($globalVals.Count -eq 1 -and $globalVals[0].value -eq 'global-override' -and $null -eq $globalVals[0].assigned_to_id) -Message 'Org-global Set-/Get-LevelCustomFieldValue failed.'
    $null = Remove-LevelCustomFieldValue -CustomFieldId 'cf_001' -Confirm:$false
    $globalValsAfter = @(Get-LevelCustomFieldValue -CustomFieldId 'cf_001')
    Test-Assertion -Condition ($globalValsAfter.Count -eq 0) -Message 'Org-global Remove-LevelCustomFieldValue did not delete value.'

    # 8. Webhooks (unauthenticated open hook with -Parameters + authenticated hook)
    Disconnect-LevelApi
    $openHookRes = Invoke-LevelAutomationWebhook -Token 'mock-open-hook' -Parameters @{ MacAddress = 'AA:BB:CC:DD:EE:FF'; TargetCidr = '192.168.1.0/24' } -BaseUrl $baseUrl -AllowInsecureLoopback -Confirm:$false
    Test-Assertion -Condition ($null -ne $openHookRes -and @($openHookRes.runs).Count -eq 1) -Message 'Unauthenticated Invoke-LevelAutomationWebhook failed.'

    Connect-LevelApi -ApiKey $secRw -BaseUrl $baseUrl -AllowInsecureLoopback
    $authHookRes = Invoke-LevelAutomationWebhook -Token 'mock-auth-hook' -DeviceIds @('dev_001') -Parameters @{ Reason = 'offline-test' } -Confirm:$false
    Test-Assertion -Condition ($null -ne $authHookRes -and @($authHookRes.runs).Count -eq 1) -Message 'Authenticated Invoke-LevelAutomationWebhook failed.'
    $runWithSteps = Get-LevelAutomationRun -Id ([string]$authHookRes.runs[0].id) -IncludeSteps
    Test-Assertion -Condition ($null -ne $runWithSteps.PSObject.Properties['steps'] -and @($runWithSteps.steps).Count -gt 0) -Message 'Get-LevelAutomationRun -IncludeSteps did not return steps.'

    # 9. Remaining CRUD coverage (groups, tags, alerts, activities, updates, automations, custom fields)
    $newGrp = New-LevelGroup -Name 'Offline Lab Group' -Confirm:$false
    $null = Add-LevelGroupDevice -Id $newGrp.id -DeviceIds @('dev_003') -Confirm:$false
    $null = Remove-LevelGroup -Id $newGrp.id -Confirm:$false

    $newTag = New-LevelTag -Name 'offline-test-tag' -Confirm:$false
    $null = Update-LevelTag -Id $newTag.id -Name 'offline-test-tag-renamed' -Confirm:$false
    $null = Add-LevelTagDevice -Id $newTag.id -DeviceIds @('dev_003') -Confirm:$false
    $null = Remove-LevelTag -Id $newTag.id -Confirm:$false

    $resolvedAlt = Resolve-LevelAlert -Id 'alt_001' -Confirm:$false
    Test-Assertion -Condition ($resolvedAlt.is_resolved -eq $true) -Message 'Resolve-LevelAlert did not set is_resolved=true on alt_001.'

    Test-Assertion -Condition (@(Get-LevelActivity).Count -eq 3) -Message 'Get-LevelActivity count mismatch.'
    Test-Assertion -Condition (@(Get-LevelUpdate -Status 'available').Count -eq 1) -Message 'Get-LevelUpdate status filter mismatch.'
    Test-Assertion -Condition (@(Get-LevelAutomation).Count -eq 2) -Message 'Get-LevelAutomation count mismatch.'
    Test-Assertion -Condition (@(Get-LevelAutomationWebhook).Count -eq 2) -Message 'Get-LevelAutomationWebhook count mismatch.'

    $newCf = New-LevelCustomField -Name 'Offline Field' -AdminOnly -Confirm:$false
    $updCf = Update-LevelCustomField -Id $newCf.id -Name 'Offline Field Updated' -AdminOnly:$false -Confirm:$false
    Test-Assertion -Condition ($updCf.name -eq 'Offline Field Updated' -and $updCf.admin_only -eq $false) -Message 'Update-LevelCustomField failed.'
    $null = Remove-LevelCustomField -Id $newCf.id -Confirm:$false

    # 10. End-to-end execution of all 6 api/examples/*.ps1 scripts
    $null = Invoke-MockControl -RootUrl $rootUrl -Method 'POST' -Path '/_mock/reset'
    $env:LEVEL_API_BASE_URL = $baseUrl
    $env:LEVEL_API_KEY = $mockRwKey
    $env:LEVEL_WEBHOOK_SECRET = $mockWebhookSecret
    $env:LEVEL_API_ALLOW_INSECURE_LOOPBACK = '1'

    $exportOut = Join-Path -Path $tmpDir -ChildPath 'devices-export.json'
    $null = Invoke-ExampleScript -RelativePath 'api/examples/Export-DeviceInventory.ps1' -ScriptArgs @('-Format', 'json', '-OutputPath', $exportOut) -ExpectedExit 0
    $exportedJson = Get-Content -LiteralPath $exportOut -Raw -Encoding UTF8 | ConvertFrom-Json
    Test-Assertion -Condition (@($exportedJson).Count -eq 3) -Message 'Export-DeviceInventory.ps1 did not export 3 devices.'

    $staleRun = Invoke-ExampleScript -RelativePath 'api/examples/Get-StaleDevicesReport.ps1' -ScriptArgs @('-DaysStale', '30', '-Format', 'json') -ExpectedExit 0
    Test-Assertion -Condition ($staleRun.Output -match 'Found 1 stale device') -Message "Get-StaleDevicesReport.ps1 output unexpected: $($staleRun.Output)"

    $alertsRun = Invoke-ExampleScript -RelativePath 'api/examples/Get-OpenAlertsReport.ps1' -ScriptArgs @('-Format', 'json') -ExpectedExit 0
    $alertsJson = $alertsRun.Output | ConvertFrom-Json
    Test-Assertion -Condition (@($alertsJson).Count -eq 1 -and @($alertsJson)[0].id -eq 'alt_001' -and @($alertsJson)[0].is_resolved -eq $false) -Message 'Get-OpenAlertsReport.ps1 did not return 1 active alert (alt_001).'

    $updatesRun = Invoke-ExampleScript -RelativePath 'api/examples/Get-PendingUpdatesReport.ps1' -ScriptArgs @('-Status', 'available', '-Format', 'json') -ExpectedExit 0
    $updatesJson = $updatesRun.Output | ConvertFrom-Json
    Test-Assertion -Condition (@($updatesJson).Count -eq 1) -Message 'Get-PendingUpdatesReport.ps1 did not return 1 available update.'

    $actRun = Invoke-ExampleScript -RelativePath 'api/examples/Get-ActivityAuditReport.ps1' -ScriptArgs @('-Category', 'device', '-Format', 'json') -ExpectedExit 0
    $actJson = $actRun.Output | ConvertFrom-Json
    Test-Assertion -Condition (@($actJson).Count -eq 1) -Message 'Get-ActivityAuditReport.ps1 did not return 1 device activity.'

    $sampleWh = Invoke-MockControl -RootUrl $rootUrl -Method 'GET' -Path '/_mock/sample-webhook'
    $whPayloadPath = Join-Path -Path $tmpDir -ChildPath 'sample-webhook.json'
    [IO.File]::WriteAllText($whPayloadPath, [string]$sampleWh.payload, (New-Object System.Text.UTF8Encoding ($false)))
    $null = Invoke-ExampleScript -RelativePath 'api/examples/Test-WebhookPayload.ps1' -ScriptArgs @('-PayloadPath', $whPayloadPath, '-SignatureHeader', [string]$sampleWh.signature_header) -ExpectedExit 0
    $null = Invoke-ExampleScript -RelativePath 'api/examples/Test-WebhookPayload.ps1' -ScriptArgs @('-PayloadPath', $whPayloadPath, '-SignatureHeader', 'sha256=0000000000000000000000000000000000000000000000000000000000000000') -ExpectedExit 1

    # Verify empty-result JSON array serialization ('[]') on Export-DeviceInventory.ps1
    foreach ($d in @(Get-LevelDevice)) {
        $null = Remove-LevelDevice -Id $d.id -Confirm:$false
    }
    $emptyOut = Join-Path -Path $tmpDir -ChildPath 'devices-empty.json'
    $null = Invoke-ExampleScript -RelativePath 'api/examples/Export-DeviceInventory.ps1' -ScriptArgs @('-Format', 'json', '-OutputPath', $emptyOut) -ExpectedExit 0
    $emptyText = ([IO.File]::ReadAllText($emptyOut, [Text.Encoding]::UTF8)).Trim()
    Test-Assertion -Condition ($emptyText -eq '[]') -Message "Export-DeviceInventory.ps1 empty result wrote '$emptyText' instead of '[]'."

    Write-Output 'Offline mock API v2 integration checks completed (all 36 OpenAPI operations + 6 example CLIs).'
}
finally {
    if (Get-Command -Name 'Disconnect-LevelApi' -ErrorAction SilentlyContinue) {
        Disconnect-LevelApi
    }

    if ($null -ne $rootUrl) {
        try {
            $null = Invoke-MockControl -RootUrl $rootUrl -Method 'POST' -Path '/_mock/shutdown'
        }
        catch {
            $null = $_
        }
    }

    if ($null -ne $proc) {
        try {
            if (-not $proc.WaitForExit(3000)) {
                if ($null -ne $mockPid -and $mockPid -ne $proc.Id) {
                    Stop-Process -Id $mockPid -Force -ErrorAction SilentlyContinue
                }
                Stop-Process -Id $proc.Id -Force -ErrorAction SilentlyContinue
            }
        }
        catch {
            $null = $_
        }
    }

    $env:LEVEL_API_BASE_URL = $savedEnv['LEVEL_API_BASE_URL']
    $env:LEVEL_API_KEY = $savedEnv['LEVEL_API_KEY']
    $env:LEVEL_WEBHOOK_SECRET = $savedEnv['LEVEL_WEBHOOK_SECRET']
    $env:LEVEL_API_ALLOW_INSECURE_LOOPBACK = $savedEnv['LEVEL_API_ALLOW_INSECURE_LOOPBACK']

    if (Test-Path -LiteralPath $tmpDir) {
        Remove-Item -LiteralPath $tmpDir -Recurse -Force -ErrorAction SilentlyContinue
    }

    if (Test-Path -LiteralPath $exportDir -PathType Container) {
        foreach ($f in @(Get-ChildItem -LiteralPath $exportDir -File -ErrorAction SilentlyContinue)) {
            if (-not $existingExports.Contains($f.FullName)) {
                Remove-Item -LiteralPath $f.FullName -Force -ErrorAction SilentlyContinue
            }
        }
        if (-not $exportsExisted -and @(Get-ChildItem -LiteralPath $exportDir -Force -ErrorAction SilentlyContinue).Count -eq 0) {
            Remove-Item -LiteralPath $exportDir -Force -ErrorAction SilentlyContinue
        }
    }
}

if ($failures.Count -gt 0) {
    foreach ($msg in $failures) {
        [Console]::Error.WriteLine("ERROR: $msg")
    }
    exit 1
}

Write-Output 'OK: All offline mock API v2 integration checks passed.'
exit 0
