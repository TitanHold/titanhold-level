<#
.SYNOPSIS
    Validates PowerShell syntax, LevelRmm offline behavior, and optional PSScriptAnalyzer rules.
.PARAMETER RequireAnalyzer
    Fail if PSScriptAnalyzer is not installed (enabled in CI).
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $false)]
    [switch]$RequireAnalyzer
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$repoRoot = Split-Path -Path $PSScriptRoot -Parent
$failures = New-Object System.Collections.Generic.List[string]

Write-Output "PowerShell version: $($PSVersionTable.PSVersion)"

# 1. AST parse every .ps1, .psm1, and .psd1 file
$psFiles = @(Get-ChildItem -Path $repoRoot -Recurse -File |
    Where-Object {
        $_.Extension -in @('.ps1', '.psm1', '.psd1') -and
        $_.FullName -notmatch '[\\/](exports|logs|secrets|\.git|\.venv)[\\/]'
    })

foreach ($file in $psFiles) {
    $tokens = $null
    $parseErrors = $null
    $null = [System.Management.Automation.Language.Parser]::ParseFile($file.FullName, [ref]$tokens, [ref]$parseErrors)
    if ($null -ne $parseErrors -and $parseErrors.Count -gt 0) {
        foreach ($err in $parseErrors) {
            $failures.Add("Parse error in $($file.FullName):$($err.Extent.StartLineNumber): $($err.Message)")
        }
    }
}
Write-Output "AST parsed $($psFiles.Count) PowerShell file(s)."

# 2. Import LevelRmm module and verify offline functions
$modulePath = [IO.Path]::Combine($repoRoot, 'api', 'LevelRmm', 'LevelRmm.psd1')
Import-Module -Name $modulePath -Force

function ConvertTo-TestSecureString {
    param([string]$Value)
    $sec = New-Object System.Security.SecureString
    foreach ($ch in $Value.ToCharArray()) {
        $sec.AppendChar($ch)
    }
    $sec.MakeReadOnly()
    return $sec
}

# Verify Test-LevelWebhookSignature matches independently computed HMAC-SHA256
$testSecret = 'test-webhook-secret-value'
$testBody = '{"event":"alert_active","device_id":"dev_123"}'
$utf8NoBom = New-Object System.Text.UTF8Encoding ($false)
$bodyBytes = $utf8NoBom.GetBytes($testBody)
$hmac = New-Object System.Security.Cryptography.HMACSHA256 (, $utf8NoBom.GetBytes($testSecret))
try {
    $digestHex = (($hmac.ComputeHash($bodyBytes) | ForEach-Object { $_.ToString('x2') }) -join '')
}
finally {
    $hmac.Dispose()
}
$validSig = "sha256=$digestHex"
$secSecret = ConvertTo-TestSecureString -Value $testSecret

if (-not (Test-LevelWebhookSignature -RawBody $testBody -SignatureHeader $validSig -Secret $secSecret)) {
    $failures.Add('Test-LevelWebhookSignature failed valid string body check.')
}
if (-not (Test-LevelWebhookSignature -RawBodyBytes $bodyBytes -SignatureHeader $validSig -Secret $secSecret)) {
    $failures.Add('Test-LevelWebhookSignature failed valid byte body check.')
}
if (Test-LevelWebhookSignature -RawBody ($testBody + ' ') -SignatureHeader $validSig -Secret $secSecret) {
    $failures.Add('Test-LevelWebhookSignature accepted tampered body.')
}
if (Test-LevelWebhookSignature -RawBody $testBody -SignatureHeader $digestHex -Secret $secSecret) {
    $failures.Add('Test-LevelWebhookSignature accepted signature missing sha256= prefix.')
}
if (Test-LevelWebhookSignature -RawBody $testBody -SignatureHeader ("sha256=" + $digestHex.ToUpperInvariant()) -Secret $secSecret) {
    $failures.Add('Test-LevelWebhookSignature accepted uppercase hex signature.')
}
if (Test-LevelWebhookSignature -RawBody $testBody -SignatureHeader '' -Secret $secSecret) {
    $failures.Add('Test-LevelWebhookSignature accepted empty signature.')
}

# Empty byte[] payload must be accepted by parameter binding (F-20)
$emptyHmac = New-Object System.Security.Cryptography.HMACSHA256 (, $utf8NoBom.GetBytes($testSecret))
try {
    $emptyValidSig = 'sha256=' + (($emptyHmac.ComputeHash([byte[]]@()) | ForEach-Object { $_.ToString('x2') }) -join '')
}
finally {
    $emptyHmac.Dispose()
}
if (-not (Test-LevelWebhookSignature -RawBodyBytes ([byte[]]@()) -SignatureHeader $emptyValidSig -Secret $secSecret)) {
    $failures.Add('Test-LevelWebhookSignature failed valid empty byte[] check.')
}
if (Test-LevelWebhookSignature -RawBodyBytes ([byte[]]@()) -SignatureHeader 'sha256=00' -Secret $secSecret) {
    $failures.Add('Test-LevelWebhookSignature accepted invalid signature for empty byte[].')
}

# Verify Connect-LevelApi URL enforcement and session lifecycle
$httpRejected = $false
try {
    Connect-LevelApi -ApiKey (ConvertTo-TestSecureString -Value 'dummy-key-value') -BaseUrl 'http://api.level.io/v2'
}
catch {
    $httpRejected = $true
}
if (-not $httpRejected) {
    $failures.Add('Connect-LevelApi did not reject insecure http:// BaseUrl.')
}

$loopbackNoOptInRejected = $false
try {
    Connect-LevelApi -ApiKey (ConvertTo-TestSecureString -Value 'dummy-key-value') -BaseUrl 'http://127.0.0.1:8787/v2'
}
catch {
    $loopbackNoOptInRejected = $true
}
if (-not $loopbackNoOptInRejected) {
    $failures.Add('Connect-LevelApi allowed http://127.0.0.1 without -AllowInsecureLoopback opt-in.')
}

$remoteHttpOptInRejected = $false
try {
    Connect-LevelApi -ApiKey (ConvertTo-TestSecureString -Value 'dummy-key-value') -BaseUrl 'http://api.level.io/v2' -AllowInsecureLoopback
}
catch {
    $remoteHttpOptInRejected = $true
}
if (-not $remoteHttpOptInRejected) {
    $failures.Add('Connect-LevelApi allowed non-loopback http://api.level.io/v2 even with -AllowInsecureLoopback.')
}

# IPv6 loopback must work with -AllowInsecureLoopback (even on PS 5.1 .NET Framework)
$ipv6LoopbackOk = $true
try {
    Connect-LevelApi -ApiKey (ConvertTo-TestSecureString -Value 'dummy-key-value') -BaseUrl 'http://[::1]:8787/v2' -AllowInsecureLoopback
    Disconnect-LevelApi
}
catch {
    $ipv6LoopbackOk = $false
}
if (-not $ipv6LoopbackOk) {
    $failures.Add('Connect-LevelApi rejected IPv6 loopback http://[::1]:8787/v2 with -AllowInsecureLoopback.')
}

# BaseUrl with UserInfo, query, or fragment must always be rejected
foreach ($unsafeBase in @('http://evil.com@127.0.0.1:8787/v2', 'https://user:secret@api.level.io/v2', 'https://api.level.io/v2?leak=1', 'https://api.level.io/v2#frag')) {
    $unsafeRejected = $false
    try {
        Connect-LevelApi -ApiKey (ConvertTo-TestSecureString -Value 'dummy-key-value') -BaseUrl $unsafeBase -AllowInsecureLoopback
    }
    catch {
        $unsafeRejected = $true
    }
    if (-not $unsafeRejected) {
        $failures.Add("Connect-LevelApi accepted unsafe BaseUrl '$unsafeBase'.")
    }
}

Connect-LevelApi -ApiKey (ConvertTo-TestSecureString -Value 'dummy-key-value') -BaseUrl 'https://api.level.io/v2/'
$exported = @(Get-Command -Module 'LevelRmm' -CommandType Function)
if ($exported.Count -ne 35) {
    $failures.Add("Expected 35 exported LevelRmm functions, found $($exported.Count).")
}

# Verify Invoke-LevelApiRequest rejects traversal / query / fragment / backslash paths (F-20)
foreach ($badPath in @('../v1/other', 'devices/../alerts', '/%2e%2e/v1/other', '/devices%5ca', '/devices?x=1', '/devices#frag', '/devices\a')) {
    $badRejected = $false
    try {
        $null = Invoke-LevelApiRequest -Method 'GET' -Path $badPath
    }
    catch {
        if ($_.Exception.Message -match 'Invalid API path|traversal') {
            $badRejected = $true
        }
    }
    if (-not $badRejected) {
        $failures.Add("Invoke-LevelApiRequest did not reject unsafe path '$badPath'.")
    }
}

# Verify ConfirmImpact = 'High' on Remove-LevelCustomFieldValue (F-20)
$rmCfValCmd = Get-Command -Name 'Remove-LevelCustomFieldValue' -Module 'LevelRmm'
$rmCfValAttr = @($rmCfValCmd.ScriptBlock.Attributes | Where-Object { $_ -is [System.Management.Automation.CmdletBindingAttribute] })
if ($rmCfValAttr.Count -eq 0 -or $rmCfValAttr[0].ConfirmImpact -ne [System.Management.Automation.ConfirmImpact]::High) {
    $failures.Add('Remove-LevelCustomFieldValue does not declare ConfirmImpact = High.')
}

# Verify HTTP-date Retry-After parsing and in-module mocked API contracts (F-09, F-20)
$lvlMod = Get-Module -Name 'LevelRmm'
try {
    $futureHttpDate = [DateTimeOffset]::UtcNow.AddSeconds(15).ToString('r')
    $raInt = & $lvlMod { param($rec) Get-RetryAfterSecond -ErrorRecord $rec } ([pscustomobject]@{
            Exception = [pscustomobject]@{
                Response = [pscustomobject]@{ Headers = @{ 'Retry-After' = '7' } }
            }
        })
    $raDate = & $lvlMod { param($rec) Get-RetryAfterSecond -ErrorRecord $rec } ([pscustomobject]@{
            Exception = [pscustomobject]@{
                Response = [pscustomobject]@{ Headers = @{ 'Retry-After' = $futureHttpDate } }
            }
        })
    if ($raInt -ne 7) {
        $failures.Add("Get-RetryAfterSecond integer check failed (got $raInt).")
    }
    if ($null -eq $raDate -or $raDate -lt 5 -or $raDate -gt 30) {
        $failures.Add("Get-RetryAfterSecond HTTP-date check failed (got $raDate).")
    }

    # Mock Invoke-LevelApiRequest inside module scope for pagination, webhooks, custom fields, null updates
    $capturedCalls = New-Object System.Collections.Generic.List[object]
    $mockState = [pscustomobject]@{ Mode = 'multi'; PageCalls = 0 }
    & $lvlMod {
        param($Calls, $State)
        $script:TestCalls = $Calls
        $script:TestState = $State
        function script:Invoke-LevelApiRequest {
            [CmdletBinding()]
            param(
                [string]$Method,
                [string]$Path,
                [hashtable]$Query,
                $Body,
                [switch]$Unauthenticated,
                [string]$BaseUrl,
                [switch]$AllowInsecureLoopback
            )
            $script:TestCalls.Add([pscustomobject]@{
                    Method                = $Method
                    Path                  = $Path
                    Query                 = $Query
                    Body                  = $Body
                    Unauthenticated       = [bool]$Unauthenticated
                    BaseUrl               = $BaseUrl
                    AllowInsecureLoopback = [bool]$AllowInsecureLoopback
                })
            if ($Path -eq '/devices' -and $Method -eq 'GET') {
                $script:TestState.PageCalls++
                if ($script:TestState.Mode -eq 'dup') {
                    return [pscustomobject]@{ data = @([pscustomobject]@{ id = 'd1' }); has_more = $true }
                }
                if ($script:TestState.Mode -eq 'cycle') {
                    $cid = if (($script:TestState.PageCalls % 2) -eq 1) { 'cA' } else { 'cB' }
                    return [pscustomobject]@{ data = @([pscustomobject]@{ id = $cid }); has_more = $true }
                }
                if ($script:TestState.Mode -eq 'warn') {
                    return [pscustomobject]@{ data = @([pscustomobject]@{ id = "d$($script:TestState.PageCalls)" }); has_more = $true }
                }
                if ($script:TestState.PageCalls -eq 1) {
                    return [pscustomobject]@{ data = @([pscustomobject]@{ id = 'd1' }, [pscustomobject]@{ id = 'd2' }); has_more = $true }
                }
                return [pscustomobject]@{ data = @([pscustomobject]@{ id = 'd3' }); has_more = $false }
            }
            return [pscustomobject]@{ ok = $true }
        }
    } $capturedCalls $mockState

    # Multi-page forward pagination
    $multi = @(Get-LevelPagedList -Path '/devices' -Limit 2 -MaxPages 5)
    if ($multi.Count -ne 3 -or $capturedCalls[1].Query['starting_after'] -ne 'd2') {
        $failures.Add('Get-LevelPagedList multi-page starting_after pagination failed.')
    }

    # MaxPages truncation emits warning
    $capturedCalls.Clear(); $mockState.Mode = 'warn'; $mockState.PageCalls = 0
    $warnOut = $null
    $null = Get-LevelPagedList -Path '/devices' -Limit 1 -MaxPages 2 -WarningVariable warnOut -WarningAction SilentlyContinue
    if (@($warnOut).Count -eq 0) {
        $failures.Add('Get-LevelPagedList did not emit warning when truncated at MaxPages.')
    }

    # Duplicate cursor loop guard stops after 2 calls
    $capturedCalls.Clear(); $mockState.Mode = 'dup'; $mockState.PageCalls = 0
    $dupWarn = $null
    $null = Get-LevelPagedList -Path '/devices' -Limit 1 -MaxPages 5 -WarningVariable dupWarn -WarningAction SilentlyContinue
    if ($mockState.PageCalls -ne 2 -or @($dupWarn).Count -eq 0) {
        $failures.Add("Get-LevelPagedList duplicate cursor guard failed (calls=$($mockState.PageCalls)).")
    }

    # A -> B -> A cursor cycle guard stops at 3 calls and warns
    $capturedCalls.Clear(); $mockState.Mode = 'cycle'; $mockState.PageCalls = 0
    $cycleWarn = $null
    $null = Get-LevelPagedList -Path '/devices' -Limit 1 -MaxPages 10 -WarningVariable cycleWarn -WarningAction SilentlyContinue
    if ($mockState.PageCalls -ne 3 -or @($cycleWarn).Count -eq 0) {
        $failures.Add("Get-LevelPagedList A->B->A cycle guard failed (calls=$($mockState.PageCalls)).")
    }

    # TotalLimit caps total returned items
    $capturedCalls.Clear(); $mockState.Mode = 'multi'; $mockState.PageCalls = 0
    $limited = @(Get-LevelPagedList -Path '/devices' -Limit 2 -TotalLimit 1 -MaxPages 5)
    if ($limited.Count -ne 1) {
        $failures.Add("Get-LevelPagedList -TotalLimit failed (count=$($limited.Count)).")
    }

    # Invoke-LevelAutomationWebhook with -Parameters, no -DeviceIds, and disconnected session
    Disconnect-LevelApi
    $capturedCalls.Clear()
    $null = Invoke-LevelAutomationWebhook -Token 'tok_unit' -Parameters @{ MacAddress = 'AA:BB:CC:DD:EE:FF'; TargetCidr = '192.168.1.0/24' } -Confirm:$false
    $whCall = $capturedCalls[0]
    if (-not $whCall.Unauthenticated -or $whCall.Body.ContainsKey('device_ids') -or $whCall.Body['MacAddress'] -ne 'AA:BB:CC:DD:EE:FF') {
        $failures.Add('Invoke-LevelAutomationWebhook unauthenticated -Parameters check failed.')
    }

    # Reconnect for org-global custom fields & null group/parent updates
    Connect-LevelApi -ApiKey (ConvertTo-TestSecureString -Value 'dummy-key-value') -BaseUrl 'https://api.level.io/v2/'
    $capturedCalls.Clear()
    $null = Set-LevelCustomFieldValue -CustomFieldId 'cf1' -Value 'global-val' -Confirm:$false
    $null = Remove-LevelCustomFieldValue -CustomFieldId 'cf1' -Confirm:$false
    if ($capturedCalls[0].Body.ContainsKey('assigned_to_id') -or $capturedCalls[1].Body.ContainsKey('assigned_to_id')) {
        $failures.Add('Org-global Set-/Remove-LevelCustomFieldValue unexpectedly included assigned_to_id.')
    }

    $capturedCalls.Clear()
    $null = Update-LevelDevice -Id 'dev1' -ClearGroup -Confirm:$false
    $devJson = ($capturedCalls[0].Body | ConvertTo-Json -Compress)
    if (-not $capturedCalls[0].Body.ContainsKey('group_id') -or $null -ne $capturedCalls[0].Body['group_id'] -or $devJson -notmatch '"group_id":null') {
        $failures.Add("Update-LevelDevice -ClearGroup did not serialize group_id:null (got $devJson).")
    }

    $capturedCalls.Clear()
    $null = Update-LevelGroup -Id 'grp1' -RootGroup -Confirm:$false
    $grpJson = ($capturedCalls[0].Body | ConvertTo-Json -Compress)
    if (-not $capturedCalls[0].Body.ContainsKey('parent_id') -or $null -ne $capturedCalls[0].Body['parent_id'] -or $grpJson -notmatch '"parent_id":null') {
        $failures.Add("Update-LevelGroup -RootGroup did not serialize parent_id:null (got $grpJson).")
    }
}
finally {
    Disconnect-LevelApi
    Import-Module -Name $modulePath -Force
}
Write-Output "LevelRmm offline unit checks completed ($($exported.Count) functions exported)."

# 2b. Verify clean-room LevelScriptHelpers (Tag-Gate + Lockfile)
. ([IO.Path]::Combine($repoRoot, 'tools', 'LevelScriptHelpers.ps1'))

if ((Resolve-LevelTagGate -DeviceTag @()).Action -ne 'skip') {
    $failures.Add('Resolve-LevelTagGate unverified default did not return skip.')
}
if ((Resolve-LevelTagGate -DeviceTag @('script-block')).Action -ne 'skip') {
    $failures.Add('Resolve-LevelTagGate block tag did not return skip.')
}
if ((Resolve-LevelTagGate -DeviceTag @('script-allow', 'script-block')).GlobalState -ne 'freeze') {
    $failures.Add('Resolve-LevelTagGate allow+block did not enter freeze.')
}
$pinTest = Resolve-LevelTagGate -DeviceTag @('script-allow', '7zip:install', '7zip:remove', '7zip:reinstall', '7zip:pin') -SoftwareKey '7zip' -FallbackPolicy 'install'
if ($pinTest.Action -ne 'pin') {
    $failures.Add("Resolve-LevelTagGate pin priority failed (got $($pinTest.Action)).")
}
$reinstTest = Resolve-LevelTagGate -DeviceTag @('script-allow', '7zip:install', '7zip:remove', '7zip:reinstall') -SoftwareKey '7zip' -FallbackPolicy 'install'
if ($reinstTest.Action -ne 'reinstall' -or $reinstTest.TransientTagToRemove -ne '7zip:reinstall') {
    $failures.Add('Resolve-LevelTagGate reinstall override failed.')
}
$fallbackTest = Resolve-LevelTagGate -DeviceTag @('script-allow') -SoftwareKey '7zip' -FallbackPolicy 'install'
if ($fallbackTest.Action -ne 'install') {
    $failures.Add('Resolve-LevelTagGate fallback policy failed.')
}

$tmpLockDir = Join-Path -Path ([IO.Path]::GetTempPath()) -ChildPath ('titanhold-level-locktest-' + [Guid]::NewGuid().ToString('N'))
try {
    $lockRun = Invoke-WithLevelScriptLock -LockName 'unit-test' -LockDirectory $tmpLockDir -ScriptBlock { 'locked-ok' }
    if (-not $lockRun.Acquired -or $lockRun.Result -ne 'locked-ok') {
        $failures.Add('Invoke-WithLevelScriptLock failed normal acquisition.')
    }
    if (Test-Path -LiteralPath $lockRun.LockPath) {
        $failures.Add('Invoke-WithLevelScriptLock left lockfile behind after completion.')
    }

    # Nested acquisition while outer handle is open with [FileShare]::None -> must fail to acquire
    $nestedRun = Invoke-WithLevelScriptLock -LockName 'unit-test' -LockDirectory $tmpLockDir -ScriptBlock {
        Invoke-WithLevelScriptLock -LockName 'unit-test' -LockDirectory $tmpLockDir -ScriptBlock { 'should-not-run' }
    }
    if (-not $nestedRun.Acquired -or $null -eq $nestedRun.Result -or $nestedRun.Result.Acquired) {
        $failures.Add('Invoke-WithLevelScriptLock acquired an active lock held open with FileShare.None.')
    }

    # Leftover 0-byte unlocked file -> must acquire and remove on completion
    [IO.File]::WriteAllBytes($lockRun.LockPath, [byte[]]@())
    $staleRun = Invoke-WithLevelScriptLock -LockName 'unit-test' -LockDirectory $tmpLockDir -ScriptBlock { 'recovered-ok' }
    if (-not $staleRun.Acquired -or $staleRun.Result -ne 'recovered-ok' -or (Test-Path -LiteralPath $lockRun.LockPath)) {
        $failures.Add('Invoke-WithLevelScriptLock failed to acquire or clean up a leftover 0-byte unlocked lockfile.')
    }
}
finally {
    if (Test-Path -LiteralPath $tmpLockDir) {
        Remove-Item -LiteralPath $tmpLockDir -Recurse -Force -ErrorAction SilentlyContinue
    }
}
Write-Output 'LevelScriptHelpers offline unit checks completed.'

# 2c. Subprocess -DryRun and safety guard smoke checks (PS 5.1 & 7+ compatible)
$psExe = (Get-Process -Id $PID).Path
function Invoke-SmokeScript {
    param(
        [Parameter(Mandatory = $true)][string]$RelativePath,
        [Parameter(Mandatory = $false)][string[]]$ScriptArgs = @(),
        [Parameter(Mandatory = $true)][int]$ExpectedExit
    )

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
        $failures.Add("Smoke check '$RelativePath $($ScriptArgs -join ' ')' exited $code (expected $ExpectedExit): $text")
    }
    return [pscustomobject]@{ ExitCode = $code; Output = $text }
}

$acronymCheck = Invoke-SmokeScript -RelativePath 'tools/New-LevelScript.ps1' -ScriptArgs @('-Name', 'Get-RDPStatus', '-Category', 'diagnostics', '-Description', 'Checks RDP status cleanly.', '-DryRun') -ExpectedExit 0
if ($acronymCheck.Output -notmatch '"id"\s*:\s*"get-rdp-status"') {
    $failures.Add("New-LevelScript acronym slug check failed: $($acronymCheck.Output)")
}
$null = Invoke-SmokeScript -RelativePath 'tools/New-LevelScript.ps1' -ScriptArgs @('-Name', 'Frob-Thing', '-Category', 'diagnostics', '-Description', 'Invalid verb test check.', '-DryRun') -ExpectedExit 1

$null = Invoke-SmokeScript -RelativePath 'scripts/windows/remediation/Invoke-WakeOnLan.ps1' -ScriptArgs @('-MacAddress', 'AA:BB:CC:DD:EE:FF', '-TargetCidr', '192.168.1.0/24', '-DryRun') -ExpectedExit 0
$null = Invoke-SmokeScript -RelativePath 'scripts/windows/remediation/Invoke-WakeOnLan.ps1' -ScriptArgs @('-MacAddress', ':::AA--BB..CC  DDEEFF---', '-TargetCidr', '192.168.1.0/24', '-DryRun') -ExpectedExit 1
$null = Invoke-SmokeScript -RelativePath 'scripts/windows/remediation/Invoke-WakeOnLan.ps1' -ScriptArgs @('-MacAddress', 'AA:BB:CC:DD:EE:FF', '-TargetCidr', '192.168.1.10/32', '-DryRun') -ExpectedExit 1
$null = Invoke-SmokeScript -RelativePath 'scripts/windows/remediation/Repair-WindowsService.ps1' -ScriptArgs @('-ServiceName', 'Level', '-DryRun') -ExpectedExit 1
$wingetBad = Invoke-SmokeScript -RelativePath 'scripts/windows/software/Test-WingetPackage.ps1' -ScriptArgs @('-PackageId', '--help') -ExpectedExit 1
if ($wingetBad.Output -notmatch 'Invalid PackageId format') {
    $failures.Add("Test-WingetPackage '--help' did not fail PackageId validation: $($wingetBad.Output)")
}

foreach ($dryScript in @(
        'scripts/windows/maintenance/Invoke-TempCleanup.ps1',
        'scripts/windows/maintenance/Clear-StaleUserProfile.ps1',
        'scripts/windows/remediation/Reset-WindowsUpdate.ps1',
        'scripts/windows/maintenance/Set-ScheduledReboot.ps1',
        'scripts/windows/security/Set-WindowsLapsConfig.ps1',
        'scripts/windows/maintenance/Set-AlwaysOnPowerPolicy.ps1'
    )) {
    $res = Invoke-SmokeScript -RelativePath $dryScript -ScriptArgs @('-DryRun') -ExpectedExit 0
    try {
        $null = $res.Output | ConvertFrom-Json -ErrorAction Stop
    }
    catch {
        $failures.Add("Smoke check '$dryScript -DryRun' did not emit valid JSON: $($res.Output)")
    }
}
Write-Output 'Subprocess DryRun and safety smoke checks completed.'

# 3. Optional/CI PSScriptAnalyzer check
$settingsPath = Join-Path -Path $repoRoot -ChildPath 'PSScriptAnalyzerSettings.psd1'
$analyzer = Get-Module -ListAvailable -Name 'PSScriptAnalyzer'
if ($null -ne $analyzer) {
    Import-Module -Name 'PSScriptAnalyzer' -Force
    $findings = @()
    $analyzedCount = 0
    foreach ($file in $psFiles) {
        if ($file.Name -eq 'PSScriptAnalyzerSettings.psd1' -or $file.FullName -match '[\\/]audits[\\/]') {
            continue
        }
        $analyzedCount++
        $findings += @(Invoke-ScriptAnalyzer -Path $file.FullName -Settings $settingsPath)
    }
    if ($findings.Count -gt 0) {
        foreach ($f in $findings) {
            $failures.Add("PSScriptAnalyzer [$($f.Severity)] $($f.RuleName) in $($f.ScriptPath):$($f.Line): $($f.Message)")
        }
    }
    Write-Output "PSScriptAnalyzer checked $analyzedCount file(s) with $($findings.Count) finding(s)."
}
elseif ($RequireAnalyzer) {
    $failures.Add('PSScriptAnalyzer is required (-RequireAnalyzer) but not installed.')
}
else {
    Write-Output 'NOTE: PSScriptAnalyzer not installed locally; skipping lint rules (enforced in CI).'
}

if ($failures.Count -gt 0) {
    foreach ($msg in $failures) {
        [Console]::Error.WriteLine("ERROR: $msg")
    }
    exit 1
}

Write-Output 'OK: All PowerShell checks passed.'
exit 0
