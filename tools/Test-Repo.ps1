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
        $_.FullName -notmatch '[\\/](exports|logs|secrets|\.git)[\\/]'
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
$modulePath = Join-Path -Path $repoRoot -ChildPath 'api\LevelRmm\LevelRmm.psd1'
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

Connect-LevelApi -ApiKey (ConvertTo-TestSecureString -Value 'dummy-key-value') -BaseUrl 'https://api.level.io/v2/'
$exported = @(Get-Command -Module 'LevelRmm' -CommandType Function)
if ($exported.Count -ne 35) {
    $failures.Add("Expected 35 exported LevelRmm functions, found $($exported.Count).")
}
Disconnect-LevelApi
Write-Output "LevelRmm offline unit checks completed ($($exported.Count) functions exported)."

# 2b. Verify clean-room LevelScriptHelpers (Tag-Gate + Lockfile)
. (Join-Path -Path $repoRoot -ChildPath 'tools\LevelScriptHelpers.ps1')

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

$tmpLockDir = Join-Path -Path ([IO.Path]::GetTempPath()) -ChildPath ('levelioscripts-locktest-' + [Guid]::NewGuid().ToString('N'))
try {
    $lockRun = Invoke-WithLevelScriptLock -LockName 'unit-test' -LockDirectory $tmpLockDir -ScriptBlock { 'locked-ok' }
    if (-not $lockRun.Acquired -or $lockRun.Result -ne 'locked-ok') {
        $failures.Add('Invoke-WithLevelScriptLock failed normal acquisition.')
    }
    if (Test-Path -LiteralPath $lockRun.LockPath) {
        $failures.Add('Invoke-WithLevelScriptLock left lockfile behind after completion.')
    }

    # Pre-create active lock owned by current PID -> must fail to acquire
    [IO.File]::WriteAllText($lockRun.LockPath, ('{"pid":' + $PID + '}'), (New-Object System.Text.UTF8Encoding ($false)))
    $blockedRun = Invoke-WithLevelScriptLock -LockName 'unit-test' -LockDirectory $tmpLockDir -ScriptBlock { 'should-not-run' }
    if ($blockedRun.Acquired) {
        $failures.Add('Invoke-WithLevelScriptLock acquired an active lock owned by a live PID.')
    }
    Remove-Item -LiteralPath $lockRun.LockPath -Force -ErrorAction SilentlyContinue
}
finally {
    if (Test-Path -LiteralPath $tmpLockDir) {
        Remove-Item -LiteralPath $tmpLockDir -Recurse -Force -ErrorAction SilentlyContinue
    }
}
Write-Output 'LevelScriptHelpers offline unit checks completed.'

# 3. Optional/CI PSScriptAnalyzer check
$settingsPath = Join-Path -Path $repoRoot -ChildPath 'PSScriptAnalyzerSettings.psd1'
$analyzer = Get-Module -ListAvailable -Name 'PSScriptAnalyzer'
if ($null -ne $analyzer) {
    Import-Module -Name 'PSScriptAnalyzer' -Force
    $findings = @()
    foreach ($file in $psFiles) {
        if ($file.Name -eq 'PSScriptAnalyzerSettings.psd1') {
            continue
        }
        $findings += @(Invoke-ScriptAnalyzer -Path $file.FullName -Settings $settingsPath)
    }
    if ($findings.Count -gt 0) {
        foreach ($f in $findings) {
            $failures.Add("PSScriptAnalyzer [$($f.Severity)] $($f.RuleName) in $($f.ScriptPath):$($f.Line): $($f.Message)")
        }
    }
    Write-Output "PSScriptAnalyzer checked $($psFiles.Count - 1) file(s) with $($findings.Count) finding(s)."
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
