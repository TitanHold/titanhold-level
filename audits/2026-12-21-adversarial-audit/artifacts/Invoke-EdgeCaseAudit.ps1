<#
.SYNOPSIS
    Read-only AST parity and edge-case verification harness for levelioscripts.
.DESCRIPTION
    Checks every .ps1 param() block and exit statement against its companion .meta.json,
    verifies blueprint script_ref parameter and timeout parity, and reproduces key
    PowerShell 5.1/7 edge cases offline without mutating repository or endpoint state.
#>
[CmdletBinding()]
param()

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$repo = Split-Path -Path (Split-Path -Path (Split-Path -Path $PSScriptRoot -Parent) -Parent) -Parent

function Test-BlueprintNode {
    param(
        [Parameter(Mandatory = $false)]
        $Node,

        [Parameter(Mandatory = $true)]
        [string]$BlueprintPath,

        [Parameter(Mandatory = $true)]
        [hashtable]$ScriptMap
    )

    if ($null -eq $Node) {
        return
    }
    if ($Node -is [System.Collections.IEnumerable] -and -not ($Node -is [string])) {
        foreach ($element in $Node) {
            Test-BlueprintNode -Node $element -BlueprintPath $BlueprintPath -ScriptMap $ScriptMap
        }
        return
    }
    if ($Node -is [ValueType] -or $null -eq $Node.PSObject -or @($Node.PSObject.Properties).Count -eq 0) {
        return
    }

    $sRefProp = $Node.PSObject.Properties['script_ref']
    if ($null -ne $sRefProp -and $null -ne $sRefProp.Value) {
        $sRef = [string]$sRefProp.Value
        $entry = $ScriptMap[$sRef]
        if ($null -eq $entry) {
            Write-Output "  [BP_UNKNOWN_SCRIPT] ${BlueprintPath}: $sRef"
        }
        else {
            $toProp = $Node.PSObject.Properties['timeout_seconds']
            if ($null -ne $toProp -and [int]$toProp.Value -ne [int]$entry.Meta.timeout_seconds) {
                Write-Output "  [BP_TIMEOUT_DIFF] ${BlueprintPath} -> ${sRef}: bp=$($toProp.Value) vs meta=$($entry.Meta.timeout_seconds)"
            }
            $pProp = $Node.PSObject.Properties['parameters']
            $provided = @{}
            if ($null -ne $pProp -and $null -ne $pProp.Value) {
                foreach ($pp in $pProp.Value.PSObject.Properties) {
                    $provided[$pp.Name] = $pp.Value
                    if (-not $entry.Params.ContainsKey($pp.Name)) {
                        Write-Output "  [BP_UNKNOWN_PARAM] ${BlueprintPath} -> ${sRef}: unknown parameter '$($pp.Name)'"
                    }
                }
            }
            foreach ($reqKey in $entry.Params.Keys) {
                if ($entry.Params[$reqKey].Mandatory -and -not $provided.ContainsKey($reqKey)) {
                    Write-Output "  [BP_MISSING_MANDATORY_PARAM] ${BlueprintPath} -> ${sRef}: mandatory param '-$reqKey' not in blueprint parameters block"
                }
            }
        }
    }

    foreach ($prop in $Node.PSObject.Properties) {
        if ($prop.Name -ne 'parameters') {
            Test-BlueprintNode -Node $prop.Value -BlueprintPath $BlueprintPath -ScriptMap $ScriptMap
        }
    }
}

Write-Output '=== 1. AST PARITY: .PS1 PARAMS & EXIT CODES VS .META.JSON ==='
$metaFiles = @(Get-ChildItem -Path (Join-Path -Path $repo -ChildPath 'scripts') -Recurse -Filter '*.meta.json' | Sort-Object -Property FullName)
$scriptParamMap = @{}

foreach ($mf in $metaFiles) {
    $meta = Get-Content -LiteralPath $mf.FullName -Raw | ConvertFrom-Json
    $ps1Full = Join-Path -Path $repo -ChildPath ($meta.script_path -replace '/', '\')
    $tokens = $null
    $parseErrs = $null
    $ast = [System.Management.Automation.Language.Parser]::ParseFile($ps1Full, [ref]$tokens, [ref]$parseErrs)
    if ($null -ne $parseErrs -and $parseErrs.Count -gt 0) {
        Write-Output "  [AST_PARSE_ERROR] $($meta.script_path): $($parseErrs.Count) parse error(s)"
    }

    $astParams = @{}
    $paramOrder = New-Object System.Collections.Generic.List[string]
    if ($null -ne $ast.ParamBlock -and $null -ne $ast.ParamBlock.Parameters) {
        foreach ($p in $ast.ParamBlock.Parameters) {
            $pName = $p.Name.VariablePath.UserPath
            $paramOrder.Add($pName)
            $pType = 'object'
            $isMandatory = $false
            foreach ($attr in $p.Attributes) {
                if ($attr -is [System.Management.Automation.Language.TypeConstraintAst]) {
                    $pType = $attr.TypeName.Name.ToLowerInvariant()
                }
                elseif ($attr -is [System.Management.Automation.Language.AttributeAst] -and $attr.TypeName.Name -eq 'Parameter') {
                    foreach ($na in $attr.NamedArguments) {
                        if ($na.ArgumentName -eq 'Mandatory') {
                            $valText = if ($na.ExpressionOmitted) { '$true' } else { $na.Argument.Extent.Text }
                            if ($valText -eq '$true' -or $valText -eq '1') {
                                $isMandatory = $true
                            }
                        }
                    }
                }
            }
            $defText = if ($null -ne $p.DefaultValue) { $p.DefaultValue.Extent.Text } else { $null }
            $astParams[$pName] = [pscustomobject]@{
                Name      = $pName
                PsType    = $pType
                Mandatory = $isMandatory
                Default   = $defText
            }
        }
    }

    $scriptParamMap[$meta.script_path] = [pscustomobject]@{
        Meta   = $meta
        Params = $astParams
    }

    $metaVars = @{}
    foreach ($v in @($meta.variables)) {
        $metaVars[$v.name] = $v
    }

    foreach ($pName in $paramOrder) {
        if (-not $metaVars.ContainsKey($pName)) {
            Write-Output "  [VAR_MISSING_IN_META] $($meta.script_path): param `$$pName missing in .meta.json variables"
        }
        else {
            $mv = $metaVars[$pName]
            $ap = $astParams[$pName]
            if ([bool]$mv.required -ne [bool]$ap.Mandatory) {
                Write-Output "  [VAR_REQ_MISMATCH] $($meta.script_path): `$$pName meta.required=$($mv.required) vs ast.Mandatory=$($ap.Mandatory)"
            }
            $expectedMetaType = switch ($ap.PsType) {
                'string' { 'string' }
                'int' { 'integer' }
                'int32' { 'integer' }
                'int64' { 'integer' }
                'switch' { 'boolean' }
                'bool' { 'boolean' }
                default { $ap.PsType }
            }
            if ($mv.type -ne $expectedMetaType) {
                Write-Output "  [VAR_TYPE_MISMATCH] $($meta.script_path): `$$pName meta.type=$($mv.type) vs ast.type=$($ap.PsType)"
            }
        }
    }
    foreach ($vName in $metaVars.Keys) {
        if (-not $astParams.ContainsKey($vName)) {
            Write-Output "  [VAR_EXTRA_IN_META] $($meta.script_path): meta variable '$vName' not in param()"
        }
    }

    $exitAsts = @($ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.ExitStatementAst] }, $true))
    $astCodes = New-Object System.Collections.Generic.HashSet[string]
    foreach ($ex in $exitAsts) {
        if ($null -eq $ex.Pipeline) {
            $null = $astCodes.Add('implicit_0')
        }
        else {
            $null = $astCodes.Add($ex.Pipeline.Extent.Text.Trim())
        }
    }
    $metaCodes = New-Object System.Collections.Generic.HashSet[string]
    foreach ($prop in $meta.exit_codes.PSObject.Properties) {
        $null = $metaCodes.Add($prop.Name)
    }
    foreach ($c in $astCodes) {
        if (-not $metaCodes.Contains($c)) {
            Write-Output "  [EXIT_MISSING_IN_META] $($meta.script_path): AST exits with '$c' not in meta.exit_codes"
        }
    }
    foreach ($mc in $metaCodes) {
        if (-not $astCodes.Contains($mc)) {
            Write-Output "  [EXIT_EXTRA_IN_META] $($meta.script_path): meta.exit_codes lists '$mc' never emitted in AST"
        }
    }

    $hasDryRun = $astParams.ContainsKey('DryRun')
    if ($meta.mutates_system -and -not $hasDryRun) {
        Write-Output "  [MUTATES_NO_DRYRUN] $($meta.script_path): mutates_system=true without -DryRun"
    }
    if (-not $meta.mutates_system -and $hasDryRun) {
        Write-Output "  [NONMUTATING_HAS_DRYRUN] $($meta.script_path): mutates_system=false WITH -DryRun"
    }
    if ($meta.timeout_seconds -gt 100) {
        Write-Output "  [TIMEOUT_GT_100] $($meta.script_path): timeout_seconds=$($meta.timeout_seconds) (> Level 100s default)"
    }
}

Write-Output "`n=== 2. BLUEPRINT -> SCRIPT PARAMETER & TIMEOUT PARITY ==="
$bpFiles = @(Get-ChildItem -Path (Join-Path -Path $repo -ChildPath 'blueprints') -Recurse -Filter '*.json' | Sort-Object -Property FullName)
foreach ($bf in $bpFiles) {
    $bp = Get-Content -LiteralPath $bf.FullName -Raw | ConvertFrom-Json
    $relBp = $bf.FullName.Substring($repo.Length + 1).Replace('\', '/')
    Test-BlueprintNode -Node $bp.spec -BlueprintPath $relBp -ScriptMap $scriptParamMap
}

Write-Output "`n=== 3. EDGE-CASE REPROS IN POWERSHELL $($PSVersionTable.PSVersion) ==="
$wolPath = Join-Path -Path $repo -ChildPath 'scripts\windows\remediation\Invoke-WakeOnLan.ps1'
foreach ($cidr in @('192.168.1.0/24', '192.168.1.55/24', '10.0.0.0/8', '0.0.0.0/0', '128.0.0.0/1', '192.168.1.10/31', '192.168.1.10/32')) {
    $rawOut = (& powershell.exe -NoProfile -ExecutionPolicy Bypass -File $wolPath -MacAddress 'AA:BB:CC:DD:EE:FF' -TargetCidr $cidr -DryRun 2>&1) -join ' '
    $sanitizedOut = $rawOut -replace ([regex]::Escape($env:COMPUTERNAME)), '<AUDIT_HOST>'
    Write-Output "  WoL [$cidr] exit=$LASTEXITCODE out=$sanitizedOut"
}
$weirdMacRaw = (& powershell.exe -NoProfile -ExecutionPolicy Bypass -File $wolPath -MacAddress ':::AA--BB..CC  DDEEFF---' -TargetCidr '192.168.1.0/24' -DryRun 2>&1) -join ' '
$weirdMacSanitized = $weirdMacRaw -replace ([regex]::Escape($env:COMPUTERNAME)), '<AUDIT_HOST>'
Write-Output "  WoL [malformed separators ':::AA--BB..CC  DDEEFF---'] exit=$LASTEXITCODE out=$weirdMacSanitized"

Import-Module -Name (Join-Path -Path $repo -ChildPath 'api\LevelRmm\LevelRmm.psd1') -Force
$sec = New-Object System.Security.SecureString
foreach ($ch in 'test-secret'.ToCharArray()) {
    $sec.AppendChar($ch)
}
$sec.MakeReadOnly()
try {
    $emptyRes = Test-LevelWebhookSignature -RawBodyBytes ([byte[]]@()) -SignatureHeader 'sha256=00' -Secret $sec
    Write-Output "  Test-LevelWebhookSignature empty byte[]: returned $emptyRes"
}
catch {
    Write-Output "  Test-LevelWebhookSignature empty byte[] THREW: $($_.Exception.Message)"
}

$ub1 = New-Object System.UriBuilder ('https://api.level.io/v2' + '/devices')
$ub1.Query = 'limit=10&starting_after=abc'
Write-Output "  UriBuilder normal: $($ub1.Uri.AbsoluteUri)"

$ub2 = New-Object System.UriBuilder ('https://api.level.io/v2' + '/../v1/internal')
Write-Output "  UriBuilder '../' traversal: $($ub2.Uri.AbsoluteUri)"

$ub3 = New-Object System.UriBuilder ('https://api.level.io/v2' + '/devices?include_cpus=true')
$ub3.Query = 'limit=10'
Write-Output "  UriBuilder query overwrite when Path had query: $($ub3.Uri.AbsoluteUri)"

$emptyArr = @()
$emptyJson = $emptyArr | ConvertTo-Json -Depth 4
$singleArr = @([pscustomobject]@{ id = '1'; hostname = 'example-host' })
$singleJson = $singleArr | ConvertTo-Json -Depth 4 -Compress
$emptyLen = if ($null -eq $emptyJson) { 'null' } else { [string]$emptyJson.Length }
Write-Output "  Empty @() | ConvertTo-Json is null? $($null -eq $emptyJson) (len=$emptyLen)"
Write-Output "  Single @(...) | ConvertTo-Json unwrapped? $singleJson"

$newScriptTool = Join-Path -Path $repo -ChildPath 'tools\New-LevelScript.ps1'
$acronymRaw = (& powershell.exe -NoProfile -ExecutionPolicy Bypass -File $newScriptTool -Name 'Get-RDPStatus' -Category 'diagnostics' -Description 'Checks RDP status cleanly.' -DryRun 2>&1) -join ' '
$escapedRepoJson = ($repo -replace '\\', '\\')
$acronymSanitized = $acronymRaw.Replace($escapedRepoJson, '<REPO_ROOT>').Replace($repo, '<REPO_ROOT>')
Write-Output "  New-LevelScript 'Get-RDPStatus' -DryRun: $acronymSanitized"

try {
    $curProc = Get-Process -Id $PID
    $null = $curProc | Wait-Process -Name 'nonexistent_proc_xyz' -Timeout 1 -ErrorAction Stop
    Write-Output '  Get-Process | Wait-Process -Name succeeded unexpectedly'
}
catch {
    Write-Output "  Get-Process | Wait-Process -Name THREW: $($_.FullyQualifiedErrorId) -> $($_.Exception.Message)"
}
exit 0
