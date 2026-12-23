<#
.SYNOPSIS
    Reports PowerShell Script Block Logging, Module Logging, and Transcription policy settings.
.DESCRIPTION
    Read-only security compliance audit compatible with Windows PowerShell 5.1 and 7+.
    Inspects both Windows PowerShell 5.1 and PowerShell 7+ (PowerShellCore) policy keys.
.PARAMETER CheckOnly
    Exit 1 if required logging policies are non-compliant instead of exiting 0.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $false)]
    [switch]$CheckOnly
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

function Get-RegValueOrNull {
    param([string]$Path, [string]$Name)
    if (-not (Test-Path -LiteralPath $Path)) {
        return $null
    }
    $item = Get-ItemProperty -LiteralPath $Path -Name $Name -ErrorAction SilentlyContinue
    if ($null -eq $item) {
        return $null
    }
    return $item.$Name
}

function Get-ConfiguredModuleNames {
    param([string]$ModuleKeyPath)
    $namesKeyPath = Join-Path -Path $ModuleKeyPath -ChildPath 'ModuleNames'
    if (-not (Test-Path -LiteralPath $namesKeyPath)) {
        return @()
    }
    $keyObj = Get-Item -LiteralPath $namesKeyPath -ErrorAction SilentlyContinue
    if ($null -eq $keyObj) {
        return @()
    }
    $configured = New-Object System.Collections.Generic.List[string]
    foreach ($valName in @($keyObj.GetValueNames())) {
        $valData = [string]$keyObj.GetValue($valName)
        if (-not [string]::IsNullOrWhiteSpace($valName)) {
            $configured.Add($valName.Trim())
        }
        elseif (-not [string]::IsNullOrWhiteSpace($valData)) {
            $configured.Add($valData.Trim())
        }
    }
    return $configured.ToArray()
}

try {
    $sbPath = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging'
    $modPath = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ModuleLogging'
    $trPath = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\Transcription'

    $sbEnabled = (Get-RegValueOrNull -Path $sbPath -Name 'EnableScriptBlockLogging') -eq 1
    $modEnabled = (Get-RegValueOrNull -Path $modPath -Name 'EnableModuleLogging') -eq 1
    $modNames = @(Get-ConfiguredModuleNames -ModuleKeyPath $modPath)
    $modConfigured = $modEnabled -and ($modNames.Count -gt 0)
    $modWildcard = ($modNames -contains '*')
    $trEnabled = (Get-RegValueOrNull -Path $trPath -Name 'EnableTranscripting') -eq 1
    $trOutDirSet = (-not [string]::IsNullOrWhiteSpace([string](Get-RegValueOrNull -Path $trPath -Name 'OutputDirectory')))

    $coreSbPath = 'HKLM:\SOFTWARE\Policies\Microsoft\PowerShellCore\ScriptBlockLogging'
    $coreModPath = 'HKLM:\SOFTWARE\Policies\Microsoft\PowerShellCore\ModuleLogging'
    $coreTrPath = 'HKLM:\SOFTWARE\Policies\Microsoft\PowerShellCore\Transcription'

    $coreSbUseWin = (Get-RegValueOrNull -Path $coreSbPath -Name 'UseWindowsPowerShellPolicySetting') -eq 1
    $coreModUseWin = (Get-RegValueOrNull -Path $coreModPath -Name 'UseWindowsPowerShellPolicySetting') -eq 1
    $coreTrUseWin = (Get-RegValueOrNull -Path $coreTrPath -Name 'UseWindowsPowerShellPolicySetting') -eq 1

    $coreSbEnabled = (Get-RegValueOrNull -Path $coreSbPath -Name 'EnableScriptBlockLogging') -eq 1
    $coreModEnabled = (Get-RegValueOrNull -Path $coreModPath -Name 'EnableModuleLogging') -eq 1
    $coreModNames = @(Get-ConfiguredModuleNames -ModuleKeyPath $coreModPath)
    $coreTrEnabled = (Get-RegValueOrNull -Path $coreTrPath -Name 'EnableTranscripting') -eq 1
    $coreTrOutDirSet = (-not [string]::IsNullOrWhiteSpace([string](Get-RegValueOrNull -Path $coreTrPath -Name 'OutputDirectory')))

    $coreSbEffective = if ($coreSbUseWin) { $coreSbEnabled -and $sbEnabled } else { $coreSbEnabled }
    $coreModEffective = if ($coreModUseWin) { $coreModEnabled -and $modEnabled } else { $coreModEnabled }
    $coreEffectiveModNames = @(if ($coreModUseWin) { $modNames } else { $coreModNames })
    $coreModConfigured = $coreModEffective -and ($coreEffectiveModNames.Count -gt 0)
    $coreModWildcard = ($coreEffectiveModNames -contains '*')
    $coreTrEffective = if ($coreTrUseWin) { $coreTrEnabled -and $trEnabled } else { $coreTrEnabled }
    $coreTrOutDirEffective = if ($coreTrUseWin) { $trOutDirSet } else { $coreTrOutDirSet }

    $pwshInstalled = ($null -ne (Get-Command -Name 'pwsh.exe' -ErrorAction SilentlyContinue))
    $compliant = $sbEnabled -and $modConfigured -and ((-not $pwshInstalled) -or ($coreSbEffective -and $coreModConfigured))

    [ordered]@{
        timestamp               = (Get-Date).ToUniversalTime().ToString('o')
        hostname                = $env:COMPUTERNAME
        script_block_logging    = $sbEnabled
        module_logging          = $modEnabled
        module_names_configured = ($modNames.Count -gt 0)
        module_logging_wildcard = $modWildcard
        module_names            = $modNames
        transcription_logging   = $trEnabled
        output_directory_set    = $trOutDirSet
        pwsh_installed          = $pwshInstalled
        pwsh_core               = [ordered]@{
            script_block_logging    = $coreSbEffective
            module_logging          = $coreModEffective
            module_names_configured = ($coreEffectiveModNames.Count -gt 0)
            module_logging_wildcard = $coreModWildcard
            module_names            = $coreEffectiveModNames
            transcription_logging   = $coreTrEffective
            output_directory_set    = $coreTrOutDirEffective
            inherits_win_ps_policy  = [ordered]@{
                script_block_logging  = $coreSbUseWin
                module_logging        = $coreModUseWin
                transcription_logging = $coreTrUseWin
            }
        }
        compliant               = $compliant
        check_only              = [bool]$CheckOnly
    } | ConvertTo-Json -Depth 5 -Compress

    if ($CheckOnly -and -not $compliant) {
        exit 1
    }
    exit 0
}
catch {
    Write-Error "PowerShell logging audit failed: $($_.Exception.Message)"
    exit 1
}
