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

try {
    $sbPath = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging'
    $modPath = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ModuleLogging'
    $trPath = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\Transcription'

    $sbEnabled = (Get-RegValueOrNull -Path $sbPath -Name 'EnableScriptBlockLogging') -eq 1
    $modEnabled = (Get-RegValueOrNull -Path $modPath -Name 'EnableModuleLogging') -eq 1
    $trEnabled = (Get-RegValueOrNull -Path $trPath -Name 'EnableTranscripting') -eq 1
    $trOutDirSet = (-not [string]::IsNullOrWhiteSpace([string](Get-RegValueOrNull -Path $trPath -Name 'OutputDirectory')))

    $coreSbPath = 'HKLM:\SOFTWARE\Policies\Microsoft\PowerShellCore\ScriptBlockLogging'
    $coreModPath = 'HKLM:\SOFTWARE\Policies\Microsoft\PowerShellCore\ModuleLogging'
    $coreTrPath = 'HKLM:\SOFTWARE\Policies\Microsoft\PowerShellCore\Transcription'

    $coreSbEnabled = (Get-RegValueOrNull -Path $coreSbPath -Name 'EnableScriptBlockLogging') -eq 1
    $coreModEnabled = (Get-RegValueOrNull -Path $coreModPath -Name 'EnableModuleLogging') -eq 1
    $coreTrEnabled = (Get-RegValueOrNull -Path $coreTrPath -Name 'EnableTranscripting') -eq 1
    $coreTrOutDirSet = (-not [string]::IsNullOrWhiteSpace([string](Get-RegValueOrNull -Path $coreTrPath -Name 'OutputDirectory')))

    $pwshInstalled = ($null -ne (Get-Command -Name 'pwsh.exe' -ErrorAction SilentlyContinue))
    $compliant = $sbEnabled -and $modEnabled -and ((-not $pwshInstalled) -or ($coreSbEnabled -and $coreModEnabled))

    [ordered]@{
        timestamp             = (Get-Date).ToUniversalTime().ToString('o')
        hostname              = $env:COMPUTERNAME
        script_block_logging  = $sbEnabled
        module_logging        = $modEnabled
        transcription_logging = $trEnabled
        output_directory_set  = $trOutDirSet
        pwsh_installed        = $pwshInstalled
        pwsh_core             = [ordered]@{
            script_block_logging  = $coreSbEnabled
            module_logging        = $coreModEnabled
            transcription_logging = $coreTrEnabled
            output_directory_set  = $coreTrOutDirSet
        }
        compliant             = $compliant
        check_only            = [bool]$CheckOnly
    } | ConvertTo-Json -Depth 4 -Compress

    if ($CheckOnly -and -not $compliant) {
        exit 1
    }
    exit 0
}
catch {
    Write-Error "PowerShell logging audit failed: $($_.Exception.Message)"
    exit 1
}
