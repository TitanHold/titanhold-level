<#
.SYNOPSIS
    Reports PowerShell Script Block Logging, Module Logging, and Transcription policy settings.
.DESCRIPTION
    Read-only security compliance audit compatible with Windows PowerShell 5.1 and 7+.
#>
[CmdletBinding()]
param()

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

    [ordered]@{
        timestamp             = (Get-Date).ToUniversalTime().ToString('o')
        hostname              = $env:COMPUTERNAME
        script_block_logging  = $sbEnabled
        module_logging        = $modEnabled
        transcription_logging = $trEnabled
        output_directory_set  = (-not [string]::IsNullOrWhiteSpace([string](Get-RegValueOrNull -Path $trPath -Name 'OutputDirectory')))
    } | ConvertTo-Json -Depth 4 -Compress
    exit 0
}
catch {
    Write-Error "PowerShell logging audit failed: $($_.Exception.Message)"
    exit 1
}
