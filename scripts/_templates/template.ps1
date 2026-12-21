<#
.SYNOPSIS
    Template for Level.io RMM Windows PowerShell scripts (PS 5.1 and PS 7+).
.DESCRIPTION
    Replace placeholders with script logic and keep the companion .meta.json in sync.
    When embedding Level.io {{VariableName}} placeholders, validate substituted values
    before passing them into commands, paths, or registry APIs.
.PARAMETER TargetValue
    Example input parameter. Can also be populated via Level.io variable binding.
.PARAMETER DryRun
    When set, reports intended actions without modifying the endpoint.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $false)]
    [string]$TargetValue = 'default-value',

    [Parameter(Mandatory = $false)]
    [switch]$DryRun
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

function Resolve-LevelVariable {
    <#
    .SYNOPSIS
        Normalizes an optional Level.io {{Variable}} placeholder into a safe value.
    #>
    param(
        [Parameter(Mandatory = $false)]
        [AllowEmptyString()]
        [string]$RawValue,

        [Parameter(Mandatory = $false)]
        [AllowEmptyString()]
        [string]$DefaultValue = ''
    )

    if ([string]::IsNullOrWhiteSpace($RawValue)) {
        return $DefaultValue
    }
    if ($RawValue -match '^\{\{[^}]+\}\}$') {
        return $DefaultValue
    }
    return $RawValue.Trim()
}

try {
    $resolvedTarget = Resolve-LevelVariable -RawValue $TargetValue -DefaultValue 'default-value'

    # Validate any external or {{VariableName}} input against an explicit allowlist/pattern.
    if ($resolvedTarget -notmatch '^[A-Za-z0-9_.\-]{1,64}$') {
        Write-Error "Invalid TargetValue format: '$resolvedTarget'."
        exit 1
    }

    if ($DryRun) {
        Write-Output "[DRY-RUN] Would process target '$resolvedTarget'."
        exit 0
    }

    $result = [ordered]@{
        timestamp = (Get-Date).ToUniversalTime().ToString('o')
        hostname  = $env:COMPUTERNAME
        target    = $resolvedTarget
        status    = 'ok'
    }

    $result | ConvertTo-Json -Depth 4 -Compress
    exit 0
}
catch {
    Write-Error "Script failed: $($_.Exception.Message)"
    exit 1
}
