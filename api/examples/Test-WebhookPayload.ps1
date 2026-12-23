<#
.SYNOPSIS
    Verifies a captured Level.io webhook payload file against an X-Level-Signature header.
.DESCRIPTION
    Human CLI debugger wrapping Test-LevelWebhookSignature. Reads raw file bytes directly
    (never parses or re-serializes JSON). Reads secret from -Secret or LEVEL_WEBHOOK_SECRET.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [string]$PayloadPath,

    [Parameter(Mandatory = $true)]
    [string]$SignatureHeader,

    [Parameter(Mandatory = $false)]
    [System.Security.SecureString]$Secret
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

try {
    if (-not (Test-Path -LiteralPath $PayloadPath -PathType Leaf)) {
        Write-Error "Payload file not found: '$PayloadPath'."
        exit 1
    }

    $resolvedSecret = $Secret
    if ($null -eq $resolvedSecret) {
        if ([string]::IsNullOrWhiteSpace($env:LEVEL_WEBHOOK_SECRET)) {
            Write-Error 'Provide -Secret (SecureString) or set $env:LEVEL_WEBHOOK_SECRET.'
            exit 1
        }
        $resolvedSecret = New-Object System.Security.SecureString
        foreach ($ch in $env:LEVEL_WEBHOOK_SECRET.ToCharArray()) {
            $resolvedSecret.AppendChar($ch)
        }
        $resolvedSecret.MakeReadOnly()
    }

    $repoRoot = Split-Path -Path (Split-Path -Path $PSScriptRoot -Parent) -Parent
    Import-Module -Name ([IO.Path]::Combine($repoRoot, 'api', 'LevelRmm', 'LevelRmm.psd1')) -Force

    $resolvedPayloadPath = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($PayloadPath)
    $rawBytes = [IO.File]::ReadAllBytes($resolvedPayloadPath)
    $valid = Test-LevelWebhookSignature -RawBodyBytes $rawBytes -SignatureHeader $SignatureHeader -Secret $resolvedSecret

    [ordered]@{
        payload_bytes = $rawBytes.Length
        signature_ok  = [bool]$valid
    } | ConvertTo-Json -Compress

    if ($valid) {
        exit 0
    }
    exit 1
}
catch {
    Write-Error "Webhook verification failed: $($_.Exception.Message)"
    exit 1
}
