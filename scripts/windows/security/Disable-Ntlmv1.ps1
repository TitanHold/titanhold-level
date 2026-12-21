<#
.SYNOPSIS
    Audits or enforces NTLMv2-only authentication (LmCompatibilityLevel = 5).
.PARAMETER DryRun
    Report current LmCompatibilityLevel without modifying the registry.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $false)]
    [switch]$DryRun
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

try {
    $regPath = 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa'
    $name = 'LmCompatibilityLevel'
    $targetValue = 5

    $current = $null
    $prop = Get-ItemProperty -Path $regPath -Name $name -ErrorAction SilentlyContinue
    if ($null -ne $prop) {
        $current = [int]$prop.$name
    }

    if ($DryRun) {
        [ordered]@{
            timestamp    = (Get-Date).ToUniversalTime().ToString('o')
            hostname     = $env:COMPUTERNAME
            current      = $current
            target       = $targetValue
            compliant    = ($current -eq $targetValue)
            dry_run      = $true
        } | ConvertTo-Json -Depth 4 -Compress
        exit 0
    }

    if ($current -ne $targetValue) {
        New-ItemProperty -Path $regPath -Name $name -PropertyType DWord -Value $targetValue -Force -ErrorAction Stop | Out-Null
    }

    $verify = (Get-ItemProperty -Path $regPath -Name $name -ErrorAction Stop).$name
    [ordered]@{
        timestamp = (Get-Date).ToUniversalTime().ToString('o')
        hostname  = $env:COMPUTERNAME
        previous  = $current
        current   = [int]$verify
        compliant = ([int]$verify -eq $targetValue)
        dry_run   = $false
    } | ConvertTo-Json -Depth 4 -Compress

    if ([int]$verify -eq $targetValue) {
        exit 0
    }
    exit 1
}
catch {
    Write-Error "NTLMv1 disable failed: $($_.Exception.Message)"
    exit 1
}
