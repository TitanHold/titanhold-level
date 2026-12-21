<#
.SYNOPSIS
    Resets Windows Update client services and rotates SoftwareDistribution and catroot2 caches.
.PARAMETER DryRun
    Report current service states and target cache folders without modifying anything.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $false)]
    [switch]$DryRun
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

try {
    $services = @('wuauserv', 'cryptSvc', 'bits', 'msiserver')
    $sdPath = Join-Path -Path $env:WINDIR -ChildPath 'SoftwareDistribution'
    $catPath = Join-Path -Path $env:WINDIR -ChildPath 'System32\catroot2'

    $before = New-Object System.Collections.Generic.List[object]
    foreach ($name in $services) {
        $svc = Get-Service -Name $name -ErrorAction SilentlyContinue
        $before.Add([ordered]@{
                name   = $name
                status = if ($null -ne $svc) { $svc.Status.ToString() } else { 'NotFound' }
            })
    }

    if ($DryRun) {
        [ordered]@{
            timestamp = (Get-Date).ToUniversalTime().ToString('o')
            hostname  = $env:COMPUTERNAME
            services  = $before.ToArray()
            targets   = @($sdPath, $catPath)
            dry_run   = $true
        } | ConvertTo-Json -Depth 4 -Compress
        exit 0
    }

    $stamp = (Get-Date).ToUniversalTime().ToString('yyyyMMdd-HHmmss')
    $rotated = New-Object System.Collections.Generic.List[string]
    try {
        foreach ($name in $services) {
            $svc = Get-Service -Name $name -ErrorAction SilentlyContinue
            if ($null -ne $svc -and $svc.Status -eq 'Running') {
                Stop-Service -Name $name -Force -ErrorAction SilentlyContinue
            }
        }

        foreach ($folder in @($sdPath, $catPath)) {
            if (Test-Path -LiteralPath $folder -PathType Container) {
                $backupName = (Split-Path -Path $folder -Leaf) + ".bak-$stamp"
                Rename-Item -LiteralPath $folder -NewName $backupName -Force -ErrorAction Stop
                $rotated.Add($backupName)
            }
        }
    }
    finally {
        foreach ($name in @('cryptSvc', 'bits', 'msiserver', 'wuauserv')) {
            $svc = Get-Service -Name $name -ErrorAction SilentlyContinue
            if ($null -ne $svc -and $svc.StartType -ne 'Disabled') {
                Start-Service -Name $name -ErrorAction SilentlyContinue
            }
        }
    }

    [ordered]@{
        timestamp = (Get-Date).ToUniversalTime().ToString('o')
        hostname  = $env:COMPUTERNAME
        rotated   = $rotated.ToArray()
        status    = 'reset_complete'
    } | ConvertTo-Json -Depth 4 -Compress
    exit 0
}
catch {
    Write-Error "Windows Update reset failed: $($_.Exception.Message)"
    exit 1
}
