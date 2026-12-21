<#
.SYNOPSIS
    Reports IPv4/IPv6 DNS servers configured on up network adapters and optionally checks an allowlist.
.PARAMETER AllowedDnsServers
    Optional comma-separated list of permitted DNS server IP addresses.
.PARAMETER IgnoreSiteLocalIpv6
    Ignore Windows default site-local IPv6 DNS placeholder addresses (fec0:0:0:ffff::1..3).
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $false)]
    [string]$AllowedDnsServers = '',

    [Parameter(Mandatory = $false)]
    [switch]$IgnoreSiteLocalIpv6
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

try {
    $allowed = New-Object System.Collections.Generic.HashSet[string] ([StringComparer]::OrdinalIgnoreCase)
    $hasAllowedEntry = $false
    $hasNonIpv4Entry = $false
    if (-not [string]::IsNullOrWhiteSpace($AllowedDnsServers)) {
        foreach ($part in ($AllowedDnsServers -split ',')) {
            $ip = $part.Trim()
            $parsed = $null
            if ($ip -ne '') {
                if (-not [System.Net.IPAddress]::TryParse($ip, [ref]$parsed)) {
                    Write-Error "Invalid IP in AllowedDnsServers: '$ip'."
                    exit 1
                }
                $null = $allowed.Add($parsed.ToString())
                $hasAllowedEntry = $true
                if ($parsed.AddressFamily -ne [System.Net.Sockets.AddressFamily]::InterNetwork) {
                    $hasNonIpv4Entry = $true
                }
            }
        }
    }
    $allowlistIpv4Only = ($hasAllowedEntry -and -not $hasNonIpv4Entry)

    $upAdapters = @(Get-NetAdapter -ErrorAction Stop | Where-Object { $_.Status -eq 'Up' } | Select-Object -ExpandProperty InterfaceIndex)
    $dnsEntries = New-Object System.Collections.Generic.List[object]
    $violations = New-Object System.Collections.Generic.List[string]

    if ($upAdapters.Count -gt 0) {
        $configs = @(Get-DnsClientServerAddress -InterfaceIndex $upAdapters -ErrorAction Stop)
        foreach ($cfg in $configs) {
            $rawServers = @($cfg.ServerAddresses)
            if ($rawServers.Count -eq 0) {
                continue
            }
            $normalizedServers = New-Object System.Collections.Generic.List[string]
            foreach ($srv in $rawServers) {
                $stripped = ([string]$srv) -replace '%.*$', ''
                $parsedSrv = $null
                if ([System.Net.IPAddress]::TryParse($stripped, [ref]$parsedSrv)) {
                    $normalizedServers.Add($parsedSrv.ToString())
                }
                else {
                    $normalizedServers.Add($stripped)
                }
            }
            $familyLabel = switch ($cfg.AddressFamily) {
                2 { 'IPv4' }
                23 { 'IPv6' }
                default { [string]$cfg.AddressFamily }
            }
            $dnsEntries.Add([ordered]@{
                    interface_alias = $cfg.InterfaceAlias
                    address_family  = $familyLabel
                    servers         = $normalizedServers.ToArray()
                })
            if ($allowed.Count -gt 0) {
                foreach ($srvKey in $normalizedServers) {
                    if (($IgnoreSiteLocalIpv6 -or $allowlistIpv4Only) -and $srvKey -match '^fec0:0:0:ffff::\d+$') {
                        continue
                    }
                    if (-not $allowed.Contains($srvKey)) {
                        $violations.Add("$($cfg.InterfaceAlias):$srvKey")
                    }
                }
            }
        }
    }

    $report = [ordered]@{
        timestamp  = (Get-Date).ToUniversalTime().ToString('o')
        hostname   = $env:COMPUTERNAME
        adapters   = $dnsEntries.ToArray()
        compliant  = ($violations.Count -eq 0)
        violations = $violations.ToArray()
    }

    $report | ConvertTo-Json -Depth 5 -Compress
    if ($violations.Count -gt 0) {
        exit 1
    }
    exit 0
}
catch {
    Write-Error "DNS server check failed: $($_.Exception.Message)"
    exit 1
}
