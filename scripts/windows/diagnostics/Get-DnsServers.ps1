<#
.SYNOPSIS
    Reports IPv4/IPv6 DNS servers configured on up network adapters and optionally checks an allowlist.
.PARAMETER AllowedDnsServers
    Optional comma-separated list of permitted DNS server IP addresses.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $false)]
    [string]$AllowedDnsServers = ''
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

try {
    $allowed = New-Object System.Collections.Generic.HashSet[string] ([StringComparer]::OrdinalIgnoreCase)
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
            }
        }
    }

    $upAdapters = @(Get-NetAdapter -ErrorAction Stop | Where-Object { $_.Status -eq 'Up' } | Select-Object -ExpandProperty InterfaceIndex)
    $dnsEntries = New-Object System.Collections.Generic.List[object]
    $violations = New-Object System.Collections.Generic.List[string]

    if ($upAdapters.Count -gt 0) {
        $configs = @(Get-DnsClientServerAddress -InterfaceIndex $upAdapters -ErrorAction Stop)
        foreach ($cfg in $configs) {
            $servers = @($cfg.ServerAddresses)
            if ($servers.Count -eq 0) {
                continue
            }
            $dnsEntries.Add([ordered]@{
                    interface_alias = $cfg.InterfaceAlias
                    address_family  = [string]$cfg.AddressFamily
                    servers         = $servers
                })
            if ($allowed.Count -gt 0) {
                foreach ($srv in $servers) {
                    if (-not $allowed.Contains([string]$srv)) {
                        $violations.Add("$($cfg.InterfaceAlias):$srv")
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
