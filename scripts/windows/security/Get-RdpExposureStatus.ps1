<#
.SYNOPSIS
    Audits Windows RDP enablement, NLA enforcement, TCP port, and firewall rule status.
.PARAMETER AlertIfEnabled
    Return exit 1 when RDP is enabled (useful on workstations where RDP must remain off).
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $false)]
    [switch]$AlertIfEnabled
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

try {
    $tsKey = 'HKLM:\System\CurrentControlSet\Control\Terminal Server'
    $rdpTcpKey = 'HKLM:\System\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp'

    $denyVal = (Get-ItemProperty -LiteralPath $tsKey -Name 'fDenyTSConnections' -ErrorAction Stop).fDenyTSConnections
    $rdpEnabled = ([int]$denyVal -eq 0)

    $nlaVal = $null
    $portVal = 3389
    if (Test-Path -LiteralPath $rdpTcpKey) {
        $tcpProps = Get-ItemProperty -LiteralPath $rdpTcpKey -ErrorAction SilentlyContinue
        if ($null -ne $tcpProps) {
            if ($null -ne $tcpProps.PSObject.Properties['UserAuthentication']) {
                $nlaVal = ([int]$tcpProps.UserAuthentication -eq 1)
            }
            if ($null -ne $tcpProps.PSObject.Properties['PortNumber']) {
                $portVal = [int]$tcpProps.PortNumber
            }
        }
    }

    $fwEnabledRules = @(Get-NetFirewallRule -DisplayGroup 'Remote Desktop' -ErrorAction SilentlyContinue |
        Where-Object { $_.Enabled -eq 'True' -and $_.Direction -eq 'Inbound' } |
        Select-Object -ExpandProperty DisplayName)

    $compliant = $true
    if ($rdpEnabled -and $nlaVal -eq $false) {
        $compliant = $false
    }
    if ($AlertIfEnabled -and $rdpEnabled) {
        $compliant = $false
    }

    [ordered]@{
        timestamp        = (Get-Date).ToUniversalTime().ToString('o')
        hostname         = $env:COMPUTERNAME
        rdp_enabled      = $rdpEnabled
        nla_required     = $nlaVal
        port             = $portVal
        fw_inbound_rules = $fwEnabledRules
        compliant        = $compliant
    } | ConvertTo-Json -Depth 4 -Compress

    if ($compliant) {
        exit 0
    }
    exit 1
}
catch {
    Write-Error "RDP exposure check failed: $($_.Exception.Message)"
    exit 1
}
