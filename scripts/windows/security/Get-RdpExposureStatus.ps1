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

function Get-RegPropertyValue {
    param(
        [Parameter(Mandatory = $true)]
        [string]$Path,

        [Parameter(Mandatory = $true)]
        [string]$Name
    )

    if (-not (Test-Path -LiteralPath $Path)) {
        return $null
    }
    $props = Get-ItemProperty -LiteralPath $Path -Name $Name -ErrorAction SilentlyContinue
    if ($null -eq $props -or $null -eq $props.PSObject.Properties[$Name]) {
        return $null
    }
    return $props.$Name
}

try {
    $policyKey = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services'
    $tsKey = 'HKLM:\System\CurrentControlSet\Control\Terminal Server'
    $rdpTcpKey = 'HKLM:\System\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp'

    $policyDeny = Get-RegPropertyValue -Path $policyKey -Name 'fDenyTSConnections'
    if ($null -ne $policyDeny) {
        $denyVal = $policyDeny
        $rdpSource = 'Policy'
    }
    else {
        $localDeny = Get-RegPropertyValue -Path $tsKey -Name 'fDenyTSConnections'
        if ($null -eq $localDeny) {
            throw "Unable to read fDenyTSConnections from policy or local Terminal Server key."
        }
        $denyVal = $localDeny
        $rdpSource = 'Local'
    }
    $rdpEnabled = ([int]$denyVal -eq 0)

    $policyNla = Get-RegPropertyValue -Path $policyKey -Name 'UserAuthentication'
    if ($null -ne $policyNla) {
        $nlaVal = ([int]$policyNla -eq 1)
        $nlaSource = 'Policy'
    }
    else {
        $localNla = Get-RegPropertyValue -Path $rdpTcpKey -Name 'UserAuthentication'
        if ($null -ne $localNla) {
            $nlaVal = ([int]$localNla -eq 1)
            $nlaSource = 'Local'
        }
        else {
            $nlaVal = $null
            $nlaSource = 'Unset'
        }
    }

    $portVal = 3389
    $localPort = Get-RegPropertyValue -Path $rdpTcpKey -Name 'PortNumber'
    if ($null -ne $localPort) {
        $portVal = [int]$localPort
    }

    $fwEnabledRules = @(Get-NetFirewallRule -Group '@FirewallAPI.dll,-28752' -ErrorAction SilentlyContinue |
        Where-Object { $_.Enabled -eq 'True' -and $_.Direction -eq 'Inbound' } |
        Select-Object -ExpandProperty DisplayName)

    $compliant = $true
    if ($rdpEnabled -and $nlaVal -ne $true) {
        $compliant = $false
    }
    if ($AlertIfEnabled -and $rdpEnabled) {
        $compliant = $false
    }

    [ordered]@{
        timestamp        = (Get-Date).ToUniversalTime().ToString('o')
        hostname         = $env:COMPUTERNAME
        rdp_enabled      = $rdpEnabled
        rdp_source       = $rdpSource
        nla_required     = $nlaVal
        nla_source       = $nlaSource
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
