<#
.SYNOPSIS
    Sends a Wake-on-LAN magic packet to a target MAC address across a subnet CIDR broadcast address.
.DESCRIPTION
    Adapted from chucklesb/level_wake-on-lan (MIT License, Copyright (c) 2025 chucklesb).
    Hardened for Windows PowerShell 5.1 and 7+: strict MAC/CIDR validation, endian-safe IPv4
    broadcast calculation, safe socket disposal, explicit exit codes, and -DryRun support.
.PARAMETER MacAddress
    Target MAC address (any standard separator or raw 12 hex characters).
.PARAMETER TargetCidr
    Target subnet in IPv4 CIDR notation (e.g., 192.168.1.0/24).
.PARAMETER Port
    UDP destination port (default: 9; alternative: 7).
.PARAMETER DryRun
    Validate inputs and compute broadcast address/packet size without sending UDP traffic.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [string]$MacAddress,

    [Parameter(Mandatory = $true)]
    [string]$TargetCidr,

    [Parameter(Mandatory = $false)]
    [ValidateRange(1, 65535)]
    [int]$Port = 9,

    [Parameter(Mandatory = $false)]
    [switch]$DryRun
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

function ConvertTo-UInt32Ipv4 {
    param([Parameter(Mandatory = $true)][string]$Address)

    $parts = $Address.Split('.')
    if ($parts.Count -ne 4) {
        throw "Invalid IPv4 address: '$Address'."
    }

    [uint32]$result = 0
    foreach ($part in $parts) {
        $octet = 0
        if (-not [int]::TryParse($part, [System.Globalization.NumberStyles]::None, [System.Globalization.CultureInfo]::InvariantCulture, [ref]$octet) -or $octet -lt 0 -or $octet -gt 255) {
            throw "Invalid IPv4 octet '$part' in '$Address'."
        }
        $result = ($result -shl 8) -bor [uint32]$octet
    }
    return $result
}

function ConvertFrom-UInt32Ipv4 {
    param([Parameter(Mandatory = $true)][uint32]$Value)

    $o1 = ($Value -shr 24) -band 0xFF
    $o2 = ($Value -shr 16) -band 0xFF
    $o3 = ($Value -shr 8) -band 0xFF
    $o4 = $Value -band 0xFF
    return "$o1.$o2.$o3.$o4"
}

function Get-SubnetBroadcast {
    param([Parameter(Mandatory = $true)][string]$Cidr)

    $trimmed = $Cidr.Trim()
    if ($trimmed -eq '255.255.255.255') {
        return '255.255.255.255'
    }

    $parts = $trimmed.Split('/')
    if ($parts.Count -ne 2) {
        throw "Invalid CIDR format '$Cidr'. Expected A.B.C.D/M (prefix 1..30) or 255.255.255.255."
    }

    $prefixLen = 0
    if (-not [int]::TryParse($parts[1], [System.Globalization.NumberStyles]::None, [System.Globalization.CultureInfo]::InvariantCulture, [ref]$prefixLen) -or $prefixLen -lt 1 -or $prefixLen -gt 30) {
        throw "Invalid CIDR prefix length '$($parts[1])'. Expected 1..30."
    }

    $ipInt = ConvertTo-UInt32Ipv4 -Address $parts[0]
    [uint32]$maskInt = [uint32](([uint32]::MaxValue -shl (32 - $prefixLen)) -band [uint32]::MaxValue)

    [uint32]$hostMask = [uint32]((-bnot $maskInt) -band [uint32]::MaxValue)
    [uint32]$broadcastInt = $ipInt -bor $hostMask
    return ConvertFrom-UInt32Ipv4 -Value $broadcastInt
}

function ConvertTo-MacByteArray {
    param([Parameter(Mandatory = $true)][string]$InputMac)

    $trimmed = $InputMac.Trim()
    $macPattern = '^([0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2}$|^([0-9A-Fa-f]{2}-){5}[0-9A-Fa-f]{2}$|^([0-9A-Fa-f]{4}\.){2}[0-9A-Fa-f]{4}$|^[0-9A-Fa-f]{12}$'
    if ($trimmed -notmatch $macPattern) {
        throw "Invalid MAC address '$InputMac'. Expected AA:BB:CC:DD:EE:FF, AA-BB-CC-DD-EE-FF, AABB.CCDD.EEFF, or 12 hex digits."
    }

    $clean = ($trimmed -replace '[:\-.]', '').ToUpperInvariant()

    $bytes = New-Object byte[] 6
    for ($i = 0; $i -lt 6; $i++) {
        $bytes[$i] = [Convert]::ToByte($clean.Substring($i * 2, 2), 16)
    }
    return $bytes
}

try {
    $macBytes = ConvertTo-MacByteArray -InputMac $MacAddress
    $normalizedMac = (($macBytes | ForEach-Object { $_.ToString('x2') }) -join ':')
    $broadcastIp = Get-SubnetBroadcast -Cidr $TargetCidr

    $packet = New-Object byte[] 102
    for ($i = 0; $i -lt 6; $i++) {
        $packet[$i] = 0xFF
    }
    for ($rep = 0; $rep -lt 16; $rep++) {
        [Array]::Copy($macBytes, 0, $packet, 6 + ($rep * 6), 6)
    }

    $bytesSent = 0
    if (-not $DryRun) {
        $udp = $null
        try {
            $udp = New-Object System.Net.Sockets.UdpClient
            $udp.EnableBroadcast = $true
            $udp.Connect($broadcastIp, $Port)
            $bytesSent = $udp.Send($packet, $packet.Length)
            if ($bytesSent -ne 102) {
                throw "Expected to send 102 bytes, sent $bytesSent."
            }
        }
        finally {
            if ($null -ne $udp) {
                $udp.Close()
            }
        }
    }

    $report = [ordered]@{
        timestamp    = (Get-Date).ToUniversalTime().ToString('o')
        hostname     = $env:COMPUTERNAME
        mac_address  = $normalizedMac
        target_cidr  = $TargetCidr.Trim()
        broadcast_ip = $broadcastIp
        port         = $Port
        packet_bytes = $packet.Length
        bytes_sent   = $bytesSent
        dry_run      = [bool]$DryRun
        status       = if ($DryRun) { 'dry_run' } else { 'sent' }
    }

    $report | ConvertTo-Json -Depth 4 -Compress
    exit 0
}
catch {
    Write-Error "Wake-on-LAN failed: $($_.Exception.Message)"
    exit 1
}
