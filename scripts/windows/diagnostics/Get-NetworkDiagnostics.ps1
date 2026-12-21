<#
.SYNOPSIS
    Checks active IP/gateway/DNS configuration and TCP 443 reachability to Level.io endpoints.
.DESCRIPTION
    Tests outbound TCP 443 to online.level.io, agents.level.io, and downloads.level.io
    with bounded socket timeouts so offline hosts never hang past Level.io timeouts.
.PARAMETER TimeoutMs
    Per-host TCP connect timeout in milliseconds (500..10000, default: 3000).
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $false)]
    [ValidateRange(500, 10000)]
    [int]$TimeoutMs = 3000
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

function Test-TcpEndpoint {
    param(
        [Parameter(Mandatory = $true)][string]$TargetHost,
        [Parameter(Mandatory = $true)][int]$Port,
        [Parameter(Mandatory = $true)][int]$ConnectTimeoutMs
    )

    $client = $null
    try {
        $client = New-Object System.Net.Sockets.TcpClient
        $async = $client.BeginConnect($TargetHost, $Port, $null, $null)
        $connected = $async.AsyncWaitHandle.WaitOne($ConnectTimeoutMs, $false)
        if (-not $connected) {
            return [ordered]@{ host = $TargetHost; port = $Port; reachable = $false; error = 'timeout' }
        }
        $client.EndConnect($async)
        return [ordered]@{ host = $TargetHost; port = $Port; reachable = $true; error = $null }
    }
    catch {
        return [ordered]@{ host = $TargetHost; port = $Port; reachable = $false; error = $_.Exception.Message }
    }
    finally {
        if ($null -ne $client) {
            $client.Close()
        }
    }
}

try {
    $ips = @(Get-NetIPConfiguration -ErrorAction SilentlyContinue | Where-Object { $null -ne $_.IPv4DefaultGateway } | ForEach-Object {
            [ordered]@{
                interface = $_.InterfaceAlias
                ipv4      = @($_.IPv4Address | Select-Object -ExpandProperty IPAddress)
                gateway   = @($_.IPv4DefaultGateway | Select-Object -ExpandProperty NextHop)
                dns       = @($_.DNSServer | Where-Object { $_.AddressFamily -eq 2 } | Select-Object -ExpandProperty ServerAddresses)
            }
        })

    $targets = @('online.level.io', 'agents.level.io', 'downloads.level.io')
    $checks = New-Object System.Collections.Generic.List[object]
    $allOk = $true
    foreach ($t in $targets) {
        $res = Test-TcpEndpoint -TargetHost $t -Port 443 -ConnectTimeoutMs $TimeoutMs
        if (-not $res.reachable) {
            $allOk = $false
        }
        $checks.Add($res)
    }

    [ordered]@{
        timestamp  = (Get-Date).ToUniversalTime().ToString('o')
        hostname   = $env:COMPUTERNAME
        adapters   = $ips
        level_tcp  = $checks.ToArray()
        all_ok     = $allOk
    } | ConvertTo-Json -Depth 5 -Compress

    if ($allOk) {
        exit 0
    }
    exit 1
}
catch {
    Write-Error "Network diagnostics failed: $($_.Exception.Message)"
    exit 1
}
