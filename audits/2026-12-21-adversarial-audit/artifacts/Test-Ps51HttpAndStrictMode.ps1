<#
.SYNOPSIS
    Verifies PowerShell 5.1 DELETE-with-body HTTP transmission and StrictMode property hygiene.
.DESCRIPTION
    Uses an ephemeral loopback TcpListener (requiring no administrative URLACL) to capture the
    raw HTTP request emitted by Invoke-RestMethod -Method DELETE -Body, and scans all PowerShell
    files in the repository for .PSObject.Properties.Count StrictMode hazards.
#>
[CmdletBinding()]
param()

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$tcp = New-Object System.Net.Sockets.TcpListener ([System.Net.IPAddress]::Loopback, 0)
$tcp.Start()
$port = ([System.Net.IPEndPoint]$tcp.LocalEndpoint).Port
try {
    $job = Start-Job -ScriptBlock {
        param($TargetPort)
        Invoke-RestMethod -Method 'DELETE' -Uri "http://127.0.0.1:$TargetPort/v2/tags/t1/devices" -ContentType 'application/json' -Body '{"device_ids":["d1","d2"]}' -TimeoutSec 5
    } -ArgumentList $port

    $client = $tcp.AcceptTcpClient()
    $stream = $client.GetStream()
    $stream.ReadTimeout = 3000
    $buf = New-Object byte[] 4096
    $read = $stream.Read($buf, 0, $buf.Length)
    $reqText = [Text.Encoding]::UTF8.GetString($buf, 0, $read)
    $respText = "HTTP/1.1 204 No Content`r`nContent-Length: 0`r`nConnection: close`r`n`r`n"
    $respBytes = [Text.Encoding]::ASCII.GetBytes($respText)
    $stream.Write($respBytes, 0, $respBytes.Length)
    $stream.Flush()
    $client.Close()

    $null = Wait-Job -Job $job -Timeout 10
    $null = Receive-Job -Job $job -ErrorAction SilentlyContinue
    $jobErr = @($job.ChildJobs[0].Error)
    Remove-Job -Job $job -Force
    Write-Output '=== 1. PS DELETE WITH BODY RAW HTTP REQUEST ==='
    $normalizedReq = ($reqText -replace '127\.0\.0\.1:\d+', '127.0.0.1:<PORT>') -replace "`r`n", ' | '
    Write-Output $normalizedReq
    Write-Output "Job error count: $($jobErr.Count)"
}
finally {
    $tcp.Stop()
}

$repo = Split-Path -Path (Split-Path -Path (Split-Path -Path $PSScriptRoot -Parent) -Parent) -Parent
$psFiles = @(Get-ChildItem -Path $repo -Recurse -File | Where-Object {
        $_.Extension -in @('.ps1', '.psm1', '.psd1') -and
        $_.FullName -notmatch '[\\/](exports|logs|secrets|\.git)[\\/]'
    })
Write-Output "`n=== 2. STRICT-MODE .PSObject.Properties.Count SCAN ($($psFiles.Count) files) ==="
$hitCount = 0
foreach ($f in $psFiles) {
    $text = Get-Content -LiteralPath $f.FullName -Raw
    $rel = $f.FullName.Substring($repo.Length + 1).Replace('\', '/')
    if ($rel -eq 'audits/2026-12-21-adversarial-audit/artifacts/Test-Ps51HttpAndStrictMode.ps1') {
        continue
    }
    if ($text -match 'PSObject\.Properties\.Count') {
        Write-Output "  [PROPERTIES_COUNT] $rel uses .PSObject.Properties.Count (breaks PS 5.1 StrictMode)"
        $hitCount++
    }
}
Write-Output "StrictMode scan complete ($hitCount issue(s))."
exit 0
