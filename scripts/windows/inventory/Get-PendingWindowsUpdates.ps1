<#
.SYNOPSIS
    Queries Windows Update Agent (COM) for pending non-installed software updates (offline cache or online).
.PARAMETER Online
    Query Microsoft Update / WSUS online instead of offline cache only (slower).
.PARAMETER MaxItems
    Maximum update titles to return (1..50, default: 20).
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $false)]
    [switch]$Online,

    [Parameter(Mandatory = $false)]
    [ValidateRange(1, 50)]
    [int]$MaxItems = 20
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

try {
    $session = New-Object -ComObject 'Microsoft.Update.Session'
    $searcher = $session.CreateUpdateSearcher()
    $searcher.Online = [bool]$Online
    $searchResult = $searcher.Search("IsInstalled=0 and Type='Software' and IsHidden=0")

    $items = New-Object System.Collections.Generic.List[object]
    $total = [int]$searchResult.Updates.Count
    $limit = [math]::Min($total, $MaxItems)
    for ($i = 0; $i -lt $limit; $i++) {
        $u = $searchResult.Updates.Item($i)
        $items.Add([ordered]@{
                title      = [string]$u.Title
                severity   = [string]$u.MsrcSeverity
                downloaded = [bool]$u.IsDownloaded
                reboot_req = [bool]$u.RebootRequired
            })
    }

    [ordered]@{
        timestamp     = (Get-Date).ToUniversalTime().ToString('o')
        hostname      = $env:COMPUTERNAME
        online_query  = [bool]$Online
        pending_count = $total
        updates       = $items.ToArray()
    } | ConvertTo-Json -Depth 5 -Compress

    if ($total -gt 0) {
        exit 1
    }
    exit 0
}
catch {
    Write-Error "Pending Windows updates query failed: $($_.Exception.Message)"
    exit 1
}
