<#
.SYNOPSIS
    Detects installed or running remote access tools (RATs) across services, processes, and Uninstall keys.
.PARAMETER AllowedTools
    Optional comma-separated allowlist of approved tool names (e.g., Level,ScreenConnect).
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $false)]
    [string]$AllowedTools = 'Level'
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

try {
    $signatures = [ordered]@{
        'Level'         = '^Level(\s+Agent\s+Service)?$'
        'AnyDesk'       = 'AnyDesk'
        'TeamViewer'    = 'TeamViewer'
        'Splashtop'     = 'Splashtop'
        'RustDesk'      = 'RustDesk'
        'ScreenConnect' = 'ScreenConnect|ConnectWise Control'
        'LogMeIn'       = '\b(LogMeIn|GoToAssist|LogMeIn\s*Rescue)\b'
        'MeshAgent'     = 'MeshAgent|MeshCentral'
        'UltraViewer'   = 'UltraViewer'
        'RealVNC'       = 'RealVNC|vncserver'
        'TightVNC'      = 'TightVNC|tvnserver'
        'Atera'         = 'AteraAgent'
        'NinjaRMM'      = 'NinjaRMMAgent'
        'ZohoAssist'    = 'Zoho Assist|zohotray'
        'Supremo'       = 'Supremo'
        'Ammyy'         = 'Ammyy'
    }

    $allowed = New-Object System.Collections.Generic.HashSet[string] ([StringComparer]::OrdinalIgnoreCase)
    foreach ($entry in ($AllowedTools -split ',')) {
        $t = $entry.Trim()
        if ($t -ne '') { $null = $allowed.Add($t) }
    }

    $services = @(Get-Service -ErrorAction SilentlyContinue)
    $processes = @(Get-Process -ErrorAction SilentlyContinue)
    $uninstallPaths = New-Object System.Collections.Generic.List[string]
    $uninstallPaths.Add('HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*')
    $uninstallPaths.Add('HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*')

    $userSids = @(Get-ChildItem -LiteralPath 'Registry::HKEY_USERS' -ErrorAction SilentlyContinue |
        Where-Object {
            $_.PSChildName -ne '.DEFAULT' -and
            $_.PSChildName -notlike '*_Classes'
        } |
        Select-Object -ExpandProperty PSChildName)
    foreach ($sid in $userSids) {
        foreach ($subPath in @(
                "Registry::HKEY_USERS\$sid\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall",
                "Registry::HKEY_USERS\$sid\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall"
            )) {
            if (Test-Path -LiteralPath $subPath) {
                $uninstallPaths.Add("$subPath\*")
            }
        }
    }

    $apps = @(Get-ItemProperty -Path $uninstallPaths.ToArray() -ErrorAction SilentlyContinue |
        Where-Object { $null -ne $_.PSObject.Properties['DisplayName'] -and -not [string]::IsNullOrWhiteSpace($_.DisplayName) } |
        Select-Object -ExpandProperty DisplayName)

    $findings = New-Object System.Collections.Generic.List[object]
    $unapprovedCount = 0

    foreach ($tool in $signatures.Keys) {
        $pat = $signatures[$tool]
        $matchedSvc = @($services | Where-Object { $_.Name -match $pat -or $_.DisplayName -match $pat } | Select-Object -ExpandProperty Name)
        $matchedProc = @($processes | Where-Object { $_.ProcessName -match $pat } | Select-Object -ExpandProperty ProcessName -Unique)
        $matchedApp = @($apps | Where-Object { $_ -match $pat } | Select-Object -Unique)

        if ($matchedSvc.Count -gt 0 -or $matchedProc.Count -gt 0 -or $matchedApp.Count -gt 0) {
            $isApproved = $allowed.Contains($tool)
            if (-not $isApproved) { $unapprovedCount++ }
            $findings.Add([ordered]@{
                    tool      = $tool
                    approved  = $isApproved
                    services  = $matchedSvc
                    processes = $matchedProc
                    installed = $matchedApp
                })
        }
    }

    [ordered]@{
        timestamp        = (Get-Date).ToUniversalTime().ToString('o')
        hostname         = $env:COMPUTERNAME
        detected_count   = $findings.Count
        unapproved_count = $unapprovedCount
        compliant        = ($unapprovedCount -eq 0)
        findings         = $findings.ToArray()
    } | ConvertTo-Json -Depth 5 -Compress

    if ($unapprovedCount -gt 0) {
        exit 1
    }
    exit 0
}
catch {
    Write-Error "Remote access tool scan failed: $($_.Exception.Message)"
    exit 1
}
