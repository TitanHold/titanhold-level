<#
.SYNOPSIS
    Audits common Windows persistence locations (HKLM and loaded HKEY_USERS Run/RunOnce keys, non-Microsoft scheduled tasks).
.PARAMETER MaxTasks
    Maximum scheduled task entries returned (1..100, default: 30).
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $false)]
    [ValidateRange(1, 100)]
    [int]$MaxTasks = 30
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

try {
    $runKeys = New-Object System.Collections.Generic.List[string]
    foreach ($k in @(
            'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run',
            'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce',
            'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run',
            'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\RunOnce'
        )) {
        $runKeys.Add($k)
    }

    $userSids = @(Get-ChildItem -LiteralPath 'Registry::HKEY_USERS' -ErrorAction SilentlyContinue |
        Where-Object {
            $_.PSChildName -ne '.DEFAULT' -and
            $_.PSChildName -notlike '*_Classes'
        } |
        Select-Object -ExpandProperty PSChildName)
    foreach ($sid in $userSids) {
        foreach ($subKey in @(
                "Registry::HKEY_USERS\$sid\SOFTWARE\Microsoft\Windows\CurrentVersion\Run",
                "Registry::HKEY_USERS\$sid\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce",
                "Registry::HKEY_USERS\$sid\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run",
                "Registry::HKEY_USERS\$sid\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\RunOnce"
            )) {
            $runKeys.Add($subKey)
        }
    }

    $runEntries = New-Object System.Collections.Generic.List[object]
    foreach ($rk in $runKeys) {
        if (-not (Test-Path -LiteralPath $rk)) {
            continue
        }
        $props = Get-ItemProperty -LiteralPath $rk -ErrorAction SilentlyContinue
        if ($null -eq $props) {
            continue
        }
        foreach ($p in $props.PSObject.Properties) {
            if ($p.Name -in @('PSPath', 'PSParentPath', 'PSChildName', 'PSDrive', 'PSProvider')) {
                continue
            }
            $runEntries.Add([ordered]@{
                    key   = $rk
                    name  = $p.Name
                    value = [string]$p.Value
                })
        }
    }

    $tasks = @(Get-ScheduledTask -ErrorAction SilentlyContinue |
        Where-Object { $_.TaskPath -notlike '\Microsoft\*' -and $_.State -ne 'Disabled' })

    $taskRows = New-Object System.Collections.Generic.List[object]
    foreach ($t in ($tasks | Select-Object -First $MaxTasks)) {
        $exec = ''
        if ($null -ne $t.Actions -and @($t.Actions).Count -gt 0) {
            $firstAction = @($t.Actions)[0]
            $execProp = $firstAction.PSObject.Properties['Execute']
            if ($null -ne $execProp) { $exec = [string]$execProp.Value }
        }
        $taskRows.Add([ordered]@{
                path    = $t.TaskPath
                name    = $t.TaskName
                state   = [string]$t.State
                execute = $exec
            })
    }

    [ordered]@{
        timestamp           = (Get-Date).ToUniversalTime().ToString('o')
        hostname            = $env:COMPUTERNAME
        run_entry_count     = $runEntries.Count
        run_entries         = $runEntries.ToArray()
        custom_task_count   = $tasks.Count
        custom_tasks_sample = $taskRows.ToArray()
    } | ConvertTo-Json -Depth 5 -Compress
    exit 0
}
catch {
    Write-Error "Persistence audit failed: $($_.Exception.Message)"
    exit 1
}
