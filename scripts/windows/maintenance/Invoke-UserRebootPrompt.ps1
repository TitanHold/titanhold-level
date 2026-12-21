<#
.SYNOPSIS
    Checks pending reboot / uptime threshold and sends a non-blocking prompt to logged-on users.
.PARAMETER MinUptimeDays
    Only prompt when uptime meets or exceeds this many days (unless a pending reboot flag exists).
.PARAMETER Message
    Plain-text user notification message (sanitized before passing to msg.exe).
.PARAMETER DryRun
    Evaluate pending reboot and uptime without calling msg.exe.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $false)]
    [ValidateRange(0, 365)]
    [int]$MinUptimeDays = 14,

    [Parameter(Mandatory = $false)]
    [string]$Message = 'IT Maintenance: Please save your work and restart your computer when convenient.',

    [Parameter(Mandatory = $false)]
    [switch]$DryRun
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

try {
    $os = Get-CimInstance -ClassName 'Win32_OperatingSystem' -ErrorAction Stop
    $uptimeDays = [math]::Round(((Get-Date).ToUniversalTime() - $os.LastBootUpTime.ToUniversalTime()).TotalDays, 2)

    $reasons = New-Object System.Collections.Generic.List[string]
    if (Test-Path -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending') {
        $reasons.Add('CBS')
    }
    if (Test-Path -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired') {
        $reasons.Add('WindowsUpdate')
    }
    $shouldPrompt = ($reasons.Count -gt 0) -or ($uptimeDays -ge $MinUptimeDays)

    $cleanMsg = (($Message -replace '[^A-Za-z0-9 .,:\-_!?()\[\]]', '').Trim()) -replace '^[\-/]+', ''
    $cleanMsg = $cleanMsg.Trim()
    if ([string]::IsNullOrWhiteSpace($cleanMsg)) {
        $cleanMsg = 'IT Maintenance: Please save your work and restart your computer.'
    }
    if ($cleanMsg.Length -gt 240) { $cleanMsg = $cleanMsg.Substring(0, 240) }

    $sent = $false
    $msgExit = $null
    if ($shouldPrompt -and -not $DryRun) {
        $msgExe = Join-Path -Path $env:WINDIR -ChildPath 'System32\msg.exe'
        if (Test-Path -LiteralPath $msgExe -PathType Leaf) {
            $prevEap = $ErrorActionPreference
            try {
                $ErrorActionPreference = 'Continue'
                Set-Variable -Name 'LASTEXITCODE' -Scope Global -Value -1
                $null = & $msgExe '*' /TIME:300 $cleanMsg 2>&1
                $msgExit = $LASTEXITCODE
                $sent = ($msgExit -eq 0)
            }
            finally {
                $ErrorActionPreference = $prevEap
            }
        }
    }

    [ordered]@{
        timestamp      = (Get-Date).ToUniversalTime().ToString('o')
        hostname       = $env:COMPUTERNAME
        uptime_days    = $uptimeDays
        reboot_reasons = $reasons.ToArray()
        should_prompt  = $shouldPrompt
        prompt_sent    = $sent
        msg_exit_code  = $msgExit
        dry_run        = [bool]$DryRun
    } | ConvertTo-Json -Depth 4 -Compress
    exit 0
}
catch {
    Write-Error "User reboot prompt failed: $($_.Exception.Message)"
    exit 1
}
