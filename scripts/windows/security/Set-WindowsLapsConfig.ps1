<#
.SYNOPSIS
    Audits or configures native Windows LAPS policies (Entra ID backup) via registry.
.DESCRIPTION
    Clean-room implementation for built-in Windows LAPS (Windows 10 20H2+/11/Server 2019+).
    Prerequisite: Enable "Microsoft Entra Local Administrator Password Solution (LAPS)"
    in Microsoft Entra admin center (Devices -> Device settings) for cloud escrow to succeed.
.PARAMETER PasswordLength
    Generated LAPS password length (8..64, default: 20).
.PARAMETER PasswordAgeDays
    Rotation interval in days (1..365, default: 30).
.PARAMETER BackupDirectory
    1 = Microsoft Entra ID (Azure AD), 2 = Active Directory.
.PARAMETER AdministratorAccountName
    Optional custom local administrator account name (defaults to built-in Administrator if omitted).
.PARAMETER PostAuthenticationActions
    Action taken after LAPS password authentication delay: 0=None, 1=Reset password (default), 3=Reset and logoff, 5=Reset and reboot, 11=Reset, logoff, and reboot.
.PARAMETER Force
    Allow applying BackupDirectory=1 even when the host is not Microsoft Entra ID joined.
.PARAMETER DryRun
    Report current LAPS policy settings and Entra join state without writing changes.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $false)]
    [ValidateRange(8, 64)]
    [int]$PasswordLength = 20,

    [Parameter(Mandatory = $false)]
    [ValidateRange(1, 365)]
    [int]$PasswordAgeDays = 30,

    [Parameter(Mandatory = $false)]
    [ValidateSet(1, 2)]
    [int]$BackupDirectory = 1,

    [Parameter(Mandatory = $false)]
    [string]$AdministratorAccountName = '',

    [Parameter(Mandatory = $false)]
    [ValidateSet(0, 1, 3, 5, 11)]
    [int]$PostAuthenticationActions = 1,

    [Parameter(Mandatory = $false)]
    [switch]$Force,

    [Parameter(Mandatory = $false)]
    [switch]$DryRun
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

function Get-PolicyValue {
    param([string]$Path, [string]$Name)
    if (-not (Test-Path -LiteralPath $Path)) {
        return $null
    }
    $item = Get-ItemProperty -LiteralPath $Path -Name $Name -ErrorAction SilentlyContinue
    if ($null -eq $item) {
        return $null
    }
    return $item.$Name
}

try {
    $policyPath = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\LAPS'
    $cleanAdmin = $AdministratorAccountName.Trim()
    if ($cleanAdmin -ne '' -and $cleanAdmin -notmatch '^[A-Za-z0-9_.\-]{1,64}$') {
        Write-Error "Invalid AdministratorAccountName format: '$cleanAdmin'."
        exit 1
    }

    $entraJoined = $null
    $prevEap = $ErrorActionPreference
    try {
        $ErrorActionPreference = 'Continue'
        Set-Variable -Name 'LASTEXITCODE' -Scope Global -Value -1
        $sysRoot = if ($env:SystemRoot) { $env:SystemRoot } else { $env:WINDIR }
        $dsregExe = Join-Path -Path $sysRoot -ChildPath 'System32\dsregcmd.exe'
        $dsreg = ((& $dsregExe /status 2>&1 | ForEach-Object { "$_" }) -join "`n")
        if ($LASTEXITCODE -eq 0) {
            $entraJoined = ($dsreg -match 'AzureAdJoined\s*:\s*YES')
        }
        else {
            $entraJoined = $null
        }
    }
    catch {
        $entraJoined = $null
    }
    finally {
        $ErrorActionPreference = $prevEap
    }

    $current = [ordered]@{
        backup_directory       = Get-PolicyValue -Path $policyPath -Name 'BackupDirectory'
        password_length        = Get-PolicyValue -Path $policyPath -Name 'PasswordLength'
        password_age_days      = Get-PolicyValue -Path $policyPath -Name 'PasswordAgeDays'
        password_complexity    = Get-PolicyValue -Path $policyPath -Name 'PasswordComplexity'
        admin_account_name     = Get-PolicyValue -Path $policyPath -Name 'AdministratorAccountName'
        post_auth_actions      = Get-PolicyValue -Path $policyPath -Name 'PostAuthenticationActions'
    }

    if ($DryRun) {
        [ordered]@{
            timestamp    = (Get-Date).ToUniversalTime().ToString('o')
            hostname     = $env:COMPUTERNAME
            entra_joined = $entraJoined
            laps_cmdlet  = ($null -ne (Get-Command -Name 'Invoke-LapsPolicyProcessing' -ErrorAction SilentlyContinue))
            current      = $current
            desired      = [ordered]@{
                backup_directory   = $BackupDirectory
                password_length    = $PasswordLength
                password_age_days  = $PasswordAgeDays
                admin_account_name = if ($cleanAdmin) { $cleanAdmin } else { '(default built-in)' }
                post_auth_actions  = $PostAuthenticationActions
            }
            dry_run      = $true
        } | ConvertTo-Json -Depth 5 -Compress
        exit 0
    }

    if ($BackupDirectory -eq 1 -and $entraJoined -ne $true -and -not $Force) {
        Write-Error "Host is not Microsoft Entra ID joined (AzureAdJoined != YES). Pass -Force to apply BackupDirectory=1 anyway, or use -BackupDirectory 2 for Active Directory."
        exit 1
    }

    if (-not (Test-Path -LiteralPath $policyPath)) {
        $null = New-Item -Path $policyPath -Force
    }

    $null = New-ItemProperty -Path $policyPath -Name 'BackupDirectory' -PropertyType DWord -Value $BackupDirectory -Force
    $null = New-ItemProperty -Path $policyPath -Name 'PasswordLength' -PropertyType DWord -Value $PasswordLength -Force
    $null = New-ItemProperty -Path $policyPath -Name 'PasswordAgeDays' -PropertyType DWord -Value $PasswordAgeDays -Force
    $null = New-ItemProperty -Path $policyPath -Name 'PasswordComplexity' -PropertyType DWord -Value 4 -Force
    $null = New-ItemProperty -Path $policyPath -Name 'ADPasswordEncryptionEnabled' -PropertyType DWord -Value 1 -Force
    $null = New-ItemProperty -Path $policyPath -Name 'PostAuthenticationResetDelay' -PropertyType DWord -Value 8 -Force
    $null = New-ItemProperty -Path $policyPath -Name 'PostAuthenticationActions' -PropertyType DWord -Value $PostAuthenticationActions -Force
    if ($cleanAdmin -ne '') {
        $null = New-ItemProperty -Path $policyPath -Name 'AdministratorAccountName' -PropertyType String -Value $cleanAdmin -Force
    }
    else {
        $existingAdminVal = Get-PolicyValue -Path $policyPath -Name 'AdministratorAccountName'
        if ($null -ne $existingAdminVal) {
            Remove-ItemProperty -LiteralPath $policyPath -Name 'AdministratorAccountName' -ErrorAction Stop
        }
    }

    $policyProcessed = $false
    if (Get-Command -Name 'Invoke-LapsPolicyProcessing' -ErrorAction SilentlyContinue) {
        Invoke-LapsPolicyProcessing -ErrorAction Stop
        $policyProcessed = $true
    }

    [ordered]@{
        timestamp         = (Get-Date).ToUniversalTime().ToString('o')
        hostname          = $env:COMPUTERNAME
        entra_joined      = $entraJoined
        post_auth_actions = $PostAuthenticationActions
        policy_processed  = $policyProcessed
        status            = 'configured'
        note              = 'Verify Microsoft Entra LAPS tenant toggle is enabled if BackupDirectory=1.'
    } | ConvertTo-Json -Depth 4 -Compress
    exit 0
}
catch {
    Write-Error "Windows LAPS configuration failed: $($_.Exception.Message)"
    exit 1
}
