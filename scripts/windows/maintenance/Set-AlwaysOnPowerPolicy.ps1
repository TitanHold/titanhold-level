<#
.SYNOPSIS
    Enforces or drift-checks an always-on Windows power policy to prevent sleep/hibernation.
.DESCRIPTION
    Hardened successor to Set-DisableSleepOnAC.ps1 (Windows PowerShell 5.1 and 7+).
    Configures verified powercfg GUIDs on the active power scheme:
      - Sleep after (STANDBYIDLE) = 0
      - Hibernate after (HIBERNATEIDLE) = 0
      - Allow hybrid sleep (HYBRIDSLEEP) = 0
      - System unattended sleep timeout (UNATTENDSLEEP) = 0
      - Turn off hard disk after (DISKIDLE) = 0
      - USB selective suspend = 0
    Optional switches cover battery (DC), lid/sleep/power buttons, hibernation/Fast Startup,
    and NIC power-saving. Use -CheckOnly for Level.io drift monitoring (exits 1 on drift) or
    -DryRun to preview changes without modifying the endpoint.
    Note: BIOS/UEFI "Restore on AC Power Loss" and Windows Update reboot windows cannot be
    fully overridden by powercfg alone.
.PARAMETER IncludeBattery
    Apply powercfg timeout/override settings to DC (battery) as well as AC.
.PARAMETER DisableLidSleep
    Set lid-close action (LIDACTION) to Do nothing (0).
.PARAMETER DisableSleepButton
    Set sleep button action (SBUTTONACTION) to Do nothing (0).
.PARAMETER DisablePowerButton
    Set physical power button action (PBUTTONACTION) to Do nothing (0).
.PARAMETER DisableHibernate
    Run `powercfg /hibernate off` and set HiberbootEnabled = 0 (disables Fast Startup).
.PARAMETER DisableNicPowerSave
    Disable AllowComputerToTurnOffDevice on physical network adapters where supported.
.PARAMETER CheckOnly
    Read-only drift detection mode. Exits 0 if fully compliant, 1 if any setting drifted.
.PARAMETER DryRun
    Read-only preview mode reporting planned changes. Exits 0.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $false)]
    [switch]$IncludeBattery,

    [Parameter(Mandatory = $false)]
    [switch]$DisableLidSleep,

    [Parameter(Mandatory = $false)]
    [switch]$DisableSleepButton,

    [Parameter(Mandatory = $false)]
    [switch]$DisablePowerButton,

    [Parameter(Mandatory = $false)]
    [switch]$DisableHibernate,

    [Parameter(Mandatory = $false)]
    [switch]$DisableNicPowerSave,

    [Parameter(Mandatory = $false)]
    [switch]$CheckOnly,

    [Parameter(Mandatory = $false)]
    [switch]$DryRun
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$script:SystemRootPath = if ($env:SystemRoot) { $env:SystemRoot } else { $env:WINDIR }
$script:PowerCfgExe = Join-Path -Path $script:SystemRootPath -ChildPath 'System32\powercfg.exe'

function Get-PowerSettingIndex {
    param(
        [Parameter(Mandatory = $true)][string]$SubgroupGuid,
        [Parameter(Mandatory = $true)][string]$SettingGuid
    )

    $prevEap = $ErrorActionPreference
    try {
        $ErrorActionPreference = 'Continue'
        Set-Variable -Name 'LASTEXITCODE' -Scope Global -Value -1
        $lines = @(& $script:PowerCfgExe /qh SCHEME_CURRENT $SubgroupGuid $SettingGuid 2>&1 | ForEach-Object { "$_" })
        $exitCode = $LASTEXITCODE
    }
    finally {
        $ErrorActionPreference = $prevEap
    }

    if ($exitCode -ne 0) {
        return [ordered]@{ available = $false; ac = $null; dc = $null }
    }

    $vals = New-Object System.Collections.Generic.List[int64]
    foreach ($line in $lines) {
        if ($line -match ':\s*0x([0-9a-fA-F]{1,8})\s*$') {
            $vals.Add([Convert]::ToInt64($Matches[1], 16))
        }
    }

    $ac = $null
    $dc = $null
    if ($vals.Count -ge 2) {
        $ac = $vals[$vals.Count - 2]
        $dc = $vals[$vals.Count - 1]
    }

    return [ordered]@{
        available = ($null -ne $ac -or $null -ne $dc)
        ac        = $ac
        dc        = $dc
    }
}

function Set-PowerSettingIndex {
    [CmdletBinding(SupportsShouldProcess = $true)]
    param(
        [Parameter(Mandatory = $true)][string]$SubgroupGuid,
        [Parameter(Mandatory = $true)][string]$SettingGuid,
        [Parameter(Mandatory = $true)][int]$Value,
        [Parameter(Mandatory = $true)][bool]$SetDc
    )

    if (-not $PSCmdlet.ShouldProcess("$SubgroupGuid/$SettingGuid", "Set powercfg index to $Value")) {
        return $false
    }

    $prevEap = $ErrorActionPreference
    try {
        $ErrorActionPreference = 'Continue'
        Set-Variable -Name 'LASTEXITCODE' -Scope Global -Value -1
        $null = & $script:PowerCfgExe /setacvalueindex SCHEME_CURRENT $SubgroupGuid $SettingGuid $Value 2>&1
        $acExit = $LASTEXITCODE
        $dcExit = 0
        if ($SetDc) {
            Set-Variable -Name 'LASTEXITCODE' -Scope Global -Value -1
            $null = & $script:PowerCfgExe /setdcvalueindex SCHEME_CURRENT $SubgroupGuid $SettingGuid $Value 2>&1
            $dcExit = $LASTEXITCODE
        }
    }
    finally {
        $ErrorActionPreference = $prevEap
    }

    return ($acExit -eq 0 -and $dcExit -eq 0)
}

function Get-PowerRegistryDword {
    param(
        [Parameter(Mandatory = $true)][string]$Path,
        [Parameter(Mandatory = $true)][string]$Name
    )

    if (-not (Test-Path -LiteralPath $Path)) {
        return $null
    }
    $item = Get-ItemProperty -LiteralPath $Path -Name $Name -ErrorAction SilentlyContinue
    if ($null -ne $item -and $null -ne $item.PSObject.Properties[$Name]) {
        return [int]$item.$Name
    }
    return $null
}

function Get-AvailableSleepStateLine {
    $prevEap = $ErrorActionPreference
    try {
        $ErrorActionPreference = 'Continue'
        Set-Variable -Name 'LASTEXITCODE' -Scope Global -Value -1
        $lines = @(& $script:PowerCfgExe /a 2>&1 | ForEach-Object { "$_" })
        $exitCode = $LASTEXITCODE
    }
    finally {
        $ErrorActionPreference = $prevEap
    }

    if ($exitCode -ne 0) {
        return @()
    }

    # In every Windows locale, the first non-indented line ending in ':' (or fullwidth '\uFF1A')
    # introduces the available sleep states as indented lines before the next blank line/header.
    $availableLines = New-Object System.Collections.Generic.List[string]
    $inAvailableSection = $false
    foreach ($line in $lines) {
        $trimmedRight = $line.TrimEnd()
        if ([string]::IsNullOrEmpty($trimmedRight)) {
            if ($inAvailableSection -and $availableLines.Count -gt 0) {
                break
            }
            continue
        }
        $isHeader = ($line -notmatch '^\s') -and ($trimmedRight -match '[:\uFF1A]$')
        if ($isHeader) {
            if ($inAvailableSection) {
                break
            }
            $inAvailableSection = $true
            continue
        }
        if ($inAvailableSection -and ($line -match '^\s')) {
            $availableLines.Add($line.Trim())
        }
    }

    return $availableLines.ToArray()
}

function Test-ModernStandbyState {
    $powerCtrlKey = 'HKLM:\SYSTEM\CurrentControlSet\Control\Power'
    $platformAoAcOverride = Get-PowerRegistryDword -Path $powerCtrlKey -Name 'PlatformAoAcOverride'
    if ($platformAoAcOverride -eq 0) {
        return $false
    }

    $availableLines = @(Get-AvailableSleepStateLine)
    foreach ($stateLine in $availableLines) {
        if ($stateLine -match '\(S0\b|\bS0\b') {
            return $true
        }
    }

    $csEnabled = Get-PowerRegistryDword -Path $powerCtrlKey -Name 'CsEnabled'
    if ($platformAoAcOverride -eq 1 -or ($null -eq $platformAoAcOverride -and $csEnabled -eq 1)) {
        return $true
    }
    return $false
}

function Get-HibernateRegistryState {
    $powerKey = 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\Power'
    $hiberPowerKey = 'HKLM:\SYSTEM\CurrentControlSet\Control\Power'
    $hiberBoot = Get-PowerRegistryDword -Path $powerKey -Name 'HiberbootEnabled'
    $hiberRegEnabled = Get-PowerRegistryDword -Path $hiberPowerKey -Name 'HibernateEnabled'
    $hiberRegDefault = Get-PowerRegistryDword -Path $hiberPowerKey -Name 'HibernateEnabledDefault'

    $hiberFilePresent = Test-Path -LiteralPath (Join-Path -Path $env:SystemDrive -ChildPath 'hiberfil.sys') -PathType Leaf
    $availableLines = @(Get-AvailableSleepStateLine)
    $s4Listed = $false
    foreach ($stateLine in $availableLines) {
        if ($stateLine -match '\(S4\b|\bS4\b') {
            $s4Listed = $true
            break
        }
    }

    $hiberAvailable = $false
    if ($hiberRegEnabled -eq 1) {
        $hiberAvailable = $true
    }
    elseif ($hiberRegEnabled -eq 0) {
        $hiberAvailable = $false
    }
    elseif ($s4Listed -or ($hiberRegDefault -eq 1 -and $hiberFilePresent)) {
        $hiberAvailable = $true
    }

    return [ordered]@{
        hiberboot_enabled     = $hiberBoot
        hibernate_reg_enabled = $hiberRegEnabled
        hibernate_reg_default = $hiberRegDefault
        hibernate_available   = $hiberAvailable
        hiberfil_present      = $hiberFilePresent
    }
}

try {
    # Verified on Windows 11 Pro (powercfg /aliases and /qh)
    $SUB_SLEEP   = '238c9fa8-0aad-41ed-83f4-97be242c8f20'
    $SUB_BUTTONS = '4f971e89-eebd-4455-a8de-9e59040e7347'
    $SUB_DISK    = '0012ee47-9041-4b5d-9b77-535fba8b1442'
    $SUB_USB     = '2a737441-1930-4402-8d77-b2bebba308a3'

    $targets = New-Object System.Collections.Generic.List[object]
    $targets.Add([ordered]@{ name = 'standby_idle'; subgroup = $SUB_SLEEP; setting = '29f6c1db-86da-48c5-9fdb-f2b67b1f44da'; desired = 0 })
    $targets.Add([ordered]@{ name = 'hibernate_idle'; subgroup = $SUB_SLEEP; setting = '9d7815a6-7ee4-497e-8888-515a05f02364'; desired = 0 })
    $targets.Add([ordered]@{ name = 'hybrid_sleep'; subgroup = $SUB_SLEEP; setting = '94ac6d29-73ce-41a6-809f-6363ba21b47e'; desired = 0 })
    $targets.Add([ordered]@{ name = 'unattended_sleep'; subgroup = $SUB_SLEEP; setting = '7bc4a2f9-d8fc-4469-b07b-33eb785aaca0'; desired = 0 })
    $targets.Add([ordered]@{ name = 'disk_idle'; subgroup = $SUB_DISK; setting = '6738e2c4-e8a5-4a42-b16a-e040e769756e'; desired = 0 })
    $targets.Add([ordered]@{ name = 'usb_selective_suspend'; subgroup = $SUB_USB; setting = '48e6b7a6-50f5-4782-a5d4-53bb8f07e226'; desired = 0 })

    if ($DisableLidSleep) {
        $targets.Add([ordered]@{ name = 'lid_close_action'; subgroup = $SUB_BUTTONS; setting = '5ca83367-6e45-459f-a27b-476b1d01c936'; desired = 0 })
    }
    if ($DisableSleepButton) {
        $targets.Add([ordered]@{ name = 'sleep_button_action'; subgroup = $SUB_BUTTONS; setting = '96996bc0-ad50-47ec-923b-6f41874dd9eb'; desired = 0 })
    }
    if ($DisablePowerButton) {
        $targets.Add([ordered]@{ name = 'power_button_action'; subgroup = $SUB_BUTTONS; setting = '7648efa3-dd9c-4e3e-b566-50f929386280'; desired = 0 })
    }

    $prevEap = $ErrorActionPreference
    try {
        $ErrorActionPreference = 'Continue'
        Set-Variable -Name 'LASTEXITCODE' -Scope Global -Value -1
        $activeScheme = ((@(& $script:PowerCfgExe /getactivescheme 2>&1 | ForEach-Object { "$_" }) -join ' ').Trim())
    }
    finally {
        $ErrorActionPreference = $prevEap
    }

    $readOnly = ($CheckOnly -or $DryRun)
    $driftItems = New-Object System.Collections.Generic.List[string]
    $settingReports = New-Object System.Collections.Generic.List[object]
    $applyFailures = New-Object System.Collections.Generic.List[string]

    $sleepAvailableCount = 0
    foreach ($t in $targets) {
        $state = Get-PowerSettingIndex -SubgroupGuid $t.subgroup -SettingGuid $t.setting
        if ($t.subgroup -eq $SUB_SLEEP -and $state.available) {
            $sleepAvailableCount++
        }
        $acDrift = ($state.available -and $null -ne $state.ac -and $state.ac -ne $t.desired)
        $dcDrift = ($IncludeBattery -and $state.available -and $null -ne $state.dc -and $state.dc -ne $t.desired)
        $changed = $false

        if (($acDrift -or $dcDrift) -and -not $readOnly) {
            if (Set-PowerSettingIndex -SubgroupGuid $t.subgroup -SettingGuid $t.setting -Value $t.desired -SetDc ([bool]$IncludeBattery)) {
                $changed = $true
            }
            else {
                $applyFailures.Add($t.name)
            }
        }
        elseif ($acDrift -or $dcDrift) {
            if ($acDrift) { $driftItems.Add("$($t.name):ac=$($state.ac)") }
            if ($dcDrift) { $driftItems.Add("$($t.name):dc=$($state.dc)") }
        }

        $settingReports.Add([ordered]@{
                name      = $t.name
                available = $state.available
                ac_before = $state.ac
                dc_before = $state.dc
                desired   = $t.desired
                changed   = $changed
            })
    }

    if ($sleepAvailableCount -eq 0) {
        $applyFailures.Add('powercfg_parse_failed')
    }

    if (-not $readOnly) {
        $prevEap = $ErrorActionPreference
        try {
            $ErrorActionPreference = 'Continue'
            Set-Variable -Name 'LASTEXITCODE' -Scope Global -Value -1
            $null = & $script:PowerCfgExe /setactive SCHEME_CURRENT 2>&1
            if ($LASTEXITCODE -ne 0) {
                $applyFailures.Add('powercfg_setactive')
            }
        }
        finally {
            $ErrorActionPreference = $prevEap
        }
    }

    # Optional: disable hibernate & Fast Startup
    $hibernateReport = Get-HibernateRegistryState
    if ($DisableHibernate) {
        $hibernateActive = ($hibernateReport.hiberfil_present -or ($hibernateReport.hibernate_reg_enabled -eq 1) -or $hibernateReport.hibernate_available)
        $hiberBootDrift = ($null -eq $hibernateReport.hiberboot_enabled -or $hibernateReport.hiberboot_enabled -ne 0)
        $hiberDrift = ($hibernateActive -or $hiberBootDrift)
        if ($hiberDrift) {
            if ($readOnly) {
                if ($hibernateActive) { $driftItems.Add('hibernate_enabled') }
                if ($hiberBootDrift) { $driftItems.Add("hiberboot_enabled=$($hibernateReport.hiberboot_enabled)") }
            }
            else {
                $prevEap = $ErrorActionPreference
                try {
                    $ErrorActionPreference = 'Continue'
                    Set-Variable -Name 'LASTEXITCODE' -Scope Global -Value -1
                    $null = & $script:PowerCfgExe /hibernate off 2>&1
                    if ($LASTEXITCODE -ne 0) {
                        $applyFailures.Add('powercfg_hibernate_off')
                    }
                }
                finally {
                    $ErrorActionPreference = $prevEap
                }
                $powerKey = 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\Power'
                if (Test-Path -LiteralPath $powerKey) {
                    $null = New-ItemProperty -Path $powerKey -Name 'HiberbootEnabled' -PropertyType DWord -Value 0 -Force
                }
                $hibernateReport = Get-HibernateRegistryState
            }
        }
    }

    # Optional: disable NIC power saving on physical adapters
    $nicReports = New-Object System.Collections.Generic.List[object]
    if ($DisableNicPowerSave) {
        $adapters = @(Get-NetAdapter -Physical -ErrorAction SilentlyContinue)
        foreach ($nic in $adapters) {
            $pm = $null
            try {
                $pm = Get-NetAdapterPowerManagement -Name $nic.Name -ErrorAction Stop
            }
            catch {
                $nicReports.Add([ordered]@{ name = $nic.Name; status = 'unsupported_or_denied' })
                continue
            }

            $allowOffProp = $pm.PSObject.Properties['AllowComputerToTurnOffDevice']
            if ($null -eq $allowOffProp) {
                $nicReports.Add([ordered]@{ name = $nic.Name; status = 'property_unavailable' })
                continue
            }

            $currentVal = [string]$allowOffProp.Value
            if ($currentVal -eq 'Disabled' -or $currentVal -eq 'Unsupported') {
                $nicReports.Add([ordered]@{ name = $nic.Name; allow_turn_off = $currentVal; changed = $false })
                continue
            }

            if ($readOnly) {
                $driftItems.Add("nic_power_save:$($nic.Name)=$currentVal")
                $nicReports.Add([ordered]@{ name = $nic.Name; allow_turn_off = $currentVal; changed = $false })
            }
            else {
                try {
                    Set-NetAdapterPowerManagement -Name $nic.Name -AllowComputerToTurnOffDevice 'Disabled' -ErrorAction Stop
                    $postPm = Get-NetAdapterPowerManagement -Name $nic.Name -ErrorAction Stop
                    $postProp = $postPm.PSObject.Properties['AllowComputerToTurnOffDevice']
                    $postVal = if ($null -ne $postProp) { [string]$postProp.Value } else { 'Unavailable' }
                    if ($postVal -ne 'Disabled' -and $postVal -ne 'Unsupported') {
                        $driftItems.Add("nic_power_save:$($nic.Name)=$postVal")
                        $nicReports.Add([ordered]@{ name = $nic.Name; allow_turn_off = $postVal; changed = ($postVal -ne $currentVal) })
                    }
                    else {
                        $nicReports.Add([ordered]@{ name = $nic.Name; allow_turn_off = $postVal; changed = $true })
                    }
                }
                catch {
                    $applyFailures.Add("nic:$($nic.Name)")
                    $nicReports.Add([ordered]@{ name = $nic.Name; allow_turn_off = $currentVal; error = $_.Exception.Message })
                }
            }
        }
    }

    # Re-verify powercfg settings after mutations
    if (-not $readOnly) {
        foreach ($t in $targets) {
            $after = Get-PowerSettingIndex -SubgroupGuid $t.subgroup -SettingGuid $t.setting
            if ($after.available -and $null -ne $after.ac -and $after.ac -ne $t.desired) {
                $driftItems.Add("$($t.name):ac=$($after.ac)")
            }
            if ($IncludeBattery -and $after.available -and $null -ne $after.dc -and $after.dc -ne $t.desired) {
                $driftItems.Add("$($t.name):dc=$($after.dc)")
            }
        }
        if ($DisableHibernate) {
            $postHibernateActive = ($hibernateReport.hiberfil_present -or ($hibernateReport.hibernate_reg_enabled -eq 1) -or $hibernateReport.hibernate_available)
            $postHiberBootDrift = ($null -eq $hibernateReport.hiberboot_enabled -or $hibernateReport.hiberboot_enabled -ne 0)
            if ($postHibernateActive) { $driftItems.Add('hibernate_enabled') }
            if ($postHiberBootDrift) { $driftItems.Add("hiberboot_enabled=$($hibernateReport.hiberboot_enabled)") }
        }
    }

    $modernStandby = Test-ModernStandbyState
    $compliant = ($driftItems.Count -eq 0 -and $applyFailures.Count -eq 0)

    $mode = if ($DryRun) { 'dry_run' } elseif ($CheckOnly) { 'check_only' } else { 'enforce' }
    [ordered]@{
        timestamp               = (Get-Date).ToUniversalTime().ToString('o')
        hostname                = $env:COMPUTERNAME
        mode                    = $mode
        active_scheme           = $activeScheme
        modern_standby_detected = $modernStandby
        include_battery         = [bool]$IncludeBattery
        compliant               = $compliant
        drift_items             = $driftItems.ToArray()
        apply_failures          = $applyFailures.ToArray()
        settings                = $settingReports.ToArray()
        hibernate               = $hibernateReport
        nics                    = $nicReports.ToArray()
        note                    = 'Also configure BIOS/UEFI Restore on AC Power Loss and patch reboot windows separately.'
    } | ConvertTo-Json -Depth 6 -Compress

    if ($DryRun) {
        exit 0
    }
    if ($compliant) {
        exit 0
    }
    exit 1
}
catch {
    Write-Error "Always-on power policy failed: $($_.Exception.Message)"
    exit 1
}
