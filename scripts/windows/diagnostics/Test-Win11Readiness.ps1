<#
.SYNOPSIS
    Evaluates core Windows 11 hardware readiness checks (architecture, RAM, disk, UEFI, Secure Boot, TPM 2.0).
.DESCRIPTION
    Read-only local check without downloading external tools. Note: Microsoft's official
    CPU generation allowlist should still be cross-checked before scheduling upgrades.
#>
[CmdletBinding()]
param()

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

try {
    $os = Get-CimInstance -ClassName Win32_OperatingSystem
    $cs = Get-CimInstance -ClassName Win32_ComputerSystem
    $cpus = @(Get-CimInstance -ClassName Win32_Processor)
    $cpu = $cpus | Select-Object -First 1
    $sysDisk = Get-CimInstance -ClassName Win32_LogicalDisk -Filter "DeviceID='$($env:SystemDrive)'"

    $is64Bit = [Environment]::Is64BitOperatingSystem
    $ramGb = [math]::Round($cs.TotalPhysicalMemory / 1GB, 2)
    $ramOk = ($cs.TotalPhysicalMemory -ge 3.5GB)
    $diskSizeGb = [math]::Round($sysDisk.Size / 1GB, 2)
    $diskOk = ($sysDisk.Size -ge 52GB)
    $cpuCores = 0
    $cpuLogical = 0
    foreach ($proc in $cpus) {
        if ($null -ne $proc.NumberOfCores) { $cpuCores += [int]$proc.NumberOfCores }
        if ($null -ne $proc.NumberOfLogicalProcessors) { $cpuLogical += [int]$proc.NumberOfLogicalProcessors }
    }
    $cpuCoresOk = ($cpuCores -ge 2)

    $firmwareType = 'Unknown'
    $secureBoot = $null
    try {
        $sb = Confirm-SecureBootUEFI -ErrorAction Stop
        $firmwareType = 'UEFI'
        $secureBoot = [bool]$sb
    }
    catch [System.PlatformNotSupportedException] {
        $firmwareType = 'LegacyBIOS'
    }
    catch {
        if ($_.Exception.Message -match 'not supported|Cmdlet not supported') {
            $firmwareType = 'LegacyBIOS'
        }
        else {
            $firmwareType = 'UnknownOrAccessDenied'
        }
    }

    $tpmVersion = $null
    $tpmOk = $false
    try {
        $tpm = Get-Tpm -ErrorAction Stop
        if ($tpm.TpmPresent -and $tpm.TpmEnabled) {
            $tpmInfo = Get-CimInstance -Namespace 'root\CIMV2\Security\MicrosoftTpm' -ClassName 'Win32_Tpm' -ErrorAction SilentlyContinue
            if ($null -ne $tpmInfo) {
                $tpmVersion = [string]$tpmInfo.SpecVersion
                $tpmOk = ($tpmVersion -match '^2\.')
            }
        }
    }
    catch {
        $tpmVersion = 'UnavailableOrAccessDenied'
    }

    $alreadyWin11 = ([int]$os.BuildNumber -ge 22000)
    $secureBootOk = ($secureBoot -eq $true)
    $checksPassed = $is64Bit -and $ramOk -and $diskOk -and $cpuCoresOk -and ($firmwareType -eq 'UEFI') -and $secureBootOk -and $tpmOk

    $report = [ordered]@{
        timestamp        = (Get-Date).ToUniversalTime().ToString('o')
        hostname         = $env:COMPUTERNAME
        os_caption       = $os.Caption
        os_build         = [int]$os.BuildNumber
        already_win11    = $alreadyWin11
        arch_64bit       = $is64Bit
        cpu_name         = if ($null -ne $cpu) { $cpu.Name.Trim() } else { $null }
        cpu_cores        = $cpuCores
        cpu_logical      = $cpuLogical
        ram_gb           = $ramGb
        system_disk_gb   = $diskSizeGb
        firmware_type    = $firmwareType
        secure_boot      = $secureBoot
        tpm_spec_version = $tpmVersion
        checks_passed    = $checksPassed
        note             = 'Verify CPU model against Microsoft Windows 11 supported processor list.'
    }

    $report | ConvertTo-Json -Depth 5 -Compress
    if ($checksPassed) {
        exit 0
    }
    exit 1
}
catch {
    Write-Error "Windows 11 readiness check failed: $($_.Exception.Message)"
    exit 1
}
