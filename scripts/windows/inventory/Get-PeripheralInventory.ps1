<#
.SYNOPSIS
    Collects read-only metadata inventory of USB devices, docks, monitors, printers, and scanners.
.DESCRIPTION
    Read-only inventory script compatible with Windows PowerShell 5.1 and PowerShell 7+.
    Emits compact snake_case JSON containing hardware metadata only (VID/PID, manufacturer,
    model, serial, driver/port metadata). Never reads print job names, document titles,
    captured images, or user files.
#>
[CmdletBinding()]
param()

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

function ConvertFrom-MonitorUint16Array {
    param(
        [object]$Values
    )
    if ($null -eq $Values) {
        return $null
    }
    $chars = New-Object System.Collections.Generic.List[char]
    foreach ($code in @($Values)) {
        if ([int]$code -eq 0) {
            break
        }
        $chars.Add([char][int]$code)
    }
    $result = (-join $chars.ToArray()).Trim()
    if ([string]::IsNullOrWhiteSpace($result)) {
        return $null
    }
    return $result
}

function Get-UsbVidPid {
    param(
        [string]$PnpDeviceId
    )
    if ([string]::IsNullOrWhiteSpace($PnpDeviceId)) {
        return $null
    }
    if ($PnpDeviceId -match 'VID_([0-9A-Fa-f]{4})&PID_([0-9A-Fa-f]{4})') {
        return ($Matches[1] + ':' + $Matches[2]).ToLowerInvariant()
    }
    return $null
}

try {
    $errors = New-Object System.Collections.Generic.List[string]

    # Monitors (root\wmi WmiMonitorID)
    $monitors = New-Object System.Collections.Generic.List[object]
    $monitorStatus = 'ok'
    try {
        $rawMonitors = @(Get-CimInstance -Namespace 'root\wmi' -ClassName 'WmiMonitorID' -ErrorAction Stop)
        foreach ($mon in $rawMonitors) {
            $monitors.Add([ordered]@{
                manufacturer = (ConvertFrom-MonitorUint16Array -Values $mon.ManufacturerName)
                model        = (ConvertFrom-MonitorUint16Array -Values $mon.UserFriendlyName)
                product_code = (ConvertFrom-MonitorUint16Array -Values $mon.ProductCodeID)
                serial       = (ConvertFrom-MonitorUint16Array -Values $mon.SerialNumberID)
                active       = [bool]$mon.Active
            })
        }
    }
    catch {
        $monitorStatus = 'unknown'
        $errors.Add("monitors: $($_.Exception.Message)")
    }

    # USB devices & docks/hubs (present devices only)
    $usbDevices = New-Object System.Collections.Generic.List[object]
    $docksAndHubs = New-Object System.Collections.Generic.List[object]
    $imagingDevices = New-Object System.Collections.Generic.List[object]
    $pnpStatus = 'ok'
    try {
        $pnpItems = @(Get-CimInstance -ClassName 'Win32_PnPEntity' -Filter 'Present = TRUE' -ErrorAction Stop)
        foreach ($item in $pnpItems) {
            $devId = [string]$item.PNPDeviceID
            $pnpClass = [string]$item.PNPClass
            $name = [string]$item.Name
            $vidPid = Get-UsbVidPid -PnpDeviceId $devId
            $entry = [ordered]@{
                name         = $name
                manufacturer = if ([string]::IsNullOrWhiteSpace([string]$item.Manufacturer)) { $null } else { [string]$item.Manufacturer }
                pnp_class    = if ([string]::IsNullOrWhiteSpace($pnpClass)) { $null } else { $pnpClass }
                status       = if ([string]::IsNullOrWhiteSpace([string]$item.Status)) { 'Unknown' } else { [string]$item.Status }
                vid_pid      = $vidPid
                pnp_prefix   = if ($devId.Length -gt 0) { ($devId -split '\\')[0] } else { $null }
            }

            if ($pnpClass -eq 'Image' -or $pnpClass -eq 'Camera') {
                $imagingDevices.Add($entry)
            }

            if ($devId -like 'USB\*' -or $devId -like 'USB4\*' -or $name -match '(?i)\b(dock|docking|thunderbolt|usb hub|usb4)\b') {
                if ($name -match '(?i)\b(dock|docking|thunderbolt|root hub|generic usb hub|generic superspeed usb hub|usb hub)\b') {
                    $docksAndHubs.Add($entry)
                }
                else {
                    $usbDevices.Add($entry)
                }
            }
        }
    }
    catch {
        $pnpStatus = 'unknown'
        $errors.Add("pnp: $($_.Exception.Message)")
    }

    # Printers (metadata only; never queries print jobs or document titles)
    $printers = New-Object System.Collections.Generic.List[object]
    $printerStatus = 'ok'
    try {
        $rawPrinters = @(Get-CimInstance -ClassName 'Win32_Printer' -ErrorAction Stop)
        foreach ($prn in $rawPrinters) {
            $printers.Add([ordered]@{
                name           = [string]$prn.Name
                driver_name    = if ([string]::IsNullOrWhiteSpace([string]$prn.DriverName)) { $null } else { [string]$prn.DriverName }
                port_name      = if ([string]::IsNullOrWhiteSpace([string]$prn.PortName)) { $null } else { [string]$prn.PortName }
                is_default     = [bool]$prn.Default
                is_network     = [bool]$prn.Network
                is_shared      = [bool]$prn.Shared
                work_offline   = [bool]$prn.WorkOffline
                printer_status = [int]$prn.PrinterStatus
            })
        }
    }
    catch {
        $printerStatus = 'unknown'
        $errors.Add("printers: $($_.Exception.Message)")
    }

    $result = [ordered]@{
        timestamp           = (Get-Date).ToUniversalTime().ToString('o')
        hostname            = $env:COMPUTERNAME
        data_classification = 'metadata_only'
        collection_status   = [ordered]@{
            monitors = $monitorStatus
            pnp      = $pnpStatus
            printers = $printerStatus
        }
        monitors            = $monitors.ToArray()
        docks_and_hubs      = $docksAndHubs.ToArray()
        usb_devices         = $usbDevices.ToArray()
        imaging_devices     = $imagingDevices.ToArray()
        printers            = $printers.ToArray()
        errors              = $errors.ToArray()
    }

    $result | ConvertTo-Json -Depth 6 -Compress
    exit 0
}
catch {
    Write-Error "Peripheral inventory collection failed: $($_.Exception.Message)"
    exit 1
}
