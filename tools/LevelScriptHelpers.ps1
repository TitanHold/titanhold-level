<#
.SYNOPSIS
    Clean-room reusable helper patterns for Level.io RMM scripts (PS 5.1 and 7+).
.DESCRIPTION
    Standalone reference functions meant to be dot-sourced during testing or pasted into
    self-contained Level.io endpoint scripts (avoid unpinned runtime remote downloads).
    Implements two operational patterns:
      1. Resolve-LevelTagGate: safe global allow/block/freeze + per-app override priority.
      2. Invoke-WithLevelScriptLock: atomic lockfile guard preventing overlapping script runs.
#>

Set-StrictMode -Version Latest

function Resolve-LevelTagGate {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $false)]
        [AllowEmptyCollection()]
        [string[]]$DeviceTag = @(),

        [Parameter(Mandatory = $false)]
        [string]$SoftwareKey = '',

        [Parameter(Mandatory = $false)]
        [ValidateSet('none', 'install', 'remove', 'pin')]
        [string]$FallbackPolicy = 'none',

        [Parameter(Mandatory = $false)]
        [string]$AllowTag = 'script-allow',

        [Parameter(Mandatory = $false)]
        [string]$BlockTag = 'script-block'
    )

    $tagSet = New-Object System.Collections.Generic.HashSet[string] ([StringComparer]::OrdinalIgnoreCase)
    foreach ($t in @($DeviceTag)) {
        if (-not [string]::IsNullOrWhiteSpace($t)) {
            $null = $tagSet.Add($t.Trim())
        }
    }

    $hasAllow = $tagSet.Contains($AllowTag)
    $hasBlock = $tagSet.Contains($BlockTag)

    if ($hasAllow -and $hasBlock) {
        return [pscustomobject]@{
            GlobalState          = 'freeze'
            Action               = 'audit'
            Reason               = 'Both allow and block tags present; running read-only.'
            TransientTagToRemove = $null
        }
    }
    if ($hasBlock) {
        return [pscustomobject]@{
            GlobalState          = 'block'
            Action               = 'skip'
            Reason               = 'Block tag present; skipping execution.'
            TransientTagToRemove = $null
        }
    }
    if (-not $hasAllow) {
        return [pscustomobject]@{
            GlobalState          = 'unverified'
            Action               = 'skip'
            Reason               = 'Allow tag missing; safe default is skip.'
            TransientTagToRemove = $null
        }
    }

    if ([string]::IsNullOrWhiteSpace($SoftwareKey)) {
        return [pscustomobject]@{
            GlobalState          = 'allow'
            Action               = 'run'
            Reason               = 'Device permitted by global allow tag.'
            TransientTagToRemove = $null
        }
    }

    $prefix = $SoftwareKey.Trim() + ':'
    if ($tagSet.Contains("${prefix}pin")) {
        return [pscustomobject]@{
            GlobalState          = 'allow'
            Action               = 'pin'
            Reason               = 'Per-software pin override takes highest priority.'
            TransientTagToRemove = $null
        }
    }
    if ($tagSet.Contains("${prefix}reinstall")) {
        return [pscustomobject]@{
            GlobalState          = 'allow'
            Action               = 'reinstall'
            Reason               = 'Per-software reinstall override.'
            TransientTagToRemove = "${prefix}reinstall"
        }
    }
    if ($tagSet.Contains("${prefix}remove")) {
        return [pscustomobject]@{
            GlobalState          = 'allow'
            Action               = 'remove'
            Reason               = 'Per-software remove override.'
            TransientTagToRemove = "${prefix}remove"
        }
    }
    if ($tagSet.Contains("${prefix}install")) {
        return [pscustomobject]@{
            GlobalState          = 'allow'
            Action               = 'install'
            Reason               = 'Per-software install override.'
            TransientTagToRemove = "${prefix}install"
        }
    }

    return [pscustomobject]@{
        GlobalState          = 'allow'
        Action               = $FallbackPolicy
        Reason               = 'No per-software override tag; using group/org policy fallback.'
        TransientTagToRemove = $null
    }
}

function Invoke-WithLevelScriptLock {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [ValidatePattern('^[A-Za-z0-9_.\-]{1,64}$')]
        [string]$LockName,

        [Parameter(Mandatory = $true)]
        [scriptblock]$ScriptBlock,

        [Parameter(Mandatory = $false)]
        [string]$LockDirectory = ([IO.Path]::Combine([string[]]@($env:WINDIR, 'System32', 'config', 'systemprofile', 'AppData', 'Local', 'LevelRmm', 'locks'))),

        [Parameter(Mandatory = $false)]
        [ValidateRange(1, 1440)]
        [int]$StaleAfterMinute = 30
    )

    $dirItem = Get-Item -LiteralPath $LockDirectory -Force -ErrorAction SilentlyContinue
    if ($null -ne $dirItem) {
        if (($dirItem.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) {
            throw "Lock directory '$LockDirectory' must not be a reparse point."
        }
        if (-not $dirItem.PSIsContainer) {
            throw "Lock path '$LockDirectory' exists and is not a directory."
        }
    }
    else {
        $null = New-Item -ItemType Directory -Path $LockDirectory -Force
    }

    $lockPath = Join-Path -Path $LockDirectory -ChildPath "$LockName.lock"
    $lockItem = Get-Item -LiteralPath $lockPath -Force -ErrorAction SilentlyContinue
    if ($null -ne $lockItem) {
        if (($lockItem.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) {
            throw "Lock file '$lockPath' must not be a reparse point."
        }
        if ($lockItem.PSIsContainer) {
            throw "Lock file path '$lockPath' exists and is a directory."
        }
    }

    $utf8NoBom = New-Object System.Text.UTF8Encoding ($false)
    $stream = $null

    try {
        try {
            $stream = New-Object System.IO.FileStream (
                $lockPath,
                [IO.FileMode]::OpenOrCreate,
                [IO.FileAccess]::ReadWrite,
                [IO.FileShare]::None,
                4096,
                [IO.FileOptions]::DeleteOnClose
            )
        }
        catch {
            $ioEx = $_.Exception
            while ($null -ne $ioEx -and -not ($ioEx -is [IO.IOException])) {
                $ioEx = $ioEx.InnerException
            }
            if ($null -eq $ioEx) {
                throw
            }
            $hr = [int]$ioEx.HResult
            $win32Code = $hr -band 0xFFFF
            $isWin32Facility = (($hr -band -65536) -eq -2147024896)
            $isWindowsHost = ($PSVersionTable.PSEdition -eq 'Desktop' -or [string]$env:OS -eq 'Windows_NT')
            $isLockContention = ($isWin32Facility -and ($win32Code -in @(32, 33))) -or ((-not $isWindowsHost) -and ($win32Code -in @(11, 35)))
            if (-not $isLockContention) {
                throw
            }

            $ageMinutes = $null
            $isStale = $false
            $reason = 'Lock is actively held by another process.'
            $existing = Get-Item -LiteralPath $lockPath -Force -ErrorAction SilentlyContinue
            if ($null -ne $existing) {
                $ageMinutes = [math]::Round(([DateTime]::UtcNow - $existing.LastWriteTimeUtc).TotalMinutes, 2)
                if ($ageMinutes -ge $StaleAfterMinute) {
                    $isStale = $true
                    $reason = "Lock file age (${ageMinutes}m) exceeds StaleAfterMinute (${StaleAfterMinute}m), but the handle is still held open."
                }
            }

            # Best-effort PID inspection (expected to fail when owner holds FileShare.None).
            try {
                $peekStream = New-Object System.IO.FileStream (
                    $lockPath,
                    [IO.FileMode]::Open,
                    [IO.FileAccess]::Read,
                    ([IO.FileShare]::ReadWrite -bor [IO.FileShare]::Delete)
                )
                try {
                    $reader = New-Object System.IO.StreamReader ($peekStream, $utf8NoBom)
                    $rawLock = $reader.ReadToEnd()
                    if (-not [string]::IsNullOrWhiteSpace($rawLock)) {
                        $lockMeta = $rawLock | ConvertFrom-Json -ErrorAction Stop
                        if ($null -ne $lockMeta.PSObject.Properties['pid'] -and $null -ne $lockMeta.pid) {
                            $ownerProc = Get-Process -Id ([int]$lockMeta.pid) -ErrorAction SilentlyContinue
                            if ($null -eq $ownerProc) {
                                $isStale = $true
                                $reason = "Lock owner PID $($lockMeta.pid) is no longer running."
                            }
                            elseif ($null -ne $lockMeta.PSObject.Properties['process_start'] -and -not [string]::IsNullOrWhiteSpace([string]$lockMeta.process_start)) {
                                $recordedStart = [DateTime]::Parse([string]$lockMeta.process_start, [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::RoundtripKind).ToUniversalTime()
                                $actualStart = $ownerProc.StartTime.ToUniversalTime()
                                if ([math]::Abs(($actualStart - $recordedStart).TotalSeconds) -gt 5) {
                                    $isStale = $true
                                    $reason = "Lock owner PID $($lockMeta.pid) was reused by a newer process."
                                }
                            }
                        }
                    }
                }
                finally {
                    $peekStream.Dispose()
                }
            }
            catch {
                $null = $_
            }

            if ($isStale) {
                Write-Warning "Lock '$lockPath' appears stale ($reason) Refusing to steal kernel-held lock."
            }

            return [pscustomobject]@{
                Acquired       = $false
                Result         = $null
                LockPath       = $lockPath
                LockAgeMinutes = $ageMinutes
                Stale          = $isStale
                Reason         = $reason
            }
        }

        $payload = ([ordered]@{
                pid                = $PID
                process_start      = (Get-Process -Id $PID).StartTime.ToUniversalTime().ToString('o')
                lock_name          = $LockName
                stale_after_minute = $StaleAfterMinute
                started            = (Get-Date).ToUniversalTime().ToString('o')
            } | ConvertTo-Json -Compress)
        $bytes = $utf8NoBom.GetBytes($payload)
        $stream.SetLength(0)
        $stream.Write($bytes, 0, $bytes.Length)
        $stream.Flush()

        $output = & $ScriptBlock
        return [pscustomobject]@{
            Acquired = $true
            Result   = $output
            LockPath = $lockPath
        }
    }
    finally {
        if ($null -ne $stream) {
            # DeleteOnClose unlinks atomically when the kernel handle closes (no post-Dispose Remove-Item race).
            $stream.Dispose()
        }
    }
}
