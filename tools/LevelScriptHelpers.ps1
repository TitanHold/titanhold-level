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
        [string]$LockDirectory = (Join-Path -Path $env:WINDIR -ChildPath 'System32\config\systemprofile\AppData\Local\LevelRmm\locks'),

        [Parameter(Mandatory = $false)]
        [ValidateRange(1, 1440)]
        [int]$StaleAfterMinute = 30
    )

    if (Test-Path -LiteralPath $LockDirectory) {
        $dirItem = Get-Item -LiteralPath $LockDirectory -Force -ErrorAction Stop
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
        catch [IO.IOException] {
            return [pscustomobject]@{
                Acquired = $false
                Result   = $null
                LockPath = $lockPath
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
