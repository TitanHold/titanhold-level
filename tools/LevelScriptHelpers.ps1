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
        [string]$LockDirectory = (Join-Path -Path $env:ProgramData -ChildPath 'LevelRmm\locks'),

        [Parameter(Mandatory = $false)]
        [ValidateRange(1, 1440)]
        [int]$StaleAfterMinute = 30
    )

    if (-not (Test-Path -LiteralPath $LockDirectory -PathType Container)) {
        $null = New-Item -ItemType Directory -Path $LockDirectory -Force
    }

    $lockPath = Join-Path -Path $LockDirectory -ChildPath "$LockName.lock"
    $utf8NoBom = New-Object System.Text.UTF8Encoding ($false)
    $acquired = $false
    $stream = $null

    for ($attempt = 0; $attempt -lt 2; $attempt++) {
        try {
            $stream = [IO.File]::Open($lockPath, [IO.FileMode]::CreateNew, [IO.FileAccess]::Write, [IO.FileShare]::None)
            $payload = ([ordered]@{
                    pid       = $PID
                    lock_name = $LockName
                    started   = (Get-Date).ToUniversalTime().ToString('o')
                } | ConvertTo-Json -Compress)
            $bytes = $utf8NoBom.GetBytes($payload)
            $stream.Write($bytes, 0, $bytes.Length)
            $stream.Dispose()
            $stream = $null
            $acquired = $true
            break
        }
        catch [IO.IOException] {
            if ($attempt -eq 1) {
                break
            }
            $isStale = $false
            try {
                $item = Get-Item -LiteralPath $lockPath -ErrorAction Stop
                $ageMinutes = ((Get-Date).ToUniversalTime() - $item.LastWriteTimeUtc).TotalMinutes
                if ($ageMinutes -ge $StaleAfterMinute) {
                    $isStale = $true
                }
                else {
                    $raw = [IO.File]::ReadAllText($lockPath, $utf8NoBom)
                    $meta = $raw | ConvertFrom-Json
                    if ($null -ne $meta -and $null -ne $meta.PSObject.Properties['pid']) {
                        $holder = Get-Process -Id ([int]$meta.pid) -ErrorAction SilentlyContinue
                        if ($null -eq $holder) {
                            $isStale = $true
                        }
                    }
                }
            }
            catch {
                $isStale = $false
            }

            if ($isStale) {
                Remove-Item -LiteralPath $lockPath -Force -ErrorAction SilentlyContinue
            }
            else {
                break
            }
        }
    }

    if (-not $acquired) {
        return [pscustomobject]@{
            Acquired = $false
            Result   = $null
            LockPath = $lockPath
        }
    }

    try {
        $output = & $ScriptBlock
        return [pscustomobject]@{
            Acquired = $true
            Result   = $output
            LockPath = $lockPath
        }
    }
    finally {
        Remove-Item -LiteralPath $lockPath -Force -ErrorAction SilentlyContinue
    }
}
