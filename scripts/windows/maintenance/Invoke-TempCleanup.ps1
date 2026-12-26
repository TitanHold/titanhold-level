<#
.SYNOPSIS
    Removes aged temporary files from Windows Temp and optional Windows Update download cache.
.DESCRIPTION
    Safe cleanup script compatible with Windows PowerShell 5.1 and PowerShell 7+.
    Skips reparse points and locked files cleanly. Supports -DryRun for previewing impact.
.PARAMETER MaxAgeDays
    Only delete files whose LastWriteTime is older than this many days (default: 7).
.PARAMETER IncludeSoftwareDistribution
    Also clear C:\Windows\SoftwareDistribution\Download (stops/restarts wuauserv briefly).
.PARAMETER DryRun
    Calculate reclaimable files and bytes without deleting anything.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $false)]
    [ValidateRange(0, 365)]
    [int]$MaxAgeDays = 7,

    [Parameter(Mandatory = $false)]
    [switch]$IncludeSoftwareDistribution,

    [Parameter(Mandatory = $false)]
    [switch]$DryRun
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

if (-not ('TitanHold.SafeFileDelete' -as [type])) {
    Add-Type -Language CSharp -TypeDefinition @'
using System;
using System.IO;
using System.Runtime.InteropServices;
using System.Text;
using Microsoft.Win32.SafeHandles;

namespace TitanHold
{
    public static class SafeFileDelete
    {
        private const uint DELETE_ACCESS = 0x00010000;
        private const uint FILE_READ_ATTRIBUTES = 0x00000080;
        private const uint FILE_WRITE_ATTRIBUTES = 0x00000100;
        private const uint FILE_SHARE_ALL = 0x00000007;
        private const uint OPEN_EXISTING = 3;
        private const uint FILE_FLAG_OPEN_REPARSE_POINT = 0x00200000;
        private const uint FILE_FLAG_BACKUP_SEMANTICS = 0x02000000;
        private const uint FILE_ATTRIBUTE_READONLY = 0x00000001;
        private const uint FILE_ATTRIBUTE_DIRECTORY = 0x00000010;
        private const uint FILE_ATTRIBUTE_NORMAL = 0x00000080;
        private const uint FILE_ATTRIBUTE_REPARSE_POINT = 0x00000400;
        private const int FileBasicInfoClass = 0;
        private const int FileDispositionInfoClass = 4;

        [StructLayout(LayoutKind.Sequential)]
        private struct FILE_BASIC_INFO
        {
            public long CreationTime;
            public long LastAccessTime;
            public long LastWriteTime;
            public long ChangeTime;
            public uint FileAttributes;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct FILE_DISPOSITION_INFO
        {
            [MarshalAs(UnmanagedType.U1)]
            public bool DeleteFile;
        }

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern SafeFileHandle CreateFileW(
            string lpFileName,
            uint dwDesiredAccess,
            uint dwShareMode,
            IntPtr lpSecurityAttributes,
            uint dwCreationDisposition,
            uint dwFlagsAndAttributes,
            IntPtr hTemplateFile);

        [DllImport("kernel32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool GetFileInformationByHandleEx(
            SafeFileHandle hFile,
            int fileInformationClass,
            out FILE_BASIC_INFO lpFileInformation,
            uint dwBufferSize);

        [DllImport("kernel32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool SetFileInformationByHandle(
            SafeFileHandle hFile,
            int fileInformationClass,
            ref FILE_BASIC_INFO lpFileInformation,
            uint dwBufferSize);

        [DllImport("kernel32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool SetFileInformationByHandle(
            SafeFileHandle hFile,
            int fileInformationClass,
            ref FILE_DISPOSITION_INFO lpFileInformation,
            uint dwBufferSize);

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern uint GetFinalPathNameByHandleW(
            SafeFileHandle hFile,
            StringBuilder lpszFilePath,
            uint cchFilePath,
            uint dwFlags);

        private static string NormalizeFinalPath(string path)
        {
            if (path.StartsWith(@"\\?\UNC\", StringComparison.OrdinalIgnoreCase))
            {
                return @"\\" + path.Substring(8);
            }
            if (path.StartsWith(@"\\?\", StringComparison.OrdinalIgnoreCase))
            {
                return path.Substring(4);
            }
            return path;
        }

        private static string GetFinalPath(SafeFileHandle handle)
        {
            StringBuilder sb = new StringBuilder(512);
            uint len = GetFinalPathNameByHandleW(handle, sb, (uint)sb.Capacity, 0);
            if (len == 0)
            {
                return null;
            }
            if (len >= (uint)sb.Capacity)
            {
                sb = new StringBuilder((int)len + 2);
                len = GetFinalPathNameByHandleW(handle, sb, (uint)sb.Capacity, 0);
                if (len == 0 || len >= (uint)sb.Capacity)
                {
                    return null;
                }
            }
            return NormalizeFinalPath(sb.ToString(0, (int)len));
        }

        public static string DeleteFileWithinRoot(string rootDir, string candidatePath)
        {
            string normRoot = Path.GetFullPath(rootDir).TrimEnd('\\', '/');
            if (normRoot.Length == 2 && normRoot[1] == ':')
            {
                normRoot = normRoot + "\\";
            }
            string rootPrefix = normRoot.EndsWith("\\", StringComparison.Ordinal) ? normRoot : (normRoot + "\\");

            using (SafeFileHandle handle = CreateFileW(
                candidatePath,
                DELETE_ACCESS | FILE_READ_ATTRIBUTES | FILE_WRITE_ATTRIBUTES,
                FILE_SHARE_ALL,
                IntPtr.Zero,
                OPEN_EXISTING,
                FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS,
                IntPtr.Zero))
            {
                if (handle.IsInvalid)
                {
                    return "skipped";
                }

                FILE_BASIC_INFO basicInfo;
                if (!GetFileInformationByHandleEx(handle, FileBasicInfoClass, out basicInfo, (uint)Marshal.SizeOf(typeof(FILE_BASIC_INFO))))
                {
                    return "skipped";
                }
                if ((basicInfo.FileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0)
                {
                    return "reparse";
                }
                if ((basicInfo.FileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0)
                {
                    return "skipped";
                }

                string finalPath = GetFinalPath(handle);
                if (string.IsNullOrEmpty(finalPath) || !finalPath.StartsWith(rootPrefix, StringComparison.OrdinalIgnoreCase))
                {
                    return "reparse";
                }

                if ((basicInfo.FileAttributes & FILE_ATTRIBUTE_READONLY) != 0)
                {
                    uint newAttrs = basicInfo.FileAttributes & ~FILE_ATTRIBUTE_READONLY;
                    if (newAttrs == 0)
                    {
                        newAttrs = FILE_ATTRIBUTE_NORMAL;
                    }
                    FILE_BASIC_INFO clearRo = new FILE_BASIC_INFO();
                    clearRo.FileAttributes = newAttrs;
                    if (!SetFileInformationByHandle(handle, FileBasicInfoClass, ref clearRo, (uint)Marshal.SizeOf(typeof(FILE_BASIC_INFO))))
                    {
                        return "skipped";
                    }
                }

                FILE_DISPOSITION_INFO disp = new FILE_DISPOSITION_INFO();
                disp.DeleteFile = true;
                if (!SetFileInformationByHandle(handle, FileDispositionInfoClass, ref disp, (uint)Marshal.SizeOf(typeof(FILE_DISPOSITION_INFO))))
                {
                    return "skipped";
                }

                return "deleted";
            }
        }
    }
}
'@
}

function Test-PathHasReparseAncestor {
    param(
        [Parameter(Mandatory = $true)]
        [string]$RootPath,

        [Parameter(Mandatory = $true)]
        [string]$CandidatePath
    )

    $normalizedRoot = [IO.Path]::GetFullPath($RootPath).TrimEnd('\', '/')
    if ($normalizedRoot.Length -eq 2 -and $normalizedRoot[1] -eq ':') {
        $normalizedRoot = $normalizedRoot + [IO.Path]::DirectorySeparatorChar
    }
    $normalizedCandidate = [IO.Path]::GetFullPath($CandidatePath).TrimEnd('\', '/')
    if ($normalizedCandidate.Length -eq 2 -and $normalizedCandidate[1] -eq ':') {
        $normalizedCandidate = $normalizedCandidate + [IO.Path]::DirectorySeparatorChar
    }

    $rootPrefix = if ($normalizedRoot.EndsWith([string][IO.Path]::DirectorySeparatorChar)) {
        $normalizedRoot
    }
    else {
        $normalizedRoot + [IO.Path]::DirectorySeparatorChar
    }

    if (-not $normalizedCandidate.Equals($normalizedRoot, [StringComparison]::OrdinalIgnoreCase) -and
        -not $normalizedCandidate.StartsWith($rootPrefix, [StringComparison]::OrdinalIgnoreCase)) {
        return $true
    }

    $current = $normalizedCandidate
    while ($true) {
        $attrs = [IO.File]::GetAttributes($current)
        if (($attrs -band [IO.FileAttributes]::ReparsePoint) -ne 0) {
            return $true
        }
        if ($current.Equals($normalizedRoot, [StringComparison]::OrdinalIgnoreCase)) {
            break
        }
        $parent = [IO.Path]::GetDirectoryName($current)
        if ([string]::IsNullOrEmpty($parent) -or $parent.Equals($current, [StringComparison]::OrdinalIgnoreCase)) {
            return $true
        }
        $current = $parent.TrimEnd('\', '/')
        if ($current.Length -eq 2 -and $current[1] -eq ':') {
            $current = $current + [IO.Path]::DirectorySeparatorChar
        }
    }

    return $false
}

function Clear-TargetDirectory {
    [CmdletBinding(SupportsShouldProcess = $true)]
    param(
        [Parameter(Mandatory = $true)]
        [string]$Path,

        [Parameter(Mandatory = $true)]
        [datetime]$CutoffUtc,

        [Parameter(Mandatory = $true)]
        [bool]$PreviewOnly
    )

    $stats = [ordered]@{
        path            = $Path
        files_matched   = 0
        files_deleted   = 0
        files_skipped   = 0
        reparse_skipped = 0
        bytes_matched   = [int64]0
        bytes_reclaimed = [int64]0
    }

    if (-not (Test-Path -LiteralPath $Path -PathType Container)) {
        return $stats
    }

    $rootItem = Get-Item -LiteralPath $Path -Force -ErrorAction Stop
    if (($rootItem.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) {
        throw "Refusing to clean reparse-point target root: '$Path'."
    }
    $rootFullPath = $rootItem.FullName

    $queue = New-Object 'System.Collections.Generic.Queue[System.IO.DirectoryInfo]'
    $queue.Enqueue([System.IO.DirectoryInfo]$rootItem)

    while ($queue.Count -gt 0) {
        $dir = $queue.Dequeue()
        try {
            if (Test-PathHasReparseAncestor -RootPath $rootFullPath -CandidatePath $dir.FullName) {
                $stats.reparse_skipped++
                continue
            }
        }
        catch {
            $stats.files_skipped++
            continue
        }

        try {
            foreach ($file in $dir.EnumerateFiles()) {
                if ((($file.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) -or
                    ($file.LastWriteTimeUtc -ge $CutoffUtc)) {
                    continue
                }

                $stats.files_matched++
                $size = [int64]$file.Length
                $stats.bytes_matched += $size

                if ($PreviewOnly) {
                    continue
                }

                try {
                    if (Test-PathHasReparseAncestor -RootPath $rootFullPath -CandidatePath $file.FullName) {
                        $stats.reparse_skipped++
                        $stats.files_skipped++
                        continue
                    }
                    if ($PSCmdlet.ShouldProcess($file.FullName, 'Remove aged temp file')) {
                        $delResult = [TitanHold.SafeFileDelete]::DeleteFileWithinRoot($rootFullPath, $file.FullName)
                        if ($delResult -eq 'deleted') {
                            $stats.files_deleted++
                            $stats.bytes_reclaimed += $size
                        }
                        elseif ($delResult -eq 'reparse') {
                            $stats.reparse_skipped++
                            $stats.files_skipped++
                        }
                        else {
                            $stats.files_skipped++
                        }
                    }
                }
                catch {
                    $stats.files_skipped++
                }
            }
        }
        catch {
            $stats.files_skipped++
        }

        try {
            foreach ($child in $dir.EnumerateDirectories()) {
                if (($child.Attributes -band [IO.FileAttributes]::ReparsePoint) -eq 0) {
                    if (-not (Test-PathHasReparseAncestor -RootPath $rootFullPath -CandidatePath $child.FullName)) {
                        $queue.Enqueue($child)
                    }
                    else {
                        $stats.reparse_skipped++
                    }
                }
                else {
                    $stats.reparse_skipped++
                }
            }
        }
        catch {
            $stats.files_skipped++
        }
    }

    return $stats
}

try {
    $cutoffUtc = (Get-Date).ToUniversalTime().AddDays(-$MaxAgeDays)
    $targets = New-Object System.Collections.Generic.List[string]
    $targets.Add((Join-Path -Path $env:WINDIR -ChildPath 'Temp'))

    $wuaStopped = $false
    $wuaRestartFailed = $false
    $wuaRestartError = $null
    $sdDownload = Join-Path -Path $env:WINDIR -ChildPath 'SoftwareDistribution\Download'
    $results = New-Object System.Collections.Generic.List[object]
    $totalReclaimed = [int64]0
    $totalMatched = [int64]0
    try {
        if ($IncludeSoftwareDistribution -and (Test-Path -LiteralPath $sdDownload -PathType Container)) {
            $targets.Add($sdDownload)
            if (-not $DryRun) {
                $wua = Get-Service -Name 'wuauserv' -ErrorAction SilentlyContinue
                if ($null -ne $wua -and $wua.Status -eq [System.ServiceProcess.ServiceControllerStatus]::Running) {
                    Stop-Service -Name 'wuauserv' -Force -ErrorAction Stop
                    $wuaStopped = $true
                    $wua.Refresh()
                    $wua.WaitForStatus([System.ServiceProcess.ServiceControllerStatus]::Stopped, (New-TimeSpan -Seconds 30))
                }
            }
        }

        foreach ($dir in $targets) {
            $entry = Clear-TargetDirectory -Path $dir -CutoffUtc $cutoffUtc -PreviewOnly ([bool]$DryRun) -WhatIf:$false -Confirm:$false
            $results.Add($entry)
            $totalReclaimed += [int64]$entry.bytes_reclaimed
            $totalMatched += [int64]$entry.bytes_matched
        }
    }
    finally {
        if ($wuaStopped) {
            try {
                Start-Service -Name 'wuauserv' -ErrorAction Stop
                $wuaCheck = Get-Service -Name 'wuauserv' -ErrorAction Stop
                $wuaCheck.WaitForStatus([System.ServiceProcess.ServiceControllerStatus]::Running, (New-TimeSpan -Seconds 30))
            }
            catch {
                $wuaRestartFailed = $true
                $wuaRestartError = $_.Exception.Message
                Write-Error -Message "Failed to restart wuauserv: $wuaRestartError" -ErrorAction Continue
            }
        }
    }

    $summary = [ordered]@{
        timestamp               = (Get-Date).ToUniversalTime().ToString('o')
        hostname                = $env:COMPUTERNAME
        dry_run                 = [bool]$DryRun
        max_age_days            = $MaxAgeDays
        matched_mb              = [math]::Round($totalMatched / 1MB, 2)
        reclaimed_mb            = [math]::Round($totalReclaimed / 1MB, 2)
        wuauserv_restart_failed = $wuaRestartFailed
        targets                 = $results.ToArray()
    }
    if ($null -ne $wuaRestartError) {
        $summary['wuauserv_restart_error'] = $wuaRestartError
    }

    $summary | ConvertTo-Json -Depth 5 -Compress
    if ($wuaRestartFailed) {
        exit 1
    }
    exit 0
}
catch {
    Write-Error "Temp cleanup failed: $($_.Exception.Message)"
    exit 1
}
