# Shared helpers for the NexCab Windows installer, uninstaller and service
# control scripts. Dot-sourced from the package/script directory; definitions
# only, no top-level side effects. Compatible with Windows PowerShell 5.1.

# Split a service image command line into its argument segments, handling
# quoted and unquoted forms. The installer only ever writes plain quoted
# segments, so no embedded-escape handling is needed.
function Split-ServiceCommandLine([string]$CommandLine) {
    $segments = @()
    $index = 0
    while ($index -lt $CommandLine.Length) {
        while ($index -lt $CommandLine.Length -and $CommandLine[$index] -eq ' ') {
            $index += 1
        }
        if ($index -ge $CommandLine.Length) { break }
        if ($CommandLine[$index] -eq '"') {
            $end = $CommandLine.IndexOf('"', $index + 1)
            if ($end -lt 0) { $end = $CommandLine.Length }
            $segments += $CommandLine.Substring($index + 1, $end - $index - 1)
            $index = $end + 1
        }
        else {
            $end = $CommandLine.IndexOf(' ', $index)
            if ($end -lt 0) { $end = $CommandLine.Length }
            $segments += $CommandLine.Substring($index, $end - $index)
            $index = $end
        }
    }
    return $segments
}

# Exact Windows path comparison after full-path normalization. A substring
# match is never ownership.
function Test-ExactPath([string]$Left, [string]$Right) {
    try {
        $leftFull = [System.IO.Path]::GetFullPath($Left)
        $rightFull = [System.IO.Path]::GetFullPath($Right)
    }
    catch {
        return $false
    }
    return [string]::Equals($leftFull, $rightFull, [System.StringComparison]::OrdinalIgnoreCase)
}

# True for built-in accounts that may not run the service (LocalSystem, the
# NT AUTHORITY service accounts and the generic service SID leaf names).
function Test-BuiltinServiceAccount([string]$AccountName) {
    $leaf = ($AccountName -split '\\')[-1].Trim().ToLowerInvariant()
    return @('system', 'localsystem', 'localservice', 'networkservice', 'service') -contains $leaf
}

function Open-NexcabInstanceLease([string]$LockPath) {
    if (-not ([System.Management.Automation.PSTypeName]'NexCabInstanceLease').Type) {
        Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;

public static class NexCabInstanceLease
{
    [StructLayout(LayoutKind.Sequential)]
    public struct Overlapped
    {
        public IntPtr Internal;
        public IntPtr InternalHigh;
        public uint Offset;
        public uint OffsetHigh;
        public IntPtr Event;
    }

    [DllImport("kernel32.dll", SetLastError = true)]
    public static extern bool LockFileEx(
        SafeFileHandle file, uint flags, uint reserved,
        uint countLow, uint countHigh, ref Overlapped state);
}
'@
    }
    $LockPath = Assert-NexcabCanonicalWindowsPath $LockPath
    $attributes = [NexCabCanonicalPath]::Inspect($LockPath)
    if ($attributes -lt 0 -or ($attributes -band 0x10)) {
        throw "Unsafe instance lock: $LockPath"
    }
    $handle = [IO.File]::Open($LockPath, 'Open', 'ReadWrite', 'ReadWrite')
    $state = New-Object NexCabInstanceLease+Overlapped
    if (-not [NexCabInstanceLease]::LockFileEx($handle.SafeFileHandle, 3, 0,
        [uint32]::MaxValue, [uint32]::MaxValue, [ref]$state)) {
        $win32 = [Runtime.InteropServices.Marshal]::GetLastWin32Error()
        $handle.Dispose()
        throw "Cannot acquire the NexCab instance lock ($win32): $LockPath"
    }
    return $handle
}

function New-NexcabPrivateDirectory([string]$Directory) {
    $sid = [Security.Principal.WindowsIdentity]::GetCurrent().User
    $acl = New-Object Security.AccessControl.DirectorySecurity
    $acl.SetOwner($sid)
    $acl.SetAccessRuleProtection($true, $false)
    $acl.AddAccessRule((New-Object Security.AccessControl.FileSystemAccessRule(
        $sid, 'FullControl', 'ContainerInherit,ObjectInherit', 'None', 'Allow')))
    [IO.Directory]::CreateDirectory($Directory, $acl) | Out-Null
}
function Assert-NexcabAncestorAcl([string]$Directory) {
    $descriptor = Get-Acl -LiteralPath $Directory
    $raw = New-Object Security.AccessControl.RawSecurityDescriptor($descriptor.GetSecurityDescriptorBinaryForm(), 0)
    $sid = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
    $trusted = @($sid, 'S-1-5-18', 'S-1-5-32-544')
    if (!$raw.DiscretionaryAcl -or (($trusted + 'S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464') -notcontains $raw.Owner.Value)) {
        throw "Untrusted directory owner or absent DACL: $Directory"
    }
    foreach ($ace in $raw.DiscretionaryAcl) {
        if ([int]$ace.AceType -gt 1) { throw "Unsupported ancestor ACE: $Directory" }
        if ([int]$ace.AceType -eq 0 -and !([int]$ace.AceFlags -band 8) -and
            ($trusted -notcontains $ace.SecurityIdentifier.Value) -and ($ace.AccessMask -band 0x120D0040)) {
            throw "Untrusted ancestor substitution rights: $Directory"
        }
    }
}

function Assert-NexcabCanonicalWindowsPath([string]$Path) {
    if (-not ([System.Management.Automation.PSTypeName]'NexCabCanonicalPath').Type) {
        Add-Type -TypeDefinition @'
using System;
using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Text;
using Microsoft.Win32.SafeHandles;
public static class NexCabCanonicalPath {
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern uint GetFileAttributes(string path);

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern uint GetFullPathName(string path, uint size, StringBuilder result, IntPtr filePart);

    public static string Absolute(string path) {
        var result = new StringBuilder(32768);
        uint length = GetFullPathName(path, (uint)result.Capacity, result, IntPtr.Zero);
        if (length == 0 || length >= result.Capacity)
            throw new Win32Exception(Marshal.GetLastWin32Error(), "Cannot make Windows path absolute: " + path);
        return result.ToString();
    }

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern SafeFileHandle CreateFile(string path, uint access, uint share,
        IntPtr security, uint disposition, uint flags, IntPtr template);

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern uint GetFinalPathNameByHandle(SafeFileHandle file, StringBuilder path, uint size, uint flags);

    public static int Inspect(string path) {
        uint attributes = GetFileAttributes(path);
        if (attributes == UInt32.MaxValue) {
            int error = Marshal.GetLastWin32Error();
            if (error == 2 || error == 3) return -1;
            throw new Win32Exception(error, "Cannot inspect Windows path: " + path);
        }
        if ((attributes & 0x400) != 0) throw new InvalidOperationException("Reparse point: " + path);
        using (var file = CreateFile(path, 0x80, 7, IntPtr.Zero, 3, 0x02200000, IntPtr.Zero)) {
            if (file.IsInvalid) throw new Win32Exception(Marshal.GetLastWin32Error(), "Cannot open Windows path: " + path);
            var resolved = new StringBuilder(32768);
            uint length = GetFinalPathNameByHandle(file, resolved, (uint)resolved.Capacity, 0);
            if (length < 4 || length >= resolved.Capacity ||
                !String.Equals(resolved.ToString().Substring(4), path, StringComparison.OrdinalIgnoreCase)) {
                throw new InvalidOperationException("Windows alias path is rejected: " + path);
            }
        }
        return (int)attributes;
    }
}
'@
    }
    if ([string]::IsNullOrWhiteSpace($Path) -or $Path -match '^[\\/]{2}|^[a-z]:(?![\\/])|[\x00-\x1f]') {
        throw "Unsafe Windows path: $Path"
    }
    foreach ($part in ($Path -replace '^[a-z]:', '' -split '[\\/]')) {
        if ($part -notin @('', '.', '..') -and $part -match '[<>:"|?*]|[ .]$') {
            throw "Unsafe Windows path component: $Path"
        }
    }
    $full = [NexCabCanonicalPath]::Absolute($Path.Replace('/', '\')).TrimEnd('\')
    if ($full -match '^[a-z]:$') { throw "Windows volume root cannot be used as an installation path: $Path" }
    $root = [IO.Path]::GetPathRoot($full)
    $drive = New-Object IO.DriveInfo($root)
    if ($root -notmatch '^[a-z]:\\$' -or $drive.DriveType -ne 'Fixed' -or $drive.DriveFormat -ne 'NTFS') {
        throw "Expected a local NTFS volume: $Path"
    }
    foreach ($part in $full.Substring($root.Length).Split('\')) {
        if ($part -match '[<>:"|?*\x00-\x1f]|[ .]$|^(nul|con|prn|aux|com[1-9¹²³]|lpt[1-9¹²³])(\.|$)') {
            throw "Unsafe Windows path component: $Path"
        }
    }
    $cursor = $full
    while ($cursor -ne $root) {
        $attributes = [NexCabCanonicalPath]::Inspect($cursor)
        if ($attributes -ge 0 -and ($attributes -band 0x10)) {
            Assert-NexcabAncestorAcl $cursor
        }
        $cursor = [IO.Path]::GetDirectoryName($cursor)
    }
    [NexCabCanonicalPath]::Inspect($root) | Out-Null
    Assert-NexcabAncestorAcl $root
    return $full
}

function Open-NexcabPrefixLease([string]$Prefix) {
    $Prefix = Assert-NexcabCanonicalWindowsPath $Prefix
    $state = $Prefix + '.nexcab-upgrade-state'
    $sid = [Security.Principal.WindowsIdentity]::GetCurrent().User
    $state = Assert-NexcabCanonicalWindowsPath $state
    New-NexcabPrivateDirectory $state
    $state = Assert-NexcabCanonicalWindowsPath $state
    $actual = Get-Acl -LiteralPath $state
    if ($actual.GetOwner([Security.Principal.SecurityIdentifier]) -ne $sid -or
        !$actual.AreAccessRulesProtected) {
        throw "Untrusted upgrade state directory: $state"
    }
    foreach ($rule in $actual.GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier])) {
        if ($rule.AccessControlType -eq 'Allow' -and $rule.IdentityReference -ne $sid) {
            throw "Untrusted upgrade state ACL: $state"
        }
    }
    $lockPath = Join-Path $state '.upgrade-lock'
    $attributes = [NexCabCanonicalPath]::Inspect($lockPath)
    if ($attributes -ge 0 -and ($attributes -band 0x10)) {
        throw "Unsafe prefix lock: $lockPath"
    }
    $lock = [IO.File]::Open($lockPath, 'OpenOrCreate', 'ReadWrite', 'None')
    try {
        $ledger = Join-Path $state '.upgrade-state.json'
        if ([NexCabCanonicalPath]::Inspect($ledger) -ge 0) {
            $record = Get-Content -LiteralPath $ledger -Raw | ConvertFrom-Json
            if ($record.phase -cne 'completed') { throw "The upgrade ledger requires recovery: $ledger" }
        }
        return $lock
    } catch {
        $lock.Dispose()
        throw
    }
}

function Open-NexcabExistingHomeLease([string]$HomeDir) {
    $HomeDir = Assert-NexcabCanonicalWindowsPath $HomeDir
    $data = Join-Path $HomeDir 'data'
    if ([NexCabCanonicalPath]::Inspect($data) -lt 0) { return }
    if ([NexCabCanonicalPath]::Inspect((Join-Path $data '.nexcab-upgrade-incomplete')) -ge 0) {
        throw "An incomplete upgrade prevents modification of this installation: $HomeDir"
    }
    $lock = Join-Path $data 'nexcab.lock'
    if ([NexCabCanonicalPath]::Inspect($lock) -lt 0 -and
        [NexCabCanonicalPath]::Inspect((Join-Path $data 'nexcab.sqlite')) -lt 0) { return }
    return Open-NexcabInstanceLease $lock
}
