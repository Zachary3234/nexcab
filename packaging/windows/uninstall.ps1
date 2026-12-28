# NexCab uninstaller (Windows).
#
# Stops and removes the NexCabDaemon service (when it exists and provably
# points at this program directory) and deletes only the program directory.
# The home directory (%LOCALAPPDATA%\nexcab\home by default) is always
# preserved. When the service is registered but this session cannot remove it
# (no elevation, or the service does not point at this directory), the
# uninstaller fails before touching any program file and preserves the scene.
# Repeated uninstalls are idempotent. Registering or removing an SCM service
# requires elevation.
#
# Service ownership is an exact comparison of the parsed image path: the
# first executable segment must equal <prefix>\NexCabService.exe and the
# registered arguments must equal the recorded daemon path and home. A
# substring check is never ownership. The install record is UTF-8 and its
# path values are base64 encoded, so non-ASCII paths round-trip losslessly.
[CmdletBinding()]
param(
    [string]$Prefix,
    [Alias('Home')][string]$HomeDir
)

$ErrorActionPreference = 'Stop'
$Program = 'uninstall.ps1'

function Die([string]$Message) {
    Write-Error "$Program`: error: $Message"
    exit 1
}

# Regular non-reparse-point file check used by the pre-load integrity gate.
# Defined locally so no package-provided helper runs before verification.
function Assert-PlainFile([string]$Path, [string]$Label) {
    $item = $null
    try { $item = Get-Item -LiteralPath $Path -Force -ErrorAction Stop } catch { $item = $null }
    if (-not $item) { Die "$Label is missing: $Path" }
    if ($item.PSIsContainer) { Die "$Label is not a regular file: $Path" }
    if (($item.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) {
        Die "$Label is a symlink or reparse point; refusing: $Path"
    }
}

$srcDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$commonPath = Join-Path $srcDir 'common.ps1'

# Pre-load integrity gate: verify the package manifest, SHA256SUMS and the
# helper itself BEFORE dot-sourcing any package-provided PowerShell code.
$manifestPath = Join-Path $srcDir 'manifest.json'
Assert-PlainFile $manifestPath 'manifest.json'
$sumsPath = Join-Path $srcDir 'SHA256SUMS'
Assert-PlainFile $sumsPath 'SHA256SUMS'
$sums = @{}
$commonListed = $false
$lineNumber = 0
foreach ($line in (Get-Content -LiteralPath $sumsPath)) {
    $lineNumber += 1
    if (-not $line.Trim()) { continue }
    if ($line.Length -lt 67 -or $line[64] -ne ' ' -or $line[65] -ne ' ') {
        Die "malformed SHA256SUMS line $lineNumber"
    }
    $digest = $line.Substring(0, 64)
    if ($digest -notmatch '^[0-9a-fA-F]{64}$') { Die "malformed digest in SHA256SUMS line $lineNumber" }
    $digest = $digest.ToLowerInvariant()
    $relPath = $line.Substring(66)
    if (-not $relPath -or $relPath.StartsWith('/') -or $relPath.Contains('\') -or $relPath.Contains('..') -or $relPath -match '^[A-Za-z]:') {
        Die "unsafe path in SHA256SUMS: $relPath"
    }
    $target = Join-Path $srcDir ($relPath -replace '/', '\')
    Assert-PlainFile $target "packaged file $relPath"
    $actual = (Get-FileHash -LiteralPath $target -Algorithm SHA256).Hash.ToLowerInvariant()
    if ($actual -ne $digest) { Die "digest mismatch for $relPath" }
    $sums[$relPath] = $digest
    if ($relPath -ceq 'common.ps1') { $commonListed = $true }
}
if (-not $commonListed) { Die 'SHA256SUMS does not list common.ps1; refusing to load package helpers' }
Assert-PlainFile $commonPath 'common.ps1'
$commonDigest = (Get-FileHash -LiteralPath $commonPath -Algorithm SHA256).Hash.ToLowerInvariant()
if (-not $sums.ContainsKey('common.ps1') -or $sums['common.ps1'] -ne $commonDigest) {
    Die 'common.ps1 digest does not match SHA256SUMS; refusing to load package helpers'
}

# Only after manifest, SHA256SUMS and common.ps1 digests were verified may
# the package helper be dot-sourced (the first package code that executes).
. $commonPath

if (-not $Prefix) {
    $base = if ($env:LOCALAPPDATA) { $env:LOCALAPPDATA } else { Join-Path $env:USERPROFILE 'AppData\Local' }
    $Prefix = Join-Path $base 'Programs\nexcab'
}
if (-not $HomeDir) {
    $base = if ($env:LOCALAPPDATA) { $env:LOCALAPPDATA } else { Join-Path $env:USERPROFILE 'AppData\Local' }
    $HomeDir = Join-Path $base 'nexcab\home'
}
$Prefix = Assert-NexcabCanonicalWindowsPath $Prefix
$HomeDir = Assert-NexcabCanonicalWindowsPath $HomeDir

$prefixLease = Open-NexcabPrefixLease $Prefix
$homeLease = $null
try {
$recordPath = Join-Path $Prefix '.nexcab-install.env'
if (Test-Path -LiteralPath $Prefix) {
    if (-not (Test-Path -LiteralPath $recordPath -PathType Leaf)) {
        Die "$Prefix exists but has no nexcab install record; refusing to remove it"
    }
    $record = @{}
    foreach ($line in [System.IO.File]::ReadAllLines($recordPath, [System.Text.Encoding]::UTF8)) {
        if ($line -match '^([A-Z0-9_]+)=(.*)$') { $record[$Matches[1]] = $Matches[2] }
    }
    if ($record['NEXCAB_PREFIX_B64']) {
        $recordPrefix = Assert-NexcabCanonicalWindowsPath ([Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($record['NEXCAB_PREFIX_B64'])))
        if (![string]::Equals($recordPrefix,$Prefix,[StringComparison]::OrdinalIgnoreCase)) { Die 'the recorded prefix differs from the installed prefix' }
    }
    $recordHome = $null
    if ($record['NEXCAB_HOME_B64']) {
        try {
            $recordHome = [System.Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($record['NEXCAB_HOME_B64']))
        }
        catch {
            Die 'the install record home value could not be decoded; refusing to remove anything'
        }
    }
    if (-not $recordHome) { Die 'install record does not name a home directory' }
    $HomeDir = Assert-NexcabCanonicalWindowsPath $recordHome

    $service = Get-Service -Name 'NexCabDaemon' -ErrorAction SilentlyContinue
    if ($service) {
        # Fail closed on ownership: only remove the service when it provably
        # runs from this program directory; a foreign service with the same
        # name is never touched. Ownership is an exact comparison of the
        # parsed image path (wrapper, daemon and home arguments), never a
        # substring check, and every failure happens before any file is
        # removed or the service is stopped.
        $serviceInfo = Get-CimInstance -ClassName Win32_Service -Filter "Name='NexCabDaemon'" -ErrorAction SilentlyContinue
        $imagePath = ''
        if ($serviceInfo) { $imagePath = [string]$serviceInfo.PathName }
        if (-not $imagePath) {
            Die 'the NexCabDaemon service exists but its image path cannot be read; refusing to remove the service or the program directory; verify ownership manually'
        }
        $expectedWrapper = Join-Path $Prefix 'NexCabService.exe'
        $expectedDaemon = Join-Path $Prefix 'bin\nexcabd.exe'
        $segments = @(Split-ServiceCommandLine $imagePath)
        if ($segments.Count -lt 3) {
            Die "the NexCabDaemon service image path '$imagePath' cannot be parsed into the wrapper/daemon/home form; refusing to remove a foreign service or the program directory"
        }
        if (-not (Test-ExactPath $segments[0] $expectedWrapper)) {
            Die "the NexCabDaemon service image '$($segments[0])' does not exactly match $expectedWrapper; refusing to remove a foreign service or the program directory"
        }
        if (-not (Test-ExactPath $segments[1] $expectedDaemon)) {
            Die "the NexCabDaemon service daemon argument '$($segments[1])' does not exactly match $expectedDaemon; refusing to remove a foreign service or the program directory"
        }
        if (-not (Test-ExactPath $segments[2] $HomeDir)) {
            Die "the NexCabDaemon service home argument '$($segments[2])' does not exactly match the recorded home $HomeDir; refusing to remove a foreign service or the program directory"
        }

        $isAdmin = ([Security.Principal.WindowsPrincipal] [Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
        if (-not $isAdmin) {
            Die 'the NexCabDaemon service is registered and administrator privileges are required to remove it; the program directory was NOT touched; re-run this uninstaller from an elevated shell'
        }
        if ($service.Status -ne 'Stopped') {
            Stop-Service -Name 'NexCabDaemon' -Force -ErrorAction SilentlyContinue
        }
        $homeLease = Open-NexcabExistingHomeLease $HomeDir
        & sc.exe delete NexCabDaemon | Out-Null
        if ($LASTEXITCODE -ne 0) {
            Die "sc.exe delete failed with exit code $LASTEXITCODE; the program directory was NOT touched"
        }
        Write-Host 'removed the NexCabDaemon service registration'
    }

    if (!$homeLease) { $homeLease = Open-NexcabExistingHomeLease $HomeDir }
    Remove-Item -LiteralPath $Prefix -Recurse -Force
    Write-Host "removed the program directory $Prefix"
}
else {
    # The program directory is gone. If the service is still registered, its
    # ownership is still verified by exact comparison and it is deregistered
    # when it provably belongs to this prefix.
    $service = Get-Service -Name 'NexCabDaemon' -ErrorAction SilentlyContinue
    if ($service) {
        $serviceInfo = Get-CimInstance -ClassName Win32_Service -Filter "Name='NexCabDaemon'" -ErrorAction SilentlyContinue
        $imagePath = ''
        if ($serviceInfo) { $imagePath = [string]$serviceInfo.PathName }
        $expectedWrapper = Join-Path $Prefix 'NexCabService.exe'
        if (-not $imagePath) {
            Write-Warning 'the NexCabDaemon service exists but its image path cannot be read; leaving the service untouched'
        }
        else {
            $segments = @(Split-ServiceCommandLine $imagePath)
            if ($segments.Count -lt 1 -or -not (Test-ExactPath $segments[0] $expectedWrapper)) {
                Write-Warning "the NexCabDaemon service does not provably point at $Prefix; leaving the service untouched"
            }
            else {
                $isAdmin = ([Security.Principal.WindowsPrincipal] [Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
                if (-not $isAdmin) {
                    Die 'the NexCabDaemon service is still registered and administrator privileges are required to remove it; re-run this uninstaller from an elevated shell'
                }
                if ($service.Status -ne 'Stopped') {
                    Stop-Service -Name 'NexCabDaemon' -Force -ErrorAction SilentlyContinue
                }
                & sc.exe delete NexCabDaemon | Out-Null
                if ($LASTEXITCODE -ne 0) {
                    Die "sc.exe delete failed with exit code $LASTEXITCODE"
                }
                Write-Host 'removed the NexCabDaemon service registration'
            }
        }
    }
    Write-Host "no program directory at $Prefix; nothing to remove"
}

if (Test-Path -LiteralPath $HomeDir) {
    Write-Host @"
Preserved (never removed by this uninstaller):
  home: $HomeDir
    identity\   node identity key
    config.toml configuration
    services\   local service definitions
    data\       SQLite database and instance lock
    logs\       daemon logs
    cache\      rebuildable cache
Reinstalling the same version restores the programs; the recorded identity is
reused automatically on the next start.
"@
}
else {
    Write-Host 'no home directory was found to preserve'
}
exit 0
} finally {
    if ($homeLease) { $homeLease.Dispose() }
    $prefixLease.Dispose()
}
