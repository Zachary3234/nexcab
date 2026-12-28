# NexCab offline installer (Windows).
#
# Installs the bundled nexcab.exe/nexcabd.exe into a per-user program
# directory (%LOCALAPPDATA%\Programs\nexcab by default). The program files are
# staged on the same volume as the target, re-verified against the package
# digest list, and cut over by atomic rename: an existing installation is
# renamed aside as a backup, the staged tree is renamed into place, and only
# the backup created by this run is removed afterwards. A failed cutover
# restores the previous installation and preserves the scene; a pre-existing
# backup name is never deleted or overwritten.
#
# Service registration (skipped with -NoService) requires an explicit
# PSCredential for the installing user. Dedicated service accounts are refused
# because this phase cannot prove cross-account home and admin-pipe ACL
# equivalence; LocalSystem and the built-in NT AUTHORITY accounts are refused. Without
# elevation, without credentials, or with a refused account the installer
# fails before writing anything. Registration goes through the WMI/CIM
# Win32_Service.Create method so it works on Windows PowerShell 5.1 as well
# as PowerShell 7. The password is extracted from the PSCredential in memory
# and travels only as a CIM method argument; it is never written to a
# command line, a log, or a manifest.
#
# The install record (.nexcab-install.env) is UTF-8 without BOM; the prefix
# and home values are stored as UTF-8 base64 so non-ASCII characters, spaces
# and quotes round-trip losslessly through the uninstaller and diagnostics.
#
# The home directory (%LOCALAPPDATA%\nexcab\home by default) is only created
# by the daemon; this installer never touches it.
#
# Windows behaviour is verified only on a real Windows host; this script is
# packaging source reviewed by text and syntax checks on other platforms.
# The service logon right, the home ACL, the admin pipe ACL, and the
# BinaryPathName quoting for paths with spaces or non-ASCII characters are
# re-verified on a real Windows host (S5 acceptance).
[CmdletBinding()]
param(
    [string]$Prefix,
    [Alias('Home')][string]$HomeDir,
    [switch]$NoService,
    [System.Management.Automation.PSCredential]$Credential,
    [string]$ArchivePath,
    [string]$ExpectedSha256
)

$ErrorActionPreference = 'Stop'
$Program = 'install.ps1'
$script:ArchiveTempDir = $null

function Remove-ArchiveTemp {
    if ($script:ArchiveTempDir) {
        if (Test-Path -LiteralPath $script:ArchiveTempDir) {
            Remove-Item -LiteralPath $script:ArchiveTempDir -Recurse -Force -ErrorAction SilentlyContinue
        }
        $script:ArchiveTempDir = $null
    }
}

function Die([string]$Message) {
    Remove-ArchiveTemp
    Write-Error "$Program`: error: $Message" -ErrorAction Continue
    exit 1
}

trap {
    Remove-ArchiveTemp
    Write-Error "$Program`: error: $($_.Exception.Message)" -ErrorAction Continue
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
$packageDir = $srcDir

# Optional external digest gate: verify a trusted SHA-256 obtained
# out-of-band before reading any package file. Formal distribution packages
# must be verified this way (or against their external .sha256 file) before
# installation. When an archive is supplied it is the trusted content source:
# the archive is first copied into a fresh temporary directory and the digest
# is checked on that controlled copy. Every later step (zip validation,
# extraction, helper loading and staging copies) uses only that controlled
# copy and its extracted tree; the original archive path is never reopened
# after the copy and the executing script directory's contents are never
# loaded or used, including in elevated service registration. The install.ps1
# entry itself must come from a trusted channel (or a trusted distribution
# package). The controlled extraction tree is kept until the install finishes
# (or fails) and is then removed.
if ($ArchivePath -or $ExpectedSha256) {
    if (-not $ArchivePath -or -not $ExpectedSha256) {
        Die '-ArchivePath and -ExpectedSha256 must be used together'
    }
    if ($ExpectedSha256 -notmatch '^[0-9a-fA-F]{64}$') {
        Die '-ExpectedSha256 must be 64 hexadecimal characters'
    }
    if (-not (Test-Path -LiteralPath $ArchivePath -PathType Leaf)) {
        Die "archive not found: $ArchivePath"
    }
    $archiveItem = Get-Item -LiteralPath $ArchivePath -Force
    if (($archiveItem.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) {
        Die "archive is a symlink or reparse point; refusing: $ArchivePath"
    }
    $script:ArchiveTempDir = Join-Path ([System.IO.Path]::GetTempPath()) ('nexcab-install-' + [guid]::NewGuid().ToString('N'))
    try {
        New-Item -ItemType Directory -Force -Path $script:ArchiveTempDir | Out-Null
        $tempRootFull = [System.IO.Path]::GetFullPath($script:ArchiveTempDir).TrimEnd('\')
        $tempPrefix = $tempRootFull + '\'
        $archiveCopy = Join-Path $tempRootFull 'archive.zip'
        Copy-Item -LiteralPath $ArchivePath -Destination $archiveCopy -Force
        $archiveCopyItem = Get-Item -LiteralPath $archiveCopy -Force
        if (($archiveCopyItem.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) {
            Die "controlled archive copy is a symlink or reparse point; refusing: $archiveCopy"
        }
        $archiveSha = (Get-FileHash -LiteralPath $archiveCopy -Algorithm SHA256).Hash.ToLowerInvariant()
        $expectedLower = $ExpectedSha256.ToLowerInvariant()
        if ($archiveSha -ne $expectedLower) {
            Die "external archive SHA-256 mismatch: expected $expectedLower, got $archiveSha; nothing was installed"
        }
        Write-Host "external archive digest verified: $archiveSha"
        $extractDir = Join-Path $tempRootFull 'package'
        $extractRootFull = [System.IO.Path]::GetFullPath($extractDir).TrimEnd('\')
        $extractPrefix = $extractRootFull + '\'
        Add-Type -AssemblyName System.IO.Compression.FileSystem
        $zip = [System.IO.Compression.ZipFile]::OpenRead($archiveCopy)
        try {
            foreach ($entry in $zip.Entries) {
                $name = $entry.FullName
                if ([string]::IsNullOrEmpty($name)) {
                    Die 'archive contains an empty member name; nothing was installed'
                }
                if ($name.Contains('\') -or $name.StartsWith('/') -or $name -match '^[A-Za-z]:' -or $name -match '(^|/)\.\.(/|$)' -or $name -match '(^|/)\.(/|$)' -or $name -match '[\x00-\x1f]') {
                    Die "unsafe archive member path: $name; nothing was installed"
                }
                $unixMode = ($entry.ExternalAttributes -shr 16) -band 0xF000
                if ($unixMode -eq 0xA000) {
                    Die "archive contains a symbolic link entry: $name; nothing was installed"
                }
                $entryPath = [System.IO.Path]::GetFullPath((Join-Path $extractRootFull ($name -replace '/', '\')))
                if (-not $entryPath.StartsWith($extractPrefix, [System.StringComparison]::OrdinalIgnoreCase)) {
                    Die "archive member escapes the temporary extraction directory: $name; nothing was installed"
                }
            }
        }
        finally {
            $zip.Dispose()
        }
        Expand-Archive -LiteralPath $archiveCopy -DestinationPath $extractRootFull -Force
        foreach ($item in (Get-ChildItem -LiteralPath $extractRootFull -Recurse -Force)) {
            if (($item.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) {
                Die "archive extraction produced a symlink or reparse point: $($item.FullName); nothing was installed"
            }
            $itemFull = [System.IO.Path]::GetFullPath($item.FullName)
            if (-not $itemFull.StartsWith($extractPrefix, [System.StringComparison]::OrdinalIgnoreCase)) {
                Die "archive extraction escaped the temporary directory: $($item.FullName); nothing was installed"
            }
        }
        $packageDir = $extractRootFull
        Write-Host 'controlled archive copy extracted and verified'
    }
    catch {
        Die "the verified archive could not be extracted and bound to the script directory: $($_.Exception.Message); nothing was installed"
    }
}

$commonPath = Join-Path $packageDir 'common.ps1'

if (-not $Prefix) {
    $base = if ($env:LOCALAPPDATA) { $env:LOCALAPPDATA } else { Join-Path $env:USERPROFILE 'AppData\Local' }
    $Prefix = Join-Path $base 'Programs\nexcab'
}
if (-not $HomeDir) {
    $base = if ($env:LOCALAPPDATA) { $env:LOCALAPPDATA } else { Join-Path $env:USERPROFILE 'AppData\Local' }
    $HomeDir = Join-Path $base 'nexcab\home'
}
foreach ($path in @($Prefix, $HomeDir)) {
    if ($path.Contains('"')) {
        Die "paths used in the service registration must not contain double quotes: $path"
    }
}

$manifestPath = Join-Path $packageDir 'manifest.json'
Assert-PlainFile $manifestPath 'manifest.json'

# Pre-load integrity gate: verify the package manifest, SHA256SUMS and the
# helper itself BEFORE dot-sourcing any package-provided PowerShell code.
# Only built-in file/hash cmdlets and plain parsing are used here.
$sumsPath = Join-Path $packageDir 'SHA256SUMS'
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
    $target = Join-Path $packageDir ($relPath -replace '/', '\')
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

$manifest = Get-Content -LiteralPath $manifestPath -Raw | ConvertFrom-Json
if ($manifest.platform -ne 'windows') { Die "package platform is '$($manifest.platform)', expected windows" }
$packageVersion = $manifest.version

# Refuse to overwrite a program directory that is not provably ours.
$installedVersion = $null
$Prefix = Assert-NexcabCanonicalWindowsPath $Prefix
$HomeDir = Assert-NexcabCanonicalWindowsPath $HomeDir
$prefixLease = Open-NexcabPrefixLease $Prefix
$homeLease = $null
try {
$recordPath = Join-Path $Prefix '.nexcab-install.env'
if (Test-Path -LiteralPath $Prefix) {
    if (-not (Test-Path -LiteralPath $recordPath -PathType Leaf)) {
        Die "$Prefix exists but was not installed by the nexcab installer; refusing to overwrite"
    }
    $record = @{}
    foreach ($line in [System.IO.File]::ReadAllLines($recordPath, [System.Text.Encoding]::UTF8)) {
        if ($line -match '^([A-Z0-9_]+)=(.*)$') { $record[$Matches[1]] = $Matches[2] }
    }
    # Older records quoted the value; strip surrounding quotes so a
    # pre-existing install is still recognised as the same version.
    $installedVersion = ([string]$record['NEXCAB_VERSION']).Trim("'")
    if ($installedVersion -and $installedVersion -ne $packageVersion) {
        Die "a different version ($installedVersion) is already installed; this installer refuses cross-version replacement, use the upgrade tool"
    }
}

if ($record -and $record['NEXCAB_PREFIX_B64']) {
    $recordPrefix = Assert-NexcabCanonicalWindowsPath ([Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($record['NEXCAB_PREFIX_B64'])))
    if (![string]::Equals($recordPrefix,$Prefix,[StringComparison]::OrdinalIgnoreCase)) { Die 'the recorded prefix differs from the installed prefix' }
}
if ($record -and $record['NEXCAB_HOME_B64']) {
    $existingHome = Assert-NexcabCanonicalWindowsPath ([Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($record['NEXCAB_HOME_B64'])))
    if (-not (Test-ExactPath $existingHome $HomeDir)) { Die 'the recorded home must match the requested home' }
}
$homeLease = Open-NexcabExistingHomeLease $HomeDir

# Service prerequisites are validated before anything is written: a half
# registered service or a silent LocalSystem fallback is never acceptable.
$isAdmin = ([Security.Principal.WindowsPrincipal] [Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
$serviceExe = Join-Path $Prefix 'NexCabService.exe'
$daemonExe = Join-Path $Prefix 'bin\nexcabd.exe'
if (-not $NoService) {
    if (-not $Credential) {
        Die 'service registration requires an explicit -Credential (PSCredential) naming the installing user only (dedicated cross-account service accounts are refused because home/admin-pipe ACL equivalence cannot be proven); LocalSystem and the built-in NT AUTHORITY accounts are refused; re-run with -Credential from an elevated shell, or with -NoService for a program-only install'
    }
    $accountName = $Credential.UserName
    if ([string]::IsNullOrWhiteSpace($accountName)) {
        Die 'the service credential carries an empty user name'
    }
    if (Test-BuiltinServiceAccount $accountName) {
        Die "refusing to register the service as the built-in account '$accountName'; the daemon must run as the installing user so the home directory and admin pipe ACL stay owner-consistent"
    }
    $currentUser = [Security.Principal.WindowsIdentity]::GetCurrent().Name
    if (-not [string]::Equals($accountName, $currentUser, [System.StringComparison]::OrdinalIgnoreCase)) {
        Die "refusing dedicated service account '$accountName': this phase supports only the installing user '$currentUser' because cross-account home/pipe ACL equivalence cannot be proven; use the installing user's credential or -NoService"
    }
    if (-not $isAdmin) {
        Die 'registering the Windows service requires an elevated shell; nothing was installed. Re-run elevated with -Credential, or use -NoService for a program-only install.'
    }
    $existingService = Get-Service -Name 'NexCabDaemon' -ErrorAction SilentlyContinue
    if ($existingService) {
        Die 'a service named NexCabDaemon already exists; refusing to re-register over it; use the upgrade tool or uninstall first'
    }
}

# Stage on the same volume as the target so the cutover is an atomic rename.
$stageParent = Split-Path -Parent $Prefix
if (-not (Test-Path -LiteralPath $stageParent)) {
    New-Item -ItemType Directory -Force -Path $stageParent | Out-Null
}
$stage = Join-Path $stageParent ('.nexcab-stage-' + [guid]::NewGuid().ToString('N'))
New-NexcabPrivateDirectory $stage
New-Item -ItemType Directory -Force -Path (Join-Path $stage 'bin') | Out-Null
New-Item -ItemType Directory -Force -Path (Join-Path $stage 'service') | Out-Null

function Discard-Stage {
    # Only this run's staging copy is ever removed here.
    if (Test-Path -LiteralPath $stage) {
        Remove-Item -LiteralPath $stage -Recurse -Force -ErrorAction SilentlyContinue
    }
}

Copy-Item -LiteralPath (Join-Path $packageDir 'bin\nexcab.exe') -Destination (Join-Path $stage 'bin\nexcab.exe')
Copy-Item -LiteralPath (Join-Path $packageDir 'bin\nexcabd.exe') -Destination (Join-Path $stage 'bin\nexcabd.exe')
Copy-Item -LiteralPath (Join-Path $packageDir 'NexCabService.cs') -Destination (Join-Path $stage 'NexCabService.cs')
Copy-Item -LiteralPath (Join-Path $packageDir 'nexcab-service.ps1') -Destination (Join-Path $stage 'service\nexcab-service.ps1')
Copy-Item -LiteralPath (Join-Path $packageDir 'common.ps1') -Destination (Join-Path $stage 'service\common.ps1')
Copy-Item -LiteralPath (Join-Path $packageDir 'diagnose.ps1') -Destination (Join-Path $stage 'service\diagnose.ps1')
Copy-Item -LiteralPath (Join-Path $packageDir 'manifest.json') -Destination (Join-Path $stage 'manifest.json')

# Re-verify the staged binaries against the package digest list.
foreach ($rel in @('bin/nexcab.exe', 'bin/nexcabd.exe')) {
    $staged = Join-Path $stage ($rel -replace '/', '\')
    $expectedDigest = $sums[$rel]
    $actualDigest = (Get-FileHash -LiteralPath $staged -Algorithm SHA256).Hash.ToLowerInvariant()
    if (-not $expectedDigest -or $actualDigest -ne $expectedDigest.ToLowerInvariant()) {
        Discard-Stage
        Die "staged file $rel failed re-verification"
    }
}

# Install record used by the uninstaller to prove ownership. The prefix and
# home can carry arbitrary user paths, so they are stored as UTF-8 base64 to
# round-trip losslessly (non-ASCII characters, spaces, quotes); the file
# itself is UTF-8 without BOM and every reader decodes it explicitly.
$recordLines = [string[]]@(
    ('NEXCAB_VERSION=' + $packageVersion),
    ('NEXCAB_PREFIX_B64=' + [Convert]::ToBase64String([System.Text.Encoding]::UTF8.GetBytes($Prefix))),
    ('NEXCAB_HOME_B64=' + [Convert]::ToBase64String([System.Text.Encoding]::UTF8.GetBytes($HomeDir))),
    ('NEXCAB_SERVICE=' + $(if ($NoService) { 'none' } else { 'NexCabDaemon' }))
)
[System.IO.File]::WriteAllLines(
    (Join-Path $stage '.nexcab-install.env'),
    $recordLines,
    (New-Object System.Text.UTF8Encoding($false)))

# Compile the SCM service wrapper with the built-in .NET Framework compiler
# inside the staging directory, so the final program directory only ever
# appears through the atomic cutover. System.dll provides
# System.Diagnostics.EventLog, which the wrapper uses for startup failures.
$stagedServiceExe = Join-Path $stage 'NexCabService.exe'
$cscCandidates = @(
    (Join-Path $env:WINDIR 'Microsoft.NET\Framework64\v4.0.30319\csc.exe'),
    (Join-Path $env:WINDIR 'Microsoft.NET\Framework\v4.0.30319\csc.exe')
)
$csc = $cscCandidates | Where-Object { Test-Path -LiteralPath $_ } | Select-Object -First 1
$serviceCompiled = $false
if ($csc -and !$NoService) {
    $refDir = Split-Path -Parent $csc
    $refs = @(
        (Join-Path $refDir 'System.ServiceProcess.dll'),
        (Join-Path $refDir 'System.dll')
    ) | Where-Object { Test-Path -LiteralPath $_ }
    $cscArgs = @('/target:exe')
    foreach ($ref in $refs) { $cscArgs += "/reference:$ref" }
    $cscArgs += "/out:$stagedServiceExe"
    $cscArgs += (Join-Path $stage 'NexCabService.cs')
    & $csc @cscArgs
    if ($LASTEXITCODE -eq 0 -and (Test-Path -LiteralPath $stagedServiceExe)) { $serviceCompiled = $true }
}
if (-not $serviceCompiled) {
    if (-not $NoService) {
        Discard-Stage
        Die 'could not compile the service wrapper with the system C# compiler; nothing was installed. Repair the .NET Framework installation, or install with -NoService.'
    }
}

# Atomic cutover: rename any existing installation aside, rename the stage
# into place, then remove only the backup this run created.
$backup = $Prefix + '.old'
$backupMade = $false
if (Test-Path -LiteralPath $Prefix) {
    if (Test-Path -LiteralPath $backup) {
        Discard-Stage
        Die "$backup already exists; refusing to delete or overwrite it; resolve it manually, then re-run"
    }
    try {
        Rename-Item -LiteralPath $Prefix -NewName (Split-Path -Leaf $backup) -ErrorAction Stop
    }
    catch {
        Discard-Stage
        Die "cannot move the previous installation aside: $($_.Exception.Message)"
    }
    $backupMade = $true
}
$cutoverFailed = $false
try {
    Move-Item -LiteralPath $stage -Destination $Prefix -ErrorAction Stop
}
catch {
    $cutoverFailed = $true
}
if ($cutoverFailed) {
    Discard-Stage
    if ($backupMade) {
        if (-not (Test-Path -LiteralPath $Prefix)) {
            try {
                Rename-Item -LiteralPath $backup -NewName (Split-Path -Leaf $Prefix) -ErrorAction Stop
            }
            catch {
                Die "cannot move the staged installation into place, and the previous installation could not be restored from $backup; both copies are preserved"
            }
        }
        else {
            Die "cannot move the staged installation into place; $Prefix exists and $backup was left untouched; resolve it manually"
        }
    }
    Die 'cannot move the staged installation into place'
}
if ($backupMade) {
    Remove-Item -LiteralPath $backup -Recurse -Force -ErrorAction SilentlyContinue
}

# Register the service with the explicit account; the daemon path and home
# are passed as quoted arguments so the wrapper never derives them itself.
# Registration goes through the WMI/CIM Win32_Service.Create method, which
# is available on Windows PowerShell 5.1 and later (the credential-carrying
# service cmdlet requires PowerShell 7 and is not used here).
$serviceRegistered = $false
if (-not $NoService) {
    if (-not $serviceCompiled) {
        Die 'internal error: the service wrapper was not compiled but registration was requested'
    }
    $binPath = '"' + $serviceExe + '" "' + $daemonExe + '" "' + $HomeDir + '"'
    $plainPassword = $null
    $createResult = $null
    try {
        # The password is extracted from the PSCredential in memory and only
        # ever travels as a CIM method argument to the local SCM provider; it
        # never appears on a command line, in a log, or in a manifest.
        $plainPassword = $Credential.GetNetworkCredential().Password
        $createResult = Invoke-CimMethod -ClassName Win32_Service -MethodName Create -Arguments @{
            Name             = 'NexCabDaemon'
            DisplayName      = 'NexCab Daemon'
            PathName         = $binPath
            ServiceType      = 'Own Process'
            ErrorControl     = 'Normal'
            StartMode        = 'Manual'
            DesktopInteract  = $false
            StartName        = $Credential.UserName
            StartPassword    = $plainPassword
        } -ErrorAction Stop
    }
    catch {
        $plainPassword = $null
        Die "service registration failed: $($_.Exception.Message); the program files are installed but the service is NOT registered; check the account service logon right (SeServiceLogonRight) and register from an elevated shell"
    }
    $plainPassword = $null
    if (-not $createResult -or $createResult.ReturnValue -ne 0) {
        $returnValue = if ($createResult) { $createResult.ReturnValue } else { 'unavailable' }
        Die "service registration failed: Win32_Service.Create returned $returnValue; the program files are installed but the service is NOT registered; check the account service logon right (SeServiceLogonRight) and register from an elevated shell"
    }
    # Wait until the SCM reports the new service so a half-completed
    # registration is never reported as success.
    $serviceAppeared = $false
    $deadline = (Get-Date).AddSeconds(15)
    while ((Get-Date) -lt $deadline) {
        if (Get-Service -Name 'NexCabDaemon' -ErrorAction SilentlyContinue) {
            $serviceAppeared = $true
            break
        }
        Start-Sleep -Milliseconds 500
    }
    if (-not $serviceAppeared) {
        Die 'the service creation call succeeded but NexCabDaemon did not appear; the program files are installed but the service state is unverified; check the SCM and the account service logon right (SeServiceLogonRight)'
    }
    $serviceRegistered = $true
}

$serviceSummary = 'not registered'
if ($serviceRegistered) {
    $serviceSummary = "registered as NexCabDaemon running as $($Credential.UserName) with manual start; verify the service logon right, the home ACL and the admin pipe ACL on this host"
}
Write-Host @"
NexCab $packageVersion installed.

  programs:  $Prefix\bin\nexcab.exe, $Prefix\bin\nexcabd.exe
  service:   $Prefix\service\nexcab-service.ps1 <start|stop|status|enable|disable|diagnose>
  diagnose:  $Prefix\service\diagnose.ps1
  home:      $HomeDir (created by the daemon on first start; not touched by this installer)
  service:   $serviceSummary

Foreground use: & '$Prefix\bin\nexcabd.exe' --home '$HomeDir'
"@

Remove-ArchiveTemp

} finally {
    if ($homeLease) { $homeLease.Dispose() }
    $prefixLease.Dispose()
}
