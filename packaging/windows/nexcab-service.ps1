# NexCab service control (Windows SCM).
#
# Controls the NexCabDaemon service through the built-in service tooling.
# Service control requires elevation for start/stop/enable/disable; status and
# diagnose work without elevation. Never escalates silently.
#
# Before start/stop/enable/disable the script verifies that the registered
# service image path points at this installation's wrapper by exact
# comparison (never a substring check); a service that does not belong to
# this installation is refused. Status is a read-only query and is never
# gated by this check.
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true, Position = 0)]
    [ValidateSet('start', 'stop', 'status', 'enable', 'disable', 'diagnose')]
    [string]$Action
)

$ErrorActionPreference = 'Stop'
$Program = 'nexcab-service.ps1'

function Assert-PlainFile([string]$Path, [string]$Label) {
    $item = $null
    try { $item = Get-Item -LiteralPath $Path -Force -ErrorAction Stop } catch { $item = $null }
    if (-not $item) { Write-Error "$Program`: error: $Label is missing: $Path"; exit 1 }
    if ($item.PSIsContainer) { Write-Error "$Program`: error: $Label is not a regular file: $Path"; exit 1 }
    if (($item.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) {
        Write-Error "$Program`: error: $Label is a symlink or reparse point; refusing: $Path"
        exit 1
    }
}

$self = Split-Path -Parent $MyInvocation.MyCommand.Path
$programDir = Split-Path -Parent $self
$commonPath = Join-Path $self 'common.ps1'

# Verify the installed helper against the installed package manifest before
# dot-sourcing it. No package-provided code runs before this check.
$manifestPath = Join-Path $programDir 'manifest.json'
Assert-PlainFile $manifestPath 'manifest.json'
$manifest = Get-Content -LiteralPath $manifestPath -Raw | ConvertFrom-Json
$commonEntry = @($manifest.files | Where-Object { $_.path -eq 'common.ps1' }) | Select-Object -First 1
if (-not $commonEntry -or -not $commonEntry.sha256) {
    Write-Error "$Program`: error: manifest.json does not record common.ps1; refusing to load the package helper"
    exit 1
}
Assert-PlainFile $commonPath 'common.ps1'
$commonDigest = (Get-FileHash -LiteralPath $commonPath -Algorithm SHA256).Hash.ToLowerInvariant()
if ($commonDigest -ne ([string]$commonEntry.sha256).ToLowerInvariant()) {
    Write-Error "$Program`: error: common.ps1 digest does not match manifest.json; refusing to load the package helper"
    exit 1
}
. $commonPath

function Require-Admin {
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = New-Object Security.Principal.WindowsPrincipal($identity)
    if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
        Write-Error "$Program`: error: administrator privileges are required for service control; run from an elevated shell"
        exit 1
    }
}

function Assert-StartAllowed([string[]]$Segments) {
    $prefix = Assert-NexcabCanonicalWindowsPath $programDir
    $homeDir = (Read-NexcabInstallRecord $prefix).HomeDir
    $daemon = Join-Path $prefix 'bin\nexcabd.exe'
    if ($Segments.Count -ne 3 -or -not (Test-ExactPath $Segments[1] $daemon) -or
        -not (Test-ExactPath $Segments[2] $homeDir)) {
        throw 'The registered daemon and home must match the install record'
    }
    $guard = Assert-NexcabCanonicalWindowsPath (Join-Path $homeDir 'data\.nexcab-upgrade-incomplete')
    if ([NexCabCanonicalPath]::Inspect($guard) -ge 0) {
        throw "An incomplete upgrade prevents starting or enabling the service: $guard"
    }
    $daemonEntries = @($manifest.files | Where-Object { $_.path -ceq 'bin/nexcabd.exe' })
    if ($daemonEntries.Count -ne 1) { throw 'The install manifest does not identify a unique ledger checker' }
    Assert-NexcabCompletedLedger $prefix $daemon $daemonEntries[0].sha256
}

function Assert-OwnedService {
    # Only a service whose image path provably is this installation's
    # wrapper may be started, stopped, enabled or disabled.
    $service = Get-Service -Name 'NexCabDaemon' -ErrorAction SilentlyContinue
    if (-not $service) {
        Write-Error "$Program`: error: the NexCabDaemon service is not registered; run the installer first"
        exit 1
    }
    $serviceInfo = Get-CimInstance -ClassName Win32_Service -Filter "Name='NexCabDaemon'" -ErrorAction SilentlyContinue
    if (-not $serviceInfo) {
        Write-Error "$Program`: error: the NexCabDaemon service image path cannot be read; refusing to control the service"
        exit 1
    }
    $imagePath = [string]$serviceInfo.PathName
    $expectedWrapper = Join-Path $programDir 'NexCabService.exe'
    $segments = @(Split-ServiceCommandLine $imagePath)
    if ($segments.Count -lt 1 -or -not (Test-ExactPath $segments[0] $expectedWrapper)) {
        Write-Error "$Program`: error: the NexCabDaemon service does not point at this installation ($expectedWrapper); refusing to control a foreign service"
        exit 1
    }
    if ($Action -in @('start', 'enable')) { Assert-StartAllowed $segments }
}

switch ($Action) {
    'start' {
        Require-Admin
        Assert-OwnedService
        Start-Service -Name 'NexCabDaemon'
        Write-Host 'started the NexCabDaemon service'
    }
    'stop' {
        Require-Admin
        Assert-OwnedService
        Stop-Service -Name 'NexCabDaemon' -Force
        Write-Host 'stopped the NexCabDaemon service'
    }
    'enable' {
        Require-Admin
        Assert-OwnedService
        Set-Service -Name 'NexCabDaemon' -StartupType Automatic
        Write-Host 'set NexCabDaemon to automatic start'
    }
    'disable' {
        Require-Admin
        Assert-OwnedService
        Set-Service -Name 'NexCabDaemon' -StartupType Disabled
        Write-Host 'disabled automatic start for NexCabDaemon'
    }
    'status' {
        $service = Get-Service -Name 'NexCabDaemon' -ErrorAction SilentlyContinue
        if ($service) {
            $service | Format-List Name, Status, StartType
            # Show the configured service logon account so the operator can
            # verify it is not a built-in system account (LocalSystem and the
            # NT AUTHORITY accounts are refused by the installer).
            $serviceInfo = Get-CimInstance -ClassName Win32_Service -Filter "Name='NexCabDaemon'" -ErrorAction SilentlyContinue
            if ($serviceInfo) {
                $startName = [string]$serviceInfo.StartName
                Write-Host "service logon account: $startName"
                if (Test-BuiltinServiceAccount $startName) {
                    Write-Warning 'the service is registered with a built-in system account; the daemon must run as the installing user so the home directory and admin pipe ACL stay owner-consistent'
                }
            }
        }
        else {
            Write-Host 'the NexCabDaemon service is not registered'
        }
        $cli = Join-Path $programDir 'bin\nexcab.exe'
        if (Test-Path -LiteralPath $cli) {
            Write-Host 'daemon status:'
            & $cli status
        }
    }
    'diagnose' {
        & (Join-Path $self 'diagnose.ps1')
    }
}