# NexCab diagnostics (Windows).
#
# Prints a whitelisted summary only: version, install paths, configuration
# presence, daemon status lines, and log path/size. It never prints tokens,
# invite material, private keys, request bodies, or upstream addresses, and
# never dumps log or configuration contents.
#
# The install record (.nexcab-install.env) is UTF-8; the home value is
# stored as UTF-8 base64 so non-ASCII paths round-trip losslessly.
[CmdletBinding()]
param()

$ErrorActionPreference = 'Continue'

$self = Split-Path -Parent $MyInvocation.MyCommand.Path
$programDir = Split-Path -Parent $self
$recordPath = Join-Path $programDir '.nexcab-install.env'
$homeDir = $null
if (Test-Path -LiteralPath $recordPath -PathType Leaf) {
    foreach ($line in [System.IO.File]::ReadAllLines($recordPath, [System.Text.Encoding]::UTF8)) {
        if ($line -match '^NEXCAB_HOME_B64=(.*)$') {
            try {
                $homeDir = [System.Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($Matches[1]))
            }
            catch {
                $homeDir = $null
            }
        }
    }
}

Write-Host '== NexCab diagnostics =='
Write-Host "program directory: $programDir"
$cli = Join-Path $programDir 'bin\nexcab.exe'
$daemon = Join-Path $programDir 'bin\nexcabd.exe'
if (Test-Path -LiteralPath $cli) {
    Write-Host "cli version: $(& $cli --version 2>$null)"
}
else {
    Write-Host 'cli version: unavailable (bin\nexcab.exe missing)'
}
if (Test-Path -LiteralPath $daemon) {
    Write-Host "daemon version: $(& $daemon --version 2>$null)"
}
else {
    Write-Host 'daemon version: unavailable (bin\nexcabd.exe missing)'
}

if ($homeDir) {
    Write-Host "home: $homeDir"
    if (Test-Path -LiteralPath $homeDir) {
        Write-Host 'home directory: present'
    }
    else {
        Write-Host 'home directory: not created yet (the daemon creates it on first start)'
    }
    $config = Join-Path $homeDir 'config.toml'
    if (Test-Path -LiteralPath $config -PathType Leaf) {
        Write-Host 'config.toml: present (contents are not shown)'
    }
    else {
        Write-Host 'config.toml: not present'
    }
    $log = Join-Path $homeDir 'logs\nexcabd.log'
    if (Test-Path -LiteralPath $log -PathType Leaf) {
        $size = (Get-Item -LiteralPath $log).Length
        Write-Host "log: $log ($size bytes)"
    }
    else {
        Write-Host "log: $log (not present)"
    }
    Write-Host 'daemon status:'
    if (Test-Path -LiteralPath $cli) {
        & $cli status
        if ($LASTEXITCODE -eq 3) {
            Write-Host '  daemon is not running (start the service or run the daemon in a console)'
        }
    }
    else {
        Write-Host '  the CLI is unavailable; reinstall the package'
    }
}
else {
    Write-Host 'home: not recorded by the installer'
}
Write-Host 'diagnostics complete (whitelisted output only; no tokens, keys, or request bodies are printed)'