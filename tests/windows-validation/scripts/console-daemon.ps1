# Standard console-lifecycle helper for nexcabd on Windows.
#
# Windows graceful shutdown needs a console and a targeted CTRL_BREAK_EVENT.
# -Action Run blocks while the daemon runs (run this script from a long-lived
# SSH/CI background session). -Action Status performs the management status
# RPC with the same instance environment. -Action Stop attaches to the
# daemon's console and sends CTRL_BREAK_EVENT to its process group.
param(
    [Parameter(Mandatory = $true)][ValidateSet('Run', 'Stop', 'Status')][string]$Action,
    [string]$DaemonExe = '',
    [string]$CliExe = '',
    [string]$HomeDir = '',
    [string]$WorkDir = '',
    [string]$InstanceName = '',
    [string[]]$EnvPairs = @(),
    [int]$StopTimeoutSeconds = 10
)
$ErrorActionPreference = 'Stop'

function Resolve-AbsPath([string]$Path) {
    if ([string]::IsNullOrWhiteSpace($Path)) { throw 'path argument must not be empty' }
    if ([System.IO.Path]::IsPathRooted($Path)) { return [System.IO.Path]::GetFullPath($Path) }
    $location = Get-Location
    if ($location.Provider.Name -ne 'FileSystem') { throw "current location is not a file system path: $($location.Path)" }
    return [System.IO.Path]::GetFullPath((Join-Path $location.ProviderPath $Path))
}

function Set-InstanceEnvironment {
    if ($InstanceName) {
        if ($InstanceName -notmatch '^[A-Za-z0-9._-]+$') { throw "invalid InstanceName: $InstanceName" }
        $env:USERNAME = $InstanceName
    }
    foreach ($pair in $EnvPairs) {
        if ($pair -notmatch '^([A-Za-z_][A-Za-z0-9_]*)=(.*)$') { throw "invalid EnvPairs entry: $pair" }
        [System.Environment]::SetEnvironmentVariable($Matches[1], $Matches[2], 'Process')
    }
}

if (-not $WorkDir) { throw 'WorkDir is required' }
$work = Resolve-AbsPath $WorkDir
$pidFile = Join-Path $work 'daemon.pid'
$exitFile = Join-Path $work 'daemon.exit'
$stdoutFile = Join-Path $work 'daemon.stdout.log'
$stderrFile = Join-Path $work 'daemon.stderr.log'
$wrapperFile = Join-Path $work 'run-daemon.cmd'

switch ($Action) {
    'Status' {
        if (-not $CliExe) { throw 'CliExe is required for Status' }
        $cli = Resolve-AbsPath $CliExe
        if (-not (Test-Path -LiteralPath $cli -PathType Leaf)) { throw "CliExe not found: $cli" }
        Set-InstanceEnvironment
        & $cli status
        exit $LASTEXITCODE
    }
    'Run' {
        if (-not $DaemonExe -or -not $HomeDir) { throw 'DaemonExe and HomeDir are required for Run' }
        $daemon = Resolve-AbsPath $DaemonExe
        $homePath = Resolve-AbsPath $HomeDir
        if (-not (Test-Path -LiteralPath $daemon -PathType Leaf)) { throw "DaemonExe not found: $daemon" }
        if (-not (Test-Path -LiteralPath $homePath -PathType Container)) { throw "HomeDir not found: $homePath" }
        New-Item -ItemType Directory -Force -Path $work | Out-Null
        $lines = New-Object System.Collections.Generic.List[string]
        $lines.Add('@echo off')
        if ($InstanceName) {
            if ($InstanceName -notmatch '^[A-Za-z0-9._-]+$') { throw "invalid InstanceName: $InstanceName" }
            $lines.Add("set USERNAME=$InstanceName")
        }
        foreach ($pair in $EnvPairs) {
            if ($pair -notmatch '^([A-Za-z_][A-Za-z0-9_]*)=(.*)$') { throw "invalid EnvPairs entry: $pair" }
            if ($pair -match '[\r\n"]') { throw 'EnvPairs must not contain quotes or newlines' }
            $lines.Add('set "' + $pair + '"')
        }
        $lines.Add('"' + $daemon + '" --home "' + $homePath + '" > "' + $stdoutFile + '" 2> "' + $stderrFile + '"')
        $lines.Add('set "DAEMON_EXIT=%ERRORLEVEL%"')
        $lines.Add('> "' + $exitFile + '" echo %DAEMON_EXIT%')
        $lines.Add('exit /b %DAEMON_EXIT%')
        [System.IO.File]::WriteAllText($wrapperFile, (($lines -join "`r`n") + "`r`n"), [System.Text.Encoding]::Default)
        foreach ($stale in @($pidFile, $exitFile)) { if (Test-Path -LiteralPath $stale) { Remove-Item -LiteralPath $stale -Force } }
        $driverSource = Join-Path $PSScriptRoot 'ConsoleDaemonDriver.cs'
        if (-not ([System.Management.Automation.PSTypeName]'ConsoleDaemonDriver').Type) {
            Add-Type -TypeDefinition (Get-Content -LiteralPath $driverSource -Raw)
        }
        $shell = if ($env:ComSpec) { $env:ComSpec } else { 'cmd.exe' }
        $code = [ConsoleDaemonDriver]::Run($shell, '/d /c "' + $wrapperFile + '"', $pidFile)
        Write-Output "DAEMON_EXIT_CODE=$code"
        if (Test-Path -LiteralPath $pidFile) { Write-Output "DAEMON_PID=$(Get-Content -LiteralPath $pidFile -Raw)" }
        exit $code
    }
    'Stop' {
        if (-not (Test-Path -LiteralPath $pidFile -PathType Leaf)) { throw "pid file not found: $pidFile" }
        $pidText = (Get-Content -LiteralPath $pidFile -Raw).Trim()
        $daemonPid = 0
        if (-not [uint32]::TryParse($pidText, [ref]$daemonPid)) { throw "invalid daemon pid: $pidText" }
        $driverSource = Join-Path $PSScriptRoot 'ConsoleDaemonDriver.cs'
        if (-not ([System.Management.Automation.PSTypeName]'ConsoleDaemonDriver').Type) {
            Add-Type -TypeDefinition (Get-Content -LiteralPath $driverSource -Raw)
        }
        $rc = [ConsoleDaemonDriver]::Stop($daemonPid, $StopTimeoutSeconds * 1000)
        if ($rc -ne 0) { throw "Stop failed or timed out (code $rc) for pid $daemonPid" }
        if (Test-Path -LiteralPath $exitFile) {
            Write-Output "DAEMON_EXIT_CODE=$((Get-Content -LiteralPath $exitFile -Raw).Trim())"
        }
        Write-Output ("STOPPED_PID=" + $daemonPid)
        exit 0
    }
}
