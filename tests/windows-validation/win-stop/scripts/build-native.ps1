# Native Windows build and test driver for the graceful-shutdown probe.
param(
    [Parameter(Mandatory = $true)][string]$SrcDir,
    [Parameter(Mandatory = $true)][string]$CargoHome,
    [Parameter(Mandatory = $true)][string]$TargetDir,
    [Parameter(Mandatory = $true)][string]$LogDir
)
$ErrorActionPreference = 'Stop'

function Resolve-CurrentPath([string]$Path) {
    if ([string]::IsNullOrWhiteSpace($Path)) {
        throw 'path argument must not be empty'
    }
    if ([System.IO.Path]::IsPathRooted($Path)) {
        return [System.IO.Path]::GetFullPath($Path)
    }
    $location = Get-Location
    if ($location.Provider.Name -ne 'FileSystem') {
        throw "current PowerShell location is not a file system path: $($location.Path)"
    }
    return [System.IO.Path]::GetFullPath((Join-Path $location.ProviderPath $Path))
}

try {
    if (-not (Test-Path -LiteralPath $SrcDir -PathType Container)) {
        throw "SrcDir is not an existing directory: $SrcDir"
    }
    # Resolve every input path against the current PowerShell file system
    # location before changing directory; [IO.Path]::GetFullPath alone uses
    # the process start directory in Windows PowerShell 5.1.
    $srcPath = (Resolve-Path -LiteralPath $SrcDir -ErrorAction Stop).ProviderPath.TrimEnd('\', '/')
    $cargoHomePath = Resolve-CurrentPath $CargoHome
    $targetDirPath = Resolve-CurrentPath $TargetDir
    $logDirPath = Resolve-CurrentPath $LogDir
    $env:CARGO_HOME = $cargoHomePath
    $env:CARGO_TARGET_DIR = $targetDirPath
    $env:CARGO_NET_OFFLINE = 'true'
    New-Item -ItemType Directory -Force -Path $logDirPath | Out-Null
    Push-Location -LiteralPath $srcPath -ErrorAction Stop
    try {
        $current = (Get-Location).ProviderPath.TrimEnd('\', '/')
        if (-not [string]::Equals($current, $srcPath, [System.StringComparison]::OrdinalIgnoreCase)) {
            throw "failed to switch directory to SrcDir: current=$current expected=$srcPath"
        }
        $steps = @(
            @('fmt', @('fmt', '--all', '--', '--check')),
            @('check', @('check', '--workspace', '--locked')),
            @('clippy', @('clippy', '--workspace', '--all-targets', '--locked', '--', '-D', 'warnings')),
            @('build', @('build', '--workspace', '--locked')),
            @('build-bin', @('build', '--locked', '-p', 'nexcab-daemon', '--bin', 'nexcabd')),
            @('test-build', @('test', '--workspace', '--locked', '--no-run')),
            @('test', @('test', '--workspace', '--locked', '--no-fail-fast'))
        )
        $cargoCommand = Get-Command cargo -CommandType Application -ErrorAction Stop | Select-Object -First 1
        $cargoPath = $cargoCommand.Source
        foreach ($step in $steps) {
            $name = $step[0]
            $arguments = $step[1]
            $logPath = Join-Path $logDirPath "native-$name.log"
            # Old Windows PowerShell can write empty logs and report false
            # failures when native cargo output is redirected with `*>`.
            # Let cmd.exe perform file redirection and wait on its exit code.
            $argLine = ($arguments | ForEach-Object {
                if ($_ -match '[\s"]') { '"' + ($_ -replace '"', '\"') + '"' } else { $_ }
            }) -join ' '
            $cmdLine = '/d /s /c ""' + $cargoPath + '" ' + $argLine + ' > "' + $logPath + '" 2>&1"'
            $psi = New-Object System.Diagnostics.ProcessStartInfo
            $psi.FileName = if ($env:ComSpec) { $env:ComSpec } else { 'cmd.exe' }
            $psi.Arguments = $cmdLine
            $psi.WorkingDirectory = $srcPath
            $psi.UseShellExecute = $false
            $process = New-Object System.Diagnostics.Process
            $process.StartInfo = $psi
            [void]$process.Start()
            $process.WaitForExit()
            $code = $process.ExitCode
            Write-Output "STEP $name EXIT=$code"
            if ($code -ne 0) {
                throw "native step $name failed with exit $code"
            }
        }
        $daemon = Join-Path $targetDirPath 'debug\nexcabd.exe'
        $cli = Join-Path $targetDirPath 'debug\nexcab.exe'
        foreach ($file in @($daemon, $cli)) {
            if (Test-Path -LiteralPath $file) {
                Write-Output "BIN $file SHA256=$((Get-FileHash -Algorithm SHA256 -LiteralPath $file).Hash.ToLower())"
            }
        }
    } finally {
        Pop-Location
    }
} catch {
    [Console]::Error.WriteLine("build-native failed: $($_.Exception.Message)")
    exit 1
}
