# Native Windows build and test driver for CAB-008-WIN-STOP.
param(
    [Parameter(Mandatory = $true)][string]$SrcDir,
    [Parameter(Mandatory = $true)][string]$CargoHome,
    [Parameter(Mandatory = $true)][string]$TargetDir,
    [Parameter(Mandatory = $true)][string]$LogDir
)
$ErrorActionPreference = 'Stop'
try {
    if (-not (Test-Path -LiteralPath $SrcDir -PathType Container)) {
        throw "SrcDir is not an existing directory: $SrcDir"
    }
    $env:CARGO_HOME = $CargoHome
    $env:CARGO_TARGET_DIR = $TargetDir
    $env:CARGO_NET_OFFLINE = 'true'
    New-Item -ItemType Directory -Force -Path $LogDir | Out-Null
    Push-Location -LiteralPath $SrcDir -ErrorAction Stop
    try {
        $current = (Get-Location).ProviderPath.TrimEnd('\', '/')
        $expected = (Resolve-Path -LiteralPath $SrcDir -ErrorAction Stop).ProviderPath.TrimEnd('\', '/')
        if (-not [string]::Equals($current, $expected, [System.StringComparison]::OrdinalIgnoreCase)) {
            throw "failed to switch directory to SrcDir: current=$current expected=$expected"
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
        foreach ($step in $steps) {
            $name = $step[0]
            $arguments = $step[1]
            & cargo @arguments *> (Join-Path $LogDir "native-$name.log")
            $code = $LASTEXITCODE
            if ($null -eq $code) {
                throw "native step $name did not report an exit code"
            }
            Write-Output "STEP $name EXIT=$code"
            if ($code -ne 0) {
                throw "native step $name failed with exit $code"
            }
        }
        $daemon = Join-Path $TargetDir 'debug\nexcabd.exe'
        $cli = Join-Path $TargetDir 'debug\nexcab.exe'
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
