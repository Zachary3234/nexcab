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
    # Resolve every input path before changing directory so relative arguments
    # are not re-resolved against SrcDir after Push-Location.
    $srcPath = (Resolve-Path -LiteralPath $SrcDir -ErrorAction Stop).ProviderPath.TrimEnd('\', '/')
    $cargoHomePath = [System.IO.Path]::GetFullPath($CargoHome)
    $targetDirPath = [System.IO.Path]::GetFullPath($TargetDir)
    $logDirPath = [System.IO.Path]::GetFullPath($LogDir)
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
        foreach ($step in $steps) {
            $name = $step[0]
            $arguments = $step[1]
            & cargo @arguments *> (Join-Path $logDirPath "native-$name.log")
            $code = $LASTEXITCODE
            if ($null -eq $code) {
                throw "native step $name did not report an exit code"
            }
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
