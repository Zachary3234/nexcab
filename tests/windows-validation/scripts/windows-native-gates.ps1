# Standard Windows native gate runner for the main Rust workspace.
#
# Resolves all relative paths against the caller's file-system location,
# checks the requested toolchain release and lock fingerprint when supplied,
# runs cargo steps with reliable stdout/stderr capture, records artifact
# hashes, and discovers the product test executable by running `--list`.
param(
    [Parameter(Mandatory = $true)][string]$SrcDir,
    [Parameter(Mandatory = $true)][string]$CargoHome,
    [Parameter(Mandatory = $true)][string]$TargetDir,
    [Parameter(Mandatory = $true)][string]$LogDir,
    [string]$ExpectedRustcRelease = '',
    [string]$LockSha256 = '',
    [switch]$Offline,
    [switch]$SkipFetch,
    [switch]$RunTests,
    [switch]$UsePrebuiltNasm
)
$ErrorActionPreference = 'Stop'

function Resolve-CurrentPath([string]$Path) {
    if ([string]::IsNullOrWhiteSpace($Path)) { throw 'path argument must not be empty' }
    if ([System.IO.Path]::IsPathRooted($Path)) { return [System.IO.Path]::GetFullPath($Path) }
    $location = Get-Location
    if ($location.Provider.Name -ne 'FileSystem') {
        throw "current PowerShell location is not a file system path: $($location.Path)"
    }
    return [System.IO.Path]::GetFullPath((Join-Path $location.ProviderPath $Path))
}

function Invoke-CapturedProcess {
    param(
        [Parameter(Mandatory = $true)][string]$FilePath,
        [string]$Arguments = '',
        [Parameter(Mandatory = $true)][string]$WorkingDirectory,
        [Parameter(Mandatory = $true)][string]$OutPath,
        [Parameter(Mandatory = $true)][string]$ErrPath
    )
    $psi = New-Object System.Diagnostics.ProcessStartInfo
    $psi.FileName = $FilePath
    $psi.Arguments = $Arguments
    $psi.WorkingDirectory = $WorkingDirectory
    $psi.UseShellExecute = $false
    $psi.RedirectStandardOutput = $true
    $psi.RedirectStandardError = $true
    $psi.StandardOutputEncoding = New-Object System.Text.UTF8Encoding($false)
    $psi.StandardErrorEncoding = New-Object System.Text.UTF8Encoding($false)
    $process = New-Object System.Diagnostics.Process
    $process.StartInfo = $psi
    [void]$process.Start()
    $outTask = $process.StandardOutput.ReadToEndAsync()
    $errTask = $process.StandardError.ReadToEndAsync()
    $process.WaitForExit()
    $outText = $outTask.Result
    $errText = $errTask.Result
    [System.IO.File]::WriteAllText($OutPath, $outText, (New-Object System.Text.UTF8Encoding($false)))
    [System.IO.File]::WriteAllText($ErrPath, $errText, (New-Object System.Text.UTF8Encoding($false)))
    return @{
        Code = $process.ExitCode
        Out = $outText
        Err = $errText
    }
}

function Quote-Arg([string]$Value) {
    if ($Value -match '[\s"]') { return '"' + ($Value -replace '"', '\"') + '"' }
    return $Value
}

$summaryLines = New-Object System.Collections.Generic.List[string]
function Add-Summary([string]$Line) {
    $summaryLines.Add($Line) | Out-Null
    Write-Output $Line
}

$resolvedLogDir = $null
try {
    if (-not (Test-Path -LiteralPath $SrcDir -PathType Container)) {
        throw "SrcDir is not an existing directory: $SrcDir"
    }
    $srcPath = (Resolve-Path -LiteralPath $SrcDir -ErrorAction Stop).ProviderPath.TrimEnd('\', '/')
    $cargoHomePath = Resolve-CurrentPath $CargoHome
    $targetDirPath = Resolve-CurrentPath $TargetDir
    $resolvedLogDir = Resolve-CurrentPath $LogDir
    New-Item -ItemType Directory -Force -Path $resolvedLogDir | Out-Null
    $env:CARGO_HOME = $cargoHomePath
    $env:CARGO_TARGET_DIR = $targetDirPath
    if ($Offline) { $env:CARGO_NET_OFFLINE = 'true' } else { Remove-Item Env:CARGO_NET_OFFLINE -ErrorAction SilentlyContinue }
    if ($UsePrebuiltNasm) { $env:AWS_LC_SYS_PREBUILT_NASM = '1' }

    $cargoCommand = Get-Command cargo -CommandType Application -ErrorAction Stop | Select-Object -First 1
    $cargoPath = $cargoCommand.Source
    if (-not $cargoPath.ToLower().EndsWith('.exe')) {
        throw "cargo executable must be an .exe for reliable capture: $cargoPath"
    }
    Add-Summary "CARGO=$cargoPath"
    Add-Summary "SRC=$srcPath"
    Add-Summary "TARGET=$targetDirPath"
    Add-Summary "CARGO_HOME=$cargoHomePath"

    $rustcCommand = Get-Command rustc -CommandType Application -ErrorAction Stop | Select-Object -First 1
    $rustcPath = $rustcCommand.Source
    $rustcResult = Invoke-CapturedProcess -FilePath $rustcPath -Arguments '-vV' -WorkingDirectory $srcPath `
        -OutPath (Join-Path $resolvedLogDir 'toolchain.out.log') -ErrPath (Join-Path $resolvedLogDir 'toolchain.err.log')
    if ($rustcResult.Code -ne 0) { throw "rustc -vV failed with exit $($rustcResult.Code)" }
    $versions = $rustcResult.Out -split "`r?`n"
    $releaseLine = $versions | Where-Object { $_ -like 'release:*' } | Select-Object -First 1
    $hostLine = $versions | Where-Object { $_ -like 'host:*' } | Select-Object -First 1
    Add-Summary "RUSTC=$rustcPath"
    Add-Summary "RUSTC_$($releaseLine -replace '^release:\s*', 'RELEASE=')"
    Add-Summary "RUSTC_$($hostLine -replace '^host:\s*', 'HOST=')"
    if ($ExpectedRustcRelease -and ($releaseLine -ne "release: $ExpectedRustcRelease")) {
        throw "unexpected rustc release: $releaseLine (expected $ExpectedRustcRelease)"
    }

    if ($LockSha256) {
        $lockPath = Join-Path $srcPath 'Cargo.lock'
        if (-not (Test-Path -LiteralPath $lockPath -PathType Leaf)) { throw "Cargo.lock missing: $lockPath" }
        $actual = (Get-FileHash -LiteralPath $lockPath -Algorithm SHA256).Hash.ToLower()
        Add-Summary "LOCK_SHA256=$actual"
        if ($actual -ne $LockSha256.ToLower()) {
            throw "Cargo.lock SHA-256 mismatch: $actual (expected $($LockSha256.ToLower()))"
        }
    }

    $steps = New-Object System.Collections.Generic.List[object]
    if (-not $SkipFetch) { $steps.Add(@('fetch', @('fetch', '--locked'))) }
    $steps.Add(@('fmt', @('fmt', '--all', '--', '--check')))
    $steps.Add(@('check', @('check', '--workspace', '--locked')))
    $steps.Add(@('clippy', @('clippy', '--workspace', '--all-targets', '--locked', '--', '-D', 'warnings')))
    $steps.Add(@('build', @('build', '--workspace', '--locked')))
    $steps.Add(@('build-bin', @('build', '--locked', '-p', 'nexcab-daemon', '--bin', 'nexcabd')))
    $steps.Add(@('test-build', @('test', '--workspace', '--locked', '--no-run')))
    if ($RunTests) { $steps.Add(@('test', @('test', '--workspace', '--locked'))) }

    foreach ($step in $steps) {
        $name = $step[0]
        $arguments = $step[1]
        $argLine = ($arguments | ForEach-Object { Quote-Arg $_ }) -join ' '
        $outPath = Join-Path $resolvedLogDir "$name.out.log"
        $errPath = Join-Path $resolvedLogDir "$name.err.log"
        $started = Get-Date
        $result = Invoke-CapturedProcess -FilePath $cargoPath -Arguments $argLine -WorkingDirectory $srcPath `
            -OutPath $outPath -ErrPath $errPath
        $elapsed = [Math]::Round(((Get-Date) - $started).TotalSeconds, 1)
        Add-Summary "STEP $name EXIT=$($result.Code) SECONDS=$elapsed OUT_BYTES=$((Get-Item -LiteralPath $outPath).Length) ERR_BYTES=$((Get-Item -LiteralPath $errPath).Length)"
        if ($result.Code -ne 0) {
            $tail = ($result.Err -split "`r?`n" | Select-Object -Last 20) -join "`n"
            Add-Summary "FAILED_TAIL_START"
            Add-Summary $tail
            Add-Summary "FAILED_TAIL_END"
            throw "step $name failed with exit $($result.Code)"
        }
    }

    $debugDir = Join-Path $targetDirPath 'debug'
    foreach ($name in @('nexcabd.exe', 'nexcab.exe')) {
        $file = Join-Path $debugDir $name
        if (-not (Test-Path -LiteralPath $file -PathType Leaf)) { throw "missing binary: $file" }
        Add-Summary "BIN $file SIZE=$((Get-Item -LiteralPath $file).Length) SHA256=$((Get-FileHash -LiteralPath $file -Algorithm SHA256).Hash.ToLower())"
    }

    $candidates = @(Get-ChildItem -LiteralPath $debugDir -Recurse -Filter 'nexcab_daemon-*.exe' -ErrorAction SilentlyContinue | Where-Object { $_.BaseName -like 'nexcab_daemon-*' })
    $children = @()
    foreach ($candidate in $candidates) {
        $list = Invoke-CapturedProcess -FilePath $candidate.FullName -Arguments '--list' -WorkingDirectory $srcPath `
            -OutPath (Join-Path $resolvedLogDir ('child-list-' + $candidate.BaseName + '.out.log')) `
            -ErrPath (Join-Path $resolvedLogDir ('child-list-' + $candidate.BaseName + '.err.log'))
        if ($list.Code -eq 0 -and (($list.Out -split "`r?`n") -contains 'app::windows_tests::child_driver: test')) {
            $children += $candidate
        }
    }
    if ($children.Count -ne 1) {
        throw "expected exactly one product ChildExe; found $($children.Count) among $($candidates.Count) candidate(s)"
    }
    $child = $children[0]
    $childPath = $child.FullName
    Add-Summary "CHILD_EXE=$childPath"
    Add-Summary "CHILD_SIZE=$($child.Length)"
    Add-Summary "CHILD_SHA256=$((Get-FileHash -LiteralPath $childPath -Algorithm SHA256).Hash.ToLower())"
    [System.IO.File]::WriteAllText((Join-Path $resolvedLogDir 'child-exe.txt'), $childPath + "`r`n", (New-Object System.Text.UTF8Encoding($false)))
    Add-Summary 'windows-native-gates OK'
    exit 0
} catch {
    $message = "windows-native-gates failed: $($_.Exception.Message)"
    $summaryLines.Add("ERROR $message") | Out-Null
    [Console]::Error.WriteLine($message)
    if ($resolvedLogDir -and (Test-Path -LiteralPath $resolvedLogDir -PathType Container)) {
        try {
            [System.IO.File]::WriteAllLines((Join-Path $resolvedLogDir 'gates-summary.log'), $summaryLines, (New-Object System.Text.UTF8Encoding($false)))
        } catch { }
    }
    exit 1
} finally {
    if ($resolvedLogDir -and (Test-Path -LiteralPath $resolvedLogDir -PathType Container)) {
        try {
            [System.IO.File]::WriteAllLines((Join-Path $resolvedLogDir 'gates-summary.log'), $summaryLines, (New-Object System.Text.UTF8Encoding($false)))
        } catch { }
    }
}
