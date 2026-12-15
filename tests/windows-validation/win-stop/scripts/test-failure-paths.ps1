# Isolated failure-path checks for the Windows validation wrapper scripts.
# Uses temporary directories and fake probe/cargo commands; never runs the
# native probe or a real product build. Run with Windows PowerShell.
$ErrorActionPreference = 'Stop'

$scriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$runProbe = Join-Path $scriptDir 'run-probe.ps1'
$buildNative = Join-Path $scriptDir 'build-native.ps1'
$root = Join-Path ([System.IO.Path]::GetTempPath()) ("nexcab-stop-tests-" + [System.Guid]::NewGuid().ToString('N'))
$script:passes = 0
$script:failures = 0

function Assert-True([bool]$condition, [string]$message) {
    if ($condition) {
        $script:passes++
        Write-Output "PASS $message"
    } else {
        $script:failures++
        Write-Output "FAIL $message"
    }
}

function Invoke-Script([string]$script, [string[]]$arguments, [string]$workingDir = '') {
    $previousLocation = $null
    if (-not [string]::IsNullOrEmpty($workingDir)) {
        $previousLocation = Get-Location
        Set-Location -LiteralPath $workingDir
    }
    $previousEap = $ErrorActionPreference
    try {
        $ErrorActionPreference = 'Continue'
        $output = & powershell.exe -NoProfile -ExecutionPolicy Bypass -File $script @arguments 2>&1
        $code = $LASTEXITCODE
    } finally {
        $ErrorActionPreference = $previousEap
        if ($null -ne $previousLocation) {
            Set-Location $previousLocation
        }
    }
    return @{ Code = $code; Output = ($output -join "`n") }
}

try {
    New-Item -ItemType Directory -Force -Path $root | Out-Null
    $binDir = Join-Path $root 'bin'
    New-Item -ItemType Directory -Force -Path $binDir | Out-Null
    $childExe = Join-Path $root 'child-driver.exe'
    Set-Content -LiteralPath $childExe -Value 'placeholder' -Encoding ASCII

    $fakeOk = Join-Path $root 'fake-ok.cmd'
    Set-Content -LiteralPath $fakeOk -Value "@echo probe-ok-marker`r`n@exit /b 0`r`n" -Encoding ASCII
    $fakeFail = Join-Path $root 'fake-fail.cmd'
    Set-Content -LiteralPath $fakeFail -Value "@echo probe-fail-marker`r`n@exit /b 7`r`n" -Encoding ASCII

    # 1. Missing ProbeExe.
    $work1 = Join-Path $root 'work-missing-exe'
    $artifacts1 = Join-Path $root 'artifacts-missing-exe'
    $log1 = Join-Path $root 'missing-exe.log'
    $r = Invoke-Script $runProbe @(
        '-ProbeExe', (Join-Path $root 'missing.exe'),
        '-BinDir', $binDir,
        '-ChildExe', $childExe,
        '-WorkDir', $work1,
        '-ArtifactsDir', $artifacts1,
        '-ResultLog', $log1
    )
    Assert-True ($r.Code -ne 0) "run-probe rejects missing ProbeExe (exit=$($r.Code))"
    Assert-True (-not (Test-Path -LiteralPath $work1)) 'missing ProbeExe creates no WorkDir'
    Assert-True (-not (Test-Path -LiteralPath $artifacts1)) 'missing ProbeExe creates no ArtifactsDir'
    Assert-True (-not (Test-Path -LiteralPath $log1)) 'missing ProbeExe creates no ResultLog'

    # 2. Existing WorkDir with sentinel data must be refused unchanged.
    $oldWork = Join-Path $root 'old-work'
    $oldHome = Join-Path $oldWork 'homes\case'
    New-Item -ItemType Directory -Force -Path $oldHome | Out-Null
    $workSentinel = Join-Path $oldHome 'sentinel.txt'
    Set-Content -LiteralPath $workSentinel -Value 'keep-work' -Encoding ASCII
    $artifacts2 = Join-Path $root 'artifacts-reuse'
    $log2 = Join-Path $root 'reuse.log'
    $r = Invoke-Script $runProbe @(
        '-ProbeExe', $fakeOk,
        '-BinDir', $binDir,
        '-ChildExe', $childExe,
        '-WorkDir', $oldWork,
        '-ArtifactsDir', $artifacts2,
        '-ResultLog', $log2
    )
    Assert-True ($r.Code -ne 0) "run-probe rejects existing WorkDir (exit=$($r.Code))"
    Assert-True ((Get-Content -LiteralPath $workSentinel -Raw).Trim() -eq 'keep-work') 'existing WorkDir sentinel unchanged'
    Assert-True (-not (Test-Path -LiteralPath $artifacts2)) 'existing WorkDir creates no ArtifactsDir'
    Assert-True (-not (Test-Path -LiteralPath $log2)) 'existing WorkDir creates no ResultLog'

    # 3. Existing ArtifactsDir with sentinel data must be refused unchanged.
    $work3 = Join-Path $root 'work-artifacts-reuse'
    $oldArtifacts = Join-Path $root 'old-artifacts'
    New-Item -ItemType Directory -Force -Path $oldArtifacts | Out-Null
    $artifactSentinel = Join-Path $oldArtifacts 'sentinel.txt'
    Set-Content -LiteralPath $artifactSentinel -Value 'keep-artifacts' -Encoding ASCII
    $log3 = Join-Path $root 'artifacts-reuse.log'
    $r = Invoke-Script $runProbe @(
        '-ProbeExe', $fakeOk,
        '-BinDir', $binDir,
        '-ChildExe', $childExe,
        '-WorkDir', $work3,
        '-ArtifactsDir', $oldArtifacts,
        '-ResultLog', $log3
    )
    Assert-True ($r.Code -ne 0) "run-probe rejects existing ArtifactsDir (exit=$($r.Code))"
    Assert-True ((Get-Content -LiteralPath $artifactSentinel -Raw).Trim() -eq 'keep-artifacts') 'existing ArtifactsDir sentinel unchanged'
    Assert-True (-not (Test-Path -LiteralPath $work3)) 'existing ArtifactsDir creates no WorkDir'
    Assert-True (-not (Test-Path -LiteralPath $log3)) 'existing ArtifactsDir creates no ResultLog'

    # 4. Unwritable ResultLog must make a successful probe fail the runner.
    $work4 = Join-Path $root 'work-log-failure'
    $artifacts4 = Join-Path $root 'artifacts-log-failure'
    $logAsDir = Join-Path $root 'log-is-directory'
    New-Item -ItemType Directory -Force -Path $logAsDir | Out-Null
    $r = Invoke-Script $runProbe @(
        '-ProbeExe', $fakeOk,
        '-BinDir', $binDir,
        '-ChildExe', $childExe,
        '-WorkDir', $work4,
        '-ArtifactsDir', $artifacts4,
        '-ResultLog', $logAsDir
    )
    Assert-True ($r.Code -ne 0) "run-probe rejects log write failure (exit=$($r.Code))"
    Assert-True (Test-Path -LiteralPath $logAsDir -PathType Container) 'failed ResultLog directory remains intact'

    # 5. Nonzero probe exit code is preserved and the log is still written.
    $work5 = Join-Path $root 'work-child-fail'
    $artifacts5 = Join-Path $root 'artifacts-child-fail'
    $log5 = Join-Path $root 'child-fail.log'
    $r = Invoke-Script $runProbe @(
        '-ProbeExe', $fakeFail,
        '-BinDir', $binDir,
        '-ChildExe', $childExe,
        '-WorkDir', $work5,
        '-ArtifactsDir', $artifacts5,
        '-ResultLog', $log5
    )
    Assert-True ($r.Code -eq 7) "run-probe preserves child exit code 7 (exit=$($r.Code))"
    Assert-True ((Test-Path -LiteralPath $log5) -and ((Get-Content -LiteralPath $log5 -Raw) -match 'probe-fail-marker')) 'failed probe output is logged'

    # 6. Successful probe returns 0 and writes the log.
    $work6 = Join-Path $root 'work-success'
    $artifacts6 = Join-Path $root 'artifacts-success'
    $log6 = Join-Path $root 'success.log'
    $r = Invoke-Script $runProbe @(
        '-ProbeExe', $fakeOk,
        '-BinDir', $binDir,
        '-ChildExe', $childExe,
        '-WorkDir', $work6,
        '-ArtifactsDir', $artifacts6,
        '-ResultLog', $log6
    )
    Assert-True ($r.Code -eq 0) "run-probe succeeds for exit 0 probe (exit=$($r.Code))"
    Assert-True ((Test-Path -LiteralPath $log6) -and ((Get-Content -LiteralPath $log6 -Raw) -match 'probe-ok-marker')) 'successful probe output is logged'

    # 7. Invalid SrcDir must fail before creating logs or building in caller cwd.
    $caller = Join-Path $root 'caller'
    New-Item -ItemType Directory -Force -Path $caller | Out-Null
    $callerKeep = Join-Path $caller 'keep.txt'
    Set-Content -LiteralPath $callerKeep -Value 'caller-keep' -Encoding ASCII
    $buildLog1 = Join-Path $root 'build-log-missing-src'
    $r = Invoke-Script $buildNative @(
        '-SrcDir', (Join-Path $root 'missing-src'),
        '-CargoHome', (Join-Path $root 'cargo-home'),
        '-TargetDir', (Join-Path $root 'target'),
        '-LogDir', $buildLog1
    ) $caller
    Assert-True ($r.Code -ne 0) "build-native rejects missing SrcDir (exit=$($r.Code))"
    Assert-True (-not (Test-Path -LiteralPath $buildLog1)) 'missing SrcDir creates no LogDir'
    Assert-True ((Get-Content -LiteralPath $callerKeep -Raw).Trim() -eq 'caller-keep') 'caller directory sentinel unchanged'
    Assert-True ((Get-ChildItem -LiteralPath $caller | Measure-Object).Count -eq 1) 'missing SrcDir builds nothing in caller'

    # 8. SrcDir that is a file must fail directory switch explicitly.
    $srcFile = Join-Path $root 'src-is-file.txt'
    Set-Content -LiteralPath $srcFile -Value 'not-a-directory' -Encoding ASCII
    $buildLog2 = Join-Path $root 'build-log-file-src'
    $r = Invoke-Script $buildNative @(
        '-SrcDir', $srcFile,
        '-CargoHome', (Join-Path $root 'cargo-home'),
        '-TargetDir', (Join-Path $root 'target'),
        '-LogDir', $buildLog2
    ) $caller
    Assert-True ($r.Code -ne 0) "build-native rejects file SrcDir (exit=$($r.Code))"
    Assert-True (-not (Test-Path -LiteralPath $buildLog2)) 'file SrcDir creates no LogDir'

    # 9. LogDir that cannot be created must fail explicitly.
    $logAsFile = Join-Path $root 'log-is-file.txt'
    Set-Content -LiteralPath $logAsFile -Value 'not-a-directory' -Encoding ASCII
    $srcDir = Join-Path $root 'src'
    New-Item -ItemType Directory -Force -Path $srcDir | Out-Null
    $r = Invoke-Script $buildNative @(
        '-SrcDir', $srcDir,
        '-CargoHome', (Join-Path $root 'cargo-home'),
        '-TargetDir', (Join-Path $root 'target'),
        '-LogDir', $logAsFile
    ) $caller
    Assert-True ($r.Code -ne 0) "build-native rejects invalid LogDir (exit=$($r.Code))"
    Assert-True ((Get-Content -LiteralPath $logAsFile -Raw).Trim() -eq 'not-a-directory') 'invalid LogDir file remains unchanged'

    # 10. Fake cargo failing on check must stop the build with a nonzero exit.
    $fakeBinFail = Join-Path $root 'fake-bin-fail'
    New-Item -ItemType Directory -Force -Path $fakeBinFail | Out-Null
    Set-Content -LiteralPath (Join-Path $fakeBinFail 'cargo.cmd') -Value "@if `"%~1`"==`"check`" exit /b 9`r`n@echo fake-cargo %*`r`n@exit /b 0`r`n" -Encoding ASCII
    $buildLog3 = Join-Path $root 'build-log-step-fail'
    $originalPath = $env:PATH
    try {
        $env:PATH = "$fakeBinFail;$originalPath"
        $r = Invoke-Script $buildNative @(
            '-SrcDir', $srcDir,
            '-CargoHome', (Join-Path $root 'cargo-home'),
            '-TargetDir', (Join-Path $root 'target'),
            '-LogDir', $buildLog3
        ) $caller
    } finally {
        $env:PATH = $originalPath
    }
    Assert-True ($r.Code -ne 0) "build-native stops on failing cargo step (exit=$($r.Code))"
    Assert-True ((Test-Path -LiteralPath (Join-Path $buildLog3 'native-fmt.log')) -and (Test-Path -LiteralPath (Join-Path $buildLog3 'native-check.log'))) 'failing step logs exist'
    Assert-True (-not (Test-Path -LiteralPath (Join-Path $buildLog3 'native-build.log'))) 'steps after failure are not run'

    # 11. Fake cargo succeeding shows the normal success path.
    $fakeBinOk = Join-Path $root 'fake-bin-ok'
    New-Item -ItemType Directory -Force -Path $fakeBinOk | Out-Null
    Set-Content -LiteralPath (Join-Path $fakeBinOk 'cargo.cmd') -Value "@echo fake-cargo %*`r`n@exit /b 0`r`n" -Encoding ASCII
    $buildLog4 = Join-Path $root 'build-log-success'
    try {
        $env:PATH = "$fakeBinOk;$originalPath"
        $r = Invoke-Script $buildNative @(
            '-SrcDir', $srcDir,
            '-CargoHome', (Join-Path $root 'cargo-home'),
            '-TargetDir', (Join-Path $root 'target'),
            '-LogDir', $buildLog4
        ) $caller
    } finally {
        $env:PATH = $originalPath
    }
    Assert-True ($r.Code -eq 0) "build-native succeeds with exit 0 cargo (exit=$($r.Code))"
    $expectedLogs = @('fmt', 'check', 'clippy', 'build', 'build-bin', 'test-build', 'test') | ForEach-Object { Join-Path $buildLog4 "native-$_.log" }
    Assert-True (@($expectedLogs | Where-Object { -not (Test-Path -LiteralPath $_) }).Count -eq 0) 'all seven step logs exist on success'
    Assert-True ((Get-ChildItem -LiteralPath $caller | Measure-Object).Count -eq 1) 'caller directory remains untouched on success'

    # 12. Relative SrcDir and LogDir resolve against the caller directory, not SrcDir.
    $mixedCaller = Join-Path $root 'mixed-caller'
    $mixedSrc = Join-Path $mixedCaller 'src'
    New-Item -ItemType Directory -Force -Path $mixedSrc | Out-Null
    try {
        $env:PATH = "$fakeBinOk;$originalPath"
        $r = Invoke-Script $buildNative @(
            '-SrcDir', 'src',
            '-CargoHome', 'cargo-home',
            '-TargetDir', 'target',
            '-LogDir', 'logs-rel'
        ) $mixedCaller
    } finally {
        $env:PATH = $originalPath
    }
    Assert-True ($r.Code -eq 0) "build-native accepts relative SrcDir and LogDir (exit=$($r.Code))"
    $relativeLogs = @('fmt', 'check', 'clippy', 'build', 'build-bin', 'test-build', 'test') | ForEach-Object { Join-Path $mixedCaller "logs-rel\native-$_.log" }
    Assert-True (@($relativeLogs | Where-Object { -not (Test-Path -LiteralPath $_) }).Count -eq 0) 'relative LogDir logs written under caller'
    Assert-True (-not (Test-Path -LiteralPath (Join-Path $mixedSrc 'src'))) 'relative SrcDir is not resolved as src\src'
    Assert-True (-not (Test-Path -LiteralPath (Join-Path $mixedSrc 'logs-rel'))) 'relative LogDir is not written under SrcDir'

    # 13. Relative SrcDir with absolute LogDir.
    $absoluteLog = Join-Path $root 'build-log-mixed-src'
    try {
        $env:PATH = "$fakeBinOk;$originalPath"
        $r = Invoke-Script $buildNative @(
            '-SrcDir', 'src',
            '-CargoHome', (Join-Path $root 'cargo-home'),
            '-TargetDir', (Join-Path $root 'target'),
            '-LogDir', $absoluteLog
        ) $mixedCaller
    } finally {
        $env:PATH = $originalPath
    }
    Assert-True ($r.Code -eq 0) "build-native accepts relative SrcDir and absolute LogDir (exit=$($r.Code))"
    Assert-True (Test-Path -LiteralPath (Join-Path $absoluteLog 'native-fmt.log')) 'absolute LogDir used with relative SrcDir'
    Assert-True (-not (Test-Path -LiteralPath (Join-Path $mixedSrc 'src'))) 'relative SrcDir not duplicated with absolute LogDir'

    # 14. Absolute SrcDir with relative LogDir.
    $mixedLog = 'logs-mixed'
    try {
        $env:PATH = "$fakeBinOk;$originalPath"
        $r = Invoke-Script $buildNative @(
            '-SrcDir', $mixedSrc,
            '-CargoHome', (Join-Path $root 'cargo-home'),
            '-TargetDir', (Join-Path $root 'target'),
            '-LogDir', $mixedLog
        ) $mixedCaller
    } finally {
        $env:PATH = $originalPath
    }
    Assert-True ($r.Code -eq 0) "build-native accepts absolute SrcDir and relative LogDir (exit=$($r.Code))"
    Assert-True (Test-Path -LiteralPath (Join-Path $mixedCaller "logs-mixed\native-fmt.log")) 'relative LogDir written under caller with absolute SrcDir'
    Assert-True (-not (Test-Path -LiteralPath (Join-Path $mixedSrc 'logs-mixed'))) 'relative LogDir not written under SrcDir'

    # 15. Same-process Set-Location resolves relative paths from the PowerShell location.
    $sameCaller = Join-Path $root 'same-process-caller'
    $sameSrc = Join-Path $sameCaller 'src'
    New-Item -ItemType Directory -Force -Path $sameSrc | Out-Null
    $fakeBinSame = Join-Path $root 'fake-bin-same'
    New-Item -ItemType Directory -Force -Path $fakeBinSame | Out-Null
    $sameCargo = @(
        '@echo fake-cargo %CD%^|%CARGO_HOME%^|%CARGO_TARGET_DIR%^|%*',
        '@if not exist "%CARGO_HOME%" mkdir "%CARGO_HOME%"',
        '@echo cache-marker> "%CARGO_HOME%\marker.txt"',
        '@if not exist "%CARGO_TARGET_DIR%" mkdir "%CARGO_TARGET_DIR%"',
        '@echo target-marker> "%CARGO_TARGET_DIR%\marker.txt"',
        '@exit /b 0'
    ) -join "`r`n"
    Set-Content -LiteralPath (Join-Path $fakeBinSame 'cargo.cmd') -Value $sameCargo -Encoding ASCII
    $processCwd = [System.IO.Path]::GetFullPath('.')
    $previousLocation = Get-Location
    $sameOk = $false
    try {
        $env:PATH = "$fakeBinSame;$originalPath"
        Set-Location -LiteralPath $sameCaller
        $null = & $buildNative -SrcDir 'src' -CargoHome 'same-cache' -TargetDir 'same-target' -LogDir 'same-logs' 2>&1
        $sameOk = $?
    } finally {
        Set-Location $previousLocation
        $env:PATH = $originalPath
    }
    $sameLogs = @('fmt', 'check', 'clippy', 'build', 'build-bin', 'test-build', 'test') | ForEach-Object { Join-Path $sameCaller "same-logs\native-$_.log" }
    Assert-True $sameOk 'same-process build-native succeeds after Set-Location'
    Assert-True (@($sameLogs | Where-Object { -not (Test-Path -LiteralPath $_) }).Count -eq 0) 'same-process logs land under current caller location'
    Assert-True (Test-Path -LiteralPath (Join-Path $sameCaller 'same-cache\marker.txt')) 'same-process cache lands under current caller location'
    Assert-True (Test-Path -LiteralPath (Join-Path $sameCaller 'same-target\marker.txt')) 'same-process target lands under current caller location'
    Assert-True (-not (Test-Path -LiteralPath (Join-Path $processCwd 'same-logs'))) 'same-process logs do not land in process start directory'
    Assert-True (-not (Test-Path -LiteralPath (Join-Path $processCwd 'same-cache'))) 'same-process cache does not land in process start directory'
    Assert-True (-not (Test-Path -LiteralPath (Join-Path $processCwd 'same-target'))) 'same-process target does not land in process start directory'
    $sameFmtLog = Get-Content -LiteralPath (Join-Path $sameCaller 'same-logs\native-fmt.log') -Raw
    Assert-True ($sameFmtLog -match [regex]::Escape($sameSrc)) 'same-process cargo runs in SrcDir under caller'
    Assert-True ($sameFmtLog -match [regex]::Escape((Join-Path $sameCaller 'same-cache'))) 'same-process cargo sees caller cache path'
    Assert-True ($sameFmtLog -match [regex]::Escape((Join-Path $sameCaller 'same-target'))) 'same-process cargo sees caller target path'
} finally {
    if (Test-Path -LiteralPath $root) {
        Remove-Item -LiteralPath $root -Recurse -Force -ErrorAction SilentlyContinue
    }
}

Write-Output "SUMMARY pass=$($script:passes) fail=$($script:failures)"
if ($script:failures -ne 0) {
    exit 1
}
exit 0
