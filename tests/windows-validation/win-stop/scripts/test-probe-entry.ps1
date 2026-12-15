# Isolated sentinel checks for the stop probe command-line entry.
# Requires a built stop probe executable; writes only inside a temporary sandbox.
param(
    [Parameter(Mandatory = $true)][string]$ProbeExe
)
$ErrorActionPreference = 'Stop'

$script:passes = 0
$script:failures = 0
$root = Join-Path ([System.IO.Path]::GetTempPath()) ("nexcab-stop-entry-" + [System.Guid]::NewGuid().ToString('N'))

function Assert-True([bool]$condition, [string]$message) {
    if ($condition) {
        $script:passes++
        Write-Output "PASS $message"
    } else {
        $script:failures++
        Write-Output "FAIL $message"
    }
}

function Invoke-Probe([string[]]$arguments) {
    $previousEap = $ErrorActionPreference
    try {
        $ErrorActionPreference = 'Continue'
        $global:LASTEXITCODE = $null
        $output = & $ProbeExe @arguments 2>&1
        $code = $LASTEXITCODE
    } finally {
        $ErrorActionPreference = $previousEap
    }
    return @{ Code = $code; Output = ($output -join "`n") }
}

if (-not (Test-Path -LiteralPath $ProbeExe -PathType Leaf)) {
    [Console]::Error.WriteLine("ProbeExe is not an existing file: $ProbeExe")
    exit 2
}

try {
    New-Item -ItemType Directory -Force -Path $root | Out-Null
    $binDir = Join-Path $root 'bin'
    New-Item -ItemType Directory -Force -Path $binDir | Out-Null
    $childExe = Join-Path $root 'child-driver.exe'
    Set-Content -LiteralPath $childExe -Value 'placeholder' -Encoding ASCII
    $work = Join-Path $root 'fresh-work'
    $artifacts = Join-Path $root 'fresh-artifacts'
    $baseArgs = @(
        '--bin-dir', $binDir,
        '--child-exe', $childExe,
        '--work', $work,
        '--artifacts', $artifacts
    )

    # 1. --help and -h exit 0 before any validation or disk writes.
    foreach ($flag in @('--help', '-h')) {
        $r = Invoke-Probe (@($baseArgs) + @($flag))
        Assert-True ($r.Code -eq 0) "probe $flag exits 0 (exit=$($r.Code))"
        Assert-True ($r.Output -match 'Usage: nexcab-win-stop-probe') "probe $flag prints usage"
        Assert-True (-not (Test-Path -LiteralPath $work)) "probe $flag creates no work dir"
        Assert-True (-not (Test-Path -LiteralPath $artifacts)) "probe $flag creates no artifacts dir"
    }
    $r = Invoke-Probe @('--bogus', '--help')
    Assert-True ($r.Code -eq 0) 'probe --help wins over invalid arguments'
    Assert-True (-not (Test-Path -LiteralPath $work)) 'invalid+help creates no work dir'

    # 2. Unknown flag and missing value fail without creating paths.
    $r = Invoke-Probe (@($baseArgs) + @('--bogus', 'value'))
    Assert-True ($r.Code -ne 0) "probe rejects unknown flag (exit=$($r.Code))"
    Assert-True (-not (Test-Path -LiteralPath $work)) 'unknown flag creates no work dir'
    Assert-True (-not (Test-Path -LiteralPath $artifacts)) 'unknown flag creates no artifacts dir'

    $r = Invoke-Probe @(
        '--bin-dir', $binDir,
        '--child-exe', $childExe,
        '--work', $work,
        '--artifacts'
    )
    Assert-True ($r.Code -ne 0) "probe rejects missing value (exit=$($r.Code))"
    Assert-True (-not (Test-Path -LiteralPath $work)) 'missing value creates no work dir'

    # 3. Existing work directory with sentinel data is refused unchanged.
    $oldWork = Join-Path $root 'old-work'
    $oldHome = Join-Path $oldWork 'homes\case'
    New-Item -ItemType Directory -Force -Path $oldHome | Out-Null
    $workSentinel = Join-Path $oldHome 'sentinel.txt'
    Set-Content -LiteralPath $workSentinel -Value 'keep-work' -Encoding ASCII
    $artifacts2 = Join-Path $root 'artifacts-reuse'
    $r = Invoke-Probe @(
        '--bin-dir', $binDir,
        '--child-exe', $childExe,
        '--work', $oldWork,
        '--artifacts', $artifacts2
    )
    Assert-True ($r.Code -ne 0) "probe rejects existing work dir (exit=$($r.Code))"
    Assert-True ((Get-Content -LiteralPath $workSentinel -Raw).Trim() -eq 'keep-work') 'existing work sentinel unchanged'
    Assert-True (-not (Test-Path -LiteralPath $artifacts2)) 'existing work creates no artifacts dir'
    Assert-True ((Get-ChildItem -LiteralPath $oldHome | Measure-Object).Count -eq 1) 'existing work gains no files'

    # 4. Existing artifacts directory with sentinel data is refused unchanged.
    $work3 = Join-Path $root 'work-artifacts-reuse'
    $oldArtifacts = Join-Path $root 'old-artifacts'
    New-Item -ItemType Directory -Force -Path $oldArtifacts | Out-Null
    $artifactSentinel = Join-Path $oldArtifacts 'sentinel.txt'
    Set-Content -LiteralPath $artifactSentinel -Value 'keep-artifacts' -Encoding ASCII
    $r = Invoke-Probe @(
        '--bin-dir', $binDir,
        '--child-exe', $childExe,
        '--work', $work3,
        '--artifacts', $oldArtifacts
    )
    Assert-True ($r.Code -ne 0) "probe rejects existing artifacts dir (exit=$($r.Code))"
    Assert-True ((Get-Content -LiteralPath $artifactSentinel -Raw).Trim() -eq 'keep-artifacts') 'existing artifacts sentinel unchanged'
    Assert-True (-not (Test-Path -LiteralPath $work3)) 'existing artifacts creates no work dir'

    # 5. Missing required paths fail without creating anything.
    $missingBin = Join-Path $root 'absent-bin'
    $work4 = Join-Path $root 'work-missing-bin'
    $artifacts4 = Join-Path $root 'artifacts-missing-bin'
    $r = Invoke-Probe @(
        '--bin-dir', $missingBin,
        '--child-exe', $childExe,
        '--work', $work4,
        '--artifacts', $artifacts4
    )
    Assert-True ($r.Code -ne 0) "probe rejects missing bin dir (exit=$($r.Code))"
    Assert-True (-not (Test-Path -LiteralPath $work4)) 'missing bin dir creates no work dir'
    Assert-True (-not (Test-Path -LiteralPath $artifacts4)) 'missing bin dir creates no artifacts dir'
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
