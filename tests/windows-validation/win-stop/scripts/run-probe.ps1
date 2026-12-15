# Runs the CAB-008-WIN-STOP native Windows stop probe and preserves its result log.
param(
    [Parameter(Mandatory = $true)][string]$ProbeExe,
    [Parameter(Mandatory = $true)][string]$BinDir,
    [Parameter(Mandatory = $true)][string]$ChildExe,
    [Parameter(Mandatory = $true)][string]$WorkDir,
    [Parameter(Mandatory = $true)][string]$ArtifactsDir,
    [Parameter(Mandatory = $true)][string]$ResultLog
)
$ErrorActionPreference = 'Continue'

function Stop-Runner([string]$message, [int]$code = 2) {
    [Console]::Error.WriteLine("run-probe failed: $message")
    exit $code
}

if (-not (Test-Path -LiteralPath $ProbeExe -PathType Leaf)) {
    Stop-Runner "ProbeExe is not an existing file: $ProbeExe"
}
if (-not (Test-Path -LiteralPath $BinDir -PathType Container)) {
    Stop-Runner "BinDir is not an existing directory: $BinDir"
}
if (-not (Test-Path -LiteralPath $ChildExe -PathType Leaf)) {
    Stop-Runner "ChildExe is not an existing file: $ChildExe"
}
if (Test-Path -LiteralPath $WorkDir) {
    Stop-Runner "WorkDir must be a new exclusive directory: $WorkDir"
}
if (Test-Path -LiteralPath $ArtifactsDir) {
    Stop-Runner "ArtifactsDir must be a new exclusive directory: $ArtifactsDir"
}

# Clear any inherited exit code so a failed launch cannot look like an old success.
$global:LASTEXITCODE = $null
$output = $null
$code = $null
$launchError = $null
try {
    $output = & $ProbeExe --bin-dir $BinDir --child-exe $ChildExe --work $WorkDir --artifacts $ArtifactsDir 2>&1
    $code = $LASTEXITCODE
} catch {
    $launchError = $_.Exception.Message
}
if ($null -ne $launchError) {
    Stop-Runner "failed to launch probe: $launchError"
}
if ($null -eq $code) {
    Stop-Runner "probe did not report an exit code"
}

if ($null -ne $output) {
    $output | ForEach-Object { Write-Output $_ }
}
try {
    if ($null -eq $output) {
        Set-Content -LiteralPath $ResultLog -Value '' -Encoding UTF8 -ErrorAction Stop
    } else {
        $output | Set-Content -LiteralPath $ResultLog -Encoding UTF8 -ErrorAction Stop
    }
} catch {
    [Console]::Error.WriteLine("run-probe failed: cannot write ResultLog ${ResultLog}: $($_.Exception.Message)")
    if ($code -ne 0) { exit $code }
    exit 3
}

Write-Output "PROBE_EXIT=$code"
exit $code
