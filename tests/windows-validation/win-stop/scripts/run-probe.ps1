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
if (Test-Path -LiteralPath $WorkDir) { throw 'WorkDir must be a new exclusive directory' }
if (Test-Path -LiteralPath $ArtifactsDir) { throw 'ArtifactsDir must be a new exclusive directory' }
$output = & $ProbeExe --bin-dir $BinDir --child-exe $ChildExe --work $WorkDir --artifacts $ArtifactsDir 2>&1
$code = $LASTEXITCODE
$output | Tee-Object -FilePath $ResultLog
Write-Output "PROBE_EXIT=$code"
exit $code
