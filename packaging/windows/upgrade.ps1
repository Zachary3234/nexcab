# Compatibility entry point for the native offline upgrade command.
$ErrorActionPreference = 'Stop'
$cli = Join-Path $PSScriptRoot 'bin\nexcab.exe'
& $cli update @args
exit $LASTEXITCODE
