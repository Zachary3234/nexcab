# Run the production service callbacks in a disposable process without SCM.
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)][string]$BinDir,
    [Parameter(Mandatory = $true)][string]$WorkDir
)
$ErrorActionPreference = 'Stop'

function Resolve-LocalPath([string]$Path) {
    if ($Path -notmatch '^[A-Za-z]:\\' -or $Path.Substring(2).Contains(':')) {
        throw "Expected an absolute local drive path: $Path"
    }
    return [IO.Path]::GetFullPath($Path)
}

function Assert-PlainPath([string]$Path, [bool]$Directory) {
    $item = Get-Item -LiteralPath $Path -Force
    if ($item.PSIsContainer -ne $Directory) { throw "Unexpected path type: $Path" }
    while ($null -ne $item) {
        if (($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) {
            throw "Reparse points are refused: $($item.FullName)"
        }
        $item = if ($item.PSIsContainer) { $item.Parent } else { $item.Directory }
    }
}

$BinDir = Resolve-LocalPath $BinDir
$WorkDir = (Resolve-LocalPath $WorkDir).TrimEnd('\')
Assert-PlainPath ([IO.Path]::GetDirectoryName($WorkDir)) $true
if (Test-Path -LiteralPath $WorkDir) { throw "WorkDir already exists: $WorkDir" }
$daemon = Join-Path $BinDir 'nexcabd.exe'
$cli = Join-Path $BinDir 'nexcab.exe'
$wrapper = [IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..\..\..\scripts\build\packaging\windows\NexCabService.cs'))
$source = Join-Path $PSScriptRoot 'ServiceReadiness.cs'
$fault = Join-Path $PSScriptRoot 'ServiceReadinessFault.cs'
foreach ($path in @($daemon, $cli, $wrapper, $source, $fault)) { Assert-PlainPath $path $false }

$csc = @(
    (Join-Path $env:WINDIR 'Microsoft.NET\Framework64\v4.0.30319\csc.exe'),
    (Join-Path $env:WINDIR 'Microsoft.NET\Framework\v4.0.30319\csc.exe')
) | Where-Object { Test-Path -LiteralPath $_ -PathType Leaf } | Select-Object -First 1
if (-not $csc) { throw 'The .NET Framework C# compiler was not found' }

[void](New-Item -ItemType Directory -Path $WorkDir)
$fixtureExe = Join-Path $WorkDir 'ReadinessFixture.exe'
$faultExe = Join-Path $WorkDir 'ReadinessFault.exe'
$refDir = Split-Path -Parent $csc
$serviceRef = Join-Path $refDir 'System.ServiceProcess.dll'
& $csc /nologo /langversion:5 /target:exe /main:ServiceReadiness "/reference:$serviceRef" "/out:$fixtureExe" $wrapper $source
if ($LASTEXITCODE -ne 0) { throw "Fixture compilation failed: $LASTEXITCODE" }
& $csc /nologo /langversion:5 /target:exe "/out:$faultExe" $fault
if ($LASTEXITCODE -ne 0) { throw "Fault helper compilation failed: $LASTEXITCODE" }

foreach ($path in @($daemon, $cli, $wrapper, $source, $fault, $fixtureExe, $faultExe)) {
    $hash = (Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash
    "$hash  $path" | Add-Content -LiteralPath (Join-Path $WorkDir 'inputs.sha256')
}
$info = New-Object Diagnostics.ProcessStartInfo
$info.FileName = $fixtureExe
$info.Arguments = '"' + $BinDir.TrimEnd('\') + '" "' + $WorkDir + '"'
$info.WorkingDirectory = $WorkDir
$info.UseShellExecute = $false
$info.CreateNoWindow = $true
$process = [Diagnostics.Process]::Start($info)
try {
    if (!$process.WaitForExit(300000)) {
        $process.Kill()
        if (!$process.WaitForExit(5000)) { throw 'Fixture could not be stopped after deadline' }
        throw 'Fixture exceeded its five-minute deadline'
    }
    $code = $process.ExitCode
} finally {
    $process.Dispose()
}
$log = Join-Path $WorkDir 'readiness.log'
if (Test-Path -LiteralPath $log -PathType Leaf) { Get-Content -LiteralPath $log }
if ($code -ne 0) { throw "Service readiness fixture failed: $code (evidence at $WorkDir)" }
