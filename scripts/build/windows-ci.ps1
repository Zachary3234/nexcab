# Initialize x64 MSVC on the disposable Windows Actions runner.
$ErrorActionPreference = 'Stop'
if (!$IsWindows -or !$env:GITHUB_ENV -or !$env:GITHUB_PATH) {
    throw 'Use PowerShell 7 on a Windows Actions runner'
}
$vswhere = Join-Path ${env:ProgramFiles(x86)} 'Microsoft Visual Studio\Installer\vswhere.exe'
$vs = & $vswhere -latest -products '*' -version '[17.0,18.0)' -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath
if ($LASTEXITCODE -ne 0 -or !$vs) { throw 'Visual Studio 2022 x64 C++ tools are unavailable' }

Push-Location -LiteralPath (Join-Path $vs 'VC\Auxiliary\Build')
try {
    $settings = & $env:ComSpec /d /c 'call vcvarsall.bat x64 10.0.26100.0 -vcvars_ver=14.44.35207 >nul && set'
    if ($LASTEXITCODE -ne 0) { throw 'Cannot initialize MSVC 14.44.35207 and Windows SDK 10.0.26100.0' }
} finally {
    Pop-Location
}

# Never print the command environment or forward unrelated variables.
$originalPath = $env:PATH -split ';'
$tools = @{ AWS_LC_SYS_PREBUILT_NASM = '1' }
$allow = @(
    'PATH', 'INCLUDE', 'LIB', 'LIBPATH', 'VCINSTALLDIR', 'VSINSTALLDIR', 'VCToolsInstallDir', 'VCToolsVersion',
    'WindowsSdkDir', 'WindowsSDKVersion', 'UniversalCRTSdkDir', 'UCRTVersion', 'VSCMD_VER',
    'VSCMD_ARG_HOST_ARCH', 'VSCMD_ARG_TGT_ARCH'
)
foreach ($line in $settings) {
    $key, $value = $line -split '=', 2
    if ($key -in $allow -and $value) { $tools[$key] = $value }
}
if (!$tools.PATH -or !$tools.INCLUDE -or !$tools.LIB -or $tools.VCToolsVersion -ne '14.44.35207' -or
    $tools.WindowsSDKVersion -notin @('10.0.26100.0\', '10.0.26100.0') -or
    $tools.VSCMD_ARG_HOST_ARCH -ne 'x64' -or $tools.VSCMD_ARG_TGT_ARCH -ne 'x64') {
    throw 'Expected native x64 MSVC 14.44.35207 and Windows SDK 10.0.26100.0'
}
foreach ($name in $tools.Keys) {
    [Environment]::SetEnvironmentVariable($name, $tools[$name], 'Process')
    if ($name -ne 'PATH') { "$name=$($tools[$name])" >> $env:GITHUB_ENV }
}
# Each GITHUB_PATH entry is prepended in subsequent steps.
$added = @($tools.PATH -split ';' | Where-Object { $_ -and $_ -notin $originalPath })
[array]::Reverse($added)
$added >> $env:GITHUB_PATH
Write-Host "x64 MSVC $env:VCToolsVersion and Windows SDK $env:WindowsSDKVersion"
