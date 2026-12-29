# Exercise the public Windows installer parameters without registering services.
# Supply a trusted archive digest and a new path inside a private test root.
param(
    [Parameter(Mandatory = $true)][string]$ArchivePath,
    [Parameter(Mandatory = $true)][ValidatePattern('^[0-9a-fA-F]{64}$')][string]$ExpectedSha256,
    [Parameter(Mandatory = $true)][string]$WorkDir
)
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
if (Get-Service -Name NexCabDaemon -ErrorAction SilentlyContinue) {
    throw 'This test requires a machine without a registered NexCabDaemon.'
}
$root = (New-Item -ItemType Directory -Path $WorkDir).FullName
$copy = Join-Path $root 'input.zip'
Copy-Item -LiteralPath $ArchivePath -Destination $copy
if ((Get-FileHash -LiteralPath $copy -Algorithm SHA256).Hash -ne $ExpectedSha256) {
    throw 'Unexpected archive digest.'
}
$source = Join-Path $root 'source'
Expand-Archive -LiteralPath $copy -DestinationPath $source
foreach ($scriptFile in (Get-ChildItem -LiteralPath $source -Filter '*.ps1' -File)) {
    $tokens = $null
    $parseErrors = $null
    [void][System.Management.Automation.Language.Parser]::ParseFile($scriptFile.FullName, [ref]$tokens, [ref]$parseErrors)
    if ($parseErrors.Count) { throw "$($scriptFile.Name): $($parseErrors[0].Message)" }
}
$prefix = Join-Path $root ('test programs ' + [char]0x6D4B)
$data = Join-Path $root ('test data ' + [char]0x8BD5)
$install = Join-Path $source 'install.ps1'
$uninstall = Join-Path $source 'uninstall.ps1'
$shell = (Get-Process -Id $PID).Path
foreach ($attempt in 1..2) {
    & $shell -NoProfile -ExecutionPolicy Bypass -File $install -Prefix $prefix -HomeDir $data -NoService -ArchivePath $copy -ExpectedSha256 $ExpectedSha256
    if ($LASTEXITCODE -ne 0) { throw "Install attempt $attempt failed ($LASTEXITCODE)." }
    if (Test-Path -LiteralPath $data) { throw 'Installer created the data directory.' }
    foreach ($file in 'bin\nexcab.exe', 'bin\nexcabd.exe') {
        $actual = Get-FileHash -LiteralPath (Join-Path $prefix $file) -Algorithm SHA256
        $expected = Get-FileHash -LiteralPath (Join-Path $source $file) -Algorithm SHA256
        if ($actual.Hash -ne $expected.Hash) { throw "Incorrect installed contents for $file." }
    }
    $record = Get-Content -LiteralPath (Join-Path $prefix '.nexcab-install.env')
    $encoded = [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($data))
    if ($record -cnotcontains "NEXCAB_HOME_B64=$encoded") { throw 'Incorrect recorded home path.' }
}
New-Item -ItemType Directory -Path $data | Out-Null
$marker = Join-Path $data 'marker.txt'
[IO.File]::WriteAllText($marker, 'keep')
foreach ($attempt in 1..2) {
    & $shell -NoProfile -ExecutionPolicy Bypass -File $uninstall -Prefix $prefix -HomeDir $data
    if ($LASTEXITCODE -ne 0) { throw "Uninstall attempt $attempt failed ($LASTEXITCODE)." }
    if (Test-Path -LiteralPath $prefix) { throw 'Program directory remains.' }
    if ([IO.File]::ReadAllText($marker) -cne 'keep') { throw 'Home contents changed.' }
}
Write-Output 'PASS: program-only install, reinstall, uninstall, repeated uninstall and home preservation'
