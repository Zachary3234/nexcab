# Invoke from a trusted extracted Windows package. PowerShell 5.1 supported.
$ErrorActionPreference = 'Stop'
try {
    $manifest = Get-Content -LiteralPath (Join-Path $PSScriptRoot 'manifest.json') -Raw | ConvertFrom-Json
    if ($manifest.platform -ne 'windows' -or $manifest.arch -ne 'x86_64') {
        throw 'Expected the Windows x86_64 NexCab package'
    }
    $commonEntry = @($manifest.files | Where-Object { $_.path -ceq 'common.ps1' })
    $common = Get-Item -LiteralPath (Join-Path $PSScriptRoot 'common.ps1') -Force
    if ($commonEntry.Count -ne 1 -or ($common.Attributes -band [IO.FileAttributes]::ReparsePoint) -or
        (Get-FileHash -LiteralPath $common.FullName -Algorithm SHA256).Hash -ne $commonEntry[0].sha256) {
        throw 'Missing or unverified Windows upgrade path helper'
    }
    $files = @{}
    foreach ($entry in $manifest.files) {
        if ($entry.path -notmatch '^upgrade/') { continue }
        if ($entry.path -notmatch '^upgrade/[A-Za-z0-9@_.-]+(/[A-Za-z0-9@_.-]+)*$' -or
            ($entry.path.Split('/') | Where-Object { $_ -eq '.' -or $_ -eq '..' }) -or
            $files.ContainsKey($entry.path)) {
            throw "Unsafe or duplicate upgrade entry: $($entry.path)"
        }
        $item = Join-Path $PSScriptRoot $entry.path
        $current = $item
        while ($current -ne $PSScriptRoot) {
            if ((Get-Item -LiteralPath $current -Force).Attributes -band [IO.FileAttributes]::ReparsePoint) {
                throw "Unexpected reparse point: $current"
            }
            $current = [IO.Path]::GetDirectoryName($current)
        }
        if ((Get-FileHash -LiteralPath $item -Algorithm SHA256).Hash -ne $entry.sha256) {
            throw "Upgrade entry digest differs: $($entry.path)"
        }
        $files[$entry.path] = $true
    }
    foreach ($name in @('upgrade.js', 'upgrade_ops.js', 'upgrade_common.js', 'upgrade_lock.js',
        'upgrade_service.js', 'upgrade_evidence.js', 'upgrade_backup.js', 'upgrade_stage.js',
        'upgrade_switch.js', 'upgrade_restore.js', 'upgrade_windows.js', 'upgrade_windows.py',
        'node_modules/@koromix/koffi-win32-x64/win32_x64/koffi.node')) {
        if (-not $files.ContainsKey("upgrade/$name")) { throw "Missing trusted upgrade entry: $name" }
    }
    $node = Get-Command node.exe -CommandType Application
    & $node.Source (Join-Path $PSScriptRoot 'upgrade\upgrade.js') @args
    exit $LASTEXITCODE
} catch {
    [Console]::Error.WriteLine($_.Exception.Message)
    exit 2
}
