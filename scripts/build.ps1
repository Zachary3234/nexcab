# The platform entry checks its switches before probing external tools.
$PSNativeCommandUseErrorActionPreference = $false

function Exit-Usage([string]$Message) {
    [Console]::Error.WriteLine($Message)
    [Console]::Error.WriteLine('Usage: build.ps1 [-Native|-Docker] [-Debug|-Package] [-Check] [-Offline]')
    exit 2
}

function Exit-Unavailable([string]$Message) {
    [Console]::Error.WriteLine($Message)
    exit 3
}

$Flags = @{
    '-Native' = $null
    '-Docker' = $null
    '-Debug' = '--debug'
    '-Package' = '--package'
    '-Check' = $null
    '-Offline' = '--offline'
}
$Selected = @{}
$Forward = @(
    foreach ($Argument in $args) {
        if (-not $Flags.ContainsKey($Argument)) { Exit-Usage "Unknown argument: $Argument" }
        if ($Selected.ContainsKey($Argument)) { Exit-Usage "Duplicate argument: $Argument" }
        $Selected[$Argument] = $true
        if ($Flags[$Argument]) { $Flags[$Argument] }
    }
)
if ($Selected['-Native'] -and $Selected['-Docker']) { Exit-Usage '-Native and -Docker are mutually exclusive.' }
if ($Selected['-Debug'] -and $Selected['-Package']) { Exit-Usage '-Debug and -Package are mutually exclusive.' }

$Root = Split-Path -Parent $PSScriptRoot
$Entry = Join-Path $PSScriptRoot 'build/build.js'
$ComposeFile = Join-Path $PSScriptRoot 'build/compose.yaml'
$OriginalCommon = $env:NEXCAB_GIT_COMMON_DIR
$OriginalNetwork = $env:NEXCAB_NETWORK_MODE
Push-Location -LiteralPath $Root -ErrorAction Stop
try {
    if (-not $Selected['-Docker']) {
        $Node = Get-Command node -CommandType Application -ErrorAction SilentlyContinue
        if ($Node) {
            [string]$Version = & $Node.Source --version
            if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
            if ($Version -cnotmatch '^v[0-9]+\.[0-9]+\.[0-9]+(?:[-+][0-9A-Za-z.-]+)?$') {
                [Console]::Error.WriteLine('Unexpected output from node --version.')
                exit 1
            }
        }
        if ($Node -and $LASTEXITCODE -eq 0 -and $Version -match '^v(?:[2-9][0-9]|[1-9][0-9]{2,})\.[0-9]+\.[0-9]+(?:[-+].*)?$') {
            if ($Selected['-Check']) {
                & $Node.Source $Entry --check @Forward
                $Status = $LASTEXITCODE
            } else {
                $Probe = & $Node.Source $Entry --check @Forward
                $Status = $LASTEXITCODE
                if ($Status -eq 0) {
                    & $Node.Source $Entry @Forward
                    exit $LASTEXITCODE
                }
                $Probe | Write-Output
            }
            if ($Status -ne 3) { exit $Status }
        } else {
            [Console]::Error.WriteLine('Node.js 20 or newer is required for native builds.')
        }
        if ($Selected['-Native']) { Exit-Unavailable 'Use -Docker to build with Docker Compose.' }
        [Console]::Error.WriteLine('Native build tools are unavailable. Checking Docker Compose.')
    }

    $Docker = Get-Command docker -CommandType Application -ErrorAction SilentlyContinue
    if (-not $Docker) {
        Exit-Unavailable 'Docker is unavailable. Install Docker with Compose or use the GitHub Actions package workflow.'
    }
    & $Docker.Source compose version | Out-Null
    if ($LASTEXITCODE -ne 0) {
        Exit-Unavailable 'Docker Compose is unavailable. Check that the Docker Compose plugin is installed.'
    }
    $Engine = & $Docker.Source info --format '{{.OSType}}'
    if ($LASTEXITCODE -ne 0) {
        Exit-Unavailable 'The Docker daemon is unavailable. Check that it is running and accessible.'
    }
    if ($Engine -ne 'linux') { Exit-Unavailable 'NexCab build images require a Linux Docker daemon.' }

    # Resolve linked worktree metadata without relying on a host Git executable.
    $GitFile = Join-Path $Root '.git'
    if (-not $OriginalCommon -and (Test-Path -LiteralPath $GitFile -PathType Leaf)) {
        $Pointer = Get-Content -LiteralPath $GitFile -Encoding UTF8 -TotalCount 1 -ErrorAction Stop
        if ($Pointer -cnotmatch '^gitdir: (.+)$') { throw "Invalid Git worktree pointer in $GitFile." }
        $GitDir = $Matches[1]
        if (-not [IO.Path]::IsPathRooted($GitDir)) { $GitDir = Join-Path $Root $GitDir }
        $CommonFile = Join-Path $GitDir 'commondir'
        $Common = $GitDir
        if (Test-Path -LiteralPath $CommonFile -PathType Leaf) {
            $Common = Get-Content -LiteralPath $CommonFile -Encoding UTF8 -TotalCount 1 -ErrorAction Stop
            if (-not [IO.Path]::IsPathRooted($Common)) { $Common = Join-Path $GitDir $Common }
        }
        $env:NEXCAB_GIT_COMMON_DIR = (Resolve-Path -LiteralPath $Common -ErrorAction Stop).ProviderPath
    }

    $Marker = $null
    if ($env:NEXCAB_XWIN_CACHE -and [IO.Path]::IsPathRooted($env:NEXCAB_XWIN_CACHE)) {
        $Marker = Get-Item -LiteralPath (Join-Path $env:NEXCAB_XWIN_CACHE 'xwin/DONE') -ErrorAction SilentlyContinue
    }
    if (-not $Marker -or $Marker.PSIsContainer -or $Marker.Length -eq 0) {
        Exit-Unavailable 'Set NEXCAB_XWIN_CACHE to an absolute path to the prepared private Windows SDK and CRT cache containing xwin/DONE.'
    }

    if ($Selected['-Offline']) { $env:NEXCAB_NETWORK_MODE = 'none' }
    $Compose = @('compose', '-f', $ComposeFile)
    if ($Selected['-Check'] -or $Selected['-Offline']) {
        $Image = & $Docker.Source @Compose config --images windows-cross
        if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
        if ($Image) { & $Docker.Source image inspect $Image 2>$null | Out-Null }
        if (-not $Image -or $LASTEXITCODE -ne 0) {
            Exit-Unavailable "Local Windows build image is unavailable. Build it with docker compose -f `"$ComposeFile`" build windows-cross."
        }
    }

    Write-Output 'Docker target: x86_64-pc-windows-msvc'
    Write-Output "Build output: $(Join-Path $Root 'target/container/windows-cross')"
    if ($Selected['-Package']) {
        $Dist = $env:NEXCAB_DIST_DIR
        if (-not $Dist) { $Dist = Join-Path $Root 'dist' }
        if (-not [IO.Path]::IsPathRooted($Dist)) { $Dist = Join-Path (Split-Path $ComposeFile) $Dist }
        Write-Output "Package output: $Dist"
    }
    if ($Selected['-Check']) { exit 0 }

    $Run = @('run', '--rm', '-T', '--interactive=false', '--no-deps')
    if ($Selected['-Offline']) {
        # Remove the build definition so a missing image cannot trigger a rebuild.
        "services:`n  windows-cross:`n    build: !reset null" |
            & $Docker.Source @Compose -f - @Run --pull never windows-cross @Forward
    } else {
        & $Docker.Source @Compose @Run windows-cross @Forward
    }
    exit $LASTEXITCODE
} catch {
    [Console]::Error.WriteLine($_)
    exit 1
} finally {
    $env:NEXCAB_GIT_COMMON_DIR = $OriginalCommon
    $env:NEXCAB_NETWORK_MODE = $OriginalNetwork
    Pop-Location
}
