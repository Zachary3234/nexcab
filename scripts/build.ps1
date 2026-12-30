# The platform entry checks its switches before probing external tools.
$PSNativeCommandUseErrorActionPreference = $false

function Exit-Usage([string]$Message) {
    [Console]::Error.WriteLine($Message)
    [Console]::Error.WriteLine('Usage: build.ps1 [-Native|-Docker] [-Target linux-gnu|linux-musl|windows-gnu|windows-msvc] [-Crt static|dynamic] [-Debug|-Package] [-Check] [-Offline] [-AcceptMicrosoftLicense]')
    exit 2
}

function Exit-Unavailable([string]$Message) {
    [Console]::Error.WriteLine($Message)
    exit 3
}

$WindowsHost = [Environment]::OSVersion.Platform -eq 'Win32NT'
function Test-AbsolutePath([string]$Path) {
    if ($WindowsHost) { return $Path -match '^(?:[A-Za-z]:[/\\]|[/\\]{2}[^/\\]+[/\\][^/\\]+)' }
    return $Path.StartsWith('/')
}

function New-BindMount([string]$Source, [string]$Target) {
    $SourceField = "source=$Source"
    if ($Source -match '[,"]') { $SourceField = '"' + $SourceField.Replace('"', '""') + '"' }
    return "type=bind,$SourceField,target=$Target,readonly"
}

$Flags = @{
    '-Native' = $null
    '-Docker' = $null
    '-Debug' = '--debug'
    '-Package' = '--package'
    '-Check' = $null
    '-Offline' = '--offline'
    '-AcceptMicrosoftLicense' = '--accept-microsoft-license'
    '-Target' = $null
    '-Crt' = $null
}
$Selected = @{}
$Forward = @(
    for ($Index = 0; $Index -lt $args.Count; $Index++) {
        $Argument = $args[$Index]
        if (-not $Flags.ContainsKey($Argument)) { Exit-Usage "Unknown argument: $Argument" }
        if ($Selected.ContainsKey($Argument)) { Exit-Usage "Duplicate argument: $Argument" }
        if ($Argument -in '-Target', '-Crt') {
            $Index++
            if (-not $args[$Index] -or $args[$Index] -like '-*') { Exit-Usage "Missing value for $Argument" }
            $Selected[$Argument] = $args[$Index]
        } else {
            $Selected[$Argument] = $true
            if ($Flags[$Argument]) { $Flags[$Argument] }
        }
    }
)
if ($Selected['-Native'] -and $Selected['-Docker']) { Exit-Usage '-Native and -Docker are mutually exclusive.' }
if ($Selected['-Debug'] -and $Selected['-Package']) { Exit-Usage '-Debug and -Package are mutually exclusive.' }
$Target = $Selected['-Target']
$Crt = $Selected['-Crt']
$DockerTarget = $Target
if (-not $DockerTarget) { $DockerTarget = 'windows-msvc' }
$Targets = @{
    'linux-gnu' = 'x86_64-unknown-linux-gnu'
    'linux-musl' = 'x86_64-unknown-linux-musl'
    'windows-gnu' = 'x86_64-pc-windows-gnu'
    'windows-msvc' = 'x86_64-pc-windows-msvc'
}
$Services = @{
    'linux-musl' = 'linux-musl'
    'windows-gnu' = 'windows-gnu'
    'windows-msvc' = 'windows-xwin'
}
if (-not $Targets.ContainsKey($DockerTarget)) { Exit-Usage "Unsupported target: $Target" }
$Service = $Services[$DockerTarget]
$Triple = $Targets[$DockerTarget]
if ($Crt) {
    if ($Crt -cnotin 'static', 'dynamic') { Exit-Usage "Unsupported CRT: $Crt" }
    if ($DockerTarget -ne 'windows-msvc' -or (-not $Target -and -not $WindowsHost -and -not $Selected['-Docker'])) {
        Exit-Usage '-Crt requires the windows-msvc target.'
    }
}
$ExternalCache = $null
if ($Service -eq 'windows-xwin') { $ExternalCache = $env:NEXCAB_XWIN_CACHE }
if ($Selected['-AcceptMicrosoftLicense']) {
    if (-not $Selected['-Docker'] -or $Service -ne 'windows-xwin' -or $Selected['-Check'] -or $Selected['-Offline']) {
        Exit-Usage '-AcceptMicrosoftLicense requires Docker windows-msvc and conflicts with -Check and -Offline.'
    }
    if ($ExternalCache) { Exit-Usage '-AcceptMicrosoftLicense conflicts with NEXCAB_XWIN_CACHE.' }
}
$DockerOnlyTarget = $Target -eq 'windows-gnu' -or ($Target -eq 'windows-msvc' -and -not $WindowsHost) -or
    ($Target -eq 'linux-musl' -and $WindowsHost)
if ($Selected['-Native'] -and $DockerOnlyTarget) { Exit-Usage "$Target requires Docker on this host." }
if ($Target -eq 'linux-gnu' -and ($Selected['-Docker'] -or $WindowsHost)) {
    Exit-Usage 'linux-gnu requires native Linux tools.'
}

$Root = Split-Path -Parent $PSScriptRoot
$Entry = Join-Path $PSScriptRoot 'build/build.js'
$ComposeFile = Join-Path $PSScriptRoot 'build/compose.yaml'
$OriginalCommon = $env:NEXCAB_GIT_COMMON_DIR
$OriginalNetwork = $env:NEXCAB_NETWORK_MODE
Push-Location -LiteralPath $Root -ErrorAction Stop
try {
    if (-not $Selected['-Docker'] -and -not $DockerOnlyTarget) {
        $NativeArgs = $Forward
        if ($Target) { $NativeArgs += @('--target', $Triple) }
        if ($Crt) { $NativeArgs += @('--crt', $Crt) }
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
                & $Node.Source $Entry --check @NativeArgs
                $Status = $LASTEXITCODE
            } else {
                $Probe = & $Node.Source $Entry --check @NativeArgs
                $Status = $LASTEXITCODE
                if ($Status -eq 0) {
                    & $Node.Source $Entry @NativeArgs
                    exit $LASTEXITCODE
                }
                $Probe | Write-Output
            }
            if ($Status -ne 3) { exit $Status }
        } else {
            [Console]::Error.WriteLine('Node.js 20 or newer is required for native builds.')
        }
        if ($Selected['-Native'] -or -not $Service) {
            Exit-Unavailable 'Native build tools are unavailable for the selected target.'
        }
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

    if ($Service -like 'windows-*' -and $env:NEXCAB_RELEASE_CHANNEL -and $env:NEXCAB_RELEASE_CHANNEL -cne 'dev') {
        Exit-Unavailable 'Windows cross-builds require the dev channel.'
    }
    if ($ExternalCache) {
        $Marker = $null
        if (Test-AbsolutePath $ExternalCache) {
            $Marker = Get-Item -LiteralPath (Join-Path $ExternalCache 'xwin/DONE') -ErrorAction SilentlyContinue
        }
        if (-not $Marker -or $Marker.PSIsContainer -or $Marker.Length -eq 0) {
            Exit-Unavailable 'Set NEXCAB_XWIN_CACHE to an absolute path to the prepared private Windows SDK and CRT cache containing xwin/DONE.'
        }
    }

    if ($Selected['-Offline']) { $env:NEXCAB_NETWORK_MODE = 'none' }
    $Compose = @('compose', '-f', $ComposeFile)
    $Preflight = $Selected['-Check'] -or $Selected['-Offline']
    if ($Service -like 'windows-*') {
        $ConfigOutput = & $Docker.Source @Compose config --format json $Service
        if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
        $Config = ConvertFrom-Json -InputObject ($ConfigOutput -join "`n") -ErrorAction Stop
        $WindowsService = $Config.services.$Service
        if ($WindowsService.environment.NEXCAB_RELEASE_CHANNEL -cne 'dev') {
            Exit-Unavailable 'Windows cross-builds require the dev channel.'
        }
        if ($Selected['-AcceptMicrosoftLicense']) {
            if ($WindowsService.environment.NEXCAB_XWIN_EXTERNAL -ceq '1') {
                Exit-Usage '-AcceptMicrosoftLicense conflicts with NEXCAB_XWIN_CACHE.'
            }
            if ($WindowsService.network_mode -ceq 'none') {
                Exit-Usage '-AcceptMicrosoftLicense conflicts with NEXCAB_NETWORK_MODE=none.'
            }
        }
        $Image = $WindowsService.image
    } elseif ($Preflight) {
        $Image = & $Docker.Source @Compose config --images $Service
        if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
    }
    if ($Preflight) {
        if ($Image) { & $Docker.Source image inspect $Image 2>$null | Out-Null }
        if (-not $Image -or $LASTEXITCODE -ne 0) {
            Exit-Unavailable "Local build image is unavailable. Build it with docker compose -f `"$ComposeFile`" build $Service."
        }
    }

    if ($Preflight -and $Service -eq 'windows-xwin') {
        $UsesExternal = $WindowsService.environment.NEXCAB_XWIN_EXTERNAL -ceq '1'
        if ($ExternalCache -or $UsesExternal) {
            $SdkBind = $WindowsService.volumes | Where-Object { $_.type -ceq 'bind' -and $_.target -ceq '/sdk' }
            if (-not $UsesExternal -or -not $SdkBind.source -or -not (Test-AbsolutePath $SdkBind.source)) {
                Exit-Unavailable 'The Windows build service must bind an absolute external NEXCAB_XWIN_CACHE directory.'
            }
            $CacheMount = New-BindMount $SdkBind.source '/xwin-cache'
        } else {
            $Volume = $Config.volumes.xwin.name
            if ($Volume) { & $Docker.Source volume inspect $Volume 2>$null | Out-Null }
            if (-not $Volume -or $LASTEXITCODE -ne 0) {
                Exit-Unavailable 'Windows SDK cache volume is unavailable. Prepare it with -Docker -AcceptMicrosoftLicense or set NEXCAB_XWIN_CACHE.'
            }
            $CacheMount = "type=volume,source=$Volume,target=/xwin-cache,readonly,volume-nocopy"
        }

        # Inspect the prepared inputs with the same identity as the build service.
        $SourceMount = New-BindMount $Root '/src'
        $BuildUid = "NEXCAB_UID=$($WindowsService.environment.NEXCAB_UID)"
        $BuildGid = "NEXCAB_GID=$($WindowsService.environment.NEXCAB_GID)"
        $CacheCheck = "process.exit(require('./scripts/build/docker/entry.js').checkSdk('/xwin-cache') ? 0 : 3)"
        & $Docker.Source run --rm --pull never --network none --read-only `
            -w /src -e $BuildUid -e $BuildGid --mount $SourceMount --mount $CacheMount `
            --entrypoint node $Image -e $CacheCheck
        if ($LASTEXITCODE -ne 0) {
            Exit-Unavailable 'Windows SDK cache is incomplete or could not be checked. Supply a complete cache with NEXCAB_XWIN_CACHE.'
        }
    }

    Write-Output "Docker target: $Triple"
    Write-Output "Build output: $(Join-Path $Root "target/container/$Service")"
    if ($Selected['-Package']) {
        $Dist = $env:NEXCAB_DIST_DIR
        if (-not $Dist) { $Dist = Join-Path $Root 'dist' }
        if (-not [IO.Path]::IsPathRooted($Dist)) { $Dist = Join-Path (Split-Path $ComposeFile) $Dist }
        Write-Output "Package output: $Dist"
    }
    if ($Selected['-Check']) { exit 0 }

    if ($Service -eq 'windows-xwin') {
        if (-not $Crt) { $Crt = 'static' }
        $Forward += @('--crt', $Crt)
    }
    $Run = @('run', '--rm', '-T', '--interactive=false', '--no-deps')
    if ($Selected['-AcceptMicrosoftLicense']) { $Run += '--build' }
    if ($Selected['-Offline']) {
        # Remove the build definition so a missing image cannot trigger a rebuild.
        "services:`n  ${Service}:`n    build: !reset null" |
            & $Docker.Source @Compose -f - @Run --pull never $Service @Forward
    } else {
        & $Docker.Source @Compose @Run $Service @Forward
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
