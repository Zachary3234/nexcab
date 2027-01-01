#!/usr/bin/env bash

set -u

usage_error() {
    printf '%s\nUsage: %s [--native|--docker] [--target linux-gnu|linux-musl|windows-gnu|windows-msvc] [--crt static|dynamic] [--debug|--package] [--check] [--offline] [--accept-microsoft-license] [--verify default|rust|full]\n' "$1" "$0" >&2
    exit 2
}

unavailable() {
    printf '%s\n' "$1" >&2
    exit 3
}

bind_mount() {
    local source=$1
    if [[ $source == *[,\"]* ]]; then
        printf 'type=bind,"source=%s",target=%s,readonly' "${source//\"/\"\"}" "$2"
    else
        printf 'type=bind,source=%s,target=%s,readonly' "$source" "$2"
    fi
}

native=0 docker_only=0 debug=0 package=0 check=0 offline=0 accept=0
target="" crt="" verify=""
forward=()
while (( $# )); do
    argument=$1
    shift
    case "$argument" in
        --native) flag=native ;;
        --docker) flag=docker_only ;;
        --debug) flag=debug ;;
        --package) flag=package ;;
        --check) flag=check ;;
        --offline) flag=offline ;;
        --accept-microsoft-license) flag=accept ;;
        --target|--crt|--verify)
            flag=${argument#--}
            [[ -z ${!flag} ]] || usage_error "Duplicate argument: $argument"
            [[ ${1:-} && $1 != -* ]] || usage_error "Missing value for $argument"
            printf -v "$flag" '%s' "$1"
            shift
            continue
            ;;
        *) usage_error "Unknown argument: $argument" ;;
    esac
    (( ! ${!flag} )) || usage_error "Duplicate argument: $argument"
    printf -v "$flag" '%s' 1
    case "$argument" in
        --debug|--package|--offline) forward+=("$argument") ;;
    esac
done
(( !(native && docker_only) )) || usage_error '--native and --docker are mutually exclusive.'
(( !(debug && package) )) || usage_error '--debug and --package are mutually exclusive.'

case "$target" in
    ""|linux-musl) service=linux-musl; triple=x86_64-unknown-linux-musl ;;
    linux-gnu) service=""; triple=x86_64-unknown-linux-gnu ;;
    windows-gnu) service=windows-gnu; triple=x86_64-pc-windows-gnu ;;
    windows-msvc) service=windows-xwin; triple=x86_64-pc-windows-msvc ;;
    *) usage_error "Unsupported target: $target" ;;
esac
if [[ $verify ]]; then
    if (( !docker_only || debug || package || accept )) || [[ $target != linux-musl || $verify != default && $verify != rust && $verify != full ]]; then
        usage_error '--verify default|rust|full requires --docker --target linux-musl and conflicts with --debug, --package and --accept-microsoft-license.'
    fi
    service=linux-verify
    forward+=(--verify "$verify")
fi
if [[ $crt ]]; then
    [[ $crt == static || $crt == dynamic ]] || usage_error "Unsupported CRT: $crt"
    [[ $target == windows-msvc ]] || usage_error '--crt requires --target windows-msvc.'
fi
if (( accept )); then
    if (( !docker_only || check || offline )) || [[ $service != windows-xwin ]]; then
        usage_error '--accept-microsoft-license requires --docker --target windows-msvc and conflicts with --check and --offline.'
    fi
    [[ ! ${NEXCAB_XWIN_CACHE:-} ]] || usage_error '--accept-microsoft-license conflicts with NEXCAB_XWIN_CACHE.'
    forward+=(--accept-microsoft-license)
fi
if [[ $service == windows-* ]]; then
    (( !native )) || usage_error "$target requires Docker on Linux."
    docker_only=1
fi
if [[ -z $service ]] && (( docker_only )); then
    usage_error 'linux-gnu requires native tools.'
fi

script_path=${BASH_SOURCE[0]}
[[ $script_path == */* ]] || script_path=./$script_path
unset CDPATH
root=$(cd -P -- "${script_path%/*}/.." && pwd -P) || exit 1
cd -- "$root" || exit 1

if (( !docker_only )); then
    native_args=("${forward[@]}")
    [[ ! $target ]] || native_args+=(--target "$triple")
    version=""
    if command -v node >/dev/null; then
        version=$(node --version) || exit "$?"
        if [[ ! $version =~ ^v[0-9]+\.[0-9]+\.[0-9]+([-+][0-9A-Za-z.-]+)?$ ]]; then
            printf 'Unexpected output from node --version.\n' >&2
            exit 1
        fi
    fi
    if [[ $version =~ ^v([2-9][0-9]|[1-9][0-9]{2,})\.[0-9]+\.[0-9]+([-+].*)?$ ]]; then
        if (( check )); then
            node "$root/scripts/build/build.js" --check "${native_args[@]}"
            status=$?
        else
            probe=$(node "$root/scripts/build/build.js" --check "${native_args[@]}")
            status=$?
            if (( status == 0 )); then
                exec node "$root/scripts/build/build.js" "${native_args[@]}"
            fi
            [[ -z $probe ]] || printf '%s\n' "$probe"
        fi
        (( status == 3 )) || exit "$status"
    else
        printf 'Node.js 20 or newer is required for native builds.\n' >&2
    fi
    (( !native )) && [[ $service ]] || unavailable 'Native build tools are unavailable for the selected target.'
    printf 'Native build tools are unavailable. Checking Docker Compose.\n' >&2
fi

command -v docker >/dev/null ||
    unavailable 'Docker is unavailable. Install Docker with Compose or use a native toolchain for your target.'
docker compose version >/dev/null ||
    unavailable 'Docker Compose is unavailable. Check that the Docker Compose plugin is installed.'
engine=$(docker info --format '{{.OSType}}') ||
    unavailable 'The Docker daemon is unavailable. Check that it is running and accessible.'
[[ $engine == linux ]] || unavailable 'NexCab build images require a Linux Docker daemon.'

# Resolve linked worktree metadata without relying on a host Git executable.
if [[ -f .git && -z ${NEXCAB_GIT_COMMON_DIR:-} ]]; then
    gitfile=$(<.git)
    gitfile=${gitfile%$'\r'}
    if [[ $gitfile != 'gitdir: '?* ]]; then
        printf 'Invalid Git worktree pointer in %s/.git.\n' "$root" >&2
        exit 1
    fi
    gitdir=$(cd -P -- "${gitfile#gitdir: }" && pwd -P) || exit 1
    common=$gitdir
    if [[ -f $gitdir/commondir ]]; then
        common=$(<"$gitdir/commondir")
        common=${common%$'\r'}
        [[ $common == /* ]] || common=$gitdir/$common
    fi
    NEXCAB_GIT_COMMON_DIR=$(cd -P -- "$common" && pwd -P) || exit 1
    export NEXCAB_GIT_COMMON_DIR
fi
export NEXCAB_UID="${NEXCAB_UID:-$UID}" NEXCAB_GID="${NEXCAB_GID:-${GROUPS[0]:-0}}"

if [[ $service == windows-* && ${NEXCAB_RELEASE_CHANNEL:-dev} != dev ]]; then
    unavailable 'Windows cross-builds require the dev channel.'
fi
if [[ $service == windows-xwin ]]; then
    sdk=${NEXCAB_XWIN_CACHE:-}
    if [[ $sdk && ( $sdk != /* || ! -f $sdk/xwin/DONE || ! -s $sdk/xwin/DONE ) ]]; then
        unavailable 'Set NEXCAB_XWIN_CACHE to an absolute path to the prepared private Windows SDK and CRT cache containing xwin/DONE.'
    fi
    forward+=(--crt "${crt:-static}")
fi

compose=(docker compose -f "$root/scripts/build/compose.yaml")
if (( offline )); then
    export NEXCAB_NETWORK_MODE=none
fi
service_hash() {
    local output pattern
    # Keep trailing newlines so extra output cannot be mistaken for a single hash.
    output=$("${compose[@]}" "$@" config --hash "$service" "$service" && printf '.') || return "$?"
    pattern="^$service[[:blank:]]+([[:xdigit:]]{64})"$'\n'\.$
    [[ $output =~ $pattern ]] || unavailable "Unexpected Compose config hash for $service."
    printf '%s' "${BASH_REMATCH[1],,}"
}

override_hash() {
    printf 'services:\n  %s:\n    %s\n' "$service" "$1" | service_hash -f -
}

if [[ $service == windows-* ]]; then
    # Compare Compose's resolved model after overriding only the field under test.
    actual=$(service_hash) || exit "$?"
    expected=$(override_hash $'environment:\n      NEXCAB_RELEASE_CHANNEL: dev') || exit "$?"
    [[ $actual == "$expected" ]] || unavailable 'Windows cross-builds require the dev channel.'
    if (( accept )); then
        expected=$(override_hash $'environment:\n      NEXCAB_XWIN_EXTERNAL: ""') || exit "$?"
        [[ $actual == "$expected" ]] || usage_error '--accept-microsoft-license conflicts with NEXCAB_XWIN_CACHE.'
        disabled=$(override_hash 'network_mode: none') || exit "$?"
        [[ $actual != "$disabled" ]] || usage_error '--accept-microsoft-license conflicts with NEXCAB_NETWORK_MODE=none.'
    fi
fi
if (( check || offline )) || [[ $verify ]]; then
    image=$("${compose[@]}" config --images "$service") || exit "$?"
    if [[ -z $image ]] || ! docker image inspect "$image" >/dev/null 2>&1; then
        unavailable "Local build image is unavailable (${image:-$service}). Build it with docker compose -f \"$root/scripts/build/compose.yaml\" build $service."
    fi
fi

if [[ $service == windows-xwin ]] && (( check || offline )); then
    # Read the resolved Compose values using Node from the cached image.
    config=$("${compose[@]}" config --format json "$service") || exit "$?"
    settings=$(printf '%s' "$config" | docker run --rm -i --pull never --network none --read-only \
        --entrypoint node "$image" -e '
            const config = JSON.parse(require("node:fs").readFileSync(0, "utf8"));
            const service = config.services["windows-xwin"];
            const env = service.environment;
            const source = env.NEXCAB_XWIN_EXTERNAL === "1"
                ? service.volumes.find(volume => volume.type === "bind" && volume.target === "/sdk")?.source
                : config.volumes?.xwin?.name;
            const values = [env.NEXCAB_RELEASE_CHANNEL, env.NEXCAB_UID, env.NEXCAB_GID,
                env.NEXCAB_XWIN_EXTERNAL, source];
            if (values.some(value => /[\r\n]/.test(value ?? ""))) process.exit(1);
            console.log(values.join("\n"));
        ') || exit "$?"
    mapfile -t values <<< "$settings"
    [[ ${values[0]:-} == dev ]] || unavailable 'Windows cross-builds require the dev channel.'
    cache=${values[4]:-}
    if [[ $sdk || ${values[3]:-} == 1 ]]; then
        [[ ${values[3]:-} == 1 && $cache == /* ]] ||
            unavailable 'The Windows build service must bind an absolute external NEXCAB_XWIN_CACHE directory.'
        mount=$(bind_mount "$cache" /xwin-cache)
    else
        if [[ ! $cache ]] || ! docker volume inspect "$cache" >/dev/null 2>&1; then
            unavailable 'Windows SDK cache volume is unavailable. Prepare it with --docker --target windows-msvc --accept-microsoft-license or set NEXCAB_XWIN_CACHE.'
        fi
        mount="type=volume,source=$cache,target=/xwin-cache,readonly,volume-nocopy"
    fi
    docker run --rm --pull never --network none --read-only -w /src \
        -e "NEXCAB_UID=${values[1]:-}" -e "NEXCAB_GID=${values[2]:-}" \
        --mount "$(bind_mount "$root" /src)" --mount "$mount" \
        --entrypoint node "$image" -e "process.exit(require('./scripts/build/docker/entry.js').checkSdk('/xwin-cache') ? 0 : 3)" ||
        unavailable 'Windows SDK cache is incomplete or could not be checked. Supply a complete cache with NEXCAB_XWIN_CACHE.'
fi

output_service=$service
[[ ! $verify ]] || output_service=linux-musl
printf 'Docker target: %s\nBuild output: %s\n' "$triple" "$root/target/container/$output_service"
if (( package )); then
    dist=${NEXCAB_DIST_DIR:-$root/dist}
    [[ $dist == /* ]] || dist=$root/scripts/build/$dist
    printf 'Package output: %s\n' "$dist"
fi
(( !check )) || exit 0

run=(run --rm -T --interactive=false --no-deps)
if (( accept )); then
    run+=(--build)
fi
if (( offline )); then
    # Remove the build definition so a missing image cannot trigger a rebuild.
    printf 'services:\n  %s:\n    build: !reset null\n' "$service" |
        "${compose[@]}" -f - "${run[@]}" --pull never "$service" "${forward[@]}"
else
    exec "${compose[@]}" "${run[@]}" "$service" "${forward[@]}"
fi
