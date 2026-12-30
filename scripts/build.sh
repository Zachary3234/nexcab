#!/usr/bin/env bash

set -u

usage_error() {
    printf '%s\nUsage: %s [--native|--docker] [--debug|--package] [--check] [--offline]\n' "$1" "$0" >&2
    exit 2
}

unavailable() {
    printf '%s\n' "$1" >&2
    exit 3
}

native=0 docker_only=0 debug=0 package=0 check=0 offline=0
forward=()
for argument in "$@"; do
    case "$argument" in
        --native) flag=native ;;
        --docker) flag=docker_only ;;
        --debug) flag=debug ;;
        --package) flag=package ;;
        --check) flag=check ;;
        --offline) flag=offline ;;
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

script_path=${BASH_SOURCE[0]}
[[ $script_path == */* ]] || script_path=./$script_path
unset CDPATH
root=$(cd -P -- "${script_path%/*}/.." && pwd -P) || exit 1
cd -- "$root" || exit 1

if (( !docker_only )); then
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
            node "$root/scripts/build/build.js" --check "${forward[@]}"
            status=$?
        else
            probe=$(node "$root/scripts/build/build.js" --check "${forward[@]}")
            status=$?
            if (( status == 0 )); then
                exec node "$root/scripts/build/build.js" "${forward[@]}"
            fi
            [[ -z $probe ]] || printf '%s\n' "$probe"
        fi
        (( status == 3 )) || exit "$status"
    else
        printf 'Node.js 20 or newer is required for native builds.\n' >&2
    fi
    (( !native )) || unavailable 'Use --docker to build with Docker Compose.'
    printf 'Native build tools are unavailable. Checking Docker Compose.\n' >&2
fi

command -v docker >/dev/null ||
    unavailable 'Docker is unavailable. Install Docker with Compose or use the GitHub Actions package workflow.'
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

compose=(docker compose -f "$root/scripts/build/compose.yaml")
if (( offline )); then
    export NEXCAB_NETWORK_MODE=none
fi
if (( check || offline )); then
    image=$("${compose[@]}" config --images build) || exit "$?"
    if [[ -z $image ]] || ! docker image inspect "$image" >/dev/null 2>&1; then
        unavailable "Local build image is unavailable (${image:-build}). Build it with docker compose -f \"$root/scripts/build/compose.yaml\" build build."
    fi
fi

printf 'Docker target: x86_64-unknown-linux-musl\nBuild output: %s\n' "$root/target/container/build"
if (( package )); then
    dist=${NEXCAB_DIST_DIR:-$root/dist}
    [[ $dist == /* ]] || dist=$root/scripts/build/$dist
    printf 'Package output: %s\n' "$dist"
fi
(( !check )) || exit 0

run=(run --rm -T --interactive=false --no-deps)
if (( offline )); then
    # Remove the build definition so a missing image cannot trigger a rebuild.
    printf 'services:\n  build:\n    build: !reset null\n' |
        "${compose[@]}" -f - "${run[@]}" --pull never build "${forward[@]}"
else
    exec "${compose[@]}" "${run[@]}" build "${forward[@]}"
fi
