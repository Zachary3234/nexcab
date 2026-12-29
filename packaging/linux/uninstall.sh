#!/usr/bin/env bash
# NexCab uninstaller (Linux).
#
# Stops and deregisters the systemd user service for this installation and
# removes only the program directory and the installer-generated unit file.
# The home directory (identity, config, service files, database, logs, cache)
# is always preserved; there is no implicit home-deletion shortcut. Repeated
# uninstalls are idempotent and exit 0.
#
# Safety boundaries enforced here:
# - A unit file is only touched when it is a regular file, carries the
#   installer marker, and its ExecStart executable is exactly this
#   installation's nexcabd (the ownership check nexcab-service.sh applies).
#   Foreign, unmarked or other-directory units are never disabled, stopped or
#   removed; a symlinked unit is refused outright. In all those cases the
#   uninstall fails and preserves the scene untouched.
# - A failing `systemctl --user disable --now` aborts the uninstall before
#   anything is deleted; the program directory and the unit are preserved.
#   Stop failures are never swallowed with `|| true`.
# - --no-service only removes a pure program installation (no unit file).
#   When this installation owns a registered unit it refuses to delete
#   anything, so a running or enabled service is never left dangling.
set -euo pipefail

PROGRAM=uninstall.sh

die() {
    printf '%s: error: %s\n' "$PROGRAM" "$*" >&2
    exit 1
}

note() {
    printf '%s: %s\n' "$PROGRAM" "$*"
}

src_dir=$(cd -- "$(dirname -- "$0")" && pwd)
prefix=""
home_override=""
no_service=0

while [ $# -gt 0 ]; do
    case "$1" in
        --prefix)
            [ $# -ge 2 ] || die "--prefix requires a value"
            prefix=$2
            shift 2
            ;;
        --prefix=*)
            prefix=${1#--prefix=}
            shift
            ;;
        --home)
            [ $# -ge 2 ] || die "--home requires a value"
            home_override=$2
            shift 2
            ;;
        --home=*)
            home_override=${1#--home=}
            shift
            ;;
        --no-service)
            no_service=1
            shift
            ;;
        --help | -h)
            printf 'Usage: %s [--prefix <dir>] [--home <dir>] [--no-service]\n' "$PROGRAM"
            printf 'Removes the nexcab program directory and its installer-generated unit; the home is preserved.\n'
            printf '%s\n' '--no-service only removes a pure program installation; it refuses to remove a registered service unit.'
            exit 0
            ;;
        *)
            die "unknown argument: $1"
            ;;
    esac
done

[ "$(id -u)" -ne 0 ] || die "refusing to run as root"

# Pre-load integrity gate: verify the package manifest, SHA256SUMS and the
# helper itself BEFORE sourcing any package-provided shell code. Only system
# commands and basic shell parsing are used here; no archive code runs first.
[ -f "$src_dir/manifest.json" ] && [ ! -L "$src_dir/manifest.json" ] \
    || die "manifest.json is missing or unsafe in the package directory"
[ -f "$src_dir/SHA256SUMS" ] && [ ! -L "$src_dir/SHA256SUMS" ] \
    || die "SHA256SUMS is missing or unsafe in the package directory"
common_listed=0
daemon_listed=0
while IFS= read -r line; do
    [ -n "$line" ] || die "malformed empty line in SHA256SUMS"
    digest=${line%% *}
    relpath=${line#*  }
    [ "$digest" != "$line" ] && [ "$relpath" != "$line" ] \
        || die "malformed line in SHA256SUMS"
    case "$digest" in
        *[!0-9a-fA-F]*) die "malformed digest in SHA256SUMS" ;;
    esac
    [ "${#digest}" -eq 64 ] || die "malformed digest in SHA256SUMS"
    case "$relpath" in
        "" | /* | *..* | *\\*) die "unsafe path in SHA256SUMS: $relpath" ;;
    esac
    target=$src_dir/$relpath
    [ -f "$target" ] && [ ! -L "$target" ] || die "packaged file missing or unsafe: $relpath"
    actual=$(sha256sum -- "$target" | cut -d' ' -f1)
    [ "$actual" = "$digest" ] || die "digest mismatch for $relpath"
    case "$relpath" in
        common.sh) common_listed=1 ;;
        bin/nexcabd) daemon_listed=1 ;;
    esac
done <"$src_dir/SHA256SUMS"
[ "$common_listed" -eq 1 ] || die "SHA256SUMS does not list common.sh; refusing to load package helpers"
[ -f "$src_dir/common.sh" ] && [ ! -L "$src_dir/common.sh" ] \
    || die "common.sh is missing or unsafe in the package directory"
[ "$daemon_listed" -eq 1 ] || die "SHA256SUMS does not list bin/nexcabd"

# Only after the package and common.sh digest have been verified may the
# helper be sourced (it is the first package-provided code that runs).
# shellcheck source=packaging/linux/common.sh
. "$src_dir/common.sh"

if [ -z "$prefix" ]; then
    prefix=${HOME:-}/.local
fi
[ -n "${HOME:-}" ] || die "HOME is not set"
prefix=$(cd -- "$prefix" 2>/dev/null && pwd) || die "prefix directory does not exist: nothing to uninstall"

# Shared cross-process lock with the upgrade/restore tool and the installer:
# the same <prefix>/lib/nexcab-upgrade-state/.upgrade-lock file held with an
# exclusive flock for the whole stop/check/delete critical section (never
# unlinked; stale takeover is atomic through the kernel flock, live holders
# reject the operation). The native maintenance process takes the same lock.
nexcab_acquire_upgrade_lock "$prefix" "uninstall" "$src_dir/bin/nexcabd"

program_dir=$prefix/lib/nexcab
record=$program_dir/.nexcab-install.env
config_home=${XDG_CONFIG_HOME:-${HOME:-}/.config}
unit=$config_home/systemd/user/nexcab.service

home=""
removed=0

if [ -d "$program_dir" ]; then
    # Only remove the directory when the install record proves ownership.
    nexcab_read_install_record "$record" "$program_dir exists but has no nexcab install record; refusing to remove it"
    home=${NEXCAB_HOME:-}
    [ "$NEXCAB_PREFIX" = "$prefix" ] && [ "${home_override:-$home}" = "$home" ] || die "installation roots do not match the record"
    nexcab_check_home "$home"
    [ -n "$home" ] || die "install record does not name a home directory"
fi

# Hold the same-home instance write lock across stop/delete when possible.
# If the lock is currently held by the installation's own active managed
# service, the stop path below stops that service first and then acquires
# the lock before deleting anything; any other holder rejects the uninstall
# without deleting the unit or program directory.
home_lock_held=0
home_lock_file=""
if [ -n "$home" ]; then
    home_lock_file=$home/data/nexcab.lock
    if [ -L "$home_lock_file" ]; then
        die "$home_lock_file is a symlink; refusing to use the home instance lock"
    fi
fi
acquire_home_lock() {
    if [ -z "$home" ]; then
        return 0
    fi
    if [ -e "$home_lock_file" ] || [ -d "$home/data" ]; then
        nexcab_acquire_instance_lock "$home_lock_file" || return 1
    fi
    return 0
}
wait_and_acquire_home_lock() {
    if [ "$home_lock_held" -eq 1 ]; then
        return 0
    fi
    local deadline=$(( $(date +%s) + 30 ))
    while [ "$(date +%s)" -lt "$deadline" ]; do
        if acquire_home_lock; then
            return 0
        fi
        sleep 0.2
    done
    if acquire_home_lock; then
        return 0
    fi
    return 1
}
if [ -n "$home" ] && { [ -e "$home_lock_file" ] || [ -d "$home/data" ]; }; then
    acquire_home_lock || true
fi

# --- service unit classification -------------------------------------------
# The unit is only touched when it is provably ours. A symlinked, foreign or
# other-directory unit blocks the uninstall and is preserved untouched; no
# systemctl disable/stop call is made for anything that is not ours.
unit_state=absent
if [ -L "$unit" ]; then
    unit_state=symlink
elif [ -f "$unit" ]; then
    if nexcab_unit_is_owned "$unit" "$program_dir" "$home"; then
        unit_state=owned
    else
        unit_state=foreign
    fi
fi

case "$unit_state" in
    symlink)
        die "$unit is a symlink; refusing to follow, stop or remove it; resolve it manually, then re-run"
        ;;
    foreign)
        die "$unit is not managed by this installation (missing installer marker or ExecStart pointing elsewhere); leaving it untouched and removing nothing; resolve it manually"
        ;;
    owned)
        if [ "$no_service" -eq 1 ]; then
            unit_enabled=""
            unit_active=""
            if command -v systemctl >/dev/null 2>&1; then
                unit_enabled=$(systemctl --user is-enabled nexcab.service 2>/dev/null || true)
                unit_active=$(systemctl --user is-active nexcab.service 2>/dev/null || true)
            fi
            die "--no-service refuses to remove the installation's registered service unit $unit (is-enabled: ${unit_enabled:-unknown}, is-active: ${unit_active:-unknown}); re-run without --no-service to stop and deregister it, or remove the unit manually"
        fi
        command -v systemctl >/dev/null 2>&1 || die "systemctl is not available; refusing to remove the program directory while the installation's service unit $unit may still be registered; resolve the unit manually"
        systemctl --user disable --now nexcab.service || die "systemctl --user disable --now nexcab.service failed; the program directory and the unit $unit are preserved"
        note "stopped and deregistered the systemd user service"
        if [ -n "$home" ] && { [ -e "$home_lock_file" ] || [ -d "$home/data" ]; }; then
            wait_and_acquire_home_lock || die "the home instance lock ($home_lock_file) is still held after stopping the service; refusing to delete the unit or program directory"
        fi
        ;;
    absent)
        :
        ;;
esac

# --- removal ----------------------------------------------------------------
# A foreign holder of the home instance lock (including a foreground daemon)
# blocks deletion; only the owned-unit stop path above may release it.
if [ -n "$home" ] && { [ -e "$home_lock_file" ] || [ -d "$home/data" ]; } && [ "$home_lock_held" -ne 1 ]; then
    die "a running instance or other writer holds the home lock ($home_lock_file); refusing to delete the installation"
fi
# The unit file is removed only after a successful stop and deregistration
# (there is nothing to deregister when no unit exists).
if [ "$unit_state" = "owned" ]; then
    rm -f -- "$unit" || die "cannot remove $unit"
    note "removed the installer-generated unit $unit"
    if command -v systemctl >/dev/null 2>&1; then
        systemctl --user daemon-reload >/dev/null 2>&1 || note "warning: daemon-reload failed; the removed unit may stay loaded until the next reload"
    fi
fi

if [ -d "$program_dir" ]; then
    rm -rf -- "$program_dir" || die "cannot remove $program_dir"
    removed=1
    note "removed the program directory $program_dir"
else
    note "no program directory at $program_dir; nothing to remove"
fi

if [ "$home_lock_held" -eq 1 ]; then
    exec 8>&-
    home_lock_held=0
fi
if [ -n "${home:-}" ] && [ -d "$home" ]; then
    cat <<PRESERVED
Preserved (never removed by this uninstaller):
  home: $home
    identity/   node identity key
    config.toml configuration
    services/   local service definitions
    data/       SQLite database and instance lock
    logs/       daemon logs
    cache/      rebuildable cache
Reinstalling the same version restores the programs; the recorded identity is
reused automatically on the next start.
PRESERVED
else
    printf 'no home directory was found to preserve\n'
fi

[ "$removed" -ne 1 ] || note "uninstall complete"
exit 0
