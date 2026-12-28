# Shared helper functions for the NexCab Linux installer and uninstaller.
#
# Sourced from the package directory by install.sh and uninstall.sh. Sourcing
# has no side effects; callers define die() and the paths/state they use. The
# lock protocol is identical to scripts/upgrade.js (an exclusive flock on
# <prefix>/lib/nexcab-upgrade-state/.upgrade-lock, never unlinked).

nexcab_check_lock() {
    [ ! -L "$1" ] && { [ ! -e "$1" ] || { [ -f "$1" ] && [ "$(stat -c %h -- "$1")" = 1 ]; }; } || die "unsafe lock: $1"
}

# Hold the shared upgrade lock on fd 9 until process exit.
nexcab_acquire_upgrade_lock() {
    local prefix=$1 action=$2
    [ "$(realpath -m -- "$prefix")" = "$prefix" ] && [[ "$prefix/" == "$HOME/"* ]] || die "unsafe prefix: $prefix"
    [ ! -L "$prefix/lib/nexcab" ] || die "program directory is a symlink"
    [ ! -L "$prefix/lib" ] || die "$prefix/lib is a symlink; refusing to lock or $action"
    state_dir=$prefix/lib/nexcab-upgrade-state
    if [ -L "$state_dir" ]; then
        die "$state_dir is a symlink; refusing to use the upgrade state lock"
    fi
    mkdir -p -- "$state_dir" 2>/dev/null || die "cannot create the upgrade state directory: $state_dir"
    chmod 0700 "$state_dir" 2>/dev/null || true
    lock_file=$state_dir/.upgrade-lock
    command -v flock >/dev/null 2>&1 || die "flock is required for $action/upgrade mutual exclusion but was not found on PATH"
    nexcab_check_lock "$lock_file"
    if [ ! -e "$lock_file" ]; then
        ( umask 077; : >>"$lock_file" ) 2>/dev/null || die "cannot create the upgrade lock: $lock_file"
    fi
    exec 9>>"$lock_file"
    if ! flock -n 9; then
        die "another nexcab install, upgrade, restore or uninstall operation is in progress for $prefix (lock $lock_file)"
    fi
    chmod 0600 "$lock_file" 2>/dev/null || true
    nexcab_require_completed "$state_dir/.upgrade-state.json"
}

nexcab_require_completed() {
    local file=$1
    if [ -e "$file" ] || [ -L "$file" ]; then
        [ ! -L "$file" ] && [ -f "$file" ] && python3 -c '
import json, sys
with open(sys.argv[1]) as f: ledger = json.load(f)
sys.exit(0 if ledger.get("tool") == "upgrade.js" and ledger.get("phase") == "completed" and ledger["steps"]["completed"]["outcome"] == "ok" else 1)
' "$file" 2>/dev/null || die "unfinished upgrade or invalid ledger: $file; inspect with --status"
    fi
}

nexcab_check_home() {
    local home=$1 guard=$1/data/.nexcab-upgrade-incomplete
    [ "$(realpath -m -- "$home/data")" = "$home/data" ] && [[ "$home/" == "$HOME/"* ]] || die "unsafe home: $home"
    [[ "$home/" != "$prefix/lib/"* && "$prefix/lib/" != "$home/"* ]] || die "home overlaps the installation library"
    [ ! -e "$guard" ] && [ ! -L "$guard" ] || die "upgrade or switch is incomplete: $guard"
}

# Read the installer-generated record as data, never shell commands.
nexcab_read_install_record() {
    local record=$1
    local -a lines
    [ -f "$record" ] && [ ! -L "$record" ] || die "$2"
    mapfile -t lines <"$record"
    [ "${#lines[@]}" = 4 ] && [[ ${lines[0]} =~ ^NEXCAB_VERSION=\'([0-9A-Za-z.+-]+)\'$ ]] || die "invalid install record: $record"
    NEXCAB_VERSION=${BASH_REMATCH[1]}
    [[ ${lines[1]} =~ ^NEXCAB_PREFIX=\'(/[^\']+)\'$ ]] || die "invalid prefix in install record"
    NEXCAB_PREFIX=${BASH_REMATCH[1]}
    [[ ${lines[2]} =~ ^NEXCAB_HOME=\'(/[^\']+)\'$ ]] && [ "${lines[3]}" = "NEXCAB_UNIT='nexcab.service'" ] || die "invalid home or unit in install record"
    NEXCAB_HOME=${BASH_REMATCH[1]}
}

# Take the non-blocking home instance lock on fd 8 when the home has data or
# a data directory. Arguments: <home-lock-file> [create-error-message].
# Returns 0 when held (sets home_lock_held=1), 1 when busy or unavailable.
nexcab_acquire_instance_lock() {
    local file=$1
    local create_message=${2:-}
    nexcab_check_lock "$file"
    if [ ! -e "$file" ]; then
        ( umask 077; : >>"$file" ) 2>/dev/null || {
            if [ -n "$create_message" ]; then
                die "$create_message"
            fi
            return 1
        }
    fi
    exec 8>>"$file"
    if ! flock -n 8; then
        exec 8>&-
        return 1
    fi
    chmod 0600 "$file" 2>/dev/null || true
    home_lock_held=1
    return 0
}

# Match the installer-generated command literally, including the home.
nexcab_unit_is_owned() {
    local unit=$1 program_dir=$2 home=$3
    [ -f "$unit" ] && [ ! -L "$unit" ] &&
        grep -q '^# Managed by the nexcab installer' "$unit" &&
        [ "$(grep '^ExecStart=' "$unit")" = "ExecStart=\"$program_dir/bin/nexcabd\" --home \"$home\"" ]
}
