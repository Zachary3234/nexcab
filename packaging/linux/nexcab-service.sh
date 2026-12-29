#!/usr/bin/env bash
# NexCab service control (Linux, systemd user or foreground diagnostics).
#
# Uses the absolute program/home paths recorded by the installer. Service
# control goes through `systemctl --user` whenever a systemd user manager is
# reachable; the script never escalates to root and never enables linger.
set -euo pipefail

PROGRAM=nexcab-service.sh

die() {
    printf '%s: error: %s\n' "$PROGRAM" "$*" >&2
    exit 1
}

action=${1:-}
[ -n "$action" ] || die "usage: $PROGRAM <start|stop|status|enable|disable|diagnose>"
shift

self=$(cd -- "$(dirname -- "$0")" && pwd)
program_dir=$(cd -- "$self/.." && pwd)
record=$program_dir/.nexcab-install.env
[ ! -L "$record" ] && [ -f "$record" ] || die "install record not found at $record; this script must run from an installed program directory"
mapfile -t lines <"$record"
[ "${#lines[@]}" = 4 ] && [ "${lines[1]}" = "NEXCAB_PREFIX='${program_dir%/lib/nexcab}'" ] &&
    [ "${lines[3]}" = "NEXCAB_UNIT='nexcab.service'" ] && [[ ${lines[2]} =~ ^NEXCAB_HOME=\'(/[^\']+)\'$ ]] || die "invalid install record or prefix mismatch"
NEXCAB_HOME=${BASH_REMATCH[1]}
NEXCAB_PREFIX=${program_dir%/lib/nexcab}
unit=nexcab.service
config_home=${XDG_CONFIG_HOME:-${HOME:-}/.config}
unit_path=$config_home/systemd/user/$unit
guard_file=${NEXCAB_HOME}/data/.nexcab-upgrade-incomplete
state_file=${NEXCAB_PREFIX}/lib/nexcab-upgrade-state/.upgrade-state.json

require_start_allowed() {
    if [ -e "$guard_file" ] || [ -L "$guard_file" ]; then
        die "an upgrade or switch is incomplete (guard marker $guard_file exists); refusing to start or enable the service; do not start the daemon; inspect with --status and follow the manual recovery path"
    fi
    if [ -e "$state_file" ] || [ -L "$state_file" ]; then
        local daemon=$program_dir/bin/nexcabd manifest=$program_dir/manifest.json
        local expected actual
        [ -f "$manifest" ] && [ ! -L "$manifest" ] &&
            [ -f "$daemon" ] && [ ! -L "$daemon" ] && [ -x "$daemon" ] &&
            [ "$(realpath -e -- "$daemon")" = "$daemon" ] \
            || die "cannot verify the installed ledger checker"
        # The installed manifest retains the packager's one-field-per-line
        # layout. Require one exact nexcabd record and its digest.
        expected=$(awk '
            /^[[:space:]]*"path"[[:space:]]*:[[:space:]]*"bin\/nexcabd",[[:space:]]*$/ { records++; daemon=1; next }
            /^[[:space:]]*}/ { daemon=0 }
            daemon && /^[[:space:]]*"sha256"[[:space:]]*:[[:space:]]*"[0-9a-f]+"[[:space:]]*$/ {
                split($0, fields, "\""); digest=fields[4]; digests++
            }
            END { if (records != 1 || digests != 1 || length(digest) != 64) exit 1; print digest }
        ' "$manifest") || die "cannot verify the installed ledger checker against the manifest"
        actual=$(sha256sum -- "$daemon" | cut -d' ' -f1)
        [ "$actual" = "$expected" ] || die "installed ledger checker digest differs from the manifest"
        [ ! -L "$state_file" ] && [ -f "$state_file" ] &&
            "$daemon" --check-upgrade-ledger "$state_file" "$NEXCAB_PREFIX" 2>/dev/null \
            || die "unfinished upgrade or invalid ledger: $state_file; inspect with --status"
    fi
}

# Refuse to control any unit this installation does not own: the unit file
# must exist, be a regular file, carry the installer marker, and name this
# program directory in ExecStart. Status stays read-only and ungated.
require_managed_unit() {
    if [ ! -e "$unit_path" ] && [ ! -L "$unit_path" ]; then
        die "the service unit $unit_path does not exist; re-run the installer to (re)write it"
    fi
    if [ -L "$unit_path" ] || [ ! -f "$unit_path" ]; then
        die "the service unit $unit_path is a symlink; refusing to control it"
    fi
    if ! grep -q '^# Managed by the nexcab installer' "$unit_path" 2>/dev/null; then
        die "the service unit $unit_path is not managed by the nexcab installer; refusing to control it"
    fi
    if [ "$(grep '^ExecStart=' "$unit_path")" != "ExecStart=\"$program_dir/bin/nexcabd\" --home \"$NEXCAB_HOME\"" ]; then
        die "the service unit $unit_path does not belong to this installation ($program_dir); refusing to control it"
    fi
}

service_available() {
    command -v systemctl >/dev/null 2>&1 || return 1
    [ -n "${XDG_RUNTIME_DIR:-}" ] || return 1
    systemctl --user is-system-running >/dev/null 2>&1 || return 1
    return 0
}

require_service() {
    service_available || die "no systemd user manager available for this session; refusing to use root or enable linger. Start the daemon in the foreground instead: \"$program_dir/bin/nexcabd\" --home \"$NEXCAB_HOME\""
}

case "$action" in
    start)
        require_start_allowed
        require_managed_unit
        require_service
        systemctl --user daemon-reload
        systemctl --user start "$unit"
        printf 'started %s (user service)\n' "$unit"
        ;;
    stop)
        require_managed_unit
        require_service
        systemctl --user stop "$unit"
        printf 'stopped %s (user service)\n' "$unit"
        ;;
    status)
        if service_available; then
            systemctl --user status "$unit" --no-pager || true
            exit 0
        fi
        printf 'systemd user service is not reachable in this session.\n'
        printf 'check for a running instance with: "%s/bin/nexcab" status\n' "$program_dir"
        ;;
    enable)
        require_start_allowed
        require_managed_unit
        require_service
        systemctl --user daemon-reload
        systemctl --user enable "$unit"
        printf 'enabled %s for the user manager (linger is NOT enabled; autostart at boot requires the user to log in once)\n' "$unit"
        ;;
    disable)
        require_managed_unit
        require_service
        systemctl --user disable "$unit" || true
        printf 'disabled %s\n' "$unit"
        ;;
    diagnose)
        exec "$self/diagnose.sh" "$@"
        ;;
    *)
        die "unknown action: $action"
        ;;
esac
