#!/usr/bin/env bash
# NexCab offline installer (Linux).
#
# Installs the bundled nexcab/nexcabd binaries into a per-user program
# directory, optionally registers a systemd user service, and never touches
# home data. The installer only works for a regular (non-root) user installing
# into directories the user owns.
#
# Safety boundaries enforced here:
# - An optional external digest check (--archive/--expected-sha256) verifies a
#   trusted SHA-256 obtained out-of-band before anything is installed. Formal
#   distribution packages must be verified this way (or against their external
#   .sha256 file) before installation.
# - The cutover never deletes or overwrites a pre-existing <program>.old; a
#   failed cutover restores the previous installation and preserves the scene.
# - A unit file not marked by this installer is left untouched, and --enable-now
#   refuses to enable or start it (or any unit this run did not write).
# - A symlinked unit path is refused with an explicit -L check before any
#   write: the installer never writes through or follows a link, and the
#   scene (including the link itself) is preserved for manual resolution.
set -euo pipefail

PROGRAM=install.sh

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
archive=""
expected_sha256=""
no_service=0
enable_now=0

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
        --archive)
            [ $# -ge 2 ] || die "--archive requires a value"
            archive=$2
            shift 2
            ;;
        --archive=*)
            archive=${1#--archive=}
            shift
            ;;
        --expected-sha256)
            [ $# -ge 2 ] || die "--expected-sha256 requires a value"
            expected_sha256=$2
            shift 2
            ;;
        --expected-sha256=*)
            expected_sha256=${1#--expected-sha256=}
            shift
            ;;
        --no-service)
            no_service=1
            shift
            ;;
        --enable-now)
            enable_now=1
            shift
            ;;
        --help | -h)
            printf 'Usage: %s [--prefix <dir>] [--home <dir>] [--no-service|--enable-now]\n' "$PROGRAM"
            printf '         [--archive <path> --expected-sha256 <64 hex chars>]\n'
            printf 'Installs the bundled NexCab programs into <prefix>/lib/nexcab (default prefix: $HOME/.local).\n'
            printf 'Home: --home, then NEXCAB_HOME, then $HOME/.nexcab. --prefix only selects the program location.\n'
            printf 'The daemon creates a missing home on first start.\n'
            printf '%s\n' '--no-service skips unit registration. --enable-now enables and starts the user service.'
            printf '%s\n' '--archive and --expected-sha256 verify a trusted external archive digest before installing.'
            exit 0
            ;;
        *)
            die "unknown argument: $1"
            ;;
    esac
done

[ "$(id -u)" -ne 0 ] || die "refusing to run as root; install into a user-owned directory"

home_dir=${HOME:-}
[ -n "$home_dir" ] || die "HOME is not set; cannot verify directory ownership"

archive_tmp=""
cleanup_archive_tmp() {
    if [ -n "${archive_tmp:-}" ] && [ -d "$archive_tmp" ]; then
        rm -rf -- "$archive_tmp" || true
    fi
    archive_tmp=""
}
trap cleanup_archive_tmp EXIT
package_dir=$src_dir

# Optional external digest gate: the operator points at the downloaded archive
# and a trusted SHA-256 obtained out-of-band. Checked before any package file
# is read or any directory is created; a mismatch installs nothing. When an
# external archive is supplied it is the trusted content source: the archive
# is first copied into a fresh owner-only temporary directory and the digest
# is checked on that controlled copy. Every later step (member validation,
# extraction, helper loading and staging copies) uses only that controlled
# copy and its extracted tree; the original archive path is never reopened
# after the copy and the executing script directory's contents are never
# loaded or used. The install.sh entry itself must come from a trusted channel
# (or a trusted distribution package); the controlled extraction tree is kept
# until the install finishes (or fails) and is then cleaned up by the exit
# trap.
if [ -n "$archive" ] || [ -n "$expected_sha256" ]; then
    { [ -n "$archive" ] && [ -n "$expected_sha256" ]; } || die "--archive and --expected-sha256 must be used together"
    case "$expected_sha256" in
        *[!0-9a-fA-F]*) die "--expected-sha256 must be 64 hexadecimal characters" ;;
    esac
    [ "${#expected_sha256}" -eq 64 ] || die "--expected-sha256 must be 64 hexadecimal characters"
    { [ -f "$archive" ] && [ ! -L "$archive" ]; } || die "archive not found or unsafe: $archive"
    archive_tmp=$(mktemp -d -- "${TMPDIR:-/tmp}/nexcab-install-archive.XXXXXX") \
        || die "cannot create a temporary directory for the controlled archive copy"
    chmod 0700 "$archive_tmp"
    archive_tmp=$(cd -- "$archive_tmp" && pwd -P)
    archive_copy=$archive_tmp/archive.tar.gz
    cp -- "$archive" "$archive_copy" \
        || die "cannot copy the archive into the controlled temporary directory; nothing was installed"
    chmod 0600 "$archive_copy" 2>/dev/null || true
    archive_sha=$(sha256sum -- "$archive_copy" | cut -d' ' -f1)
    archive_sha_lower=$(printf '%s' "$archive_sha" | tr 'A-F' 'a-f')
    expected_lower=$(printf '%s' "$expected_sha256" | tr 'A-F' 'a-f')
    [ "$archive_sha_lower" = "$expected_lower" ] || die "external archive SHA-256 mismatch: expected $expected_lower, got $archive_sha_lower; nothing was installed"
    note "external archive digest verified: $archive_sha_lower"

    # The external digest authenticates the one executable extracted here.
    # The native verifier checks the entire archive before creating its output tree.
    bootstrap=$archive_tmp/nexcabd
    (set -o noclobber; umask 077; tar -xOzf "$archive_copy" --occurrence=1 -- bin/nexcabd >"$bootstrap") \
        || die "cannot read bin/nexcabd from the verified archive; nothing was installed"
    chmod 0700 "$bootstrap"
    package_dir=$archive_tmp/package
    if ! extraction_error=$("$bootstrap" --extract-package "$archive_copy" "$expected_lower" "$package_dir" 2>&1); then
        case "$extraction_error" in
            *"archive contains an unsafe path:"*) die "unsafe archive member path: $extraction_error; nothing was installed" ;;
            *"Permission denied"*) die "cannot run the verifier or read the archive; check permissions and use a private TMPDIR that allows execution: $extraction_error; nothing was installed" ;;
            *) die "cannot verify and extract the controlled archive: $extraction_error; nothing was installed" ;;
        esac
    fi
    note "controlled archive copy extracted and verified"
fi

# Pre-load integrity gate: verify the package manifest, SHA256SUMS and the
# helper itself BEFORE sourcing any package-provided shell code. Only system
# commands and basic shell parsing are used here.
[ -f "$package_dir/manifest.json" ] && [ ! -L "$package_dir/manifest.json" ] \
    || die "manifest.json is missing or unsafe in the package directory"
[ -f "$package_dir/SHA256SUMS" ] && [ ! -L "$package_dir/SHA256SUMS" ] \
    || die "SHA256SUMS is missing or unsafe in the package directory"

# Verify every packaged entry against the in-package digest list; also reject
# unsafe entries (absolute paths, parent references, backslashes, symlinks)
# and require the helper we are about to source to be covered.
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
    target=$package_dir/$relpath
    [ -f "$target" ] && [ ! -L "$target" ] || die "packaged file missing or unsafe: $relpath"
    actual=$(sha256sum -- "$target" | cut -d' ' -f1)
    [ "$actual" = "$digest" ] || die "digest mismatch for $relpath"
    case "$relpath" in
        common.sh) common_listed=1 ;;
        bin/nexcabd) daemon_listed=1 ;;
    esac
done <"$package_dir/SHA256SUMS"
[ "$common_listed" -eq 1 ] || die "SHA256SUMS does not list common.sh; refusing to load package helpers"
[ -f "$package_dir/common.sh" ] && [ ! -L "$package_dir/common.sh" ] \
    || die "common.sh is missing or unsafe in the package directory"
[ "$daemon_listed" -eq 1 ] || die "SHA256SUMS does not list bin/nexcabd"

package_version=$(sed -n 's/.*"version"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' "$package_dir/manifest.json" | head -n 1)
package_platform=$(sed -n 's/.*"platform"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' "$package_dir/manifest.json" | head -n 1)
package_arch=$(sed -n 's/.*"arch"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' "$package_dir/manifest.json" | head -n 1)
[[ "$package_version" =~ ^[0-9A-Za-z.+-]+$ ]] || die "manifest.json does not carry a product version"
[ "$package_platform" = "linux" ] || die "package platform is '$package_platform', expected linux"
[ "$package_arch" = "$(uname -m)" ] || die "package architecture '$package_arch' does not match $(uname -m)"

# Only after the package and common.sh digest have been verified may the
# helper be sourced.
# shellcheck source=packaging/linux/common.sh
. "$package_dir/common.sh"

# --enable-now requires a unit this installer writes: refuse the combination with
# --no-service, and refuse a pre-existing foreign unit before any write.
if [ "$enable_now" -eq 1 ]; then
    if [ "$no_service" -eq 1 ]; then
        die "--enable-now was requested but --no-service skips writing the unit; drop --no-service or drop --enable-now"
    fi
fi

# Refuse a symlinked unit path before any write: an explicit -L check means
# the installer never writes through or follows a link (even when the link
# target carries the installer marker), and the scene is preserved for
# manual resolution. --no-service never touches the unit path and is exempt.
if [ "$no_service" -ne 1 ]; then
    config_home=${XDG_CONFIG_HOME:-$home_dir/.config}
    unit_gate=$config_home/systemd/user/nexcab.service
    if [ -L "$unit_gate" ]; then
        die "$unit_gate is a symlink; refusing to write through or follow it; resolve it manually, then re-run"
    fi

fi

if [ -z "$prefix" ]; then
    prefix=$home_dir/.local
fi
[ "$(realpath -m -- "$prefix")" = "$prefix" ] || die "unsafe prefix: $prefix"
case "$prefix/" in
    "$home_dir"/*) ;;
    *) die "prefix must live inside the user home directory: $prefix" ;;
esac
[ ! -L "$prefix/lib" ] || die "prefix/lib is a symlink; refusing to install"

# Match the daemon before reading any existing installation record.
home=${home_override:-${NEXCAB_HOME:-$home_dir/.nexcab}}
case "$home/" in
    "$home_dir"/*) ;;
    *) die "home must live inside the user home directory: $home" ;;
esac

[[ "$prefix$home" != *"'"* && "$prefix$home" != *[[:cntrl:]]* ]] || die "unsafe install record path"
program_dir=$prefix/lib/nexcab
bin_dir=$program_dir/bin
service_dir=$program_dir/service

# Reject overlapping roots before the lock creates prefix/lib inside home.
# Recheck the home and its upgrade guard with the lock held below.
nexcab_check_home "$home"
# realpath -m also accepts non-directories in the middle of a missing path.
ancestor=$home/data
while [ "$ancestor" != "$home_dir" ] && [ ! -e "$ancestor" ]; do
    ancestor=${ancestor%/*}
done
[ -d "$ancestor" ] || die "home path contains a non-directory: $ancestor"
if [ "$no_service" -ne 1 ]; then
    unit_target=$(realpath -m -- "$unit_gate") || die "unsafe unit path: $unit_gate"
    [[ "$unit_target/" != "$home/"* && "$home/" != "$unit_target/"* ]] || die "service unit overlaps home: $unit_gate"
    # Service control and upgrades compare ExecStart with the literal record.
    # Reject paths that systemd would interpret as syntax or expansions.
    case "$program_dir$home" in
        *'"'*|*'\'*|*'%'*|*'${'*|*'$$'*) die "cannot represent this program or home path literally in a systemd unit; choose another path or use --no-service" ;;
    esac
fi

# Shared cross-process lock with the upgrade/restore tool and the uninstaller:
# the same <prefix>/lib/nexcab-upgrade-state/.upgrade-lock file held with an
# exclusive flock for the whole stop/check/write/delete critical section. The
# lock file is never unlinked; a dead holder's kernel flock is released
# automatically, so stale-lock takeover is atomic while a live holder rejects
# the concurrent operation. The native maintenance process takes the same lock.
nexcab_acquire_upgrade_lock "$prefix" "install" "$package_dir/bin/nexcabd"
nexcab_check_home "$home"
if [ "$enable_now" -eq 1 ] && [ -e "$unit_gate" ] && ! nexcab_unit_is_owned "$unit_gate" "$program_dir" "$home"; then
    die "--enable-now was requested but $unit_gate is not managed by the nexcab installer; refusing to enable or start a foreign unit"
fi

# Reject a pre-existing program directory that is not provably ours.
installed_version=""
if [ -e "$program_dir" ]; then
    [ -d "$program_dir" ] || die "$program_dir exists but is not a directory"
    record=$program_dir/.nexcab-install.env
    nexcab_read_install_record "$record" "$program_dir exists but was not installed by the nexcab installer; refusing to overwrite"
    [ "$NEXCAB_HOME" = "$home" ] && [ "$NEXCAB_PREFIX" = "$prefix" ] || die "installation roots do not match the record"
    installed_version=$NEXCAB_VERSION
    if [ "$installed_version" != "$package_version" ]; then
        die "a different version ($installed_version) is already installed at $program_dir; this installer refuses cross-version replacement, use the upgrade tool"
    fi
fi

# Refuse to install over a pre-existing backup name. The cutover below only
# ever removes the backup directory it created itself in this run.
if [ -e "$program_dir.old" ] || [ -L "$program_dir.old" ]; then
    die "$program_dir.old already exists; refusing to delete or overwrite it; resolve it manually, then re-run"
fi

# Hold the same-home instance write lock (when the home already has its data
# lock file or data directory) for the whole write/unit critical section, so a
# daemon cannot start between the check and the cutover. The lock is released
# before --enable-now (the daemon itself must acquire it). A missing home/data is
# left untouched: the installer never creates or modifies home data.
home_lock_file=$home/data/nexcab.lock
home_lock_held=0
if [ -L "$home_lock_file" ]; then
    die "$home_lock_file is a symlink; refusing to use the home instance lock"
fi
if [ -e "$home_lock_file" ] || [ -d "$home/data" ]; then
    nexcab_acquire_instance_lock "$home_lock_file" "cannot create the home instance lock: $home_lock_file" \
        || die "a running instance holds the home lock ($home_lock_file); stop it before installing or reinstalling"
fi
release_home_lock() {
    if [ "${home_lock_held:-0}" -eq 1 ]; then
        exec 8>&-
        home_lock_held=0
    fi
}
# Normal paths release the home lock explicitly before starting the service;
# abrupt exits release it via the process fd close.


# Check free space on the target volume (require four times the package size).
package_bytes=$(du -sk -- "$package_dir" | cut -f1)
target_parent=$prefix/lib
mkdir -p -- "$target_parent" 2>/dev/null || true
free_kb=$(df -Pk -- "$target_parent" | awk 'NR==2 {print $4}')
[ -n "$free_kb" ] || die "cannot determine free space for $target_parent"
[ "$free_kb" -ge $((package_bytes * 4)) ] || die "not enough free space on the target volume"

stage=$(mktemp -d -- "$target_parent/.nexcab-stage.XXXXXX") || die "cannot create a staging directory next to the target"
stage_ok=0
cleanup_stage() {
    if [ "$stage_ok" -ne 1 ] && [ -d "$stage" ]; then
        rm -rf -- "$stage"
    fi
}
# The archive copy/extraction tree from the external-archive gate must stay
# alive until the install finishes; clean it together with a failed staging
# directory on every exit path.
cleanup_install() {
    cleanup_stage
    cleanup_archive_tmp
}
trap cleanup_install EXIT

mkdir -p -- "$stage/bin" "$stage/service"
cp -- "$package_dir/bin/nexcab" "$stage/bin/nexcab"
cp -- "$package_dir/bin/nexcabd" "$stage/bin/nexcabd"
cp -- "$package_dir/nexcab-service.sh" "$stage/service/nexcab-service.sh"
cp -- "$package_dir/diagnose.sh" "$stage/service/diagnose.sh"
cp -- "$package_dir/manifest.json" "$stage/manifest.json"
chmod 0755 "$stage/bin/nexcab" "$stage/bin/nexcabd" \
    "$stage/service/nexcab-service.sh" "$stage/service/diagnose.sh"
chmod 0644 "$stage/manifest.json"
for f in nexcab nexcabd; do
    actual=$(sha256sum "$stage/bin/$f" | cut -d' ' -f1)
    expected=$(awk -v name="bin/$f" '$2 == name {print $1}' "$package_dir/SHA256SUMS")
    [ -n "$expected" ] && [ "$actual" = "$expected" ] || die "staged binary bin/$f failed re-verification"
done

{
    printf "NEXCAB_VERSION='%s'\n" "$package_version"
    printf "NEXCAB_PREFIX='%s'\n" "$prefix"
    printf "NEXCAB_HOME='%s'\n" "$home"
    printf "NEXCAB_UNIT='%s'\n" "nexcab.service"
} >"$stage/.nexcab-install.env"
chmod 0644 "$stage/.nexcab-install.env"
stage_ok=1

# Atomic cutover on the same volume: move any existing installation aside to
# the backup name, rename the stage into place, then remove only the backup
# this run created. A pre-existing backup is never deleted or overwritten (the
# check above already refuses it; the re-check here closes the race). Any
# failure restores the previous installation and preserves the scene.
backup=$program_dir.old
backup_made=0
discard_stage() {
    # Only this run's staging copy is ever removed here.
    rm -rf -- "$stage" 2>/dev/null || true
}
if [ -d "$program_dir" ]; then
    if [ -e "$backup" ] || [ -L "$backup" ]; then
        discard_stage
        die "$backup already exists; refusing to delete or overwrite it; resolve it manually, then re-run"
    fi
    mv -- "$program_dir" "$backup" || { discard_stage; die "cannot move the previous installation aside"; }
    backup_made=1
fi
if ! mv -- "$stage" "$program_dir"; then
    discard_stage
    if [ "$backup_made" -eq 1 ]; then
        if [ ! -e "$program_dir" ] && [ ! -L "$program_dir" ]; then
            mv -- "$backup" "$program_dir" || die "cannot move the staged installation into place, and the previous installation could not be restored from $backup; both copies are preserved"
        else
            die "cannot move the staged installation into place; $program_dir exists and $backup was left untouched; resolve it manually"
        fi
    fi
    die "cannot move the staged installation into place"
fi
if [ "$backup_made" -eq 1 ]; then
    rm -rf -- "$backup" || note "warning: could not remove the backup directory $backup"
fi

unit_path=""
service_enabled_note=""
if [ "$no_service" -ne 1 ]; then
    config_home=${XDG_CONFIG_HOME:-$home_dir/.config}
    unit_dir=$config_home/systemd/user
    mkdir -p -- "$unit_dir" || die "cannot create $unit_dir"
    unit_path=$unit_dir/nexcab.service
    # Belt-and-braces: the early gate above already refused a symlinked unit
    # path; re-check here in case one appeared in the meantime. Never write
    # through or follow a link.
    if [ -L "$unit_path" ]; then
        die "$unit_path is a symlink; refusing to write through or follow it; the programs are installed but no unit was written; resolve it manually, then re-run"
    fi
    if [ -e "$unit_path" ] && ! nexcab_unit_is_owned "$unit_path" "$program_dir" "$home"; then
        note "warning: $unit_path exists and is not managed by the nexcab installer; leaving it untouched"
        unit_path=""
    fi
fi
if [ -n "$unit_path" ]; then
    tmp_unit=$(mktemp "$unit_path.XXXXXX")
    {
        printf '# Managed by the nexcab installer; regenerate by re-running install.sh.\n'
        printf '[Unit]\n'
        printf 'Description=NexCab daemon\n'
        printf 'After=network.target\n'
        printf '\n'
        printf 'StartLimitBurst=5\n'
        printf 'StartLimitIntervalSec=60\n'
        printf '\n'
        printf '[Service]\n'
        printf 'Type=simple\n'
        printf 'ExecStart="%s/bin/nexcabd" --home "%s"\n' "$program_dir" "$home"
        printf 'Environment=XDG_RUNTIME_DIR=%%t\n'
        printf 'Environment=NEXCAB_HOME="%s"\n' "$home"
        printf 'Restart=on-failure\n'
        printf 'RestartSec=5\n'
        printf '[Install]\n'
        printf 'WantedBy=default.target\n'
    } >"$tmp_unit"
    mv -- "$tmp_unit" "$unit_path" || die "cannot write $unit_path"
    service_enabled_note="unit written: $unit_path"
fi

if [ "$enable_now" -eq 1 ]; then
    # Release the home instance mutex before systemd starts the daemon; the
    # daemon acquires the same home lock itself.
    release_home_lock
    # Belt-and-braces: the early argument checks above already refused
    # --no-service and foreign units; this guard also covers a unit that
    # appeared as foreign between those checks and the unit write.
    [ -n "$unit_path" ] || die "--enable-now was requested but no installer-managed unit was written this run; refusing to enable or start nexcab.service"
    command -v systemctl >/dev/null 2>&1 || die "systemctl is not available; the programs are installed but the service was not started (install without --enable-now and start later with $service_dir/nexcab-service.sh start)"
    systemctl --user daemon-reload || die "systemctl --user daemon-reload failed"
    systemctl --user enable --now nexcab.service || die "systemctl --user enable --now nexcab.service failed"
    note "service enabled and started via systemd user"
fi

release_home_lock
cat <<SUMMARY
NexCab $package_version installed.

  programs:  $bin_dir/nexcab, $bin_dir/nexcabd
  service:   $service_dir/nexcab-service.sh <start|stop|status|enable|disable>
  diagnose:  $service_dir/diagnose.sh
  home:      $home (created by the daemon on first start; not touched by this installer)
$([ -n "$service_enabled_note" ] && printf '  %s\n' "$service_enabled_note")
  foreground: '$bin_dir/nexcabd' --home '$home'

Run '$bin_dir/nexcab' status as the same user with the same XDG_RUNTIME_DIR.
For local CLI aliases in a custom home, set NEXCAB_HOME to '$home'.
SUMMARY
