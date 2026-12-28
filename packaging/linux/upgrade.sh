#!/usr/bin/env bash
# NexCab offline upgrade entry (Linux).
#
# This is the in-package upgrade tool. It runs the bundled Node upgrade
# engine (upgrade/upgrade.js) against the installation recorded by the
# installer, using the target archive supplied on the command line. It is
# self-contained: it never reads the source repository and never requires a
# build tree. Database and configuration handling use the python3 standard
# library (sqlite3 online backup, tomllib); no sqlite3 CLI is required.
#
# Usage (run from the extracted target package directory):
#   ./upgrade.sh --archive <B.tar.gz> --expected-sha256 <64-hex> \
#        [--prefix <dir>] [--home <dir>] [--backup-dir <dir>] \
#        [--service|--no-service] [--dry-run] [--json]
#   ./upgrade.sh --status [--json]
#   ./upgrade.sh --recover [--json]
#   ./upgrade.sh --restore-backup <dir> --restore-prefix <new-prefix> \
#        --restore-home <new-home> [--json]
#
# The external archive digest (--expected-sha256) is mandatory for an
# upgrade; the in-package SHA256SUMS/manifest verification is the second
# layer. Exit codes: 0 completed, 1 internal/usage, 2 preflight rejection
# (nothing changed), 3 blocked before the switch (inspect failed ledger
# manually), 4 needs manual recovery (service stopped only when confirmed,
# otherwise reported as possibly still running; new database and backup
# preserved). There is no automatic rollback; restore-backup only builds a
# fresh isolated root with both --restore-prefix and --restore-home. See the
# deployment guide for the frozen scope and recovery semantics.
set -euo pipefail

PROGRAM=upgrade.sh

die() {
    printf '%s: error: %s\n' "$PROGRAM" "$*" >&2
    exit 1
}

self=$(cd -- "$(dirname -- "$0")" && pwd)
engine=$self/upgrade/upgrade.js
[ -f "$engine" ] || die "bundled upgrade engine not found at $engine; the package is incomplete"

command -v node >/dev/null 2>&1 || die "node (>= 20) is required but was not found on PATH"
node_major=$(node --version 2>/dev/null | sed -e 's/^v//' -e 's/\..*//')
case "$node_major" in
    ''|*[!0-9]*) die "cannot parse the node version; node >= 20 is required" ;;
esac
[ "$node_major" -ge 20 ] || die "node >= 20 is required (found $(node --version 2>/dev/null))"

command -v python3 >/dev/null 2>&1 || die "python3 (>= 3.11, stdlib sqlite3/tomllib) is required but was not found on PATH"

exec node "$engine" "$@"