#!/usr/bin/env python3
"""Test-only migration driver for the NexCab upgrade fault-matrix suite.

This script is NOT part of any production package or binary. It is staged into
a test package B (built with ``package.js --upgrade <descriptor>``) solely so
``scripts/test-upgrade.js`` can exercise the upgrade tool's offline-migration,
cutover, verification and evidence-based rollback machinery against a real
installed scene.

Contract (mirrors how upgrade_ops.js invokes it):

    migrate.py migrate --db <path> --plan <plan.json>

The plan JSON carries ``{"migrations": [{"version": int, "name": str,
"sql": str, "contract": str}, ...]}``. The driver applies the plan to the
staged database copy inside a single transaction: every non-empty ``sql`` runs
as one or more semicolon-separated statements, ``user_version`` is then set to
the highest plan version, and the transaction is committed. Any error rolls the
whole transaction back and exits non-zero, leaving the database untouched (the
upgrade tool then discards the staged copy and blocks the cutover).

Test orchestration hooks (test-only fixture environment variables; never
present in production code or default packages):

* ``NEXCAB_TEST_MIGRATE_LOG``: append one invocation line per driver call so
  the suite can assert the migration driver ran exactly once.
* ``NEXCAB_TEST_MIGRATE_EXTRA_SQL``: extra semicolon-separated SQL executed in
  the same transaction, used to construct structural/semantic fault scenes.
* ``NEXCAB_TEST_MIGRATE_AFTER_COMMIT_MS`` / ``NEXCAB_TEST_MIGRATE_MARKER``:
  after the transaction is committed, write the marker file and sleep briefly
  so the test can SIGKILL the upgrade process at a committed-but-unrecorded
  checkpoint (the database copy is already migrated, the ledger result is not
  yet written).

The real production migration engine (crates/daemon/src/storage/migration.rs)
is deliberately NOT used here: building a Rust fixture binary that links the
daemon tree is impractical in CI (no reusable artifact layout), and the plan's
successor path is a test-only simulation. The upgrade tool itself -- preflight,
consistent backup, staging, cutover, verification, rollback -- is the real
logic under test. See docs/deployment for the documented gap.
"""

import argparse
import json
import os
import sqlite3
import sys
import time


def fail(message):
    sys.stderr.write("migrate.py: error: %s\n" % message)
    sys.exit(1)


def load_plan(plan_path):
    try:
        with open(plan_path, "r", encoding="utf-8") as handle:
            plan = json.load(handle)
    except Exception as error:  # noqa: BLE001 - surface any read/parse problem
        fail("cannot read the migration plan: %s" % error)
    migrations = plan.get("migrations") if isinstance(plan, dict) else None
    if not isinstance(migrations, list):
        fail("the migration plan has no 'migrations' list")
    return migrations


def split_statements(sql):
    return [part.strip() for part in sql.split(";") if part.strip()]


def migrate(db_path, plan_path):
    log_path = os.environ.get("NEXCAB_TEST_MIGRATE_LOG")
    if log_path:
        with open(log_path, "a", encoding="utf-8") as handle:
            handle.write("invocation pid=%d db=%s\n" % (os.getpid(), db_path))
    migrations = load_plan(plan_path)
    try:
        conn = sqlite3.connect(db_path)
    except Exception as error:  # noqa: BLE001
        fail("cannot open the database: %s" % error)
    # Manual transaction control; normalize the journal so no WAL sidecar is
    # left beside the staged copy when the driver exits.
    conn.isolation_level = None
    try:
        conn.execute("PRAGMA journal_mode = DELETE")
    except Exception:  # noqa: BLE001 - best effort; a clean close still works
        pass
    cursor = conn.cursor()
    target = 0
    try:
        cursor.execute("BEGIN IMMEDIATE")
        for migration in sorted(migrations, key=lambda item: item.get("version", 0)):
            version = migration.get("version", 0)
            if isinstance(version, int) and version > target:
                target = version
            sql = migration.get("sql") or ""
            if not sql.strip():
                continue
            for statement in split_statements(sql):
                cursor.execute(statement)
        extra_sql = os.environ.get("NEXCAB_TEST_MIGRATE_EXTRA_SQL") or ""
        for statement in split_statements(extra_sql):
            cursor.execute(statement)
        if target > 0:
            cursor.execute("PRAGMA user_version = %d" % target)
        cursor.execute("COMMIT")
    except Exception as error:  # noqa: BLE001
        try:
            cursor.execute("ROLLBACK")
        except Exception:  # noqa: BLE001
            pass
        conn.close()
        fail("the migration failed and was rolled back: %s" % error)
    conn.close()
    marker_path = os.environ.get("NEXCAB_TEST_MIGRATE_MARKER")
    if marker_path:
        try:
            with open(marker_path, "w", encoding="utf-8") as handle:
                handle.write("committed\n")
        except Exception:  # noqa: BLE001 - marker is test orchestration only
            pass
    delay_ms = int(os.environ.get("NEXCAB_TEST_MIGRATE_AFTER_COMMIT_MS") or "0")
    if delay_ms > 0:
        time.sleep(delay_ms / 1000.0)


def main(argv):
    parser = argparse.ArgumentParser(
        prog="migrate.py",
        description="test-only NexCab migration driver (see module docstring)",
    )
    sub = parser.add_subparsers(dest="command")
    migrate_parser = sub.add_parser("migrate", help="apply a migration plan to a staged database")
    migrate_parser.add_argument("--db", required=True)
    migrate_parser.add_argument("--plan", required=True)
    args = parser.parse_args(argv)
    if args.command != "migrate":
        fail("expected the 'migrate' subcommand")
    migrate(args.db, args.plan)
    sys.exit(0)


if __name__ == "__main__":
    main(sys.argv[1:])