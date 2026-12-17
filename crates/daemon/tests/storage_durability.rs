//! Verification of the actual SQLite durability settings used by the daemon.

use nexcab_daemon::storage::open_database;

#[test]
fn sqlite_journal_and_sync_pragmas_are_verified_on_open() {
    let temp = tempfile::tempdir().expect("temp");
    let path = temp.path().join("durability.sqlite");
    let (connection, schema_version) = open_database(&path).expect("open database");
    assert!(schema_version >= 3);
    let journal_mode: String = connection
        .query_row("PRAGMA journal_mode", [], |row| row.get(0))
        .expect("journal_mode");
    let synchronous: i64 = connection
        .query_row("PRAGMA synchronous", [], |row| row.get(0))
        .expect("synchronous");
    let foreign_keys: i64 = connection
        .query_row("PRAGMA foreign_keys", [], |row| row.get(0))
        .expect("foreign_keys");
    assert_eq!(journal_mode.to_ascii_lowercase(), "delete");
    // 2 == FULL: every commit waits for the rollback journal and database
    // file syncs before returning to the caller.
    assert_eq!(synchronous, 2);
    assert_eq!(foreign_keys, 1);
    // Confirm a committed row is visible through a brand-new connection when
    // the original connection is dropped without an explicit close().
    connection
        .execute(
            "INSERT INTO directory_snapshots (node_id, node_name, version, snapshot) \
             VALUES ('node-a', 'node-a', 1, X'01')",
            [],
        )
        .expect("committed insert");
    drop(connection);
    let (reopened, _) = open_database(&path).expect("reopen");
    let version: i64 = reopened
        .query_row(
            "SELECT version FROM directory_snapshots WHERE node_id = 'node-a'",
            [],
            |row| row.get(0),
        )
        .expect("read committed row");
    assert_eq!(version, 1);
}
