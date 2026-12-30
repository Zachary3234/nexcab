//! Verification of the actual SQLite durability settings used by the daemon.

use nexcab_daemon::storage::{APPLICATION_ID, SCHEMA_VERSION, create_database, open_database};

const NODE_ID: &str = "a3f8c2d10123456789abcdef0123456789abcdef0123456789abcdef01234567";

#[test]
fn sqlite_journal_and_sync_pragmas_are_verified_on_open() {
    let temp = tempfile::tempdir().expect("temp");
    let path = temp.path().join("durability.sqlite");
    create_database(&path, NODE_ID).expect("create database");
    let (connection, schema_version) = open_database(&path).expect("open database");
    assert_eq!(schema_version, SCHEMA_VERSION);
    assert_eq!(schema_version, 1);
    let journal_mode: String = connection
        .query_row("PRAGMA journal_mode", [], |row| row.get(0))
        .expect("journal_mode");
    let synchronous: i64 = connection
        .query_row("PRAGMA synchronous", [], |row| row.get(0))
        .expect("synchronous");
    let foreign_keys: i64 = connection
        .query_row("PRAGMA foreign_keys", [], |row| row.get(0))
        .expect("foreign_keys");
    let application_id: i64 = connection
        .query_row("PRAGMA application_id", [], |row| row.get(0))
        .expect("application_id");
    assert_eq!(journal_mode.to_ascii_lowercase(), "wal");
    // FULL syncs the WAL at commit, before a reader may observe the new value.
    assert_eq!(synchronous, 2);
    assert_eq!(foreign_keys, 1);
    assert_eq!(application_id, i64::from(APPLICATION_ID));
    connection
        .execute(
            "INSERT INTO directory_snapshots (node_id, node_name, version, snapshot) \
             VALUES ('node-a', 'node-a', 1, X'01')",
            [],
        )
        .expect("committed insert");
    drop(connection);
    assert!(
        !path.with_file_name("durability.sqlite-journal").exists()
            && !path.with_file_name("durability.sqlite-wal").exists()
            && !path.with_file_name("durability.sqlite-shm").exists(),
        "closed database must not leave companion files"
    );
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
