//! Integration tests for versioned SQLite migrations and write rollback (CAB-005).

use std::path::Path;

use nexcab_daemon::directory_store::{DirectoryStore, StoreError};
use nexcab_daemon::storage::{
    MIGRATIONS, Migration, StorageError, migrate, open_database, schema_version,
};
use nexcab_protocol::node_frame::NodeFrameDecoder;
use nexcab_protocol::node_message::{DirectoryUpdate, NodeMessage, decode_message};
use rusqlite::Connection;

const SAMPLE_FRAME_HEX: &str =
    include_str!("../../../docs/protocols/samples/directory_update.frame.hex");

fn decode_hex(text: &str) -> Vec<u8> {
    let digits: Vec<u8> = text
        .bytes()
        .filter(|byte| !byte.is_ascii_whitespace())
        .collect();
    assert!(digits.len() % 2 == 0);
    digits
        .chunks(2)
        .map(|pair| {
            u8::from_str_radix(std::str::from_utf8(pair).expect("ascii"), 16)
                .expect("valid hex digits")
        })
        .collect()
}

fn sample_update() -> DirectoryUpdate {
    let frame = decode_hex(SAMPLE_FRAME_HEX);
    let mut decoder = NodeFrameDecoder::new();
    let mut frames = decoder.feed(&frame).expect("sample frame decodes");
    decoder.finish().expect("sample frame is complete");
    assert_eq!(frames.len(), 1);
    let payload = frames.remove(0);
    let message = decode_message(&payload).expect("sample message decodes");
    let NodeMessage::DirectoryUpdate(update) = message else {
        panic!("sample fixture must be a directory.update message");
    };
    update
}

fn table_exists(connection: &Connection, name: &str) -> bool {
    connection
        .query_row(
            "SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = ?1",
            [name],
            |row| row.get::<_, i64>(0),
        )
        .expect("query sqlite_master")
        == 1
}

#[test]
fn fresh_database_applies_initial_migration() {
    let temp = tempfile::tempdir().expect("temp directory");
    let path = temp.path().join("fresh.sqlite");

    let (connection, version) = open_database(&path).expect("open fresh database");
    assert_eq!(version, 1);
    assert_eq!(schema_version(&connection).expect("read schema version"), 1);
    assert!(table_exists(&connection, "directory_snapshots"));
}

#[test]
fn directory_store_open_applies_migrations_and_is_idempotent() {
    let temp = tempfile::tempdir().expect("temp directory");
    let path = temp.path().join("store.sqlite");
    let update = sample_update();

    {
        let mut store = DirectoryStore::open(&path).expect("open store");
        assert_eq!(store.schema_version(), 1);
        store.replace_snapshot(&update).expect("store snapshot");
        store.close().expect("close store");
    }

    let reopened = DirectoryStore::open(&path).expect("reopen store");
    assert_eq!(reopened.schema_version(), 1);
    assert_eq!(
        reopened
            .load_snapshot(&update.node_id)
            .expect("load snapshot after restart"),
        Some(update)
    );
}

#[test]
fn legacy_cab004_database_is_adopted_without_data_loss() {
    let temp = tempfile::tempdir().expect("temp directory");
    let path = temp.path().join("legacy.sqlite");
    {
        let connection = Connection::open(&path).expect("open legacy database");
        connection
            .execute_batch(
                "CREATE TABLE directory_snapshots (
                    node_id TEXT PRIMARY KEY NOT NULL,
                    node_name TEXT NOT NULL,
                    version INTEGER NOT NULL,
                    snapshot BLOB NOT NULL
                );
                INSERT INTO directory_snapshots (node_id, node_name, version, snapshot)
                VALUES ('legacy-node', 'legacy', 3, X'00');",
            )
            .expect("create legacy schema");
        assert_eq!(schema_version(&connection).expect("read version"), 0);
    }

    let (connection, version) = open_database(&path).expect("migrate legacy database");
    assert_eq!(version, 1);
    let (name, snapshot_version): (String, i64) = connection
        .query_row(
            "SELECT node_name, version FROM directory_snapshots WHERE node_id = 'legacy-node'",
            [],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .expect("legacy row survives migration");
    assert_eq!(name, "legacy");
    assert_eq!(snapshot_version, 3);
}

#[test]
fn failed_migration_rolls_back_all_of_its_statements() {
    let temp = tempfile::tempdir().expect("temp directory");
    let path = temp.path().join("rollback.sqlite");
    let mut connection = Connection::open(&path).expect("open database");

    const MIGRATION_ONE: Migration = Migration {
        version: 1,
        name: "first",
        sql: "CREATE TABLE first_table (id INTEGER);",
    };
    const FAILING_SECOND: Migration = Migration {
        version: 2,
        name: "partial_then_invalid",
        sql: "CREATE TABLE partial_table (id INTEGER);
              CREATE TABLE broken_table (id INTEGER,;",
    };

    let error = migrate(&mut connection, &[MIGRATION_ONE, FAILING_SECOND])
        .expect_err("second migration must fail");
    assert!(matches!(
        error,
        StorageError::MigrationFailed { version: 2, .. }
    ));

    assert_eq!(schema_version(&connection).expect("read version"), 1);
    assert!(table_exists(&connection, "first_table"));
    assert!(!table_exists(&connection, "partial_table"));
    assert!(!table_exists(&connection, "broken_table"));

    let error = migrate(
        &mut connection,
        &[
            MIGRATION_ONE,
            FAILING_SECOND,
            Migration {
                version: 3,
                name: "third",
                sql: "CREATE TABLE third_table (id INTEGER);",
            },
        ],
    )
    .expect_err("still fails on version 2");
    assert!(matches!(
        error,
        StorageError::MigrationFailed { version: 2, .. }
    ));
    assert_eq!(schema_version(&connection).expect("read version"), 1);
    assert!(!table_exists(&connection, "third_table"));
}

#[test]
fn failing_initial_migration_leaves_empty_schema() {
    let temp = tempfile::tempdir().expect("temp directory");
    let path = temp.path().join("rollback-initial.sqlite");
    let mut connection = Connection::open(&path).expect("open database");

    const FAILING_FIRST: Migration = Migration {
        version: 1,
        name: "initial_failure",
        sql: "CREATE TABLE directory_snapshots (node_id TEXT PRIMARY KEY NOT NULL);
              CREATE TABLE directory_snapshots (node_id TEXT);",
    };

    let error = migrate(&mut connection, &[FAILING_FIRST]).expect_err("first migration must fail");
    assert!(matches!(
        error,
        StorageError::MigrationFailed { version: 1, .. }
    ));
    assert_eq!(schema_version(&connection).expect("read version"), 0);
    assert!(!table_exists(&connection, "directory_snapshots"));
}

#[test]
fn newer_schema_version_is_rejected_without_changes() {
    let temp = tempfile::tempdir().expect("temp directory");
    let path = temp.path().join("newer.sqlite");
    {
        let connection = Connection::open(&path).expect("open database");
        connection
            .execute_batch("PRAGMA user_version = 2;")
            .expect("set newer version");
    }

    let error = DirectoryStore::open(&path).expect_err("newer schema must be rejected");
    assert!(matches!(
        error,
        StoreError::Storage(StorageError::UnsupportedSchemaVersion {
            found: 2,
            supported: 1
        })
    ));

    let connection = Connection::open(&path).expect("reopen database");
    assert_eq!(schema_version(&connection).expect("read version"), 2);
    assert!(!table_exists(&connection, "directory_snapshots"));
}

#[test]
fn invalid_migration_sequences_are_rejected() {
    let temp = tempfile::tempdir().expect("temp directory");
    let path = temp.path().join("sequence.sqlite");
    let mut connection = Connection::open(&path).expect("open database");

    const GAP: Migration = Migration {
        version: 2,
        name: "gap",
        sql: "CREATE TABLE gap_table (id INTEGER);",
    };
    let error = migrate(&mut connection, &[GAP]).expect_err("gap must be rejected");
    assert!(matches!(
        error,
        StorageError::InvalidMigrationSequence {
            version: 2,
            expected: 1
        }
    ));
    assert_eq!(schema_version(&connection).expect("read version"), 0);
    assert!(!table_exists(&connection, "gap_table"));

    const DUPLICATE: Migration = Migration {
        version: 1,
        name: "duplicate",
        sql: "CREATE TABLE duplicate_table (id INTEGER);",
    };
    let error = migrate(&mut connection, &[MIGRATIONS[0], DUPLICATE])
        .expect_err("duplicate version must be rejected");
    assert!(matches!(
        error,
        StorageError::InvalidMigrationSequence {
            version: 1,
            expected: 2
        }
    ));
    assert_eq!(schema_version(&connection).expect("read version"), 0);
}

#[test]
fn failed_snapshot_write_rolls_back_previous_row() {
    let temp = tempfile::tempdir().expect("temp directory");
    let path = temp.path().join("trigger.sqlite");
    let original = sample_update();
    let mut replacement = original.clone();
    replacement.version = 42;
    replacement.node_name = "renamed".to_owned();

    {
        let mut store = DirectoryStore::open(&path).expect("open store");
        store.replace_snapshot(&original).expect("store original");
        store.close().expect("close store");
    }
    install_abort_trigger(&path);

    let mut store = DirectoryStore::open(&path).expect("reopen store with trigger");
    let error = store
        .replace_snapshot(&replacement)
        .expect_err("trigger must abort the write");
    assert!(matches!(error, StoreError::Sqlite(_)));
    assert_eq!(
        store
            .load_snapshot(&original.node_id)
            .expect("read stored snapshot"),
        Some(original.clone())
    );
    store.close().expect("close store after failure");

    remove_abort_trigger(&path);
    let mut store = DirectoryStore::open(&path).expect("reopen store without trigger");
    store
        .replace_snapshot(&replacement)
        .expect("write succeeds after rollback");
    assert_eq!(
        store
            .load_snapshot(&original.node_id)
            .expect("read replaced snapshot"),
        Some(replacement)
    );
}

fn install_abort_trigger(path: &Path) {
    let connection = Connection::open(path).expect("open for trigger");
    connection
        .execute_batch(
            "CREATE TRIGGER abort_snapshot_write
             BEFORE INSERT ON directory_snapshots
             BEGIN
                 SELECT RAISE(ABORT, 'simulated write failure');
             END;",
        )
        .expect("install abort trigger");
}

fn remove_abort_trigger(path: &Path) {
    let connection = Connection::open(path).expect("open to drop trigger");
    connection
        .execute_batch("DROP TRIGGER abort_snapshot_write;")
        .expect("drop abort trigger");
}
