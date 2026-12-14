//! Integration tests for versioned SQLite migrations and write rollback (CAB-005).

use std::path::Path;

use nexcab_daemon::directory_store::{DirectoryStore, StoreError};
use nexcab_daemon::storage::{
    MIGRATIONS, Migration, StorageError, migrate, open_database, schema_version,
};
use nexcab_protocol::node_frame::NodeFrameDecoder;
use nexcab_protocol::node_message::{DirectoryUpdate, NodeMessage, decode_message, encode_message};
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
fn legacy_cab004_database_is_adopted_and_roundtrips_snapshots_across_restart() {
    let temp = tempfile::tempdir().expect("temp directory");
    let path = temp.path().join("legacy.sqlite");
    let original = sample_update();
    let encoded = encode_message(&NodeMessage::DirectoryUpdate(original.clone()))
        .expect("encode legacy snapshot");
    {
        let connection = Connection::open(&path).expect("open legacy database");
        connection
            .execute_batch(
                "CREATE TABLE directory_snapshots (
                    node_id TEXT PRIMARY KEY NOT NULL,
                    node_name TEXT NOT NULL,
                    version INTEGER NOT NULL,
                    snapshot BLOB NOT NULL
                );",
            )
            .expect("create legacy schema");
        connection
            .execute(
                "INSERT INTO directory_snapshots (node_id, node_name, version, snapshot)
                 VALUES (?1, ?2, ?3, ?4)",
                rusqlite::params![
                    original.node_id,
                    original.node_name,
                    original.version as i64,
                    encoded
                ],
            )
            .expect("insert legacy row");
        assert_eq!(schema_version(&connection).expect("read version"), 0);
    }

    let mut replacement = original.clone();
    replacement.version = 42;
    replacement.node_name = "renamed".to_owned();

    {
        let mut store = DirectoryStore::open(&path).expect("adopt legacy database");
        assert_eq!(store.schema_version(), 1);
        assert_eq!(
            store
                .load_snapshot(&original.node_id)
                .expect("load legacy snapshot"),
            Some(original.clone())
        );
        store
            .replace_snapshot(&replacement)
            .expect("write adopted snapshot");
        store.close().expect("close adopted store");
    }

    let reopened = DirectoryStore::open(&path).expect("reopen adopted database");
    assert_eq!(reopened.schema_version(), 1);
    assert_eq!(
        reopened
            .load_snapshot(&original.node_id)
            .expect("load replacement snapshot after restart"),
        Some(replacement)
    );
}

#[test]
fn failed_migration_rolls_back_all_of_its_statements() {
    let temp = tempfile::tempdir().expect("temp directory");
    let path = temp.path().join("rollback.sqlite");
    let mut connection = Connection::open(&path).expect("open database");

    const MIGRATION_ONE: Migration = Migration {
        version: 1,
        name: "first",
        sql: "CREATE TABLE first_table (id INTEGER);
              CREATE TABLE directory_snapshots (
                  node_id TEXT PRIMARY KEY NOT NULL,
                  node_name TEXT NOT NULL,
                  version INTEGER NOT NULL,
                  snapshot BLOB NOT NULL
              );",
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
    assert!(table_exists(&connection, "directory_snapshots"));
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

fn create_database(path: &Path, sql: &str, user_version: i64) {
    let connection = Connection::open(path).expect("create fixture database");
    connection.execute_batch(sql).expect("apply fixture schema");
    connection
        .execute_batch(&format!("PRAGMA user_version = {user_version};"))
        .expect("set fixture user_version");
}

fn column_names(connection: &Connection) -> Vec<String> {
    let mut statement = connection
        .prepare("PRAGMA table_info(directory_snapshots)")
        .expect("prepare table_info");
    statement
        .query_map([], |row| row.get::<_, String>(1))
        .expect("query table_info")
        .collect::<Result<Vec<_>, _>>()
        .expect("collect columns")
}

fn assert_snapshot_row_intact(connection: &Connection) {
    let row: (String, String, String, Vec<u8>) = connection
        .query_row(
            "SELECT node_id, node_name, CAST(version AS TEXT), snapshot
             FROM directory_snapshots WHERE node_id = 'node-1'",
            [],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
        )
        .expect("existing row remains readable");
    assert_eq!(
        row,
        (
            "node-1".to_owned(),
            "name".to_owned(),
            "1".to_owned(),
            vec![1, 2]
        )
    );
}

fn assert_snapshot_table_loadable(path: &Path, expected_version: u32) {
    let connection = Connection::open(path).expect("reopen database");
    assert_eq!(
        schema_version(&connection).expect("read schema version"),
        expected_version
    );
    let store = DirectoryStore::open(path).expect("reopen directory store");
    store.load_all().expect("snapshot table stays readable");
    store.close().expect("close reopened store");
}

#[test]
fn r01_minimal_named_table_is_rejected_without_changes() {
    let temp = tempfile::tempdir().expect("temp directory");
    let path = temp.path().join("r01.sqlite");
    create_database(
        &path,
        "CREATE TABLE directory_snapshots (x TEXT);
         INSERT INTO directory_snapshots (x) VALUES ('keep');",
        0,
    );

    let error = DirectoryStore::open(&path).expect_err("incompatible table must be rejected");
    let StoreError::Storage(StorageError::IncompatibleSchema { table, reason }) = error else {
        panic!("expected incompatible schema error, got {error:?}");
    };
    assert_eq!(table, "directory_snapshots");
    assert!(reason.contains("node_id"), "unexpected reason: {reason}");

    let connection = Connection::open(&path).expect("reopen database");
    assert_eq!(schema_version(&connection).expect("read version"), 0);
    assert_eq!(column_names(&connection), vec!["x".to_owned()]);
    let kept: String = connection
        .query_row("SELECT x FROM directory_snapshots", [], |row| row.get(0))
        .expect("original row remains readable");
    assert_eq!(kept, "keep");
}

#[test]
fn missing_columns_wrong_type_or_nullable_columns_are_rejected_without_changes() {
    let cases = [
        (
            "missing_column",
            "CREATE TABLE directory_snapshots (
                node_id TEXT PRIMARY KEY NOT NULL,
                node_name TEXT NOT NULL,
                version INTEGER NOT NULL
             );
             INSERT INTO directory_snapshots (node_id, node_name, version)
             VALUES ('node-1', 'name', 1);",
            "snapshot",
        ),
        (
            "nullable_column",
            "CREATE TABLE directory_snapshots (
                node_id TEXT PRIMARY KEY NOT NULL,
                node_name TEXT,
                version INTEGER NOT NULL,
                snapshot BLOB NOT NULL
             );
             INSERT INTO directory_snapshots (node_id, node_name, version, snapshot)
             VALUES ('node-1', 'name', 1, X'0102');",
            "node_name",
        ),
        (
            "wrong_declared_type",
            "CREATE TABLE directory_snapshots (
                node_id TEXT PRIMARY KEY NOT NULL,
                node_name TEXT NOT NULL,
                version TEXT NOT NULL,
                snapshot BLOB NOT NULL
             );
             INSERT INTO directory_snapshots (node_id, node_name, version, snapshot)
             VALUES ('node-1', 'name', '1', X'0102');",
            "version",
        ),
        (
            "unexpected_extra_column",
            "CREATE TABLE directory_snapshots (
                node_id TEXT PRIMARY KEY NOT NULL,
                node_name TEXT NOT NULL,
                version INTEGER NOT NULL,
                snapshot BLOB NOT NULL,
                extra TEXT
             );
             INSERT INTO directory_snapshots (node_id, node_name, version, snapshot, extra)
             VALUES ('node-1', 'name', 1, X'0102', 'extra');",
            "extra",
        ),
    ];

    for (name, sql, expected_reason) in cases {
        let temp = tempfile::tempdir().expect("temp directory");
        let path = temp.path().join(format!("{name}.sqlite"));
        create_database(&path, sql, 0);

        let error = DirectoryStore::open(&path).expect_err("incompatible table must be rejected");
        let StoreError::Storage(StorageError::IncompatibleSchema { table, reason }) = error else {
            panic!("expected incompatible schema error for {name}, got {error:?}");
        };
        assert_eq!(table, "directory_snapshots");
        assert!(
            reason.contains(expected_reason),
            "case {name}: unexpected reason {reason}"
        );

        let connection = Connection::open(&path).expect("reopen database");
        assert_eq!(schema_version(&connection).expect("read version"), 0);
        assert_eq!(
            column_names(&connection),
            if name == "missing_column" {
                vec!["node_id", "node_name", "version"]
            } else if name == "unexpected_extra_column" {
                vec!["node_id", "node_name", "version", "snapshot", "extra"]
            } else {
                vec!["node_id", "node_name", "version", "snapshot"]
            }
        );
        if name == "missing_column" {
            let count: i64 = connection
                .query_row("SELECT COUNT(*) FROM directory_snapshots", [], |row| {
                    row.get(0)
                })
                .expect("count rows");
            assert_eq!(count, 1);
        } else {
            assert_snapshot_row_intact(&connection);
        }
    }
}

#[test]
fn missing_or_incompatible_unique_constraint_is_rejected_without_changes() {
    let cases = [
        (
            "no_unique_constraint",
            "CREATE TABLE directory_snapshots (
                node_id TEXT NOT NULL,
                node_name TEXT NOT NULL,
                version INTEGER NOT NULL,
                snapshot BLOB NOT NULL
             );
             INSERT INTO directory_snapshots (node_id, node_name, version, snapshot)
             VALUES ('node-1', 'name', 1, X'0102');",
        ),
        (
            "unique_on_wrong_column",
            "CREATE TABLE directory_snapshots (
                node_id TEXT NOT NULL,
                node_name TEXT PRIMARY KEY NOT NULL,
                version INTEGER NOT NULL,
                snapshot BLOB NOT NULL
             );
             INSERT INTO directory_snapshots (node_id, node_name, version, snapshot)
             VALUES ('node-1', 'name', 1, X'0102');",
        ),
        (
            "composite_primary_key",
            "CREATE TABLE directory_snapshots (
                node_id TEXT NOT NULL,
                node_name TEXT NOT NULL,
                version INTEGER NOT NULL,
                snapshot BLOB NOT NULL,
                PRIMARY KEY (node_id, node_name)
             );
             INSERT INTO directory_snapshots (node_id, node_name, version, snapshot)
             VALUES ('node-1', 'name', 1, X'0102');",
        ),
        (
            "partial_unique_index",
            "CREATE TABLE directory_snapshots (
                node_id TEXT NOT NULL,
                node_name TEXT NOT NULL,
                version INTEGER NOT NULL,
                snapshot BLOB NOT NULL
             );
             CREATE UNIQUE INDEX partial_node_id
             ON directory_snapshots (node_id) WHERE snapshot IS NOT NULL;
             INSERT INTO directory_snapshots (node_id, node_name, version, snapshot)
             VALUES ('node-1', 'name', 1, X'0102');",
        ),
    ];

    for (name, sql) in cases {
        let temp = tempfile::tempdir().expect("temp directory");
        let path = temp.path().join(format!("{name}.sqlite"));
        create_database(&path, sql, 0);

        let error = DirectoryStore::open(&path).expect_err("missing unique must be rejected");
        let StoreError::Storage(StorageError::IncompatibleSchema { table, reason }) = error else {
            panic!("expected incompatible schema error for {name}, got {error:?}");
        };
        assert_eq!(table, "directory_snapshots");
        assert!(
            reason.contains("unique constraint on node_id"),
            "case {name}: unexpected reason {reason}"
        );

        let connection = Connection::open(&path).expect("reopen database");
        assert_eq!(schema_version(&connection).expect("read version"), 0);
        assert_eq!(
            column_names(&connection),
            vec!["node_id", "node_name", "version", "snapshot"]
        );
        assert_snapshot_row_intact(&connection);
    }
}

#[test]
fn versioned_incompatible_schema_is_rejected_without_changes() {
    let temp = tempfile::tempdir().expect("temp directory");
    let r01_path = temp.path().join("versioned-r01.sqlite");
    create_database(
        &r01_path,
        "CREATE TABLE directory_snapshots (x TEXT);
         INSERT INTO directory_snapshots (x) VALUES ('keep');",
        1,
    );

    let error = DirectoryStore::open(&r01_path).expect_err("versioned r01 table must be rejected");
    assert!(matches!(
        error,
        StoreError::Storage(StorageError::IncompatibleSchema { .. })
    ));
    let connection = Connection::open(&r01_path).expect("reopen versioned r01 database");
    assert_eq!(schema_version(&connection).expect("read version"), 1);
    assert_eq!(column_names(&connection), vec!["x".to_owned()]);
    let kept: String = connection
        .query_row("SELECT x FROM directory_snapshots", [], |row| row.get(0))
        .expect("original row remains readable");
    assert_eq!(kept, "keep");

    let no_unique = temp.path().join("versioned-no-unique.sqlite");
    create_database(
        &no_unique,
        "CREATE TABLE directory_snapshots (
            node_id TEXT NOT NULL,
            node_name TEXT NOT NULL,
            version INTEGER NOT NULL,
            snapshot BLOB NOT NULL
         );
         INSERT INTO directory_snapshots (node_id, node_name, version, snapshot)
         VALUES ('node-1', 'name', 1, X'0102');",
        1,
    );
    let error =
        DirectoryStore::open(&no_unique).expect_err("versioned table without unique must fail");
    assert!(matches!(
        error,
        StoreError::Storage(StorageError::IncompatibleSchema { .. })
    ));
    let connection = Connection::open(&no_unique).expect("reopen no-unique database");
    assert_eq!(schema_version(&connection).expect("read version"), 1);
    assert_snapshot_row_intact(&connection);
}

#[test]
fn unique_index_on_node_id_without_primary_key_is_accepted_and_roundtrips() {
    let temp = tempfile::tempdir().expect("temp directory");
    let path = temp.path().join("unique-index.sqlite");
    create_database(
        &path,
        "CREATE TABLE directory_snapshots (
            node_id TEXT NOT NULL UNIQUE,
            node_name TEXT NOT NULL,
            version INTEGER NOT NULL,
            snapshot BLOB NOT NULL
         );",
        0,
    );
    let update = sample_update();
    let mut store = DirectoryStore::open(&path).expect("adopt unique-index table");
    assert_eq!(store.schema_version(), 1);
    store.replace_snapshot(&update).expect("write snapshot");
    store.close().expect("close store");

    let reopened = DirectoryStore::open(&path).expect("reopen store");
    assert_eq!(
        schema_version(&Connection::open(&path).expect("reopen")).expect("version"),
        1
    );
    assert_eq!(
        reopened
            .load_snapshot(&update.node_id)
            .expect("load snapshot"),
        Some(update)
    );
}

#[test]
fn compatible_versioned_database_is_validated_and_remains_usable() {
    let temp = tempfile::tempdir().expect("temp directory");
    let path = temp.path().join("valid-versioned.sqlite");
    {
        let store = DirectoryStore::open(&path).expect("create versioned database");
        store.close().expect("close store");
    }
    let connection = Connection::open(&path).expect("reopen database");
    connection
        .execute_batch("PRAGMA user_version = 1;")
        .expect("keep version 1");
    assert_snapshot_table_loadable(&path, 1);
}

fn schema_dump(path: &Path) -> Vec<(String, String, Option<String>)> {
    let connection = Connection::open(path).expect("open database for schema dump");
    let mut statement = connection
        .prepare("SELECT type, name, sql FROM sqlite_master ORDER BY type, name")
        .expect("prepare schema dump");
    statement
        .query_map([], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)))
        .expect("query schema dump")
        .collect::<Result<Vec<_>, _>>()
        .expect("collect schema dump")
}

fn table_xinfo_columns(connection: &Connection) -> Vec<(String, i64)> {
    let mut statement = connection
        .prepare("PRAGMA table_xinfo(directory_snapshots)")
        .expect("prepare table_xinfo");
    statement
        .query_map([], |row| {
            Ok((row.get::<_, String>(1)?, row.get::<_, i64>(6)?))
        })
        .expect("query table_xinfo")
        .collect::<Result<Vec<_>, _>>()
        .expect("collect table_xinfo columns")
}

fn update_for_other_node(base: &DirectoryUpdate) -> DirectoryUpdate {
    let mut other = base.clone();
    let first = other.node_id.as_bytes()[0] as char;
    let replacement = if first == 'a' { 'b' } else { 'a' };
    other.node_id.replace_range(0..1, &replacement.to_string());
    other
}

#[test]
fn r02_generated_column_variants_are_rejected_without_changes() {
    let cases = [
        (
            "generated_not_null",
            "CREATE TABLE directory_snapshots (
                node_id TEXT NOT NULL UNIQUE,
                node_name TEXT NOT NULL,
                version INTEGER NOT NULL,
                snapshot BLOB NOT NULL,
                extra TEXT GENERATED ALWAYS AS (NULL) VIRTUAL NOT NULL
             );",
            None,
        ),
        (
            "generated_virtual_with_row",
            "CREATE TABLE directory_snapshots (
                node_id TEXT NOT NULL UNIQUE,
                node_name TEXT NOT NULL,
                version INTEGER NOT NULL,
                snapshot BLOB NOT NULL,
                extra TEXT GENERATED ALWAYS AS ('fixed') VIRTUAL NOT NULL
             );
             INSERT INTO directory_snapshots (node_id, node_name, version, snapshot)
             VALUES ('node-1', 'name', 1, X'0102');",
            Some(2),
        ),
        (
            "generated_stored_with_row",
            "CREATE TABLE directory_snapshots (
                node_id TEXT NOT NULL UNIQUE,
                node_name TEXT NOT NULL,
                version INTEGER NOT NULL,
                snapshot BLOB NOT NULL,
                extra TEXT GENERATED ALWAYS AS (NULL) STORED
             );
             INSERT INTO directory_snapshots (node_id, node_name, version, snapshot)
             VALUES ('node-1', 'name', 1, X'0102');",
            Some(3),
        ),
    ];

    for version in [0u32, 1] {
        for (name, sql, expected_hidden) in cases {
            let temp = tempfile::tempdir().expect("temp directory");
            let path = temp.path().join(format!("{name}-v{version}.sqlite"));
            create_database(&path, sql, i64::from(version));
            let schema_before = schema_dump(&path);

            let error =
                DirectoryStore::open(&path).expect_err("generated column table must be rejected");
            let StoreError::Storage(StorageError::IncompatibleSchema { table, reason }) = error
            else {
                panic!("expected incompatible schema error for {name} v{version}, got {error:?}");
            };
            assert_eq!(table, "directory_snapshots");
            assert!(
                reason.contains("generated") || reason.contains("hidden"),
                "case {name} v{version}: unexpected reason {reason}"
            );

            let connection = Connection::open(&path).expect("reopen database");
            assert_eq!(schema_version(&connection).expect("read version"), version);
            assert_eq!(schema_dump(&path), schema_before);
            let columns = table_xinfo_columns(&connection);
            assert!(
                columns
                    .iter()
                    .any(|(name, hidden)| name == "extra" && *hidden > 0)
            );
            if let Some(hidden) = expected_hidden {
                assert!(columns.contains(&("extra".to_owned(), hidden)));
                assert_snapshot_row_intact(&connection);
            }
        }
    }
}

#[test]
fn r02_extra_unique_constraint_variants_are_rejected_without_changes() {
    let cases = [
        (
            "unique_version",
            "CREATE TABLE directory_snapshots (
                node_id TEXT NOT NULL UNIQUE,
                node_name TEXT NOT NULL,
                version INTEGER NOT NULL,
                snapshot BLOB NOT NULL,
                UNIQUE(version)
             );
             INSERT INTO directory_snapshots (node_id, node_name, version, snapshot)
             VALUES ('node-1', 'name', 1, X'0102');",
        ),
        (
            "unique_snapshot",
            "CREATE TABLE directory_snapshots (
                node_id TEXT NOT NULL UNIQUE,
                node_name TEXT NOT NULL,
                version INTEGER NOT NULL,
                snapshot BLOB NOT NULL,
                UNIQUE(snapshot)
             );
             INSERT INTO directory_snapshots (node_id, node_name, version, snapshot)
             VALUES ('node-1', 'name', 1, X'0102');",
        ),
        (
            "unique_node_name",
            "CREATE TABLE directory_snapshots (
                node_id TEXT NOT NULL UNIQUE,
                node_name TEXT NOT NULL UNIQUE,
                version INTEGER NOT NULL,
                snapshot BLOB NOT NULL
             );
             INSERT INTO directory_snapshots (node_id, node_name, version, snapshot)
             VALUES ('node-1', 'name', 1, X'0102');",
        ),
        (
            "composite_unique",
            "CREATE TABLE directory_snapshots (
                node_id TEXT NOT NULL UNIQUE,
                node_name TEXT NOT NULL,
                version INTEGER NOT NULL,
                snapshot BLOB NOT NULL,
                UNIQUE(node_id, version)
             );
             INSERT INTO directory_snapshots (node_id, node_name, version, snapshot)
             VALUES ('node-1', 'name', 1, X'0102');",
        ),
        (
            "partial_unique_version",
            "CREATE TABLE directory_snapshots (
                node_id TEXT NOT NULL UNIQUE,
                node_name TEXT NOT NULL,
                version INTEGER NOT NULL,
                snapshot BLOB NOT NULL
             );
             CREATE UNIQUE INDEX partial_version
             ON directory_snapshots (version) WHERE snapshot IS NOT NULL;
             INSERT INTO directory_snapshots (node_id, node_name, version, snapshot)
             VALUES ('node-1', 'name', 1, X'0102');",
        ),
        (
            "expression_unique_index",
            "CREATE TABLE directory_snapshots (
                node_id TEXT NOT NULL UNIQUE,
                node_name TEXT NOT NULL,
                version INTEGER NOT NULL,
                snapshot BLOB NOT NULL
             );
             CREATE UNIQUE INDEX expression_name
             ON directory_snapshots (lower(node_name));
             INSERT INTO directory_snapshots (node_id, node_name, version, snapshot)
             VALUES ('node-1', 'name', 1, X'0102');",
        ),
    ];

    for version in [0u32, 1] {
        for (name, sql) in cases {
            let temp = tempfile::tempdir().expect("temp directory");
            let path = temp.path().join(format!("{name}-v{version}.sqlite"));
            create_database(&path, sql, i64::from(version));
            let schema_before = schema_dump(&path);

            let error = DirectoryStore::open(&path)
                .expect_err("extra unique constraint table must be rejected");
            let StoreError::Storage(StorageError::IncompatibleSchema { table, reason }) = error
            else {
                panic!("expected incompatible schema error for {name} v{version}, got {error:?}");
            };
            assert_eq!(table, "directory_snapshots");
            assert!(
                reason.contains("unsupported unique constraint"),
                "case {name} v{version}: unexpected reason {reason}"
            );

            let connection = Connection::open(&path).expect("reopen database");
            assert_eq!(schema_version(&connection).expect("read version"), version);
            assert_eq!(schema_dump(&path), schema_before);
            assert_snapshot_row_intact(&connection);
        }
    }
}

#[test]
fn check_constraint_or_non_binary_node_id_collation_is_rejected_without_changes() {
    let cases = [
        (
            "check_constraint",
            "CREATE TABLE directory_snapshots (
                node_id TEXT PRIMARY KEY NOT NULL,
                node_name TEXT NOT NULL CHECK (node_name <> 'bad'),
                version INTEGER NOT NULL,
                snapshot BLOB NOT NULL
             );
             INSERT INTO directory_snapshots (node_id, node_name, version, snapshot)
             VALUES ('node-1', 'name', 1, X'0102');",
            "CHECK",
        ),
        (
            "node_id_nocase_collation",
            "CREATE TABLE directory_snapshots (
                node_id TEXT COLLATE NOCASE NOT NULL UNIQUE,
                node_name TEXT NOT NULL,
                version INTEGER NOT NULL,
                snapshot BLOB NOT NULL
             );
             INSERT INTO directory_snapshots (node_id, node_name, version, snapshot)
             VALUES ('node-1', 'name', 1, X'0102');",
            "collation",
        ),
    ];

    for version in [0u32, 1] {
        for (name, sql, expected_reason) in cases {
            let temp = tempfile::tempdir().expect("temp directory");
            let path = temp.path().join(format!("{name}-v{version}.sqlite"));
            create_database(&path, sql, i64::from(version));
            let schema_before = schema_dump(&path);

            let error = DirectoryStore::open(&path)
                .expect_err("unsupported table constraint must be rejected");
            let StoreError::Storage(StorageError::IncompatibleSchema { table, reason }) = error
            else {
                panic!("expected incompatible schema error for {name} v{version}, got {error:?}");
            };
            assert_eq!(table, "directory_snapshots");
            assert!(
                reason.contains(expected_reason),
                "case {name} v{version}: unexpected reason {reason}"
            );

            let connection = Connection::open(&path).expect("reopen database");
            assert_eq!(schema_version(&connection).expect("read version"), version);
            assert_eq!(schema_dump(&path), schema_before);
            assert_snapshot_row_intact(&connection);
        }
    }
}

#[test]
fn standard_and_unique_node_id_tables_allow_independent_same_version_writes() {
    let schemas = [
        (
            "standard_primary_key",
            "CREATE TABLE directory_snapshots (
                node_id TEXT PRIMARY KEY NOT NULL,
                node_name TEXT NOT NULL,
                version INTEGER NOT NULL,
                snapshot BLOB NOT NULL
            );",
        ),
        (
            "pure_unique_node_id",
            "CREATE TABLE directory_snapshots (
                node_id TEXT NOT NULL UNIQUE,
                node_name TEXT NOT NULL,
                version INTEGER NOT NULL,
                snapshot BLOB NOT NULL
            );",
        ),
    ];
    let base = sample_update();
    let other = update_for_other_node(&base);
    assert_ne!(base.node_id, other.node_id);
    assert_eq!(base.version, other.version);
    let mut other_updated = other.clone();
    other_updated.version = other.version + 1;
    other_updated.node_name = "node-b-updated".to_owned();
    other_updated
        .entries
        .retain(|entry| entry.service.entry_id == "webui-tcp");

    for version in [0u32, 1] {
        for (name, sql) in schemas {
            let temp = tempfile::tempdir().expect("temp directory");
            let path = temp.path().join(format!("{name}-v{version}.sqlite"));
            create_database(&path, sql, i64::from(version));

            let mut store = DirectoryStore::open(&path).expect("open compatible table");
            assert_eq!(store.schema_version(), 1);
            store
                .replace_snapshot(&base)
                .expect("write first node snapshot");
            store
                .replace_snapshot(&other)
                .expect("write second node snapshot with the same version");
            store
                .replace_snapshot(&other_updated)
                .expect("update second node snapshot");
            close_checked(store);

            let reopened = DirectoryStore::open(&path).expect("restart compatible table");
            assert_eq!(reopened.schema_version(), 1);
            assert_eq!(
                reopened
                    .load_snapshot(&base.node_id)
                    .expect("load first node snapshot"),
                Some(base.clone())
            );
            assert_eq!(
                reopened
                    .load_snapshot(&other.node_id)
                    .expect("load second node snapshot"),
                Some(other_updated.clone())
            );
            let mut expected = vec![base.clone(), other_updated.clone()];
            expected.sort_by(|left, right| left.node_id.cmp(&right.node_id));
            assert_eq!(
                reopened
                    .load_all()
                    .expect("load all snapshots after restart"),
                expected
            );
        }
    }
}

fn close_checked(store: DirectoryStore) {
    store.close().expect("close store");
}
