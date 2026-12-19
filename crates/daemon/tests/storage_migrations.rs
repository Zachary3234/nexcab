//! Integration tests for the dedicated-database migration contract.
//!
//! The tests cover the approved compatibility contract: supported historical
//! templates, catalog allowlist, connection preconditions, transaction and
//! rollback behavior, and the rejection matrix for v0 and v1 databases.

use std::path::Path;

use nexcab_daemon::directory_store::{DirectoryStore, StoreError};
use nexcab_daemon::storage::{
    MIGRATIONS, Migration, MigrationContract, StorageError, migrate, open_database, schema_version,
};
use nexcab_protocol::node_frame::NodeFrameDecoder;
use nexcab_protocol::node_message::{DirectoryUpdate, NodeMessage, decode_message, encode_message};
use rusqlite::Connection;
use rusqlite::types::ValueRef;

const SAMPLE_FRAME_HEX: &str =
    include_str!("../../../docs/protocols/samples/directory_update.frame.hex");

/// Legacy baseline DDL (literal fixture, not generated from the
/// production constant).
const HISTORICAL_DDL: &str = "\
CREATE TABLE IF NOT EXISTS directory_snapshots (
    node_id TEXT PRIMARY KEY NOT NULL,
    node_name TEXT NOT NULL,
    version INTEGER NOT NULL,
    snapshot BLOB NOT NULL
)";

/// Standard primary-key template.
const STANDARD_PK_DDL: &str = "\
CREATE TABLE directory_snapshots (
    node_id TEXT PRIMARY KEY NOT NULL,
    node_name TEXT NOT NULL,
    version INTEGER NOT NULL,
    snapshot BLOB NOT NULL
)";

/// Inline unique template.
const INLINE_UNIQUE_DDL: &str = "\
CREATE TABLE directory_snapshots (
    node_id TEXT NOT NULL UNIQUE,
    node_name TEXT NOT NULL,
    version INTEGER NOT NULL,
    snapshot BLOB NOT NULL
)";

/// Trailing table-level unique template.
const TABLE_UNIQUE_DDL: &str = "\
CREATE TABLE directory_snapshots (
    node_id TEXT NOT NULL,
    node_name TEXT NOT NULL,
    version INTEGER NOT NULL,
    snapshot BLOB NOT NULL,
    UNIQUE(node_id)
)";

fn decode_hex(text: &str) -> Vec<u8> {
    let digits: Vec<u8> = text
        .bytes()
        .filter(|byte| !byte.is_ascii_whitespace())
        .collect();
    assert!(digits.len().is_multiple_of(2));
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

fn update_for_other_node(base: &DirectoryUpdate) -> DirectoryUpdate {
    let mut other = base.clone();
    let first = other.node_id.as_bytes()[0] as char;
    let replacement = if first == 'a' { 'b' } else { 'a' };
    other.node_id.replace_range(0..1, &replacement.to_string());
    other
}

fn create_database_with_foreign_keys(
    path: &Path,
    sql: &str,
    user_version: i64,
    foreign_keys: bool,
) {
    let connection = Connection::open(path).expect("create fixture database");
    connection
        .execute_batch(if foreign_keys {
            "PRAGMA foreign_keys = ON;"
        } else {
            "PRAGMA foreign_keys = OFF;"
        })
        .expect("configure fixture foreign keys");
    if !sql.is_empty() {
        connection.execute_batch(sql).expect("apply fixture schema");
    }
    connection
        .execute_batch(&format!("PRAGMA user_version = {user_version};"))
        .expect("set fixture user_version");
}

fn create_database(path: &Path, sql: &str, user_version: i64) {
    create_database_with_foreign_keys(path, sql, user_version, true);
}

fn raw_connection(path: &Path) -> Connection {
    let connection = Connection::open(path).expect("open raw connection");
    connection
        .execute_batch("PRAGMA foreign_keys = ON;")
        .expect("enable foreign keys");
    assert_eq!(foreign_keys(&connection), 1);
    connection
}

fn foreign_keys(connection: &Connection) -> i64 {
    connection
        .query_row("PRAGMA foreign_keys", [], |row| row.get(0))
        .expect("read foreign_keys")
}

fn value_to_string(value: ValueRef<'_>) -> String {
    match value {
        ValueRef::Null => "null".to_owned(),
        ValueRef::Integer(number) => format!("integer:{number}"),
        ValueRef::Real(number) => format!("real:{number}"),
        ValueRef::Text(bytes) => format!("text:{}", String::from_utf8_lossy(bytes)),
        ValueRef::Blob(bytes) => {
            let mut encoded = String::from("blob:");
            for byte in bytes {
                encoded.push_str(&format!("{byte:02x}"));
            }
            encoded
        }
    }
}

type CatalogRecord = (String, String, String, Option<String>);
type TableXinfoRow = (i64, String, String, i64, Option<String>, i64, i64);
type IndexRow = (String, i64, String, i64);
type IndexXinfoRow = (String, i64, i64, Option<String>, i64, Option<String>, i64);
type ForeignKeyRow = (
    i64,
    i64,
    String,
    String,
    Option<String>,
    String,
    String,
    String,
);

#[derive(Debug, PartialEq, Eq)]
struct Snapshot {
    user_version: i64,
    catalog: Vec<CatalogRecord>,
    table_xinfo: Vec<TableXinfoRow>,
    indexes: Vec<IndexRow>,
    index_xinfo: Vec<IndexXinfoRow>,
    foreign_keys: Vec<ForeignKeyRow>,
    rows: Vec<Vec<String>>,
}

fn capture_snapshot(path: &Path) -> Snapshot {
    let connection = Connection::open(path).expect("open database for snapshot");
    let user_version: i64 = connection
        .query_row("PRAGMA user_version", [], |row| row.get(0))
        .expect("read user_version");
    let catalog: Vec<CatalogRecord> = connection
        .prepare("SELECT type, name, tbl_name, sql FROM main.sqlite_schema ORDER BY type, name")
        .expect("prepare catalog snapshot")
        .query_map([], |row| {
            Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?))
        })
        .expect("query catalog")
        .collect::<Result<Vec<_>, _>>()
        .expect("collect catalog");
    let table_exists = catalog
        .iter()
        .any(|(object_type, name, _, _)| object_type == "table" && name == "directory_snapshots");

    let mut table_xinfo: Vec<TableXinfoRow> = Vec::new();
    let mut indexes: Vec<IndexRow> = Vec::new();
    let mut index_xinfo: Vec<IndexXinfoRow> = Vec::new();
    let mut foreign_keys: Vec<ForeignKeyRow> = Vec::new();
    let mut rows: Vec<Vec<String>> = Vec::new();
    if table_exists {
        table_xinfo = connection
            .prepare(
                "SELECT cid, name, type, \"notnull\", dflt_value, pk, hidden \
                 FROM pragma_table_xinfo('directory_snapshots', 'main') ORDER BY cid",
            )
            .expect("prepare table_xinfo snapshot")
            .query_map([], |row| {
                Ok((
                    row.get(0)?,
                    row.get(1)?,
                    row.get(2)?,
                    row.get(3)?,
                    row.get(4)?,
                    row.get(5)?,
                    row.get(6)?,
                ))
            })
            .expect("query table_xinfo")
            .collect::<Result<Vec<_>, _>>()
            .expect("collect table_xinfo");

        indexes = connection
            .prepare(
                "SELECT name, \"unique\", origin, partial \
                 FROM pragma_index_list('directory_snapshots', 'main') ORDER BY name",
            )
            .expect("prepare index snapshot")
            .query_map([], |row| {
                Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?))
            })
            .expect("query index_list")
            .collect::<Result<Vec<_>, _>>()
            .expect("collect index_list");

        for (index_name, _, _, _) in &indexes {
            let mut index_rows = connection
                .prepare(
                    "SELECT seqno, cid, name, \"desc\", coll, \"key\" \
                     FROM pragma_index_xinfo(?1, 'main') ORDER BY seqno",
                )
                .expect("prepare index_xinfo snapshot")
                .query_map([index_name], |row| {
                    Ok((
                        row.get(0)?,
                        row.get(1)?,
                        row.get(2)?,
                        row.get(3)?,
                        row.get(4)?,
                        row.get(5)?,
                    ))
                })
                .expect("query index_xinfo")
                .collect::<Result<Vec<_>, _>>()
                .expect("collect index_xinfo");
            for row in index_rows.drain(..) {
                index_xinfo.push((index_name.clone(), row.0, row.1, row.2, row.3, row.4, row.5));
            }
        }

        foreign_keys = connection
            .prepare("PRAGMA main.foreign_key_list(directory_snapshots)")
            .expect("prepare foreign_key_list snapshot")
            .query_map([], |row| {
                Ok((
                    row.get(0)?,
                    row.get(1)?,
                    row.get(2)?,
                    row.get(3)?,
                    row.get(4)?,
                    row.get(5)?,
                    row.get(6)?,
                    row.get(7)?,
                ))
            })
            .expect("query foreign_key_list")
            .collect::<Result<Vec<_>, _>>()
            .expect("collect foreign_key_list");

        let mut statement = connection
            .prepare("SELECT * FROM main.directory_snapshots")
            .expect("prepare row snapshot");
        let column_count = statement.column_count();
        let mut row_iter = statement.query([]).expect("query rows");
        while let Some(row) = row_iter.next().expect("read row") {
            let mut values = Vec::with_capacity(column_count);
            for column in 0..column_count {
                values.push(value_to_string(
                    row.get_ref(column).expect("read column value"),
                ));
            }
            rows.push(values);
        }
    }

    Snapshot {
        user_version,
        catalog,
        table_xinfo,
        indexes,
        index_xinfo,
        foreign_keys,
        rows,
    }
}

fn assert_incompatible(error: StoreError) {
    assert!(
        matches!(
            error,
            StoreError::Storage(StorageError::IncompatibleSchema { .. })
        ),
        "expected incompatible schema error, got {error:?}"
    );
}

fn expect_incompatible_rejected_twice(path: &Path) -> Snapshot {
    let before = capture_snapshot(path);
    let first = DirectoryStore::open(path).expect_err("incompatible schema must be rejected");
    assert_incompatible(first);
    assert_eq!(
        capture_snapshot(path),
        before,
        "first rejected open changed the database"
    );
    let second = DirectoryStore::open(path).expect_err("incompatible schema must remain rejected");
    assert_incompatible(second);
    assert_eq!(
        capture_snapshot(path),
        before,
        "second rejected open changed the database"
    );
    before
}

#[test]
fn fresh_database_applies_initial_migration_and_enables_foreign_keys() {
    let temp = tempfile::tempdir().expect("temp directory");
    let path = temp.path().join("fresh.sqlite");

    let (connection, version) = open_database(&path).expect("open fresh database");
    assert_eq!(version, 5);
    assert_eq!(schema_version(&connection).expect("read schema version"), 5);
    assert_eq!(
        foreign_keys(&connection),
        1,
        "open_database must enable and read back foreign key enforcement"
    );
    let catalog = connection
        .prepare("SELECT type, name, tbl_name FROM main.sqlite_schema ORDER BY type, name")
        .expect("prepare catalog query")
        .query_map([], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, String>(2)?,
            ))
        })
        .expect("query catalog")
        .collect::<Result<Vec<_>, _>>()
        .expect("collect catalog");
    assert!(catalog.contains(&(
        "index".to_owned(),
        "sqlite_autoindex_directory_snapshots_1".to_owned(),
        "directory_snapshots".to_owned()
    )));
    assert!(catalog.contains(&(
        "table".to_owned(),
        "directory_snapshots".to_owned(),
        "directory_snapshots".to_owned()
    )));
    for table in [
        "peers",
        "relations",
        "invites",
        "enrollment_operations",
        "grant_tombstones",
        "local_directory_publications",
        "remote_directory_watermarks",
        "remote_directory_projections",
        "peer_dial_addresses",
    ] {
        assert!(catalog.contains(&("table".to_owned(), table.to_owned(), table.to_owned())));
    }
}

#[test]
fn directory_store_open_applies_migrations_and_is_idempotent() {
    let temp = tempfile::tempdir().expect("temp directory");
    let path = temp.path().join("store.sqlite");
    let update = sample_update();

    {
        let mut store = DirectoryStore::open(&path).expect("open store");
        assert_eq!(store.schema_version(), 5);
        store.replace_snapshot(&update).expect("store snapshot");
        store.close().expect("close store");
    }

    let reopened = DirectoryStore::open(&path).expect("reopen store");
    assert_eq!(reopened.schema_version(), 5);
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
            .execute_batch(HISTORICAL_DDL)
            .expect("create historical schema");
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
            .expect("insert historical row");
        assert_eq!(schema_version(&connection).expect("read version"), 0);
    }

    let mut replacement = original.clone();
    replacement.version = 42;
    replacement.node_name = "renamed".to_owned();

    {
        let mut store = DirectoryStore::open(&path).expect("adopt historical database");
        assert_eq!(store.schema_version(), 5);
        assert_eq!(
            store
                .load_snapshot(&original.node_id)
                .expect("load historical snapshot"),
            Some(original.clone())
        );
        store
            .replace_snapshot(&replacement)
            .expect("write adopted snapshot");
        store.close().expect("close adopted store");
    }

    let reopened = DirectoryStore::open(&path).expect("reopen adopted database");
    assert_eq!(reopened.schema_version(), 5);
    assert_eq!(
        reopened
            .load_snapshot(&original.node_id)
            .expect("load replacement snapshot after restart"),
        Some(replacement)
    );
}

#[test]
fn standard_and_unique_node_id_tables_allow_independent_same_version_writes() {
    let schemas = [
        ("standard_primary_key", STANDARD_PK_DDL),
        ("inline_unique_node_id", INLINE_UNIQUE_DDL),
        ("table_unique_node_id", TABLE_UNIQUE_DDL),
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
            assert_eq!(store.schema_version(), 5);
            store
                .replace_snapshot(&base)
                .expect("write first node snapshot");
            store
                .replace_snapshot(&other)
                .expect("write second node snapshot with the same version");
            store
                .replace_snapshot(&other_updated)
                .expect("update second node snapshot");
            store.close().expect("close store");

            let reopened = DirectoryStore::open(&path).expect("restart compatible table");
            assert_eq!(reopened.schema_version(), 5);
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

#[test]
fn unique_index_on_node_id_without_primary_key_is_accepted_and_roundtrips() {
    let temp = tempfile::tempdir().expect("temp directory");
    let path = temp.path().join("unique-index.sqlite");
    create_database(&path, INLINE_UNIQUE_DDL, 0);
    let update = sample_update();
    let mut store = DirectoryStore::open(&path).expect("adopt inline unique table");
    assert_eq!(store.schema_version(), 5);
    store.replace_snapshot(&update).expect("write snapshot");
    store.close().expect("close store");

    let reopened = DirectoryStore::open(&path).expect("reopen store");
    assert_eq!(
        schema_version(&Connection::open(&path).expect("reopen")).expect("version"),
        5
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
        .execute_batch("PRAGMA user_version = 5;")
        .expect("keep current version 5");
    drop(connection);
    let mut store = DirectoryStore::open(&path).expect("open compatible versioned database");
    assert_eq!(store.schema_version(), 5);
    let update = sample_update();
    store
        .replace_snapshot(&update)
        .expect("write on versioned database");
    assert_eq!(
        store.load_snapshot(&update.node_id).expect("load snapshot"),
        Some(update)
    );
}

#[test]
fn template_accepts_named_constraints_quotes_and_comment_markers() {
    let accepted = [
        "CREATE TABLE directory_snapshots (node_id TEXT NOT NULL CONSTRAINT abc$check UNIQUE, node_name TEXT NOT NULL, version INTEGER NOT NULL, snapshot BLOB NOT NULL)",
        "CREATE TABLE directory_snapshots (node_id TEXT NOT NULL, node_name TEXT NOT NULL, version INTEGER NOT NULL, snapshot BLOB NOT NULL, CONSTRAINT abc$check UNIQUE(node_id))",
        "CREATE TABLE directory_snapshots (node_id TEXT NOT NULL, node_name TEXT NOT NULL, version INTEGER NOT NULL, snapshot BLOB NOT NULL, CONSTRAINT \"abc\"\"check\" UNIQUE(node_id))",
        "CREATE TABLE directory_snapshots (node_id TEXT NOT NULL, node_name TEXT NOT NULL, version INTEGER NOT NULL, snapshot BLOB NOT NULL, CONSTRAINT \"check\" UNIQUE(node_id))",
        "CREATE TABLE directory_snapshots (node_id TEXT NOT NULL, node_name TEXT NOT NULL, version INTEGER NOT NULL, snapshot BLOB NOT NULL, CONSTRAINT [check] UNIQUE(node_id))",
        "CREATE TABLE directory_snapshots (-- CHECK (0)\n node_id TEXT NOT NULL, /* CHECK (0) */ node_name TEXT NOT NULL, version INTEGER NOT NULL, snapshot BLOB NOT NULL, CONSTRAINT [abc check] UNIQUE(node_id))",
        "create table directory_snapshots (node_id text not null, node_name text not null, version integer not null, snapshot blob not null, constraint abc$check unique(node_id))",
        "CREATE TABLE \"directory_snapshots\" (\"node_id\" TEXT NOT NULL UNIQUE, [node_name] TEXT NOT NULL, `version` INTEGER NOT NULL, \"snapshot\" BLOB NOT NULL)",
    ];
    for version in [0u32, 1] {
        for (index, sql) in accepted.iter().enumerate() {
            let temp = tempfile::tempdir().expect("temp directory");
            let path = temp
                .path()
                .join(format!("accepted-{index}-v{version}.sqlite"));
            create_database(&path, sql, i64::from(version));
            let update = sample_update();
            let mut store = DirectoryStore::open(&path).unwrap_or_else(|error| {
                panic!("accepted DDL {index} v{version} rejected: {error:?}")
            });
            assert_eq!(store.schema_version(), 5);
            store.replace_snapshot(&update).expect("write snapshot");
            store.close().expect("close store");
            let reopened = DirectoryStore::open(&path).expect("reopen accepted database");
            assert_eq!(
                reopened
                    .load_snapshot(&update.node_id)
                    .expect("load snapshot"),
                Some(update)
            );
        }
    }
}

#[test]
fn template_rejects_real_check_variants_and_trailing_clauses() {
    let rejected = [
        "CREATE TABLE directory_snapshots (node_id TEXT NOT NULL UNIQUE, node_name TEXT NOT NULL, version INTEGER NOT NULL CHECK (version > 0), snapshot BLOB NOT NULL); INSERT INTO directory_snapshots (node_id, node_name, version, snapshot) VALUES ('node-1', 'name', 1, X'0102');",
        "CREATE TABLE directory_snapshots (node_id TEXT NOT NULL UNIQUE, node_name TEXT NOT NULL, version INTEGER NOT NULL, snapshot BLOB NOT NULL, cHeCk (version > 0)); INSERT INTO directory_snapshots (node_id, node_name, version, snapshot) VALUES ('node-1', 'name', 1, X'0102');",
        "CREATE TABLE directory_snapshots (node_id TEXT NOT NULL UNIQUE, node_name TEXT NOT NULL CHECK /* comment */ (length(node_name) > 0), version INTEGER NOT NULL, snapshot BLOB NOT NULL); INSERT INTO directory_snapshots (node_id, node_name, version, snapshot) VALUES ('node-1', 'name', 1, X'0102');",
        "CREATE TABLE directory_snapshots (node_id TEXT PRIMARY KEY NOT NULL, node_name TEXT NOT NULL, version INTEGER NOT NULL, snapshot BLOB NOT NULL) WITHOUT ROWID; INSERT INTO directory_snapshots (node_id, node_name, version, snapshot) VALUES ('node-1', 'name', 1, X'0102');",
        "CREATE TABLE directory_snapshots (node_id TEXT PRIMARY KEY NOT NULL, node_name TEXT NOT NULL, version INTEGER NOT NULL, snapshot BLOB NOT NULL) STRICT; INSERT INTO directory_snapshots (node_id, node_name, version, snapshot) VALUES ('node-1', 'name', 1, X'0102');",
        "CREATE TABLE directory_snapshots (node_id TEXT UNIQUE NOT NULL, node_name TEXT NOT NULL, version INTEGER NOT NULL, snapshot BLOB NOT NULL); INSERT INTO directory_snapshots (node_id, node_name, version, snapshot) VALUES ('node-1', 'name', 1, X'0102');",
    ];
    for version in [0u32, 1] {
        for (index, sql) in rejected.iter().enumerate() {
            let temp = tempfile::tempdir().expect("temp directory");
            let path = temp
                .path()
                .join(format!("rejected-template-{index}-v{version}.sqlite"));
            create_database(&path, sql, i64::from(version));
            expect_incompatible_rejected_twice(&path);
        }
    }
}

#[test]
fn r01_minimal_named_table_is_rejected_without_changes() {
    for version in [0u32, 1] {
        let temp = tempfile::tempdir().expect("temp directory");
        let path = temp.path().join(format!("r01-v{version}.sqlite"));
        create_database(
            &path,
            "CREATE TABLE directory_snapshots (x TEXT);
             INSERT INTO directory_snapshots (x) VALUES ('keep');",
            i64::from(version),
        );
        expect_incompatible_rejected_twice(&path);
    }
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
        ),
    ];

    for version in [0u32, 1] {
        for (name, sql) in cases {
            let temp = tempfile::tempdir().expect("temp directory");
            let path = temp.path().join(format!("{name}-v{version}.sqlite"));
            create_database(&path, sql, i64::from(version));
            expect_incompatible_rejected_twice(&path);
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

    for version in [0u32, 1] {
        for (name, sql) in cases {
            let temp = tempfile::tempdir().expect("temp directory");
            let path = temp.path().join(format!("{name}-v{version}.sqlite"));
            create_database(&path, sql, i64::from(version));
            expect_incompatible_rejected_twice(&path);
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
        ),
        (
            "nocase_column_with_binary_index",
            "CREATE TABLE directory_snapshots (
                node_id TEXT COLLATE NOCASE NOT NULL,
                node_name TEXT NOT NULL,
                version INTEGER NOT NULL,
                snapshot BLOB NOT NULL
             );
             CREATE UNIQUE INDEX binary_node_id
             ON directory_snapshots (node_id COLLATE BINARY);
             INSERT INTO directory_snapshots (node_id, node_name, version, snapshot)
             VALUES ('node-1', 'name', 1, X'0102');",
        ),
    ];

    for version in [0u32, 1] {
        for (name, sql) in cases {
            let temp = tempfile::tempdir().expect("temp directory");
            let path = temp.path().join(format!("{name}-v{version}.sqlite"));
            create_database(&path, sql, i64::from(version));
            expect_incompatible_rejected_twice(&path);
        }
    }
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
        ),
    ];

    for version in [0u32, 1] {
        for (name, sql) in cases {
            let temp = tempfile::tempdir().expect("temp directory");
            let path = temp.path().join(format!("{name}-v{version}.sqlite"));
            create_database(&path, sql, i64::from(version));
            let snapshot = expect_incompatible_rejected_twice(&path);
            assert!(
                snapshot
                    .table_xinfo
                    .iter()
                    .any(|column| column.1 == "extra")
            );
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
            expect_incompatible_rejected_twice(&path);
        }
    }
}

#[test]
fn versioned_incompatible_schema_is_rejected_without_changes() {
    let cases = [
        "CREATE TABLE directory_snapshots (x TEXT); INSERT INTO directory_snapshots (x) VALUES ('keep');",
        "CREATE TABLE directory_snapshots (
            node_id TEXT NOT NULL,
            node_name TEXT NOT NULL,
            version INTEGER NOT NULL,
            snapshot BLOB NOT NULL
         );
         INSERT INTO directory_snapshots (node_id, node_name, version, snapshot)
         VALUES ('node-1', 'name', 1, X'0102');",
    ];
    for (index, sql) in cases.into_iter().enumerate() {
        let temp = tempfile::tempdir().expect("temp directory");
        let path = temp
            .path()
            .join(format!("versioned-incompatible-{index}.sqlite"));
        create_database(&path, sql, 1);
        let snapshot = expect_incompatible_rejected_twice(&path);
        assert_eq!(snapshot.user_version, 1);
    }
}

#[test]
fn versioned_empty_database_is_rejected_without_creating_table() {
    let temp = tempfile::tempdir().expect("temp directory");
    let path = temp.path().join("versioned-empty.sqlite");
    create_database(&path, "", 1);
    let snapshot = expect_incompatible_rejected_twice(&path);
    assert_eq!(snapshot.user_version, 1);
    assert!(snapshot.catalog.is_empty());
    assert!(snapshot.table_xinfo.is_empty());
}

#[test]
fn negative_schema_version_is_rejected_without_changes() {
    let temp = tempfile::tempdir().expect("temp directory");
    let path = temp.path().join("negative-version.sqlite");
    create_database(
        &path,
        "CREATE TABLE directory_snapshots (x TEXT);
         INSERT INTO directory_snapshots (x) VALUES ('keep');",
        -1,
    );
    let before = capture_snapshot(&path);
    for _ in 0..2 {
        let error =
            DirectoryStore::open(&path).expect_err("negative schema version must be rejected");
        assert!(
            matches!(
                error,
                StoreError::Storage(StorageError::InvalidSchemaVersion { value: -1 })
            ),
            "unexpected error: {error:?}"
        );
        assert_eq!(capture_snapshot(&path), before);
    }
}

#[test]
fn extra_schema_objects_are_rejected_without_changes() {
    let cases = [
        (
            "extra_table",
            "CREATE TABLE owners (id TEXT PRIMARY KEY NOT NULL);
             CREATE TABLE directory_snapshots (
                 node_id TEXT PRIMARY KEY NOT NULL,
                 node_name TEXT NOT NULL,
                 version INTEGER NOT NULL,
                 snapshot BLOB NOT NULL
             );
             INSERT INTO directory_snapshots (node_id, node_name, version, snapshot)
             VALUES ('node-1', 'name', 1, X'0102');",
        ),
        (
            "explicit_non_unique_index",
            "CREATE TABLE directory_snapshots (
                 node_id TEXT PRIMARY KEY NOT NULL,
                 node_name TEXT NOT NULL,
                 version INTEGER NOT NULL,
                 snapshot BLOB NOT NULL
             );
             CREATE INDEX idx_node_name ON directory_snapshots (node_name);
             INSERT INTO directory_snapshots (node_id, node_name, version, snapshot)
             VALUES ('node-1', 'name', 1, X'0102');",
        ),
        (
            "persistent_trigger",
            "CREATE TABLE directory_snapshots (
                 node_id TEXT PRIMARY KEY NOT NULL,
                 node_name TEXT NOT NULL,
                 version INTEGER NOT NULL,
                 snapshot BLOB NOT NULL
             );
             CREATE TRIGGER snapshot_noop AFTER INSERT ON directory_snapshots
             BEGIN SELECT 1; END;
             INSERT INTO directory_snapshots (node_id, node_name, version, snapshot)
             VALUES ('node-1', 'name', 1, X'0102');",
        ),
        (
            "view_over_snapshots",
            "CREATE TABLE directory_snapshots (
                 node_id TEXT PRIMARY KEY NOT NULL,
                 node_name TEXT NOT NULL,
                 version INTEGER NOT NULL,
                 snapshot BLOB NOT NULL
             );
             CREATE VIEW snapshot_view AS SELECT node_id FROM directory_snapshots;
             INSERT INTO directory_snapshots (node_id, node_name, version, snapshot)
             VALUES ('node-1', 'name', 1, X'0102');",
        ),
    ];
    for version in [0u32, 1] {
        for (name, sql) in cases {
            let temp = tempfile::tempdir().expect("temp directory");
            let path = temp.path().join(format!("{name}-v{version}.sqlite"));
            create_database(&path, sql, i64::from(version));
            expect_incompatible_rejected_twice(&path);
        }
    }
}

#[test]
fn foreign_key_variants_are_rejected_without_changes() {
    let cases = [
        (
            "r03_empty_parent",
            "CREATE TABLE owners (id TEXT PRIMARY KEY NOT NULL);
             CREATE TABLE directory_snapshots (
                 node_id TEXT NOT NULL UNIQUE,
                 node_name TEXT NOT NULL,
                 version INTEGER NOT NULL,
                 snapshot BLOB NOT NULL,
                 FOREIGN KEY(node_id) REFERENCES owners(id)
             );
             INSERT INTO directory_snapshots (node_id, node_name, version, snapshot)
             VALUES ('node-1', 'name', 1, X'0102');",
        ),
        (
            "parent_row_present",
            "CREATE TABLE owners (id TEXT PRIMARY KEY NOT NULL);
             CREATE TABLE directory_snapshots (
                 node_id TEXT NOT NULL UNIQUE,
                 node_name TEXT NOT NULL,
                 version INTEGER NOT NULL,
                 snapshot BLOB NOT NULL,
                 FOREIGN KEY(node_id) REFERENCES owners(id)
             );
             INSERT INTO owners (id) VALUES ('node-1');
             INSERT INTO directory_snapshots (node_id, node_name, version, snapshot)
             VALUES ('node-1', 'name', 1, X'0102');",
        ),
        (
            "self_referencing",
            "CREATE TABLE directory_snapshots (
                 node_id TEXT NOT NULL UNIQUE,
                 node_name TEXT NOT NULL,
                 version INTEGER NOT NULL,
                 snapshot BLOB NOT NULL,
                 FOREIGN KEY(node_id) REFERENCES directory_snapshots(node_id)
             );
             INSERT INTO directory_snapshots (node_id, node_name, version, snapshot)
             VALUES ('node-1', 'name', 1, X'0102');",
        ),
        (
            "missing_parent_table",
            "CREATE TABLE directory_snapshots (
                 node_id TEXT NOT NULL UNIQUE,
                 node_name TEXT NOT NULL,
                 version INTEGER NOT NULL,
                 snapshot BLOB NOT NULL,
                 FOREIGN KEY(node_id) REFERENCES owners(id)
             );
             INSERT INTO directory_snapshots (node_id, node_name, version, snapshot)
             VALUES ('node-1', 'name', 1, X'0102');",
        ),
        (
            "reverse_reference_table",
            "CREATE TABLE directory_snapshots (
                 node_id TEXT PRIMARY KEY NOT NULL,
                 node_name TEXT NOT NULL,
                 version INTEGER NOT NULL,
                 snapshot BLOB NOT NULL
             );
             CREATE TABLE child (
                 id INTEGER PRIMARY KEY,
                 node_id TEXT NOT NULL REFERENCES directory_snapshots(node_id)
             );
             INSERT INTO directory_snapshots (node_id, node_name, version, snapshot)
             VALUES ('node-1', 'name', 1, X'0102');
             INSERT INTO child (id, node_id) VALUES (1, 'node-1');",
        ),
    ];
    for version in [0u32, 1] {
        for (name, sql) in cases {
            let temp = tempfile::tempdir().expect("temp directory");
            let path = temp.path().join(format!("{name}-v{version}.sqlite"));
            // Fixture rows may violate the foreign key so data preservation can
            // be checked; production validation runs with foreign keys enabled.
            create_database_with_foreign_keys(&path, sql, i64::from(version), false);
            expect_incompatible_rejected_twice(&path);
        }
    }
}

#[test]
fn connection_preconditions_are_enforced() {
    let temp = tempfile::tempdir().expect("temp directory");

    // open_database explicitly enables and reads back foreign_keys=1.
    let configured_path = temp.path().join("configured.sqlite");
    let (connection, version) = open_database(&configured_path).expect("open configured");
    assert_eq!(version, 5);
    assert_eq!(foreign_keys(&connection), 1);
    connection.close().expect("close configured connection");

    // A raw connection with foreign_keys disabled is rejected and not toggled.
    let disabled_path = temp.path().join("disabled.sqlite");
    let mut connection = Connection::open(&disabled_path).expect("open raw connection");
    connection
        .execute_batch("PRAGMA foreign_keys = OFF;")
        .expect("disable foreign keys");
    assert_eq!(foreign_keys(&connection), 0);
    let before = capture_snapshot(&disabled_path);
    let error = migrate(&mut connection, MIGRATIONS)
        .expect_err("foreign-key-disabled connection must be rejected");
    assert!(matches!(
        error,
        StorageError::ConnectionConfig { ref reason } if reason.contains("foreign key")
    ));
    assert_eq!(foreign_keys(&connection), 0);
    assert_eq!(capture_snapshot(&disabled_path), before);
    connection
        .execute_batch("PRAGMA foreign_keys = ON;")
        .expect("enable foreign keys");
    assert_eq!(
        migrate(&mut connection, MIGRATIONS).expect("migrate after enabling foreign keys"),
        5
    );
    connection.close().expect("close enabled connection");

    // An active transaction is rejected.
    let transaction_path = temp.path().join("active-transaction.sqlite");
    let mut connection = raw_connection(&transaction_path);
    let before = capture_snapshot(&transaction_path);
    connection
        .execute_batch("BEGIN;")
        .expect("begin transaction");
    let error =
        migrate(&mut connection, MIGRATIONS).expect_err("active transaction must be rejected");
    assert!(matches!(
        error,
        StorageError::ConnectionConfig { ref reason } if reason.contains("transaction")
    ));
    connection.execute_batch("ROLLBACK;").expect("rollback");
    drop(connection);
    assert_eq!(capture_snapshot(&transaction_path), before);

    // An attached database is rejected.
    let attached_path = temp.path().join("attached.sqlite");
    let mut connection = raw_connection(&attached_path);
    connection
        .execute_batch("ATTACH DATABASE ':memory:' AS other;")
        .expect("attach database");
    let error =
        migrate(&mut connection, MIGRATIONS).expect_err("attached database must be rejected");
    assert!(matches!(
        error,
        StorageError::ConnectionConfig { ref reason } if reason.contains("attached")
    ));
    connection
        .execute_batch("DETACH DATABASE other;")
        .expect("detach database");
    assert_eq!(
        migrate(&mut connection, MIGRATIONS).expect("migrate after detaching"),
        5
    );
    connection.close().expect("close attached connection");

    // A temporary shadow object is rejected.
    let temp_path = temp.path().join("temp-shadow.sqlite");
    let mut connection = raw_connection(&temp_path);
    connection
        .execute_batch("CREATE TEMP TABLE directory_snapshots (x TEXT);")
        .expect("create temporary shadow table");
    let error =
        migrate(&mut connection, MIGRATIONS).expect_err("temporary object must be rejected");
    assert!(matches!(
        error,
        StorageError::ConnectionConfig { ref reason } if reason.contains("temporary")
    ));
    connection
        .execute_batch("DROP TABLE temp.directory_snapshots;")
        .expect("drop temporary table");
    assert_eq!(
        migrate(&mut connection, MIGRATIONS).expect("migrate after dropping temporary table"),
        5
    );
    connection.close().expect("close temporary connection");
}

#[test]
fn failed_migration_rolls_back_all_of_its_statements() {
    let temp = tempfile::tempdir().expect("temp directory");
    let path = temp.path().join("rollback.sqlite");
    let mut connection = raw_connection(&path);

    const MIGRATION_ONE: Migration = Migration {
        version: 1,
        name: "first",
        sql: "CREATE TABLE first_table (id INTEGER);",
        contract: MigrationContract::None,
    };
    const FAILING_SECOND: Migration = Migration {
        version: 2,
        name: "partial_then_invalid",
        sql: "CREATE TABLE partial_table (id INTEGER);
              CREATE TABLE broken_table (id INTEGER,;",
        contract: MigrationContract::None,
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
                contract: MigrationContract::None,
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
    let mut connection = raw_connection(&path);

    const FAILING_FIRST: Migration = Migration {
        version: 1,
        name: "initial_failure",
        sql: "CREATE TABLE directory_snapshots (node_id TEXT PRIMARY KEY NOT NULL);
              CREATE TABLE directory_snapshots (node_id TEXT);",
        contract: MigrationContract::None,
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
fn failed_contract_validation_rolls_back_created_table() {
    let temp = tempfile::tempdir().expect("temp directory");
    let path = temp.path().join("rollback-created.sqlite");
    create_database(
        &path,
        "CREATE TABLE owners (id TEXT PRIMARY KEY NOT NULL);
         INSERT INTO owners (id) VALUES ('owner-1');",
        0,
    );
    let before = capture_snapshot(&path);
    assert!(!table_exists_any(&before, "directory_snapshots"));

    for _ in 0..2 {
        let error = DirectoryStore::open(&path).expect_err("extra table must be rejected");
        assert_incompatible(error);
        // The v1 DDL created directory_snapshots inside the transaction before
        // the contract failed; rollback must remove it and keep original data.
        assert_eq!(capture_snapshot(&path), before);
    }
}

fn table_exists_any(snapshot: &Snapshot, name: &str) -> bool {
    snapshot
        .catalog
        .iter()
        .any(|(object_type, object_name, _, _)| object_type == "table" && object_name == name)
}

fn table_exists(connection: &Connection, name: &str) -> bool {
    connection
        .query_row(
            "SELECT COUNT(*) FROM main.sqlite_schema WHERE type = 'table' AND name = ?1",
            [name],
            |row| row.get::<_, i64>(0),
        )
        .expect("query sqlite_schema")
        == 1
}

#[test]
fn newer_schema_version_is_rejected_without_changes() {
    let temp = tempfile::tempdir().expect("temp directory");
    let path = temp.path().join("newer.sqlite");
    create_database(&path, "", 6);
    let before = capture_snapshot(&path);

    let error = DirectoryStore::open(&path).expect_err("newer schema must be rejected");
    assert!(matches!(
        error,
        StoreError::Storage(StorageError::UnsupportedSchemaVersion {
            found: 6,
            supported: 5
        })
    ));
    assert_eq!(capture_snapshot(&path), before);

    let connection = Connection::open(&path).expect("reopen database");
    assert_eq!(schema_version(&connection).expect("read version"), 6);
    assert!(!table_exists(&connection, "directory_snapshots"));
}

#[test]
fn invalid_migration_sequences_are_rejected() {
    let temp = tempfile::tempdir().expect("temp directory");
    let path = temp.path().join("sequence.sqlite");
    let mut connection = raw_connection(&path);

    const GAP: Migration = Migration {
        version: 2,
        name: "gap",
        sql: "CREATE TABLE gap_table (id INTEGER);",
        contract: MigrationContract::None,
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
        contract: MigrationContract::None,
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

    let mut store = DirectoryStore::open(&path).expect("open store");
    store.replace_snapshot(&original).expect("store original");

    install_abort_trigger(&path);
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

    remove_abort_trigger(&path);
    store
        .replace_snapshot(&replacement)
        .expect("retry succeeds after removing trigger on the same store");
    assert_eq!(
        store
            .load_snapshot(&original.node_id)
            .expect("read replaced snapshot"),
        Some(replacement)
    );
    store.close().expect("close store");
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

#[test]
fn v3_database_migrates_to_v5_and_keeps_existing_enrollment_rows() {
    let temp = tempfile::tempdir().expect("temp directory");
    let path = temp.path().join("v3.sqlite");
    {
        let mut connection = raw_connection(&path);
        let applied = migrate(&mut connection, &MIGRATIONS[..3]).expect("apply v3 migrations");
        assert_eq!(applied, 3);
        connection
            .execute_batch(
                "INSERT INTO peers (node_id, key, name, addresses) VALUES ('peer-1', 'key-1', 'Peer', '10.0.0.1:5022');
                 INSERT INTO relations (peer, direction, state, epoch, grant_id, operation_id) VALUES ('peer-1', 'outbound', 'active', 1, 'grant-1', 'op-1');
                 INSERT INTO enrollment_operations (id, applicant, applicant_key, state, mode, grants, result, created_at, updated_at) VALUES ('op-1', 'local', 'local-key', 'committed', 'mutual', '[]', 'issuer=peer-1', 1, 1);",
            )
            .expect("seed v3 rows");
        let upgraded = migrate(&mut connection, MIGRATIONS).expect("upgrade to v5");
        assert_eq!(upgraded, 5);
        assert_eq!(schema_version(&connection).expect("version"), 5);
        assert!(table_exists(&connection, "peer_dial_addresses"));
        let peer_addresses: String = connection
            .query_row(
                "SELECT addresses FROM peers WHERE node_id = 'peer-1'",
                [],
                |row| row.get(0),
            )
            .expect("peer row preserved");
        assert_eq!(peer_addresses, "10.0.0.1:5022");
        let relation_state: String = connection
            .query_row(
                "SELECT state FROM relations WHERE peer = 'peer-1' AND direction = 'outbound'",
                [],
                |row| row.get(0),
            )
            .expect("relation preserved");
        assert_eq!(relation_state, "active");
        let operation_result: String = connection
            .query_row(
                "SELECT result FROM enrollment_operations WHERE id = 'op-1'",
                [],
                |row| row.get(0),
            )
            .expect("operation preserved");
        assert_eq!(operation_result, "issuer=peer-1");
        // The upgraded database passes the v4 contract on reopen.
        connection.close().expect("close upgraded");
    }
    let reopened = open_database(&path).expect("reopen upgraded database");
    assert_eq!(reopened.1, 5);
}

#[test]
fn v4_contract_rejects_a_missing_or_malformed_peer_address_table() {
    let temp = tempfile::tempdir().expect("temp directory");
    let path = temp.path().join("broken-v4.sqlite");
    {
        let mut connection = raw_connection(&path);
        migrate(&mut connection, &MIGRATIONS[..3]).expect("apply v3");
        connection
            .execute_batch(
                "CREATE TABLE peer_dial_addresses (peer TEXT PRIMARY KEY NOT NULL, addresses TEXT NOT NULL);
                 PRAGMA user_version = 4;",
            )
            .expect("broken v4 schema");
    }
    let before = capture_snapshot(&path);
    let error = open_database(&path).expect_err("malformed v4 table must be rejected");
    assert!(matches!(error, StorageError::IncompatibleSchema { .. }));
    assert_eq!(capture_snapshot(&path), before);
}
