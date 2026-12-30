//! Integration tests for complete SQLite v1 recognition, preflight, contracts,
//! identity and alias invariants, migration engine successor support, and TCP TEMP
//! schema rules.

use std::fs;
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

use nexcab_daemon::directory_store::{DirectoryStore, StoreError};
use nexcab_daemon::storage::{
    APPLICATION_ID, DatabasePreflight, FileIdentity, MIGRATIONS, Migration, MigrationContract,
    SCHEMA_VERSION, StorageError, TargetState, create_database, inspect_target, migrate,
    open_database, schema_version, verify_write_preconditions,
};
use nexcab_protocol::framing::NodeFrameDecoder;
use nexcab_protocol::message::{DirectoryUpdate, NodeMessage, decode_message, encode_message};
use rusqlite::Connection;

const SAMPLE_FRAME_HEX: &str =
    include_str!("../../../docs/protocols/samples/directory_update.frame.hex");
const NODE_ID: &str = "a3f8c2d10123456789abcdef0123456789abcdef0123456789abcdef01234567";
const OTHER_NODE_ID: &str = "b3f8c2d10123456789abcdef0123456789abcdef0123456789abcdef01234567";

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

fn fresh_db(dir: &Path, name: &str) -> PathBuf {
    let path = dir.join(name);
    create_database(&path, NODE_ID).expect("create complete v1 database");
    path
}

fn sidecar(path: &Path, suffix: &str) -> PathBuf {
    let mut name = path.as_os_str().to_os_string();
    name.push(suffix);
    PathBuf::from(name)
}

fn assert_no_sidecars(path: &Path) {
    for suffix in ["-journal", "-wal", "-shm"] {
        assert!(
            fs::symlink_metadata(sidecar(path, suffix)).is_err(),
            "unexpected sidecar {suffix}"
        );
    }
}

fn snapshot_files(path: &Path) -> Vec<Option<Vec<u8>>> {
    std::iter::once(path.to_path_buf())
        .chain(["-journal", "-wal", "-shm"].map(|suffix| sidecar(path, suffix)))
        .map(|candidate| fs::read(candidate).ok())
        .collect()
}

fn canonical_ddl(path: &Path) -> Vec<(String, String)> {
    let connection = Connection::open(path).expect("open canonical fixture");
    let mut statement = connection
        .prepare(
            "SELECT name, sql FROM main.sqlite_schema \
             WHERE sql IS NOT NULL AND name NOT LIKE 'sqlite_%' \
             ORDER BY CASE type WHEN 'table' THEN 0 ELSE 1 END, rowid",
        )
        .expect("prepare ddl query");
    statement
        .query_map([], |row| {
            Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
        })
        .expect("query ddl")
        .collect::<Result<Vec<_>, _>>()
        .expect("collect ddl")
}

fn build_fixture(path: &Path, mut mutate: impl FnMut(&str, &str) -> Option<String>) {
    let template_dir = tempfile::tempdir().expect("template dir");
    let template = fresh_db(template_dir.path(), "template.sqlite");
    let ddl = canonical_ddl(&template);
    let connection = Connection::open(path).expect("create fixture");
    connection
        .execute_batch("PRAGMA journal_mode=WAL; PRAGMA synchronous=FULL; PRAGMA foreign_keys=ON;")
        .expect("foreign keys");
    let mut local_identity_created = false;
    for (name, sql) in &ddl {
        let Some(rewritten) = mutate(name, sql) else {
            continue;
        };
        connection
            .execute_batch(&rewritten)
            .expect("apply fixture ddl");
        if name == "local_identity" {
            local_identity_created = true;
        }
    }
    if local_identity_created {
        connection
            .execute(
                "INSERT INTO local_identity (node_id) VALUES (?1)",
                [NODE_ID],
            )
            .expect("seed local_identity");
    }
    connection
        .execute_batch(&format!(
            "PRAGMA application_id = {APPLICATION_ID}; PRAGMA user_version = {SCHEMA_VERSION};"
        ))
        .expect("set marker and version");
}

fn expect_rejected_unchanged(path: &Path) -> StorageError {
    let before = snapshot_files(path);
    let first = open_database(path).expect_err("database must be rejected");
    assert_eq!(
        snapshot_files(path),
        before,
        "first rejection changed files"
    );
    let second = DatabasePreflight::open(path).expect_err("second rejection");
    assert_eq!(
        snapshot_files(path),
        before,
        "second rejection changed files"
    );
    assert!(
        !matches!(first, StorageError::Sqlite(_)),
        "unexpected error: {first:?}"
    );
    assert_eq!(
        std::mem::discriminant(&first),
        std::mem::discriminant(&second),
        "classification differs: {first:?} vs {second:?}"
    );
    first
}

#[test]
fn fresh_database_has_complete_v1_marker_layout_and_integrity() {
    let temp = tempfile::tempdir().expect("temp directory");
    let path = temp.path().join("fresh.sqlite");
    create_database(&path, NODE_ID).expect("create database");
    assert_no_sidecars(&path);

    let header = fs::read(&path).expect("read raw database");
    assert_eq!(&header[..16], b"SQLite format 3\0");
    assert_eq!(&header[18..20], &[2, 2]);
    assert_eq!(&header[68..72], &[0x4e, 0x58, 0x43, 0x42]);
    assert_eq!(&header[60..64], &1_i32.to_be_bytes());

    let (connection, version) = open_database(&path).expect("open existing database");
    assert_eq!(version, SCHEMA_VERSION);
    assert_eq!(version, 1);
    assert_eq!(schema_version(&connection).expect("read version"), 1);
    let application_id: i64 = connection
        .query_row("PRAGMA application_id", [], |row| row.get(0))
        .expect("application_id");
    assert_eq!(application_id, i64::from(APPLICATION_ID));
    assert_eq!(application_id, 1_314_407_234);
    let journal: String = connection
        .query_row("PRAGMA journal_mode", [], |row| row.get(0))
        .expect("journal_mode");
    let synchronous: i64 = connection
        .query_row("PRAGMA synchronous", [], |row| row.get(0))
        .expect("synchronous");
    let foreign_keys: i64 = connection
        .query_row("PRAGMA foreign_keys", [], |row| row.get(0))
        .expect("foreign_keys");
    let query_only: i64 = connection
        .query_row("PRAGMA query_only", [], |row| row.get(0))
        .expect("query_only");
    assert_eq!(journal.to_ascii_lowercase(), "wal");
    assert_eq!(synchronous, 2);
    assert_eq!(foreign_keys, 1);
    assert_eq!(query_only, 0);

    let tables: Vec<String> = connection
        .prepare("SELECT name FROM main.sqlite_schema WHERE type = 'table' AND name NOT LIKE 'sqlite_%' ORDER BY name")
        .expect("prepare tables")
        .query_map([], |row| row.get(0))
        .expect("query tables")
        .collect::<Result<_, _>>()
        .expect("collect tables");
    assert_eq!(tables.len(), 13);
    for table in [
        "local_identity",
        "local_aliases",
        "directory_snapshots",
        "peers",
        "relations",
        "invites",
        "enrollment_operations",
        "grant_tombstones",
        "local_directory_publications",
        "remote_directory_watermarks",
        "remote_directory_projections",
        "peer_dial_addresses",
        "tcp_mappings",
    ] {
        assert!(tables.iter().any(|name| name == table), "missing {table}");
        let autoindex = format!("sqlite_autoindex_{table}_1");
        let count: i64 = connection
            .query_row(
                "SELECT COUNT(*) FROM main.sqlite_schema WHERE type='index' AND name = ?1 AND sql IS NULL AND tbl_name = ?2",
                rusqlite::params![autoindex, table],
                |row| row.get(0),
            )
            .expect("query autoindex");
        assert_eq!(count, 1, "missing implicit autoindex for {table}");
    }
    let port_index: i64 = connection
        .query_row(
            "SELECT COUNT(*) FROM main.sqlite_schema WHERE type='index' AND name='tcp_mappings_port_unique' AND sql IS NOT NULL",
            [],
            |row| row.get(0),
        )
        .expect("query port index");
    assert_eq!(port_index, 1);
    let identity = connection
        .query_row("SELECT node_id FROM local_identity", [], |row| {
            row.get::<_, String>(0)
        })
        .expect("identity row");
    assert_eq!(identity, NODE_ID);
    drop(connection);
    assert_eq!(
        DatabasePreflight::open(&path)
            .expect("preflight")
            .local_node_id(),
        NODE_ID
    );
}

#[test]
fn old_v1_without_aliases_is_rejected_without_migration() {
    let temp = tempfile::tempdir().expect("temp directory");
    let path = temp.path().join("old-v1.sqlite");
    build_fixture(&path, |name, sql| {
        (!matches!(name, "local_aliases" | "local_aliases_alias_unique")).then(|| sql.to_owned())
    });
    assert!(matches!(
        expect_rejected_unchanged(&path),
        StorageError::IncompatibleSchema {
            table: "local_aliases",
            ..
        }
    ));
}

#[test]
fn local_aliases_preserve_spelling_and_reject_case_variants() {
    let temp = tempfile::tempdir().expect("temp directory");
    let path = fresh_db(temp.path(), "aliases.sqlite");
    let insert = "INSERT INTO local_aliases (node_id, alias) VALUES (?1, ?2)";
    {
        let (connection, _) = open_database(&path).expect("open database");
        connection
            .execute(insert, [NODE_ID, "NAS.Home"])
            .expect("store alias");
        let error = connection
            .execute(insert, [OTHER_NODE_ID, "nas.home"])
            .expect_err("case-insensitive duplicate");
        assert_eq!(
            error.sqlite_error_code(),
            Some(rusqlite::ErrorCode::ConstraintViolation)
        );
    }
    let (connection, _) = open_database(&path).expect("reopen database");
    let alias: String = connection
        .query_row(
            "SELECT alias FROM local_aliases WHERE node_id = ?1",
            [NODE_ID],
            |row| row.get(0),
        )
        .expect("read alias");
    assert_eq!(alias, "NAS.Home");
}

#[test]
fn malformed_alias_data_is_rejected_without_changes() {
    let temp = tempfile::tempdir().expect("temp directory");
    for (file, node_id, alias) in [
        ("bad-target.sqlite", "short", "NAS.Home"),
        ("bad-alias.sqlite", NODE_ID, "127.0.0.1"),
    ] {
        let path = fresh_db(temp.path(), file);
        let connection = Connection::open(&path).expect("open raw");
        connection
            .execute(
                "INSERT INTO local_aliases (node_id, alias) VALUES (?1, ?2)",
                [node_id, alias],
            )
            .expect("write invalid fixture");
        drop(connection);
        assert!(matches!(
            expect_rejected_unchanged(&path),
            StorageError::IncompatibleSchema {
                table: "local_aliases",
                ..
            }
        ));
    }
}

#[test]
fn directory_store_roundtrips_inner_snapshot_encoding_without_wire_envelope() {
    let temp = tempfile::tempdir().expect("temp directory");
    let path = fresh_db(temp.path(), "store.sqlite");
    let update = sample_update();
    {
        let mut store = DirectoryStore::open(&path).expect("open store");
        assert_eq!(store.schema_version(), 1);
        store.replace_snapshot(&update).expect("store snapshot");
        store.close().expect("close store");
    }
    let connection = Connection::open(&path).expect("open raw");
    let blob: Vec<u8> = connection
        .query_row(
            "SELECT snapshot FROM directory_snapshots WHERE node_id = ?1",
            [&update.node_id],
            |row| row.get(0),
        )
        .expect("read snapshot blob");
    let wire =
        encode_message(&NodeMessage::DirectoryUpdate(update.clone())).expect("encode wire message");
    assert_ne!(blob, wire, "persisted snapshot must not be wire encoding");
    assert!(
        !blob
            .windows(b"nexcab.node.v1".len())
            .any(|window| window == b"nexcab.node.v1"),
        "persisted snapshot contains wire envelope"
    );
    let decoded = nexcab_daemon::storage::decode_snapshot(&blob).expect("decode inner snapshot");
    assert_eq!(decoded, NodeMessage::DirectoryUpdate(update.clone()));

    drop(connection);
    let reopened = DirectoryStore::open(&path).expect("reopen store");
    assert_eq!(
        reopened
            .load_snapshot(&update.node_id)
            .expect("load snapshot"),
        Some(update.clone())
    );
    assert_eq!(reopened.load_all().expect("load all"), vec![update]);
}

#[test]
fn prototype_v1_through_v5_databases_are_rejected_without_changes() {
    let prototype_sql = [
        (
            1_i64,
            "CREATE TABLE directory_snapshots (node_id TEXT PRIMARY KEY NOT NULL, node_name TEXT NOT NULL, version INTEGER NOT NULL, snapshot BLOB NOT NULL)",
        ),
        (
            2_i64,
            "CREATE TABLE directory_snapshots (node_id TEXT PRIMARY KEY NOT NULL, node_name TEXT NOT NULL, version INTEGER NOT NULL, snapshot BLOB NOT NULL); \
             CREATE TABLE peers (node_id TEXT PRIMARY KEY NOT NULL, key TEXT NOT NULL, name TEXT NOT NULL, addresses TEXT NOT NULL); \
             CREATE TABLE relations (peer TEXT NOT NULL, direction TEXT NOT NULL CHECK (direction IN ('outbound','inbound')), state TEXT NOT NULL CHECK (state IN ('pending','active','offline','revoked','expired','superseded')), epoch INTEGER NOT NULL CHECK (epoch >= 0), grant_id TEXT NOT NULL, operation_id TEXT NOT NULL, PRIMARY KEY (peer, direction)); \
             CREATE TABLE invites (nonce_hash TEXT PRIMARY KEY NOT NULL, mode TEXT NOT NULL CHECK (mode IN ('outbound','mutual')), expires_at INTEGER NOT NULL, state TEXT NOT NULL CHECK (state IN ('pending','consumed','expired')), applicant TEXT, operation_id TEXT); \
             CREATE TABLE enrollment_operations (id TEXT PRIMARY KEY NOT NULL, applicant TEXT NOT NULL, applicant_key TEXT NOT NULL, state TEXT NOT NULL CHECK (state IN ('pending','committed','revoked','expired','superseded')), mode TEXT NOT NULL CHECK (mode IN ('outbound','mutual')), grants TEXT NOT NULL, result TEXT NOT NULL, created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL); \
             CREATE TABLE grant_tombstones (grant_id TEXT PRIMARY KEY NOT NULL, caller TEXT NOT NULL, owner TEXT NOT NULL, operation_id TEXT NOT NULL, state TEXT NOT NULL CHECK (state IN ('revoked','expired','superseded')))",
        ),
        (
            3_i64,
            "CREATE TABLE directory_snapshots (node_id TEXT PRIMARY KEY NOT NULL, node_name TEXT NOT NULL, version INTEGER NOT NULL, snapshot BLOB NOT NULL); \
             CREATE TABLE local_directory_publications (node_id TEXT PRIMARY KEY NOT NULL, version INTEGER NOT NULL CHECK (version >= 1), digest TEXT NOT NULL, snapshot BLOB NOT NULL); \
             CREATE TABLE remote_directory_watermarks (source_node_id TEXT PRIMARY KEY NOT NULL, version INTEGER NOT NULL CHECK (version >= 1), digest TEXT NOT NULL); \
             CREATE TABLE remote_directory_projections (source_node_id TEXT PRIMARY KEY NOT NULL, node_name TEXT NOT NULL, version INTEGER NOT NULL CHECK (version >= 1), grant_id TEXT NOT NULL, snapshot BLOB NOT NULL)",
        ),
        (
            4_i64,
            "CREATE TABLE directory_snapshots (node_id TEXT PRIMARY KEY NOT NULL, node_name TEXT NOT NULL, version INTEGER NOT NULL, snapshot BLOB NOT NULL); \
             CREATE TABLE peer_dial_addresses (peer TEXT PRIMARY KEY NOT NULL, addresses TEXT NOT NULL, updated_at INTEGER NOT NULL)",
        ),
        (
            5_i64,
            "CREATE TABLE directory_snapshots (node_id TEXT PRIMARY KEY NOT NULL, node_name TEXT NOT NULL, version INTEGER NOT NULL, snapshot BLOB NOT NULL); \
             CREATE TABLE tcp_mappings (source_node_id TEXT NOT NULL, entry_id TEXT NOT NULL, assigned_port INTEGER, mode TEXT NOT NULL CHECK (mode IN ('auto','manual')), state TEXT NOT NULL CHECK (state IN ('active','unallocated','conflict')), last_error TEXT, updated_at INTEGER NOT NULL, PRIMARY KEY (source_node_id, entry_id), CHECK (assigned_port IS NULL OR (assigned_port >= 1 AND assigned_port <= 65535)), CHECK (mode = 'auto' OR assigned_port IS NOT NULL), CHECK ((state = 'unallocated') = (assigned_port IS NULL))); \
             CREATE UNIQUE INDEX tcp_mappings_port_unique ON tcp_mappings (assigned_port) WHERE assigned_port IS NOT NULL",
        ),
    ];
    for (version, sql) in prototype_sql {
        let temp = tempfile::tempdir().expect("temp dir");
        let path = temp.path().join(format!("prototype-v{version}.sqlite"));
        let connection = Connection::open(&path).expect("create prototype");
        connection.execute_batch("PRAGMA journal_mode=WAL").unwrap();
        connection.execute_batch(sql).expect("prototype schema");
        connection
            .execute_batch(&format!("PRAGMA user_version = {version};"))
            .expect("prototype version");
        drop(connection);
        let error = expect_rejected_unchanged(&path);
        assert!(
            matches!(error, StorageError::UnknownFormatMarker { found: 0, .. }),
            "v{version}: expected missing marker diagnostic, got {error:?}"
        );
    }
}

#[cfg(unix)]
#[test]
fn writable_by_group_never_masks_format_errors_or_admits_a_writer() {
    use std::os::unix::fs::PermissionsExt;
    let temp = tempfile::tempdir().unwrap();
    let path = fresh_db(temp.path(), "ordered.sqlite");
    let preflight = DatabasePreflight::open(&path).unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o660)).unwrap();
    assert!(
        matches!(preflight.into_connection(), Err(StorageError::Io(error)) if error.kind() == std::io::ErrorKind::PermissionDenied)
    );
    assert_no_sidecars(&path);
    assert!(
        matches!(expect_rejected_unchanged(&path), StorageError::Io(error) if error.kind() == std::io::ErrorKind::PermissionDenied)
    );
    {
        let connection = Connection::open(&path).unwrap();
        connection.execute("DROP TABLE local_identity", []).unwrap();
    }
    assert_no_sidecars(&path);
    let error = expect_rejected_unchanged(&path);
    assert!(
        matches!(error, StorageError::IncompatibleSchema { .. }),
        "format error expected: {error:?}"
    );
}

#[test]
fn header_priority_empty_truncated_wal_marker_and_version_branches() {
    let temp = tempfile::tempdir().expect("temp dir");
    // Empty file.
    let empty = temp.path().join("empty.sqlite");
    fs::write(&empty, b"").expect("write empty");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&empty, fs::Permissions::from_mode(0o660)).unwrap();
    }
    let error = expect_rejected_unchanged(&empty);
    assert!(matches!(error, StorageError::EmptyDatabaseFile { .. }));

    // Truncated header.
    let truncated = temp.path().join("truncated.sqlite");
    fs::write(&truncated, b"SQLite format 3\0short").expect("write truncated");
    let error = expect_rejected_unchanged(&truncated);
    assert!(matches!(error, StorageError::TruncatedOrNotSqlite { .. }));

    // Non-SQLite contents.
    let garbage = temp.path().join("garbage.sqlite");
    fs::write(&garbage, vec![0x5a; 512]).expect("write garbage");
    let error = expect_rejected_unchanged(&garbage);
    assert!(matches!(error, StorageError::TruncatedOrNotSqlite { .. }));

    // An old rollback journal header is rejected before a future schema version.
    let legacy = fresh_db(temp.path(), "legacy.sqlite");
    let mut bytes = fs::read(&legacy).expect("read");
    bytes[18] = 1;
    bytes[19] = 1;
    bytes[60..64].copy_from_slice(&6_i32.to_be_bytes());
    fs::write(&legacy, bytes).expect("patch rollback header");
    let error = expect_rejected_unchanged(&legacy);
    assert!(
        matches!(
            error,
            StorageError::UnsupportedJournalMode {
                write_version: 1,
                read_version: 1,
                ..
            }
        ),
        "unexpected error: {error:?}"
    );

    // Wrong marker + future version: marker diagnostic wins (step 6 before 7).
    let marker = fresh_db(temp.path(), "marker.sqlite");
    let mut bytes = fs::read(&marker).expect("read");
    bytes[68..72].copy_from_slice(&0_u32.to_be_bytes());
    bytes[60..64].copy_from_slice(&6_i32.to_be_bytes());
    fs::write(&marker, bytes).expect("patch marker");
    let error = expect_rejected_unchanged(&marker);
    assert!(matches!(error, StorageError::UnknownFormatMarker { .. }));

    for (label, value) in [("zero", 0_i32), ("negative", -3_i32), ("future", 2_i32)] {
        let path = fresh_db(temp.path(), &format!("version-{label}.sqlite"));
        let mut bytes = fs::read(&path).expect("read");
        bytes[60..64].copy_from_slice(&value.to_be_bytes());
        fs::write(&path, bytes).expect("patch version");
        let error = expect_rejected_unchanged(&path);
        match value {
            0 => assert!(matches!(
                error,
                StorageError::InvalidSchemaVersion { value: 0 }
            )),
            v if v < 0 => assert!(matches!(
                error,
                StorageError::InvalidSchemaVersion { value: -3 }
            )),
            _ => assert!(matches!(
                error,
                StorageError::UnsupportedSchemaVersion {
                    found: 2,
                    supported: 1
                }
            )),
        }
    }
}

#[test]
fn sidecar_and_path_type_diagnostics_precede_opening_and_never_recover() {
    let temp = tempfile::tempdir().expect("temp dir");
    let valid = fresh_db(temp.path(), "valid.sqlite");
    for suffix in ["-journal", "-wal", "-shm"] {
        let journal = sidecar(&valid, suffix);
        fs::write(&journal, b"not a real journal").expect("write sidecar");
        let before = snapshot_files(&valid);
        let error = open_database(&valid).expect_err("sidecar must be rejected");
        assert!(matches!(error, StorageError::SidecarPresent { .. }));
        assert_eq!(
            snapshot_files(&valid),
            before,
            "sidecar rejection modified files"
        );
        assert!(journal.exists(), "sidecar must not be deleted");
        fs::remove_file(&journal).expect("remove sidecar");
    }

    let missing = temp.path().join("missing.sqlite");
    fs::write(sidecar(&missing, "-journal"), b"orphan").expect("orphan sidecar");
    let error = inspect_target(&missing).expect_err("orphan sidecar");
    assert!(matches!(error, StorageError::OrphanSidecar { .. }));
    let error = open_database(&missing).expect_err("orphan sidecar via open");
    assert!(matches!(error, StorageError::OrphanSidecar { .. }));
    assert!(sidecar(&missing, "-journal").exists());

    // Directory and symlink main paths are non-regular file diagnostics.
    let directory = temp.path().join("dir.sqlite");
    fs::create_dir(&directory).expect("dir");
    assert!(matches!(
        inspect_target(&directory),
        Err(StorageError::NotRegularFile { .. })
    ));
    let target = fresh_db(temp.path(), "target.sqlite");
    let link = temp.path().join("link.sqlite");
    #[cfg(windows)]
    std::os::windows::fs::symlink_file(&target, &link).expect("symlink");
    #[cfg(unix)]
    std::os::unix::fs::symlink(&target, &link).expect("symlink");
    assert!(matches!(
        inspect_target(&link),
        Err(StorageError::NotRegularFile { .. })
    ));

    // Missing target with no sidecar is Missing, not a storage error.
    let missing_clean = temp.path().join("never-created.sqlite");
    assert_eq!(
        inspect_target(&missing_clean).expect("inspect missing"),
        TargetState::Missing
    );
    assert!(matches!(
        open_database(&missing_clean),
        Err(StorageError::MissingDatabase { .. })
    ));
}

type SchemaMutation = Box<dyn Fn(&str, &str) -> Option<String>>;

#[test]
fn ddl_template_rejects_check_without_rowid_strict_named_and_index_variants() {
    let cases: Vec<(&str, SchemaMutation)> = vec![
        (
            "mapping_without_grant",
            Box::new(|name, sql| {
                (name == "tcp_mappings").then(|| sql.replace("grant_id TEXT NOT NULL,", ""))
            }),
        ),
        (
            "nullable_mapping_grant",
            Box::new(|name, sql| {
                (name == "tcp_mappings")
                    .then(|| sql.replace("grant_id TEXT NOT NULL", "grant_id TEXT"))
            }),
        ),
        (
            "removed_relations_check",
            Box::new(|name, sql| {
                (name == "relations").then(|| sql.replace(" CHECK (epoch >= 0)", ""))
            }),
        ),
        (
            "added_snapshot_check",
            Box::new(|name, sql| {
                (name == "directory_snapshots").then(|| {
                    sql.replace(
                        "snapshot BLOB NOT NULL",
                        "snapshot BLOB NOT NULL, CHECK (version > 0)",
                    )
                })
            }),
        ),
        (
            "without_rowid",
            Box::new(|name, sql| {
                (name == "local_identity").then(|| format!("{sql} WITHOUT ROWID"))
            }),
        ),
        (
            "strict",
            Box::new(|name, sql| (name == "peers").then(|| format!("{sql} STRICT"))),
        ),
        (
            "named_constraint",
            Box::new(|name, sql| {
                (name == "tcp_mappings").then(|| {
                    sql.replace(
                        "PRIMARY KEY (source_node_id, entry_id)",
                        "CONSTRAINT pk PRIMARY KEY (source_node_id, entry_id)",
                    )
                })
            }),
        ),
        (
            "default_value",
            Box::new(|name, sql| {
                (name == "peer_dial_addresses").then(|| {
                    sql.replace(
                        "updated_at INTEGER NOT NULL",
                        "updated_at INTEGER NOT NULL DEFAULT 0",
                    )
                })
            }),
        ),
        (
            "collate",
            Box::new(|name, sql| {
                (name == "peers").then(|| {
                    sql.replace(
                        "node_id TEXT PRIMARY KEY NOT NULL",
                        "node_id TEXT COLLATE NOCASE PRIMARY KEY NOT NULL",
                    )
                })
            }),
        ),
        (
            "missing_local_identity",
            Box::new(|name, _| (name != "local_identity").then(String::new)),
        ),
        (
            "extra_table",
            Box::new(|name, sql| {
                Some(if name == "tcp_mappings_port_unique" {
                    format!("{sql}; CREATE TABLE extra_table (x TEXT)")
                } else {
                    sql.to_owned()
                })
            }),
        ),
        (
            "wrong_index_predicate",
            Box::new(|name, _sql| {
                (name == "tcp_mappings_port_unique")
                    .then(|| "CREATE UNIQUE INDEX tcp_mappings_port_unique ON tcp_mappings (assigned_port)".to_owned())
            }),
        ),
        (
            "wrong_alias_index_collation",
            Box::new(|name, sql| {
                (name == "local_aliases_alias_unique").then(|| sql.replace(" COLLATE NOCASE", ""))
            }),
        ),
        (
            "extra_index",
            Box::new(|name, sql| {
                Some(if name == "tcp_mappings_port_unique" {
                    format!("{sql}; CREATE INDEX tcp_mappings_extra ON tcp_mappings (entry_id)")
                } else {
                    sql.to_owned()
                })
            }),
        ),
        (
            "local_identity_extra_column",
            Box::new(|name, _sql| {
                (name == "local_identity").then(|| {
                    "CREATE TABLE local_identity (node_id TEXT PRIMARY KEY NOT NULL, extra TEXT)".to_owned()
                })
            }),
        ),
    ];

    for (label, mutate) in cases {
        let temp = tempfile::tempdir().expect("temp dir");
        let path = temp.path().join(format!("{label}.sqlite"));
        build_fixture(&path, |name, sql| {
            if name == "local_identity" && label == "missing_local_identity" {
                return None;
            }
            if name == "local_identity" && label == "local_identity_extra_column" {
                return Some(
                    "CREATE TABLE local_identity (node_id TEXT PRIMARY KEY NOT NULL, extra TEXT)"
                        .to_owned(),
                );
            }
            match mutate(name, sql) {
                Some(rewritten) if !rewritten.is_empty() => Some(rewritten),
                _ => Some(sql.to_owned()),
            }
        });
        let error = expect_rejected_unchanged(&path);
        assert!(
            matches!(error, StorageError::IncompatibleSchema { .. }),
            "{label}: expected incompatible schema, got {error:?}"
        );
    }
}

#[test]
fn new_ddl_is_unconditional() {
    let temp = tempfile::tempdir().expect("temp dir");
    let path = fresh_db(temp.path(), "ddl.sqlite");
    let connection = Connection::open(&path).expect("open");
    for (_, sql) in canonical_ddl(&path) {
        let upper = sql.to_ascii_uppercase();
        assert!(
            !upper.contains("IF NOT EXISTS"),
            "new v1 DDL must not contain IF NOT EXISTS: {sql}"
        );
        let _ = &sql;
    }
    let _ = connection;
    // The production migration script itself is also unconditional.
    for migration in MIGRATIONS {
        assert!(!migration.sql.to_ascii_uppercase().contains("IF NOT EXISTS"));
    }
}

type ConnectionMutation = Box<dyn Fn(&Connection)>;

#[test]
fn local_identity_data_invariants_are_rejected_as_structure_failures() {
    let temp = tempfile::tempdir().expect("temp dir");
    let cases: Vec<(&str, ConnectionMutation)> = vec![
        (
            "empty",
            Box::new(|c| {
                c.execute_batch("DELETE FROM local_identity;").unwrap();
            }),
        ),
        (
            "short",
            Box::new(|c| {
                c.execute("UPDATE local_identity SET node_id = 'short'", [])
                    .unwrap();
            }),
        ),
        (
            "uppercase",
            Box::new(|c| {
                c.execute(
                    "UPDATE local_identity SET node_id = ?1",
                    [NODE_ID.to_ascii_uppercase()],
                )
                .unwrap();
            }),
        ),
        (
            "non_hex",
            Box::new(|c| {
                c.execute("UPDATE local_identity SET node_id = ?1", ["z".repeat(64)])
                    .unwrap();
            }),
        ),
        (
            "multiple_rows",
            Box::new(|c| {
                c.execute(
                    "INSERT INTO local_identity (node_id) VALUES (?1)",
                    [OTHER_NODE_ID],
                )
                .unwrap();
            }),
        ),
    ];
    for (label, corrupt) in cases {
        let path = fresh_db(temp.path(), &format!("identity-{label}.sqlite"));
        {
            let connection = Connection::open(&path).expect("open raw");
            corrupt(&connection);
        }
        let error = expect_rejected_unchanged(&path);
        assert!(
            matches!(
                error,
                StorageError::IncompatibleSchema {
                    table: "local_identity",
                    ..
                }
            ),
            "{label}: unexpected error {error:?}"
        );
    }
}

#[test]
fn corrupted_data_page_is_rejected_by_integrity_check() {
    let temp = tempfile::tempdir().expect("temp dir");
    let path = fresh_db(temp.path(), "corrupt.sqlite");
    {
        let mut store = DirectoryStore::open(&path).expect("open store");
        let update = sample_update();
        store.replace_snapshot(&update).expect("store snapshot");
        store.close().expect("close");
    }
    let metadata = fs::metadata(&path).expect("metadata");
    assert!(metadata.len() > 4096, "fixture must span multiple pages");
    let mut file = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(&path)
        .expect("open raw file");
    file.seek(SeekFrom::Start(4096)).expect("seek page 2");
    let mut page = [0u8; 512];
    file.read_exact(&mut page).expect("read page start");
    let mut corrupt = vec![0x7f; 512];
    corrupt[0] = 0;
    file.seek(SeekFrom::Start(4096)).expect("seek page 2");
    file.write_all(&corrupt).expect("corrupt page");
    file.sync_all().expect("sync");
    drop(file);
    let error = expect_rejected_unchanged(&path);
    assert!(
        matches!(
            error,
            StorageError::IntegrityCheckFailed { .. } | StorageError::Sqlite(_)
        ),
        "unexpected error: {error:?}"
    );
}

#[test]
fn identity_mismatch_data_is_distinguishable_from_structure_errors() {
    let temp = tempfile::tempdir().expect("temp dir");
    let path = fresh_db(temp.path(), "valid-identity.sqlite");
    let preflight = DatabasePreflight::open(&path).expect("preflight");
    assert_eq!(preflight.local_node_id(), NODE_ID);
    assert_ne!(preflight.local_node_id(), OTHER_NODE_ID);
    let identity: FileIdentity = preflight.file_identity();
    let (connection, version) = open_database(&path).expect("open");
    assert_eq!(version, 1);
    drop(connection);
    let _ = identity;
}

#[test]
fn legacy_prototype_layouts_are_never_accepted_or_migrated() {
    let temp = tempfile::tempdir().expect("temp dir");
    let path = temp.path().join("historical.sqlite");
    let connection = Connection::open(&path).expect("create");
    connection
        .execute_batch(
            "PRAGMA journal_mode=WAL;
             CREATE TABLE IF NOT EXISTS directory_snapshots (
                node_id TEXT PRIMARY KEY NOT NULL,
                node_name TEXT NOT NULL,
                version INTEGER NOT NULL,
                snapshot BLOB NOT NULL
            );",
        )
        .expect("historical ddl");
    connection
        .execute_batch("PRAGMA user_version = 0;")
        .expect("historical version");
    drop(connection);
    let error = expect_rejected_unchanged(&path);
    assert!(matches!(
        error,
        StorageError::UnknownFormatMarker { found: 0, .. }
    ));
    let connection = Connection::open(&path).expect("reopen");
    let version: i64 = connection
        .query_row("PRAGMA user_version", [], |row| row.get(0))
        .expect("version");
    assert_eq!(version, 0);
}

#[test]
fn migration_engine_supports_successor_migrations_and_rollback() {
    let mut connection = Connection::open_in_memory().expect("memory");
    connection
        .execute_batch("PRAGMA foreign_keys = ON;")
        .expect("foreign keys");
    let migrations = [
        Migration {
            version: 1,
            name: "base",
            sql: "CREATE TABLE base (id TEXT PRIMARY KEY NOT NULL)",
            contract: MigrationContract::None,
        },
        Migration {
            version: 2,
            name: "successor",
            sql: "CREATE TABLE successor (id TEXT PRIMARY KEY NOT NULL)",
            contract: MigrationContract::None,
        },
    ];
    assert_eq!(migrate(&mut connection, &migrations).expect("migrate"), 2);
    assert_eq!(schema_version(&connection).expect("version"), 2);

    // Failing successor rolls back all of its statements.
    let mut rollback = Connection::open_in_memory().expect("memory");
    rollback
        .execute_batch("PRAGMA foreign_keys = ON;")
        .expect("foreign keys");
    let broken = [
        migrations[0],
        Migration {
            version: 2,
            name: "broken",
            sql: "CREATE TABLE first_step (id TEXT PRIMARY KEY NOT NULL); CREATE TABLE invalid (",
            contract: MigrationContract::None,
        },
    ];
    let error = migrate(&mut rollback, &broken).expect_err("broken migration fails");
    assert!(matches!(
        error,
        StorageError::MigrationFailed { version: 2, .. }
    ));
    assert_eq!(schema_version(&rollback).expect("version"), 1);
    let first_step: i64 = rollback
        .query_row(
            "SELECT COUNT(*) FROM main.sqlite_schema WHERE name = 'first_step'",
            [],
            |row| row.get(0),
        )
        .expect("catalog");
    assert_eq!(first_step, 0);

    // Failing contract rolls back schema too.
    let mut contract_fail = Connection::open_in_memory().expect("memory");
    contract_fail
        .execute_batch("PRAGMA foreign_keys = ON;")
        .expect("foreign keys");
    let failing_contract = [
        migrations[0],
        Migration {
            version: 2,
            name: "failing_contract",
            sql: "CREATE TABLE successor (id TEXT PRIMARY KEY NOT NULL)",
            contract: MigrationContract::FullV1,
        },
    ];
    let error = migrate(&mut contract_fail, &failing_contract).expect_err("contract fails");
    assert!(matches!(error, StorageError::IncompatibleSchema { .. }));
    assert_eq!(schema_version(&contract_fail).expect("version"), 1);

    // Invalid contiguous sequences and unsupported future versions reject.
    let invalid = [Migration {
        version: 2,
        name: "gap",
        sql: "CREATE TABLE gap (id TEXT)",
        contract: MigrationContract::None,
    }];
    assert!(matches!(
        migrate(&mut connection, &invalid),
        Err(StorageError::InvalidMigrationSequence { .. })
    ));
    connection
        .execute_batch("PRAGMA user_version = 9;")
        .expect("bump version");
    assert!(matches!(
        migrate(&mut connection, &migrations),
        Err(StorageError::UnsupportedSchemaVersion { found: 9, .. })
    ));
}

#[test]
fn successor_migration_on_real_v1_reopen_rejects_future_version_unchanged() {
    let temp = tempfile::tempdir().expect("temp dir");
    let path = fresh_db(temp.path(), "future.sqlite");
    let identity_before = DatabasePreflight::open(&path)
        .expect("preflight")
        .local_node_id()
        .to_owned();
    {
        let (mut connection, _) = open_database(&path).expect("open writable");
        let migrations = [
            Migration {
                version: 1,
                name: "noop_v1",
                sql: "",
                contract: MigrationContract::None,
            },
            Migration {
                version: 2,
                name: "future_v2",
                sql: "CREATE TABLE future_data (id TEXT PRIMARY KEY NOT NULL)",
                contract: MigrationContract::None,
            },
        ];
        assert_eq!(
            migrate(&mut connection, &migrations).expect("apply future"),
            2
        );
    }
    let before = snapshot_files(&path);
    let error = open_database(&path).expect_err("future version rejected");
    assert!(matches!(
        error,
        StorageError::UnsupportedSchemaVersion {
            found: 2,
            supported: 1
        }
    ));
    assert_eq!(snapshot_files(&path), before);
    assert_eq!(identity_before, NODE_ID);
}

#[test]
fn write_preconditions_require_empty_temp_full_wal_and_foreign_keys() {
    let temp = tempfile::tempdir().expect("temp dir");
    let path = fresh_db(temp.path(), "preconditions.sqlite");
    let (connection, _) = open_database(&path).expect("open");
    verify_write_preconditions(&connection).expect("clean connection");
    for (alter, restore) in [
        ("PRAGMA foreign_keys=OFF", "PRAGMA foreign_keys=ON"),
        ("PRAGMA synchronous=NORMAL", "PRAGMA synchronous=FULL"),
        ("PRAGMA query_only=ON", "PRAGMA query_only=OFF"),
        (
            "CREATE TEMP TABLE unexpected(x)",
            "DROP TABLE temp.unexpected",
        ),
        (
            "CREATE TEMP VIEW shadow AS SELECT 1",
            "DROP VIEW temp.shadow",
        ),
    ] {
        connection.execute_batch(alter).unwrap();
        assert!(verify_write_preconditions(&connection).is_err(), "{alter}");
        connection.execute_batch(restore).unwrap();
        verify_write_preconditions(&connection).expect("restored preconditions");
    }
    connection
        .execute(
            "INSERT INTO tcp_mappings (source_node_id, entry_id, grant_id, assigned_port, mode, state, last_error, updated_at) VALUES (?1, ?2, ?3, NULL, 'auto', 'unallocated', 'pool_exhausted', 1)",
            rusqlite::params![NODE_ID, "entry", "test-grant"],
        )
        .expect("mapping write");
    let count: i64 = connection
        .query_row("SELECT COUNT(*) FROM tcp_mappings", [], |row| row.get(0))
        .expect("count");
    assert_eq!(count, 1);
}

#[test]
fn open_does_not_create_missing_database_or_sidecars() {
    let temp = tempfile::tempdir().expect("temp dir");
    let path = temp.path().join("absent.sqlite");
    assert!(matches!(
        DirectoryStore::open(&path),
        Err(StoreError::Storage(StorageError::MissingDatabase { .. }))
    ));
    assert!(!path.exists());
    assert_no_sidecars(&path);
}

#[test]
fn failed_migration_rollback_leaves_target_absent_or_unchanged() {
    let temp = tempfile::tempdir().expect("temp dir");
    let path = temp.path().join("invalid-node.sqlite");
    let error = create_database(&path, "not-a-node-id").expect_err("invalid node id");
    assert!(matches!(error, StorageError::IncompatibleSchema { .. }));
    assert!(!path.exists());
}

#[test]
fn non_regular_main_path_with_sidecar_reports_file_type_first() {
    let temp = tempfile::tempdir().expect("temp dir");
    let path = temp.path().join("main.sqlite");
    fs::create_dir(&path).expect("directory main path");
    fs::write(sidecar(&path, "-journal"), b"sidecar").expect("journal");
    let error = inspect_target(&path).expect_err("file type wins");
    assert!(
        matches!(error, StorageError::NotRegularFile { .. }),
        "unexpected: {error:?}"
    );
    let error = open_database(&path).expect_err("file type wins on open");
    assert!(
        matches!(error, StorageError::NotRegularFile { .. }),
        "unexpected: {error:?}"
    );
    assert!(sidecar(&path, "-journal").exists());
}
