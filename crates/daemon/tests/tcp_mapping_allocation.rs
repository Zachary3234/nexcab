//! Integration tests for the persistent TCP service mappings (schema v5) and
//! automatic port-pool allocation: migration/contract/rollback, old-binary
//! rejection, same-named entry isolation, concurrent uniqueness, pool
//! exhaustion, restart stability, conflict renumbering ban, handle handoff and
//! release on failure, the batch failure paths of `restore_all` and
//! `retry_unallocated`, and the manual management operations
//! (`set_manual_port`, `restore_auto`, `retry_unallocated_keys`).

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::sync::{Arc, Barrier, Mutex};
use std::thread;
use std::time::Duration;

use nexcab_daemon::config::TcpPool;
use nexcab_daemon::storage::{
    MIGRATIONS, Migration, MigrationContract, SCHEMA_VERSION, StorageError, create_database,
    encode_snapshot, migrate, open_database, open_tcp_mapping_database, schema_version,
    verify_tcp_fence_schema,
};
use nexcab_daemon::tcp::mapping::{
    AutoAllocation, ERROR_BIND_FAILED, ERROR_POOL_EXHAUSTED, ERROR_PORT_IN_USE,
    MappingCommandError, MappingCommandOutcome, MappingMode, MappingState, PortBindFailure,
    PortBinder, RowOutcome, TcpMapping, TcpMappingError, allocate_auto, load_all_mappings,
    load_mapping, rebind_mapping, remove_mapping, restore_all, restore_auto, retry_unallocated,
    retry_unallocated_keys, set_manual_port, upsert_mapping,
};
use nexcab_protocol::message::{
    DirectoryEntry, DirectoryUpdate, EndpointType, ServiceStatus, ServiceSummary,
};
use rusqlite::{Connection, params};

const FULL_POOL: TcpPool = TcpPool {
    start: 45_000,
    end: 45_002,
};

/// Shared binder state: tracks occupied ports, injected failures, bind attempt
/// order and how often each port's handle was released by `Drop`.
#[derive(Debug, Default)]
struct BinderState {
    occupied: Mutex<BTreeSet<u16>>,
    failures: Mutex<BTreeMap<u16, PortBindFailure>>,
    attempts: Mutex<Vec<u16>>,
    releases: Mutex<BTreeMap<u16, usize>>,
}

impl BinderState {
    fn attempts(&self) -> Vec<u16> {
        self.attempts.lock().expect("attempts").clone()
    }

    fn clear_attempts(&self) {
        self.attempts.lock().expect("attempts").clear();
    }

    fn release_count(&self, port: u16) -> usize {
        self.releases
            .lock()
            .expect("releases")
            .get(&port)
            .copied()
            .unwrap_or(0)
    }

    fn occupy(&self, port: u16) {
        self.occupied.lock().expect("occupied").insert(port);
    }

    fn release_external(&self, port: u16) {
        self.occupied.lock().expect("occupied").remove(&port);
    }

    fn fail(&self, port: u16, failure: PortBindFailure) {
        self.failures
            .lock()
            .expect("failures")
            .insert(port, failure);
    }
}

struct FakeBinder {
    state: Arc<BinderState>,
}

impl FakeBinder {
    fn new() -> (Self, Arc<BinderState>) {
        let state = Arc::new(BinderState::default());
        (
            Self {
                state: Arc::clone(&state),
            },
            state,
        )
    }

    fn from_state(state: Arc<BinderState>) -> Self {
        Self { state }
    }
}

#[derive(Debug)]
struct FakeHandle {
    port: u16,
    state: Arc<BinderState>,
}

impl Drop for FakeHandle {
    fn drop(&mut self) {
        self.state
            .occupied
            .lock()
            .expect("occupied")
            .remove(&self.port);
        *self
            .state
            .releases
            .lock()
            .expect("releases")
            .entry(self.port)
            .or_insert(0) += 1;
    }
}

impl PortBinder for FakeBinder {
    type Handle = FakeHandle;

    fn bind_loopback(&mut self, port: u16) -> Result<Self::Handle, PortBindFailure> {
        self.state.attempts.lock().expect("attempts").push(port);
        if let Some(failure) = self.state.failures.lock().expect("failures").get(&port) {
            return Err(*failure);
        }
        let mut occupied = self.state.occupied.lock().expect("occupied");
        if !occupied.insert(port) {
            return Err(PortBindFailure::InUse);
        }
        Ok(FakeHandle {
            port,
            state: Arc::clone(&self.state),
        })
    }
}

fn node_id(ch: char) -> String {
    std::iter::repeat_n(ch, 64).collect()
}

fn mapping(
    source_node_id: &str,
    entry_id: &str,
    assigned_port: Option<u16>,
    mode: MappingMode,
    state: MappingState,
    last_error: Option<&str>,
) -> TcpMapping {
    TcpMapping {
        source_node_id: source_node_id.to_owned(),
        entry_id: entry_id.to_owned(),
        assigned_port,
        mode,
        state,
        last_error: last_error.map(str::to_owned),
        updated_at: 1_700_000_000,
    }
}

fn open_mapping(path: &Path) -> Connection {
    let (connection, version) = open_tcp_mapping_database(path).expect("open TCP mapping database");
    assert_eq!(version, SCHEMA_VERSION);
    connection
        .busy_timeout(Duration::from_secs(5))
        .expect("busy timeout");
    connection
}

fn open(path: &Path) -> Connection {
    if !path.exists() {
        create_database(path, &node_id('a')).expect("create complete v1 database");
    }
    open_mapping(path)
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

fn index_exists(connection: &Connection, name: &str) -> bool {
    connection
        .query_row(
            "SELECT COUNT(*) FROM main.sqlite_schema WHERE type = 'index' AND name = ?1",
            [name],
            |row| row.get::<_, i64>(0),
        )
        .expect("query sqlite_schema")
        == 1
}

fn install_abort_trigger(path: &Path, trigger: &str) {
    let connection = Connection::open(path).expect("open for trigger");
    connection.execute_batch(trigger).expect("install trigger");
}

fn drop_trigger(path: &Path, name: &str) {
    let connection = Connection::open(path).expect("open to drop trigger");
    connection
        .execute_batch(&format!("DROP TRIGGER {name};"))
        .expect("drop trigger");
}

fn catalog_names(connection: &Connection) -> Vec<(String, String)> {
    let mut statement = connection
        .prepare("SELECT type, name FROM main.sqlite_schema ORDER BY type, name")
        .expect("prepare catalog");
    statement
        .query_map([], |row| Ok((row.get(0)?, row.get(1)?)))
        .expect("query catalog")
        .collect::<Result<Vec<_>, _>>()
        .expect("collect catalog")
}

#[test]
fn fresh_database_applies_v5_and_table_has_only_mapping_columns() {
    let temp = tempfile::tempdir().expect("temp directory");
    let path = temp.path().join("fresh.sqlite");
    let connection = open(&path);
    assert_eq!(SCHEMA_VERSION, 1);
    assert_eq!(schema_version(&connection).expect("read version"), 1);
    for table in [
        "local_identity",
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
        assert!(table_exists(&connection, table), "missing table {table}");
    }
    assert!(index_exists(&connection, "tcp_mappings_port_unique"));

    // Column set is exactly the mapping schema: no display name, group,
    // health state or upstream address is persisted (M10 table-level).
    let columns: Vec<String> = {
        let mut statement = connection
            .prepare("SELECT name FROM pragma_table_info('tcp_mappings') ORDER BY cid")
            .expect("prepare columns");
        statement
            .query_map([], |row| row.get(0))
            .expect("query columns")
            .collect::<Result<Vec<_>, _>>()
            .expect("collect columns")
    };
    assert_eq!(
        columns,
        vec![
            "source_node_id",
            "entry_id",
            "assigned_port",
            "mode",
            "state",
            "last_error",
            "updated_at"
        ]
    );

    // Reopening an already-versioned database validates the v5 contract
    // without creating or rewriting any object.
    let before = catalog_names(&connection);
    drop(connection);
    let reopened = open(&path);
    assert_eq!(schema_version(&reopened).expect("read version"), 1);
    assert_eq!(catalog_names(&reopened), before);
}

#[test]
fn production_migrations_are_single_step_v1() {
    assert_eq!(MIGRATIONS.len(), 1);
    assert_eq!(MIGRATIONS[0].version, 1);
    assert_eq!(SCHEMA_VERSION, 1);
    assert!(matches!(MIGRATIONS[0].contract, MigrationContract::FullV1));
    let temp = tempfile::tempdir().expect("temp directory");
    let path = temp.path().join("v1.sqlite");
    let connection = open(&path);
    assert_eq!(schema_version(&connection).expect("version"), 1);
    assert!(table_exists(&connection, "tcp_mappings"));
    assert!(index_exists(&connection, "tcp_mappings_port_unique"));
}

#[test]
fn successor_engine_migration_updates_and_future_reopen_is_rejected() {
    let temp = tempfile::tempdir().expect("temp directory");
    let path = temp.path().join("successor.sqlite");
    create_database(&path, &node_id('a')).expect("create");
    let (mut connection, _) = open_database(&path).expect("open database");
    let migrations = [
        Migration {
            version: 1,
            name: "noop_v1",
            sql: "",
            contract: MigrationContract::None,
        },
        Migration {
            version: 2,
            name: "successor_v2",
            sql: "CREATE TABLE future_rows (id TEXT PRIMARY KEY NOT NULL)",
            contract: MigrationContract::None,
        },
    ];
    assert_eq!(
        migrate(&mut connection, &migrations).expect("apply successor"),
        2
    );
    assert!(table_exists(&connection, "future_rows"));
    drop(connection);
    let before = catalog_snapshot(&path);
    let error = open_database(&path).expect_err("future version rejected");
    assert!(
        matches!(
            error,
            StorageError::UnsupportedSchemaVersion {
                found: 2,
                supported: 1
            }
        ),
        "unexpected error: {error:?}"
    );
    assert_eq!(catalog_snapshot(&path), before);
}

#[test]
fn failed_engine_migration_rolls_back_on_real_database() {
    let temp = tempfile::tempdir().expect("temp directory");
    let path = temp.path().join("rollback.sqlite");
    if !path.exists() {
        create_database(&path, &node_id('a')).expect("create");
    }
    let (mut connection, _) = open_database(&path).expect("open database");
    let broken = [
        Migration {
            version: 1,
            name: "noop_v1",
            sql: "",
            contract: MigrationContract::None,
        },
        Migration {
            version: 2,
            name: "broken_v2",
            sql: "CREATE TABLE first_step (id TEXT PRIMARY KEY NOT NULL); CREATE TABLE invalid (",
            contract: MigrationContract::None,
        },
    ];
    let error = migrate(&mut connection, &broken).expect_err("broken migration fails");
    assert!(
        matches!(
            error,
            StorageError::MigrationFailed {
                version: 2,
                name: "broken_v2",
                ..
            }
        ),
        "unexpected error: {error:?}"
    );
    assert_eq!(schema_version(&connection).expect("version"), 1);
    let first_step: i64 = connection
        .query_row(
            "SELECT COUNT(*) FROM main.sqlite_schema WHERE name = 'first_step'",
            [],
            |row| row.get(0),
        )
        .expect("catalog");
    assert_eq!(first_step, 0);
    assert_eq!(catalog_snapshot(&path).0, 1);
}

#[test]
fn v5_contract_rejects_broken_tcp_mappings_without_changes() {
    // Each case starts from a valid v5 database and corrupts exactly one
    // contract element; reopening must reject it twice without changing it.
    let cases: [(&str, &str); 5] = [
        (
            "missing_unique_index",
            "DROP INDEX tcp_mappings_port_unique;",
        ),
        (
            "non_unique_index",
            "DROP INDEX tcp_mappings_port_unique; \
             CREATE INDEX tcp_mappings_port_unique ON tcp_mappings (assigned_port) WHERE assigned_port IS NOT NULL;",
        ),
        (
            "non_partial_unique_index",
            "DROP INDEX tcp_mappings_port_unique; \
             CREATE UNIQUE INDEX tcp_mappings_port_unique ON tcp_mappings (assigned_port);",
        ),
        (
            "unique_index_on_wrong_column",
            "DROP INDEX tcp_mappings_port_unique; \
             CREATE UNIQUE INDEX tcp_mappings_port_unique ON tcp_mappings (entry_id) WHERE entry_id IS NOT NULL;",
        ),
        (
            "extra_index_on_table",
            "CREATE INDEX tcp_mappings_extra ON tcp_mappings (entry_id);",
        ),
    ];
    for (name, corruption) in cases {
        let temp = tempfile::tempdir().expect("temp directory");
        let path = temp.path().join(format!("{name}.sqlite"));
        {
            let connection = open(&path);
            connection
                .execute_batch(corruption)
                .unwrap_or_else(|error| panic!("{name}: corrupting failed: {error}"));
            connection.close().expect("close corrupted");
        }
        let before = catalog_snapshot(&path);
        for attempt in 0..2 {
            let error = open_database(&path)
                .err()
                .unwrap_or_else(|| panic!("{name}: attempt {attempt} must be rejected"));
            assert!(
                matches!(error, StorageError::IncompatibleSchema { .. }),
                "{name}: unexpected error: {error:?}"
            );
        }
        assert_eq!(catalog_snapshot(&path), before, "{name}: database changed");
    }

    // Missing table: user_version claims 5 but tcp_mappings is gone.
    let temp = tempfile::tempdir().expect("temp directory");
    let path = temp.path().join("missing-table.sqlite");
    {
        let connection = open(&path);
        connection
            .execute_batch("DROP TABLE tcp_mappings;")
            .expect("drop table");
        connection.close().expect("close");
    }
    let before = catalog_snapshot(&path);
    let error = open_database(&path).expect_err("missing table rejected");
    assert!(matches!(error, StorageError::IncompatibleSchema { .. }));
    assert_eq!(catalog_snapshot(&path), before);

    // Wrong column definition on the table itself.
    let temp = tempfile::tempdir().expect("temp directory");
    let path = temp.path().join("wrong-column.sqlite");
    {
        let connection = open(&path);
        connection
            .execute_batch(
                "DROP TABLE tcp_mappings;
                 CREATE TABLE tcp_mappings (
                     source_node_id TEXT NOT NULL,
                     entry_id TEXT NOT NULL,
                     assigned_port TEXT,
                     mode TEXT NOT NULL,
                     state TEXT NOT NULL,
                     last_error TEXT,
                     updated_at INTEGER NOT NULL,
                     PRIMARY KEY (source_node_id, entry_id)
                 );
                 CREATE UNIQUE INDEX tcp_mappings_port_unique
                     ON tcp_mappings (assigned_port) WHERE assigned_port IS NOT NULL;",
            )
            .expect("replace with wrong-typed column table");
        connection.close().expect("close");
    }
    let before = catalog_snapshot(&path);
    let error = open_database(&path).expect_err("wrong table rejected");
    assert!(
        matches!(error, StorageError::IncompatibleSchema { .. }),
        "unexpected error: {error:?}"
    );
    assert_eq!(catalog_snapshot(&path), before);
}

/// Captures `user_version` and the full `sqlite_schema` catalog.
fn catalog_snapshot(path: &Path) -> (i64, Vec<(String, String, Option<String>)>) {
    let connection = Connection::open(path).expect("open snapshot");
    let version: i64 = connection
        .query_row("PRAGMA user_version", [], |row| row.get(0))
        .expect("user_version");
    let mut statement = connection
        .prepare("SELECT type, name, sql FROM main.sqlite_schema ORDER BY type, name")
        .expect("prepare catalog");
    let catalog = statement
        .query_map([], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)))
        .expect("query catalog")
        .collect::<Result<Vec<_>, _>>()
        .expect("collect catalog");
    (version, catalog)
}

#[test]
fn future_version_rejects_old_binary_style_without_changes() {
    let temp = tempfile::tempdir().expect("temp directory");
    let path = temp.path().join("future.sqlite");
    {
        let mut connection = open(&path);
        upsert_mapping(
            &mut connection,
            &mapping(
                &node_id('a'),
                "webui-tcp",
                Some(45_000),
                MappingMode::Auto,
                MappingState::Active,
                None,
            ),
        )
        .expect("seed mapping");
        connection.close().expect("close");
    }
    {
        let connection = Connection::open(&path).expect("open raw");
        connection
            .execute_batch("PRAGMA user_version = 2;")
            .expect("bump version");
    }
    let before = catalog_snapshot(&path);
    let rows_before = dump_mappings(&path);
    let error = open_database(&path).expect_err("future version rejected");
    assert!(
        matches!(
            error,
            StorageError::UnsupportedSchemaVersion {
                found: 2,
                supported: 1
            }
        ),
        "unexpected error: {error:?}"
    );
    assert_eq!(catalog_snapshot(&path), before);
    assert_eq!(dump_mappings(&path), rows_before);
}

type RawMappingDump = (
    String,
    String,
    Option<i64>,
    String,
    String,
    Option<String>,
    i64,
);

fn dump_mappings(path: &Path) -> Vec<RawMappingDump> {
    let connection = Connection::open(path).expect("open for dump");
    let mut statement = connection
        .prepare(
            "SELECT source_node_id, entry_id, assigned_port, mode, state, last_error, updated_at \
             FROM tcp_mappings ORDER BY source_node_id, entry_id",
        )
        .expect("prepare dump");
    statement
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
        .expect("query dump")
        .collect::<Result<Vec<_>, _>>()
        .expect("collect dump")
}

#[test]
fn table_constraints_enforce_state_port_consistency_and_partial_uniqueness() {
    let temp = tempfile::tempdir().expect("temp directory");
    let path = temp.path().join("constraints.sqlite");
    let connection = open(&path);
    let insert = |entry: &str, port: Option<i64>, mode: &str, state: &str, error: Option<&str>| {
        connection.execute(
            "INSERT INTO tcp_mappings \
             (source_node_id, entry_id, assigned_port, mode, state, last_error, updated_at) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, 1)",
            params![node_id('a'), entry, port, mode, state, error],
        )
    };

    // state/port consistency: unallocated requires NULL, active/conflict
    // require a port, manual requires a port.
    assert!(
        insert(
            "unallocated-with-port",
            Some(45_000),
            "auto",
            "unallocated",
            None
        )
        .is_err()
    );
    assert!(insert("active-without-port", None, "auto", "active", None).is_err());
    assert!(insert("conflict-without-port", None, "auto", "conflict", None).is_err());
    assert!(insert("manual-without-port", None, "manual", "active", None).is_err());
    // Unknown enum values and out-of-range ports are rejected.
    assert!(insert("unknown-mode", Some(45_000), "bogus", "active", None).is_err());
    assert!(insert("unknown-state", Some(45_000), "auto", "bogus", None).is_err());
    assert!(insert("port-zero", Some(0), "auto", "active", None).is_err());
    assert!(insert("port-too-large", Some(65_536), "auto", "active", None).is_err());

    // Partial unique index: non-NULL ports are unique, multiple NULLs allowed.
    insert("active-a", Some(45_000), "auto", "active", None).expect("valid active row");
    assert!(insert("active-b", Some(45_000), "auto", "active", None).is_err());
    insert(
        "unallocated-a",
        None,
        "auto",
        "unallocated",
        Some(ERROR_POOL_EXHAUSTED),
    )
    .expect("first unallocated row");
    insert(
        "unallocated-b",
        None,
        "auto",
        "unallocated",
        Some(ERROR_POOL_EXHAUSTED),
    )
    .expect("second unallocated row shares NULL port");
    // Changing an active row to unallocated while keeping the port violates
    // the state/port constraint.
    assert!(
        connection
            .execute(
                "UPDATE tcp_mappings SET state = 'unallocated' WHERE entry_id = 'active-a'",
                [],
            )
            .is_err()
    );
}

#[test]
fn allocate_auto_isolates_same_entry_id_across_nodes_and_is_idempotent() {
    let temp = tempfile::tempdir().expect("temp directory");
    let path = temp.path().join("isolation.sqlite");
    let mut connection = open(&path);
    let (mut binder, state) = FakeBinder::new();
    let node_a = node_id('a');
    let node_b = node_id('b');

    // M1: two nodes publish the same entry_id (and would share display name,
    // group and upstream); mappings stay independent rows with distinct ports.
    let a = match allocate_auto(
        &mut connection,
        &mut binder,
        FULL_POOL,
        &node_a,
        "webui-tcp",
        10,
    )
    .expect("allocate node a")
    {
        AutoAllocation::Bound { mapping, handle } => (mapping, handle),
        other => panic!("node a must bind: {other:?}"),
    };
    let b = match allocate_auto(
        &mut connection,
        &mut binder,
        FULL_POOL,
        &node_b,
        "webui-tcp",
        11,
    )
    .expect("allocate node b")
    {
        AutoAllocation::Bound { mapping, handle } => (mapping, handle),
        other => panic!("node b must bind: {other:?}"),
    };
    assert_eq!(a.0.assigned_port, Some(FULL_POOL.start));
    assert_eq!(b.0.assigned_port, Some(FULL_POOL.start + 1));
    assert_ne!(a.0.assigned_port, b.0.assigned_port);
    assert_eq!(state.attempts(), vec![FULL_POOL.start, FULL_POOL.start + 1]);

    let rows = load_all_mappings(&connection).expect("load all");
    assert_eq!(rows.len(), 2);
    let stored_a = load_mapping(&connection, &node_a, "webui-tcp")
        .expect("load a")
        .expect("row a");
    let stored_b = load_mapping(&connection, &node_b, "webui-tcp")
        .expect("load b")
        .expect("row b");
    assert_eq!(stored_a.assigned_port, Some(FULL_POOL.start));
    assert_eq!(stored_b.assigned_port, Some(FULL_POOL.start + 1));
    assert_eq!(stored_a.mode, MappingMode::Auto);
    assert_eq!(stored_a.state, MappingState::Active);

    // Repeated discovery of an existing mapping never rebinds or renumbers.
    state.clear_attempts();
    let repeated = allocate_auto(
        &mut connection,
        &mut binder,
        FULL_POOL,
        &node_a,
        "webui-tcp",
        12,
    )
    .expect("repeat discovery");
    match repeated {
        AutoAllocation::Unchanged { mapping: existing } => {
            assert_eq!(existing.assigned_port, Some(FULL_POOL.start));
            assert_eq!(existing.mode, MappingMode::Auto);
        }
        other => panic!("existing row must stay unchanged: {other:?}"),
    }
    assert!(
        state.attempts().is_empty(),
        "no bind attempt on repeated discovery"
    );
    assert_eq!(state.release_count(FULL_POOL.start), 0);
    drop(a.1);
    drop(b.1);
    assert_eq!(state.release_count(FULL_POOL.start), 1);
    assert_eq!(state.release_count(FULL_POOL.start + 1), 1);
}

#[test]
fn allocate_auto_skips_table_occupied_and_unbindable_ports() {
    let temp = tempfile::tempdir().expect("temp directory");
    let path = temp.path().join("skip.sqlite");
    let mut connection = open(&path);
    let (mut binder, state) = FakeBinder::new();
    let node_a = node_id('a');

    // Occupy the first pool port through a committed auto mapping.
    let first = allocate_auto(&mut connection, &mut binder, FULL_POOL, &node_a, "first", 1)
        .expect("allocate first");
    assert!(
        matches!(&first, AutoAllocation::Bound { mapping, .. } if mapping.assigned_port == Some(45_000))
    );
    // Make the second candidate rejected by the binder (occupied externally).
    state.fail(45_001, PortBindFailure::InUse);
    state.clear_attempts();

    let second = allocate_auto(
        &mut connection,
        &mut binder,
        FULL_POOL,
        &node_a,
        "second",
        2,
    )
    .expect("allocate second");
    match second {
        AutoAllocation::Bound { mapping, handle } => {
            assert_eq!(mapping.assigned_port, Some(45_002));
            assert_eq!(mapping.state, MappingState::Active);
            assert_eq!(mapping.mode, MappingMode::Auto);
            drop(handle);
        }
        other => panic!("second must bind the next usable port: {other:?}"),
    }
    // 45_000 was skipped from the table without a bind attempt; 45_001 was
    // attempted and failed once; 45_002 succeeded once.
    assert_eq!(state.attempts(), vec![45_001, 45_002]);
    assert_eq!(
        state.release_count(45_001),
        0,
        "failed bind leaves nothing bound"
    );
    assert_eq!(
        state.release_count(45_002),
        1,
        "handle dropped once after handoff"
    );

    // Existing mapping stays untouched.
    let first_row = load_mapping(&connection, &node_a, "first")
        .expect("load first")
        .expect("row");
    assert_eq!(first_row.assigned_port, Some(45_000));
    drop(first);
}

#[test]
fn pool_exhaustion_affects_only_the_new_mapping_and_release_retry_succeeds() {
    let temp = tempfile::tempdir().expect("temp directory");
    let path = temp.path().join("exhaustion.sqlite");
    let mut connection = open(&path);
    let (mut binder, state) = FakeBinder::new();
    let node_a = node_id('a');
    // A two-port pool: two mappings fill it exactly.
    let pool = TcpPool {
        start: 45_000,
        end: 45_001,
    };

    let first =
        allocate_auto(&mut connection, &mut binder, pool, &node_a, "first", 1).expect("first");
    let second =
        allocate_auto(&mut connection, &mut binder, pool, &node_a, "second", 2).expect("second");
    assert!(
        matches!(&first, AutoAllocation::Bound { mapping, .. } if mapping.assigned_port == Some(45_000))
    );
    assert!(
        matches!(&second, AutoAllocation::Bound { mapping, .. } if mapping.assigned_port == Some(45_001))
    );

    // M3: pool fully occupied. The new mapping becomes unallocated and no
    // existing mapping or open handle is affected.
    state.clear_attempts();
    let third =
        allocate_auto(&mut connection, &mut binder, pool, &node_a, "third", 3).expect("third");
    match third {
        AutoAllocation::Unbound { mapping } => {
            assert_eq!(mapping.assigned_port, None);
            assert_eq!(mapping.state, MappingState::Unallocated);
            assert_eq!(mapping.mode, MappingMode::Auto);
            assert_eq!(mapping.last_error.as_deref(), Some(ERROR_POOL_EXHAUSTED));
        }
        other => panic!("exhausted mapping must be unallocated: {other:?}"),
    }
    assert!(
        state.attempts().is_empty(),
        "no bind attempt when all candidates are in the table"
    );
    assert_eq!(
        state.release_count(45_000),
        0,
        "existing handle stays alive"
    );
    assert_eq!(
        state.release_count(45_001),
        0,
        "existing handle stays alive"
    );
    assert_eq!(
        load_mapping(&connection, &node_a, "first")
            .expect("first")
            .expect("row")
            .state,
        MappingState::Active
    );
    assert_eq!(
        load_mapping(&connection, &node_a, "second")
            .expect("second")
            .expect("row")
            .assigned_port,
        Some(45_001)
    );

    // Releasing a port (row removed + handle dropped) lets the triggered retry
    // allocate it to the blocked mapping; other rows are not re-bound.
    assert!(remove_mapping(&mut connection, &node_a, "second").expect("remove second"));
    assert!(!remove_mapping(&mut connection, &node_a, "missing").expect("remove missing"));
    drop(second);
    assert_eq!(state.release_count(45_001), 1);
    state.clear_attempts();
    let retried = retry_unallocated(&mut connection, &mut binder, pool, 4).expect("retry");
    assert_eq!(retried.len(), 1);
    match &retried[0] {
        RowOutcome::Bound { mapping, .. } => {
            assert_eq!(mapping.entry_id, "third");
            assert_eq!(mapping.assigned_port, Some(45_001));
            assert_eq!(mapping.state, MappingState::Active);
            assert_eq!(mapping.last_error, None);
        }
        other => panic!("retry must bind third: {other:?}"),
    }
    assert_eq!(state.attempts(), vec![45_001]);
    let first_row = load_mapping(&connection, &node_a, "first")
        .expect("first")
        .expect("row");
    assert_eq!(first_row.assigned_port, Some(45_000));
    assert_eq!(state.release_count(45_000), 0);
    drop(first);
    drop(retried);

    // When every candidate fails to bind, the row is unallocated with
    // pool_exhausted and no handle exists.
    let temp = tempfile::tempdir().expect("temp directory");
    let path = temp.path().join("unbindable.sqlite");
    let mut connection = open(&path);
    let (mut binder, state) = FakeBinder::new();
    state.fail(45_000, PortBindFailure::InUse);
    state.fail(45_001, PortBindFailure::Failed);
    state.fail(45_002, PortBindFailure::InUse);
    let outcome = allocate_auto(
        &mut connection,
        &mut binder,
        FULL_POOL,
        &node_a,
        "blocked",
        5,
    )
    .expect("unbindable");
    match outcome {
        AutoAllocation::Unbound { mapping } => {
            assert_eq!(mapping.state, MappingState::Unallocated);
            assert_eq!(mapping.last_error.as_deref(), Some(ERROR_POOL_EXHAUSTED));
        }
        other => panic!("unbindable mapping must stay unallocated: {other:?}"),
    }
    assert_eq!(state.attempts(), vec![45_000, 45_001, 45_002]);
    for port in [45_000, 45_001, 45_002] {
        assert_eq!(
            state.release_count(port),
            0,
            "failed binds leave nothing to release"
        );
    }
}

#[test]
fn existing_manual_and_auto_records_keep_ports_across_pool_changes() {
    let temp = tempfile::tempdir().expect("temp directory");
    let path = temp.path().join("pool-change.sqlite");
    let mut connection = open(&path);
    let (mut binder, state) = FakeBinder::new();
    let node_a = node_id('a');
    let node_b = node_id('b');

    let auto = allocate_auto(
        &mut connection,
        &mut binder,
        FULL_POOL,
        &node_a,
        "auto-entry",
        1,
    )
    .expect("auto");
    assert!(
        matches!(&auto, AutoAllocation::Bound { mapping, .. } if mapping.assigned_port == Some(45_000))
    );
    drop(auto);
    // A manual mapping outside the pool (created by the later CLI task).
    upsert_mapping(
        &mut connection,
        &mapping(
            &node_a,
            "manual-entry",
            Some(46_000),
            MappingMode::Manual,
            MappingState::Active,
            None,
        ),
    )
    .expect("seed manual");
    state.clear_attempts();

    // M9: the pool changes to a disjoint range; existing records keep their
    // ports (even outside the new pool) and new allocation uses the new pool.
    let new_pool = TcpPool {
        start: 45_100,
        end: 45_101,
    };
    let unchanged_auto = allocate_auto(
        &mut connection,
        &mut binder,
        new_pool,
        &node_a,
        "auto-entry",
        2,
    )
    .expect("existing auto");
    match unchanged_auto {
        AutoAllocation::Unchanged { mapping } => {
            assert_eq!(mapping.assigned_port, Some(45_000));
            assert_eq!(mapping.mode, MappingMode::Auto);
        }
        other => panic!("existing auto must be unchanged: {other:?}"),
    }
    let unchanged_manual = allocate_auto(
        &mut connection,
        &mut binder,
        new_pool,
        &node_a,
        "manual-entry",
        3,
    )
    .expect("existing manual");
    match unchanged_manual {
        AutoAllocation::Unchanged { mapping } => {
            assert_eq!(mapping.assigned_port, Some(46_000));
            assert_eq!(mapping.mode, MappingMode::Manual);
        }
        other => panic!("existing manual must be unchanged: {other:?}"),
    }
    assert!(
        state.attempts().is_empty(),
        "existing rows are never re-bound by discovery"
    );

    let fresh =
        allocate_auto(&mut connection, &mut binder, new_pool, &node_b, "fresh", 4).expect("fresh");
    match fresh {
        AutoAllocation::Bound { mapping, handle } => {
            assert_eq!(mapping.assigned_port, Some(45_100));
            drop(handle);
        }
        other => panic!("fresh mapping must use the new pool: {other:?}"),
    }
    assert_eq!(state.attempts(), vec![45_100]);

    // Rebind after a restart still binds the historical port, not a new one.
    state.clear_attempts();
    let rebound = rebind_mapping(
        &mut connection,
        &mut binder,
        new_pool,
        &node_a,
        "auto-entry",
        5,
    )
    .expect("rebind");
    match rebound {
        AutoAllocation::Bound { mapping, handle } => {
            assert_eq!(mapping.assigned_port, Some(45_000));
            assert_eq!(mapping.state, MappingState::Active);
            assert_eq!(mapping.mode, MappingMode::Auto);
            drop(handle);
        }
        other => panic!("rebind must keep the historical port: {other:?}"),
    }
    assert_eq!(state.attempts(), vec![45_000]);
    let manual_row = load_mapping(&connection, &node_a, "manual-entry")
        .expect("manual")
        .expect("row");
    assert_eq!(manual_row.assigned_port, Some(46_000));
    assert_eq!(manual_row.mode, MappingMode::Manual);
}

#[test]
fn restart_conflict_keeps_historical_port_and_recovers_same_port_only() {
    let temp = tempfile::tempdir().expect("temp directory");
    let path = temp.path().join("conflict.sqlite");
    let node_a = node_id('a');
    let bound_port;
    {
        let mut connection = open(&path);
        let (mut binder, _state) = FakeBinder::new();
        let allocation = allocate_auto(
            &mut connection,
            &mut binder,
            FULL_POOL,
            &node_a,
            "webui-tcp",
            1,
        )
        .expect("allocate");
        let AutoAllocation::Bound { mapping, handle } = allocation else {
            panic!("first allocation must bind");
        };
        bound_port = mapping.assigned_port.expect("port");
        drop(handle);
        connection.close().expect("close before restart");
    }

    // M5: after a restart the historical port is occupied by another process.
    let mut connection = open(&path);
    let (mut binder, state) = FakeBinder::new();
    state.occupy(bound_port);
    let attempted = rebind_mapping(
        &mut connection,
        &mut binder,
        FULL_POOL,
        &node_a,
        "webui-tcp",
        2,
    )
    .expect("rebind conflict");
    match attempted {
        AutoAllocation::Unbound { mapping } => {
            assert_eq!(
                mapping.assigned_port,
                Some(bound_port),
                "port is kept, never renumbered"
            );
            assert_eq!(mapping.state, MappingState::Conflict);
            assert_eq!(mapping.last_error.as_deref(), Some(ERROR_PORT_IN_USE));
        }
        other => panic!("occupied historical port must be conflict: {other:?}"),
    }
    // Only the historical port was attempted; the rest of the pool was not.
    assert_eq!(state.attempts(), vec![bound_port]);
    let stored = load_mapping(&connection, &node_a, "webui-tcp")
        .expect("load")
        .expect("row");
    assert_eq!(stored.assigned_port, Some(bound_port));
    assert_eq!(stored.state, MappingState::Conflict);
    assert_eq!(stored.last_error.as_deref(), Some(ERROR_PORT_IN_USE));

    // A second restart with the port still occupied stays in conflict without
    // trying other ports.
    state.clear_attempts();
    let again = restore_all(&mut connection, &mut binder, FULL_POOL, 3).expect("restore");
    assert_eq!(again.len(), 1);
    match &again[0] {
        RowOutcome::Unbound { mapping } => {
            assert_eq!(mapping.assigned_port, Some(bound_port));
            assert_eq!(mapping.state, MappingState::Conflict);
        }
        other => panic!("still-occupied conflict must remain unbound: {other:?}"),
    }
    assert_eq!(state.attempts(), vec![bound_port]);

    // Once the historical port is released the retry returns to active on the
    // same port.
    state.release_external(bound_port);
    state.clear_attempts();
    let recovered = rebind_mapping(
        &mut connection,
        &mut binder,
        FULL_POOL,
        &node_a,
        "webui-tcp",
        4,
    )
    .expect("recover");
    match recovered {
        AutoAllocation::Bound { mapping, handle } => {
            assert_eq!(mapping.assigned_port, Some(bound_port));
            assert_eq!(mapping.state, MappingState::Active);
            assert_eq!(mapping.last_error, None);
            assert_eq!(state.attempts(), vec![bound_port]);
            assert_eq!(state.release_count(bound_port), 0);
            drop(handle);
        }
        other => panic!("released historical port must rebind active: {other:?}"),
    }
    assert_eq!(state.release_count(bound_port), 1);
    let stored = load_mapping(&connection, &node_a, "webui-tcp")
        .expect("load")
        .expect("row");
    assert_eq!(stored.assigned_port, Some(bound_port));
    assert_eq!(stored.state, MappingState::Active);
    assert_eq!(stored.last_error, None);
}

#[test]
fn successful_handoff_returns_the_same_handle_without_rebinding() {
    let temp = tempfile::tempdir().expect("temp directory");
    let path = temp.path().join("handoff.sqlite");
    let mut connection = open(&path);
    let (mut binder, state) = FakeBinder::new();
    let node_a = node_id('a');

    let outcome = allocate_auto(
        &mut connection,
        &mut binder,
        FULL_POOL,
        &node_a,
        "webui-tcp",
        1,
    )
    .expect("allocate");
    let AutoAllocation::Bound { mapping, handle } = outcome else {
        panic!("allocation must bind");
    };
    let port = mapping.assigned_port.expect("port");
    assert_eq!(
        handle.port, port,
        "the returned handle is the one bound for the port"
    );
    assert_eq!(
        state.attempts(),
        vec![port],
        "one bind attempt for the handed-over port"
    );
    assert_eq!(
        state.release_count(port),
        0,
        "handle stays alive while handed over"
    );
    let stored = load_mapping(&connection, &node_a, "webui-tcp")
        .expect("load")
        .expect("row");
    assert_eq!(stored.assigned_port, Some(port));
    assert_eq!(stored.state, MappingState::Active);

    // Dropping the handle is what releases the port; no re-bind happens until
    // an explicit rebind call, which reuses the same historical port.
    drop(handle);
    assert_eq!(state.release_count(port), 1);
    state.clear_attempts();
    let rebound = rebind_mapping(
        &mut connection,
        &mut binder,
        FULL_POOL,
        &node_a,
        "webui-tcp",
        2,
    )
    .expect("rebind");
    let AutoAllocation::Bound {
        mapping: again,
        handle: handle2,
    } = rebound
    else {
        panic!("rebind must bind");
    };
    assert_eq!(again.assigned_port, Some(port));
    assert_eq!(handle2.port, port);
    assert_eq!(state.attempts(), vec![port]);
    drop(handle2);
    assert_eq!(state.release_count(port), 2);
}

#[test]
fn fresh_allocation_write_failure_releases_handle_and_leaves_no_row() {
    let temp = tempfile::tempdir().expect("temp directory");
    let path = temp.path().join("write-failure.sqlite");
    let mut connection = open(&path);
    let (mut binder, state) = FakeBinder::new();
    let node_a = node_id('a');
    install_abort_trigger(
        &path,
        "CREATE TRIGGER abort_tcp_insert BEFORE INSERT ON tcp_mappings \
         BEGIN SELECT RAISE(ABORT, 'simulated mapping write failure'); END;",
    );

    let error = allocate_auto(
        &mut connection,
        &mut binder,
        FULL_POOL,
        &node_a,
        "webui-tcp",
        1,
    )
    .expect_err("write failure must surface");
    assert!(
        matches!(error, TcpMappingError::Sqlite(_)),
        "unexpected error: {error:?}"
    );
    // The bind succeeded, the transaction failed: the handle is released once
    // and no mapping row (neither active nor unallocated) is left behind.
    assert_eq!(state.attempts(), vec![45_000]);
    assert_eq!(state.release_count(45_000), 1);
    assert!(
        load_mapping(&connection, &node_a, "webui-tcp")
            .expect("load")
            .is_none()
    );
    assert!(load_all_mappings(&connection).expect("load all").is_empty());
    assert_eq!(schema_version(&connection).expect("version"), 1);

    // Once the failure source is removed, the same allocation succeeds.
    drop_trigger(&path, "abort_tcp_insert");
    state.clear_attempts();
    let outcome = allocate_auto(
        &mut connection,
        &mut binder,
        FULL_POOL,
        &node_a,
        "webui-tcp",
        2,
    )
    .expect("retry after failure");
    match outcome {
        AutoAllocation::Bound { mapping, handle } => {
            assert_eq!(mapping.assigned_port, Some(45_000));
            assert_eq!(state.attempts(), vec![45_000]);
            assert_eq!(
                state.release_count(45_000),
                1,
                "no extra release on success"
            );
            drop(handle);
        }
        other => panic!("allocation must succeed after removing the fault: {other:?}"),
    }
}

#[test]
fn rebind_write_failure_rolls_back_and_keeps_the_original_row() {
    let temp = tempfile::tempdir().expect("temp directory");
    let path = temp.path().join("rebind-failure.sqlite");
    let mut connection = open(&path);
    let node_a = node_id('a');
    let port = 45_000;

    // Start from a committed conflict row: historical port kept, listener gone.
    upsert_mapping(
        &mut connection,
        &mapping(
            &node_a,
            "webui-tcp",
            Some(port),
            MappingMode::Auto,
            MappingState::Conflict,
            Some(ERROR_PORT_IN_USE),
        ),
    )
    .expect("seed conflict row");
    let (mut binder, state) = FakeBinder::new();
    install_abort_trigger(
        &path,
        "CREATE TRIGGER abort_tcp_update BEFORE UPDATE ON tcp_mappings \
         BEGIN SELECT RAISE(ABORT, 'simulated rebind update failure'); END;",
    );

    let error = rebind_mapping(
        &mut connection,
        &mut binder,
        FULL_POOL,
        &node_a,
        "webui-tcp",
        2,
    )
    .expect_err("rebind write failure must surface");
    assert!(
        matches!(error, TcpMappingError::Sqlite(_)),
        "unexpected error: {error:?}"
    );
    // The bind succeeded, the UPDATE failed: the handle is released once and
    // the original row is retained unchanged (rollback, same port and state).
    assert_eq!(state.attempts(), vec![port]);
    assert_eq!(state.release_count(port), 1);
    let stored = load_mapping(&connection, &node_a, "webui-tcp")
        .expect("load")
        .expect("row");
    assert_eq!(
        stored,
        mapping(
            &node_a,
            "webui-tcp",
            Some(port),
            MappingMode::Auto,
            MappingState::Conflict,
            Some(ERROR_PORT_IN_USE)
        ),
        "failed rebind must keep the original row"
    );

    drop_trigger(&path, "abort_tcp_update");
    state.clear_attempts();
    let recovered = rebind_mapping(
        &mut connection,
        &mut binder,
        FULL_POOL,
        &node_a,
        "webui-tcp",
        3,
    )
    .expect("rebind after removing the fault");
    match recovered {
        AutoAllocation::Bound {
            mapping: active,
            handle,
        } => {
            assert_eq!(active.assigned_port, Some(port));
            assert_eq!(active.state, MappingState::Active);
            assert_eq!(active.last_error, None);
            assert_eq!(state.attempts(), vec![port]);
            assert_eq!(state.release_count(port), 1);
            drop(handle);
        }
        other => panic!("rebind must succeed after removing the fault: {other:?}"),
    }
}

#[test]
fn restore_all_batch_keeps_earlier_handle_when_a_later_row_fails() {
    let temp = tempfile::tempdir().expect("temp directory");
    let path = temp.path().join("restore-batch.sqlite");
    let mut connection = open(&path);
    let node_a = node_id('a');
    let node_b = node_id('b');

    // Two persisted rows in key order: a -> 45_000, b -> 45_001 (conflict rows
    // as left by a previous stop, both ports free now).
    upsert_mapping(
        &mut connection,
        &mapping(
            &node_a,
            "a",
            Some(45_000),
            MappingMode::Auto,
            MappingState::Conflict,
            Some(ERROR_PORT_IN_USE),
        ),
    )
    .expect("seed row a");
    upsert_mapping(
        &mut connection,
        &mapping(
            &node_b,
            "b",
            Some(45_001),
            MappingMode::Auto,
            MappingState::Conflict,
            Some(ERROR_PORT_IN_USE),
        ),
    )
    .expect("seed row b");
    let (mut binder, state) = FakeBinder::new();
    install_abort_trigger(
        &path,
        "CREATE TRIGGER abort_tcp_b BEFORE UPDATE ON tcp_mappings \
         WHEN OLD.entry_id = 'b' \
         BEGIN SELECT RAISE(ABORT, 'simulated batch write failure'); END;",
    );

    let outcomes = restore_all(&mut connection, &mut binder, FULL_POOL, 10)
        .expect("batch restore returns per-row outcomes");
    assert_eq!(outcomes.len(), 2);
    // First row committed: its handle is still alive inside the outcomes and
    // the row is persisted active.
    match &outcomes[0] {
        RowOutcome::Bound {
            mapping: first,
            handle,
        } => {
            assert_eq!(first.entry_id, "a");
            assert_eq!(first.assigned_port, Some(45_000));
            assert_eq!(first.state, MappingState::Active);
            assert_eq!(first.last_error, None);
            assert_eq!(handle.port, 45_000);
        }
        other => panic!("first row must be Bound: {other:?}"),
    }
    // Second row failed after binding: the transaction rolled back, the
    // original row is retained and its handle was released exactly once.
    match &outcomes[1] {
        RowOutcome::Failed {
            source_node_id,
            entry_id,
            error,
        } => {
            assert_eq!(source_node_id, &node_b);
            assert_eq!(entry_id, "b");
            assert!(
                matches!(error, TcpMappingError::Sqlite(_)),
                "unexpected error: {error:?}"
            );
        }
        other => panic!("second row must be Failed: {other:?}"),
    }
    assert_eq!(state.attempts(), vec![45_000, 45_001]);
    assert_eq!(
        state.release_count(45_000),
        0,
        "committed first handle must not be released"
    );
    assert_eq!(
        state.release_count(45_001),
        1,
        "failed second handle released once"
    );
    let stored_a = load_mapping(&connection, &node_a, "a")
        .expect("load a")
        .expect("row a");
    assert_eq!(stored_a.state, MappingState::Active);
    assert_eq!(stored_a.assigned_port, Some(45_000));
    let stored_b = load_mapping(&connection, &node_b, "b")
        .expect("load b")
        .expect("row b");
    assert_eq!(
        stored_b,
        mapping(
            &node_b,
            "b",
            Some(45_001),
            MappingMode::Auto,
            MappingState::Conflict,
            Some(ERROR_PORT_IN_USE)
        ),
        "failed later row must keep its original row"
    );

    // The returned vector itself owns the first handle; dropping it releases
    // the port exactly once.
    drop(outcomes);
    assert_eq!(state.release_count(45_000), 1);
    assert_eq!(state.release_count(45_001), 1);
}

#[test]
fn retry_unallocated_batch_keeps_earlier_handle_and_adds_no_row_for_failures() {
    let temp = tempfile::tempdir().expect("temp directory");
    let path = temp.path().join("retry-batch.sqlite");
    let mut connection = open(&path);
    let node_a = node_id('a');
    let node_b = node_id('b');

    // Two unallocated rows in key order; a gets the first port, b's write is
    // made to fail after its bind.
    upsert_mapping(
        &mut connection,
        &mapping(
            &node_a,
            "a",
            None,
            MappingMode::Auto,
            MappingState::Unallocated,
            Some(ERROR_POOL_EXHAUSTED),
        ),
    )
    .expect("seed row a");
    upsert_mapping(
        &mut connection,
        &mapping(
            &node_b,
            "b",
            None,
            MappingMode::Auto,
            MappingState::Unallocated,
            Some(ERROR_POOL_EXHAUSTED),
        ),
    )
    .expect("seed row b");
    let (mut binder, state) = FakeBinder::new();
    install_abort_trigger(
        &path,
        "CREATE TRIGGER abort_tcp_b BEFORE UPDATE ON tcp_mappings \
         WHEN OLD.entry_id = 'b' \
         BEGIN SELECT RAISE(ABORT, 'simulated batch write failure'); END;",
    );

    let outcomes = retry_unallocated(&mut connection, &mut binder, FULL_POOL, 20)
        .expect("batch retry returns per-row outcomes");
    assert_eq!(outcomes.len(), 2);
    match &outcomes[0] {
        RowOutcome::Bound {
            mapping: first,
            handle,
        } => {
            assert_eq!(first.entry_id, "a");
            assert_eq!(first.assigned_port, Some(45_000));
            assert_eq!(first.state, MappingState::Active);
            assert_eq!(handle.port, 45_000);
        }
        other => panic!("first retried row must be Bound: {other:?}"),
    }
    match &outcomes[1] {
        RowOutcome::Failed {
            source_node_id,
            entry_id,
            error,
        } => {
            assert_eq!(source_node_id, &node_b);
            assert_eq!(entry_id, "b");
            assert!(
                matches!(error, TcpMappingError::Sqlite(_)),
                "unexpected error: {error:?}"
            );
        }
        other => panic!("second retried row must be Failed: {other:?}"),
    }
    // The failed row stopped at its first candidate (one bind attempt, one
    // release); the next candidate 45_002 was not tried.
    assert_eq!(state.attempts(), vec![45_000, 45_001]);
    assert_eq!(
        state.release_count(45_000),
        0,
        "committed first handle must not be released"
    );
    assert_eq!(state.release_count(45_001), 1);
    let stored_a = load_mapping(&connection, &node_a, "a")
        .expect("load a")
        .expect("row a");
    assert_eq!(stored_a.state, MappingState::Active);
    assert_eq!(stored_a.assigned_port, Some(45_000));
    let stored_b = load_mapping(&connection, &node_b, "b")
        .expect("load b")
        .expect("row b");
    assert_eq!(
        stored_b,
        mapping(
            &node_b,
            "b",
            None,
            MappingMode::Auto,
            MappingState::Unallocated,
            Some(ERROR_POOL_EXHAUSTED)
        ),
        "failed retry must keep the original unallocated row"
    );
    assert_eq!(load_all_mappings(&connection).expect("load all").len(), 2);

    drop(outcomes);
    assert_eq!(state.release_count(45_000), 1);
    assert_eq!(state.release_count(45_001), 1);

    // Removing the fault lets a second retry allocate the failed row on the
    // next free pool port; the already active row is not touched.
    drop_trigger(&path, "abort_tcp_b");
    state.clear_attempts();
    let second_retry =
        retry_unallocated(&mut connection, &mut binder, FULL_POOL, 21).expect("retry again");
    assert_eq!(
        second_retry.len(),
        1,
        "only the still unallocated row is retried"
    );
    match &second_retry[0] {
        RowOutcome::Bound {
            mapping: second,
            handle,
        } => {
            assert_eq!(second.entry_id, "b");
            // 45_000 is still assigned in the table by row a, so the retry
            // skips it without a bind attempt and takes 45_001.
            assert_eq!(second.assigned_port, Some(45_001));
            assert_eq!(state.attempts(), vec![45_001]);
            assert_eq!(handle.port, 45_001);
        }
        other => panic!("second retry must bind b: {other:?}"),
    }
    assert_eq!(
        state.release_count(45_001),
        1,
        "no extra release before handoff drop"
    );
    drop(second_retry);
    assert_eq!(state.release_count(45_001), 2);
}

#[test]
fn rebind_failure_records_bind_failed_diagnostic_and_keeps_the_port() {
    let temp = tempfile::tempdir().expect("temp directory");
    let path = temp.path().join("bind-failed.sqlite");
    let mut connection = open(&path);
    let node_a = node_id('a');
    upsert_mapping(
        &mut connection,
        &mapping(
            &node_a,
            "webui-tcp",
            Some(45_000),
            MappingMode::Auto,
            MappingState::Active,
            None,
        ),
    )
    .expect("seed active row");
    let (mut binder, state) = FakeBinder::new();
    state.fail(45_000, PortBindFailure::Failed);

    let outcome = rebind_mapping(
        &mut connection,
        &mut binder,
        FULL_POOL,
        &node_a,
        "webui-tcp",
        2,
    )
    .expect("rebind with bind failure");
    match outcome {
        AutoAllocation::Unbound { mapping: conflict } => {
            assert_eq!(conflict.assigned_port, Some(45_000));
            assert_eq!(conflict.state, MappingState::Conflict);
            assert_eq!(conflict.last_error.as_deref(), Some(ERROR_BIND_FAILED));
        }
        other => panic!("non-in-use bind failure must record conflict: {other:?}"),
    }
    assert_eq!(state.attempts(), vec![45_000]);
    assert_eq!(state.release_count(45_000), 0);
}

#[test]
fn unique_index_resolves_port_races_between_independent_connections() {
    // Two independent connections with their own binder views race for the
    // same first candidate: whichever commits second hits the partial unique
    // index (`SQLITE_CONSTRAINT_UNIQUE`), releases its handle and moves to the
    // next candidate. Even when one connection sees the committed row first
    // and skips the port without binding, both rows must end up with distinct
    // ports and no duplicate row or leaked handle.
    for round in 0..5u16 {
        let temp = tempfile::tempdir().expect("temp directory");
        let path = temp.path().join(format!("race-{round}.sqlite"));
        open(&path);
        let pool = TcpPool {
            start: 45_000,
            end: 45_002,
        };
        let barrier = Arc::new(Barrier::new(2));
        let node_a = node_id('a');
        let mut threads = Vec::new();
        for index in 0..2u16 {
            let path = path.clone();
            let barrier = Arc::clone(&barrier);
            let node_a = node_a.clone();
            threads.push(thread::spawn(move || {
                let mut connection = open_mapping(&path);
                connection
                    .busy_timeout(Duration::from_secs(5))
                    .expect("busy timeout");
                connection
                    .execute_batch("PRAGMA foreign_keys = ON;")
                    .expect("foreign keys");
                let (mut binder, state) = FakeBinder::new();
                barrier.wait();
                let entry = format!("entry-{index}");
                let outcome = allocate_auto(
                    &mut connection,
                    &mut binder,
                    pool,
                    &node_a,
                    &entry,
                    10 + i64::from(index),
                )
                .expect("concurrent allocation");
                let (port, live_handle) = match outcome {
                    AutoAllocation::Bound { mapping, handle } => {
                        let port = mapping.assigned_port.expect("port");
                        assert_eq!(handle.port, port);
                        (port, handle)
                    }
                    other => panic!("allocation must bind: {other:?}"),
                };
                // Count releases while the handed-over handle is still alive,
                // then prove dropping it releases exactly once.
                let attempts = state.attempts();
                let released_45000 = state.release_count(45_000);
                assert_eq!(
                    state.release_count(port),
                    0,
                    "handed-over handle must stay live"
                );
                drop(live_handle);
                assert_eq!(
                    state.release_count(port),
                    1,
                    "handed-over handle released once"
                );
                (port, attempts, released_45000)
            }));
        }
        let results: Vec<(u16, Vec<u16>, usize)> = threads
            .into_iter()
            .map(|thread| thread.join().expect("thread"))
            .collect();
        let mut ports = BTreeSet::new();
        for (port, attempts, released_45000) in &results {
            assert!(*port >= pool.start && *port <= pool.end);
            assert!(
                ports.insert(*port),
                "duplicate port {port} in round {round}"
            );
            // A connection that attempted and bound 45_000 either committed it
            // (then its final port is 45_000 with zero release) or lost the
            // unique-index race and released it exactly once.
            if attempts.first() == Some(&45_000) {
                if *port == 45_000 {
                    assert_eq!(*released_45000, 0, "winner must not release its handle");
                } else {
                    assert_eq!(
                        *released_45000, 1,
                        "unique-index loser must release the conflicting handle once"
                    );
                }
            } else {
                assert_eq!(*released_45000, 0, "skipped port was never bound");
            }
        }
        assert_eq!(ports.len(), 2);
        let connection = Connection::open(&path).expect("open final");
        let rows = load_all_mappings(&connection).expect("load rows");
        assert_eq!(rows.len(), 2);
        let stored: BTreeSet<u16> = rows
            .iter()
            .map(|row| row.assigned_port.expect("stored port"))
            .collect();
        assert_eq!(stored, ports);
        assert!(rows.iter().all(|row| row.state == MappingState::Active));
    }
}

#[test]
fn concurrent_allocations_never_share_a_port() {
    let temp = tempfile::tempdir().expect("temp directory");
    let path = temp.path().join("concurrent.sqlite");
    open(&path);
    let state = Arc::new(BinderState::default());
    let pool = TcpPool {
        start: 45_000,
        end: 45_005,
    };
    let threads = 4usize;
    let barrier = Arc::new(Barrier::new(threads));
    let node_a = node_id('a');

    let mut handles = Vec::new();
    for index in 0..threads {
        let path = path.clone();
        let state = Arc::clone(&state);
        let barrier = Arc::clone(&barrier);
        let node_a = node_a.clone();
        handles.push(thread::spawn(move || {
            let mut connection = open_mapping(&path);
            connection
                .busy_timeout(Duration::from_secs(5))
                .expect("busy timeout");
            connection
                .execute_batch("PRAGMA foreign_keys = ON;")
                .expect("foreign keys");
            let mut binder = FakeBinder::from_state(state);
            barrier.wait();
            let entry = format!("entry-{index}");
            allocate_auto(
                &mut connection,
                &mut binder,
                pool,
                &node_a,
                &entry,
                100 + index as i64,
            )
            .expect("concurrent allocation")
        }));
    }
    let mut bound_ports = BTreeSet::new();
    let mut live_handles = Vec::new();
    for handle in handles {
        let outcome = handle.join().expect("thread");
        match outcome {
            AutoAllocation::Bound {
                mapping,
                handle: port_handle,
            } => {
                let port = mapping.assigned_port.expect("bound port");
                assert!(
                    port >= pool.start && port <= pool.end,
                    "port {port} outside pool"
                );
                assert!(bound_ports.insert(port), "port {port} assigned twice");
                live_handles.push(port_handle);
            }
            other => panic!("every concurrent allocation must bind: {other:?}"),
        }
    }
    assert_eq!(bound_ports.len(), threads);
    let connection = Connection::open(&path).expect("open final");
    let rows = load_all_mappings(&connection).expect("load rows");
    assert_eq!(rows.len(), threads);
    let stored_ports: BTreeSet<u16> = rows
        .iter()
        .map(|row| row.assigned_port.expect("stored port"))
        .collect();
    assert_eq!(stored_ports, bound_ports);
    assert!(rows.iter().all(|row| row.state == MappingState::Active));
    assert_eq!(
        state.occupied.lock().expect("occupied").clone(),
        bound_ports,
        "live handles hold exactly the committed ports"
    );
    drop(live_handles);
    assert!(state.occupied.lock().expect("occupied").is_empty());
    for port in bound_ports {
        assert_eq!(state.release_count(port), 1);
    }
}

#[test]
fn concurrent_allocations_for_the_same_mapping_yield_one_row_and_one_handle() {
    let temp = tempfile::tempdir().expect("temp directory");
    let path = temp.path().join("same-key.sqlite");
    open(&path);
    let state = Arc::new(BinderState::default());
    let pool = TcpPool {
        start: 45_000,
        end: 45_002,
    };
    let barrier = Arc::new(Barrier::new(2));
    let node_a = node_id('a');

    let mut handles = Vec::new();
    for index in 0..2 {
        let path = path.clone();
        let state = Arc::clone(&state);
        let barrier = Arc::clone(&barrier);
        let node_a = node_a.clone();
        handles.push(thread::spawn(move || {
            let mut connection = open_mapping(&path);
            connection
                .busy_timeout(Duration::from_secs(5))
                .expect("busy timeout");
            connection
                .execute_batch("PRAGMA foreign_keys = ON;")
                .expect("foreign keys");
            let mut binder = FakeBinder::from_state(state);
            barrier.wait();
            allocate_auto(
                &mut connection,
                &mut binder,
                pool,
                &node_a,
                "webui-tcp",
                100 + index as i64,
            )
            .expect("concurrent allocation")
        }));
    }
    let mut bound = Vec::new();
    let mut unchanged = 0usize;
    for handle in handles {
        match handle.join().expect("thread") {
            AutoAllocation::Bound { mapping, handle } => bound.push((mapping, handle)),
            AutoAllocation::Unchanged { mapping } => {
                assert!(mapping.assigned_port.is_some());
                unchanged += 1;
            }
            other => panic!("unexpected outcome: {other:?}"),
        }
    }
    assert_eq!(
        bound.len(),
        1,
        "only one thread may hand back a bound handle"
    );
    assert_eq!(
        unchanged, 1,
        "the other thread reuses the committed row unchanged"
    );
    let (mapping, port_handle) = bound.pop().expect("bound");
    let port = mapping.assigned_port.expect("port");
    assert_eq!(port_handle.port, port);

    let connection = Connection::open(&path).expect("open final");
    let rows = load_all_mappings(&connection).expect("load rows");
    assert_eq!(rows.len(), 1, "same key yields one row");
    assert_eq!(rows[0].assigned_port, Some(port));
    assert_eq!(rows[0].state, MappingState::Active);
    // The winner's handle is the only live one; any handle bound by the
    // losing thread (a second candidate port) was released before returning.
    let live = state.occupied.lock().expect("occupied").clone();
    assert_eq!(live, BTreeSet::from([port]));
    assert_eq!(state.release_count(port), 0);
    let mut released_losers = 0usize;
    for candidate in pool.start..=pool.end {
        if candidate != port {
            let released = state.release_count(candidate);
            assert!(released <= 1, "port {candidate} released {released} times");
            released_losers += released;
        }
    }
    assert!(
        released_losers <= 1,
        "at most one loser handle may be bound then released"
    );
    drop(port_handle);
    assert_eq!(state.release_count(port), 1);
}

// --- R2 regression tests (FIX_REQUIRED items) ---

/// Binder double that mutates the mapping table on another connection during
/// one bind attempt, to exercise interleavings where the row is deleted or
/// renumbered between the pre-bind read and the rebind state write.
enum BinderMutation {
    DeleteRow,
    ChangePort(u16),
    /// Concurrent allocation of an `unallocated` row: assigns a port and
    /// marks it `active` in one statement.
    AssignPort(u16),
}

struct MutatingBinder {
    state: Arc<BinderState>,
    db_path: std::path::PathBuf,
    target_port: u16,
    target_entry: String,
    mutation: BinderMutation,
    fail_bind: Option<PortBindFailure>,
    fired: bool,
}

impl MutatingBinder {
    fn new(
        db_path: &Path,
        target_port: u16,
        target_entry: &str,
        mutation: BinderMutation,
        fail_bind: Option<PortBindFailure>,
    ) -> (Self, Arc<BinderState>) {
        let state = Arc::new(BinderState::default());
        (
            Self {
                state: Arc::clone(&state),
                db_path: db_path.to_path_buf(),
                target_port,
                target_entry: target_entry.to_owned(),
                mutation,
                fail_bind,
                fired: false,
            },
            state,
        )
    }
}

impl PortBinder for MutatingBinder {
    type Handle = FakeHandle;

    fn bind_loopback(&mut self, port: u16) -> Result<Self::Handle, PortBindFailure> {
        self.state.attempts.lock().expect("attempts").push(port);
        if !self.fired && port == self.target_port {
            self.fired = true;
            let connection = Connection::open(&self.db_path).expect("mutation connection");
            connection
                .busy_timeout(Duration::from_secs(5))
                .expect("busy timeout");
            match &self.mutation {
                BinderMutation::DeleteRow => {
                    connection
                        .execute(
                            "DELETE FROM tcp_mappings WHERE entry_id = ?1",
                            params![self.target_entry],
                        )
                        .expect("delete row during bind");
                }
                BinderMutation::ChangePort(new_port) => {
                    connection
                        .execute(
                            "UPDATE tcp_mappings SET assigned_port = ?1 WHERE entry_id = ?2",
                            params![i64::from(*new_port), self.target_entry],
                        )
                        .expect("change port during bind");
                }
                BinderMutation::AssignPort(new_port) => {
                    connection
                        .execute(
                            "UPDATE tcp_mappings \
                             SET assigned_port = ?1, state = 'active', last_error = NULL \
                             WHERE entry_id = ?2",
                            params![i64::from(*new_port), self.target_entry],
                        )
                        .expect("assign port during bind");
                }
            }
        }
        if let Some(failure) = self.fail_bind {
            return Err(failure);
        }
        let mut occupied = self.state.occupied.lock().expect("occupied");
        if !occupied.insert(port) {
            return Err(PortBindFailure::InUse);
        }
        Ok(FakeHandle {
            port,
            state: Arc::clone(&self.state),
        })
    }
}

#[test]
fn retry_unallocated_reports_unreadable_row_per_row_and_keeps_earlier_handle() {
    let temp = tempfile::tempdir().expect("temp directory");
    let path = temp.path().join("retry-corrupt-row.sqlite");
    let mut connection = open(&path);
    let node_a = node_id('a');
    let node_b = node_id('b');
    upsert_mapping(
        &mut connection,
        &mapping(
            &node_a,
            "a",
            None,
            MappingMode::Auto,
            MappingState::Unallocated,
            Some(ERROR_POOL_EXHAUSTED),
        ),
    )
    .expect("seed row a");
    upsert_mapping(
        &mut connection,
        &mapping(
            &node_b,
            "b",
            None,
            MappingMode::Auto,
            MappingState::Unallocated,
            Some(ERROR_POOL_EXHAUSTED),
        ),
    )
    .expect("seed row b");
    // SQLite keeps dynamic typing: a non-numeric text value in the INTEGER
    // `updated_at` column decodes as a read error for row b.
    connection
        .execute(
            "UPDATE tcp_mappings SET updated_at = 'bad' WHERE entry_id = 'b'",
            [],
        )
        .expect("corrupt row b updated_at");
    assert!(matches!(
        load_mapping(&connection, &node_b, "b"),
        Err(TcpMappingError::Sqlite(_))
    ));

    let (mut binder, state) = FakeBinder::new();
    let outcomes = retry_unallocated(&mut connection, &mut binder, FULL_POOL, 30)
        .expect("retry sweep reports unreadable rows per row instead of failing the batch");
    assert_eq!(outcomes.len(), 2, "both rows must be reported");
    match &outcomes[0] {
        RowOutcome::Bound {
            mapping: first,
            handle,
        } => {
            assert_eq!(first.entry_id, "a");
            assert_eq!(first.assigned_port, Some(45_000));
            assert_eq!(first.state, MappingState::Active);
            assert_eq!(handle.port, 45_000);
        }
        other => panic!("first row must be Bound: {other:?}"),
    }
    match &outcomes[1] {
        RowOutcome::Failed {
            source_node_id,
            entry_id,
            error,
        } => {
            assert_eq!(source_node_id, &node_b);
            assert_eq!(entry_id, "b");
            assert!(
                matches!(error, TcpMappingError::Sqlite(_)),
                "unexpected error: {error:?}"
            );
        }
        other => panic!("unreadable row must be Failed: {other:?}"),
    }
    // The already committed first-row handle stays alive inside the returned
    // outcomes until the caller drops it.
    assert_eq!(state.attempts(), vec![45_000]);
    assert_eq!(
        state.release_count(45_000),
        0,
        "first committed handle must stay alive"
    );
    let stored_a = load_mapping(&connection, &node_a, "a")
        .expect("load a")
        .expect("row a");
    assert_eq!(stored_a.assigned_port, Some(45_000));
    assert_eq!(stored_a.state, MappingState::Active);
    drop(outcomes);
    assert_eq!(
        state.release_count(45_000),
        1,
        "first handle released once on drop"
    );

    // Recovery: repairing the unreadable row lets the next sweep allocate it
    // on the next free pool port without touching the active row.
    connection
        .execute(
            "UPDATE tcp_mappings SET updated_at = 5 WHERE entry_id = 'b'",
            [],
        )
        .expect("repair row b");
    state.clear_attempts();
    let recovered =
        retry_unallocated(&mut connection, &mut binder, FULL_POOL, 31).expect("retry after repair");
    assert_eq!(recovered.len(), 1, "only the unallocated row is retried");
    match &recovered[0] {
        RowOutcome::Bound {
            mapping: second,
            handle,
        } => {
            assert_eq!(second.entry_id, "b");
            assert_eq!(second.assigned_port, Some(45_001));
            assert_eq!(second.state, MappingState::Active);
            assert_eq!(handle.port, 45_001);
        }
        other => panic!("repaired row must bind: {other:?}"),
    }
    assert_eq!(state.attempts(), vec![45_001]);
    assert_eq!(
        state.release_count(45_000),
        1,
        "active row was not re-bound"
    );
    drop(recovered);
    assert_eq!(state.release_count(45_001), 1);
}

#[test]
fn restore_all_reports_unreadable_row_per_row_and_keeps_earlier_handle() {
    let temp = tempfile::tempdir().expect("temp directory");
    let path = temp.path().join("restore-corrupt-row.sqlite");
    let mut connection = open(&path);
    let node_a = node_id('a');
    let node_b = node_id('b');
    upsert_mapping(
        &mut connection,
        &mapping(
            &node_a,
            "a",
            Some(45_000),
            MappingMode::Auto,
            MappingState::Conflict,
            Some(ERROR_PORT_IN_USE),
        ),
    )
    .expect("seed row a");
    upsert_mapping(
        &mut connection,
        &mapping(
            &node_b,
            "b",
            Some(45_001),
            MappingMode::Auto,
            MappingState::Conflict,
            Some(ERROR_PORT_IN_USE),
        ),
    )
    .expect("seed row b");
    connection
        .execute(
            "UPDATE tcp_mappings SET updated_at = 'bad' WHERE entry_id = 'b'",
            [],
        )
        .expect("corrupt row b updated_at");

    let (mut binder, state) = FakeBinder::new();
    let outcomes = restore_all(&mut connection, &mut binder, FULL_POOL, 40)
        .expect("restore sweep reports unreadable rows per row");
    assert_eq!(outcomes.len(), 2);
    match &outcomes[0] {
        RowOutcome::Bound {
            mapping: first,
            handle,
        } => {
            assert_eq!(first.entry_id, "a");
            assert_eq!(first.assigned_port, Some(45_000));
            assert_eq!(first.state, MappingState::Active);
            assert_eq!(handle.port, 45_000);
        }
        other => panic!("first row must be Bound: {other:?}"),
    }
    match &outcomes[1] {
        RowOutcome::Failed {
            source_node_id,
            entry_id,
            error,
        } => {
            assert_eq!(source_node_id, &node_b);
            assert_eq!(entry_id, "b");
            assert!(
                matches!(error, TcpMappingError::Sqlite(_)),
                "unexpected error: {error:?}"
            );
        }
        other => panic!("unreadable row must be Failed: {other:?}"),
    }
    assert_eq!(
        state.release_count(45_000),
        0,
        "first committed handle must stay alive"
    );
    drop(outcomes);
    assert_eq!(state.release_count(45_000), 1);
}

#[test]
fn v5_contract_rejects_wrong_partial_index_predicate() {
    let cases: [(&str, &str); 4] = [
        (
            "reversed_predicate",
            "CREATE UNIQUE INDEX tcp_mappings_port_unique \
             ON tcp_mappings (assigned_port) WHERE assigned_port IS NULL;",
        ),
        (
            "narrowed_predicate",
            "CREATE UNIQUE INDEX tcp_mappings_port_unique \
             ON tcp_mappings (assigned_port) WHERE assigned_port IS NOT NULL AND assigned_port < 50000;",
        ),
        (
            "conjunction_predicate",
            "CREATE UNIQUE INDEX tcp_mappings_port_unique \
             ON tcp_mappings (assigned_port) WHERE assigned_port IS NOT NULL AND entry_id IS NOT NULL;",
        ),
        (
            "widened_or_predicate",
            "CREATE UNIQUE INDEX tcp_mappings_port_unique \
             ON tcp_mappings (assigned_port) WHERE assigned_port IS NOT NULL OR entry_id IS NOT NULL;",
        ),
    ];
    for (name, replacement) in cases {
        let temp = tempfile::tempdir().expect("temp directory");
        let path = temp.path().join(format!("predicate-{name}.sqlite"));
        {
            let connection = open(&path);
            connection
                .execute_batch(&format!(
                    "DROP INDEX tcp_mappings_port_unique; {replacement}"
                ))
                .unwrap_or_else(|error| panic!("{name}: corrupting failed: {error}"));
            connection.close().expect("close corrupted");
        }
        let before = catalog_snapshot(&path);
        for attempt in 0..2 {
            let error = open_database(&path)
                .err()
                .unwrap_or_else(|| panic!("{name}: attempt {attempt} must be rejected"));
            assert!(
                matches!(error, StorageError::IncompatibleSchema { .. }),
                "{name}: unexpected error: {error:?}"
            );
        }
        assert_eq!(catalog_snapshot(&path), before, "{name}: database changed");
    }

    // An equivalent quoted identifier predicate is still accepted.
    let temp = tempfile::tempdir().expect("temp directory");
    let path = temp.path().join("predicate-quoted.sqlite");
    {
        let connection = open(&path);
        connection
            .execute_batch(
                "DROP INDEX tcp_mappings_port_unique; \
                 CREATE UNIQUE INDEX tcp_mappings_port_unique \
                 ON tcp_mappings (\"assigned_port\") WHERE \"assigned_port\" IS NOT NULL;",
            )
            .expect("recreate with quoted identifier");
        connection.close().expect("close");
    }
    let reopened = open(&path);
    assert_eq!(schema_version(&reopened).expect("version"), 1);
}

#[test]
fn rebind_that_loses_its_row_never_reports_stale_or_fabricated_state() {
    let node_a = node_id('a');
    let node_b = node_id('b');

    // Case 1: the row is deleted while the bind succeeds. The handle must be
    // released and the result must say the row is gone, not replay a stale
    // mapping.
    {
        let temp = tempfile::tempdir().expect("temp directory");
        let path = temp.path().join("rebind-delete-success.sqlite");
        let mut connection = open(&path);
        upsert_mapping(
            &mut connection,
            &mapping(
                &node_a,
                "a",
                Some(45_000),
                MappingMode::Auto,
                MappingState::Conflict,
                Some(ERROR_PORT_IN_USE),
            ),
        )
        .expect("seed row");
        let (mut binder, state) =
            MutatingBinder::new(&path, 45_000, "a", BinderMutation::DeleteRow, None);
        let outcome = rebind_mapping(&mut connection, &mut binder, FULL_POOL, &node_a, "a", 50)
            .expect("rebind returns a truthful outcome");
        match outcome {
            AutoAllocation::Removed {
                source_node_id,
                entry_id,
            } => {
                assert_eq!(source_node_id, node_a);
                assert_eq!(entry_id, "a");
            }
            other => panic!("deleted row must be reported as Removed: {other:?}"),
        }
        assert_eq!(state.attempts(), vec![45_000]);
        assert_eq!(
            state.release_count(45_000),
            1,
            "orphan handle must be released"
        );
        assert!(
            state.occupied.lock().expect("occupied").is_empty(),
            "no residual bound handle may remain"
        );
        assert!(
            load_mapping(&connection, &node_a, "a")
                .expect("load")
                .is_none()
        );
    }

    // Case 2: the row is deleted while the bind fails.
    {
        let temp = tempfile::tempdir().expect("temp directory");
        let path = temp.path().join("rebind-delete-failure.sqlite");
        let mut connection = open(&path);
        upsert_mapping(
            &mut connection,
            &mapping(
                &node_a,
                "a",
                Some(45_000),
                MappingMode::Auto,
                MappingState::Conflict,
                Some(ERROR_PORT_IN_USE),
            ),
        )
        .expect("seed row");
        let (mut binder, state) = MutatingBinder::new(
            &path,
            45_000,
            "a",
            BinderMutation::DeleteRow,
            Some(PortBindFailure::InUse),
        );
        let outcome = rebind_mapping(&mut connection, &mut binder, FULL_POOL, &node_a, "a", 51)
            .expect("rebind returns a truthful outcome");
        match outcome {
            AutoAllocation::Removed {
                source_node_id,
                entry_id,
            } => {
                assert_eq!(source_node_id, node_a);
                assert_eq!(entry_id, "a");
            }
            other => panic!("deleted row must be reported as Removed: {other:?}"),
        }
        assert_eq!(state.attempts(), vec![45_000]);
        assert_eq!(
            state.release_count(45_000),
            0,
            "failed bind leaves no handle"
        );
        assert!(
            load_mapping(&connection, &node_a, "a")
                .expect("load")
                .is_none()
        );
    }

    // Case 3: the row is renumbered while the bind succeeds. The handle bound
    // for the old port is released and the current row is reported unchanged.
    {
        let temp = tempfile::tempdir().expect("temp directory");
        let path = temp.path().join("rebind-reassigned-success.sqlite");
        let mut connection = open(&path);
        upsert_mapping(
            &mut connection,
            &mapping(
                &node_a,
                "a",
                Some(45_000),
                MappingMode::Auto,
                MappingState::Conflict,
                Some(ERROR_PORT_IN_USE),
            ),
        )
        .expect("seed row");
        let (mut binder, state) =
            MutatingBinder::new(&path, 45_000, "a", BinderMutation::ChangePort(45_002), None);
        let outcome = rebind_mapping(&mut connection, &mut binder, FULL_POOL, &node_a, "a", 52)
            .expect("rebind returns a truthful outcome");
        match outcome {
            AutoAllocation::Unchanged { mapping: current } => {
                assert_eq!(current.assigned_port, Some(45_002));
                assert_eq!(current.state, MappingState::Conflict);
            }
            other => panic!("renumbered row must report the current row as Unchanged: {other:?}"),
        }
        assert_eq!(
            state.release_count(45_000),
            1,
            "handle for the old port must be released"
        );
        let stored = load_mapping(&connection, &node_a, "a")
            .expect("load")
            .expect("row");
        assert_eq!(stored.assigned_port, Some(45_002));
    }

    // Case 4: the row is renumbered while the bind fails.
    {
        let temp = tempfile::tempdir().expect("temp directory");
        let path = temp.path().join("rebind-reassigned-failure.sqlite");
        let mut connection = open(&path);
        upsert_mapping(
            &mut connection,
            &mapping(
                &node_a,
                "a",
                Some(45_000),
                MappingMode::Auto,
                MappingState::Conflict,
                Some(ERROR_PORT_IN_USE),
            ),
        )
        .expect("seed row");
        let (mut binder, state) = MutatingBinder::new(
            &path,
            45_000,
            "a",
            BinderMutation::ChangePort(45_002),
            Some(PortBindFailure::InUse),
        );
        let outcome = rebind_mapping(&mut connection, &mut binder, FULL_POOL, &node_a, "a", 53)
            .expect("rebind returns a truthful outcome");
        match outcome {
            AutoAllocation::Unchanged { mapping: current } => {
                assert_eq!(current.assigned_port, Some(45_002));
            }
            other => panic!("renumbered row must report the current row as Unchanged: {other:?}"),
        }
        assert_eq!(state.release_count(45_000), 0);
        let stored = load_mapping(&connection, &node_a, "a")
            .expect("load")
            .expect("row");
        assert_eq!(stored.assigned_port, Some(45_002));
        assert_eq!(stored.last_error.as_deref(), Some(ERROR_PORT_IN_USE));
    }

    // Case 5: in a batch restore a row deleted during its bind is skipped
    // without a fabricated outcome, and earlier committed handles stay alive.
    {
        let temp = tempfile::tempdir().expect("temp directory");
        let path = temp.path().join("restore-delete-mid-batch.sqlite");
        let mut connection = open(&path);
        upsert_mapping(
            &mut connection,
            &mapping(
                &node_a,
                "a",
                Some(45_000),
                MappingMode::Auto,
                MappingState::Conflict,
                Some(ERROR_PORT_IN_USE),
            ),
        )
        .expect("seed row a");
        upsert_mapping(
            &mut connection,
            &mapping(
                &node_b,
                "b",
                Some(45_001),
                MappingMode::Auto,
                MappingState::Conflict,
                Some(ERROR_PORT_IN_USE),
            ),
        )
        .expect("seed row b");
        let (mut binder, state) =
            MutatingBinder::new(&path, 45_001, "b", BinderMutation::DeleteRow, None);
        let outcomes =
            restore_all(&mut connection, &mut binder, FULL_POOL, 54).expect("restore sweep");
        assert_eq!(
            outcomes.len(),
            1,
            "deleted row must not produce a fabricated outcome"
        );
        match &outcomes[0] {
            RowOutcome::Bound {
                mapping: first,
                handle,
            } => {
                assert_eq!(first.entry_id, "a");
                assert_eq!(first.assigned_port, Some(45_000));
                assert_eq!(handle.port, 45_000);
            }
            other => panic!("first row must be Bound: {other:?}"),
        }
        assert_eq!(
            state.release_count(45_000),
            0,
            "first committed handle must stay alive"
        );
        assert_eq!(
            state.release_count(45_001),
            1,
            "deleted row's handle must be released"
        );
        assert_eq!(
            state.occupied.lock().expect("occupied").clone(),
            BTreeSet::from([45_000]),
            "only the committed first-row handle may stay bound"
        );
        assert!(
            load_mapping(&connection, &node_b, "b")
                .expect("load b")
                .is_none()
        );
        let stored_a = load_mapping(&connection, &node_a, "a")
            .expect("load a")
            .expect("row a");
        assert_eq!(stored_a.assigned_port, Some(45_000));
        assert_eq!(stored_a.state, MappingState::Active);
        drop(outcomes);
        assert_eq!(state.release_count(45_000), 1);
    }
}

#[test]
fn restore_all_unallocated_row_deleted_during_binding_is_not_resurrected() {
    let node_a = node_id('a');
    let node_b = node_id('b');

    let seed_unallocated = |connection: &mut Connection| {
        upsert_mapping(
            connection,
            &mapping(
                &node_a,
                "a",
                None,
                MappingMode::Auto,
                MappingState::Unallocated,
                Some(ERROR_POOL_EXHAUSTED),
            ),
        )
        .expect("seed row a");
        upsert_mapping(
            connection,
            &mapping(
                &node_b,
                "b",
                None,
                MappingMode::Auto,
                MappingState::Unallocated,
                Some(ERROR_POOL_EXHAUSTED),
            ),
        )
        .expect("seed row b");
    };

    // restore_all: row a commits active; row b is deleted while its retry
    // bind succeeds -> b is skipped, never resurrected, its handle released.
    {
        let temp = tempfile::tempdir().expect("temp directory");
        let path = temp.path().join("restore-unallocated-delete.sqlite");
        let mut connection = open(&path);
        seed_unallocated(&mut connection);
        let (mut binder, state) =
            MutatingBinder::new(&path, 45_001, "b", BinderMutation::DeleteRow, None);
        let outcomes =
            restore_all(&mut connection, &mut binder, FULL_POOL, 60).expect("restore sweep");
        assert_eq!(outcomes.len(), 1, "deleted row must not produce an outcome");
        match &outcomes[0] {
            RowOutcome::Bound {
                mapping: first,
                handle,
            } => {
                assert_eq!(first.entry_id, "a");
                assert_eq!(first.assigned_port, Some(45_000));
                assert_eq!(handle.port, 45_000);
            }
            other => panic!("first row must be Bound: {other:?}"),
        }
        assert_eq!(
            state.release_count(45_000),
            0,
            "committed first handle stays alive"
        );
        assert_eq!(
            state.release_count(45_001),
            1,
            "deleted row's handle released once"
        );
        assert_eq!(
            state.occupied.lock().expect("occupied").clone(),
            BTreeSet::from([45_000])
        );
        let stored_a = load_mapping(&connection, &node_a, "a")
            .expect("load a")
            .expect("row a");
        assert_eq!(stored_a.assigned_port, Some(45_000));
        assert_eq!(stored_a.state, MappingState::Active);
        assert!(
            load_mapping(&connection, &node_b, "b")
                .expect("load b")
                .is_none(),
            "deleted unallocated row must not be resurrected by restore_all"
        );
        assert_eq!(load_all_mappings(&connection).expect("load all").len(), 1);
        drop(outcomes);
        assert_eq!(state.release_count(45_000), 1);
    }
}

#[test]
fn retry_unallocated_row_deleted_during_binding_is_not_resurrected() {
    let node_a = node_id('a');
    let node_b = node_id('b');
    let seed_unallocated = |connection: &mut Connection| {
        upsert_mapping(
            connection,
            &mapping(
                &node_a,
                "a",
                None,
                MappingMode::Auto,
                MappingState::Unallocated,
                Some(ERROR_POOL_EXHAUSTED),
            ),
        )
        .expect("seed row a");
        upsert_mapping(
            connection,
            &mapping(
                &node_b,
                "b",
                None,
                MappingMode::Auto,
                MappingState::Unallocated,
                Some(ERROR_POOL_EXHAUSTED),
            ),
        )
        .expect("seed row b");
    };
    // retry_unallocated: same interleaving through the retry sweep.
    {
        let temp = tempfile::tempdir().expect("temp directory");
        let path = temp.path().join("retry-unallocated-delete.sqlite");
        let mut connection = open(&path);
        seed_unallocated(&mut connection);
        let (mut binder, state) =
            MutatingBinder::new(&path, 45_001, "b", BinderMutation::DeleteRow, None);
        let outcomes =
            retry_unallocated(&mut connection, &mut binder, FULL_POOL, 61).expect("retry sweep");
        assert_eq!(outcomes.len(), 1, "deleted row must not produce an outcome");
        match &outcomes[0] {
            RowOutcome::Bound {
                mapping: first,
                handle,
            } => {
                assert_eq!(first.entry_id, "a");
                assert_eq!(first.assigned_port, Some(45_000));
                assert_eq!(handle.port, 45_000);
            }
            other => panic!("first row must be Bound: {other:?}"),
        }
        assert_eq!(state.release_count(45_000), 0);
        assert_eq!(state.release_count(45_001), 1);
        assert_eq!(
            state.occupied.lock().expect("occupied").clone(),
            BTreeSet::from([45_000])
        );
        assert!(
            load_mapping(&connection, &node_b, "b")
                .expect("load b")
                .is_none(),
            "deleted unallocated row must not be resurrected by retry_unallocated"
        );
        assert_eq!(load_all_mappings(&connection).expect("load all").len(), 1);
        drop(outcomes);
        assert_eq!(state.release_count(45_000), 1);
    }
}

#[test]
fn rebind_deleted_unallocated_row_on_success_is_removed() {
    let node_a = node_id('a');
    // Case 6: an existing `unallocated` row is deleted while its retry bind
    // succeeds. The row must not be resurrected as active and the handle must
    // be released.
    {
        let temp = tempfile::tempdir().expect("temp directory");
        let path = temp.path().join("rebind-unallocated-delete-success.sqlite");
        let mut connection = open(&path);
        upsert_mapping(
            &mut connection,
            &mapping(
                &node_a,
                "a",
                None,
                MappingMode::Auto,
                MappingState::Unallocated,
                Some(ERROR_POOL_EXHAUSTED),
            ),
        )
        .expect("seed unallocated row");
        let (mut binder, state) =
            MutatingBinder::new(&path, 45_000, "a", BinderMutation::DeleteRow, None);
        let outcome = rebind_mapping(&mut connection, &mut binder, FULL_POOL, &node_a, "a", 55)
            .expect("rebind returns a truthful outcome");
        match outcome {
            AutoAllocation::Removed {
                source_node_id,
                entry_id,
            } => {
                assert_eq!(source_node_id, node_a);
                assert_eq!(entry_id, "a");
            }
            other => panic!("deleted unallocated row must be reported as Removed: {other:?}"),
        }
        assert_eq!(state.attempts(), vec![45_000]);
        assert_eq!(
            state.release_count(45_000),
            1,
            "orphan handle must be released"
        );
        assert!(state.occupied.lock().expect("occupied").is_empty());
        assert!(
            load_mapping(&connection, &node_a, "a")
                .expect("load")
                .is_none(),
            "deleted unallocated row must not be resurrected"
        );
        assert!(load_all_mappings(&connection).expect("load all").is_empty());
    }
}

#[test]
fn rebind_deleted_unallocated_row_on_exhaustion_is_removed() {
    let node_a = node_id('a');
    // Case 7: an existing `unallocated` row is deleted while the candidate
    // pass exhausts. No unallocated row may be written back and no handle
    // exists.
    {
        let temp = tempfile::tempdir().expect("temp directory");
        let path = temp
            .path()
            .join("rebind-unallocated-delete-exhausted.sqlite");
        let mut connection = open(&path);
        upsert_mapping(
            &mut connection,
            &mapping(
                &node_a,
                "a",
                None,
                MappingMode::Auto,
                MappingState::Unallocated,
                Some(ERROR_POOL_EXHAUSTED),
            ),
        )
        .expect("seed unallocated row");
        let (mut binder, state) = MutatingBinder::new(
            &path,
            45_000,
            "a",
            BinderMutation::DeleteRow,
            Some(PortBindFailure::InUse),
        );
        let outcome = rebind_mapping(&mut connection, &mut binder, FULL_POOL, &node_a, "a", 56)
            .expect("rebind returns a truthful outcome");
        match outcome {
            AutoAllocation::Removed {
                source_node_id,
                entry_id,
            } => {
                assert_eq!(source_node_id, node_a);
                assert_eq!(entry_id, "a");
            }
            other => panic!("deleted unallocated row must be reported as Removed: {other:?}"),
        }
        assert_eq!(state.attempts(), vec![45_000, 45_001, 45_002]);
        assert_eq!(
            state.release_count(45_000),
            0,
            "failed binds leave nothing to release"
        );
        assert!(
            load_mapping(&connection, &node_a, "a")
                .expect("load")
                .is_none(),
            "deleted unallocated row must not be re-inserted on exhaustion"
        );
        assert!(load_all_mappings(&connection).expect("load all").is_empty());
    }
}

#[test]
fn allocate_auto_retry_of_unallocated_row_never_resurrects_a_deleted_row() {
    let node_a = node_id('a');

    // Deleted during the successful retry bind: Removed, no row, handle released.
    {
        let temp = tempfile::tempdir().expect("temp directory");
        let path = temp.path().join("allocate-retry-delete.sqlite");
        let mut connection = open(&path);
        upsert_mapping(
            &mut connection,
            &mapping(
                &node_a,
                "a",
                None,
                MappingMode::Auto,
                MappingState::Unallocated,
                Some(ERROR_POOL_EXHAUSTED),
            ),
        )
        .expect("seed unallocated row");
        let (mut binder, state) =
            MutatingBinder::new(&path, 45_000, "a", BinderMutation::DeleteRow, None);
        let outcome = allocate_auto(&mut connection, &mut binder, FULL_POOL, &node_a, "a", 70)
            .expect("allocate_auto returns a truthful outcome");
        match outcome {
            AutoAllocation::Removed {
                source_node_id,
                entry_id,
            } => {
                assert_eq!(source_node_id, node_a);
                assert_eq!(entry_id, "a");
            }
            other => panic!("deleted unallocated row must be reported as Removed: {other:?}"),
        }
        assert_eq!(state.release_count(45_000), 1);
        assert!(state.occupied.lock().expect("occupied").is_empty());
        assert!(
            load_mapping(&connection, &node_a, "a")
                .expect("load")
                .is_none(),
            "deleted unallocated row must not be resurrected by allocate_auto"
        );
    }

    // Renumbered during the retry bind: the current stored row is reported
    // unchanged and the temporary handle for the old port is released.
    {
        let temp = tempfile::tempdir().expect("temp directory");
        let path = temp.path().join("allocate-retry-renumber.sqlite");
        let mut connection = open(&path);
        upsert_mapping(
            &mut connection,
            &mapping(
                &node_a,
                "a",
                None,
                MappingMode::Auto,
                MappingState::Unallocated,
                Some(ERROR_POOL_EXHAUSTED),
            ),
        )
        .expect("seed unallocated row");
        let (mut binder, state) =
            MutatingBinder::new(&path, 45_000, "a", BinderMutation::AssignPort(45_002), None);
        let outcome = allocate_auto(&mut connection, &mut binder, FULL_POOL, &node_a, "a", 71)
            .expect("allocate_auto returns a truthful outcome");
        match outcome {
            AutoAllocation::Unchanged { mapping: current } => {
                assert_eq!(current.assigned_port, Some(45_002));
                assert_eq!(current.state, MappingState::Active);
            }
            other => panic!("concurrently allocated row must be reported as Unchanged: {other:?}"),
        }
        assert_eq!(state.release_count(45_000), 1);
        assert!(state.occupied.lock().expect("occupied").is_empty());
        let stored = load_mapping(&connection, &node_a, "a")
            .expect("load")
            .expect("row");
        assert_eq!(stored.assigned_port, Some(45_002));
    }
}

#[test]
fn cross_row_deletion_during_restore_all_skips_deleted_keys_without_binding() {
    let node_a = node_id('a');
    let node_b = node_id('b');

    // Case 1: row b has a port; it is deleted while row a binds successfully.
    // b must be skipped without any bind attempt (no fresh allocation), row a
    // keeps its handle, and no row for b exists afterwards.
    {
        let temp = tempfile::tempdir().expect("temp directory");
        let path = temp.path().join("restore-cross-has-port-available.sqlite");
        let mut connection = open(&path);
        upsert_mapping(
            &mut connection,
            &mapping(
                &node_a,
                "a",
                Some(45_000),
                MappingMode::Auto,
                MappingState::Conflict,
                Some(ERROR_PORT_IN_USE),
            ),
        )
        .expect("seed row a");
        upsert_mapping(
            &mut connection,
            &mapping(
                &node_b,
                "b",
                Some(45_001),
                MappingMode::Auto,
                MappingState::Conflict,
                Some(ERROR_PORT_IN_USE),
            ),
        )
        .expect("seed row b");
        let (mut binder, state) =
            MutatingBinder::new(&path, 45_000, "b", BinderMutation::DeleteRow, None);
        let outcomes =
            restore_all(&mut connection, &mut binder, FULL_POOL, 80).expect("restore sweep");
        assert_eq!(outcomes.len(), 1, "deleted key must not produce an outcome");
        match &outcomes[0] {
            RowOutcome::Bound {
                mapping: first,
                handle,
            } => {
                assert_eq!(first.entry_id, "a");
                assert_eq!(first.assigned_port, Some(45_000));
                assert_eq!(handle.port, 45_000);
            }
            other => panic!("row a must be Bound: {other:?}"),
        }
        assert_eq!(
            state.attempts(),
            vec![45_000],
            "deleted key b must have zero bind attempts"
        );
        assert_eq!(state.release_count(45_000), 0);
        assert_eq!(state.release_count(45_001), 0);
        assert_eq!(
            state.occupied.lock().expect("occupied").clone(),
            BTreeSet::from([45_000])
        );
        assert!(
            load_mapping(&connection, &node_b, "b")
                .expect("load b")
                .is_none(),
            "deleted key must not be recreated as a fresh mapping"
        );
        assert_eq!(load_all_mappings(&connection).expect("load all").len(), 1);
        drop(outcomes);
        assert_eq!(state.release_count(45_000), 1);
    }

    // Case 2: row b has a port; row a's bind fails while deleting b. b is
    // still skipped with zero bind attempts even though the sweep then has
    // no usable port (exhausted/failed path).
    {
        let temp = tempfile::tempdir().expect("temp directory");
        let path = temp.path().join("restore-cross-has-port-failed.sqlite");
        let mut connection = open(&path);
        upsert_mapping(
            &mut connection,
            &mapping(
                &node_a,
                "a",
                Some(45_000),
                MappingMode::Auto,
                MappingState::Conflict,
                Some(ERROR_PORT_IN_USE),
            ),
        )
        .expect("seed row a");
        upsert_mapping(
            &mut connection,
            &mapping(
                &node_b,
                "b",
                Some(45_001),
                MappingMode::Auto,
                MappingState::Conflict,
                Some(ERROR_PORT_IN_USE),
            ),
        )
        .expect("seed row b");
        let (mut binder, state) = MutatingBinder::new(
            &path,
            45_000,
            "b",
            BinderMutation::DeleteRow,
            Some(PortBindFailure::InUse),
        );
        let outcomes =
            restore_all(&mut connection, &mut binder, FULL_POOL, 81).expect("restore sweep");
        assert_eq!(outcomes.len(), 1, "deleted key must not produce an outcome");
        match &outcomes[0] {
            RowOutcome::Unbound { mapping: first } => {
                assert_eq!(first.entry_id, "a");
                assert_eq!(first.assigned_port, Some(45_000));
                assert_eq!(first.state, MappingState::Conflict);
                assert_eq!(first.last_error.as_deref(), Some(ERROR_PORT_IN_USE));
            }
            other => panic!("row a must stay an unbound conflict: {other:?}"),
        }
        assert_eq!(
            state.attempts(),
            vec![45_000],
            "deleted key b must have zero bind attempts"
        );
        assert!(state.occupied.lock().expect("occupied").is_empty());
        assert!(
            load_mapping(&connection, &node_b, "b")
                .expect("load b")
                .is_none(),
            "deleted key must not be recreated as an unallocated mapping"
        );
        assert_eq!(load_all_mappings(&connection).expect("load all").len(), 1);
    }

    // Case 3: row b is unallocated; it is deleted while row a's retry binds
    // successfully. b must be skipped without a bind attempt.
    {
        let temp = tempfile::tempdir().expect("temp directory");
        let path = temp
            .path()
            .join("restore-cross-unallocated-available.sqlite");
        let mut connection = open(&path);
        upsert_mapping(
            &mut connection,
            &mapping(
                &node_a,
                "a",
                None,
                MappingMode::Auto,
                MappingState::Unallocated,
                Some(ERROR_POOL_EXHAUSTED),
            ),
        )
        .expect("seed row a");
        upsert_mapping(
            &mut connection,
            &mapping(
                &node_b,
                "b",
                None,
                MappingMode::Auto,
                MappingState::Unallocated,
                Some(ERROR_POOL_EXHAUSTED),
            ),
        )
        .expect("seed row b");
        let (mut binder, state) =
            MutatingBinder::new(&path, 45_000, "b", BinderMutation::DeleteRow, None);
        let outcomes =
            restore_all(&mut connection, &mut binder, FULL_POOL, 82).expect("restore sweep");
        assert_eq!(outcomes.len(), 1, "deleted key must not produce an outcome");
        match &outcomes[0] {
            RowOutcome::Bound {
                mapping: first,
                handle,
            } => {
                assert_eq!(first.entry_id, "a");
                assert_eq!(first.assigned_port, Some(45_000));
                assert_eq!(handle.port, 45_000);
            }
            other => panic!("row a must be Bound: {other:?}"),
        }
        assert_eq!(
            state.attempts(),
            vec![45_000],
            "deleted key b must have zero bind attempts"
        );
        assert_eq!(state.release_count(45_000), 0);
        assert_eq!(
            state.occupied.lock().expect("occupied").clone(),
            BTreeSet::from([45_000])
        );
        assert!(
            load_mapping(&connection, &node_b, "b")
                .expect("load b")
                .is_none(),
            "deleted key must not be recreated as a fresh mapping"
        );
        assert_eq!(load_all_mappings(&connection).expect("load all").len(), 1);
        drop(outcomes);
        assert_eq!(state.release_count(45_000), 1);
    }

    // Case 4: row b is unallocated; it is deleted while row a exhausts the
    // pool. b must be skipped without a bind attempt and must not be
    // recreated as an unallocated row.
    {
        let temp = tempfile::tempdir().expect("temp directory");
        let path = temp
            .path()
            .join("restore-cross-unallocated-exhausted.sqlite");
        let mut connection = open(&path);
        upsert_mapping(
            &mut connection,
            &mapping(
                &node_a,
                "a",
                None,
                MappingMode::Auto,
                MappingState::Unallocated,
                Some(ERROR_POOL_EXHAUSTED),
            ),
        )
        .expect("seed row a");
        upsert_mapping(
            &mut connection,
            &mapping(
                &node_b,
                "b",
                None,
                MappingMode::Auto,
                MappingState::Unallocated,
                Some(ERROR_POOL_EXHAUSTED),
            ),
        )
        .expect("seed row b");
        let (mut binder, state) = MutatingBinder::new(
            &path,
            45_000,
            "b",
            BinderMutation::DeleteRow,
            Some(PortBindFailure::InUse),
        );
        let outcomes =
            restore_all(&mut connection, &mut binder, FULL_POOL, 83).expect("restore sweep");
        assert_eq!(outcomes.len(), 1, "deleted key must not produce an outcome");
        match &outcomes[0] {
            RowOutcome::Unbound { mapping: first } => {
                assert_eq!(first.entry_id, "a");
                assert_eq!(first.assigned_port, None);
                assert_eq!(first.state, MappingState::Unallocated);
                assert_eq!(first.last_error.as_deref(), Some(ERROR_POOL_EXHAUSTED));
            }
            other => panic!("row a must remain an unbound unallocated row: {other:?}"),
        }
        assert_eq!(
            state.attempts(),
            vec![45_000, 45_001, 45_002],
            "only row a may be attempted; deleted key b must have zero bind attempts"
        );
        assert!(state.occupied.lock().expect("occupied").is_empty());
        assert!(
            load_mapping(&connection, &node_b, "b")
                .expect("load b")
                .is_none(),
            "deleted key must not be recreated as an unallocated mapping"
        );
        assert_eq!(load_all_mappings(&connection).expect("load all").len(), 1);
    }
}

#[test]
fn cross_row_deletion_during_retry_unallocated_skips_deleted_keys_without_binding() {
    let node_a = node_id('a');
    let node_b = node_id('b');

    let seed_unallocated = |connection: &mut Connection| {
        upsert_mapping(
            connection,
            &mapping(
                &node_a,
                "a",
                None,
                MappingMode::Auto,
                MappingState::Unallocated,
                Some(ERROR_POOL_EXHAUSTED),
            ),
        )
        .expect("seed row a");
        upsert_mapping(
            connection,
            &mapping(
                &node_b,
                "b",
                None,
                MappingMode::Auto,
                MappingState::Unallocated,
                Some(ERROR_POOL_EXHAUSTED),
            ),
        )
        .expect("seed row b");
    };

    // Available pool: a binds 45000 and deleting b during that bind means b is
    // skipped at its own read with zero bind attempts.
    {
        let temp = tempfile::tempdir().expect("temp directory");
        let path = temp.path().join("retry-cross-available.sqlite");
        let mut connection = open(&path);
        seed_unallocated(&mut connection);
        let (mut binder, state) =
            MutatingBinder::new(&path, 45_000, "b", BinderMutation::DeleteRow, None);
        let outcomes =
            retry_unallocated(&mut connection, &mut binder, FULL_POOL, 90).expect("retry sweep");
        assert_eq!(outcomes.len(), 1);
        match &outcomes[0] {
            RowOutcome::Bound {
                mapping: first,
                handle,
            } => {
                assert_eq!(first.entry_id, "a");
                assert_eq!(first.assigned_port, Some(45_000));
                assert_eq!(handle.port, 45_000);
            }
            other => panic!("row a must be Bound: {other:?}"),
        }
        assert_eq!(
            state.attempts(),
            vec![45_000],
            "deleted key b must have zero bind attempts"
        );
        assert_eq!(state.release_count(45_000), 0);
        assert_eq!(
            state.occupied.lock().expect("occupied").clone(),
            BTreeSet::from([45_000])
        );
        assert!(
            load_mapping(&connection, &node_b, "b")
                .expect("load b")
                .is_none()
        );
        drop(outcomes);
        assert_eq!(state.release_count(45_000), 1);
    }

    // Exhausted pool: a's candidate pass fails on every port and deletes b
    // during its first attempt; b is still skipped with zero bind attempts.
    {
        let temp = tempfile::tempdir().expect("temp directory");
        let path = temp.path().join("retry-cross-exhausted.sqlite");
        let mut connection = open(&path);
        seed_unallocated(&mut connection);
        let (mut binder, state) = MutatingBinder::new(
            &path,
            45_000,
            "b",
            BinderMutation::DeleteRow,
            Some(PortBindFailure::InUse),
        );
        let outcomes =
            retry_unallocated(&mut connection, &mut binder, FULL_POOL, 91).expect("retry sweep");
        assert_eq!(outcomes.len(), 1);
        match &outcomes[0] {
            RowOutcome::Unbound { mapping: first } => {
                assert_eq!(first.entry_id, "a");
                assert_eq!(first.state, MappingState::Unallocated);
                assert_eq!(first.last_error.as_deref(), Some(ERROR_POOL_EXHAUSTED));
            }
            other => panic!("row a must remain unbound unallocated: {other:?}"),
        }
        assert_eq!(
            state.attempts(),
            vec![45_000, 45_001, 45_002],
            "only row a may be attempted; deleted key b must have zero bind attempts"
        );
        assert!(state.occupied.lock().expect("occupied").is_empty());
        assert!(
            load_mapping(&connection, &node_b, "b")
                .expect("load b")
                .is_none()
        );
        assert_eq!(load_all_mappings(&connection).expect("load all").len(), 1);
    }
}

#[test]
fn single_rebind_of_a_missing_key_still_creates_a_fresh_mapping() {
    // Single-row `rebind_mapping` keeps the documented fresh-creation rule for
    // a key with no row (distinct from the restore-only batch sweep).
    let temp = tempfile::tempdir().expect("temp directory");
    let path = temp.path().join("rebind-missing-creates.sqlite");
    let mut connection = open(&path);
    let (mut binder, state) = FakeBinder::new();
    let node_a = node_id('a');
    let outcome = rebind_mapping(&mut connection, &mut binder, FULL_POOL, &node_a, "fresh", 1)
        .expect("rebind of a missing key creates the mapping");
    match outcome {
        AutoAllocation::Bound { mapping, handle } => {
            assert_eq!(mapping.assigned_port, Some(45_000));
            assert_eq!(mapping.state, MappingState::Active);
            assert_eq!(mapping.mode, MappingMode::Auto);
            assert_eq!(handle.port, 45_000);
            drop(handle);
        }
        other => panic!("missing key must be created fresh: {other:?}"),
    }
    assert_eq!(state.attempts(), vec![45_000]);
    let stored = load_mapping(&connection, &node_a, "fresh")
        .expect("load")
        .expect("row");
    assert_eq!(stored.assigned_port, Some(45_000));
    assert_eq!(stored.state, MappingState::Active);

    // After the row is removed, batch restore has nothing to restore: it is a
    // no-op and never calls the binder (deleted keys are not recreated).
    assert!(remove_mapping(&mut connection, &node_a, "fresh").expect("remove"));
    state.clear_attempts();
    let outcomes = restore_all(&mut connection, &mut binder, FULL_POOL, 2).expect("restore");
    assert!(outcomes.is_empty());
    assert!(state.attempts().is_empty());
    assert!(
        load_mapping(&connection, &node_a, "fresh")
            .expect("load")
            .is_none()
    );
}

/// Binder wrapper that records every successful bind on a marker table so a
/// SQLite trigger can prove the bind-before-transaction ordering.
struct MarkerBinder {
    inner: FakeBinder,
    connection: Connection,
}

impl PortBinder for MarkerBinder {
    type Handle = FakeHandle;

    fn bind_loopback(&mut self, port: u16) -> Result<Self::Handle, PortBindFailure> {
        let handle = self.inner.bind_loopback(port)?;
        self.connection
            .execute(
                "INSERT OR REPLACE INTO bind_markers (port) VALUES (?1)",
                params![i64::from(port)],
            )
            .expect("record bind marker");
        Ok(handle)
    }
}

#[test]
fn set_manual_port_binds_before_the_row_transaction_and_commits_manual_row() {
    let temp = tempfile::tempdir().expect("temp directory");
    let path = temp.path().join("set-manual-order.sqlite");
    let mut connection = open(&path);
    let node_a = node_id('a');
    let (binder, state) = FakeBinder::new();
    // The old listener keeps the pool port until the new row is committed.
    state.occupy(45_000);
    upsert_mapping(
        &mut connection,
        &mapping(
            &node_a,
            "target",
            Some(45_000),
            MappingMode::Auto,
            MappingState::Active,
            None,
        ),
    )
    .expect("seed row");
    // The row transaction may only run after the binder marked the new port:
    // a commit before the bind aborts the transaction.
    connection
        .execute_batch(
            "CREATE TABLE bind_markers (port INTEGER PRIMARY KEY);
             CREATE TRIGGER require_bind_marker BEFORE UPDATE ON tcp_mappings
             WHEN NEW.entry_id = 'target'
             BEGIN
               SELECT RAISE(ABORT, 'row committed before bind')
               WHERE NOT EXISTS (
                 SELECT 1 FROM main.bind_markers WHERE port = NEW.assigned_port
               );
             END;",
        )
        .expect("install ordering trigger");
    let marker_connection = Connection::open(&path).expect("marker connection");
    let mut marker_binder = MarkerBinder {
        inner: binder,
        connection: marker_connection,
    };
    let outcome = set_manual_port(
        &mut connection,
        &mut marker_binder,
        &node_a,
        "target",
        45_001,
        7,
        false,
    )
    .expect("manual port assignment");
    match outcome {
        MappingCommandOutcome::Rebound { mapping, handle } => {
            assert_eq!(mapping.assigned_port, Some(45_001));
            assert_eq!(mapping.mode, MappingMode::Manual);
            assert_eq!(mapping.state, MappingState::Active);
            assert_eq!(mapping.last_error, None);
            assert_eq!(mapping.updated_at, 7);
            assert_eq!(handle.port, 45_001);
            drop(handle);
        }
        other => panic!("manual assignment must rebind: {other:?}"),
    }
    assert_eq!(state.attempts(), vec![45_001]);
    let stored = load_mapping(&connection, &node_a, "target")
        .expect("load")
        .expect("row");
    assert_eq!(stored.assigned_port, Some(45_001));
    assert_eq!(stored.mode, MappingMode::Manual);
    assert_eq!(stored.state, MappingState::Active);
    assert_eq!(stored.last_error, None);
    let marked: i64 = connection
        .query_row(
            "SELECT COUNT(*) FROM bind_markers WHERE port = 45001",
            [],
            |row| row.get(0),
        )
        .expect("count markers");
    assert_eq!(marked, 1, "the bind marker must predate the row update");
}

#[test]
fn set_manual_port_idempotent_on_the_listened_port_updates_mode_only() {
    let temp = tempfile::tempdir().expect("temp directory");
    let path = temp.path().join("set-manual-idempotent.sqlite");
    let mut connection = open(&path);
    let node_a = node_id('a');
    let (mut binder, state) = FakeBinder::new();
    // The listener of the row is installed on exactly this port.
    state.occupy(45_000);
    upsert_mapping(
        &mut connection,
        &mapping(
            &node_a,
            "target",
            Some(45_000),
            MappingMode::Auto,
            MappingState::Active,
            None,
        ),
    )
    .expect("seed row");
    // First call: auto -> manual, the mode update never rebinds.
    let outcome = set_manual_port(
        &mut connection,
        &mut binder,
        &node_a,
        "target",
        45_000,
        7,
        true,
    )
    .expect("idempotent manual assignment");
    match outcome {
        MappingCommandOutcome::KeptListener { mapping } => {
            assert_eq!(mapping.mode, MappingMode::Manual);
            assert_eq!(mapping.assigned_port, Some(45_000));
            assert_eq!(mapping.state, MappingState::Active);
            assert_eq!(mapping.last_error, None);
            assert_eq!(mapping.updated_at, 7);
        }
        other => panic!("auto -> manual must keep the listener: {other:?}"),
    }
    assert!(
        state.attempts().is_empty(),
        "the mode update must not rebind"
    );
    // Second call: already manual, nothing is written at all.
    let outcome = set_manual_port(
        &mut connection,
        &mut binder,
        &node_a,
        "target",
        45_000,
        99,
        true,
    )
    .expect("already manual");
    match outcome {
        MappingCommandOutcome::Unchanged { mapping } => {
            assert_eq!(mapping.mode, MappingMode::Manual);
            assert_eq!(
                mapping.updated_at, 7,
                "an already-manual row must not be rewritten"
            );
        }
        other => panic!("an already-manual row must stay unchanged: {other:?}"),
    }
    assert!(state.attempts().is_empty());
    let stored = load_mapping(&connection, &node_a, "target")
        .expect("load")
        .expect("row");
    assert_eq!(stored.updated_at, 7);
}

#[test]
fn set_manual_port_conflicts_with_another_row_without_binding() {
    let temp = tempfile::tempdir().expect("temp directory");
    let path = temp.path().join("set-manual-conflict.sqlite");
    let mut connection = open(&path);
    let node_a = node_id('a');
    let node_b = node_id('b');
    let (mut binder, state) = FakeBinder::new();
    state.occupy(45_000);
    state.occupy(45_001);
    upsert_mapping(
        &mut connection,
        &mapping(
            &node_a,
            "target",
            Some(45_000),
            MappingMode::Auto,
            MappingState::Active,
            None,
        ),
    )
    .expect("seed target");
    upsert_mapping(
        &mut connection,
        &mapping(
            &node_b,
            "other",
            Some(45_001),
            MappingMode::Auto,
            MappingState::Active,
            None,
        ),
    )
    .expect("seed owner");
    let outcome = set_manual_port(
        &mut connection,
        &mut binder,
        &node_a,
        "target",
        45_001,
        7,
        true,
    );
    assert!(
        matches!(outcome, Err(MappingCommandError::PortConflict)),
        "a port owned by another row must conflict: {outcome:?}"
    );
    assert!(
        state.attempts().is_empty(),
        "a table conflict must not reach the binder"
    );
    let stored = load_mapping(&connection, &node_a, "target")
        .expect("load")
        .expect("row");
    assert_eq!(stored.assigned_port, Some(45_000));
    assert_eq!(stored.mode, MappingMode::Auto);
    assert_eq!(stored.state, MappingState::Active);
}

#[test]
fn set_manual_port_bind_failure_preserves_the_old_row() {
    let temp = tempfile::tempdir().expect("temp directory");
    let path = temp.path().join("set-manual-bind-failure.sqlite");
    let mut connection = open(&path);
    let node_a = node_id('a');
    let (mut binder, state) = FakeBinder::new();
    // The old listener keeps the old port; the requested port is occupied.
    state.occupy(45_000);
    state.fail(45_001, PortBindFailure::InUse);
    upsert_mapping(
        &mut connection,
        &mapping(
            &node_a,
            "target",
            Some(45_000),
            MappingMode::Auto,
            MappingState::Active,
            Some("bind_failed"),
        ),
    )
    .expect("seed row");
    let outcome = set_manual_port(
        &mut connection,
        &mut binder,
        &node_a,
        "target",
        45_001,
        7,
        false,
    );
    assert!(
        matches!(outcome, Err(MappingCommandError::PortUnavailable)),
        "a failed bind must report unavailable: {outcome:?}"
    );
    assert_eq!(state.attempts(), vec![45_001]);
    let stored = load_mapping(&connection, &node_a, "target")
        .expect("load")
        .expect("row");
    assert_eq!(stored.assigned_port, Some(45_000));
    assert_eq!(stored.mode, MappingMode::Auto);
    assert_eq!(stored.state, MappingState::Active);
    assert_eq!(stored.last_error.as_deref(), Some("bind_failed"));
    let occupied = state.occupied.lock().expect("occupied").clone();
    assert!(occupied.contains(&45_000), "the old listener port is kept");
    assert!(!occupied.contains(&45_001), "the failed bind leaks no port");
}

#[test]
fn set_manual_port_transaction_failure_releases_the_fresh_handle() {
    let temp = tempfile::tempdir().expect("temp directory");
    let path = temp.path().join("set-manual-rollback.sqlite");
    let mut connection = open(&path);
    let node_a = node_id('a');
    let (mut binder, state) = FakeBinder::new();
    state.occupy(45_000);
    upsert_mapping(
        &mut connection,
        &mapping(
            &node_a,
            "target",
            Some(45_000),
            MappingMode::Auto,
            MappingState::Active,
            None,
        ),
    )
    .expect("seed row");
    connection
        .execute_batch(
            "CREATE TRIGGER fail_target_update BEFORE UPDATE ON tcp_mappings
             WHEN NEW.entry_id = 'target'
             BEGIN SELECT RAISE(ABORT, 'injected row failure'); END;",
        )
        .expect("install failure trigger");
    let outcome = set_manual_port(
        &mut connection,
        &mut binder,
        &node_a,
        "target",
        45_001,
        7,
        false,
    );
    assert!(
        matches!(outcome, Err(MappingCommandError::Storage(_))),
        "a transaction failure must surface as a storage error: {outcome:?}"
    );
    assert_eq!(
        state.release_count(45_001),
        1,
        "the fresh handle must be released after the rollback"
    );
    let occupied = state.occupied.lock().expect("occupied").clone();
    assert!(!occupied.contains(&45_001));
    let stored = load_mapping(&connection, &node_a, "target")
        .expect("load")
        .expect("row");
    assert_eq!(stored.assigned_port, Some(45_000));
    assert_eq!(stored.mode, MappingMode::Auto);
    assert_eq!(stored.state, MappingState::Active);
}

#[test]
fn set_manual_port_unique_index_race_maps_to_port_conflict() {
    let temp = tempfile::tempdir().expect("temp directory");
    let path = temp.path().join("set-manual-race.sqlite");
    let mut connection = open(&path);
    let node_a = node_id('a');
    let (mut binder, state) = FakeBinder::new();
    state.occupy(45_000);
    upsert_mapping(
        &mut connection,
        &mapping(
            &node_a,
            "target",
            Some(45_000),
            MappingMode::Auto,
            MappingState::Active,
            None,
        ),
    )
    .expect("seed row");
    // A concurrent row grabs the target port inside the transaction: the
    // partial unique index must reject the commit as a conflict.
    connection
        .execute_batch(
            "CREATE TRIGGER race_target_port BEFORE UPDATE ON tcp_mappings
             WHEN NEW.entry_id = 'target' AND NEW.assigned_port = 45001
             BEGIN
               INSERT INTO tcp_mappings
                 (source_node_id, entry_id, assigned_port, mode, state, last_error, updated_at)
               VALUES ('racer', 'race', 45001, 'auto', 'active', NULL, 0);
             END;",
        )
        .expect("install race trigger");
    let outcome = set_manual_port(
        &mut connection,
        &mut binder,
        &node_a,
        "target",
        45_001,
        7,
        false,
    );
    assert!(
        matches!(outcome, Err(MappingCommandError::PortConflict)),
        "a unique-index race must map to port conflict: {outcome:?}"
    );
    assert_eq!(
        state.release_count(45_001),
        1,
        "the fresh handle must be released after the conflict"
    );
    let stored = load_mapping(&connection, &node_a, "target")
        .expect("load")
        .expect("row");
    assert_eq!(stored.assigned_port, Some(45_000));
    assert_eq!(stored.mode, MappingMode::Auto);
    assert!(
        load_mapping(&connection, "racer", "race")
            .expect("load racer")
            .is_none(),
        "the racing row must roll back with the transaction"
    );
}

#[test]
fn manual_commands_on_a_missing_row_report_missing_without_binding() {
    let temp = tempfile::tempdir().expect("temp directory");
    let path = temp.path().join("manual-missing.sqlite");
    let mut connection = open(&path);
    let node_a = node_id('a');
    let (mut binder, state) = FakeBinder::new();
    let outcome = set_manual_port(
        &mut connection,
        &mut binder,
        &node_a,
        "gone",
        45_000,
        7,
        false,
    );
    assert!(matches!(outcome, Err(MappingCommandError::Missing)));
    let outcome = restore_auto(
        &mut connection,
        &mut binder,
        FULL_POOL,
        &node_a,
        "gone",
        7,
        false,
    );
    assert!(matches!(outcome, Err(MappingCommandError::Missing)));
    assert!(state.attempts().is_empty());
}

#[test]
fn restore_auto_keeps_an_in_pool_bound_port_and_updates_mode_only() {
    let temp = tempfile::tempdir().expect("temp directory");
    let path = temp.path().join("restore-keep.sqlite");
    let mut connection = open(&path);
    let node_a = node_id('a');
    let (mut binder, state) = FakeBinder::new();
    // A manual row inside the pool whose listener is installed and bound.
    state.occupy(45_000);
    upsert_mapping(
        &mut connection,
        &mapping(
            &node_a,
            "target",
            Some(45_000),
            MappingMode::Manual,
            MappingState::Active,
            Some("port_in_use"),
        ),
    )
    .expect("seed row");
    let outcome = restore_auto(
        &mut connection,
        &mut binder,
        FULL_POOL,
        &node_a,
        "target",
        7,
        true,
    )
    .expect("restore auto keeps the in-pool port");
    match outcome {
        MappingCommandOutcome::KeptListener { mapping } => {
            assert_eq!(mapping.mode, MappingMode::Auto);
            assert_eq!(mapping.assigned_port, Some(45_000));
            assert_eq!(mapping.state, MappingState::Active);
            assert_eq!(mapping.last_error, None);
            assert_eq!(mapping.updated_at, 7);
        }
        other => panic!("an in-pool bound port must be kept: {other:?}"),
    }
    assert!(state.attempts().is_empty(), "the keep path must not bind");
    let stored = load_mapping(&connection, &node_a, "target")
        .expect("load")
        .expect("row");
    assert_eq!(stored.mode, MappingMode::Auto);
    assert_eq!(stored.assigned_port, Some(45_000));
    assert_eq!(stored.last_error, None);
}

#[test]
fn restore_auto_out_of_pool_reallocates_from_the_pool() {
    let temp = tempfile::tempdir().expect("temp directory");
    let path = temp.path().join("restore-out-of-pool.sqlite");
    let mut connection = open(&path);
    let node_a = node_id('a');
    let (mut binder, state) = FakeBinder::new();
    // A manual row outside the pool; the old listener still holds its port.
    state.occupy(49_000);
    upsert_mapping(
        &mut connection,
        &mapping(
            &node_a,
            "target",
            Some(49_000),
            MappingMode::Manual,
            MappingState::Active,
            None,
        ),
    )
    .expect("seed row");
    let outcome = restore_auto(
        &mut connection,
        &mut binder,
        FULL_POOL,
        &node_a,
        "target",
        7,
        false,
    )
    .expect("out-of-pool restore rebinds from the pool");
    match outcome {
        MappingCommandOutcome::Rebound { mapping, handle } => {
            assert_eq!(mapping.mode, MappingMode::Auto);
            assert_eq!(mapping.assigned_port, Some(45_000));
            assert_eq!(mapping.state, MappingState::Active);
            assert_eq!(mapping.last_error, None);
            assert_eq!(handle.port, 45_000);
            drop(handle);
        }
        other => panic!("the pool port must be freshly rebound: {other:?}"),
    }
    assert_eq!(state.attempts(), vec![45_000]);
    let stored = load_mapping(&connection, &node_a, "target")
        .expect("load")
        .expect("row");
    assert_eq!(stored.mode, MappingMode::Auto);
    assert_eq!(stored.assigned_port, Some(45_000));
}

#[test]
fn restore_auto_of_an_unallocated_row_allocates_from_the_pool() {
    let temp = tempfile::tempdir().expect("temp directory");
    let path = temp.path().join("restore-unallocated.sqlite");
    let mut connection = open(&path);
    let node_a = node_id('a');
    let (mut binder, state) = FakeBinder::new();
    upsert_mapping(
        &mut connection,
        &mapping(
            &node_a,
            "target",
            None,
            MappingMode::Auto,
            MappingState::Unallocated,
            Some(ERROR_POOL_EXHAUSTED),
        ),
    )
    .expect("seed row");
    let outcome = restore_auto(
        &mut connection,
        &mut binder,
        FULL_POOL,
        &node_a,
        "target",
        7,
        false,
    )
    .expect("unallocated restore allocates");
    match outcome {
        MappingCommandOutcome::Rebound { mapping, handle } => {
            assert_eq!(mapping.mode, MappingMode::Auto);
            assert_eq!(mapping.assigned_port, Some(45_000));
            assert_eq!(mapping.state, MappingState::Active);
            assert_eq!(mapping.last_error, None);
            assert_eq!(handle.port, 45_000);
            drop(handle);
        }
        other => panic!("the unallocated row must be allocated: {other:?}"),
    }
    assert_eq!(state.attempts(), vec![45_000]);
}

#[test]
fn restore_auto_pool_exhaustion_preserves_the_old_row() {
    let temp = tempfile::tempdir().expect("temp directory");
    let path = temp.path().join("restore-exhausted.sqlite");
    let mut connection = open(&path);
    let node_a = node_id('a');
    let node_b = node_id('b');
    let node_c = node_id('c');
    let (mut binder, state) = FakeBinder::new();
    // Every pool port is owned by another row; the target keeps its manual
    // port outside the pool.
    state.occupy(45_000);
    state.occupy(45_001);
    state.occupy(45_002);
    state.occupy(49_000);
    upsert_mapping(
        &mut connection,
        &mapping(
            &node_a,
            "target",
            Some(49_000),
            MappingMode::Manual,
            MappingState::Active,
            None,
        ),
    )
    .expect("seed target");
    for (node, port) in [(&node_b, 45_000_u16), (&node_c, 45_001), (&node_a, 45_002)] {
        upsert_mapping(
            &mut connection,
            &mapping(
                node,
                "occupied",
                Some(port),
                MappingMode::Auto,
                MappingState::Active,
                None,
            ),
        )
        .expect("seed owner");
    }
    let outcome = restore_auto(
        &mut connection,
        &mut binder,
        FULL_POOL,
        &node_a,
        "target",
        7,
        false,
    );
    assert!(
        matches!(outcome, Err(MappingCommandError::PoolExhausted)),
        "an exhausted pool must report pool exhausted: {outcome:?}"
    );
    assert!(
        state.attempts().is_empty(),
        "occupied candidates are skipped without bind attempts"
    );
    let stored = load_mapping(&connection, &node_a, "target")
        .expect("load")
        .expect("row");
    assert_eq!(
        stored.assigned_port,
        Some(49_000),
        "the old row must be preserved as-is"
    );
    assert_eq!(stored.mode, MappingMode::Manual);
    assert_eq!(stored.state, MappingState::Active);
    assert_eq!(stored.last_error, None);
}

#[test]
fn restore_auto_bind_failures_exhaust_the_pool_and_preserve_the_old_row() {
    let temp = tempfile::tempdir().expect("temp directory");
    let path = temp.path().join("restore-bind-failures.sqlite");
    let mut connection = open(&path);
    let node_a = node_id('a');
    let (mut binder, state) = FakeBinder::new();
    state.fail(45_000, PortBindFailure::InUse);
    state.fail(45_001, PortBindFailure::Failed);
    state.fail(45_002, PortBindFailure::InUse);
    upsert_mapping(
        &mut connection,
        &mapping(
            &node_a,
            "target",
            Some(49_000),
            MappingMode::Manual,
            MappingState::Active,
            None,
        ),
    )
    .expect("seed row");
    let outcome = restore_auto(
        &mut connection,
        &mut binder,
        FULL_POOL,
        &node_a,
        "target",
        7,
        false,
    );
    assert!(
        matches!(outcome, Err(MappingCommandError::PoolExhausted)),
        "all candidates unbindable must report pool exhausted: {outcome:?}"
    );
    assert_eq!(state.attempts(), vec![45_000, 45_001, 45_002]);
    let stored = load_mapping(&connection, &node_a, "target")
        .expect("load")
        .expect("row");
    assert_eq!(stored.assigned_port, Some(49_000));
    assert_eq!(stored.mode, MappingMode::Manual);
    assert_eq!(stored.state, MappingState::Active);
}

#[test]
fn retry_unallocated_keys_touches_only_listed_unallocated_rows() {
    let temp = tempfile::tempdir().expect("temp directory");
    let path = temp.path().join("retry-keys.sqlite");
    let mut connection = open(&path);
    let node_a = node_id('a');
    let node_b = node_id('b');
    let (mut binder, state) = FakeBinder::new();
    state.occupy(45_002);
    upsert_mapping(
        &mut connection,
        &mapping(
            &node_a,
            "a",
            None,
            MappingMode::Auto,
            MappingState::Unallocated,
            Some(ERROR_POOL_EXHAUSTED),
        ),
    )
    .expect("seed a");
    upsert_mapping(
        &mut connection,
        &mapping(
            &node_b,
            "b",
            None,
            MappingMode::Auto,
            MappingState::Unallocated,
            Some(ERROR_POOL_EXHAUSTED),
        ),
    )
    .expect("seed b");
    upsert_mapping(
        &mut connection,
        &mapping(
            &node_a,
            "c",
            Some(45_002),
            MappingMode::Auto,
            MappingState::Active,
            None,
        ),
    )
    .expect("seed c");
    // Only the listed unallocated row gets one candidate pass.
    let outcomes = retry_unallocated_keys(
        &mut connection,
        &mut binder,
        FULL_POOL,
        &[(node_a.clone(), "a".to_owned())],
        7,
    )
    .expect("key-filtered retry");
    assert_eq!(outcomes.len(), 1);
    match outcomes.into_iter().next().expect("one outcome") {
        RowOutcome::Bound { mapping, handle } => {
            assert_eq!(mapping.entry_id, "a");
            assert_eq!(mapping.assigned_port, Some(45_000));
            assert_eq!(mapping.state, MappingState::Active);
            assert_eq!(handle.port, 45_000);
            drop(handle);
        }
        other => panic!("the listed unallocated row must be retried: {other:?}"),
    }
    assert_eq!(state.attempts(), vec![45_000]);
    let row_b = load_mapping(&connection, &node_b, "b")
        .expect("load b")
        .expect("row b");
    assert_eq!(
        row_b.state,
        MappingState::Unallocated,
        "an unlisted unallocated row must stay untouched"
    );
    let row_c = load_mapping(&connection, &node_a, "c")
        .expect("load c")
        .expect("row c");
    assert_eq!(row_c.assigned_port, Some(45_002));
    // Retrying a listed row that is not unallocated is a no-op.
    state.clear_attempts();
    let outcomes = retry_unallocated_keys(
        &mut connection,
        &mut binder,
        FULL_POOL,
        &[(node_a.clone(), "c".to_owned())],
        9,
    )
    .expect("retry of an active row");
    assert!(outcomes.is_empty());
    assert!(state.attempts().is_empty());
}

#[test]
fn tcp_fence_allows_valid_mapping_and_rejects_stale_projection_after_candidate_bind() {
    let temp = tempfile::tempdir().expect("temp directory");
    let path = temp.path().join("fence.sqlite");
    let mut connection = open(&path);
    let source = node_id('c');
    let grant = node_id('d');
    let update = DirectoryUpdate {
        node_id: source.clone(),
        node_name: "node-c".to_owned(),
        version: 1,
        entries: vec![DirectoryEntry {
            service: ServiceSummary {
                entry_id: "tcp".to_owned(),
                name: "TCP".to_owned(),
                endpoint_type: EndpointType::TcpPort,
                endpoint: None,
                group_id: "g".to_owned(),
                group_name: "G".to_owned(),
            },
            status: ServiceStatus::Unknown,
            last_updated: 0,
        }],
        grant_id: None,
    };
    let snapshot = encode_snapshot(&update).expect("encode snapshot");
    connection
        .execute(
            "INSERT INTO relations (peer, direction, state, epoch, grant_id, operation_id) VALUES (?1, 'outbound', 'active', 1, ?2, 'op')",
            params![source, grant],
        )
        .expect("seed relation");
    connection
        .execute(
            "INSERT INTO remote_directory_projections (source_node_id, node_name, version, grant_id, snapshot) VALUES (?1, 'node-c', 1, ?2, ?3)",
            params![source, grant, &snapshot],
        )
        .expect("seed projection");
    connection
        .execute(
            "INSERT INTO temp.tcp_fence_enabled (enabled) VALUES (1)",
            [],
        )
        .expect("enable fence");
    connection
        .execute(
            "INSERT INTO temp.tcp_expected_sources (source, snapshot, grant_id) VALUES (?1, ?2, ?3)",
            params![source, &snapshot, grant],
        )
        .expect("expected source");
    connection
        .execute(
            "INSERT INTO temp.tcp_expected_keys (source, entry) VALUES (?1, 'tcp')",
            [&source],
        )
        .expect("expected key");
    verify_tcp_fence_schema(&connection).expect("valid fence schema");

    // A legitimate mapping write commits with the real fence objects intact.
    let (mut binder, _state) = FakeBinder::new();
    let outcome = allocate_auto(&mut connection, &mut binder, FULL_POOL, &source, "tcp", 10)
        .expect("valid fence mapping commits");
    let AutoAllocation::Bound { mapping, handle } = outcome else {
        panic!("valid mapping must bind");
    };
    assert_eq!(mapping.assigned_port, Some(45_000));
    drop(handle);
    verify_tcp_fence_schema(&connection).expect("fence objects are retained");
    assert_eq!(
        load_mapping(&connection, &source, "tcp")
            .expect("load")
            .and_then(|row| row.assigned_port),
        Some(45_000)
    );

    // Candidate selection occurs before the write transaction; a revoked
    // projection between the two is rejected by the TEMP fence trigger. The
    // fresh candidate handle is released, no second row is committed, and the
    // previously committed valid mapping remains.
    connection
        .execute(
            "INSERT INTO temp.tcp_expected_keys (source, entry) VALUES (?1, 'tcp2')",
            [&source],
        )
        .expect("second expected key");
    struct StaleBinder {
        state: Arc<BinderState>,
        db_path: std::path::PathBuf,
        fired: bool,
    }
    impl PortBinder for StaleBinder {
        type Handle = FakeHandle;
        fn bind_loopback(&mut self, port: u16) -> Result<Self::Handle, PortBindFailure> {
            self.state.attempts.lock().expect("attempts").push(port);
            if self.state.occupied.lock().expect("occupied").insert(port) {
                if !self.fired {
                    self.fired = true;
                    let writer = Connection::open(&self.db_path).expect("stale writer");
                    writer
                        .execute(
                            "UPDATE relations SET state = 'revoked' WHERE peer = ?1",
                            params![node_id('c')],
                        )
                        .expect("revoke grant between bind and transaction");
                }
                Ok(FakeHandle {
                    port,
                    state: Arc::clone(&self.state),
                })
            } else {
                Err(PortBindFailure::InUse)
            }
        }
    }
    let stale_state = Arc::new(BinderState::default());
    let mut stale_binder = StaleBinder {
        state: Arc::clone(&stale_state),
        db_path: path.clone(),
        fired: false,
    };
    let error = allocate_auto(
        &mut connection,
        &mut stale_binder,
        FULL_POOL,
        &source,
        "tcp2",
        11,
    )
    .expect_err("stale projection must be rejected by fence");
    assert!(
        matches!(error, TcpMappingError::Sqlite(_)),
        "unexpected error: {error:?}"
    );
    assert_eq!(stale_state.attempts(), vec![45_001]);
    assert_eq!(stale_state.release_count(45_001), 1);
    assert!(
        load_mapping(&connection, &source, "tcp2")
            .expect("load")
            .is_none(),
        "rejected mapping must not be committed"
    );
    assert_eq!(
        load_mapping(&connection, &source, "tcp")
            .expect("load")
            .and_then(|row| row.assigned_port),
        Some(45_000),
        "previously committed valid mapping is preserved"
    );
    verify_tcp_fence_schema(&connection).expect("fence objects still intact");
}
