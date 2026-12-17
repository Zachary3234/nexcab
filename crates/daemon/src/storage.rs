//! Versioned SQLite schema migrations for the NexCab dedicated daemon database.
//!
//! The schema version is stored in SQLite's `PRAGMA user_version` header field.
//! Every pending migration runs in its own immediate transaction together with
//! the version bump. Each production migration carries its own schema contract
//! validator, which runs inside the transaction after the migration SQL and
//! before `PRAGMA user_version` is updated; the contract is also re-checked for
//! already-versioned databases without creating or rewriting any object.
//!
//! v1 contract (dedicated NexCab database):
//! - the connection must have foreign key enforcement enabled (read back as 1),
//!   no active transaction, no attached database other than `main`, and no
//!   temporary schema objects;
//! - the main database catalog may contain only `directory_snapshots`, its
//!   implicit `sqlite_autoindex_directory_snapshots_*` index, and confirmed
//!   SQLite internal statistics tables;
//! - `directory_snapshots` must match one of the three approved templates
//!   derived from the legacy table (inline `PRIMARY KEY`, inline
//!   `UNIQUE`, or trailing table-level `UNIQUE(node_id)`; the latter two may
//!   carry a `CONSTRAINT <name>`);
//! - column metadata (`PRAGMA table_xinfo`), foreign keys, index metadata
//!   (`PRAGMA index_xinfo`), and preparation of the real read/write statements
//!   must agree with the matched template;
//! - unsupported schemas are rejected with the original catalog, data, and
//!   `user_version` left untouched. No constraint is disabled and no database
//!   is rebuilt automatically.

use std::fmt;
use std::path::Path;

use rusqlite::{Connection, TransactionBehavior};

/// Schema version this build expects after running all migrations.
pub const SCHEMA_VERSION: u32 = 3;

const DIRECTORY_SNAPSHOTS_TABLE: &str = "directory_snapshots";
const MAIN_SCHEMA: &str = "main";

/// Shared upsert used by `DirectoryStore` and prepared by the v1 contract.
pub(crate) const UPSERT_SNAPSHOT_SQL: &str = "\
INSERT INTO directory_snapshots (node_id, node_name, version, snapshot)
VALUES (?1, ?2, ?3, ?4)
ON CONFLICT(node_id) DO UPDATE SET
    node_name = excluded.node_name,
    version = excluded.version,
    snapshot = excluded.snapshot";

/// Shared single-snapshot read statement.
pub(crate) const SELECT_SNAPSHOT_SQL: &str = "\
SELECT node_id, node_name, version, snapshot
FROM directory_snapshots WHERE node_id = ?1";

/// Shared full-snapshot read statement.
pub(crate) const SELECT_ALL_SNAPSHOTS_SQL: &str = "\
SELECT node_id, node_name, version, snapshot
FROM directory_snapshots ORDER BY node_id";

/// Shared snapshot deletion statement.
pub(crate) const DELETE_SNAPSHOT_SQL: &str = "DELETE FROM directory_snapshots WHERE node_id = ?1";

/// One versioned migration step.
#[derive(Debug, Clone, Copy)]
pub struct Migration {
    /// Schema version produced by this migration; versions must be contiguous
    /// starting at 1.
    pub version: u32,
    /// Stable descriptive name for diagnostics.
    pub name: &'static str,
    /// SQL executed inside the migration transaction.
    pub sql: &'static str,
    /// Schema contract validated inside the transaction before the version bump
    /// and re-validated for already-versioned databases. Each production
    /// version must carry its own contract; engine-only test migrations use
    /// [`MigrationContract::None`].
    pub contract: MigrationContract,
}

/// Schema contract attached to a migration version.
#[derive(Debug, Clone, Copy)]
pub enum MigrationContract {
    /// No schema contract (migration engine ordering/rollback tests only).
    None,
    /// v1 dedicated database contract for `directory_snapshots`.
    DirectorySnapshotsV1,
    /// v2 contract adding enrollment, relation, invite, operation and
    /// tombstone tables while keeping the v1 directory snapshot contract.
    EnrollmentV2,
    /// v3 contract adding directory publication, watermark and projection
    /// tables while keeping the v1 and v2 contracts.
    DirectorySyncV3,
}

const INITIAL_SCHEMA_SQL: &str = "\
CREATE TABLE IF NOT EXISTS directory_snapshots (
    node_id TEXT PRIMARY KEY NOT NULL,
    node_name TEXT NOT NULL,
    version INTEGER NOT NULL,
    snapshot BLOB NOT NULL
)";

/// v2 DDL adding directed relations, invites, enrollment operations and
/// authorization tombstones. It is additive and leaves v1 directory data
/// untouched.
const ENROLLMENT_V2_SQL: &str = "\
CREATE TABLE peers (
    node_id TEXT PRIMARY KEY NOT NULL,
    key TEXT NOT NULL,
    name TEXT NOT NULL,
    addresses TEXT NOT NULL
);
CREATE TABLE relations (
    peer TEXT NOT NULL,
    direction TEXT NOT NULL CHECK (direction IN ('outbound', 'inbound')),
    state TEXT NOT NULL CHECK (state IN ('pending', 'active', 'offline', 'revoked', 'expired', 'superseded')),
    epoch INTEGER NOT NULL CHECK (epoch >= 0),
    grant_id TEXT NOT NULL,
    operation_id TEXT NOT NULL,
    PRIMARY KEY (peer, direction)
);
CREATE TABLE invites (
    nonce_hash TEXT PRIMARY KEY NOT NULL,
    mode TEXT NOT NULL CHECK (mode IN ('outbound', 'mutual')),
    expires_at INTEGER NOT NULL,
    state TEXT NOT NULL CHECK (state IN ('pending', 'consumed', 'expired')),
    applicant TEXT,
    operation_id TEXT
);
CREATE TABLE enrollment_operations (
    id TEXT PRIMARY KEY NOT NULL,
    applicant TEXT NOT NULL,
    applicant_key TEXT NOT NULL,
    state TEXT NOT NULL CHECK (state IN ('pending', 'committed', 'revoked', 'expired', 'superseded')),
    mode TEXT NOT NULL CHECK (mode IN ('outbound', 'mutual')),
    grants TEXT NOT NULL,
    result TEXT NOT NULL,
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL
);
CREATE TABLE grant_tombstones (
    grant_id TEXT PRIMARY KEY NOT NULL,
    caller TEXT NOT NULL,
    owner TEXT NOT NULL,
    operation_id TEXT NOT NULL,
    state TEXT NOT NULL CHECK (state IN ('revoked', 'expired', 'superseded'))
)";

/// v3 DDL adding owner directory publications, per-source remote cache
/// watermarks and visible projections. It is additive and leaves v1/v2 data
/// untouched.
const DIRECTORY_SYNC_V3_SQL: &str = "\
CREATE TABLE local_directory_publications (
    node_id TEXT PRIMARY KEY NOT NULL,
    version INTEGER NOT NULL CHECK (version >= 1),
    digest TEXT NOT NULL,
    snapshot BLOB NOT NULL
);
CREATE TABLE remote_directory_watermarks (
    source_node_id TEXT PRIMARY KEY NOT NULL,
    version INTEGER NOT NULL CHECK (version >= 1),
    digest TEXT NOT NULL
);
CREATE TABLE remote_directory_projections (
    source_node_id TEXT PRIMARY KEY NOT NULL,
    node_name TEXT NOT NULL,
    version INTEGER NOT NULL CHECK (version >= 1),
    grant_id TEXT NOT NULL,
    snapshot BLOB NOT NULL
)";

/// Ordered migrations applied to every daemon database.
pub const MIGRATIONS: &[Migration] = &[
    Migration {
        version: 1,
        name: "initial_directory_snapshots",
        sql: INITIAL_SCHEMA_SQL,
        contract: MigrationContract::DirectorySnapshotsV1,
    },
    Migration {
        version: 2,
        name: "enrollment_relations_v2",
        sql: ENROLLMENT_V2_SQL,
        contract: MigrationContract::EnrollmentV2,
    },
    Migration {
        version: 3,
        name: "directory_sync_v3",
        sql: DIRECTORY_SYNC_V3_SQL,
        contract: MigrationContract::DirectorySyncV3,
    },
];

/// Failures while opening, migrating, or reading the schema version.
#[derive(Debug)]
pub enum StorageError {
    /// SQLite operation failed.
    Sqlite(rusqlite::Error),
    /// The migration list is not a contiguous sequence starting at version 1.
    InvalidMigrationSequence {
        /// Version that was found at the current position.
        version: u32,
        /// Version that was expected at the current position.
        expected: u32,
    },
    /// A migration failed and its transaction was rolled back.
    MigrationFailed {
        /// Version of the failing migration.
        version: u32,
        /// Name of the failing migration.
        name: &'static str,
        /// Underlying SQLite error.
        source: rusqlite::Error,
    },
    /// The database schema version is newer than this build supports.
    UnsupportedSchemaVersion {
        /// Version found in the database.
        found: u32,
        /// Highest version supported by this build.
        supported: u32,
    },
    /// The stored schema version is not a valid unsigned version number.
    InvalidSchemaVersion {
        /// Raw value read from `PRAGMA user_version`.
        value: i64,
    },
    /// The database connection does not satisfy the dedicated database
    /// preconditions required by the migration contract.
    ConnectionConfig {
        /// Specific precondition that was not met.
        reason: String,
    },
    /// The database catalog or table does not match a supported contract.
    IncompatibleSchema {
        /// Table whose structure failed validation.
        table: &'static str,
        /// Specific structural difference that was found.
        reason: String,
    },
}

impl fmt::Display for StorageError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Sqlite(error) => write!(formatter, "SQLite storage error: {error}"),
            Self::InvalidMigrationSequence { version, expected } => write!(
                formatter,
                "invalid migration sequence: expected version {expected}, found {version}"
            ),
            Self::MigrationFailed {
                version,
                name,
                source,
            } => write!(
                formatter,
                "migration {version} ({name}) failed and was rolled back: {source}"
            ),
            Self::UnsupportedSchemaVersion { found, supported } => write!(
                formatter,
                "database schema version {found} is newer than supported version {supported}"
            ),
            Self::InvalidSchemaVersion { value } => {
                write!(formatter, "database schema version is invalid: {value}")
            }
            Self::ConnectionConfig { reason } => {
                write!(
                    formatter,
                    "database connection configuration error: {reason}"
                )
            }
            Self::IncompatibleSchema { table, reason } => write!(
                formatter,
                "table {table} has an incompatible schema: {reason}"
            ),
        }
    }
}

impl std::error::Error for StorageError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Sqlite(error) => Some(error),
            Self::MigrationFailed { source, .. } => Some(source),
            _ => None,
        }
    }
}

impl From<rusqlite::Error> for StorageError {
    fn from(error: rusqlite::Error) -> Self {
        Self::Sqlite(error)
    }
}

/// Opens a database file with the dedicated connection settings and applies
/// every pending migration.
///
/// Foreign key enforcement is explicitly enabled outside any transaction and
/// read back before migration starts. On failure the connection is dropped.
pub fn open_database(path: &Path) -> Result<(Connection, u32), StorageError> {
    let mut connection = Connection::open(path)?;
    configure_connection(&connection)?;
    let version = migrate(&mut connection, MIGRATIONS)?;
    Ok((connection, version))
}

fn configure_connection(connection: &Connection) -> Result<(), StorageError> {
    connection.execute_batch("PRAGMA foreign_keys = ON;")?;
    let enabled: i64 = connection.query_row("PRAGMA foreign_keys", [], |row| row.get(0))?;
    if enabled != 1 {
        return Err(StorageError::ConnectionConfig {
            reason: "foreign key enforcement could not be enabled".to_owned(),
        });
    }
    Ok(())
}

/// Reads the schema version stored in `PRAGMA user_version`.
pub fn schema_version(connection: &Connection) -> Result<u32, StorageError> {
    let value: i64 = connection.query_row("PRAGMA user_version", [], |row| row.get(0))?;
    u32::try_from(value).map_err(|_| StorageError::InvalidSchemaVersion { value })
}

/// Verifies the dedicated-connection preconditions required by migrations.
///
/// The connection must be in autocommit mode (callers cannot switch foreign
/// keys inside a transaction), have foreign keys enabled (read back as 1), have
/// no attached databases other than `main`/`temp`, and hold no temporary schema
/// objects that could shadow catalog lookups.
fn verify_connection(connection: &Connection) -> Result<(), StorageError> {
    if !connection.is_autocommit() {
        return Err(StorageError::ConnectionConfig {
            reason: "connection has an active transaction".to_owned(),
        });
    }
    let foreign_keys: i64 = connection.query_row("PRAGMA foreign_keys", [], |row| row.get(0))?;
    if foreign_keys != 1 {
        return Err(StorageError::ConnectionConfig {
            reason: "foreign key enforcement is disabled (PRAGMA foreign_keys must be 1)"
                .to_owned(),
        });
    }
    let mut statement = connection.prepare("PRAGMA database_list")?;
    let database_names = statement
        .query_map([], |row| row.get::<_, String>(1))?
        .collect::<Result<Vec<_>, _>>()?;
    for name in database_names {
        if name != MAIN_SCHEMA && name != "temp" {
            return Err(StorageError::ConnectionConfig {
                reason: format!("attached databases are not supported: {name}"),
            });
        }
    }
    let temp_objects: i64 =
        connection.query_row("SELECT COUNT(*) FROM temp.sqlite_schema", [], |row| {
            row.get(0)
        })?;
    if temp_objects != 0 {
        return Err(StorageError::ConnectionConfig {
            reason: "temporary schema objects are not supported".to_owned(),
        });
    }
    Ok(())
}

/// Applies pending migrations in order, rolling back any failing migration.
///
/// `migrations` must contain a contiguous sequence of versions starting at 1.
/// The schema version and catalog are read inside a `BEGIN IMMEDIATE`
/// transaction; each pending migration executes and validates its contract
/// before the version bump is committed. Already-versioned databases run the
/// same contract validation without creating or altering any object.
///
/// Returns the resulting schema version.
pub fn migrate(connection: &mut Connection, migrations: &[Migration]) -> Result<u32, StorageError> {
    verify_connection(connection)?;

    let mut expected = 1u32;
    for migration in migrations {
        if migration.version != expected {
            return Err(StorageError::InvalidMigrationSequence {
                version: migration.version,
                expected,
            });
        }
        expected += 1;
    }
    let latest = expected - 1;

    loop {
        let transaction = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let current = schema_version(&transaction)?;
        if current > latest {
            return Err(StorageError::UnsupportedSchemaVersion {
                found: current,
                supported: latest,
            });
        }
        if current == latest {
            for migration in migrations.iter().filter(|item| item.version <= current) {
                run_contract(&transaction, migration.contract)?;
            }
            transaction.commit()?;
            return Ok(current);
        }
        let next_version = current + 1;
        let Some(migration) = migrations.iter().find(|item| item.version == next_version) else {
            return Err(StorageError::InvalidMigrationSequence {
                version: next_version,
                expected: latest,
            });
        };
        transaction.execute_batch(migration.sql).map_err(|source| {
            StorageError::MigrationFailed {
                version: migration.version,
                name: migration.name,
                source,
            }
        })?;
        run_contract(&transaction, migration.contract)?;
        transaction
            .execute_batch(&format!("PRAGMA user_version = {};", migration.version))
            .map_err(|source| StorageError::MigrationFailed {
                version: migration.version,
                name: migration.name,
                source,
            })?;
        transaction.commit()?;
        // The contract was validated inside the same transaction before the
        // version bump; do not run any rejecting check after the commit.
        if migration.version == latest {
            return Ok(latest);
        }
    }
}

fn run_contract(connection: &Connection, contract: MigrationContract) -> Result<(), StorageError> {
    match contract {
        MigrationContract::None => Ok(()),
        MigrationContract::DirectorySnapshotsV1 => validate_directory_snapshots_v1(connection),
        MigrationContract::EnrollmentV2 => validate_enrollment_v2(connection),
        MigrationContract::DirectorySyncV3 => validate_directory_sync_v3(connection),
    }
}

const V2_TABLES: [&str; 5] = [
    "peers",
    "relations",
    "invites",
    "enrollment_operations",
    "grant_tombstones",
];

const V3_TABLES: [&str; 3] = [
    "local_directory_publications",
    "remote_directory_watermarks",
    "remote_directory_projections",
];

fn is_v2_schema_object(row: &CatalogRow) -> bool {
    if row.object_type == "table" && V2_TABLES.contains(&row.name.as_str()) {
        return row.table_name == row.name;
    }
    if row.object_type == "index" && row.sql.is_none() {
        return V2_TABLES.iter().any(|table| {
            row.table_name == *table && row.name.starts_with(&format!("sqlite_autoindex_{table}_"))
        });
    }
    false
}

fn is_v3_schema_object(row: &CatalogRow) -> bool {
    if row.object_type == "table" && V3_TABLES.contains(&row.name.as_str()) {
        return row.table_name == row.name;
    }
    if row.object_type == "index" && row.sql.is_none() {
        return V3_TABLES.iter().any(|table| {
            row.table_name == *table && row.name.starts_with(&format!("sqlite_autoindex_{table}_"))
        });
    }
    false
}

fn validate_directory_sync_v3(connection: &Connection) -> Result<(), StorageError> {
    validate_enrollment_v2(connection)?;
    let catalog = load_catalog(connection)?;
    let mut seen_tables = Vec::new();
    for row in &catalog {
        if row.object_type == "table" && V3_TABLES.contains(&row.name.as_str()) {
            if row.table_name != row.name || row.sql.is_none() {
                return Err(incompatible(format!(
                    "v3 table {} has an invalid catalog entry",
                    row.name
                )));
            }
            seen_tables.push(row.name.clone());
        } else if is_v3_schema_object(row) {
            continue;
        }
    }
    for table in V3_TABLES {
        if !seen_tables.iter().any(|name| name == table) {
            return Err(incompatible(format!("v3 table {table} is missing")));
        }
    }
    validate_contract_table(
        connection,
        "local_directory_publications",
        &[
            ("node_id", "TEXT", true, 1),
            ("version", "INTEGER", true, 0),
            ("digest", "TEXT", true, 0),
            ("snapshot", "BLOB", true, 0),
        ],
    )?;
    validate_contract_table(
        connection,
        "remote_directory_watermarks",
        &[
            ("source_node_id", "TEXT", true, 1),
            ("version", "INTEGER", true, 0),
            ("digest", "TEXT", true, 0),
        ],
    )?;
    validate_contract_table(
        connection,
        "remote_directory_projections",
        &[
            ("source_node_id", "TEXT", true, 1),
            ("node_name", "TEXT", true, 0),
            ("version", "INTEGER", true, 0),
            ("grant_id", "TEXT", true, 0),
            ("snapshot", "BLOB", true, 0),
        ],
    )?;
    Ok(())
}

fn validate_enrollment_v2(connection: &Connection) -> Result<(), StorageError> {
    validate_directory_snapshots_v1(connection)?;
    let catalog = load_catalog(connection)?;
    let mut seen_tables = Vec::new();
    for row in &catalog {
        if row.object_type == "table" && V2_TABLES.contains(&row.name.as_str()) {
            if row.table_name != row.name || row.sql.is_none() {
                return Err(incompatible(format!(
                    "v2 table {} has an invalid catalog entry",
                    row.name
                )));
            }
            seen_tables.push(row.name.clone());
        } else if is_v2_schema_object(row) {
            continue;
        }
    }
    for table in V2_TABLES {
        if !seen_tables.iter().any(|name| name == table) {
            return Err(incompatible(format!("v2 table {table} is missing")));
        }
    }

    validate_contract_table(
        connection,
        "peers",
        &[
            ("node_id", "TEXT", true, 1),
            ("key", "TEXT", true, 0),
            ("name", "TEXT", true, 0),
            ("addresses", "TEXT", true, 0),
        ],
    )?;
    validate_contract_table(
        connection,
        "relations",
        &[
            ("peer", "TEXT", true, 1),
            ("direction", "TEXT", true, 2),
            ("state", "TEXT", true, 0),
            ("epoch", "INTEGER", true, 0),
            ("grant_id", "TEXT", true, 0),
            ("operation_id", "TEXT", true, 0),
        ],
    )?;
    validate_contract_table(
        connection,
        "invites",
        &[
            ("nonce_hash", "TEXT", true, 1),
            ("mode", "TEXT", true, 0),
            ("expires_at", "INTEGER", true, 0),
            ("state", "TEXT", true, 0),
            ("applicant", "TEXT", false, 0),
            ("operation_id", "TEXT", false, 0),
        ],
    )?;
    validate_contract_table(
        connection,
        "enrollment_operations",
        &[
            ("id", "TEXT", true, 1),
            ("applicant", "TEXT", true, 0),
            ("applicant_key", "TEXT", true, 0),
            ("state", "TEXT", true, 0),
            ("mode", "TEXT", true, 0),
            ("grants", "TEXT", true, 0),
            ("result", "TEXT", true, 0),
            ("created_at", "INTEGER", true, 0),
            ("updated_at", "INTEGER", true, 0),
        ],
    )?;
    validate_contract_table(
        connection,
        "grant_tombstones",
        &[
            ("grant_id", "TEXT", true, 1),
            ("caller", "TEXT", true, 0),
            ("owner", "TEXT", true, 0),
            ("operation_id", "TEXT", true, 0),
            ("state", "TEXT", true, 0),
        ],
    )?;
    Ok(())
}

fn validate_contract_table(
    connection: &Connection,
    table: &'static str,
    expected: &[(&str, &str, bool, i64)],
) -> Result<(), StorageError> {
    let mut statement = connection.prepare(
        "SELECT cid, name, type, \"notnull\", pk, hidden \
         FROM pragma_table_xinfo(?1, ?2) ORDER BY cid",
    )?;
    let columns = statement
        .query_map([table, MAIN_SCHEMA], |row| {
            Ok(TableColumn {
                cid: row.get(0)?,
                name: row.get(1)?,
                declared_type: row.get(2)?,
                not_null: row.get::<_, i64>(3)? != 0,
                pk: row.get::<_, i64>(4)?,
                hidden: row.get::<_, i64>(5)?,
            })
        })?
        .collect::<Result<Vec<_>, _>>()?;
    if columns.len() != expected.len() {
        return Err(StorageError::IncompatibleSchema {
            table,
            reason: format!(
                "expected {} columns, found {}",
                expected.len(),
                columns.len()
            ),
        });
    }
    for (index, (name, declared_type, not_null, pk)) in expected.iter().enumerate() {
        let column = &columns[index];
        if column.cid != index as i64
            || column.name != *name
            || !column
                .declared_type
                .trim()
                .eq_ignore_ascii_case(declared_type)
            || column.not_null != *not_null
            || column.pk != *pk
            || column.hidden != 0
        {
            return Err(StorageError::IncompatibleSchema {
                table,
                reason: format!("column {} does not match the schema contract", column.name),
            });
        }
    }
    let foreign_key_count: i64 = connection.query_row(
        "SELECT COUNT(*) FROM pragma_foreign_key_list(?1, ?2)",
        [table, MAIN_SCHEMA],
        |row| row.get(0),
    )?;
    if foreign_key_count != 0 {
        return Err(StorageError::IncompatibleSchema {
            table,
            reason: "table has unexpected foreign key constraints".to_owned(),
        });
    }
    Ok(())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SnapshotTemplate {
    InlinePrimaryKey,
    InlineUnique,
    TableUnique,
}

impl SnapshotTemplate {
    fn expected_pk_flag(self) -> i64 {
        match self {
            Self::InlinePrimaryKey => 1,
            Self::InlineUnique | Self::TableUnique => 0,
        }
    }

    fn expected_index_origin(self) -> &'static str {
        match self {
            Self::InlinePrimaryKey => "pk",
            Self::InlineUnique | Self::TableUnique => "u",
        }
    }
}

/// Validates the v1 contract for the dedicated database.
fn validate_directory_snapshots_v1(connection: &Connection) -> Result<(), StorageError> {
    let catalog = load_catalog(connection)?;
    let mut table_sql: Option<String> = None;
    let mut implicit_indexes: Vec<String> = Vec::new();
    for row in catalog {
        if row.object_type == "table"
            && row.name == DIRECTORY_SNAPSHOTS_TABLE
            && row.table_name == DIRECTORY_SNAPSHOTS_TABLE
        {
            let Some(sql) = row.sql else {
                return Err(incompatible("table definition is missing"));
            };
            table_sql = Some(sql);
            continue;
        }
        if row.object_type == "index"
            && row.table_name == DIRECTORY_SNAPSHOTS_TABLE
            && row.sql.is_none()
            && row
                .name
                .starts_with("sqlite_autoindex_directory_snapshots_")
        {
            implicit_indexes.push(row.name);
            continue;
        }
        if is_confirmed_sqlite_statistics_table(&row)
            || is_v2_schema_object(&row)
            || is_v3_schema_object(&row)
        {
            continue;
        }
        return Err(incompatible(format!(
            "unexpected schema object: {} {}",
            row.object_type, row.name
        )));
    }
    let Some(table_sql) = table_sql else {
        return Err(incompatible("table is missing"));
    };

    let foreign_key_count: i64 = connection.query_row(
        "SELECT COUNT(*) FROM pragma_foreign_key_list(?1, ?2)",
        [DIRECTORY_SNAPSHOTS_TABLE, MAIN_SCHEMA],
        |row| row.get(0),
    )?;
    if foreign_key_count != 0 {
        return Err(incompatible("table has foreign key constraints"));
    }

    let template = match_directory_snapshots_template(&table_sql).map_err(|reason| {
        incompatible(format!(
            "table definition does not match a supported template: {reason}"
        ))
    })?;

    validate_table_metadata(connection, template)?;
    validate_index_metadata(connection, template, &implicit_indexes)?;

    // Prepare the real read/write statements used by DirectoryStore without
    // executing any of them: this confirms that the conflict target and all
    // referenced columns resolve against the validated schema.
    for statement in [
        UPSERT_SNAPSHOT_SQL,
        SELECT_SNAPSHOT_SQL,
        SELECT_ALL_SNAPSHOTS_SQL,
        DELETE_SNAPSHOT_SQL,
    ] {
        connection.prepare(statement).map_err(|error| {
            incompatible(format!(
                "snapshot statement does not resolve against the schema: {error}"
            ))
        })?;
    }
    Ok(())
}

#[derive(Debug)]
struct CatalogRow {
    object_type: String,
    name: String,
    table_name: String,
    sql: Option<String>,
}

fn load_catalog(connection: &Connection) -> Result<Vec<CatalogRow>, StorageError> {
    let mut statement = connection
        .prepare("SELECT type, name, tbl_name, sql FROM main.sqlite_schema ORDER BY type, name")?;
    let rows = statement
        .query_map([], |row| {
            Ok(CatalogRow {
                object_type: row.get(0)?,
                name: row.get(1)?,
                table_name: row.get(2)?,
                sql: row.get(3)?,
            })
        })?
        .collect::<Result<Vec<_>, _>>()?;
    Ok(rows)
}

fn is_confirmed_sqlite_statistics_table(row: &CatalogRow) -> bool {
    let expected_sql = match row.name.as_str() {
        "sqlite_stat1" => "CREATE TABLE sqlite_stat1(tbl,idx,stat)",
        "sqlite_stat3" => "CREATE TABLE sqlite_stat3(tbl,idx,neq,nlt,ndlt,sample)",
        "sqlite_stat4" => "CREATE TABLE sqlite_stat4(tbl,idx,neq,nlt,ndlt,sample)",
        _ => return false,
    };
    row.object_type == "table"
        && row.table_name == row.name
        && row.sql.as_deref().map(str::trim) == Some(expected_sql)
}

fn validate_table_metadata(
    connection: &Connection,
    template: SnapshotTemplate,
) -> Result<(), StorageError> {
    let mut statement = connection.prepare(
        "SELECT cid, name, type, \"notnull\", pk, hidden \
         FROM pragma_table_xinfo(?1, ?2) ORDER BY cid",
    )?;
    let columns = statement
        .query_map([DIRECTORY_SNAPSHOTS_TABLE, MAIN_SCHEMA], |row| {
            Ok(TableColumn {
                cid: row.get(0)?,
                name: row.get(1)?,
                declared_type: row.get(2)?,
                not_null: row.get::<_, i64>(3)? != 0,
                pk: row.get::<_, i64>(4)?,
                hidden: row.get::<_, i64>(5)?,
            })
        })?
        .collect::<Result<Vec<_>, _>>()?;

    const EXPECTED: [(&str, &str); 4] = [
        ("node_id", "TEXT"),
        ("node_name", "TEXT"),
        ("version", "INTEGER"),
        ("snapshot", "BLOB"),
    ];
    if columns.len() != EXPECTED.len() {
        return Err(incompatible(format!(
            "expected {} columns, found {}",
            EXPECTED.len(),
            columns.len()
        )));
    }
    for (index, (expected_name, expected_type)) in EXPECTED.into_iter().enumerate() {
        let column = &columns[index];
        if column.cid != index as i64 {
            return Err(incompatible(format!(
                "column {} has unexpected cid {}",
                column.name, column.cid
            )));
        }
        if column.name != expected_name {
            return Err(incompatible(format!(
                "expected column {expected_name} at position {index}, found {}",
                column.name
            )));
        }
        let declared = column.declared_type.trim().to_ascii_uppercase();
        if declared != expected_type {
            return Err(incompatible(format!(
                "column {expected_name} has declared type {:?}, expected {expected_type}",
                column.declared_type
            )));
        }
        if !column.not_null {
            return Err(incompatible(format!(
                "column {expected_name} must be NOT NULL"
            )));
        }
        if column.hidden != 0 {
            return Err(incompatible(format!(
                "column {expected_name} is generated or hidden (hidden={})",
                column.hidden
            )));
        }
        let expected_pk = if index == 0 {
            template.expected_pk_flag()
        } else {
            0
        };
        if column.pk != expected_pk {
            return Err(incompatible(format!(
                "column {expected_name} has unexpected primary key position {}",
                column.pk
            )));
        }
    }
    Ok(())
}

fn validate_index_metadata(
    connection: &Connection,
    template: SnapshotTemplate,
    implicit_indexes: &[String],
) -> Result<(), StorageError> {
    let mut statement = connection.prepare(
        "SELECT name, \"unique\", origin, partial \
         FROM pragma_index_list(?1, ?2)",
    )?;
    let indexes = statement
        .query_map([DIRECTORY_SNAPSHOTS_TABLE, MAIN_SCHEMA], |row| {
            Ok(TableIndex {
                name: row.get(0)?,
                unique: row.get::<_, i64>(1)? != 0,
                origin: row.get(2)?,
                partial: row.get::<_, i64>(3)? != 0,
            })
        })?
        .collect::<Result<Vec<_>, _>>()?;
    if indexes.len() != 1 {
        return Err(incompatible(format!(
            "expected exactly one unique index, found {}",
            indexes.len()
        )));
    }
    let index = &indexes[0];
    if !index.unique || index.partial || index.origin != template.expected_index_origin() {
        return Err(incompatible(format!(
            "index {} does not match the matched template",
            index.name
        )));
    }
    if implicit_indexes.len() != 1 || implicit_indexes[0] != index.name {
        return Err(incompatible(
            "implicit index catalog entry does not match the table index",
        ));
    }

    let mut key_statement = connection.prepare(
        "SELECT cid, name, \"desc\", coll, \"key\" \
         FROM pragma_index_xinfo(?1, ?2) WHERE \"key\" = 1 ORDER BY seqno",
    )?;
    let keys = key_statement
        .query_map([&index.name, MAIN_SCHEMA], |row| {
            Ok(IndexKeyColumn {
                cid: row.get(0)?,
                name: row.get(1)?,
                descending: row.get::<_, i64>(2)?,
                collation: row.get(3)?,
            })
        })?
        .collect::<Result<Vec<_>, _>>()?;
    if keys.len() != 1 {
        return Err(incompatible(format!(
            "index {} must have exactly one key column",
            index.name
        )));
    }
    let key = &keys[0];
    let binary = key
        .collation
        .as_deref()
        .is_some_and(|collation| collation.eq_ignore_ascii_case("BINARY"));
    if key.cid != 0 || key.name.as_deref() != Some("node_id") || key.descending != 0 || !binary {
        return Err(incompatible(format!(
            "index {} must be a single ascending BINARY node_id key",
            index.name
        )));
    }
    Ok(())
}

#[derive(Debug)]
struct TableColumn {
    cid: i64,
    name: String,
    declared_type: String,
    not_null: bool,
    pk: i64,
    hidden: i64,
}

#[derive(Debug)]
struct TableIndex {
    name: String,
    unique: bool,
    origin: String,
    partial: bool,
}

#[derive(Debug)]
struct IndexKeyColumn {
    cid: i64,
    name: Option<String>,
    descending: i64,
    collation: Option<String>,
}

fn incompatible(reason: impl Into<String>) -> StorageError {
    StorageError::IncompatibleSchema {
        table: DIRECTORY_SNAPSHOTS_TABLE,
        reason: reason.into(),
    }
}

/// Supported SQLite keywords that cannot be used as bare constraint names.
const SQLITE_KEYWORDS: &[&str] = &[
    "ABORT",
    "ACTION",
    "ADD",
    "AFTER",
    "ALL",
    "ALTER",
    "ALWAYS",
    "ANALYZE",
    "AND",
    "AS",
    "ASC",
    "ATTACH",
    "AUTOINCREMENT",
    "BEFORE",
    "BEGIN",
    "BETWEEN",
    "BY",
    "CASCADE",
    "CASE",
    "CAST",
    "CHECK",
    "COLLATE",
    "COLUMN",
    "COMMIT",
    "CONFLICT",
    "CONSTRAINT",
    "CREATE",
    "CROSS",
    "CURRENT",
    "CURRENT_DATE",
    "CURRENT_TIME",
    "CURRENT_TIMESTAMP",
    "DATABASE",
    "DEFAULT",
    "DEFERRABLE",
    "DEFERRED",
    "DELETE",
    "DESC",
    "DETACH",
    "DISTINCT",
    "DO",
    "DROP",
    "EACH",
    "ELSE",
    "END",
    "ESCAPE",
    "EXCEPT",
    "EXCLUDE",
    "EXCLUSIVE",
    "EXISTS",
    "EXPLAIN",
    "FAIL",
    "FILTER",
    "FIRST",
    "FOLLOWING",
    "FOR",
    "FOREIGN",
    "FROM",
    "FULL",
    "GENERATED",
    "GLOB",
    "GROUP",
    "GROUPS",
    "HAVING",
    "IF",
    "IGNORE",
    "IMMEDIATE",
    "IN",
    "INDEX",
    "INDEXED",
    "INITIALLY",
    "INNER",
    "INSERT",
    "INSTEAD",
    "INTERSECT",
    "INTO",
    "IS",
    "ISNULL",
    "JOIN",
    "KEY",
    "LAST",
    "LEFT",
    "LIKE",
    "LIMIT",
    "MATCH",
    "MATERIALIZED",
    "NATURAL",
    "NO",
    "NOT",
    "NOTHING",
    "NOTNULL",
    "NULL",
    "NULLS",
    "OF",
    "OFFSET",
    "ON",
    "OR",
    "ORDER",
    "OTHERS",
    "OUTER",
    "OVER",
    "PARTITION",
    "PLAN",
    "PRAGMA",
    "PRECEDING",
    "PRIMARY",
    "QUERY",
    "RAISE",
    "RANGE",
    "RECURSIVE",
    "REFERENCES",
    "REGEXP",
    "REINDEX",
    "RELEASE",
    "RENAME",
    "REPLACE",
    "RESTRICT",
    "RETURNING",
    "RIGHT",
    "ROLLBACK",
    "ROW",
    "ROWS",
    "SAVEPOINT",
    "SELECT",
    "SET",
    "TABLE",
    "TEMP",
    "TEMPORARY",
    "THEN",
    "TIES",
    "TO",
    "TRANSACTION",
    "TRIGGER",
    "UNBOUNDED",
    "UNION",
    "UNIQUE",
    "UPDATE",
    "USING",
    "VACUUM",
    "VALUES",
    "VIEW",
    "VIRTUAL",
    "WHEN",
    "WHERE",
    "WINDOW",
    "WITH",
    "WITHOUT",
];

#[derive(Debug, Clone, PartialEq, Eq)]
enum TemplateToken {
    Word { text: String, quoted: bool },
    OpenParen,
    CloseParen,
    Comma,
}

impl TemplateToken {
    fn display(&self) -> String {
        match self {
            Self::Word { text, quoted } => {
                if *quoted {
                    format!("\"{text}\"")
                } else {
                    text.clone()
                }
            }
            Self::OpenParen => "(".to_owned(),
            Self::CloseParen => ")".to_owned(),
            Self::Comma => ",".to_owned(),
        }
    }
}

/// Tokenizes SQLite DDL, skipping whitespace, line comments, and block comments.
///
/// Double-quoted and backtick-quoted identifiers support doubled-quote escapes;
/// bracket-quoted identifiers end at the closing bracket. Single-quoted string
/// literals and unknown punctuation are rejected.
fn tokenize_template(sql: &str) -> Result<Vec<TemplateToken>, String> {
    let bytes = sql.as_bytes();
    let mut tokens = Vec::new();
    let mut index = 0;
    while index < bytes.len() {
        let byte = bytes[index];
        if byte.is_ascii_whitespace() {
            index += 1;
            continue;
        }
        if byte == b'-' && index + 1 < bytes.len() && bytes[index + 1] == b'-' {
            index += 2;
            while index < bytes.len() && bytes[index] != b'\n' {
                index += 1;
            }
            continue;
        }
        if byte == b'/' && index + 1 < bytes.len() && bytes[index + 1] == b'*' {
            index += 2;
            let mut closed = false;
            while index + 1 < bytes.len() {
                if bytes[index] == b'*' && bytes[index + 1] == b'/' {
                    index += 2;
                    closed = true;
                    break;
                }
                index += 1;
            }
            if !closed {
                return Err("unterminated block comment".to_owned());
            }
            continue;
        }
        match byte {
            b'(' => {
                tokens.push(TemplateToken::OpenParen);
                index += 1;
            }
            b')' => {
                tokens.push(TemplateToken::CloseParen);
                index += 1;
            }
            b',' => {
                tokens.push(TemplateToken::Comma);
                index += 1;
            }
            b'"' | b'`' => {
                let quote = byte;
                index += 1;
                let mut text = String::new();
                let mut closed = false;
                while index < bytes.len() {
                    if bytes[index] == quote {
                        if index + 1 < bytes.len() && bytes[index + 1] == quote {
                            text.push(quote as char);
                            index += 2;
                            continue;
                        }
                        index += 1;
                        closed = true;
                        break;
                    }
                    let character = sql[index..]
                        .chars()
                        .next()
                        .expect("index is at a character boundary");
                    text.push(character);
                    index += character.len_utf8();
                }
                if !closed {
                    return Err("unterminated quoted identifier".to_owned());
                }
                tokens.push(TemplateToken::Word { text, quoted: true });
            }
            b'[' => {
                index += 1;
                let mut text = String::new();
                let mut closed = false;
                while index < bytes.len() {
                    if bytes[index] == b']' {
                        index += 1;
                        closed = true;
                        break;
                    }
                    let character = sql[index..]
                        .chars()
                        .next()
                        .expect("index is at a character boundary");
                    text.push(character);
                    index += character.len_utf8();
                }
                if !closed {
                    return Err("unterminated bracket-quoted identifier".to_owned());
                }
                tokens.push(TemplateToken::Word { text, quoted: true });
            }
            b'\'' => return Err("single-quoted tokens are not supported".to_owned()),
            byte if byte.is_ascii_alphabetic() || byte == b'_' => {
                let start = index;
                index += 1;
                while index < bytes.len()
                    && (bytes[index].is_ascii_alphanumeric()
                        || bytes[index] == b'_'
                        || bytes[index] == b'$')
                {
                    index += 1;
                }
                tokens.push(TemplateToken::Word {
                    text: sql[start..index].to_owned(),
                    quoted: false,
                });
            }
            _ => {
                return Err(format!(
                    "unsupported token starting with {:?}",
                    byte as char
                ));
            }
        }
    }
    Ok(tokens)
}

struct TemplateCursor {
    tokens: Vec<TemplateToken>,
    position: usize,
}

impl TemplateCursor {
    fn new(tokens: Vec<TemplateToken>) -> Self {
        Self {
            tokens,
            position: 0,
        }
    }

    fn peek(&self) -> Option<&TemplateToken> {
        self.tokens.get(self.position)
    }

    fn next_display(&self) -> String {
        self.peek()
            .map(TemplateToken::display)
            .unwrap_or_else(|| "end of definition".to_owned())
    }

    fn expect_keyword(&mut self, keyword: &str) -> Result<(), String> {
        match self.peek() {
            Some(TemplateToken::Word {
                text,
                quoted: false,
            }) if text.eq_ignore_ascii_case(keyword) => {
                self.position += 1;
                Ok(())
            }
            _ => Err(format!(
                "expected keyword {keyword}, found {}",
                self.next_display()
            )),
        }
    }

    fn expect_fixed_name(&mut self, expected: &str) -> Result<(), String> {
        match self.peek() {
            Some(TemplateToken::Word { text, .. }) if text == expected => {
                self.position += 1;
                Ok(())
            }
            _ => Err(format!(
                "expected identifier {expected}, found {}",
                self.next_display()
            )),
        }
    }

    fn expect_punctuation(
        &mut self,
        token: TemplateToken,
        description: &str,
    ) -> Result<(), String> {
        if self.peek() == Some(&token) {
            self.position += 1;
            Ok(())
        } else {
            Err(format!(
                "expected {description}, found {}",
                self.next_display()
            ))
        }
    }

    fn next_is_keyword(&self, keyword: &str) -> bool {
        matches!(
            self.peek(),
            Some(TemplateToken::Word {
                text,
                quoted: false
            }) if text.eq_ignore_ascii_case(keyword)
        )
    }

    fn consume_constraint_name(&mut self) -> Result<(), String> {
        match self.peek() {
            Some(TemplateToken::Word { text, quoted }) => {
                if text.is_empty() {
                    return Err("constraint name must not be empty".to_owned());
                }
                if !quoted
                    && SQLITE_KEYWORDS
                        .iter()
                        .any(|kw| kw.eq_ignore_ascii_case(text))
                {
                    return Err(format!(
                        "constraint name cannot be a bare SQL keyword: {text}"
                    ));
                }
                self.position += 1;
                Ok(())
            }
            _ => Err(format!(
                "expected constraint name, found {}",
                self.next_display()
            )),
        }
    }

    fn finish(&self) -> Result<(), String> {
        if self.position == self.tokens.len() {
            Ok(())
        } else {
            Err(format!("unexpected trailing token {}", self.next_display()))
        }
    }
}

/// Matches a stored table definition against the three approved templates.
///
/// Fixed object names are matched case-sensitively in lower case; SQL keywords
/// and declared type names are matched ASCII case-insensitively. Quoted
/// identifiers are accepted for names (double quotes and backticks handle
/// doubled-escape sequences, brackets end at `]`); bare identifiers consume
/// `$` as a subsequent character so names like `abc$check` are not split.
fn match_directory_snapshots_template(sql: &str) -> Result<SnapshotTemplate, String> {
    let tokens = tokenize_template(sql)?;
    let mut cursor = TemplateCursor::new(tokens);

    cursor.expect_keyword("CREATE")?;
    cursor.expect_keyword("TABLE")?;
    cursor.expect_fixed_name(DIRECTORY_SNAPSHOTS_TABLE)?;
    cursor.expect_punctuation(TemplateToken::OpenParen, "(")?;
    cursor.expect_fixed_name("node_id")?;
    cursor.expect_keyword("TEXT")?;

    let template = if cursor.next_is_keyword("PRIMARY") {
        cursor.expect_keyword("PRIMARY")?;
        cursor.expect_keyword("KEY")?;
        cursor.expect_keyword("NOT")?;
        cursor.expect_keyword("NULL")?;
        SnapshotTemplate::InlinePrimaryKey
    } else {
        cursor.expect_keyword("NOT")?;
        cursor.expect_keyword("NULL")?;
        if cursor.next_is_keyword("CONSTRAINT") {
            cursor.expect_keyword("CONSTRAINT")?;
            cursor.consume_constraint_name()?;
            cursor.expect_keyword("UNIQUE")?;
            SnapshotTemplate::InlineUnique
        } else if cursor.next_is_keyword("UNIQUE") {
            cursor.expect_keyword("UNIQUE")?;
            SnapshotTemplate::InlineUnique
        } else {
            SnapshotTemplate::TableUnique
        }
    };

    cursor.expect_punctuation(TemplateToken::Comma, ",")?;
    cursor.expect_fixed_name("node_name")?;
    cursor.expect_keyword("TEXT")?;
    cursor.expect_keyword("NOT")?;
    cursor.expect_keyword("NULL")?;
    cursor.expect_punctuation(TemplateToken::Comma, ",")?;
    cursor.expect_fixed_name("version")?;
    cursor.expect_keyword("INTEGER")?;
    cursor.expect_keyword("NOT")?;
    cursor.expect_keyword("NULL")?;
    cursor.expect_punctuation(TemplateToken::Comma, ",")?;
    cursor.expect_fixed_name("snapshot")?;
    cursor.expect_keyword("BLOB")?;
    cursor.expect_keyword("NOT")?;
    cursor.expect_keyword("NULL")?;

    if template == SnapshotTemplate::TableUnique {
        cursor.expect_punctuation(TemplateToken::Comma, ",")?;
        if cursor.next_is_keyword("CONSTRAINT") {
            cursor.expect_keyword("CONSTRAINT")?;
            cursor.consume_constraint_name()?;
        }
        cursor.expect_keyword("UNIQUE")?;
        cursor.expect_punctuation(TemplateToken::OpenParen, "(")?;
        cursor.expect_fixed_name("node_id")?;
        cursor.expect_punctuation(TemplateToken::CloseParen, ")")?;
    }
    cursor.expect_punctuation(TemplateToken::CloseParen, ")")?;
    cursor.finish()?;
    Ok(template)
}

#[cfg(test)]
mod tests {
    use super::{
        MigrationContract, SnapshotTemplate, match_directory_snapshots_template, tokenize_template,
    };

    const PRIMARY_KEY_DDL: &str = "CREATE TABLE directory_snapshots (\n    node_id TEXT PRIMARY KEY NOT NULL,\n    node_name TEXT NOT NULL,\n    version INTEGER NOT NULL,\n    snapshot BLOB NOT NULL\n)";
    const INLINE_UNIQUE_DDL: &str = "CREATE TABLE directory_snapshots (\n    node_id TEXT NOT NULL UNIQUE,\n    node_name TEXT NOT NULL,\n    version INTEGER NOT NULL,\n    snapshot BLOB NOT NULL\n)";

    #[test]
    fn template_matcher_accepts_supported_ddl_variants() {
        assert_eq!(
            match_directory_snapshots_template(PRIMARY_KEY_DDL).unwrap(),
            SnapshotTemplate::InlinePrimaryKey
        );
        assert_eq!(
            match_directory_snapshots_template(INLINE_UNIQUE_DDL).unwrap(),
            SnapshotTemplate::InlineUnique
        );
        let table_unique = "create table directory_snapshots (\n    node_id TEXT NOT NULL,\n    node_name TEXT NOT NULL,\n    version INTEGER NOT NULL,\n    snapshot BLOB NOT NULL,\n    unique(node_id)\n)";
        assert_eq!(
            match_directory_snapshots_template(table_unique).unwrap(),
            SnapshotTemplate::TableUnique
        );

        let variants = [
            "CREATE TABLE directory_snapshots (node_id TEXT NOT NULL CONSTRAINT abc$check UNIQUE, node_name TEXT NOT NULL, version INTEGER NOT NULL, snapshot BLOB NOT NULL)",
            "CREATE TABLE directory_snapshots (node_id TEXT NOT NULL, node_name TEXT NOT NULL, version INTEGER NOT NULL, snapshot BLOB NOT NULL, CONSTRAINT abc$check UNIQUE(node_id))",
            "CREATE TABLE directory_snapshots (node_id TEXT NOT NULL, node_name TEXT NOT NULL, version INTEGER NOT NULL, snapshot BLOB NOT NULL, CONSTRAINT \"check\"\"name\" UNIQUE(node_id))",
            "CREATE TABLE directory_snapshots (node_id TEXT NOT NULL, node_name TEXT NOT NULL, version INTEGER NOT NULL, snapshot BLOB NOT NULL, CONSTRAINT `abc``check` UNIQUE(node_id))",
            "CREATE TABLE directory_snapshots (node_id TEXT NOT NULL, node_name TEXT NOT NULL, version INTEGER NOT NULL, snapshot BLOB NOT NULL, CONSTRAINT [abc check] UNIQUE(node_id))",
            "CREATE TABLE directory_snapshots (/* CHECK (0) */ node_id TEXT NOT NULL, -- CHECK (0)\n node_name TEXT NOT NULL, version INTEGER NOT NULL, snapshot BLOB NOT NULL, CONSTRAINT \"check\" UNIQUE(node_id))",
            "CREATE TABLE \"directory_snapshots\" (\"node_id\" TEXT NOT NULL UNIQUE, [node_name] TEXT NOT NULL, `version` INTEGER NOT NULL, \"snapshot\" BLOB NOT NULL)",
        ];
        for sql in variants {
            match_directory_snapshots_template(sql)
                .unwrap_or_else(|error| panic!("expected supported DDL {sql}: {error}"));
        }
    }

    #[test]
    fn template_matcher_rejects_unsupported_and_incomplete_markers() {
        let rejected = [
            "CREATE TABLE directory_snapshots (node_id TEXT NOT NULL CHECK (length(node_id) = 64), node_name TEXT NOT NULL, version INTEGER NOT NULL, snapshot BLOB NOT NULL)",
            "CREATE TABLE directory_snapshots (node_id TEXT NOT NULL, node_name TEXT NOT NULL CHECK (0), version INTEGER NOT NULL, snapshot BLOB NOT NULL)",
            "CREATE TABLE directory_snapshots (node_id TEXT NOT NULL, node_name TEXT NOT NULL, version INTEGER NOT NULL, snapshot BLOB NOT NULL, UNIQUE(node_id)) WITHOUT ROWID",
            "CREATE TABLE directory_snapshots (node_id TEXT NOT NULL, node_name TEXT NOT NULL, version INTEGER NOT NULL, snapshot BLOB NOT NULL) STRICT",
            "CREATE TABLE directory_snapshots (node_id TEXT NOT NULL, node_name TEXT NOT NULL, version INTEGER NOT NULL, snapshot BLOB NOT NULL, CONSTRAINT check UNIQUE(node_id))",
            "CREATE TABLE directory_snapshots (node_id TEXT NOT NULL, node_name TEXT NOT NULL, version INTEGER NOT NULL, snapshot BLOB NOT NULL, CONSTRAINT primary UNIQUE(node_id))",
            "CREATE TABLE directory_snapshots (node_id TEXT NOT NULL UNIQUE, node_name TEXT NOT NULL, version INTEGER NOT NULL, snapshot BLOB NOT NULL, FOREIGN KEY(node_id) REFERENCES owners(id))",
            "CREATE TABLE directory_snapshots (node_id TEXT COLLATE NOCASE NOT NULL UNIQUE, node_name TEXT NOT NULL, version INTEGER NOT NULL, snapshot BLOB NOT NULL)",
            "CREATE TABLE directory_snapshots (node_id TEXT NOT NULL DEFAULT 'x' UNIQUE, node_name TEXT NOT NULL, version INTEGER NOT NULL, snapshot BLOB NOT NULL)",
            "CREATE TABLE directory_snapshots (node_id TEXT PRIMARY KEY ON CONFLICT REPLACE NOT NULL, node_name TEXT NOT NULL, version INTEGER NOT NULL, snapshot BLOB NOT NULL)",
            "CREATE TABLE directory_snapshots (node_id TEXT NOT NULL UNIQUE, node_name TEXT NOT NULL, version INTEGER NOT NULL, snapshot BLOB NOT NULL) extra",
            "CREATE TABLE directory_snapshots (node_id TEXT NOT NULL UNIQUE, node_name TEXT NOT NULL, version INTEGER NOT NULL, snapshot BLOB NOT NULL);",
            "CREATE TABLE directory_snapshots (node_id TEXT NOT NULL UNIQUE, node_name TEXT NOT NULL, version INTEGER NOT NULL)",
            "CREATE TABLE directory_snapshots (node_id TEXT NOT NULL UNIQUE, node_name TEXT NOT NULL, version INTEGER NOT NULL, snapshot BLOB NOT NULL",
            "CREATE TABLE directory_snapshots (node_id TEXT NOT NULL /* unterminated comment, node_name TEXT NOT NULL, version INTEGER NOT NULL, snapshot BLOB NOT NULL)",
            "CREATE TABLE directory_snapshots (node_id TEXT NOT NULL, node_name TEXT NOT NULL, version INTEGER NOT NULL, snapshot BLOB NOT NULL, CONSTRAINT \"unterminated UNIQUE(node_id))",
            "CREATE TABLE directory_snapshots (node_id TEXT NOT NULL, node_name TEXT NOT NULL, version INTEGER NOT NULL, snapshot BLOB NOT NULL, CONSTRAINT `unterminated UNIQUE(node_id))",
            "CREATE TABLE directory_snapshots (node_id TEXT NOT NULL, node_name TEXT NOT NULL, version INTEGER NOT NULL, snapshot BLOB NOT NULL, CONSTRAINT [unterminated UNIQUE(node_id))",
            "CREATE TABLE directory_snapshots (node_id TEXT NOT NULL, node_name TEXT NOT NULL, version INTEGER NOT NULL, snapshot BLOB NOT NULL, CONSTRAINT 'abc$check' UNIQUE(node_id))",
            "CREATE TABLE directory_snapshots (node_id TEXT NOT NULL, node_name TEXT NOT NULL, version INTEGER NOT NULL, snapshot BLOB NOT NULL, CONSTRAINT 123 UNIQUE(node_id))",
            "CREATE TABLE alternative (node_id TEXT PRIMARY KEY NOT NULL, node_name TEXT NOT NULL, version INTEGER NOT NULL, snapshot BLOB NOT NULL)",
        ];
        for sql in rejected {
            assert!(
                match_directory_snapshots_template(sql).is_err(),
                "expected unsupported DDL to be rejected: {sql}"
            );
        }
        assert!(tokenize_template("CREATE TABLE t (a TEXT)").is_ok());
        assert!(matches!(MigrationContract::None, MigrationContract::None));
    }
}
