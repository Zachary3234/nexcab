//! Versioned SQLite schema migrations for the daemon database.
//!
//! The schema version is stored in SQLite's `PRAGMA user_version` header field.
//! Every pending migration runs in its own immediate transaction together with
//! the version bump, so a failing migration rolls back all of its statements
//! and leaves the previous schema version and data intact.

use std::fmt;
use std::path::Path;

use rusqlite::{Connection, OptionalExtension, TransactionBehavior};

/// Schema version this build expects after running all migrations.
pub const SCHEMA_VERSION: u32 = 1;

const DIRECTORY_SNAPSHOTS_TABLE: &str = "directory_snapshots";

/// Columns required for reading and writing directory snapshots, with their
/// declared types and NOT NULL requirement.
const DIRECTORY_SNAPSHOTS_COLUMNS: [(&str, &str); 4] = [
    ("node_id", "TEXT"),
    ("node_name", "TEXT"),
    ("version", "INTEGER"),
    ("snapshot", "BLOB"),
];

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
}

const INITIAL_SCHEMA_SQL: &str = "\
CREATE TABLE IF NOT EXISTS directory_snapshots (
    node_id TEXT PRIMARY KEY NOT NULL,
    node_name TEXT NOT NULL,
    version INTEGER NOT NULL,
    snapshot BLOB NOT NULL
)";

/// Ordered migrations applied to every daemon database.
pub const MIGRATIONS: &[Migration] = &[Migration {
    version: 1,
    name: "initial_directory_snapshots",
    sql: INITIAL_SCHEMA_SQL,
}];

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
    /// An existing table does not match the structure required by this build.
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

/// Opens a database file and applies every pending migration.
///
/// Returns the open connection together with the resulting schema version.
pub fn open_database(path: &Path) -> Result<(Connection, u32), StorageError> {
    let mut connection = Connection::open(path)?;
    let version = migrate(&mut connection, MIGRATIONS)?;
    Ok((connection, version))
}

/// Reads the schema version stored in `PRAGMA user_version`.
pub fn schema_version(connection: &Connection) -> Result<u32, StorageError> {
    let value: i64 = connection.query_row("PRAGMA user_version", [], |row| row.get(0))?;
    u32::try_from(value).map_err(|_| StorageError::InvalidSchemaVersion { value })
}

/// Applies pending migrations in order, rolling back any failing migration.
///
/// `migrations` must contain a contiguous sequence of versions starting at 1.
/// Returns the resulting schema version.
pub fn migrate(connection: &mut Connection, migrations: &[Migration]) -> Result<u32, StorageError> {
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
    let current = schema_version(connection)?;
    if current > latest {
        return Err(StorageError::UnsupportedSchemaVersion {
            found: current,
            supported: latest,
        });
    }

    let mut applied = current;
    for migration in migrations {
        if migration.version <= current {
            continue;
        }
        let transaction = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
        transaction.execute_batch(migration.sql).map_err(|source| {
            StorageError::MigrationFailed {
                version: migration.version,
                name: migration.name,
                source,
            }
        })?;
        // Validate the required read/write structure before committing the
        // version bump; an incompatible pre-existing table rolls back here and
        // keeps its data, structure, and previous user_version untouched.
        validate_required_schema(&transaction)?;
        transaction
            .execute_batch(&format!("PRAGMA user_version = {};", migration.version))
            .map_err(|source| StorageError::MigrationFailed {
                version: migration.version,
                name: migration.name,
                source,
            })?;
        transaction.commit()?;
        applied = migration.version;
    }
    if applied >= 1 {
        // Already-versioned databases skip the migration loop, so validate the
        // required structure on every open instead of trusting user_version.
        validate_required_schema(connection)?;
    }
    Ok(applied)
}

/// Validates the table structure needed by directory snapshot reads and writes.
///
/// Supported structure boundary for `directory_snapshots`:
/// - a real table (not a view or virtual table shadow);
/// - exactly the four snapshot columns with their declared types, NOT NULL
///   constraints, and no generated or hidden columns (`PRAGMA table_xinfo`);
/// - no `CHECK` constraints in the table definition;
/// - every UNIQUE/PRIMARY KEY index must be a single-column BINARY-collated
///   constraint on `node_id` (so distinct nodes can always be written
///   independently, including with the same snapshot version); at least one
///   non-partial unique constraint on `node_id` must exist as the upsert
///   conflict target.
///
/// The validator intentionally inspects schema metadata only. Triggers,
/// non-unique indexes, column defaults (the writer supplies all four columns),
/// foreign-key enforcement (disabled on this connection), and column collation
/// on non-key columns are outside the supported structure boundary; runtime
/// write failures from such objects are handled by transaction rollback rather
/// than schema rejection.
fn validate_required_schema(connection: &Connection) -> Result<(), StorageError> {
    let table_type: Option<String> = connection
        .query_row(
            "SELECT type FROM sqlite_master WHERE name = ?1",
            [DIRECTORY_SNAPSHOTS_TABLE],
            |row| row.get(0),
        )
        .optional()?;
    match table_type.as_deref() {
        Some("table") => {}
        Some(other) => {
            return Err(incompatible(format!("expected a table, found {other}")));
        }
        None => return Err(incompatible("table is missing")),
    }

    let table_sql: Option<String> = connection
        .query_row(
            "SELECT sql FROM sqlite_master WHERE type = 'table' AND name = ?1",
            [DIRECTORY_SNAPSHOTS_TABLE],
            |row| row.get(0),
        )
        .optional()?;
    let Some(table_sql) = table_sql else {
        return Err(incompatible("table definition is missing"));
    };
    if ddl_contains_check_constraint(&table_sql) {
        return Err(incompatible("table has CHECK constraints"));
    }

    // table_xinfo reports every column including hidden/generated columns that
    // table_info omits; hidden is 0 for normal columns, 1 for hidden columns,
    // 2 for virtual generated columns, and 3 for stored generated columns.
    let mut statement = connection.prepare("PRAGMA table_xinfo(directory_snapshots)")?;
    let existing_columns = statement
        .query_map([], |row| {
            Ok(ExistingColumn {
                name: row.get(1)?,
                declared_type: row.get(2)?,
                not_null: row.get::<_, i64>(3)? != 0,
                hidden: row.get::<_, i64>(6)?,
            })
        })?
        .collect::<Result<Vec<_>, _>>()?;

    for column in &existing_columns {
        if column.hidden != 0 {
            return Err(incompatible(format!(
                "column {} is generated or hidden (hidden={})",
                column.name, column.hidden
            )));
        }
    }

    for (expected_name, expected_type) in DIRECTORY_SNAPSHOTS_COLUMNS {
        let Some(column) = existing_columns
            .iter()
            .find(|column| column.name == expected_name)
        else {
            return Err(incompatible(format!("missing column {expected_name}")));
        };
        let declared_type = column.declared_type.trim().to_ascii_uppercase();
        if declared_type != expected_type {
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
    }
    for column in &existing_columns {
        if !DIRECTORY_SNAPSHOTS_COLUMNS
            .iter()
            .any(|(name, _)| *name == column.name)
        {
            return Err(incompatible(format!("unexpected column {}", column.name)));
        }
    }

    let mut index_statement =
        connection.prepare("SELECT name, \"unique\", partial FROM pragma_index_list(?1)")?;
    let indexes = index_statement
        .query_map([DIRECTORY_SNAPSHOTS_TABLE], |row| {
            Ok(ExistingIndex {
                name: row.get(0)?,
                unique: row.get::<_, i64>(1)? != 0,
                partial: row.get::<_, i64>(2)? != 0,
            })
        })?
        .collect::<Result<Vec<_>, _>>()?;

    let mut has_conflict_target = false;
    for index in indexes {
        if !index.unique {
            // Non-unique indexes do not restrict independent snapshot writes.
            continue;
        }
        let mut columns_statement = connection.prepare(
            "SELECT name, coll FROM pragma_index_xinfo(?1) WHERE \"key\" = 1 ORDER BY seqno",
        )?;
        let columns = columns_statement
            .query_map([&index.name], |row| {
                Ok(IndexColumn {
                    name: row.get::<_, Option<String>>(0)?,
                    collation: row.get::<_, Option<String>>(1)?,
                })
            })?
            .collect::<Result<Vec<_>, _>>()?;

        let single_node_id = columns.len() == 1 && columns[0].name.as_deref() == Some("node_id");
        if !single_node_id {
            let description = if columns.is_empty() {
                "(unknown columns)".to_owned()
            } else {
                columns
                    .iter()
                    .map(|column| {
                        column
                            .name
                            .clone()
                            .unwrap_or_else(|| "(expression)".to_owned())
                    })
                    .collect::<Vec<_>>()
                    .join(", ")
            };
            return Err(incompatible(format!(
                "unsupported unique constraint {} on {}; only a single-column unique constraint on node_id is supported",
                index.name, description
            )));
        }
        let binary_collation = columns[0]
            .collation
            .as_deref()
            .is_some_and(|collation| collation.eq_ignore_ascii_case("BINARY"));
        if !binary_collation {
            return Err(incompatible(format!(
                "unique constraint {} on node_id must use BINARY collation (found {:?})",
                index.name, columns[0].collation
            )));
        }
        if !index.partial {
            has_conflict_target = true;
        }
    }
    if !has_conflict_target {
        return Err(incompatible(
            "missing single-column unique constraint on node_id",
        ));
    }
    Ok(())
}

/// Scans SQLite DDL tokens for a top-level CHECK constraint keyword, skipping
/// quoted strings/identifiers and comments.
fn ddl_contains_check_constraint(sql: &str) -> bool {
    let bytes = sql.as_bytes();
    let mut index = 0;
    while index < bytes.len() {
        match bytes[index] {
            quote @ (b'\'' | b'"' | b'`') => {
                index += 1;
                while index < bytes.len() {
                    if bytes[index] == quote {
                        if index + 1 < bytes.len() && bytes[index + 1] == quote {
                            index += 2;
                            continue;
                        }
                        index += 1;
                        break;
                    }
                    index += 1;
                }
            }
            b'[' => {
                index += 1;
                while index < bytes.len() && bytes[index] != b']' {
                    index += 1;
                }
                if index < bytes.len() {
                    index += 1;
                }
            }
            b'-' if index + 1 < bytes.len() && bytes[index + 1] == b'-' => {
                index += 2;
                while index < bytes.len() && bytes[index] != b'\n' {
                    index += 1;
                }
            }
            b'/' if index + 1 < bytes.len() && bytes[index + 1] == b'*' => {
                index += 2;
                while index + 1 < bytes.len() && !(bytes[index] == b'*' && bytes[index + 1] == b'/')
                {
                    index += 1;
                }
                index = (index + 2).min(bytes.len());
            }
            byte if byte.is_ascii_alphabetic() || byte == b'_' => {
                let start = index;
                while index < bytes.len()
                    && (bytes[index].is_ascii_alphanumeric() || bytes[index] == b'_')
                {
                    index += 1;
                }
                if sql[start..index].eq_ignore_ascii_case("check") {
                    return true;
                }
            }
            _ => index += 1,
        }
    }
    false
}

fn incompatible(reason: impl Into<String>) -> StorageError {
    StorageError::IncompatibleSchema {
        table: DIRECTORY_SNAPSHOTS_TABLE,
        reason: reason.into(),
    }
}

#[derive(Debug)]
struct ExistingColumn {
    name: String,
    declared_type: String,
    not_null: bool,
    hidden: i64,
}

#[derive(Debug)]
struct ExistingIndex {
    name: String,
    unique: bool,
    partial: bool,
}

#[derive(Debug)]
struct IndexColumn {
    name: Option<String>,
    collation: Option<String>,
}
