//! Versioned SQLite schema migrations for the daemon database.
//!
//! The schema version is stored in SQLite's `PRAGMA user_version` header field.
//! Every pending migration runs in its own immediate transaction together with
//! the version bump, so a failing migration rolls back all of its statements
//! and leaves the previous schema version and data intact.

use std::fmt;
use std::path::Path;

use rusqlite::{Connection, TransactionBehavior};

/// Schema version this build expects after running all migrations.
pub const SCHEMA_VERSION: u32 = 1;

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
    Ok(applied)
}
