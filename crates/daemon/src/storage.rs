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

mod catalog;
mod connection;
mod contract;
mod migration;
mod template;

use std::fmt;

pub use connection::{open_database, schema_version};
pub use migration::{MIGRATIONS, Migration, MigrationContract, SCHEMA_VERSION, migrate};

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
