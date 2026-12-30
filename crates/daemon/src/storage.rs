//! Dedicated SQLite format recognition, path admission, and schema contracts.
//!
//! Offline preflight validates a clean WAL database before ownership checks
//! and write admission. Newly created databases are staged and closed before
//! publication with an exclusive hard link.

mod catalog;
mod connection;
mod contract;
mod fence;
mod migration;
pub(crate) mod scheduler;
mod snapshot;
mod template;
pub mod volume;

use std::fmt;
use std::path::PathBuf;

pub(crate) use connection::open_reader;
pub use connection::{
    DatabasePreflight, DatabaseRegistration, FileIdentity, TargetState, create_database,
    inspect_managed_wal, inspect_target, open_component_database, open_database,
    open_offline_reader, preflight_database, register_database_identity, schema_version,
    verify_component_database,
};
pub use contract::{validate_full_v1, validate_local_aliases, validate_tcp_mappings};
pub use fence::{verify_empty_temp, verify_write_preconditions};
pub use migration::{
    APPLICATION_ID, MIGRATIONS, Migration, MigrationContract, SCHEMA_VERSION, migrate,
};
pub use snapshot::{decode_snapshot, encode_snapshot};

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

pub(crate) const SELECT_ALIAS_NODE_SQL: &str =
    "SELECT node_id FROM local_aliases WHERE alias = ?1 COLLATE NOCASE";
pub(crate) const SELECT_NODE_ALIAS_SQL: &str = "SELECT alias FROM local_aliases WHERE node_id = ?1";
pub(crate) const UPSERT_NODE_ALIAS_SQL: &str = "\
INSERT INTO local_aliases (node_id, alias) VALUES (?1, ?2)
ON CONFLICT(node_id) DO UPDATE SET alias = excluded.alias WHERE alias != excluded.alias";
pub(crate) const DELETE_NODE_ALIAS_SQL: &str =
    "DELETE FROM local_aliases WHERE node_id = ?1 RETURNING alias";

/// Failures while identifying, opening, migrating, or validating the database.
#[derive(Debug)]
pub enum StorageError {
    /// SQLite operation failed.
    Sqlite(rusqlite::Error),
    /// Filesystem operation failed.
    Io(std::io::Error),
    /// An existing database was required but the target path does not exist.
    MissingDatabase {
        /// Database path that was expected to exist.
        path: PathBuf,
    },
    /// The main database path exists but is not a regular file.
    NotRegularFile {
        /// Path whose file type is not a regular file.
        path: PathBuf,
    },
    /// A companion file exists next to an existing main database.
    SidecarPresent {
        /// Companion file that was found.
        path: PathBuf,
    },
    /// A companion file exists without its main database.
    OrphanSidecar {
        /// Companion file that was found.
        path: PathBuf,
    },
    /// The main database file is zero bytes.
    EmptyDatabaseFile {
        /// Empty database path.
        path: PathBuf,
    },
    /// The main database file is shorter than a SQLite header or has an
    /// invalid magic string.
    TruncatedOrNotSqlite {
        /// Database path that failed the header check.
        path: PathBuf,
    },
    /// The SQLite header does not indicate WAL mode.
    UnsupportedJournalMode {
        /// Database path with an unsupported journal mode.
        path: PathBuf,
        /// File format write version byte at header offset 18.
        write_version: u8,
        /// File format read version byte at header offset 19.
        read_version: u8,
    },
    /// The database lacks the NexCab format marker.
    UnknownFormatMarker {
        /// Database path with the missing or wrong marker.
        path: PathBuf,
        /// Application id read from the header (0 when absent).
        found: u32,
    },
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
    /// The stored schema version is not a valid complete version number.
    InvalidSchemaVersion {
        /// Raw value read from `PRAGMA user_version` or the header.
        value: i64,
    },
    /// The database connection does not satisfy the dedicated database
    /// preconditions required by the contract.
    ConnectionConfig {
        /// Specific precondition that was not met.
        reason: String,
    },
    /// The database catalog or table does not match the storage contract.
    IncompatibleSchema {
        /// Table whose structure failed validation.
        table: &'static str,
        /// Specific structural difference that was found.
        reason: String,
    },
    /// `PRAGMA integrity_check` reported corruption or failed.
    IntegrityCheckFailed {
        /// Diagnostic result text.
        result: String,
    },
    /// The file object at the path no longer matches the preflight object.
    FileIdentityMismatch {
        /// Database path whose object identity changed.
        path: PathBuf,
    },
}

impl fmt::Display for StorageError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Sqlite(error) => write!(formatter, "SQLite storage error: {error}"),
            Self::Io(error) => write!(formatter, "storage I/O error: {error}"),
            Self::MissingDatabase { path } => write!(
                formatter,
                "database file does not exist: {}",
                path.display()
            ),
            Self::NotRegularFile { path } => write!(
                formatter,
                "database path is not a regular file: {}",
                path.display()
            ),
            Self::SidecarPresent { path } => write!(
                formatter,
                "database companion file is present and automatic recovery is not performed: {}",
                path.display()
            ),
            Self::OrphanSidecar { path } => write!(
                formatter,
                "orphan database companion file is present without a main database: {}",
                path.display()
            ),
            Self::EmptyDatabaseFile { path } => write!(
                formatter,
                "database file is empty and not recognized: {}",
                path.display()
            ),
            Self::TruncatedOrNotSqlite { path } => write!(
                formatter,
                "database file is truncated, not a SQLite database, or corrupted: {}",
                path.display()
            ),
            Self::UnsupportedJournalMode {
                path,
                write_version,
                read_version,
            } => write!(
                formatter,
                "database requires WAL mode (write={write_version}, read={read_version}): {}",
                path.display()
            ),
            Self::UnknownFormatMarker { path, found } => write!(
                formatter,
                "database format marker is missing or wrong (expected application_id 0x4E584342, found 0x{found:08X}); the file may be a prototype database or an unknown source: {}",
                path.display()
            ),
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
            Self::IntegrityCheckFailed { result } => {
                write!(formatter, "database integrity check failed: {result}")
            }
            Self::FileIdentityMismatch { path } => write!(
                formatter,
                "database file object changed after preflight: {}",
                path.display()
            ),
        }
    }
}

impl std::error::Error for StorageError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Sqlite(error) => Some(error),
            Self::Io(error) => Some(error),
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

impl From<std::io::Error> for StorageError {
    fn from(error: std::io::Error) -> Self {
        Self::Io(error)
    }
}
