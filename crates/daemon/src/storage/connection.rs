//! Dedicated-connection preconditions, opening, and schema version reads.

use std::path::Path;

use rusqlite::Connection;

use super::migration::{MIGRATIONS, migrate};
use super::{MAIN_SCHEMA, StorageError};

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
pub(super) fn verify_connection(connection: &Connection) -> Result<(), StorageError> {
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
