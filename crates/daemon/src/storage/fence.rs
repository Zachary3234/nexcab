//! Connection preconditions shared by the writer and read pool.

use rusqlite::{Connection, MAIN_DB};

use super::StorageError;

pub(super) fn configuration_error(reason: impl Into<String>) -> StorageError {
    StorageError::ConnectionConfig {
        reason: reason.into(),
    }
}

/// Ensures there are no connection-local objects that shadow the main schema.
pub fn verify_empty_temp(connection: &Connection) -> Result<(), StorageError> {
    let count: i64 =
        connection.query_row("SELECT count(*) FROM temp.sqlite_schema", [], |row| {
            row.get(0)
        })?;
    if count != 0 {
        return Err(configuration_error(format!(
            "temporary schema objects are not supported: {count} object(s)"
        )));
    }
    Ok(())
}

pub(super) fn verify_connection_mode(
    connection: &Connection,
    read_only: bool,
) -> Result<(), StorageError> {
    if !connection.is_autocommit() {
        return Err(configuration_error("connection has an active transaction"));
    }
    if connection.is_readonly(MAIN_DB)? != read_only {
        return Err(configuration_error(
            "main database open mode does not match its role",
        ));
    }
    let foreign_keys: i64 = connection.query_row("PRAGMA foreign_keys", [], |row| row.get(0))?;
    if foreign_keys != 1 {
        return Err(configuration_error("foreign key enforcement is disabled"));
    }
    let query_only: i64 = connection.query_row("PRAGMA query_only", [], |row| row.get(0))?;
    if query_only != i64::from(read_only) {
        return Err(configuration_error(
            "query_only does not match the connection role",
        ));
    }
    let mut statement = connection.prepare("PRAGMA database_list")?;
    let names = statement.query_map([], |row| row.get::<_, String>(1))?;
    for name in names {
        let name = name?;
        if name != "main" && name != "temp" {
            return Err(configuration_error(format!(
                "attached databases are not supported: {name}"
            )));
        }
    }
    verify_empty_temp(connection)
}

pub(super) fn verify_wal(connection: &Connection) -> Result<(), StorageError> {
    let mode: String = connection.query_row("PRAGMA main.journal_mode", [], |row| row.get(0))?;
    if !mode.eq_ignore_ascii_case("wal") {
        return Err(configuration_error(
            "main database must use WAL journal mode",
        ));
    }
    Ok(())
}

/// Verifies the required settings before beginning a write transaction.
pub fn verify_write_preconditions(connection: &Connection) -> Result<(), StorageError> {
    verify_connection_mode(connection, false)?;
    // In-memory connections are used by standalone stores and migration tests.
    if connection.path() != Some("") {
        verify_wal(connection)?;
    }
    let synchronous: i64 = connection.query_row("PRAGMA main.synchronous", [], |row| row.get(0))?;
    if synchronous != 2 {
        return Err(configuration_error(
            "main database must use FULL synchronous mode",
        ));
    }
    Ok(())
}
