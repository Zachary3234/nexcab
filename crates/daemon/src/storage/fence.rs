//! Approved private TEMP schema for the TCP mapping connection.
//!
//! Ordinary connections must have an empty TEMP schema. Only the TCP mapping
//! connection may hold the fixed fence objects listed in [`TCP_TEMP_OBJECTS`]
//! (three TEMP tables, two TEMP triggers, and the two implicit primary-key
//! autoindexes). Unknown or extra TEMP objects are rejected; valid objects are
//! never deleted by precondition checks.

use rusqlite::Connection;

use super::StorageError;

/// Names of the approved TCP mapping TEMP objects.
pub const TCP_TEMP_OBJECTS: [&str; 7] = [
    "tcp_fence_enabled",
    "tcp_expected_sources",
    "tcp_expected_keys",
    "tcp_fence_INSERT",
    "tcp_fence_UPDATE",
    "sqlite_autoindex_tcp_expected_sources_1",
    "sqlite_autoindex_tcp_expected_keys_1",
];

/// Which TEMP schema is permitted for a connection or transaction.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TempPolicy {
    /// Ordinary connection: TEMP schema must be completely empty.
    Empty,
    /// TCP mapping connection: TEMP schema must be exactly the approved fence
    /// object set.
    TcpFence,
}

const ENABLED_DDL: &str = "CREATE TEMP TABLE tcp_fence_enabled (enabled INTEGER PRIMARY KEY)";
const ENABLED_STORED: &str = "CREATE TABLE tcp_fence_enabled (enabled INTEGER PRIMARY KEY)";
const SOURCES_DDL: &str = "CREATE TEMP TABLE tcp_expected_sources (source TEXT PRIMARY KEY, snapshot BLOB NOT NULL, grant_id TEXT NOT NULL)";
const SOURCES_STORED: &str = "CREATE TABLE tcp_expected_sources (source TEXT PRIMARY KEY, snapshot BLOB NOT NULL, grant_id TEXT NOT NULL)";
const KEYS_DDL: &str = "CREATE TEMP TABLE tcp_expected_keys (source TEXT NOT NULL, entry TEXT NOT NULL, PRIMARY KEY(source, entry))";
const KEYS_STORED: &str = "CREATE TABLE tcp_expected_keys (source TEXT NOT NULL, entry TEXT NOT NULL, PRIMARY KEY(source, entry))";

fn trigger_body(operation: &str) -> String {
    format!(
        "{operation} ON main.tcp_mappings WHEN EXISTS (SELECT 1 FROM tcp_fence_enabled) AND NOT EXISTS (SELECT 1 FROM tcp_expected_keys k JOIN tcp_expected_sources s ON s.source=k.source JOIN main.remote_directory_projections p ON p.source_node_id=s.source AND p.grant_id=s.grant_id AND p.snapshot=s.snapshot JOIN main.relations r ON r.peer=s.source AND r.direction='outbound' AND r.state='active' AND r.grant_id=s.grant_id WHERE k.source=NEW.source_node_id AND k.entry=NEW.entry_id) BEGIN SELECT RAISE(ABORT, 'stale TCP mapping projection'); END"
    )
}

fn trigger_ddl(operation: &str) -> String {
    format!(
        "CREATE TEMP TRIGGER tcp_fence_{operation} BEFORE {}",
        trigger_body(operation)
    )
}

fn trigger_stored(operation: &str) -> String {
    format!(
        "CREATE TRIGGER tcp_fence_{operation} BEFORE {}",
        trigger_body(operation)
    )
}

/// Creates the fixed TEMP fence tables and triggers on a validated TCP mapping
/// connection.
pub fn create_tcp_fence_objects(connection: &Connection) -> Result<(), StorageError> {
    let script = format!(
        "{};\n{};\n{};\n{};\n{};",
        ENABLED_DDL,
        SOURCES_DDL,
        KEYS_DDL,
        trigger_ddl("INSERT"),
        trigger_ddl("UPDATE")
    );
    connection.execute_batch(&script)?;
    Ok(())
}

/// Verifies the exact approved TCP fence temporary schema.
pub fn verify_tcp_fence_schema(connection: &Connection) -> Result<(), StorageError> {
    verify_temp_policy(connection, TempPolicy::TcpFence)
}

/// Verifies that the connection's TEMP schema matches `policy` exactly.
pub fn verify_temp_policy(connection: &Connection, policy: TempPolicy) -> Result<(), StorageError> {
    let mut statement = connection
        .prepare("SELECT type, name, tbl_name, sql FROM temp.sqlite_schema ORDER BY type, name")?;
    let rows = statement
        .query_map([], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, String>(2)?,
                row.get::<_, Option<String>>(3)?,
            ))
        })?
        .collect::<Result<Vec<_>, _>>()?;
    match policy {
        TempPolicy::Empty => {
            if rows.is_empty() {
                Ok(())
            } else {
                Err(StorageError::ConnectionConfig {
                    reason: format!(
                        "temporary schema objects are not supported: {} object(s)",
                        rows.len()
                    ),
                })
            }
        }
        TempPolicy::TcpFence => verify_tcp_fence_schema_rows(connection, &rows),
    }
}

fn verify_tcp_fence_schema_rows(
    connection: &Connection,
    rows: &[(String, String, String, Option<String>)],
) -> Result<(), StorageError> {
    if rows.len() != TCP_TEMP_OBJECTS.len() {
        return Err(StorageError::ConnectionConfig {
            reason: format!(
                "TCP mapping temporary schema must contain exactly {} approved objects, found {}",
                TCP_TEMP_OBJECTS.len(),
                rows.len()
            ),
        });
    }
    for row in rows {
        if !TCP_TEMP_OBJECTS.contains(&row.1.as_str()) {
            return Err(StorageError::ConnectionConfig {
                reason: format!("unexpected TCP mapping temporary object: {}", row.1),
            });
        }
    }
    let find = |name: &str| rows.iter().find(|row| row.1 == name);
    let expect_table = |name: &str, expected_sql: &str| -> Result<(), StorageError> {
        let Some(row) = find(name) else {
            return Err(StorageError::ConnectionConfig {
                reason: format!("approved TCP mapping temporary table is missing: {name}"),
            });
        };
        if row.0 != "table" || row.2 != name || row.3.as_deref() != Some(expected_sql) {
            return Err(StorageError::ConnectionConfig {
                reason: format!("TCP mapping temporary table definition changed: {name}"),
            });
        }
        Ok(())
    };
    expect_table("tcp_fence_enabled", ENABLED_STORED)?;
    expect_table("tcp_expected_sources", SOURCES_STORED)?;
    expect_table("tcp_expected_keys", KEYS_STORED)?;
    for operation in ["INSERT", "UPDATE"] {
        let name = format!("tcp_fence_{operation}");
        let expected = trigger_stored(operation);
        let Some(row) = find(&name) else {
            return Err(StorageError::ConnectionConfig {
                reason: format!("approved TCP mapping temporary trigger is missing: {name}"),
            });
        };
        if row.0 != "trigger" || row.2 != "tcp_mappings" || row.3.as_deref() != Some(&expected) {
            return Err(StorageError::ConnectionConfig {
                reason: format!("TCP mapping temporary trigger definition changed: {name}"),
            });
        }
    }
    verify_autoindex(
        connection,
        "tcp_expected_sources",
        "sqlite_autoindex_tcp_expected_sources_",
        &["source"],
    )?;
    verify_autoindex(
        connection,
        "tcp_expected_keys",
        "sqlite_autoindex_tcp_expected_keys_",
        &["source", "entry"],
    )?;
    verify_fence_table_columns(
        connection,
        "tcp_fence_enabled",
        &[("enabled", "INTEGER", 1)],
    )?;
    verify_fence_table_columns(
        connection,
        "tcp_expected_sources",
        &[
            ("source", "TEXT", 1),
            ("snapshot", "BLOB", 0),
            ("grant_id", "TEXT", 0),
        ],
    )?;
    verify_fence_table_columns(
        connection,
        "tcp_expected_keys",
        &[("source", "TEXT", 1), ("entry", "TEXT", 2)],
    )?;
    let enabled_index_count: i64 = connection.query_row(
        "SELECT COUNT(*) FROM pragma_index_list('tcp_fence_enabled', 'temp')",
        [],
        |row| row.get(0),
    )?;
    if enabled_index_count != 0 {
        return Err(StorageError::ConnectionConfig {
            reason: "tcp_fence_enabled must not have an explicit or implicit index".to_owned(),
        });
    }
    Ok(())
}

fn verify_autoindex(
    connection: &Connection,
    table: &str,
    prefix: &str,
    expected_keys: &[&str],
) -> Result<(), StorageError> {
    let mut statement = connection
        .prepare("SELECT name, \"unique\", origin, partial FROM pragma_index_list(?1, 'temp')")?;
    let indexes = statement
        .query_map([table], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, i64>(1)?,
                row.get::<_, String>(2)?,
                row.get::<_, i64>(3)?,
            ))
        })?
        .collect::<Result<Vec<_>, _>>()?;
    if indexes.len() != 1 {
        return Err(StorageError::ConnectionConfig {
            reason: format!("temporary table {table} must have exactly one implicit index"),
        });
    }
    let (name, unique, origin, partial) = &indexes[0];
    if !name.starts_with(prefix) || *unique != 1 || origin != "pk" || *partial != 0 {
        return Err(StorageError::ConnectionConfig {
            reason: format!("temporary table {table} implicit index metadata is invalid"),
        });
    }
    let mut key_statement = connection.prepare(
        "SELECT name, \"desc\", coll FROM pragma_index_xinfo(?1, 'temp') WHERE \"key\" = 1 ORDER BY seqno",
    )?;
    let keys = key_statement
        .query_map([name], |row| {
            Ok((
                row.get::<_, Option<String>>(0)?,
                row.get::<_, i64>(1)?,
                row.get::<_, Option<String>>(2)?,
            ))
        })?
        .collect::<Result<Vec<_>, _>>()?;
    if keys.len() != expected_keys.len()
        || keys
            .iter()
            .zip(expected_keys)
            .any(|((key, desc, coll), expected)| {
                key.as_deref() != Some(*expected)
                    || *desc != 0
                    || !coll
                        .as_deref()
                        .is_some_and(|value| value.eq_ignore_ascii_case("BINARY"))
            })
    {
        return Err(StorageError::ConnectionConfig {
            reason: format!("temporary table {table} implicit index keys are invalid"),
        });
    }
    Ok(())
}

fn verify_fence_table_columns(
    connection: &Connection,
    table: &str,
    expected: &[(&str, &str, i64)],
) -> Result<(), StorageError> {
    let mut statement = connection.prepare(
        "SELECT cid, name, type, pk, hidden FROM pragma_table_xinfo(?1, 'temp') ORDER BY cid",
    )?;
    let columns = statement
        .query_map([table], |row| {
            Ok((
                row.get::<_, i64>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, String>(2)?,
                row.get::<_, i64>(3)?,
                row.get::<_, i64>(4)?,
            ))
        })?
        .collect::<Result<Vec<_>, _>>()?;
    if columns.len() != expected.len() {
        return Err(StorageError::ConnectionConfig {
            reason: format!("temporary table {table} column count changed"),
        });
    }
    for (index, column) in columns.iter().enumerate() {
        let (cid, name, declared, pk, hidden) = column;
        let (expected_name, expected_type, expected_pk) = expected[index];
        if *cid != index as i64
            || name != expected_name
            || !declared.trim().eq_ignore_ascii_case(expected_type)
            || *pk != expected_pk
            || *hidden != 0
        {
            return Err(StorageError::ConnectionConfig {
                reason: format!("temporary table {table} column definition changed"),
            });
        }
    }
    Ok(())
}

/// Verifies all preconditions required before opening a write transaction on a
/// connection governed by `policy`.
pub fn verify_write_preconditions(
    connection: &Connection,
    policy: TempPolicy,
) -> Result<(), StorageError> {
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
    let query_only: i64 = connection.query_row("PRAGMA query_only", [], |row| row.get(0))?;
    if query_only != 0 {
        return Err(StorageError::ConnectionConfig {
            reason: "connection is still in query_only mode".to_owned(),
        });
    }
    verify_database_list(connection)?;
    verify_temp_policy(connection, policy)
}

pub(super) fn verify_database_list(connection: &Connection) -> Result<(), StorageError> {
    let mut statement = connection.prepare("PRAGMA database_list")?;
    let names = statement
        .query_map([], |row| row.get::<_, String>(1))?
        .collect::<Result<Vec<_>, _>>()?;
    for name in names {
        if name != "main" && name != "temp" {
            return Err(StorageError::ConnectionConfig {
                reason: format!("attached databases are not supported: {name}"),
            });
        }
    }
    Ok(())
}
