//! Complete v1 schema contract validation.
//!
//! The contract checks the exact catalog allowlist (13 tables, their implicit
//! primary-key autoindexes, two explicit unique indexes, and confirmed
//! SQLite statistics tables), per-table DDL templates, column metadata, lack
//! of foreign keys and defaults, implicit index metadata, preparation of the
//! production read/write statements, and identity and alias data invariants.

use nexcab_core::{is_node_id, validate_alias};
use rusqlite::types::ValueRef;
use rusqlite::{Connection, OptionalExtension};

use super::catalog::{CatalogRow, is_confirmed_sqlite_statistics_table, load_catalog};
use super::migration::MigrationContract;
use super::template::{
    is_known_table, match_local_aliases_index_template, match_table_template,
    match_tcp_mapping_index_template,
};
use super::{
    DELETE_NODE_ALIAS_SQL, DELETE_SNAPSHOT_SQL, MAIN_SCHEMA, SELECT_ALIAS_NODE_SQL,
    SELECT_ALL_SNAPSHOTS_SQL, SELECT_NODE_ALIAS_SQL, SELECT_SNAPSHOT_SQL, StorageError,
    UPSERT_NODE_ALIAS_SQL, UPSERT_SNAPSHOT_SQL,
};

pub(super) const LOCAL_IDENTITY_TABLE: &str = "local_identity";
const LOCAL_ALIASES_TABLE: &str = "local_aliases";
const LOCAL_ALIASES_INDEX: &str = "local_aliases_alias_unique";
const TCP_MAPPINGS_TABLE: &str = "tcp_mappings";
const TCP_MAPPINGS_PORT_INDEX: &str = "tcp_mappings_port_unique";
const TCP_MAPPINGS_PORT_PREDICATE: &str = "assigned_portisnotnull";

const V1_TABLES: [&str; 13] = [
    "local_identity",
    LOCAL_ALIASES_TABLE,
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
];

pub(super) fn run_contract(
    connection: &Connection,
    contract: MigrationContract,
) -> Result<(), StorageError> {
    match contract {
        MigrationContract::None => Ok(()),
        MigrationContract::FullV1 => validate_full_v1(connection),
    }
}

fn static_table(name: &str) -> Option<&'static str> {
    V1_TABLES
        .iter()
        .copied()
        .find(|candidate| *candidate == name)
}

fn incompatible(table: &'static str, reason: impl Into<String>) -> StorageError {
    StorageError::IncompatibleSchema {
        table,
        reason: reason.into(),
    }
}

/// Validates the complete v1 schema and identity and alias invariants.
pub fn validate_full_v1(connection: &Connection) -> Result<(), StorageError> {
    let catalog = load_catalog(connection)?;
    for row in &catalog {
        if !is_allowed_catalog_row(row) {
            return Err(incompatible(
                static_table(&row.table_name).unwrap_or("schema"),
                format!("unexpected schema object: {} {}", row.object_type, row.name),
            ));
        }
    }
    for table in V1_TABLES {
        validate_table(connection, &catalog, table)?;
    }
    validate_tcp_mapping_index(connection, &catalog)?;
    validate_local_aliases_index(connection, &catalog)?;
    validate_identity_data(connection)?;
    validate_alias_data(connection)?;
    validate_statements(connection)?;
    Ok(())
}

/// Validates the TCP mapping layout and port uniqueness for offline maintenance.
/// Stale authorization IDs are allowed until the live coordinator reconciles them.
pub fn validate_tcp_mappings(connection: &Connection) -> Result<(), StorageError> {
    let catalog = load_catalog(connection)?;
    if catalog
        .iter()
        .any(|row| row.table_name == TCP_MAPPINGS_TABLE && !is_allowed_catalog_row(row))
    {
        return Err(incompatible(
            TCP_MAPPINGS_TABLE,
            "unexpected TCP mapping schema object",
        ));
    }
    validate_table(connection, &catalog, TCP_MAPPINGS_TABLE)?;
    validate_tcp_mapping_index(connection, &catalog)
}

/// Checks the schema, indexes, and stored rows for the local alias table.
/// A read-only maintenance connection is sufficient.
pub fn validate_local_aliases(connection: &Connection) -> Result<(), StorageError> {
    let catalog = load_catalog(connection)?;
    if catalog
        .iter()
        .any(|row| row.table_name == LOCAL_ALIASES_TABLE && !is_allowed_catalog_row(row))
    {
        return Err(incompatible(
            LOCAL_ALIASES_TABLE,
            "unexpected alias schema object",
        ));
    }
    validate_table(connection, &catalog, LOCAL_ALIASES_TABLE)?;
    validate_local_aliases_index(connection, &catalog)?;
    validate_alias_data(connection)
}

fn validate_table(
    connection: &Connection,
    catalog: &[CatalogRow],
    table: &'static str,
) -> Result<(), StorageError> {
    let table_row = catalog
        .iter()
        .find(|row| row.object_type == "table" && row.name == table && row.table_name == table);
    let Some(table_row) = table_row else {
        return Err(incompatible(table, "table is missing"));
    };
    let Some(sql) = table_row.sql.as_deref() else {
        return Err(incompatible(table, "table definition is missing"));
    };
    match_table_template(table, sql).map_err(|reason| {
        incompatible(
            table,
            format!("table definition does not match the v1 template: {reason}"),
        )
    })?;
    validate_table_columns(connection, table)?;
    validate_no_foreign_keys(connection, table)?;
    validate_implicit_index(connection, table)
}

fn is_allowed_catalog_row(row: &CatalogRow) -> bool {
    if row.object_type == "table" && is_known_table(&row.name) && row.table_name == row.name {
        return row.sql.is_some();
    }
    if row.object_type == "index" {
        if is_explicit_index(&row.table_name, &row.name) && row.sql.is_some() {
            return true;
        }
        if row.sql.is_none() {
            return V1_TABLES.iter().any(|table| {
                row.table_name == *table && row.name == format!("sqlite_autoindex_{table}_1")
            });
        }
        return false;
    }
    is_confirmed_sqlite_statistics_table(row)
}

fn is_explicit_index(table: &str, name: &str) -> bool {
    matches!(
        (table, name),
        (TCP_MAPPINGS_TABLE, TCP_MAPPINGS_PORT_INDEX) | (LOCAL_ALIASES_TABLE, LOCAL_ALIASES_INDEX)
    )
}

fn load_columns(
    connection: &Connection,
    table: &'static str,
) -> Result<Vec<TableColumn>, StorageError> {
    let mut statement = connection.prepare(
        "SELECT cid, name, type, \"notnull\", dflt_value, pk, hidden \
         FROM pragma_table_xinfo(?1, ?2) ORDER BY cid",
    )?;
    let rows = statement
        .query_map([table, MAIN_SCHEMA], |row| {
            Ok(TableColumn {
                cid: row.get(0)?,
                name: row.get(1)?,
                declared_type: row.get(2)?,
                not_null: row.get::<_, i64>(3)? != 0,
                default: row.get(4)?,
                pk: row.get(5)?,
                hidden: row.get(6)?,
            })
        })?
        .collect::<Result<Vec<_>, _>>()?;
    Ok(rows)
}

fn validate_table_columns(
    connection: &Connection,
    table: &'static str,
) -> Result<(), StorageError> {
    let expected = expected_columns(table);
    let columns = load_columns(connection, table)?;
    if columns.len() != expected.len() {
        return Err(incompatible(
            table,
            format!(
                "expected {} columns, found {}",
                expected.len(),
                columns.len()
            ),
        ));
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
            || column.default.is_some()
            || column.pk != *pk
            || column.hidden != 0
        {
            return Err(incompatible(
                table,
                format!("column {} does not match the schema contract", column.name),
            ));
        }
    }
    Ok(())
}

fn validate_no_foreign_keys(
    connection: &Connection,
    table: &'static str,
) -> Result<(), StorageError> {
    let foreign_key_count: i64 = connection.query_row(
        "SELECT COUNT(*) FROM pragma_foreign_key_list(?1, ?2)",
        [table, MAIN_SCHEMA],
        |row| row.get(0),
    )?;
    if foreign_key_count != 0 {
        return Err(incompatible(table, "table has unexpected foreign keys"));
    }
    Ok(())
}

fn validate_implicit_index(
    connection: &Connection,
    table: &'static str,
) -> Result<(), StorageError> {
    let mut statement = connection.prepare(
        "SELECT name, \"unique\", origin, partial FROM pragma_index_list(?1, ?2) ORDER BY seq",
    )?;
    let indexes = statement
        .query_map([table, MAIN_SCHEMA], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, i64>(1)?,
                row.get::<_, String>(2)?,
                row.get::<_, i64>(3)?,
            ))
        })?
        .collect::<Result<Vec<_>, _>>()?;
    let expected_auto = format!("sqlite_autoindex_{table}_1");
    for (name, unique, origin, partial) in &indexes {
        if name == &expected_auto {
            if *unique != 1 || origin != "pk" || *partial != 0 {
                return Err(incompatible(
                    table,
                    "primary key autoindex metadata is invalid",
                ));
            }
            let expected_keys: Vec<&str> = expected_columns(table)
                .iter()
                .filter(|(_, _, _, pk)| *pk > 0)
                .map(|(name, _, _, _)| *name)
                .collect();
            validate_index_keys(connection, name, table, &expected_keys, "BINARY")?;
            return Ok(());
        }
        if is_explicit_index(table, name) {
            continue;
        }
        return Err(incompatible(
            table,
            format!("unexpected index on table: {name}"),
        ));
    }
    Err(incompatible(table, "primary key implicit index is missing"))
}

fn validate_index_keys(
    connection: &Connection,
    index: &str,
    table: &'static str,
    expected_keys: &[&str],
    expected_collation: &str,
) -> Result<(), StorageError> {
    let mut statement = connection.prepare(
        "SELECT name, \"desc\", coll FROM pragma_index_xinfo(?1, ?2) WHERE \"key\" = 1 ORDER BY seqno",
    )?;
    let keys = statement
        .query_map([index, MAIN_SCHEMA], |row| {
            Ok((
                row.get::<_, Option<String>>(0)?,
                row.get::<_, i64>(1)?,
                row.get::<_, Option<String>>(2)?,
            ))
        })?
        .collect::<Result<Vec<_>, _>>()?;
    if keys.len() != expected_keys.len() {
        return Err(incompatible(table, "index key column count is invalid"));
    }
    for ((name, descending, collation), expected) in keys.iter().zip(expected_keys) {
        if name.as_deref() != Some(*expected)
            || *descending != 0
            || !collation
                .as_deref()
                .is_some_and(|value| value.eq_ignore_ascii_case(expected_collation))
        {
            return Err(incompatible(
                table,
                format!("index {index} has an invalid key definition"),
            ));
        }
    }
    Ok(())
}

fn validate_local_aliases_index(
    connection: &Connection,
    catalog: &[CatalogRow],
) -> Result<(), StorageError> {
    let definition = catalog
        .iter()
        .find(|row| row.name == LOCAL_ALIASES_INDEX && row.object_type == "index")
        .and_then(|row| row.sql.as_deref())
        .ok_or_else(|| incompatible(LOCAL_ALIASES_TABLE, "alias index is missing"))?;
    match_local_aliases_index_template(definition)
        .map_err(|reason| incompatible(LOCAL_ALIASES_TABLE, reason))?;
    let metadata = connection
        .query_row(
            "SELECT \"unique\", origin, partial FROM pragma_index_list(?1, ?2) WHERE name = ?3",
            [LOCAL_ALIASES_TABLE, MAIN_SCHEMA, LOCAL_ALIASES_INDEX],
            |row| {
                Ok((
                    row.get::<_, i64>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, i64>(2)?,
                ))
            },
        )
        .optional()?;
    if !matches!(metadata, Some((1, ref origin, 0)) if origin == "c") {
        return Err(incompatible(
            LOCAL_ALIASES_TABLE,
            "alias index must be an explicit non-partial unique index",
        ));
    }
    validate_index_keys(
        connection,
        LOCAL_ALIASES_INDEX,
        LOCAL_ALIASES_TABLE,
        &["alias"],
        "NOCASE",
    )
}

fn validate_tcp_mapping_index(
    connection: &Connection,
    catalog: &[CatalogRow],
) -> Result<(), StorageError> {
    let mut statement = connection
        .prepare("SELECT name, \"unique\", origin, partial FROM pragma_index_list(?1, ?2)")?;
    let indexes = statement
        .query_map([TCP_MAPPINGS_TABLE, MAIN_SCHEMA], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, i64>(1)?,
                row.get::<_, String>(2)?,
                row.get::<_, i64>(3)?,
            ))
        })?
        .collect::<Result<Vec<_>, _>>()?;
    let Some((_, unique, origin, partial)) = indexes
        .iter()
        .find(|(name, _, _, _)| name == TCP_MAPPINGS_PORT_INDEX)
    else {
        return Err(incompatible(
            "tcp_mappings",
            "unique index tcp_mappings_port_unique is missing",
        ));
    };
    if *unique != 1 || *partial != 1 || origin != "c" {
        return Err(incompatible(
            "tcp_mappings",
            "index tcp_mappings_port_unique must be a partial unique index",
        ));
    }
    let mut column_statement =
        connection.prepare("SELECT name FROM pragma_index_info(?1, ?2) ORDER BY seqno")?;
    let columns = column_statement
        .query_map([TCP_MAPPINGS_PORT_INDEX, MAIN_SCHEMA], |row| {
            row.get::<_, String>(0)
        })?
        .collect::<Result<Vec<_>, _>>()?;
    if columns != ["assigned_port".to_owned()] {
        return Err(incompatible(
            "tcp_mappings",
            "index tcp_mappings_port_unique must cover exactly assigned_port",
        ));
    }
    let index_sql = catalog
        .iter()
        .find(|row| row.object_type == "index" && row.name == TCP_MAPPINGS_PORT_INDEX)
        .and_then(|row| row.sql.as_deref())
        .ok_or_else(|| {
            incompatible(
                "tcp_mappings",
                "index tcp_mappings_port_unique has no schema definition",
            )
        })?;
    match_tcp_mapping_index_template(index_sql).map_err(|reason| {
        incompatible(
            "tcp_mappings",
            format!("index tcp_mappings_port_unique definition mismatch: {reason}"),
        )
    })?;
    match normalized_partial_predicate(index_sql) {
        Some(predicate) if predicate == TCP_MAPPINGS_PORT_PREDICATE => {}
        _ => {
            return Err(incompatible(
                "tcp_mappings",
                "index tcp_mappings_port_unique must be partial WHERE assigned_port IS NOT NULL",
            ));
        }
    }
    Ok(())
}

fn normalized_partial_predicate(definition: &str) -> Option<String> {
    let lower = definition.to_ascii_lowercase();
    let bytes = lower.as_bytes();
    let mut search_from = 0usize;
    while let Some(offset) = lower[search_from..].find("where") {
        let start = search_from + offset;
        let end = start + "where".len();
        let before_boundary =
            start == 0 || !(bytes[start - 1].is_ascii_alphanumeric() || bytes[start - 1] == b'_');
        let after_boundary =
            end >= bytes.len() || !(bytes[end].is_ascii_alphanumeric() || bytes[end] == b'_');
        if before_boundary && after_boundary {
            return Some(
                lower[end..]
                    .chars()
                    .filter(|ch| {
                        !ch.is_whitespace() && !matches!(ch, '"' | '`' | '[' | ']' | '(' | ')')
                    })
                    .collect(),
            );
        }
        search_from = end;
    }
    None
}

/// Reads the single validated `local_identity.node_id` row.
pub(super) fn validate_identity_data(connection: &Connection) -> Result<String, StorageError> {
    let mut statement = connection.prepare("SELECT node_id FROM local_identity")?;
    let mut rows = statement.query([])?;
    let mut values: Vec<Option<Vec<u8>>> = Vec::new();
    while let Some(row) = rows.next()? {
        match row.get_ref(0)? {
            ValueRef::Text(bytes) => values.push(Some(bytes.to_vec())),
            _ => values.push(None),
        }
    }
    if values.len() != 1 {
        return Err(incompatible(
            LOCAL_IDENTITY_TABLE,
            format!("expected exactly one identity row, found {}", values.len()),
        ));
    }
    let Some(Some(bytes)) = values.first() else {
        return Err(incompatible(
            LOCAL_IDENTITY_TABLE,
            "node_id must be stored as text",
        ));
    };
    let Ok(text) = std::str::from_utf8(bytes) else {
        return Err(incompatible(LOCAL_IDENTITY_TABLE, "node_id is not UTF-8"));
    };
    if text.len() != 64
        || !text
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    {
        return Err(incompatible(
            LOCAL_IDENTITY_TABLE,
            "node_id must be 64 lowercase hexadecimal characters",
        ));
    }
    Ok(text.to_owned())
}

/// Reads and validates the persisted identity node id.
pub(super) fn local_identity_node_id(connection: &Connection) -> Result<String, StorageError> {
    validate_identity_data(connection)
}

fn validate_alias_data(connection: &Connection) -> Result<(), StorageError> {
    let mut statement = connection.prepare("SELECT node_id, alias FROM local_aliases")?;
    let mut rows = statement.query([])?;
    while let Some(row) = rows.next()? {
        let (ValueRef::Text(node_id), ValueRef::Text(alias)) = (row.get_ref(0)?, row.get_ref(1)?)
        else {
            return Err(incompatible(
                LOCAL_ALIASES_TABLE,
                "node_id and alias must be text",
            ));
        };
        if !std::str::from_utf8(node_id).is_ok_and(is_node_id) {
            return Err(incompatible(
                LOCAL_ALIASES_TABLE,
                "alias target is not a full node id",
            ));
        }
        if !std::str::from_utf8(alias).is_ok_and(|alias| validate_alias(alias).is_ok()) {
            return Err(incompatible(LOCAL_ALIASES_TABLE, "stored alias is invalid"));
        }
    }
    Ok(())
}

fn validate_statements(connection: &Connection) -> Result<(), StorageError> {
    let statements: [(&'static str, &[&str]); 13] = [
        (
            "local_identity",
            &[
                "INSERT INTO local_identity (node_id) VALUES (?1)",
                "SELECT node_id FROM local_identity",
                "UPDATE local_identity SET node_id = ?1",
            ],
        ),
        (
            LOCAL_ALIASES_TABLE,
            &[
                SELECT_ALIAS_NODE_SQL,
                SELECT_NODE_ALIAS_SQL,
                UPSERT_NODE_ALIAS_SQL,
                DELETE_NODE_ALIAS_SQL,
            ],
        ),
        (
            "directory_snapshots",
            &[
                UPSERT_SNAPSHOT_SQL,
                SELECT_SNAPSHOT_SQL,
                SELECT_ALL_SNAPSHOTS_SQL,
                DELETE_SNAPSHOT_SQL,
            ],
        ),
        (
            "peers",
            &[
                "INSERT INTO peers (node_id, key, name, addresses) VALUES (?1, ?2, ?3, ?4) ON CONFLICT(node_id) DO UPDATE SET key = excluded.key, addresses = excluded.addresses",
                "SELECT key, addresses FROM peers WHERE node_id = ?1",
                "SELECT name FROM peers WHERE node_id = ?1",
                "UPDATE peers SET name = ?2 WHERE node_id = ?1",
            ],
        ),
        (
            "relations",
            &[
                "SELECT peer, direction, state, epoch, grant_id, operation_id FROM relations WHERE peer = ?1 AND direction = ?2",
                "SELECT state FROM relations WHERE peer = ?1 AND direction = ?2 AND state = 'active'",
                "SELECT MAX(epoch) FROM relations WHERE peer = ?1 AND direction = ?2",
                "INSERT INTO relations (peer, direction, state, epoch, grant_id, operation_id) VALUES (?1, ?2, ?3, ?4, ?5, ?6) ON CONFLICT(peer, direction) DO UPDATE SET state = excluded.state, epoch = excluded.epoch, grant_id = excluded.grant_id, operation_id = excluded.operation_id",
                "UPDATE relations SET state = 'revoked', epoch = epoch + 1 WHERE peer = ?1 AND direction = ?2 AND grant_id = ?3",
                "UPDATE relations SET state = 'expired' WHERE peer = ?1 AND direction = ?2 AND state = 'pending'",
            ],
        ),
        (
            "invites",
            &[
                "INSERT INTO invites (nonce_hash, mode, expires_at, state, applicant, operation_id) VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                "SELECT nonce_hash, mode, expires_at, state, applicant, operation_id FROM invites WHERE nonce_hash = ?1",
                "UPDATE invites SET state = 'consumed', applicant = ?2, operation_id = ?3 WHERE nonce_hash = ?1",
                "UPDATE invites SET state = 'expired' WHERE state = 'pending' AND expires_at <= ?1",
                "DELETE FROM invites WHERE state = 'expired' AND expires_at <= ?1",
            ],
        ),
        (
            "enrollment_operations",
            &[
                "INSERT INTO enrollment_operations (id, applicant, applicant_key, state, mode, grants, result, created_at, updated_at) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9) ON CONFLICT(id) DO UPDATE SET state = excluded.state, grants = excluded.grants, result = excluded.result, updated_at = excluded.updated_at",
                "SELECT id, applicant, applicant_key, state, mode, grants, result, created_at, updated_at FROM enrollment_operations WHERE id = ?1",
                "UPDATE enrollment_operations SET state = ?2, grants = ?3, result = ?4, updated_at = ?5 WHERE id = ?1",
                "DELETE FROM enrollment_operations WHERE id = ?1",
            ],
        ),
        (
            "grant_tombstones",
            &[
                "INSERT INTO grant_tombstones (grant_id, caller, owner, operation_id, state) VALUES (?1, ?2, ?3, ?4, ?5) ON CONFLICT(grant_id) DO UPDATE SET state = excluded.state",
                "SELECT state FROM grant_tombstones WHERE grant_id = ?1",
                "SELECT COUNT(*) FROM grant_tombstones WHERE grant_id = ?1",
            ],
        ),
        (
            "local_directory_publications",
            &[
                "INSERT INTO local_directory_publications (node_id, version, digest, snapshot) VALUES (?1, ?2, ?3, ?4) ON CONFLICT(node_id) DO UPDATE SET version = excluded.version, digest = excluded.digest, snapshot = excluded.snapshot",
                "SELECT version, digest, snapshot FROM local_directory_publications WHERE node_id = ?1",
                "SELECT version FROM local_directory_publications WHERE node_id = ?1",
                "SELECT COUNT(*) FROM local_directory_publications WHERE node_id = ?1",
            ],
        ),
        (
            "remote_directory_watermarks",
            &[
                "INSERT INTO remote_directory_watermarks (source_node_id, version, digest) VALUES (?1, ?2, ?3) ON CONFLICT(source_node_id) DO UPDATE SET version = excluded.version, digest = excluded.digest",
                "SELECT version, digest FROM remote_directory_watermarks WHERE source_node_id = ?1",
            ],
        ),
        (
            "remote_directory_projections",
            &[
                "INSERT INTO remote_directory_projections (source_node_id, node_name, version, grant_id, snapshot) VALUES (?1, ?2, ?3, ?4, ?5) ON CONFLICT(source_node_id) DO UPDATE SET node_name = excluded.node_name, version = excluded.version, grant_id = excluded.grant_id, snapshot = excluded.snapshot",
                "DELETE FROM remote_directory_projections WHERE source_node_id = ?1",
                "SELECT node_name, version, grant_id, snapshot FROM remote_directory_projections WHERE source_node_id = ?1",
                "SELECT snapshot FROM remote_directory_projections WHERE source_node_id = ?1",
            ],
        ),
        (
            "peer_dial_addresses",
            &[
                "SELECT addresses FROM peer_dial_addresses WHERE peer = ?1",
                "INSERT INTO peer_dial_addresses (peer, addresses, updated_at) VALUES (?1, ?2, ?3) ON CONFLICT(peer) DO UPDATE SET addresses = excluded.addresses, updated_at = excluded.updated_at",
                "DELETE FROM peer_dial_addresses WHERE peer = ?1",
            ],
        ),
        (
            "tcp_mappings",
            &[
                "INSERT INTO tcp_mappings (source_node_id, entry_id, grant_id, assigned_port, mode, state, last_error, updated_at) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8) ON CONFLICT(source_node_id, entry_id) DO UPDATE SET assigned_port = excluded.assigned_port, mode = excluded.mode, state = excluded.state, last_error = excluded.last_error, updated_at = excluded.updated_at WHERE tcp_mappings.grant_id = excluded.grant_id",
                "SELECT source_node_id, entry_id, grant_id, assigned_port, mode, state, last_error, updated_at FROM tcp_mappings WHERE source_node_id = ?1 AND entry_id = ?2",
                "SELECT source_node_id, entry_id, grant_id, assigned_port, mode, state, last_error, updated_at FROM tcp_mappings ORDER BY source_node_id, entry_id",
                "UPDATE tcp_mappings SET assigned_port = ?3, state = 'active', last_error = NULL, updated_at = ?4 WHERE source_node_id = ?1 AND entry_id = ?2 AND assigned_port IS NULL AND mode = 'auto' AND grant_id = ?5",
                "UPDATE tcp_mappings SET state = ?3, last_error = ?4, updated_at = ?5 WHERE source_node_id = ?1 AND entry_id = ?2 AND assigned_port = ?6 AND grant_id = ?7",
                "DELETE FROM tcp_mappings WHERE source_node_id = ?1 AND entry_id = ?2 AND grant_id = ?3",
                "SELECT assigned_port FROM tcp_mappings WHERE assigned_port IS NOT NULL",
            ],
        ),
    ];
    for (table, table_statements) in statements {
        for sql in table_statements {
            connection.prepare(sql).map_err(|error| {
                incompatible(
                    table,
                    format!("production statement does not resolve against the schema: {error}"),
                )
            })?;
        }
    }
    Ok(())
}

pub(super) fn expected_columns(table: &str) -> &'static [(&'static str, &'static str, bool, i64)] {
    match table {
        "local_identity" => &[("node_id", "TEXT", true, 1)],
        LOCAL_ALIASES_TABLE => &[("node_id", "TEXT", true, 1), ("alias", "TEXT", true, 0)],
        "directory_snapshots" => &[
            ("node_id", "TEXT", true, 1),
            ("node_name", "TEXT", true, 0),
            ("version", "INTEGER", true, 0),
            ("snapshot", "BLOB", true, 0),
        ],
        "peers" => &[
            ("node_id", "TEXT", true, 1),
            ("key", "TEXT", true, 0),
            ("name", "TEXT", true, 0),
            ("addresses", "TEXT", true, 0),
        ],
        "relations" => &[
            ("peer", "TEXT", true, 1),
            ("direction", "TEXT", true, 2),
            ("state", "TEXT", true, 0),
            ("epoch", "INTEGER", true, 0),
            ("grant_id", "TEXT", true, 0),
            ("operation_id", "TEXT", true, 0),
        ],
        "invites" => &[
            ("nonce_hash", "TEXT", true, 1),
            ("mode", "TEXT", true, 0),
            ("expires_at", "INTEGER", true, 0),
            ("state", "TEXT", true, 0),
            ("applicant", "TEXT", false, 0),
            ("operation_id", "TEXT", false, 0),
        ],
        "enrollment_operations" => &[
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
        "grant_tombstones" => &[
            ("grant_id", "TEXT", true, 1),
            ("caller", "TEXT", true, 0),
            ("owner", "TEXT", true, 0),
            ("operation_id", "TEXT", true, 0),
            ("state", "TEXT", true, 0),
        ],
        "local_directory_publications" => &[
            ("node_id", "TEXT", true, 1),
            ("version", "INTEGER", true, 0),
            ("digest", "TEXT", true, 0),
            ("snapshot", "BLOB", true, 0),
        ],
        "remote_directory_watermarks" => &[
            ("source_node_id", "TEXT", true, 1),
            ("version", "INTEGER", true, 0),
            ("digest", "TEXT", true, 0),
        ],
        "remote_directory_projections" => &[
            ("source_node_id", "TEXT", true, 1),
            ("node_name", "TEXT", true, 0),
            ("version", "INTEGER", true, 0),
            ("grant_id", "TEXT", true, 0),
            ("snapshot", "BLOB", true, 0),
        ],
        "peer_dial_addresses" => &[
            ("peer", "TEXT", true, 1),
            ("addresses", "TEXT", true, 0),
            ("updated_at", "INTEGER", true, 0),
        ],
        "tcp_mappings" => &[
            ("source_node_id", "TEXT", true, 1),
            ("entry_id", "TEXT", true, 2),
            ("grant_id", "TEXT", true, 0),
            ("assigned_port", "INTEGER", false, 0),
            ("mode", "TEXT", true, 0),
            ("state", "TEXT", true, 0),
            ("last_error", "TEXT", false, 0),
            ("updated_at", "INTEGER", true, 0),
        ],
        _ => &[],
    }
}

#[derive(Debug)]
struct TableColumn {
    cid: i64,
    name: String,
    declared_type: String,
    not_null: bool,
    default: Option<String>,
    pk: i64,
    hidden: i64,
}
