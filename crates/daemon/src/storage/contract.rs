//! Schema contract validation for each production migration version.

use rusqlite::Connection;

use super::catalog::{CatalogRow, is_confirmed_sqlite_statistics_table, load_catalog};
use super::migration::MigrationContract;
use super::template::{SnapshotTemplate, match_directory_snapshots_template};
use super::{
    DELETE_SNAPSHOT_SQL, DIRECTORY_SNAPSHOTS_TABLE, MAIN_SCHEMA, SELECT_ALL_SNAPSHOTS_SQL,
    SELECT_SNAPSHOT_SQL, StorageError, UPSERT_SNAPSHOT_SQL,
};

pub(super) fn run_contract(
    connection: &Connection,
    contract: MigrationContract,
) -> Result<(), StorageError> {
    match contract {
        MigrationContract::None => Ok(()),
        MigrationContract::DirectorySnapshotsV1 => validate_directory_snapshots_v1(connection),
        MigrationContract::EnrollmentV2 => validate_enrollment_v2(connection),
        MigrationContract::DirectorySyncV3 => validate_directory_sync_v3(connection),
        MigrationContract::PeerAddressesV4 => validate_peer_addresses_v4(connection),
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

const V4_TABLES: [&str; 1] = ["peer_dial_addresses"];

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

fn is_v4_schema_object(row: &CatalogRow) -> bool {
    if row.object_type == "table" && V4_TABLES.contains(&row.name.as_str()) {
        return row.table_name == row.name;
    }
    if row.object_type == "index" && row.sql.is_none() {
        return V4_TABLES.iter().any(|table| {
            row.table_name == *table && row.name.starts_with(&format!("sqlite_autoindex_{table}_"))
        });
    }
    false
}

fn validate_peer_addresses_v4(connection: &Connection) -> Result<(), StorageError> {
    validate_directory_sync_v3(connection)?;
    let catalog = load_catalog(connection)?;
    let mut seen_table = false;
    for row in &catalog {
        if row.object_type == "table" && V4_TABLES.contains(&row.name.as_str()) {
            if row.table_name != row.name || row.sql.is_none() {
                return Err(incompatible(format!(
                    "v4 table {} has an invalid catalog entry",
                    row.name
                )));
            }
            seen_table = true;
        } else if is_v4_schema_object(row) {
            continue;
        }
    }
    if !seen_table {
        return Err(incompatible("v4 table peer_dial_addresses is missing"));
    }
    validate_contract_table(
        connection,
        "peer_dial_addresses",
        &[
            ("peer", "TEXT", true, 1),
            ("addresses", "TEXT", true, 0),
            ("updated_at", "INTEGER", true, 0),
        ],
    )?;
    Ok(())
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
            || is_v4_schema_object(&row)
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
