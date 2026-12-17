//! Main database catalog loading and internal statistics table checks.

use rusqlite::Connection;

use super::StorageError;

#[derive(Debug)]
pub(super) struct CatalogRow {
    pub(super) object_type: String,
    pub(super) name: String,
    pub(super) table_name: String,
    pub(super) sql: Option<String>,
}

pub(super) fn load_catalog(connection: &Connection) -> Result<Vec<CatalogRow>, StorageError> {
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

pub(super) fn is_confirmed_sqlite_statistics_table(row: &CatalogRow) -> bool {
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
