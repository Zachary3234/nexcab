use std::fmt::Write as _;
use std::fs;
use std::path::Path;
use std::time::{Duration, Instant};

use nexcab_daemon::storage::{
    StorageError, TargetState, inspect_target, open_offline_reader, validate_full_v1,
    validate_local_aliases, validate_tcp_mappings,
};
use rusqlite::backup::{Backup, StepResult};
use rusqlite::types::ValueRef;
use rusqlite::{Connection, Error, OpenFlags, Result};
use serde_json::{Map, Number, Value, json};
use sha2::{Digest, Sha256};

fn check_target(path: &Path) -> Result<()> {
    match inspect_target(path) {
        Ok(TargetState::Existing) => Ok(()),
        _ => Err(Error::InvalidPath(path.to_owned())),
    }
}

fn read_only(path: &Path) -> Result<Connection> {
    // Maintenance holds the instance lease. Never open a snapshot that
    // could silently omit committed frames still resident in a WAL.
    let mut connection =
        open_offline_reader(path).map_err(|_| Error::InvalidPath(path.to_owned()))?;
    let start = Instant::now();
    connection.progress_handler(
        10000,
        Some(move || start.elapsed() >= Duration::from_secs(300)),
    )?;
    Ok(connection)
}

pub(super) fn backup(source: &Path, destination: &Path) -> Result<()> {
    let source = read_only(source)?;
    check_target(destination)?;
    let parent = destination
        .parent()
        .ok_or_else(|| Error::InvalidPath(destination.to_owned()))?;
    nexcab_daemon::storage::volume::require_local(parent)?;
    if fs::symlink_metadata(destination)?.len() != 0 {
        return Err(Error::InvalidPath(destination.to_owned()));
    }
    let target = destination;
    let mut destination = Connection::open_with_flags(
        target,
        OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NOFOLLOW,
    )?;
    // A WAL destination cannot change page size while copying. Choose the
    // source size before the first page is created in this empty file.
    let page_size: i64 = source.pragma_query_value(None, "page_size", |row| row.get(0))?;
    destination.pragma_update(None, "page_size", page_size)?;
    let mode: String = destination.query_row("PRAGMA journal_mode=WAL", [], |row| row.get(0))?;
    if !mode.eq_ignore_ascii_case("wal") {
        return Err(Error::InvalidQuery);
    }
    destination.execute_batch("PRAGMA synchronous=FULL; PRAGMA foreign_keys=ON")?;
    let full: i64 = destination.pragma_query_value(None, "synchronous", |row| row.get(0))?;
    if full != 2 {
        return Err(Error::InvalidQuery);
    }
    let backup = Backup::new(&source, &mut destination)?;
    let deadline = Instant::now() + Duration::from_secs(300);
    loop {
        if Instant::now() >= deadline {
            return Err(Error::InvalidQuery);
        }
        match backup.step(1024)? {
            StepResult::Done => break,
            StepResult::More => continue,
            _ => std::thread::sleep(Duration::from_millis(250)),
        }
    }
    drop(backup);
    // This destination is private and unpublished. Close it completely
    // before checking that all committed pages made it to the standalone file.
    let (busy, frames, copied): (i64, i64, i64) =
        destination.query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |row| {
            Ok((row.get(0)?, row.get(1)?, row.get(2)?))
        })?;
    if busy != 0 || frames != copied || frames < 0 {
        return Err(Error::InvalidQuery);
    }
    destination.close().map_err(|(_, error)| error)?;
    drop(read_only(target)?);
    Ok(())
}

fn strings(connection: &Connection, sql: &str) -> Result<Vec<String>> {
    connection
        .prepare(sql)?
        .query_map([], |row| row.get(0))?
        .collect()
}

fn names(connection: &Connection, sql: &str) -> Result<Vec<String>> {
    let mut result = strings(connection, sql)?;
    result.sort_unstable();
    Ok(result)
}

pub(super) fn verify(path: &Path) -> Result<Value> {
    verify_snapshot(&read_only(path)?)
}

fn verify_snapshot(connection: &Connection) -> Result<Value> {
    let integrity = strings(connection, "PRAGMA integrity_check")?;
    let mut foreign = connection.prepare("PRAGMA foreign_key_check")?;
    let mut foreign = foreign.query([])?;
    let mut violations = 0usize;
    while foreign.next()?.is_some() {
        violations += 1;
    }
    let tables = names(
        connection,
        "SELECT name FROM main.sqlite_schema WHERE type = 'table'",
    )?;
    let indexes = names(
        connection,
        "SELECT name FROM main.sqlite_schema WHERE type = 'index'",
    )?;
    let local_identity = if tables.iter().any(|table| table == "local_identity") {
        let mut statement = connection.prepare("SELECT node_id FROM local_identity")?;
        let identity = statement
            .query_map([], |row| match row.get_ref(0)? {
                ValueRef::Null => Ok(Value::Null),
                ValueRef::Integer(value) => Ok(json!(value)),
                ValueRef::Real(value) => Number::from_f64(value)
                    .map(Value::Number)
                    .ok_or(Error::InvalidQuery),
                ValueRef::Text(_) => row.get::<_, String>(0).map(Value::String),
                ValueRef::Blob(_) => Err(Error::InvalidQuery),
            })?
            .collect::<Result<Vec<_>>>()?;
        Value::Array(identity)
    } else {
        Value::Null
    };
    let has_mappings = tables.iter().any(|table| table == "tcp_mappings");
    let has_aliases = tables.iter().any(|table| table == "local_aliases");
    let mut result = json!({
        "integrity": integrity,
        "foreign_key_violations": violations,
        "tables": tables,
        "indexes": indexes,
        "local_identity": local_identity,
    });
    if has_mappings {
        result["mapping_grants_valid"] = json!(validate_tcp_mappings(connection).is_ok());
    }
    if has_aliases {
        result["local_aliases_valid"] = json!(validate_local_aliases(connection).is_ok());
    }
    let schema: i64 = connection.pragma_query_value(None, "user_version", |row| row.get(0))?;
    if schema == 1 {
        result["full_v1_valid"] = json!(validate_full_v1(connection).is_ok());
    }
    Ok(result)
}

pub(super) fn digest(path: &Path) -> Result<Value> {
    digest_snapshot(&read_only(path)?)
}

fn digest_snapshot(connection: &Connection) -> Result<Value> {
    let names = names(
        connection,
        "SELECT name FROM main.sqlite_schema
         WHERE type = 'table' AND name NOT LIKE 'sqlite_%'",
    )?;
    let mut overall = Sha256::new();
    let mut tables = Map::new();
    for table in names {
        let sql = format!("SELECT * FROM \"{}\"", table.replace('"', "\"\""));
        let mut statement = connection.prepare(&sql)?;
        let columns = statement.column_count();
        let mut rows = statement
            .query_map([], |row| {
                let values = (0..columns)
                    .map(|column| render_value(row.get_ref(column)?))
                    .collect::<Result<Vec<_>>>()?;
                Ok(ascii_json(&values))
            })?
            .collect::<Result<Vec<_>>>()?;
        rows.sort_unstable();
        let digest = nexcab_transport::sha256_hex(rows.join("\n").as_bytes());
        overall.update(format!("{table}\0{digest}\n"));
        tables.insert(table, json!({"rows": rows.len(), "sha256": digest}));
    }
    Ok(json!({"sha256": hex(&overall.finalize()), "tables": tables}))
}

/// Evidence for a managed instance, including changes not checkpointed yet.
/// Keep the file hash separate from the digest of the committed snapshot.
pub(super) struct ManagedEvidence {
    pub(super) checked: Value,
    pub(super) snapshot: Option<String>,
    pub(super) database_bytes: u64,
}

pub(super) fn managed(
    path: &Path,
    info: &Value,
    include_digest: bool,
    observe: impl FnOnce(&ManagedEvidence) -> super::Result<()>,
) -> super::Result<ManagedEvidence> {
    let database_bytes = || {
        let main = fs::symlink_metadata(path)?.len();
        let wal = fs::symlink_metadata(super::backup::sidecar_path(path, "-wal"))?.len();
        main.checked_add(wal).ok_or(Error::InvalidQuery)
    };
    nexcab_daemon::storage::inspect_managed_wal(
        path,
        |db| {
            let bytes_before = database_bytes()?;
            let app: i64 = db.pragma_query_value(None, "application_id", |row| row.get(0))?;
            let schema: i64 = db.pragma_query_value(None, "user_version", |row| row.get(0))?;
            if info["application_id"] != app || info["user_version"] != schema {
                return Err(Error::InvalidQuery);
            }
            let checked = verify_snapshot(db)?;
            let snapshot = if include_digest {
                let data = digest_snapshot(db)?;
                let catalog = strings(
                    db,
                    "SELECT sql FROM main.sqlite_schema WHERE sql IS NOT NULL ORDER BY type, name",
                )?;
                let image = json!([app, schema, catalog, data["sha256"]]);
                Some(nexcab_transport::sha256_hex(image.to_string().as_bytes()))
            } else {
                None
            };
            Ok(ManagedEvidence {
                checked,
                snapshot,
                database_bytes: bytes_before.max(database_bytes()?),
            })
        },
        observe,
    )
    .map_err(|error| match error {
        StorageError::ConnectionConfig { reason } => super::blocked(format!(
            "cannot confirm a stable managed WAL snapshot: {reason}"
        )),
        _ => super::blocked("cannot confirm a stable managed WAL snapshot"),
    })?
}

fn render_value(value: ValueRef<'_>) -> Result<String> {
    Ok(match value {
        ValueRef::Null => "n".to_owned(),
        ValueRef::Integer(value) => format!("int:{value}"),
        ValueRef::Real(value) => format!("float:{}", legacy_float(value)),
        ValueRef::Text(value) => format!(
            "str:{}",
            std::str::from_utf8(value).map_err(|_| Error::InvalidQuery)?
        ),
        ValueRef::Blob(value) => format!("b:{}", hex(value)),
    })
}

fn hex(bytes: &[u8]) -> String {
    let mut result = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        let _ = write!(result, "{byte:02x}");
    }
    result
}

fn legacy_float(value: f64) -> String {
    let Some(number) = Number::from_f64(value) else {
        return value.to_string().to_ascii_lowercase();
    };
    let text = number.to_string();
    // Use the same shortest round-trip digits with the legacy notation cutoff
    // and at least two digits in an exponent.
    if let Some((mantissa, exponent)) = text.split_once("e-")
        && exponent.len() == 1
    {
        return format!("{mantissa}e-0{exponent}");
    }
    let (sign, unsigned) = text
        .strip_prefix('-')
        .map_or(("", text.as_str()), |digits| ("-", digits));
    if let Some(digits) = unsigned.strip_prefix("0.0000") {
        let (first, rest) = digits.split_at(1);
        return if rest.is_empty() {
            format!("{sign}{first}e-05")
        } else {
            format!("{sign}{first}.{rest}e-05")
        };
    }
    text
}

fn ascii_json(values: &[String]) -> String {
    let encoded = serde_json::to_string(values).expect("string arrays are serializable");
    let mut result = String::with_capacity(encoded.len());
    for character in encoded.chars() {
        if character <= '~' {
            result.push(character);
        } else {
            for unit in character.encode_utf16(&mut [0; 2]) {
                let _ = write!(result, "\\u{unit:04x}");
            }
        }
    }
    result
}

#[cfg(test)]
mod tests {
    use super::{ascii_json, legacy_float};

    #[test]
    fn legacy_real_format_preserves_rounding_and_exponents() {
        for (value, expected) in [
            (-0.0, "-0.0"),
            (0.0001, "0.0001"),
            (-0.00001125, "-1.125e-05"),
            (1e-9, "1e-09"),
            (1e15, "1000000000000000.0"),
            (1e16, "1e+16"),
            (f64::from_bits(1), "5e-324"),
            (f64::INFINITY, "inf"),
            (f64::NEG_INFINITY, "-inf"),
        ] {
            assert_eq!(legacy_float(value), expected);
        }
    }

    #[test]
    fn legacy_json_escapes_del_and_unicode_as_lowercase_utf16() {
        assert_eq!(
            ascii_json(&["str:\u{7f}日本😀\t\n\r\0\"\\".to_owned()]),
            r#"["str:\u007f\u65e5\u672c\ud83d\ude00\t\n\r\u0000\"\\"]"#
        );
    }
}
