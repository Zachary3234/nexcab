use std::fs;
use std::path::Path;

use serde_json::{Map, Number, Value, json};
use toml_edit::{DocumentMut, Item, TableLike, Value as TomlValue};

pub(super) fn parse(path: &Path) -> Option<Value> {
    let document = fs::read_to_string(path).ok()?.parse::<DocumentMut>().ok()?;
    let mut keys: Vec<_> = document.iter().map(|(key, _)| key).collect();
    keys.sort_unstable();

    let daemon = match document.get("daemon") {
        Some(item) => item_value(item)?,
        None => Value::Null,
    };
    let daemon = match daemon {
        Value::Object(table) => table,
        Value::Null | Value::Bool(false) => Map::new(),
        Value::String(text) if text.is_empty() => Map::new(),
        Value::Array(values) if values.is_empty() => Map::new(),
        Value::Number(value) if value.as_f64() == Some(0.0) => Map::new(),
        _ => return None,
    };
    Some(json!({"parsed": true, "root_keys": keys, "daemon": daemon}))
}

fn table_value(table: &dyn TableLike) -> Option<Value> {
    table
        .iter()
        .map(|(key, item)| Some((key.to_owned(), item_value(item)?)))
        .collect::<Option<Map<_, _>>>()
        .map(Value::Object)
}

fn item_value(item: &Item) -> Option<Value> {
    match item {
        Item::None => None,
        Item::Value(value) => toml_value(value),
        Item::Table(table) => table_value(table),
        Item::ArrayOfTables(tables) => tables
            .iter()
            .map(|table| table_value(table))
            .collect::<Option<Vec<_>>>()
            .map(Value::Array),
    }
}

fn toml_value(value: &TomlValue) -> Option<Value> {
    Some(match value {
        TomlValue::String(value) => json!(value.value()),
        TomlValue::Integer(value) => json!(value.value()),
        TomlValue::Boolean(value) => json!(value.value()),
        TomlValue::Float(value) => Value::Number(Number::from_f64(*value.value())?),
        TomlValue::Array(array) => {
            Value::Array(array.iter().map(toml_value).collect::<Option<_>>()?)
        }
        TomlValue::InlineTable(table) => table_value(table)?,
        TomlValue::Datetime(_) => return None,
    })
}
