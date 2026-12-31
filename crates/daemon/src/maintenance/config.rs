use std::fs;
use std::net::{IpAddr, SocketAddr};
use std::path::Path;

use nexcab_daemon::config::{
    DEFAULT_DAEMON_PORT, DEFAULT_GATEWAY_ADDRESS, NodeListener, parse_daemon_listen,
    parse_gateway_address, parse_listener_port, parse_service_layout, parse_tcp_pool_bounds,
};
use nexcab_daemon::services::{ServiceLayout, ServiceRegistry};
use serde_json::{Map, Number, Value, json};
use toml_edit::{DocumentMut, Item, TableLike, Value as TomlValue};

use super::{Result, rejected};

#[derive(Debug, Clone, PartialEq)]
#[cfg_attr(test, derive(Default))]
pub(super) struct Config {
    pub(super) snapshot: Value,
    pub(super) listeners: Listeners,
    service_layout: ServiceLayout,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Listeners {
    pub(super) node: NodeListener,
    pub(super) gateway: SocketAddr,
}

#[cfg(test)]
impl Default for Listeners {
    fn default() -> Self {
        Self {
            node: NodeListener {
                port: DEFAULT_DAEMON_PORT,
                listen: Vec::new(),
            },
            gateway: DEFAULT_GATEWAY_ADDRESS,
        }
    }
}

pub(super) fn parse(path: &Path) -> Result<Config> {
    let text = fs::read_to_string(path).map_err(|_| rejected("configuration parsing failed"))?;
    parse_text(&text)
}

pub(super) fn parse_text(text: &str) -> Result<Config> {
    // TOML and daemon parser errors can include configuration values.
    let failed = || rejected("configuration parsing failed");
    let document = text.parse::<DocumentMut>().map_err(|_| failed())?;
    if document.contains_key("node") || document.contains_key("gateway") {
        return Err(failed());
    }
    let daemon = document
        .get("daemon")
        .and_then(Item::as_table_like)
        .ok_or_else(failed)?;
    let node_port = match daemon.get("port") {
        Some(item) => listener_port(item.as_integer())?,
        None => DEFAULT_DAEMON_PORT,
    };
    let listen = match daemon.get("listen") {
        Some(item) => listener_addresses(item.as_value())?,
        None => Vec::new(),
    };
    let gateway = match daemon.get("gateway") {
        Some(item) => gateway_address(item.as_str())?,
        None => DEFAULT_GATEWAY_ADDRESS,
    };
    if let Some(pool) = daemon.get("tcp_pool") {
        validate_tcp_pool(&item_value(pool).unwrap_or(Value::Null))?;
    }
    let service_layout = match daemon.get("service_layout") {
        Some(item) => parse_service_layout(item.as_str())
            .map_err(|_| rejected("invalid daemon.service_layout"))?,
        None => ServiceLayout::Flat,
    };
    let daemon = table_value(daemon).ok_or_else(failed)?;
    let mut keys: Vec<_> = document.iter().map(|(key, _)| key).collect();
    keys.sort_unstable();
    Ok(Config {
        service_layout,
        snapshot: json!({"parsed": true, "root_keys": keys, "daemon": daemon}),
        listeners: Listeners {
            node: NodeListener {
                port: node_port,
                listen,
            },
            gateway,
        },
    })
}

impl Config {
    pub(super) fn check_services(&self, home: &Path) -> Result<()> {
        let services = home.join("services");
        if self.service_layout == ServiceLayout::Tree && super::exists(&services) {
            ServiceRegistry::open_with_layout(&services, 1, self.service_layout)
                .map_err(|_| rejected("the configured service tree does not pass validation"))?;
        }
        Ok(())
    }
}

pub(super) fn listener_addresses(raw: Option<&TomlValue>) -> Result<Vec<IpAddr>> {
    raw.and_then(|value| parse_daemon_listen(value).ok())
        .ok_or_else(|| rejected("daemon.listen must be an array of distinct numeric IP addresses"))
}

pub(super) fn listener_port(raw: Option<i64>) -> Result<u16> {
    raw.and_then(|port| parse_listener_port(port).ok())
        .ok_or_else(|| {
            rejected("daemon.port must be a non-zero integer TCP port between 1 and 65535")
        })
}

pub(super) fn validate_tcp_pool(pool: &Value) -> Result<()> {
    if let Some([start, end]) = pool.as_array().map(Vec::as_slice)
        && let (Some(start), Some(end)) = (start.as_i64(), end.as_i64())
        && parse_tcp_pool_bounds([start, end]).is_ok()
    {
        return Ok(());
    }
    Err(rejected(
        "daemon.tcp_pool must contain two non-zero ports between 1 and 65535 with start <= end",
    ))
}

pub(super) fn gateway_address(raw: Option<&str>) -> Result<SocketAddr> {
    raw.and_then(|text| parse_gateway_address(text).ok())
        .ok_or_else(|| {
            rejected(
                "daemon.gateway must be a numeric IP:port address with a non-zero port between 1 and 65535",
            )
        })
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
