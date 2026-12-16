//! Static daemon configuration (`config.toml`).
//!
//! The optional `[gateway]` and `[node]` tables are interpreted by the daemon.
//! Unknown root keys and other tables are preserved and ignored for
//! compatibility with existing custom config files; unknown fields inside the
//! known tables are rejected. `[gateway].listen` remains restricted to numeric
//! loopback addresses; `[node].listen` accepts any numeric IP:port socket
//! address and defaults to loopback with an ephemeral port. `[node].mode`
//! defaults to `passive`; `[node.peers]` maps a peer node id to numeric
//! IP:port dial addresses for active connections and never grants trust.

use std::collections::BTreeMap;
use std::fmt;
use std::fs;
use std::io;
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::path::Path;

use toml_edit::{DocumentMut, Item, Value};

/// Default loopback gateway listener address.
pub const DEFAULT_GATEWAY_LISTEN: SocketAddr =
    SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(127, 0, 0, 1), 8787));

/// Default restricted enrollment node listener: loopback with an ephemeral port.
pub const DEFAULT_NODE_LISTEN: SocketAddr =
    SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(127, 0, 0, 1), 0));

/// Maximum configured dial addresses per peer.
pub const MAX_PEER_ADDRESSES: usize = 8;

/// Maximum configured peer entries in `[node.peers]`.
pub const MAX_CONFIGURED_PEERS: usize = 64;

/// Peer connection mode selected by `[node].mode`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NodeMode {
    /// Listen only; accepted sessions are used, no outbound dialing.
    Passive,
    /// Listen and dial peers that have an active relation.
    Active,
}

impl NodeMode {
    /// Returns the configuration text for this mode.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Passive => "passive",
            Self::Active => "active",
        }
    }
}

/// Failures while reading or validating `config.toml`.
#[derive(Debug)]
pub enum ConfigError {
    /// The config file could not be read.
    Io(io::Error),
    /// TOML syntax error.
    Parse(String),
    /// The `gateway` entry has the wrong shape.
    InvalidGateway(String),
    /// The `gateway.listen` value is invalid or not a numeric loopback address.
    InvalidListen(String),
    /// The optional `node` entry or `node.listen` value is invalid.
    InvalidNode(String),
}

impl fmt::Display for ConfigError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(error) => write!(formatter, "config I/O error: {error}"),
            Self::Parse(message) => write!(formatter, "config TOML parse error: {message}"),
            Self::InvalidGateway(message) => {
                write!(formatter, "invalid [gateway] config: {message}")
            }
            Self::InvalidListen(message) => {
                write!(formatter, "invalid gateway.listen config: {message}")
            }
            Self::InvalidNode(message) => write!(formatter, "invalid [node] config: {message}"),
        }
    }
}

impl std::error::Error for ConfigError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(error) => Some(error),
            _ => None,
        }
    }
}

impl From<io::Error> for ConfigError {
    fn from(error: io::Error) -> Self {
        Self::Io(error)
    }
}

/// Validated static daemon configuration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DaemonConfig {
    /// Loopback HTTP gateway listener address; port 0 requests an ephemeral port.
    pub gateway_listen: SocketAddr,
    /// Restricted enrollment node listener address; port 0 is ephemeral.
    pub node_listen: SocketAddr,
    /// Peer connection mode; defaults to passive.
    pub node_mode: NodeMode,
    /// Configured dial addresses per peer node id (numeric IP:port only).
    pub node_peers: BTreeMap<String, Vec<SocketAddr>>,
}

impl Default for DaemonConfig {
    fn default() -> Self {
        Self {
            gateway_listen: DEFAULT_GATEWAY_LISTEN,
            node_listen: DEFAULT_NODE_LISTEN,
            node_mode: NodeMode::Passive,
            node_peers: BTreeMap::new(),
        }
    }
}

/// Loads and validates `config.toml` from `path`.
pub fn load_config(path: &Path) -> Result<DaemonConfig, ConfigError> {
    let content = fs::read_to_string(path).map_err(ConfigError::Io)?;
    parse_config(&content)
}

/// Parses and validates `config.toml` content.
pub fn parse_config(content: &str) -> Result<DaemonConfig, ConfigError> {
    let document = content
        .parse::<DocumentMut>()
        .map_err(|error| ConfigError::Parse(error.to_string()))?;
    let mut config = DaemonConfig::default();
    if let Some(item) = document.as_table().get("gateway") {
        let listen = match item {
            Item::Table(table) => parse_gateway_table(table)?,
            Item::Value(Value::InlineTable(table)) => parse_gateway_inline(table)?,
            _ => {
                return Err(ConfigError::InvalidGateway(
                    "gateway must be a table with a string 'listen' field".to_owned(),
                ));
            }
        };
        if let Some(listen) = listen {
            config.gateway_listen = parse_loopback_listen(&listen)?;
        }
    }
    if let Some(item) = document.as_table().get("node") {
        let table = match item {
            Item::Table(table) => parse_node_table(table)?,
            Item::Value(Value::InlineTable(table)) => parse_node_inline(table)?,
            _ => {
                return Err(ConfigError::InvalidNode(
                    "node must be a table with a string 'listen' field".to_owned(),
                ));
            }
        };
        if let Some(listen) = table.listen {
            config.node_listen = parse_node_listen(&listen)?;
        }
        if let Some(mode) = table.mode {
            config.node_mode = parse_node_mode(&mode)?;
        }
        if let Some(peers) = table.peers {
            config.node_peers = peers;
        }
    }
    Ok(config)
}

struct ParsedNodeTable {
    listen: Option<String>,
    mode: Option<String>,
    peers: Option<BTreeMap<String, Vec<SocketAddr>>>,
}

fn parse_node_table(table: &toml_edit::Table) -> Result<ParsedNodeTable, ConfigError> {
    let mut parsed = ParsedNodeTable {
        listen: None,
        mode: None,
        peers: None,
    };
    for (key, item) in table.iter() {
        match key {
            "listen" | "mode" => {
                let value = item.as_value().ok_or_else(|| {
                    ConfigError::InvalidNode(format!("node.{key} must be a string"))
                })?;
                let text = value.as_str().ok_or_else(|| {
                    ConfigError::InvalidNode(format!("node.{key} must be a string"))
                })?;
                if key == "listen" {
                    parsed.listen = Some(text.to_owned());
                } else {
                    parsed.mode = Some(text.to_owned());
                }
            }
            "peers" => {
                let Item::Table(peers_table) = item else {
                    return Err(ConfigError::InvalidNode(
                        "node.peers must be a table of peer node id to address list".to_owned(),
                    ));
                };
                parsed.peers = Some(parse_peers_table(
                    peers_table.iter().map(|(key, item)| (key, item.as_value())),
                )?);
            }
            other => {
                return Err(ConfigError::InvalidNode(format!(
                    "unknown field {other:?} in [node]"
                )));
            }
        }
    }
    Ok(parsed)
}

fn parse_node_inline(table: &toml_edit::InlineTable) -> Result<ParsedNodeTable, ConfigError> {
    let mut parsed = ParsedNodeTable {
        listen: None,
        mode: None,
        peers: None,
    };
    for (key, value) in table.iter() {
        match key {
            "listen" | "mode" => {
                let text = value.as_str().ok_or_else(|| {
                    ConfigError::InvalidNode(format!("node.{key} must be a string"))
                })?;
                if key == "listen" {
                    parsed.listen = Some(text.to_owned());
                } else {
                    parsed.mode = Some(text.to_owned());
                }
            }
            "peers" => {
                let peers_table = value.as_inline_table().ok_or_else(|| {
                    ConfigError::InvalidNode(
                        "node.peers must be a table of peer node id to address list".to_owned(),
                    )
                })?;
                parsed.peers = Some(parse_peers_table(
                    peers_table.iter().map(|(key, value)| (key, Some(value))),
                )?);
            }
            other => {
                return Err(ConfigError::InvalidNode(format!(
                    "unknown field {other:?} in [node]"
                )));
            }
        }
    }
    Ok(parsed)
}

fn parse_peers_table<'a>(
    entries: impl Iterator<Item = (&'a str, Option<&'a Value>)>,
) -> Result<BTreeMap<String, Vec<SocketAddr>>, ConfigError> {
    let mut peers = BTreeMap::new();
    for (node_id, value) in entries {
        if node_id.len() != 64
            || !node_id
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        {
            return Err(ConfigError::InvalidNode(format!(
                "node.peers key {node_id:?} must be a 64-character lowercase hex node id"
            )));
        }
        let value = value.ok_or_else(|| {
            ConfigError::InvalidNode(format!(
                "node.peers.{node_id} must be an array of address strings"
            ))
        })?;
        let array = value.as_array().ok_or_else(|| {
            ConfigError::InvalidNode(format!(
                "node.peers.{node_id} must be an array of address strings"
            ))
        })?;
        if array.is_empty() {
            return Err(ConfigError::InvalidNode(format!(
                "node.peers.{node_id} must list at least one IP:port address"
            )));
        }
        if array.len() > MAX_PEER_ADDRESSES {
            return Err(ConfigError::InvalidNode(format!(
                "node.peers.{node_id} lists more than {MAX_PEER_ADDRESSES} addresses"
            )));
        }
        if peers.len() >= MAX_CONFIGURED_PEERS {
            return Err(ConfigError::InvalidNode(format!(
                "[node.peers] lists more than {MAX_CONFIGURED_PEERS} peers"
            )));
        }
        let mut addresses = Vec::with_capacity(array.len());
        for item in array.iter() {
            let text = item.as_str().ok_or_else(|| {
                ConfigError::InvalidNode(format!("node.peers.{node_id} addresses must be strings"))
            })?;
            let address = text.parse::<SocketAddr>().map_err(|_| {
                ConfigError::InvalidNode(format!(
                    "node.peers.{node_id} address {text:?} must be a numeric IP:port address"
                ))
            })?;
            if addresses.contains(&address) {
                return Err(ConfigError::InvalidNode(format!(
                    "node.peers.{node_id} lists duplicate address {text:?}"
                )));
            }
            addresses.push(address);
        }
        peers.insert(node_id.to_owned(), addresses);
    }
    Ok(peers)
}

fn parse_node_mode(value: &str) -> Result<NodeMode, ConfigError> {
    match value {
        "passive" => Ok(NodeMode::Passive),
        "active" => Ok(NodeMode::Active),
        other => Err(ConfigError::InvalidNode(format!(
            "node.mode {other:?} must be \"passive\" or \"active\""
        ))),
    }
}

fn parse_node_listen(value: &str) -> Result<SocketAddr, ConfigError> {
    value.parse::<SocketAddr>().map_err(|_| {
        ConfigError::InvalidNode(format!(
            "{value:?} must be a numeric IP:port address (for example 127.0.0.1:5022)"
        ))
    })
}

fn parse_gateway_table(table: &toml_edit::Table) -> Result<Option<String>, ConfigError> {
    reject_unknown_gateway_keys(table.iter().map(|(key, _)| key))?;
    let Some(item) = table.get("listen") else {
        return Ok(None);
    };
    let value = item
        .as_value()
        .ok_or_else(|| ConfigError::InvalidListen("gateway.listen must be a string".to_owned()))?;
    let text = value
        .as_str()
        .ok_or_else(|| ConfigError::InvalidListen("gateway.listen must be a string".to_owned()))?;
    Ok(Some(text.to_owned()))
}

fn parse_gateway_inline(table: &toml_edit::InlineTable) -> Result<Option<String>, ConfigError> {
    reject_unknown_gateway_keys(table.iter().map(|(key, _)| key))?;
    let Some(value) = table.get("listen") else {
        return Ok(None);
    };
    let text = value
        .as_str()
        .ok_or_else(|| ConfigError::InvalidListen("gateway.listen must be a string".to_owned()))?;
    Ok(Some(text.to_owned()))
}

fn reject_unknown_gateway_keys<'a>(keys: impl Iterator<Item = &'a str>) -> Result<(), ConfigError> {
    for key in keys {
        if key != "listen" {
            return Err(ConfigError::InvalidGateway(format!(
                "unknown field {key:?} in [gateway]"
            )));
        }
    }
    Ok(())
}

fn parse_loopback_listen(value: &str) -> Result<SocketAddr, ConfigError> {
    let address = value.parse::<SocketAddr>().map_err(|_| {
        ConfigError::InvalidListen(format!(
            "{value:?} must be a numeric loopback IP:port address (for example 127.0.0.1:8787 or [::1]:0)"
        ))
    })?;
    if !address.ip().is_loopback() {
        return Err(ConfigError::InvalidListen(format!(
            "{value:?} must use a loopback address (127.0.0.0/8 or [::1])"
        )));
    }
    Ok(address)
}

#[cfg(test)]
mod tests {
    use super::{ConfigError, DEFAULT_GATEWAY_LISTEN, DEFAULT_NODE_LISTEN, NodeMode, parse_config};

    #[test]
    fn defaults_apply_for_empty_placeholder_and_legacy_custom_configs() {
        for content in [
            "",
            "# NexCab static runtime configuration.\n# Created on first start.\n",
            "# custom configuration\nsetting = 1\n[other]\nname = \"keep\"\n",
            "[gateway]\n",
        ] {
            let config = parse_config(content).expect("config parses");
            assert_eq!(config.gateway_listen, DEFAULT_GATEWAY_LISTEN);
        }
    }

    #[test]
    fn parses_loopback_ipv4_ipv6_port_zero_and_inline_tables() {
        let config = parse_config("[gateway]\nlisten = \"127.0.0.1:0\"\n").expect("port 0");
        assert_eq!(config.gateway_listen.to_string(), "127.0.0.1:0");
        let config = parse_config("[gateway]\nlisten = \"127.12.0.1:9000\"\n").expect("127/8");
        assert_eq!(config.gateway_listen.to_string(), "127.12.0.1:9000");
        let config = parse_config("[gateway]\nlisten = \"[::1]:0\"\n").expect("ipv6 loopback");
        assert_eq!(config.gateway_listen.to_string(), "[::1]:0");
        let config =
            parse_config("gateway = { listen = \"127.0.0.1:8788\" }\n").expect("inline table");
        assert_eq!(config.gateway_listen.to_string(), "127.0.0.1:8788");
    }

    #[test]
    fn node_listen_defaults_to_loopback_and_parses_lan_or_ipv6() {
        let default = parse_config("").expect("default");
        assert!(default.node_listen.ip().is_loopback());
        assert_eq!(default.node_listen.port(), 0);
        let lan = parse_config("[node]\nlisten = \"192.168.1.20:5022\"\n").expect("lan");
        assert_eq!(lan.node_listen.to_string(), "192.168.1.20:5022");
        assert_eq!(
            lan.gateway_listen.to_string(),
            DEFAULT_GATEWAY_LISTEN.to_string()
        );
        let legacy = parse_config("[gateway]\nlisten = \"127.0.0.1:9000\"\n").expect("legacy");
        assert_eq!(legacy.gateway_listen.to_string(), "127.0.0.1:9000");
        assert_eq!(legacy.node_listen, DEFAULT_NODE_LISTEN);
        let v6 = parse_config("[node]\nlisten = \"[::1]:5023\"\n").expect("v6");
        assert_eq!(v6.node_listen.to_string(), "[::1]:5023");
    }

    #[test]
    fn node_mode_defaults_to_passive_and_parses_active_with_peer_addresses() {
        let default = parse_config("").expect("default");
        assert_eq!(default.node_mode, NodeMode::Passive);
        assert!(default.node_peers.is_empty());

        let peer = "0123456789abcdef".repeat(4);
        let content = format!(
            "[node]\nlisten = \"192.168.1.20:5022\"\nmode = \"active\"\n\n[node.peers]\n\"{peer}\" = [\"192.168.1.10:5022\", \"192.168.1.10:5023\"]\n"
        );
        let config = parse_config(&content).expect("active node config");
        assert_eq!(config.node_mode, NodeMode::Active);
        assert_eq!(config.node_listen.to_string(), "192.168.1.20:5022");
        let addresses = config.node_peers.get(&peer).expect("peer addresses");
        assert_eq!(
            addresses,
            &vec![
                "192.168.1.10:5022".parse().expect("addr"),
                "192.168.1.10:5023".parse().expect("addr"),
            ]
        );

        let inline = format!(
            "node = {{ listen = \"127.0.0.1:0\", mode = \"active\", peers = {{ \"{peer}\" = [\"192.168.1.10:5022\"] }} }}\n"
        );
        let config = parse_config(&inline).expect("inline node config");
        assert_eq!(config.node_mode, NodeMode::Active);
        assert_eq!(
            config.node_peers.get(&peer),
            Some(&vec!["192.168.1.10:5022".parse().expect("addr")])
        );
    }

    #[test]
    fn rejects_invalid_node_config() {
        for content in [
            "[node]\nlisten = \"example.com:5022\"\n",
            "[node]\nlisten = 5022\n",
            "[node]\nlisten = \"127.0.0.1:5022\"\nextra = 1\n",
            "node = 1\n",
        ] {
            let error = parse_config(content).expect_err("node config must be rejected");
            assert!(matches!(
                error,
                ConfigError::InvalidNode(_) | ConfigError::Parse(_)
            ));
        }
    }

    #[test]
    fn rejects_invalid_node_mode_and_peer_entries() {
        let peer = "0123456789abcdef".repeat(4);
        let upper = "0123456789ABCDEF".repeat(4);
        let short = "abcd";
        for content in [
            "[node]\nmode = \"dial\"\n".to_owned(),
            "[node]\nmode = 1\n".to_owned(),
            format!("[node.peers]\n\"{upper}\" = [\"192.168.1.10:5022\"]\n"),
            format!("[node.peers]\n\"{short}\" = [\"192.168.1.10:5022\"]\n"),
            format!("[node.peers]\n\"{peer}\" = []\n"),
            format!("[node.peers]\n\"{peer}\" = \"192.168.1.10:5022\"\n"),
            format!("[node.peers]\n\"{peer}\" = [\"example.com:5023\"]\n"),
            format!("[node.peers]\n\"{peer}\" = [\"192.168.1.10:1\", \"192.168.1.10:1\"]\n"),
            format!(
                "[node.peers]\n\"{peer}\" = [\"192.168.1.10:1\", \"192.168.1.10:2\", \"192.168.1.10:3\", \"192.168.1.10:4\", \"192.168.1.10:5\", \"192.168.1.10:6\", \"192.168.1.10:7\", \"192.168.1.10:8\", \"192.168.1.10:9\"]\n"
            ),
            "node = { mode = \"active\", peers = 1 }\n".to_owned(),
        ] {
            let error =
                parse_config(&content).expect_err("invalid node mode or peers must be rejected");
            assert!(
                matches!(error, ConfigError::InvalidNode(_) | ConfigError::Parse(_)),
                "content {content:?}: {error:?}"
            );
        }
    }

    #[test]
    fn rejects_unknown_gateway_fields_and_invalid_values() {
        for content in [
            "[gateway]\nenabled = false\n",
            "[gateway]\nlisten = \"127.0.0.1:8787\"\nextra = 1\n",
            "[gateway]\nlisten = 8787\n",
            "[gateway]\nlisten = \"0.0.0.0:8787\"\n",
            "[gateway]\nlisten = \"[::]:8787\"\n",
            "[gateway]\nlisten = \"192.168.1.10:8787\"\n",
            "[gateway]\nlisten = \"localhost:8787\"\n",
            "[gateway]\nlisten = \"127.0.0.1:70000\"\n",
            "[gateway]\nlisten = \"[::1]\"\n",
            "gateway = 1\n",
            "[gateway\nlisten = \"127.0.0.1:8787\"\n",
        ] {
            let error = parse_config(content).expect_err("config must be rejected");
            assert!(
                matches!(
                    error,
                    ConfigError::InvalidGateway(_)
                        | ConfigError::InvalidListen(_)
                        | ConfigError::Parse(_)
                ),
                "unexpected error for {content:?}: {error:?}"
            );
        }
    }
}
