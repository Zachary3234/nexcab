//! Static daemon configuration (`config.toml`).
//!
//! The daemon accepts two configuration schemas:
//!
//! * The current `[daemon]` table (or inline `daemon = { ... }`) with six
//!   fields: `name`, `port`, `listen`, `mode`, `gateway` and `tcp_pool`.
//! * The legacy `[gateway]` and `[node]` tables (including `[node.peers]`),
//!   kept with their original defaults and semantics so existing installations
//!   do not silently change listeners or lose dial addresses.
//!
//! Mixing `[daemon]` with the legacy tables is rejected with a clear error.
//! Unknown root keys and unrelated tables are preserved and ignored for
//! compatibility with existing custom config files; unknown fields inside the
//! known tables are rejected.
//!
//! New-style defaults: display name is the system host name, `port = 5022`,
//! `listen = []` (all IPv4 and IPv6 interfaces), `mode = "active"`,
//! `gateway = "127.0.0.1:5080"` and `tcp_pool = [50000, 50999]`.
//!
//! Legacy defaults (no `[daemon]` table in the file): `gateway == 127.0.0.1:8787`
//! (loopback only), single-socket node listener `127.0.0.1:0`, `mode = "passive"`
//! and `[node.peers]` dial addresses. Legacy configs report a migration hint.
//!
//! `tcp_pool` is validated only; the daemon never allocates or listens on the
//! reserved pool ports. `gateway` may explicitly name a non-loopback address;
//! such configurations expose a startup security warning and never modify the
//! firewall.

use std::collections::BTreeMap;
use std::fmt;
use std::fs;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4};
use std::path::Path;

use toml_edit::{DocumentMut, Item, Value};

/// Default loopback gateway listener address for legacy configurations.
pub const DEFAULT_GATEWAY_LISTEN: SocketAddr =
    SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(127, 0, 0, 1), 8787));

/// Default legacy single-socket node listener: loopback with an ephemeral port.
pub const DEFAULT_NODE_LISTEN: SocketAddr =
    SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(127, 0, 0, 1), 0));

/// Default HTTP gateway listener address for `[daemon]` configurations.
pub const DEFAULT_GATEWAY_ADDRESS: SocketAddr =
    SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(127, 0, 0, 1), 5080));

/// Default SSH node listener port for `[daemon]` configurations.
pub const DEFAULT_DAEMON_PORT: u16 = 5022;

/// Default reserved TCP port pool start (inclusive) for `[daemon]` configs.
pub const DEFAULT_TCP_POOL_START: u16 = 50000;

/// Default reserved TCP port pool end (inclusive) for `[daemon]` configs.
pub const DEFAULT_TCP_POOL_END: u16 = 50999;

/// Maximum configured dial addresses per peer (legacy `[node.peers]`).
pub const MAX_PEER_ADDRESSES: usize = 8;

/// Maximum configured peer entries in legacy `[node.peers]`.
pub const MAX_CONFIGURED_PEERS: usize = 64;

/// Maximum accepted length of the display-only `[daemon].name`.
pub const MAX_DAEMON_NAME_LEN: usize = 255;

/// English-commented template written when `config.toml` does not exist yet.
///
/// The `[daemon]` header is active while every field stays commented out, so a
/// fresh installation parses with the new-style defaults. Existing files are
/// never overwritten.
pub const DAEMON_CONFIG_TEMPLATE: &str = "\
# NexCab daemon configuration.
# Created on first start. Edit this file and restart the daemon to apply changes.
# Every field is optional; the commented value shows the default.

[daemon]
# Display-only node name shown by status output and tools.
# Defaults to the system host name. It does not change the node identity.
# name = \"home-pc\"

# TCP port for the SSH node listener.
# port = 5022

# IP addresses the SSH node listener binds to.
# An empty list listens on all IPv4 and IPv6 interfaces using independent
# dual-stack sockets (IPv6 sockets are IPv6-only). Example: [\"127.0.0.1\", \"::1\"]
# listen = []

# Peer connection mode: \"active\" dials enrolled peers, \"passive\" only accepts.
# mode = \"active\"

# HTTP gateway listener as a numeric IP:port address.
# A non-loopback address is allowed explicitly and logs a startup security
# warning: clients that can reach it may use the gateway and the remote node
# services it routes to. Firewall rules are never changed by the daemon.
# gateway = \"127.0.0.1:5080\"

# Reserved TCP port pool as an inclusive [start, end] range.
# Validated only: ports are never allocated or listened on by this setting.
# tcp_pool = [50000, 50999]
";

/// Migration hint reported when a legacy configuration layout is in effect.
pub const LEGACY_MIGRATION_HINT: &str = "legacy [gateway]/[node] configuration detected; keeping legacy defaults and [node.peers] dial addresses; migrate to the [daemon] table (name, port, listen, mode, gateway, tcp_pool) to adopt the current defaults";

/// Peer connection mode selected by the node configuration.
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

/// Reserved TCP port pool as an inclusive `[start, end]` range.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TcpPool {
    /// First port of the inclusive range.
    pub start: u16,
    /// Last port of the inclusive range.
    pub end: u16,
}

impl Default for TcpPool {
    fn default() -> Self {
        Self {
            start: DEFAULT_TCP_POOL_START,
            end: DEFAULT_TCP_POOL_END,
        }
    }
}

impl fmt::Display for TcpPool {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "[{}, {}]", self.start, self.end)
    }
}

/// Bind plan for the SSH node listener.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NodeListener {
    /// Legacy `[node].listen`: bind one socket on this exact address.
    Single(SocketAddr),
    /// New-style `[daemon]` port and bind IP list. An empty list binds all
    /// IPv4 and IPv6 interfaces on independent dual-stack sockets.
    Port {
        /// TCP port shared by all bound sockets (0 requests an ephemeral port).
        port: u16,
        /// Explicit bind IP list; empty means all IPv4 and IPv6 interfaces.
        listen: Vec<IpAddr>,
    },
}

impl NodeListener {
    /// Returns the concrete socket addresses to bind and whether an
    /// unavailable address family may be skipped for this plan.
    ///
    /// The new-style default (`listen = []`) expands to independent IPv4 and
    /// IPv6 wildcard sockets and may degrade to a single family on
    /// single-stack hosts. Explicit address lists never degrade: any bind
    /// failure is an error.
    pub fn bind_plan(&self) -> NodeBindPlan {
        match self {
            Self::Single(address) => NodeBindPlan {
                addresses: vec![*address],
                allow_family_fallback: false,
            },
            Self::Port { port, listen } if listen.is_empty() => NodeBindPlan {
                addresses: vec![
                    SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), *port),
                    SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), *port),
                ],
                allow_family_fallback: true,
            },
            Self::Port { port, listen } => NodeBindPlan {
                addresses: listen
                    .iter()
                    .map(|address| SocketAddr::new(*address, *port))
                    .collect(),
                allow_family_fallback: false,
            },
        }
    }

    /// Returns a single-address view for legacy callers.
    ///
    /// For `Port` plans this is the first explicit listen address, or
    /// `0.0.0.0:<port>` when the list is empty. Listener integration must use
    /// the full bind plan instead of this compatibility view.
    pub fn compat_address(&self) -> SocketAddr {
        match self {
            Self::Single(address) => *address,
            Self::Port { port, listen } => match listen.first() {
                Some(address) => SocketAddr::new(*address, *port),
                None => SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), *port),
            },
        }
    }
}

/// Concrete SSH node listener bind plan derived from [`NodeListener`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NodeBindPlan {
    /// Socket addresses to bind in order.
    pub addresses: Vec<SocketAddr>,
    /// Whether the default dual-stack plan may skip an address family that is
    /// unavailable on this host.
    pub allow_family_fallback: bool,
}

/// Failures while reading or validating `config.toml`.
#[derive(Debug)]
pub enum ConfigError {
    /// The config file could not be read.
    Io(io::Error),
    /// TOML syntax error.
    Parse(String),
    /// The legacy `gateway` entry has the wrong shape.
    InvalidGateway(String),
    /// The legacy `gateway.listen` value is invalid or not a numeric loopback address.
    InvalidListen(String),
    /// The legacy `node` entry or `node.listen` value is invalid.
    InvalidNode(String),
    /// The `[daemon]` table or one of its fields is invalid.
    InvalidDaemon(String),
    /// `[daemon]` was combined with legacy `[gateway]`/`[node]`/`[node.peers]` tables.
    Mixed(String),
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
            Self::InvalidDaemon(message) => {
                write!(formatter, "invalid [daemon] config: {message}")
            }
            Self::Mixed(message) => write!(formatter, "invalid config: {message}"),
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
    /// Display-only node name (defaults to the system host name).
    pub name: String,
    /// HTTP gateway listener address; port 0 requests an ephemeral port.
    pub gateway_listen: SocketAddr,
    /// Peer connection mode (`active` for `[daemon]`, `passive` for legacy).
    pub node_mode: NodeMode,
    /// Legacy `[node.peers]` dial addresses (numeric IP:port only); always
    /// empty for `[daemon]` configurations, which reuse persisted enrollment
    /// addresses instead.
    pub node_peers: BTreeMap<String, Vec<SocketAddr>>,
    /// SSH node listener bind plan.
    pub node_listener: NodeListener,
    /// Reserved TCP port pool (configuration and validation only).
    pub tcp_pool: TcpPool,
    /// True when the file used legacy tables or the legacy placeholder.
    pub legacy: bool,
    /// Legacy single-socket address view retained for callers that have not
    /// been migrated to [`DaemonConfig::node_listener`].
    pub node_listen: SocketAddr,
}

impl Default for DaemonConfig {
    fn default() -> Self {
        Self::legacy_defaults()
    }
}

impl DaemonConfig {
    /// Builds the legacy-schema defaults (original behavior and addresses).
    fn legacy_defaults() -> Self {
        Self {
            name: system_hostname(),
            gateway_listen: DEFAULT_GATEWAY_LISTEN,
            node_mode: NodeMode::Passive,
            node_peers: BTreeMap::new(),
            node_listener: NodeListener::Single(DEFAULT_NODE_LISTEN),
            tcp_pool: TcpPool::default(),
            legacy: true,
            node_listen: DEFAULT_NODE_LISTEN,
        }
    }

    /// Builds the `[daemon]`-schema defaults.
    fn daemon_defaults() -> Self {
        let listener = NodeListener::Port {
            port: DEFAULT_DAEMON_PORT,
            listen: Vec::new(),
        };
        let node_listen = listener.compat_address();
        Self {
            name: system_hostname(),
            gateway_listen: DEFAULT_GATEWAY_ADDRESS,
            node_mode: NodeMode::Active,
            node_peers: BTreeMap::new(),
            node_listener: listener,
            tcp_pool: TcpPool::default(),
            legacy: false,
            node_listen,
        }
    }

    /// Returns whether the configuration used the legacy schema.
    pub fn is_legacy(&self) -> bool {
        self.legacy
    }

    /// Returns the migration hint for legacy configurations.
    pub fn migration_hint(&self) -> Option<&'static str> {
        self.legacy.then_some(LEGACY_MIGRATION_HINT)
    }

    /// Returns a startup security warning when the gateway binds a
    /// non-loopback address, describing the access scope and the exposure of
    /// gateway-routed remote services.
    pub fn gateway_exposure_warning(&self) -> Option<String> {
        let address = self.gateway_listen;
        if address.ip().is_loopback() {
            return None;
        }
        let scope = if address.ip().is_unspecified() {
            format!("all local interfaces on port {}", address.port())
        } else {
            format!("{} on port {}", address.ip(), address.port())
        };
        Some(format!(
            "security warning: HTTP gateway listens on non-loopback address {address}; \
             clients that can reach {scope} may use the gateway and any remote node services \
             it routes to; firewall rules are not changed"
        ))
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
    let root = document.as_table();
    let daemon = root.get("daemon");
    let has_legacy = root.contains_key("gateway") || root.contains_key("node");
    if daemon.is_some() && has_legacy {
        return Err(ConfigError::Mixed(
            "cannot mix [daemon] with legacy [gateway]/[node]/[node.peers] tables; move all settings into [daemon]"
                .to_owned(),
        ));
    }
    match daemon {
        Some(Item::Table(table)) => {
            parse_daemon_entries(table.iter().map(|(k, v)| (k, v.as_value())))
        }
        Some(Item::Value(Value::InlineTable(table))) => {
            parse_daemon_entries(table.iter().map(|(k, v)| (k, Some(v))))
        }
        Some(_) => Err(ConfigError::InvalidDaemon(
            "daemon must be a table with fields name, port, listen, mode, gateway and tcp_pool"
                .to_owned(),
        )),
        None => parse_legacy_config(root),
    }
}

fn parse_daemon_entries<'a>(
    entries: impl Iterator<Item = (&'a str, Option<&'a Value>)>,
) -> Result<DaemonConfig, ConfigError> {
    let mut config = DaemonConfig::daemon_defaults();
    let mut port = DEFAULT_DAEMON_PORT;
    let mut listen: Vec<IpAddr> = Vec::new();
    for (key, value) in entries {
        match key {
            "name" => {
                let value = daemon_value("name", value)?;
                config.name = parse_daemon_name(value)?;
            }
            "port" => {
                let value = daemon_value("port", value)?;
                port = parse_daemon_port(value)?;
            }
            "listen" => {
                let value = daemon_value("listen", value)?;
                listen = parse_daemon_listen(value)?;
            }
            "mode" => {
                let value = daemon_value("mode", value)?;
                config.node_mode = parse_daemon_mode(value)?;
            }
            "gateway" => {
                let value = daemon_value("gateway", value)?;
                config.gateway_listen = parse_daemon_gateway(value)?;
            }
            "tcp_pool" => {
                let value = daemon_value("tcp_pool", value)?;
                config.tcp_pool = parse_daemon_tcp_pool(value)?;
            }
            other => {
                return Err(ConfigError::InvalidDaemon(format!(
                    "unknown field {other:?} in [daemon]"
                )));
            }
        }
    }
    let listener = NodeListener::Port { port, listen };
    config.node_listen = listener.compat_address();
    config.node_listener = listener;
    Ok(config)
}

fn daemon_value<'a>(key: &str, value: Option<&'a Value>) -> Result<&'a Value, ConfigError> {
    value.ok_or_else(|| {
        ConfigError::InvalidDaemon(format!(
            "daemon.{key} must be a plain value, not a nested table"
        ))
    })
}

fn parse_daemon_name(value: &Value) -> Result<String, ConfigError> {
    let text = value
        .as_str()
        .ok_or_else(|| ConfigError::InvalidDaemon("daemon.name must be a string".to_owned()))?;
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return Err(ConfigError::InvalidDaemon(
            "daemon.name must not be empty".to_owned(),
        ));
    }
    if trimmed.chars().count() > MAX_DAEMON_NAME_LEN || trimmed.chars().any(char::is_control) {
        return Err(ConfigError::InvalidDaemon(format!(
            "daemon.name must be at most {MAX_DAEMON_NAME_LEN} characters without control characters"
        )));
    }
    Ok(trimmed.to_owned())
}

fn parse_daemon_port(value: &Value) -> Result<u16, ConfigError> {
    let raw = value.as_integer().ok_or_else(|| {
        ConfigError::InvalidDaemon("daemon.port must be an integer between 0 and 65535".to_owned())
    })?;
    u16::try_from(raw).map_err(|_| {
        ConfigError::InvalidDaemon(format!(
            "daemon.port {raw} is out of range (must be between 0 and 65535)"
        ))
    })
}

fn parse_daemon_listen(value: &Value) -> Result<Vec<IpAddr>, ConfigError> {
    let array = value.as_array().ok_or_else(|| {
        ConfigError::InvalidDaemon(
            "daemon.listen must be an array of IP address strings (for example [\"127.0.0.1\"] or [])"
                .to_owned(),
        )
    })?;
    let mut addresses: Vec<IpAddr> = Vec::with_capacity(array.len());
    for item in array.iter() {
        let text = item.as_str().ok_or_else(|| {
            ConfigError::InvalidDaemon(
                "daemon.listen entries must be IP address strings".to_owned(),
            )
        })?;
        let address = text.parse::<IpAddr>().map_err(|_| {
            ConfigError::InvalidDaemon(format!(
                "daemon.listen entry {text:?} must be a numeric IP address without a port (for example \"127.0.0.1\" or \"::1\")"
            ))
        })?;
        if addresses.contains(&address) {
            return Err(ConfigError::InvalidDaemon(format!(
                "daemon.listen lists duplicate address {text:?}"
            )));
        }
        addresses.push(address);
    }
    Ok(addresses)
}

fn parse_daemon_mode(value: &Value) -> Result<NodeMode, ConfigError> {
    match value.as_str() {
        Some("active") => Ok(NodeMode::Active),
        Some("passive") => Ok(NodeMode::Passive),
        Some(other) => Err(ConfigError::InvalidDaemon(format!(
            "daemon.mode {other:?} must be \"active\" or \"passive\""
        ))),
        None => Err(ConfigError::InvalidDaemon(
            "daemon.mode must be a string (\"active\" or \"passive\")".to_owned(),
        )),
    }
}

fn parse_daemon_gateway(value: &Value) -> Result<SocketAddr, ConfigError> {
    let text = value.as_str().ok_or_else(|| {
        ConfigError::InvalidDaemon(
            "daemon.gateway must be a numeric IP:port string (for example \"127.0.0.1:5080\")"
                .to_owned(),
        )
    })?;
    text.parse::<SocketAddr>().map_err(|_| {
        ConfigError::InvalidDaemon(format!(
            "daemon.gateway {text:?} must be a numeric IP:port address (for example \"127.0.0.1:5080\")"
        ))
    })
}

fn parse_daemon_tcp_pool(value: &Value) -> Result<TcpPool, ConfigError> {
    let array = value.as_array().ok_or_else(|| {
        ConfigError::InvalidDaemon(
            "daemon.tcp_pool must be an array of two integers [start, end]".to_owned(),
        )
    })?;
    if array.len() != 2 {
        return Err(ConfigError::InvalidDaemon(format!(
            "daemon.tcp_pool must list exactly two integers [start, end], got {}",
            array.len()
        )));
    }
    let mut bounds = [0u16; 2];
    for (index, item) in array.iter().enumerate() {
        let raw = item.as_integer().ok_or_else(|| {
            ConfigError::InvalidDaemon("daemon.tcp_pool entries must be integers".to_owned())
        })?;
        bounds[index] = u16::try_from(raw)
            .ok()
            .filter(|port| *port > 0)
            .ok_or_else(|| {
                ConfigError::InvalidDaemon(format!(
                    "daemon.tcp_pool entry {raw} must be a TCP port between 1 and 65535"
                ))
            })?;
    }
    if bounds[0] > bounds[1] {
        return Err(ConfigError::InvalidDaemon(format!(
            "daemon.tcp_pool [{}, {}] must satisfy start <= end",
            bounds[0], bounds[1]
        )));
    }
    Ok(TcpPool {
        start: bounds[0],
        end: bounds[1],
    })
}

fn parse_legacy_config(root: &toml_edit::Table) -> Result<DaemonConfig, ConfigError> {
    let mut config = DaemonConfig::legacy_defaults();
    if let Some(item) = root.get("gateway") {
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
    if let Some(item) = root.get("node") {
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
            config.node_listener = NodeListener::Single(config.node_listen);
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

/// Returns the system host name used as the default display-only node name.
fn system_hostname() -> String {
    #[cfg(unix)]
    if let Some(name) = unix_hostname() {
        return name;
    }
    if let Ok(name) = std::env::var("COMPUTERNAME").or_else(|_| std::env::var("HOSTNAME")) {
        let trimmed = name.trim();
        if !trimmed.is_empty() && !trimmed.chars().any(char::is_control) {
            return trimmed.to_owned();
        }
    }
    "nexcab".to_owned()
}

#[cfg(unix)]
fn unix_hostname() -> Option<String> {
    let mut buffer = [0u8; 256];
    // SAFETY: `buffer` is a valid writable array passed with its full length.
    let result =
        unsafe { libc::gethostname(buffer.as_mut_ptr().cast::<std::ffi::c_char>(), buffer.len()) };
    if result != 0 {
        return None;
    }
    let end = buffer
        .iter()
        .position(|byte| *byte == 0)
        .unwrap_or(buffer.len());
    let text = String::from_utf8_lossy(&buffer[..end]).trim().to_owned();
    (!text.is_empty() && !text.chars().any(char::is_control)).then_some(text)
}

#[cfg(test)]
mod tests {
    use super::{
        ConfigError, DAEMON_CONFIG_TEMPLATE, DEFAULT_DAEMON_PORT, DEFAULT_GATEWAY_ADDRESS,
        DEFAULT_GATEWAY_LISTEN, DEFAULT_NODE_LISTEN, LEGACY_MIGRATION_HINT, NodeListener, NodeMode,
        TcpPool, parse_config,
    };

    fn peer_id() -> String {
        "0123456789abcdef".repeat(4)
    }

    #[test]
    fn template_is_header_active_with_commented_fields_and_parses_to_new_defaults() {
        assert!(DAEMON_CONFIG_TEMPLATE.contains("\n[daemon]\n"));
        for field in ["name", "port", "listen", "mode", "gateway", "tcp_pool"] {
            let commented = format!("# {field} = ");
            assert!(
                DAEMON_CONFIG_TEMPLATE.contains(&commented),
                "template must show {field} commented out"
            );
            let active = format!("\n{field} = ");
            assert!(
                !DAEMON_CONFIG_TEMPLATE.contains(&active),
                "template field {field} must stay commented out"
            );
        }
        let config = parse_config(DAEMON_CONFIG_TEMPLATE).expect("template parses");
        assert!(!config.legacy);
        assert!(config.migration_hint().is_none());
        assert!(!config.name.is_empty());
        assert_eq!(config.name, super::system_hostname());
        assert_eq!(config.gateway_listen, DEFAULT_GATEWAY_ADDRESS);
        assert_eq!(config.gateway_listen.to_string(), "127.0.0.1:5080");
        assert_eq!(config.node_mode, NodeMode::Active);
        assert_eq!(
            config.node_listener,
            NodeListener::Port {
                port: DEFAULT_DAEMON_PORT,
                listen: Vec::new(),
            }
        );
        assert_eq!(config.tcp_pool.start, 50000);
        assert_eq!(config.tcp_pool.end, 50999);
        assert!(config.node_peers.is_empty());
    }

    #[test]
    fn parses_explicit_daemon_table_and_inline_table() {
        let content = "\
[daemon]
name = \"home-pc\"
port = 0
listen = [\"127.0.0.1\", \"::1\"]
mode = \"passive\"
gateway = \"192.168.1.20:5080\"
tcp_pool = [50001, 50001]
";
        let config = parse_config(content).expect("daemon table");
        assert_eq!(config.name, "home-pc");
        assert_eq!(
            config.node_listener,
            NodeListener::Port {
                port: 0,
                listen: vec![
                    "127.0.0.1".parse().expect("ipv4"),
                    "::1".parse().expect("ipv6"),
                ],
            }
        );
        assert_eq!(config.node_mode, NodeMode::Passive);
        assert_eq!(config.gateway_listen.to_string(), "192.168.1.20:5080");
        assert_eq!(
            config.tcp_pool,
            TcpPool {
                start: 50001,
                end: 50001
            }
        );
        assert!(config.gateway_exposure_warning().is_some());

        let inline = "daemon = { name = \"box\", port = 5022, mode = \"active\", gateway = \"127.0.0.1:0\", tcp_pool = [1, 65535] }\n";
        let config = parse_config(inline).expect("inline daemon table");
        assert_eq!(config.name, "box");
        assert_eq!(config.node_mode, NodeMode::Active);
        assert_eq!(config.gateway_listen.to_string(), "127.0.0.1:0");
        assert_eq!(
            config.node_listener,
            NodeListener::Port {
                port: 5022,
                listen: Vec::new(),
            }
        );
        assert_eq!(
            config.tcp_pool,
            TcpPool {
                start: 1,
                end: 65535
            }
        );
        assert!(config.gateway_exposure_warning().is_none());
    }

    #[test]
    fn gateway_exposure_warning_covers_non_loopback_and_wildcard_scope() {
        let loopback = parse_config("[daemon]\ngateway = \"[::1]:5080\"\n").expect("loopback");
        assert!(loopback.gateway_exposure_warning().is_none());

        let lan = parse_config("[daemon]\ngateway = \"192.168.1.20:5080\"\n").expect("lan");
        let warning = lan
            .gateway_exposure_warning()
            .expect("non-loopback gateway warns");
        assert!(warning.contains("192.168.1.20:5080"), "{warning}");
        assert!(warning.contains("192.168.1.20 on port 5080"), "{warning}");
        assert!(warning.contains("remote node services"), "{warning}");
        assert!(warning.contains("firewall"), "{warning}");

        let wildcard = parse_config("[daemon]\ngateway = \"0.0.0.0:5080\"\n").expect("wildcard");
        let warning = wildcard
            .gateway_exposure_warning()
            .expect("wildcard gateway warns");
        assert!(
            warning.contains("all local interfaces on port 5080"),
            "{warning}"
        );
        assert!(warning.contains("0.0.0.0:5080"), "{warning}");
    }

    #[test]
    fn legacy_empty_placeholder_and_custom_root_keys_keep_original_behavior() {
        for content in [
            "",
            "# NexCab static runtime configuration.\n# Created on first start. Static parameters are added by later tasks.\n",
            "# custom configuration\nsetting = 1\n[other]\nname = \"keep\"\n",
            "[gateway]\n",
        ] {
            let config = parse_config(content).expect("legacy config parses");
            assert!(config.legacy);
            assert_eq!(config.gateway_listen, DEFAULT_GATEWAY_LISTEN);
            assert_eq!(config.gateway_listen.to_string(), "127.0.0.1:8787");
            assert_eq!(config.node_listen, DEFAULT_NODE_LISTEN);
            assert_eq!(
                config.node_listener,
                NodeListener::Single(DEFAULT_NODE_LISTEN)
            );
            assert_eq!(config.node_mode, NodeMode::Passive);
            assert!(config.node_peers.is_empty());
            assert_eq!(config.migration_hint(), Some(LEGACY_MIGRATION_HINT));
            assert!(config.gateway_exposure_warning().is_none());
        }
    }

    #[test]
    fn legacy_gateway_and_node_tables_keep_original_addresses_and_peers() {
        let peer = peer_id();
        let content = format!(
            "[gateway]\nlisten = \"127.0.0.1:0\"\n\n[node]\nlisten = \"192.168.1.20:5022\"\nmode = \"active\"\n\n[node.peers]\n\"{peer}\" = [\"192.168.1.10:5022\", \"192.168.1.10:5023\"]\n"
        );
        let config = parse_config(&content).expect("legacy active config");
        assert!(config.legacy);
        assert_eq!(config.gateway_listen.to_string(), "127.0.0.1:0");
        assert_eq!(config.node_listen.to_string(), "192.168.1.20:5022");
        assert_eq!(
            config.node_listener,
            NodeListener::Single("192.168.1.20:5022".parse().expect("addr"))
        );
        assert_eq!(config.node_mode, NodeMode::Active);
        assert_eq!(
            config.node_peers.get(&peer),
            Some(&vec![
                "192.168.1.10:5022".parse().expect("addr"),
                "192.168.1.10:5023".parse().expect("addr"),
            ])
        );

        let legacy_gateway =
            parse_config("[gateway]\nlisten = \"127.0.0.1:9000\"\n").expect("legacy");
        assert_eq!(legacy_gateway.gateway_listen.to_string(), "127.0.0.1:9000");
        assert_eq!(legacy_gateway.node_listen, DEFAULT_NODE_LISTEN);
        assert_eq!(legacy_gateway.node_mode, NodeMode::Passive);

        let v6 = parse_config("[node]\nlisten = \"[::1]:5023\"\n").expect("v6");
        assert_eq!(v6.node_listen.to_string(), "[::1]:5023");

        let inline = format!(
            "node = {{ listen = \"127.0.0.1:0\", mode = \"active\", peers = {{ \"{peer}\" = [\"192.168.1.10:5022\"] }} }}\n"
        );
        let config = parse_config(&inline).expect("inline legacy node");
        assert_eq!(
            config.node_peers.get(&peer),
            Some(&vec!["192.168.1.10:5022".parse().expect("addr")])
        );
    }

    #[test]
    fn rejects_mixed_daemon_and_legacy_tables() {
        for content in [
            "[daemon]\nport = 5022\n\n[gateway]\nlisten = \"127.0.0.1:8787\"\n",
            "[daemon]\nport = 5022\n\n[node]\nlisten = \"127.0.0.1:0\"\n",
            "[daemon]\nport = 5022\n\n[node.peers]\n",
            "daemon = { port = 5022 }\ngateway = { listen = \"127.0.0.1:8787\" }\n",
        ] {
            let error = parse_config(content).expect_err("mixed schema must be rejected");
            assert!(
                matches!(error, ConfigError::Mixed(_)),
                "content {content:?}: {error:?}"
            );
            let message = error.to_string();
            assert!(message.contains("cannot mix [daemon]"), "{message}");
            assert!(message.contains("legacy"), "{message}");
        }
    }

    #[test]
    fn rejects_unknown_and_invalid_daemon_fields() {
        for content in [
            "[daemon]\nextra = 1\n",
            "[daemon]\nnode = 1\n",
            "daemon = 1\n",
            "[daemon.name]\nvalue = \"x\"\n",
            "[daemon]\nname = 1\n",
            "[daemon]\nname = \"   \"\n",
            "[daemon]\nname = \"bad\\nname\"\n",
            "[daemon]\nport = \"5022\"\n",
            "[daemon]\nport = -1\n",
            "[daemon]\nport = 65536\n",
            "[daemon]\nlisten = \"127.0.0.1\"\n",
            "[daemon]\nlisten = [1]\n",
            "[daemon]\nlisten = [\"localhost\"]\n",
            "[daemon]\nlisten = [\"127.0.0.1:5022\"]\n",
            "[daemon]\nlisten = [\"127.0.0.1\", \"127.0.0.1\"]\n",
            "[daemon]\nmode = 1\n",
            "[daemon]\nmode = \"dial\"\n",
            "[daemon]\ngateway = 5080\n",
            "[daemon]\ngateway = \"localhost:5080\"\n",
            "[daemon]\ngateway = \"127.0.0.1\"\n",
            "[daemon]\ngateway = \"127.0.0.1:70000\"\n",
            "[daemon\nport = 5022\n",
        ] {
            let error = parse_config(content).expect_err("invalid daemon config must be rejected");
            assert!(
                matches!(error, ConfigError::InvalidDaemon(_) | ConfigError::Parse(_)),
                "unexpected error for {content:?}: {error:?}"
            );
            if content.contains("extra") || content.contains("node = 1") {
                let message = error.to_string();
                assert!(message.contains("unknown field"), "{message}");
            }
        }
    }

    #[test]
    fn node_bind_plan_expands_default_dual_stack_and_explicit_addresses() {
        let fresh = parse_config(DAEMON_CONFIG_TEMPLATE).expect("template parses");
        let plan = fresh.node_listener.bind_plan();
        assert_eq!(
            plan.addresses,
            vec![
                "0.0.0.0:5022".parse().expect("ipv4 wildcard"),
                "[::]:5022".parse().expect("ipv6 wildcard"),
            ]
        );
        assert!(plan.allow_family_fallback);

        let explicit = parse_config("[daemon]\nport = 6000\nlisten = [\"127.0.0.1\", \"::1\"]\n")
            .expect("explicit list");
        let plan = explicit.node_listener.bind_plan();
        assert_eq!(
            plan.addresses,
            vec![
                "127.0.0.1:6000".parse().expect("ipv4"),
                "[::1]:6000".parse().expect("ipv6"),
            ]
        );
        assert!(!plan.allow_family_fallback);

        let legacy = parse_config("[node]\nlisten = \"192.168.1.20:5022\"\n")
            .expect("legacy single listener");
        let plan = legacy.node_listener.bind_plan();
        assert_eq!(
            plan.addresses,
            vec!["192.168.1.20:5022".parse().expect("legacy address")]
        );
        assert!(!plan.allow_family_fallback);
    }

    #[test]
    fn validates_tcp_pool_closed_interval_bounds() {
        let minimum = parse_config("[daemon]\ntcp_pool = [1, 2]\n").expect("lower bound 1");
        assert_eq!(minimum.tcp_pool, TcpPool { start: 1, end: 2 });
        let maximum = parse_config("[daemon]\ntcp_pool = [65534, 65535]\n").expect("upper bound");
        assert_eq!(
            maximum.tcp_pool,
            TcpPool {
                start: 65534,
                end: 65535
            }
        );
        for content in [
            "[daemon]\ntcp_pool = [0, 50000]\n",
            "[daemon]\ntcp_pool = [50000, 65536]\n",
            "[daemon]\ntcp_pool = [50999, 50000]\n",
            "[daemon]\ntcp_pool = [50000]\n",
            "[daemon]\ntcp_pool = [50000, 50001, 50002]\n",
            "[daemon]\ntcp_pool = 50000\n",
            "[daemon]\ntcp_pool = [\"50000\", \"50999\"]\n",
            "[daemon]\ntcp_pool = [50000.0, 50999.0]\n",
        ] {
            let error = parse_config(content).expect_err("invalid tcp_pool must be rejected");
            assert!(
                matches!(error, ConfigError::InvalidDaemon(_)),
                "unexpected error for {content:?}: {error:?}"
            );
        }
    }

    #[test]
    fn rejects_invalid_legacy_node_config() {
        for content in [
            "[node]\nlisten = \"example.com:5022\"\n",
            "[node]\nlisten = 5022\n",
            "[node]\nlisten = \"127.0.0.1:5022\"\nextra = 1\n",
            "node = 1\n",
        ] {
            let error = parse_config(content).expect_err("legacy node config must be rejected");
            assert!(matches!(
                error,
                ConfigError::InvalidNode(_) | ConfigError::Parse(_)
            ));
        }
    }

    #[test]
    fn rejects_invalid_legacy_node_mode_and_peer_entries() {
        let peer = peer_id();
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
                parse_config(&content).expect_err("invalid legacy node mode or peers rejected");
            assert!(
                matches!(error, ConfigError::InvalidNode(_) | ConfigError::Parse(_)),
                "content {content:?}: {error:?}"
            );
        }
    }

    #[test]
    fn rejects_legacy_gateway_unknown_fields_and_non_loopback_values() {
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
            let error = parse_config(content).expect_err("legacy config must be rejected");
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

        for content in [
            "[gateway]\nlisten = \"127.0.0.1:0\"\n",
            "[gateway]\nlisten = \"127.12.0.1:9000\"\n",
            "[gateway]\nlisten = \"[::1]:0\"\n",
            "gateway = { listen = \"127.0.0.1:8788\" }\n",
        ] {
            let config = parse_config(content).expect("legacy loopback gateway parses");
            assert!(config.gateway_listen.ip().is_loopback());
        }
    }
}
