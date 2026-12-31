//! Static daemon configuration (`config.toml`).
//!
//! Existing files require the root `[daemon]` table (or inline
//! `daemon = { ... }`). The prototype root keys `node` and `gateway` are
//! rejected. Other unknown root keys and tables are ignored. Unknown fields
//! in the daemon and gateway authentication tables are rejected.
//!
//! Defaults: the system host name, port 5022, all IPv4 and IPv6 interfaces,
//! active peer dialing, gateway at 127.0.0.1:5080 and TCP mapping pool
//! [50000, 50999]. A non-loopback gateway logs a startup security warning.
//!
//! The optional root-level `[gateway_auth]` table (also accepted inline)
//! configures inbound credential validation with `enabled` (default
//! `false`) and `tokens`.

use std::fmt;
use std::fs;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4};
use std::path::Path;

use toml_edit::{DocumentMut, Item, Value};

use crate::services::ServiceLayout;

/// Default HTTP gateway listener address for `[daemon]` configurations.
pub const DEFAULT_GATEWAY_ADDRESS: SocketAddr =
    SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(127, 0, 0, 1), 5080));

/// Default SSH node listener port for `[daemon]` configurations.
pub const DEFAULT_DAEMON_PORT: u16 = 5022;

/// Default automatic TCP port pool start (inclusive) for `[daemon]` configs.
pub const DEFAULT_TCP_POOL_START: u16 = 50000;

/// Default automatic TCP port pool end (inclusive) for `[daemon]` configs.
pub const DEFAULT_TCP_POOL_END: u16 = 50999;

/// Maximum accepted length of the display-only `[daemon].name`.
pub const MAX_DAEMON_NAME_LEN: usize = 255;

/// Maximum accepted length of one `[gateway_auth].tokens` entry.
///
/// Kept in sync with the gateway entry decision
/// (`nexcab_gateway::MAX_CREDENTIAL_LEN`).
pub const MAX_GATEWAY_AUTH_TOKEN_LEN: usize = nexcab_gateway::MAX_CREDENTIAL_LEN;

/// English-commented template written when `config.toml` does not exist yet.
///
/// The `[daemon]` header is active while every field stays commented out, so a
/// fresh installation parses with the default settings. Existing files are
/// never overwritten.
pub const DAEMON_CONFIG_TEMPLATE: &str = "\
# NexCab daemon configuration.
# Created on first start. Edit this file and restart the daemon to apply changes.
# Every field is optional; the commented value shows the default.

[daemon]
# Display-only node name shown by status output and tools.
# Defaults to the system host name. It does not change the node identity.
# name = \"home-pc\"

# TCP port for the SSH node listener (1-65535).
# port = 5022

# IP addresses the SSH node listener binds to.
# An empty list listens on all IPv4 and IPv6 interfaces using independent
# dual-stack sockets (IPv6 sockets are IPv6-only). Example: [\"127.0.0.1\", \"::1\"]
# listen = []

# Peer connection mode: \"active\" dials enrolled peers and retries.
# \"passive\" only accepts; \"startup\" tries known peers once at startup.
# mode = \"active\"

# HTTP gateway listener as a numeric IP:port address (port 1-65535).
# A non-loopback address is allowed explicitly and logs a startup security
# warning: clients that can reach it may use the gateway and the remote node
# services it routes to. Firewall rules are never changed by the daemon.
# gateway = \"127.0.0.1:5080\"

# Automatic TCP port pool as an inclusive [start, end] range.
# The daemon binds loopback listeners as remote TCP services are mapped.
# tcp_pool = [50000, 50999]
";

/// Peer connection mode selected by the node configuration.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NodeMode {
    /// Listen only; accepted sessions are used, no outbound dialing.
    Passive,
    /// Listen and dial peers that have an active relation.
    Active,
    /// Dial each eligible peer once at startup, then only accept.
    Startup,
}

impl NodeMode {
    /// Parses a connection mode accepted by the daemon and offline maintenance.
    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "active" => Some(Self::Active),
            "passive" => Some(Self::Passive),
            "startup" => Some(Self::Startup),
            _ => None,
        }
    }

    /// Returns the configuration text for this mode.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Passive => "passive",
            Self::Active => "active",
            Self::Startup => "startup",
        }
    }
}

/// Validated `[gateway_auth]` configuration for gateway inbound credential
/// validation.
///
/// The trusted-network default is no inbound validation (`enabled = false`).
/// When enabled, the first connection presents `?token=<credential>`, the
/// gateway validates it against the configured tokens and seeds the
/// `nexcab_gateway_token` cookie; later requests present the cookie. Tokens
/// live in this file (home-directory permissions, same trust class as the
/// node identity key) and are never logged or exposed in error bodies.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct GatewayAuthConfig {
    /// Whether inbound credential validation is enforced.
    pub enabled: bool,
    /// Configured valid credentials; required (non-empty) when enabled.
    pub tokens: Vec<String>,
}

/// Automatic TCP port pool as an inclusive `[start, end]` range.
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

/// SSH node listener port and bind IP list.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NodeListener {
    /// Fixed TCP port shared by all bound sockets.
    pub port: u16,
    /// Explicit bind IP list; empty means all IPv4 and IPv6 interfaces.
    pub listen: Vec<IpAddr>,
}

impl NodeListener {
    /// Returns the concrete socket addresses to bind and whether an
    /// unavailable address family may be skipped for this plan.
    ///
    /// The default empty list expands to independent IPv4 and IPv6 wildcard
    /// sockets and may degrade to a single family on single-stack hosts.
    /// Explicit address lists never degrade: any bind failure is an error.
    pub fn bind_plan(&self) -> NodeBindPlan {
        let port = self.port;
        if self.listen.is_empty() {
            return NodeBindPlan {
                addresses: vec![
                    SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), port),
                    SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), port),
                ],
                allow_family_fallback: true,
            };
        }
        NodeBindPlan {
            addresses: self
                .listen
                .iter()
                .map(|address| SocketAddr::new(*address, port))
                .collect(),
            allow_family_fallback: false,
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
    /// The required daemon table is absent.
    MissingDaemon,
    /// The root contains a prototype configuration section.
    UnsupportedPrototype(&'static str),
    /// The `[daemon]` table or one of its fields is invalid.
    InvalidDaemon(String),
    /// The `[gateway_auth]` table or one of its fields is invalid.
    InvalidGatewayAuth(String),
}

impl fmt::Display for ConfigError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(error) => write!(formatter, "config I/O error: {error}"),
            Self::Parse(message) => write!(formatter, "config TOML parse error: {message}"),
            Self::MissingDaemon => write!(formatter, "config requires a [daemon] table"),
            Self::UnsupportedPrototype(table) => write!(
                formatter,
                "unsupported prototype config section {table}; use the [daemon] table"
            ),
            Self::InvalidDaemon(message) => {
                write!(formatter, "invalid [daemon] config: {message}")
            }
            Self::InvalidGatewayAuth(message) => {
                write!(formatter, "invalid [gateway_auth] config: {message}")
            }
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
    /// HTTP gateway listener address with a fixed port.
    pub gateway_listen: SocketAddr,
    /// Peer connection mode; defaults to active.
    pub node_mode: NodeMode,
    /// SSH node listener bind plan.
    pub node_listener: NodeListener,
    /// Automatic TCP port pool.
    pub tcp_pool: TcpPool,
    /// Service directory discovery layout.
    pub service_layout: ServiceLayout,
    /// Optional gateway inbound credential validation (`[gateway_auth]`).
    pub gateway_auth: GatewayAuthConfig,
}

impl Default for DaemonConfig {
    fn default() -> Self {
        Self {
            name: system_hostname(),
            gateway_listen: DEFAULT_GATEWAY_ADDRESS,
            node_mode: NodeMode::Active,
            node_listener: NodeListener {
                port: DEFAULT_DAEMON_PORT,
                listen: Vec::new(),
            },
            tcp_pool: TcpPool::default(),
            service_layout: ServiceLayout::Flat,
            gateway_auth: GatewayAuthConfig::default(),
        }
    }
}

impl DaemonConfig {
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
    // Inspect the parsed root so table headers, dotted keys and inline tables
    // have the same rejection behavior.
    for (key, section) in [("node", "[node]/[node.peers]"), ("gateway", "[gateway]")] {
        if root.contains_key(key) {
            return Err(ConfigError::UnsupportedPrototype(section));
        }
    }
    let mut config = match root.get("daemon") {
        Some(Item::Table(table)) => {
            parse_daemon_entries(table.iter().map(|(k, v)| (k, v.as_value())))
        }
        Some(Item::Value(Value::InlineTable(table))) => {
            parse_daemon_entries(table.iter().map(|(k, v)| (k, Some(v))))
        }
        Some(_) => Err(ConfigError::InvalidDaemon(
            "daemon must be a table with fields name, port, listen, mode, gateway, tcp_pool and service_layout"
                .to_owned(),
        )),
        None => Err(ConfigError::MissingDaemon),
    }?;
    if let Some(item) = root.get("gateway_auth") {
        config.gateway_auth = parse_gateway_auth_item(item)?;
    }
    Ok(config)
}

fn parse_gateway_auth_item(item: &Item) -> Result<GatewayAuthConfig, ConfigError> {
    match item {
        Item::Table(table) => {
            parse_gateway_auth_entries(table.iter().map(|(key, value)| (key, value.as_value())))
        }
        Item::Value(Value::InlineTable(table)) => {
            parse_gateway_auth_entries(table.iter().map(|(key, value)| (key, Some(value))))
        }
        _ => Err(ConfigError::InvalidGatewayAuth(
            "gateway_auth must be a table with fields enabled and tokens".to_owned(),
        )),
    }
}

fn parse_gateway_auth_entries<'a>(
    entries: impl Iterator<Item = (&'a str, Option<&'a Value>)>,
) -> Result<GatewayAuthConfig, ConfigError> {
    let mut config = GatewayAuthConfig::default();
    for (key, value) in entries {
        match key {
            "enabled" => {
                let value = value.ok_or_else(|| {
                    ConfigError::InvalidGatewayAuth(
                        "gateway_auth.enabled must be a plain value, not a nested table".to_owned(),
                    )
                })?;
                config.enabled = value.as_bool().ok_or_else(|| {
                    ConfigError::InvalidGatewayAuth(
                        "gateway_auth.enabled must be a boolean".to_owned(),
                    )
                })?;
            }
            "tokens" => {
                let value = value.ok_or_else(|| {
                    ConfigError::InvalidGatewayAuth(
                        "gateway_auth.tokens must be a plain value, not a nested table".to_owned(),
                    )
                })?;
                config.tokens = parse_gateway_auth_tokens(value)?;
            }
            other => {
                return Err(ConfigError::InvalidGatewayAuth(format!(
                    "unknown field {other:?} in [gateway_auth]"
                )));
            }
        }
    }
    if config.enabled && config.tokens.is_empty() {
        return Err(ConfigError::InvalidGatewayAuth(
            "gateway_auth.enabled requires a non-empty gateway_auth.tokens list".to_owned(),
        ));
    }
    Ok(config)
}

fn parse_gateway_auth_tokens(value: &Value) -> Result<Vec<String>, ConfigError> {
    let array = value.as_array().ok_or_else(|| {
        ConfigError::InvalidGatewayAuth(
            "gateway_auth.tokens must be an array of credential strings".to_owned(),
        )
    })?;
    let mut tokens: Vec<String> = Vec::with_capacity(array.len());
    for item in array.iter() {
        let text = item.as_str().ok_or_else(|| {
            ConfigError::InvalidGatewayAuth(
                "gateway_auth.tokens entries must be strings".to_owned(),
            )
        })?;
        validate_gateway_auth_token(text)?;
        if tokens.iter().any(|existing| existing == text) {
            return Err(ConfigError::InvalidGatewayAuth(
                "gateway_auth.tokens lists a duplicate credential".to_owned(),
            ));
        }
        tokens.push(text.to_owned());
    }
    Ok(tokens)
}

fn validate_gateway_auth_token(text: &str) -> Result<(), ConfigError> {
    if text.is_empty() {
        return Err(ConfigError::InvalidGatewayAuth(
            "gateway_auth.tokens entries must not be empty".to_owned(),
        ));
    }
    if text.len() > MAX_GATEWAY_AUTH_TOKEN_LEN {
        return Err(ConfigError::InvalidGatewayAuth(format!(
            "gateway_auth.tokens entries must be at most {MAX_GATEWAY_AUTH_TOKEN_LEN} bytes"
        )));
    }
    // Credentials travel in a URL query parameter and a cookie value, so they
    // must exclude whitespace, control characters and the cookie/query
    // separator and quoting characters.
    if text.bytes().any(|byte| {
        byte.is_ascii_control()
            || byte.is_ascii_whitespace()
            || matches!(byte, b'"' | b',' | b';' | b'\\')
    }) {
        return Err(ConfigError::InvalidGatewayAuth(
            "gateway_auth.tokens entries must not contain whitespace, control characters, quotes, commas or semicolons".to_owned(),
        ));
    }
    Ok(())
}

fn parse_daemon_entries<'a>(
    entries: impl Iterator<Item = (&'a str, Option<&'a Value>)>,
) -> Result<DaemonConfig, ConfigError> {
    let mut config = DaemonConfig::default();
    for (key, value) in entries {
        match key {
            "name" => {
                let value = daemon_value("name", value)?;
                config.name = parse_daemon_name(value)?;
            }
            "port" => {
                let port = daemon_value("port", value)?.as_integer().ok_or_else(|| {
                    ConfigError::InvalidDaemon(
                        "daemon.port must be an integer between 1 and 65535".to_owned(),
                    )
                })?;
                config.node_listener.port = parse_listener_port(port)?;
            }
            "listen" => {
                let value = daemon_value("listen", value)?;
                config.node_listener.listen = parse_daemon_listen(value)?;
            }
            "mode" => {
                let value = daemon_value("mode", value)?;
                config.node_mode = parse_daemon_mode(value)?;
            }
            "gateway" => {
                let address = daemon_value("gateway", value)?.as_str().ok_or_else(|| {
                    ConfigError::InvalidDaemon("daemon.gateway must be a numeric IP:port string (for example \"127.0.0.1:5080\")".to_owned())
                })?;
                config.gateway_listen = parse_gateway_address(address)?;
            }
            "service_layout" => {
                config.service_layout =
                    parse_service_layout(daemon_value("service_layout", value)?.as_str())?;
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
    Ok(config)
}

/// Parses an explicit service layout selection from `[daemon]`.
pub fn parse_service_layout(value: Option<&str>) -> Result<ServiceLayout, ConfigError> {
    match value {
        Some("tree") => Ok(ServiceLayout::Tree),
        Some("flat") => Ok(ServiceLayout::Flat),
        _ => Err(ConfigError::InvalidDaemon(
            "daemon.service_layout must be \"flat\" or \"tree\"".to_owned(),
        )),
    }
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

fn checked_port(raw: i64) -> Option<u16> {
    u16::try_from(raw).ok().filter(|port| *port != 0)
}

/// Checks the node listener port for startup and offline maintenance.
pub fn parse_listener_port(raw: i64) -> Result<u16, ConfigError> {
    checked_port(raw).ok_or_else(|| {
        ConfigError::InvalidDaemon(
            "daemon.port must be a non-zero TCP port between 1 and 65535".to_owned(),
        )
    })
}

/// Parses the explicit node bind addresses for startup and offline maintenance.
pub fn parse_daemon_listen(value: &Value) -> Result<Vec<IpAddr>, ConfigError> {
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
        Some(mode) => NodeMode::parse(mode).ok_or_else(|| {
            ConfigError::InvalidDaemon(format!(
                "daemon.mode {mode:?} must be \"active\", \"passive\", or \"startup\""
            ))
        }),
        None => Err(ConfigError::InvalidDaemon(
            "daemon.mode must be a string (\"active\", \"passive\", or \"startup\")".to_owned(),
        )),
    }
}

/// Checks the gateway bind address for startup and offline maintenance.
pub fn parse_gateway_address(text: &str) -> Result<SocketAddr, ConfigError> {
    let address = text.parse::<SocketAddr>().map_err(|_| {
        ConfigError::InvalidDaemon(format!(
            "daemon.gateway {text:?} must be a numeric IP:port address (for example \"127.0.0.1:5080\")"
        ))
    })?;
    if address.port() == 0 {
        return Err(ConfigError::InvalidDaemon(
            "daemon.gateway requires a non-zero TCP port between 1 and 65535".to_owned(),
        ));
    }
    // An IPv4-mapped IPv6 listen address is ambiguous: its loopback
    // classification and bind behavior depend on the OS dual-stack semantics.
    // Require the plain IPv4 or IPv6 form so the trust model stays explicit.
    if let std::net::IpAddr::V6(v6) = address.ip()
        && v6.to_ipv4_mapped().is_some()
    {
        return Err(ConfigError::InvalidDaemon(format!(
            "daemon.gateway {text:?} must not be an IPv4-mapped IPv6 address; use the plain IPv4 (\"127.0.0.1:5080\") or IPv6 (\"[::1]:5080\") form"
        )));
    }
    Ok(address)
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
    let mut bounds = [0; 2];
    for (index, item) in array.iter().enumerate() {
        bounds[index] = item.as_integer().ok_or_else(|| {
            ConfigError::InvalidDaemon("daemon.tcp_pool entries must be integers".to_owned())
        })?;
    }
    parse_tcp_pool_bounds(bounds)
}

/// Checks the inclusive mapping range for startup and offline maintenance.
pub fn parse_tcp_pool_bounds(bounds: [i64; 2]) -> Result<TcpPool, ConfigError> {
    let [Some(start), Some(end)] = bounds.map(checked_port) else {
        return Err(ConfigError::InvalidDaemon(format!(
            "daemon.tcp_pool {bounds:?} must contain non-zero TCP ports between 1 and 65535"
        )));
    };
    if start > end {
        return Err(ConfigError::InvalidDaemon(format!(
            "daemon.tcp_pool [{start}, {end}] must satisfy start <= end"
        )));
    }
    Ok(TcpPool { start, end })
}

#[cfg(test)]
pub(crate) fn passive_test_config() -> String {
    let node = crate::ports::free_port();
    let gateway = crate::ports::free_port();
    format!(
        "[daemon]\nport = {node}\nlisten = [\"127.0.0.1\"]\nmode = \"passive\"\ngateway = \"127.0.0.1:{gateway}\"\n"
    )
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
        MAX_GATEWAY_AUTH_TOKEN_LEN, NodeListener, NodeMode, TcpPool, parse_config,
    };

    #[test]
    fn template_is_header_active_with_commented_fields_and_parses_to_defaults() {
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
        assert!(!config.name.is_empty());
        assert_eq!(config.name, super::system_hostname());
        assert_eq!(config.gateway_listen, DEFAULT_GATEWAY_ADDRESS);
        assert_eq!(config.gateway_listen.to_string(), "127.0.0.1:5080");
        assert_eq!(config.node_mode, NodeMode::Active);
        assert_eq!(
            config.node_listener,
            NodeListener {
                port: DEFAULT_DAEMON_PORT,
                listen: Vec::new(),
            }
        );
        assert_eq!(config.tcp_pool.start, 50000);
        assert_eq!(config.tcp_pool.end, 50999);
    }

    #[test]
    fn parses_explicit_daemon_table_and_inline_table() {
        let content = "\
[daemon]
name = \"home-pc\"
port = 1
listen = [\"127.0.0.1\", \"::1\"]
mode = \"passive\"
gateway = \"192.168.1.20:5080\"
tcp_pool = [50001, 50001]
";
        let config = parse_config(content).expect("daemon table");
        assert_eq!(config.name, "home-pc");
        assert_eq!(
            config.node_listener,
            NodeListener {
                port: 1,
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

        let inline = "daemon = { name = \"box\", port = 5022, mode = \"active\", gateway = \"127.0.0.1:65535\", tcp_pool = [1, 65535] }\n";
        let config = parse_config(inline).expect("inline daemon table");
        assert_eq!(config.name, "box");
        assert_eq!(config.node_mode, NodeMode::Active);
        assert_eq!(config.gateway_listen.to_string(), "127.0.0.1:65535");
        assert_eq!(
            config.node_listener,
            NodeListener {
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
    fn existing_configuration_requires_daemon_table() {
        for content in [
            "",
            "# NexCab static runtime configuration.\n# Created on first start. Static parameters are added by later tasks.\n",
            "# custom configuration\nsetting = 1\n[other]\nname = \"keep\"\n",
            "[gateway_auth]\nenabled = false\n",
        ] {
            let error = parse_config(content).expect_err("existing config must contain daemon");
            assert!(matches!(error, ConfigError::MissingDaemon), "{error}");
            assert!(error.to_string().contains("[daemon]"), "{error}");
        }
    }

    #[test]
    fn ignores_unknown_root_entries_with_daemon_table() {
        let config = parse_config(
            "setting = 1\n[daemon]\n[other]\nname = \"keep\"\n[extension.node]\nmode = \"custom\"\n[extension.gateway]\nenabled = true\n",
        )
        .expect("extension keys are ignored");
        assert_eq!(config, super::DaemonConfig::default());
    }

    #[test]
    fn rejects_prototype_tables_in_any_root_shape() {
        let peer = "0123456789abcdef".repeat(4);
        for (content, expected_section) in [
            ("[node]\nlisten = \"127.0.0.1:0\"\n".to_owned(), "[node]"),
            ("[node]\nlisten = \"[::]:0\"\n".to_owned(), "[node]"),
            (format!("[node.peers]\n\"{peer}\" = [\"127.0.0.1:5000\"]\n"), "[node.peers]"),
            ("[daemon]\n[node.peers]\n".to_owned(), "[node.peers]"),
            ("[\"node\"]\nmode = \"passive\"\n".to_owned(), "[node]"),
            ("node.listen = \"127.0.0.1:0\"\n[daemon]\n".to_owned(), "[node]"),
            ("node = 1\n[daemon]\n".to_owned(), "[node]"),
            ("[[node]]\n".to_owned(), "[node]"),
            (
                format!("daemon = {{ port = 5022 }}\nnode = {{ peers = {{ \"{peer}\" = [\"127.0.0.1:5000\"] }} }}\n"),
                "[node.peers]",
            ),
            (
                "[gateway]\nlisten = \"127.0.0.1:0\"\n[gateway_auth]\nenabled = true\ntokens = [\"example\"]\n".to_owned(),
                "[gateway]",
            ),
            ("[daemon]\n[gateway]\nlisten = \"0.0.0.0:5080\"\n".to_owned(), "[gateway]"),
            ("daemon = {}\ngateway = { listen = \"127.0.0.1:0\" }\n".to_owned(), "[gateway]"),
            ("gateway.listen = \"127.0.0.1:0\"\n[daemon]\n".to_owned(), "[gateway]"),
            ("gateway = 1\n[daemon]\n".to_owned(), "[gateway]"),
            ("[[gateway]]\n".to_owned(), "[gateway]"),
        ] {
            let error = parse_config(&content).expect_err("prototype config rejected");
            assert!(matches!(error, ConfigError::UnsupportedPrototype(_)), "{error}");
            let message = error.to_string();
            assert!(message.contains(expected_section), "{content:?}: {message}");
            assert!(message.contains("[daemon]"), "{message}");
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
            "[daemon]\ngateway = \"[::ffff:127.0.0.1]:5080\"\n",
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
    fn fixed_ports_apply_to_tables_and_inline_config() {
        for (field, invalid) in [
            ("port", "0"),
            ("gateway", "\"127.0.0.1:0\""),
            ("gateway", "\"0.0.0.0:0\""),
            ("gateway", "\"[::1]:0\""),
            ("gateway", "\"[::]:0\""),
        ] {
            for input in [
                format!("[daemon]\n{field} = {invalid}\n"),
                format!("daemon = {{ {field} = {invalid} }}\n"),
            ] {
                let error = parse_config(&input).expect_err("zero is not a fixed port");
                let message = error.to_string();
                assert!(message.contains(&format!("daemon.{field}")), "{message}");
                assert!(message.contains("non-zero"), "{message}");
            }
        }
        for port in [1, u16::MAX] {
            let input = format!("[daemon]\nport = {port}\ngateway = \"[::1]:{port}\"\n");
            let config = parse_config(&input).expect("boundary ports");
            assert_eq!(config.node_listener.port, port);
            assert_eq!(config.gateway_listen.port(), port);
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
    fn daemon_gateway_accepts_dual_stack_forms_and_rejects_mapped_addresses() {
        // Numeric IPv4, IPv6, wildcard and specific non-loopback forms are all
        // accepted; the listen address is the trust boundary.
        for (content, expected) in [
            ("[daemon]\ngateway = \"127.0.0.1:5080\"\n", "127.0.0.1:5080"),
            ("[daemon]\ngateway = \"[::1]:5080\"\n", "[::1]:5080"),
            ("[daemon]\ngateway = \"0.0.0.0:5080\"\n", "0.0.0.0:5080"),
            ("[daemon]\ngateway = \"[::]:5080\"\n", "[::]:5080"),
            (
                "[daemon]\ngateway = \"192.168.1.20:5080\"\n",
                "192.168.1.20:5080",
            ),
        ] {
            let config = parse_config(content).expect("dual-stack gateway form parses");
            assert_eq!(config.gateway_listen.to_string(), expected);
        }

        // Loopback forms stay inside the local trust domain (no warning);
        // non-loopback and wildcard forms warn.
        for loopback in ["127.0.0.1:5080", "127.12.34.56:5080", "[::1]:5080"] {
            let config =
                parse_config(&format!("[daemon]\ngateway = \"{loopback}\"\n")).expect("loopback");
            assert!(config.gateway_exposure_warning().is_none(), "{loopback}");
        }
        for exposed in ["0.0.0.0:5080", "[::]:5080", "192.168.1.20:5080"] {
            let config =
                parse_config(&format!("[daemon]\ngateway = \"{exposed}\"\n")).expect("exposed");
            assert!(config.gateway_exposure_warning().is_some(), "{exposed}");
        }

        // An IPv4-mapped IPv6 listen address is ambiguous (loopback
        // classification and bind behavior depend on OS dual-stack semantics)
        // and is rejected before binding.
        for mapped in [
            "[::ffff:127.0.0.1]:5080",
            "[::ffff:192.168.1.20]:5080",
            "[::ffff:0.0.0.0]:5080",
        ] {
            let error =
                parse_config(&format!("[daemon]\ngateway = \"{mapped}\"\n")).expect_err("mapped");
            assert!(
                matches!(error, ConfigError::InvalidDaemon(_)),
                "content {mapped:?}: {error:?}"
            );
            let message = error.to_string();
            assert!(message.contains("IPv4-mapped"), "{message}");
        }
    }

    #[test]
    fn gateway_auth_defaults_to_disabled() {
        let daemon = parse_config("[daemon]\n").expect("daemon config");
        assert!(!daemon.gateway_auth.enabled);
        assert!(daemon.gateway_auth.tokens.is_empty());

        // The fresh template stays auth-disabled and parses unchanged.
        let template = parse_config(DAEMON_CONFIG_TEMPLATE).expect("template");
        assert!(!template.gateway_auth.enabled);
        assert!(template.gateway_auth.tokens.is_empty());
    }

    #[test]
    fn parses_gateway_auth_table_and_inline_forms() {
        let table = parse_config(
            "[daemon]\ngateway = \"127.0.0.1:5080\"\n[gateway_auth]\nenabled = true\ntokens = [\"tok-a\", \"tok-b\"]\n",
        )
        .expect("gateway auth table");
        assert!(table.gateway_auth.enabled);
        assert_eq!(table.gateway_auth.tokens, vec!["tok-a", "tok-b"]);

        let inline = "daemon = { gateway = \"127.0.0.1:5080\" }\ngateway_auth = { enabled = true, tokens = [\"tok-a\"] }\n";
        let inline = parse_config(inline).expect("gateway auth inline");
        assert!(inline.gateway_auth.enabled);
        assert_eq!(inline.gateway_auth.tokens, vec!["tok-a"]);

        // Disabled with tokens present keeps them but stays disabled.
        let disabled =
            parse_config("[daemon]\n[gateway_auth]\nenabled = false\ntokens = [\"tok-a\"]\n")
                .expect("disabled gateway auth");
        assert!(!disabled.gateway_auth.enabled);
        assert_eq!(disabled.gateway_auth.tokens, vec!["tok-a"]);

        // An empty [gateway_auth] table keeps the defaults.
        let empty = parse_config("[daemon]\n[gateway_auth]\n").expect("empty gateway auth");
        assert!(!empty.gateway_auth.enabled);
        assert!(empty.gateway_auth.tokens.is_empty());
    }

    #[test]
    fn gateway_auth_rejects_invalid_configurations() {
        // Enabled without a non-empty token list fails closed.
        for content in [
            "[gateway_auth]\nenabled = true\n",
            "[gateway_auth]\nenabled = true\ntokens = []\n",
        ] {
            let error = parse_config(&format!("{content}\n[daemon]\n"))
                .expect_err("enabled requires tokens");
            assert!(
                matches!(error, ConfigError::InvalidGatewayAuth(_)),
                "unexpected error for {content:?}: {error:?}"
            );
        }

        for content in [
            // Unknown field.
            "[gateway_auth]\nenabled = true\ntokens = [\"a\"]\nexpire = 1\n",
            // enabled is not a boolean.
            "[gateway_auth]\nenabled = \"yes\"\ntokens = [\"a\"]\n",
            // tokens is not an array.
            "[gateway_auth]\nenabled = true\ntokens = \"a\"\n",
            // Non-string token entry.
            "[gateway_auth]\nenabled = true\ntokens = [1]\n",
            // Empty token.
            "[gateway_auth]\nenabled = true\ntokens = [\"\"]\n",
            // Whitespace inside a token.
            "[gateway_auth]\nenabled = true\ntokens = [\"a b\"]\n",
            // Control character inside a token.
            "[gateway_auth]\nenabled = true\ntokens = [\"a\\u0001\"]\n",
            // Cookie/query separator characters.
            "[gateway_auth]\nenabled = true\ntokens = [\"a;b\"]\n",
            "[gateway_auth]\nenabled = true\ntokens = [\"a,b\"]\n",
            "[gateway_auth]\nenabled = true\ntokens = [\"a\\\"b\"]\n",
            "[gateway_auth]\nenabled = true\ntokens = [\"a\\\\b\"]\n",
            // Duplicate token.
            "[gateway_auth]\nenabled = true\ntokens = [\"a\", \"a\"]\n",
            // Over-long token (limit + 1 bytes).
            &format!(
                "[gateway_auth]\nenabled = true\ntokens = [\"{}\"]\n",
                "x".repeat(MAX_GATEWAY_AUTH_TOKEN_LEN + 1)
            ),
            // Wrong shape for the table itself.
            "gateway_auth = 1\n",
        ] {
            let error = parse_config(&format!("{content}\n[daemon]\n"))
                .expect_err("invalid gateway auth config");
            assert!(
                matches!(error, ConfigError::InvalidGatewayAuth(_)),
                "unexpected error for {content:?}: {error:?}"
            );
        }
    }

    #[test]
    fn gateway_auth_token_limit_matches_gateway_entry_decision() {
        assert_eq!(
            MAX_GATEWAY_AUTH_TOKEN_LEN,
            nexcab_gateway::MAX_CREDENTIAL_LEN
        );
    }
}
