//! Core domain model.
//!
//! Defines nodes, relations, services, visibility, and matching rules,
//! independent of I/O and free of transport and storage details.
//!
//! Provides local service group/entry validation and immutable route
//! snapshots. A snapshot is built once from a complete set of service groups,
//! validates cross-group invariants (unique entry ids and non-overlapping HTTP
//! paths), and is only ever read after publication.

use std::collections::BTreeSet;
use std::fmt;
use std::net::{Ipv4Addr, Ipv6Addr};

mod reference;

pub use reference::{
    default_node_name, is_node_id, is_short_node_id, remote_http_prefix, validate_alias,
    validate_node_reference,
};

/// Maximum length in bytes for service entry ids.
pub const MAX_ID_BYTES: usize = 256;
/// Maximum length in bytes for a service group id.
///
/// The authoritative file name is `<group_id>.toml`; keeping the group id at
/// most 250 ASCII bytes leaves the full file name (`250 + 5 = 255`) within the
/// common Linux NAME_MAX and Windows NTFS component limits.
pub const MAX_GROUP_ID_BYTES: usize = 250;
/// Maximum length in bytes for display names.
pub const MAX_NAME_BYTES: usize = 256;
/// Maximum length in bytes for HTTP endpoint and upstream paths.
pub const MAX_ENDPOINT_BYTES: usize = 4096;
/// Maximum length in bytes for an optional TCP health-check payload.
pub const MAX_HEALTH_PAYLOAD_BYTES: usize = 4096;
/// Maximum length in bytes for one configured WebSocket Origin value.
pub const MAX_WS_ORIGIN_BYTES: usize = 256;
/// Maximum length in bytes for one configured WebSocket subprotocol token.
pub const MAX_WS_SUBPROTOCOL_BYTES: usize = 127;
/// Maximum number of configured WebSocket Origin values per entry.
pub const MAX_WS_ORIGINS: usize = 64;
/// Maximum number of configured WebSocket subprotocols per entry.
pub const MAX_WS_SUBPROTOCOLS: usize = 64;

/// Visibility of a service group or entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Visibility {
    /// Only reachable on the local node.
    Local,
    /// Shared with authorized peers.
    Shared,
}

impl Visibility {
    /// Parses the TOML representation.
    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "local" => Some(Self::Local),
            "shared" => Some(Self::Shared),
            _ => None,
        }
    }

    /// Returns the canonical lowercase name.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Local => "local",
            Self::Shared => "shared",
        }
    }
}

impl fmt::Display for Visibility {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

/// Entry endpoint kind.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EndpointType {
    /// HTTP gateway path registration.
    HttpPath,
    /// TCP upstream forwarded through a local listener.
    TcpPort,
}

impl EndpointType {
    /// Parses the TOML representation.
    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "http_path" => Some(Self::HttpPath),
            "tcp_port" => Some(Self::TcpPort),
            _ => None,
        }
    }

    /// Returns the canonical lowercase name.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::HttpPath => "http_path",
            Self::TcpPort => "tcp_port",
        }
    }
}

impl fmt::Display for EndpointType {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

/// Optional health-check configuration carried by a group or entry.
///
/// The validator only parses and validates the declaration; active probing is
/// outside this module.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HealthCheck {
    /// HTTP GET probe against a path.
    Http {
        /// Probe path starting with `/`.
        path: String,
    },
    /// TCP connect probe, optionally followed by a payload check.
    Tcp {
        /// Probe port, 1..=65535.
        port: u16,
        /// Optional payload sent after connecting.
        payload: Option<String>,
    },
}

impl HealthCheck {
    /// Validates the health-check declaration.
    pub fn validate(&self, field: &str) -> Result<(), ValidationError> {
        match self {
            Self::Http { path } => {
                validate_path(path).map_err(|reason| ValidationError::InvalidHealthCheck {
                    field: field.to_owned(),
                    reason: format!("http path is invalid: {reason}"),
                })
            }
            Self::Tcp { port, payload } => {
                if *port == 0 {
                    return Err(ValidationError::InvalidHealthCheck {
                        field: field.to_owned(),
                        reason: "tcp port must be between 1 and 65535".to_owned(),
                    });
                }
                if let Some(payload) = payload
                    && payload.len() > MAX_HEALTH_PAYLOAD_BYTES
                {
                    return Err(ValidationError::InvalidHealthCheck {
                        field: field.to_owned(),
                        reason: format!("tcp payload exceeds {MAX_HEALTH_PAYLOAD_BYTES} bytes"),
                    });
                }
                Ok(())
            }
        }
    }
}

/// Parsed upstream target for a service entry.
///
/// HTTP upstreams preserve the difference between no path (`None`) and an
/// explicit root path (`Some("/")`). An `https://` declaration marks the
/// upstream as TLS; bare `host:port` and `http://` declarations stay plain.
/// TCP upstreams are loopback-only and never carry a scheme or path.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Upstream {
    display: String,
    tls: bool,
    host: String,
    port: u16,
    path: Option<String>,
}

impl Upstream {
    /// Parses and validates an upstream declaration.
    pub fn parse(
        raw: &str,
        endpoint_type: EndpointType,
        entry_id: &str,
    ) -> Result<Self, ValidationError> {
        let invalid = |reason: &str| ValidationError::InvalidUpstream {
            entry_id: entry_id.to_owned(),
            reason: reason.to_owned(),
        };

        if raw.is_empty() {
            return Err(invalid("upstream must not be empty"));
        }
        if raw != raw.trim()
            || raw
                .chars()
                .any(|character| character.is_whitespace() || character.is_control())
        {
            return Err(invalid(
                "upstream must not contain whitespace or control characters",
            ));
        }
        if raw.contains('?') || raw.contains('#') {
            return Err(invalid("upstream must not contain a query or fragment"));
        }

        let tls = raw.starts_with("https://");
        let has_scheme = tls || raw.starts_with("http://");
        if raw.contains("://") && !has_scheme {
            return Err(invalid(
                "only http:// or https:// upstream URIs are supported",
            ));
        }
        let authority_and_path = if let Some(rest) = raw.strip_prefix("https://") {
            rest
        } else if let Some(rest) = raw.strip_prefix("http://") {
            rest
        } else {
            raw
        };

        let (authority, path) = match authority_and_path.find('/') {
            Some(index) => (
                &authority_and_path[..index],
                Some(authority_and_path[index..].to_owned()),
            ),
            None => (authority_and_path, None),
        };

        // Userinfo is not part of the upstream contract for either scheme.
        if authority.contains('@') {
            return Err(invalid("upstream authority must not contain userinfo"));
        }

        if endpoint_type == EndpointType::TcpPort {
            if has_scheme || path.is_some() {
                return Err(invalid(
                    "tcp_port upstream must be a bare host:port without scheme or path",
                ));
            }
        } else if !has_scheme && path.is_some() {
            return Err(invalid(
                "http_path upstream with a path must use an http:// or https:// URI",
            ));
        }

        if let Some(path) = &path {
            validate_path(path)
                .map_err(|reason| invalid(&format!("upstream path is invalid: {reason}")))?;
        }

        let (host, port, parsed_ipv6) =
            parse_authority(authority).map_err(|reason| invalid(&reason))?;
        let host_text = match parsed_ipv6 {
            Some(address) => address.to_string(),
            None => host.clone(),
        };

        if endpoint_type == EndpointType::TcpPort {
            let loopback = match parsed_ipv6 {
                Some(address) => address.is_loopback(),
                None => match host.parse::<Ipv4Addr>() {
                    Ok(address) => address.is_loopback(),
                    Err(_) => host.eq_ignore_ascii_case("localhost"),
                },
            };
            if !loopback {
                return Err(invalid("tcp_port upstream must be a loopback host:port"));
            }
        }

        Ok(Self {
            display: raw.to_owned(),
            tls,
            host: host_text,
            port,
            path,
        })
    }

    /// Returns the original validated declaration for display.
    pub fn display(&self) -> &str {
        &self.display
    }

    /// Returns whether the upstream was declared with an `https://` URI.
    pub fn is_https(&self) -> bool {
        self.tls
    }

    /// Returns the host without IPv6 brackets.
    pub fn host(&self) -> &str {
        &self.host
    }

    /// Returns the port.
    pub fn port(&self) -> u16 {
        self.port
    }

    /// Returns the optional upstream URI path.
    pub fn path(&self) -> Option<&str> {
        self.path.as_deref()
    }
}

impl fmt::Display for Upstream {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.display)
    }
}

fn parse_authority(authority: &str) -> Result<(String, u16, Option<Ipv6Addr>), String> {
    if authority.is_empty() {
        return Err("upstream authority must not be empty".to_owned());
    }
    if let Some(rest) = authority.strip_prefix('[') {
        let Some(end) = rest.find(']') else {
            return Err("unbracketed IPv6 address".to_owned());
        };
        let address_text = &rest[..end];
        let after = &rest[end + 1..];
        let Some(port_text) = after.strip_prefix(':') else {
            return Err("IPv6 upstream must be [address]:port".to_owned());
        };
        let address = address_text
            .parse::<Ipv6Addr>()
            .map_err(|_| "invalid IPv6 address".to_owned())?;
        if address.is_unspecified() {
            return Err("upstream host must not be an unspecified address".to_owned());
        }
        let port = parse_port(port_text)?;
        return Ok((format!("[{address_text}]"), port, Some(address)));
    }

    if authority.contains(':') {
        let mut parts = authority.split(':');
        let host = parts.next().unwrap_or_default();
        let port_text = parts.next().unwrap_or_default();
        if parts.next().is_some() {
            return Err("unbracketed IPv6 address".to_owned());
        }
        let port = parse_port(port_text)?;
        validate_host(host)?;
        Ok((host.to_owned(), port, None))
    } else {
        Err("upstream must be host:port".to_owned())
    }
}

fn parse_port(text: &str) -> Result<u16, String> {
    let port = text
        .parse::<u16>()
        .map_err(|_| "upstream port must be between 1 and 65535".to_owned())?;
    if port == 0 {
        return Err("upstream port must be between 1 and 65535".to_owned());
    }
    Ok(port)
}

fn validate_host(host: &str) -> Result<(), String> {
    if host.is_empty() {
        return Err("upstream host must not be empty".to_owned());
    }
    if let Ok(address) = host.parse::<Ipv4Addr>() {
        if address.is_unspecified() {
            return Err("upstream host must not be an unspecified address".to_owned());
        }
        return Ok(());
    }
    validate_hostname(host).map_err(|reason| format!("upstream {reason}"))
}

/// Validates an ASCII hostname without a trailing root dot.
///
/// Each label contains 1 to 63 letters, digits or internal hyphens. The
/// 253-byte text limit leaves room for length octets and the DNS root.
/// Address literals are handled separately by callers.
pub fn validate_hostname(host: &str) -> Result<(), &'static str> {
    if host.len() > 253 {
        return Err("hostname exceeds 253 bytes");
    }
    for label in host.split('.') {
        if label.is_empty() || label.len() > 63 {
            return Err("hostname has an empty or oversized label");
        }
        if label.starts_with('-') || label.ends_with('-') {
            return Err("hostname label must not start or end with '-'");
        }
        if !label
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
        {
            return Err("hostname contains an invalid character");
        }
    }
    Ok(())
}

/// Validates the shared HTTP path syntax used by service endpoints, upstream
/// URI paths, health-check paths, and gateway request paths.
///
/// Paths are kept raw (no percent decoding or normalization) but must be
/// unambiguous: an absolute path without query/fragment, whitespace, control
/// characters, backslashes or dot segments, and every `%` must introduce a
/// two-digit ASCII hexadecimal escape.
pub fn validate_http_path(path: &str) -> Result<(), String> {
    if path.is_empty() {
        return Err("path must not be empty".to_owned());
    }
    if path.len() > MAX_ENDPOINT_BYTES {
        return Err(format!("path exceeds {MAX_ENDPOINT_BYTES} bytes"));
    }
    if !path.starts_with('/') {
        return Err("path must start with '/'".to_owned());
    }
    if path.contains('?') || path.contains('#') {
        return Err("path must not contain a query or fragment".to_owned());
    }
    if path
        .chars()
        .any(|character| character.is_whitespace() || character.is_control())
    {
        return Err("path must not contain whitespace or control characters".to_owned());
    }
    if path.contains('\\') {
        return Err("path must not contain a backslash".to_owned());
    }
    if path
        .split('/')
        .any(|segment| segment == "." || segment == "..")
    {
        return Err("path must not contain dot segments".to_owned());
    }
    let bytes = path.as_bytes();
    let mut index = 0usize;
    while index < bytes.len() {
        if bytes[index] == b'%' {
            let valid = index + 2 < bytes.len()
                && bytes[index + 1].is_ascii_hexdigit()
                && bytes[index + 2].is_ascii_hexdigit();
            if !valid {
                return Err("path contains a malformed percent escape".to_owned());
            }
            index += 3;
        } else {
            index += 1;
        }
    }
    Ok(())
}

fn validate_path(path: &str) -> Result<(), String> {
    validate_http_path(path)
}

/// Windows reserved device names rejected case-insensitively as the first
/// dot-separated segment of a service group id.
const WINDOWS_RESERVED_NAMES: [&str; 22] = [
    "CON", "PRN", "AUX", "NUL", "COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7", "COM8",
    "COM9", "LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9",
];

/// Validates a service group ID derived from the relative service file path.
///
/// Each slash-separated component uses the same portable file name rules.
/// The complete ID is at most 250 bytes. Directory components cannot end in
/// `.toml` (case-insensitive).
pub fn validate_group_id(group_id: &str) -> Result<(), ValidationError> {
    let mut components = group_id.rsplit('/');
    if group_id.len() <= MAX_GROUP_ID_BYTES
        && components.next().is_some_and(valid_group_component)
        && components.all(|part| valid_group_component(part) && !has_toml_suffix(part))
    {
        Ok(())
    } else {
        Err(ValidationError::InvalidGroupId {
            group_id: group_id.to_owned(),
        })
    }
}

fn has_toml_suffix(name: &str) -> bool {
    name.get(name.len().saturating_sub(5)..)
        .is_some_and(|suffix| suffix.eq_ignore_ascii_case(".toml"))
}

fn valid_group_component(component: &str) -> bool {
    let bytes = component.as_bytes();
    let valid = !bytes.is_empty()
        && bytes.len() <= MAX_GROUP_ID_BYTES
        && bytes[0].is_ascii_alphanumeric()
        && bytes
            .iter()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'))
        && bytes.last() != Some(&b'.');
    let first_segment = component.split('.').next().unwrap_or(component);
    valid
        && !WINDOWS_RESERVED_NAMES
            .iter()
            .any(|reserved| reserved.eq_ignore_ascii_case(first_segment))
}

/// Checks the portable URL path segment syntax for IDs of newly configured entries.
pub fn is_service_entry_path_segment(entry_id: &str) -> bool {
    let bytes = entry_id.as_bytes();
    bytes.len() <= 128
        && bytes.first().is_some_and(u8::is_ascii_alphanumeric)
        && bytes
            .iter()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
}

fn validate_name(field: &'static str, value: &str) -> Result<(), ValidationError> {
    if value.trim().is_empty() {
        return Err(ValidationError::EmptyField { field });
    }
    if value.len() > MAX_NAME_BYTES {
        return Err(ValidationError::FieldTooLong {
            field,
            max: MAX_NAME_BYTES,
        });
    }
    if value.chars().any(char::is_control) {
        return Err(ValidationError::InvalidText {
            field,
            reason: "must not contain control characters".to_owned(),
        });
    }
    Ok(())
}

fn validate_entry_id(entry_id: &str) -> Result<(), ValidationError> {
    if entry_id.trim().is_empty() {
        return Err(ValidationError::InvalidEntryId {
            entry_id: entry_id.to_owned(),
        });
    }
    if entry_id.len() > MAX_ID_BYTES {
        return Err(ValidationError::FieldTooLong {
            field: "entry_id",
            max: MAX_ID_BYTES,
        });
    }
    if entry_id.chars().any(char::is_control) {
        return Err(ValidationError::InvalidEntryId {
            entry_id: entry_id.to_owned(),
        });
    }
    Ok(())
}

/// WebSocket upgrade policy for one HTTP service entry.
///
/// Presence of the policy is the explicit per-entry WebSocket enablement
/// required by the gateway contract. The upstream may only select one
/// client-offered subprotocol that also appears in [`Self::subprotocols`];
/// the first-version gateway rejects any negotiated WebSocket extension.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct WebSocketPolicy {
    /// Accepted Origin values, matched exactly as `scheme://host[:port]`.
    ///
    /// An empty list rejects every Origin-bearing handshake.
    pub allowed_origins: Vec<String>,
    /// Whether a handshake without an Origin header is accepted.
    ///
    /// Native (non-browser) clients send no Origin; the default rejects them.
    pub allow_missing_origin: bool,
    /// Subprotocols the upstream may select from, in configuration order.
    ///
    /// An empty list allows no subprotocol negotiation.
    pub subprotocols: Vec<String>,
}

impl WebSocketPolicy {
    /// Validates the configured Origin and subprotocol values.
    fn validate(&self, entry_id: &str) -> Result<(), ValidationError> {
        if self.allowed_origins.len() > MAX_WS_ORIGINS {
            return Err(ValidationError::FieldTooLong {
                field: "entry.ws_allowed_origins",
                max: MAX_WS_ORIGINS,
            });
        }
        let mut seen_origins = BTreeSet::new();
        for origin in &self.allowed_origins {
            if let Err(reason) = validate_ws_origin(origin) {
                return Err(ValidationError::InvalidWebSocketOrigin {
                    entry_id: entry_id.to_owned(),
                    origin: origin.clone(),
                    reason,
                });
            }
            if !seen_origins.insert(origin) {
                return Err(ValidationError::DuplicateWebSocketOrigin {
                    entry_id: entry_id.to_owned(),
                    origin: origin.clone(),
                });
            }
        }
        if self.subprotocols.len() > MAX_WS_SUBPROTOCOLS {
            return Err(ValidationError::FieldTooLong {
                field: "entry.ws_subprotocols",
                max: MAX_WS_SUBPROTOCOLS,
            });
        }
        let mut seen_subprotocols = BTreeSet::new();
        for subprotocol in &self.subprotocols {
            if validate_ws_subprotocol(subprotocol).is_err() {
                return Err(ValidationError::InvalidWebSocketSubprotocol {
                    entry_id: entry_id.to_owned(),
                    subprotocol: subprotocol.clone(),
                });
            }
            if !seen_subprotocols.insert(subprotocol) {
                return Err(ValidationError::DuplicateWebSocketSubprotocol {
                    entry_id: entry_id.to_owned(),
                    subprotocol: subprotocol.clone(),
                });
            }
        }
        Ok(())
    }
}

/// Validates one configured WebSocket Origin as `scheme://host[:port]`.
fn validate_ws_origin(origin: &str) -> Result<(), String> {
    if origin.is_empty() {
        return Err("must not be empty".to_owned());
    }
    if origin.len() > MAX_WS_ORIGIN_BYTES {
        return Err(format!("exceeds maximum length {MAX_WS_ORIGIN_BYTES}"));
    }
    if origin.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return Err("must not contain control or whitespace characters".to_owned());
    }
    let (scheme, authority) = origin
        .split_once("://")
        .ok_or_else(|| "must be scheme://host[:port]".to_owned())?;
    if !(scheme.eq_ignore_ascii_case("http") || scheme.eq_ignore_ascii_case("https")) {
        return Err("scheme must be http or https".to_owned());
    }
    if authority.contains(['/', '?', '#', '\\']) {
        return Err("must not contain a path, query, or fragment".to_owned());
    }
    validate_ws_authority(authority)
}

fn validate_ws_authority(authority: &str) -> Result<(), String> {
    if authority.is_empty() {
        return Err("host must not be empty".to_owned());
    }
    if authority.starts_with('[') {
        let close = authority
            .find(']')
            .ok_or_else(|| "bracketed IPv6 host is unterminated".to_owned())?;
        let tail = &authority[close + 1..];
        if !tail.is_empty() && !tail.starts_with(':') {
            return Err("unexpected characters after the bracketed host".to_owned());
        }
        if let Some(port) = tail.strip_prefix(':') {
            return validate_ws_port(port);
        }
        return Ok(());
    }
    let mut parts = authority.split(':');
    let host = parts.next().unwrap_or_default();
    if host.is_empty() {
        return Err("host must not be empty".to_owned());
    }
    match (parts.next(), parts.next()) {
        (None, None) => Ok(()),
        (Some(port), None) => validate_ws_port(port),
        _ => Err("more than one colon in host[:port]".to_owned()),
    }
}

fn validate_ws_port(port: &str) -> Result<(), String> {
    if port.is_empty() || !port.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err("port must be numeric".to_owned());
    }
    let parsed: u16 = port
        .parse()
        .map_err(|_| "port is out of range".to_owned())?;
    if parsed == 0 {
        return Err("port must be 1..=65535".to_owned());
    }
    Ok(())
}

/// Validates one configured WebSocket subprotocol token.
///
/// Accepts printable ASCII without spaces, commas, or control characters so
/// the value survives the comma-separated `Sec-WebSocket-Protocol` wire list.
fn validate_ws_subprotocol(subprotocol: &str) -> Result<(), String> {
    if subprotocol.is_empty() {
        return Err("must not be empty".to_owned());
    }
    if subprotocol.len() > MAX_WS_SUBPROTOCOL_BYTES {
        return Err(format!("exceeds maximum length {MAX_WS_SUBPROTOCOL_BYTES}"));
    }
    if subprotocol.contains([',', ' ']) || subprotocol.chars().any(char::is_control) {
        return Err("must not contain commas, spaces, or control characters".to_owned());
    }
    Ok(())
}

/// One service entry inside a group.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServiceEntry {
    /// Unique entry identifier across the whole node snapshot.
    pub entry_id: String,
    /// Display name.
    pub name: String,
    /// Endpoint kind.
    pub endpoint_type: EndpointType,
    /// Registered HTTP path for `http_path`; absent for `tcp_port`.
    pub endpoint: Option<String>,
    /// Validated upstream target.
    pub upstream: Upstream,
    /// Optional visibility override of the group default.
    pub visibility: Option<Visibility>,
    /// Whether HTTP calls require a token (HTTP entries only).
    pub auth: bool,
    /// Optional entry health-check override.
    pub health_check: Option<HealthCheck>,
    /// Optional WebSocket upgrade policy (HTTP entries only).
    ///
    /// `None` disables WebSocket upgrades for this entry.
    pub ws: Option<WebSocketPolicy>,
}

impl ServiceEntry {
    /// Validates all entry invariants.
    pub fn validate(&self) -> Result<(), ValidationError> {
        validate_entry_id(&self.entry_id)?;
        validate_name("entry.name", &self.name)?;
        match (self.endpoint_type, &self.endpoint) {
            (EndpointType::HttpPath, None) => {
                return Err(ValidationError::MissingEndpoint {
                    entry_id: self.entry_id.clone(),
                });
            }
            (EndpointType::HttpPath, Some(endpoint)) => {
                validate_path(endpoint).map_err(|reason| ValidationError::InvalidEndpoint {
                    entry_id: self.entry_id.clone(),
                    reason,
                })?;
            }
            (EndpointType::TcpPort, Some(_)) => {
                return Err(ValidationError::UnexpectedEndpoint {
                    entry_id: self.entry_id.clone(),
                });
            }
            (EndpointType::TcpPort, None) => {
                if self.auth {
                    return Err(ValidationError::AuthOnTcpEntry {
                        entry_id: self.entry_id.clone(),
                    });
                }
            }
        }
        if let Some(health_check) = &self.health_check {
            health_check.validate("entry.health_check")?;
        }
        if let Some(ws) = &self.ws {
            if self.endpoint_type == EndpointType::TcpPort {
                return Err(ValidationError::WebSocketOnTcpEntry {
                    entry_id: self.entry_id.clone(),
                });
            }
            ws.validate(&self.entry_id)?;
        }
        Ok(())
    }

    /// Resolves the effective visibility using the owning group default.
    pub fn effective_visibility(&self, group: &ServiceGroup) -> Visibility {
        self.visibility.unwrap_or(group.visibility)
    }

    /// Resolves the effective health check using the owning group default.
    pub fn effective_health_check<'a>(
        &'a self,
        group: &'a ServiceGroup,
    ) -> Option<&'a HealthCheck> {
        self.health_check.as_ref().or(group.health_check.as_ref())
    }
}

/// One service group loaded from a `services/<group_id>.toml` file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServiceGroup {
    /// Group identifier derived from the file name.
    pub group_id: String,
    /// Display name.
    pub name: String,
    /// Default visibility for entries.
    pub visibility: Visibility,
    /// Whether the group participates in routing and sharing.
    pub enabled: bool,
    /// Optional default health check for entries.
    pub health_check: Option<HealthCheck>,
    /// Non-empty entry list.
    pub entries: Vec<ServiceEntry>,
}

impl ServiceGroup {
    /// Validates the group and its entries (single-group invariants only).
    pub fn validate(&self) -> Result<(), ValidationError> {
        validate_group_id(&self.group_id)?;
        validate_name("group.name", &self.name)?;
        if let Some(health_check) = &self.health_check {
            health_check.validate("group.health_check")?;
        }
        if self.entries.is_empty() {
            return Err(ValidationError::EmptyEntries {
                group_id: self.group_id.clone(),
            });
        }
        let mut seen = BTreeSet::new();
        for entry in &self.entries {
            entry.validate()?;
            if !seen.insert(entry.entry_id.as_str()) {
                return Err(ValidationError::DuplicateEntryId {
                    entry_id: entry.entry_id.clone(),
                });
            }
        }
        Ok(())
    }
}

/// Whether two HTTP endpoint registrations overlap.
///
/// Endpoints ending with `/` are prefix matches; all other endpoints are exact
/// matches. Already registered paths reject any intersection up front.
pub fn http_endpoints_overlap(left: &str, right: &str) -> bool {
    let left_prefix = left.ends_with('/');
    let right_prefix = right.ends_with('/');
    match (left_prefix, right_prefix) {
        (false, false) => left == right,
        (false, true) => left.starts_with(right),
        (true, false) => right.starts_with(left),
        (true, true) => left.starts_with(right) || right.starts_with(left),
    }
}

/// Validation failure for service configuration and route snapshots.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ValidationError {
    /// Group id is not a safe file stem/identifier.
    InvalidGroupId { group_id: String },
    /// Entry id is empty, oversized, or contains control characters.
    InvalidEntryId { entry_id: String },
    /// Required text field is empty or whitespace-only.
    EmptyField { field: &'static str },
    /// Text field exceeds its maximum length in bytes.
    FieldTooLong { field: &'static str, max: usize },
    /// Text field contains disallowed characters.
    InvalidText { field: &'static str, reason: String },
    /// Unknown visibility value.
    InvalidVisibility { value: String },
    /// Unknown endpoint type value.
    InvalidEndpointType { entry_id: String, value: String },
    /// HTTP entry has no endpoint path.
    MissingEndpoint { entry_id: String },
    /// TCP entry unexpectedly declares an endpoint path.
    UnexpectedEndpoint { entry_id: String },
    /// HTTP endpoint path is invalid.
    InvalidEndpoint { entry_id: String, reason: String },
    /// Upstream declaration is invalid.
    InvalidUpstream { entry_id: String, reason: String },
    /// TCP entry declares the HTTP-only auth flag.
    AuthOnTcpEntry { entry_id: String },
    /// Group declares no entries.
    EmptyEntries { group_id: String },
    /// Entry id repeats within a group or snapshot.
    DuplicateEntryId { entry_id: String },
    /// Group id repeats in a snapshot.
    DuplicateGroupId { group_id: String },
    /// Two group ids collide case-insensitively on case-insensitive filesystems.
    CaseInsensitiveGroupCollision { first: String, second: String },
    /// Two HTTP endpoints have overlapping match sets.
    EndpointConflict {
        first_entry_id: String,
        second_entry_id: String,
        first_endpoint: String,
        second_endpoint: String,
    },
    /// Health-check declaration is invalid.
    InvalidHealthCheck { field: String, reason: String },
    /// TCP entry declares a WebSocket policy.
    WebSocketOnTcpEntry { entry_id: String },
    /// Configured WebSocket Origin is malformed.
    InvalidWebSocketOrigin {
        entry_id: String,
        origin: String,
        reason: String,
    },
    /// Configured WebSocket Origin repeats within one entry.
    DuplicateWebSocketOrigin { entry_id: String, origin: String },
    /// Configured WebSocket subprotocol is malformed.
    InvalidWebSocketSubprotocol {
        entry_id: String,
        subprotocol: String,
    },
    /// Configured WebSocket subprotocol repeats within one entry.
    DuplicateWebSocketSubprotocol {
        entry_id: String,
        subprotocol: String,
    },
}

impl fmt::Display for ValidationError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidGroupId { group_id } => write!(
                formatter,
                "group id {group_id:?} must be 1..={MAX_GROUP_ID_BYTES} bytes with '/' separated ASCII file name components; each must start alphanumeric, use only letters, digits, '-', '_' or '.', and avoid trailing dots, Windows device names and '.toml' directory suffixes"
            ),
            Self::InvalidEntryId { entry_id } => {
                write!(formatter, "entry id {entry_id:?} is invalid")
            }
            Self::EmptyField { field } => write!(formatter, "{field} must not be empty"),
            Self::FieldTooLong { field, max } => {
                write!(formatter, "{field} exceeds maximum length {max}")
            }
            Self::InvalidText { field, reason } => {
                write!(formatter, "{field} is invalid: {reason}")
            }
            Self::InvalidVisibility { value } => write!(
                formatter,
                "visibility must be 'local' or 'shared', got {value:?}"
            ),
            Self::InvalidEndpointType { entry_id, value } => write!(
                formatter,
                "entry {entry_id:?} has invalid endpoint_type {value:?}; expected 'http_path' or 'tcp_port'"
            ),
            Self::MissingEndpoint { entry_id } => {
                write!(
                    formatter,
                    "http_path entry {entry_id:?} requires an endpoint"
                )
            }
            Self::UnexpectedEndpoint { entry_id } => {
                write!(
                    formatter,
                    "tcp_port entry {entry_id:?} must not declare an endpoint"
                )
            }
            Self::InvalidEndpoint { entry_id, reason } => {
                write!(
                    formatter,
                    "entry {entry_id:?} endpoint is invalid: {reason}"
                )
            }
            Self::InvalidUpstream { entry_id, reason } => {
                write!(
                    formatter,
                    "entry {entry_id:?} upstream is invalid: {reason}"
                )
            }
            Self::AuthOnTcpEntry { entry_id } => {
                write!(
                    formatter,
                    "tcp_port entry {entry_id:?} must not declare auth"
                )
            }
            Self::EmptyEntries { group_id } => {
                write!(
                    formatter,
                    "service group {group_id:?} must declare at least one entry"
                )
            }
            Self::DuplicateEntryId { entry_id } => {
                write!(formatter, "duplicate service entry id {entry_id:?}")
            }
            Self::DuplicateGroupId { group_id } => {
                write!(formatter, "duplicate service group id {group_id:?}")
            }
            Self::CaseInsensitiveGroupCollision { first, second } => write!(
                formatter,
                "service group ids {first:?} and {second:?} collide case-insensitively"
            ),
            Self::EndpointConflict {
                first_entry_id,
                second_entry_id,
                first_endpoint,
                second_endpoint,
            } => write!(
                formatter,
                "HTTP endpoint conflict between {first_entry_id:?} ({first_endpoint:?}) and {second_entry_id:?} ({second_endpoint:?})"
            ),
            Self::InvalidHealthCheck { field, reason } => {
                write!(formatter, "{field} is invalid: {reason}")
            }
            Self::WebSocketOnTcpEntry { entry_id } => write!(
                formatter,
                "tcp_port entry {entry_id:?} must not declare a WebSocket policy"
            ),
            Self::InvalidWebSocketOrigin {
                entry_id,
                origin,
                reason,
            } => write!(
                formatter,
                "entry {entry_id:?} WebSocket origin {origin:?} is invalid: {reason}"
            ),
            Self::DuplicateWebSocketOrigin { entry_id, origin } => write!(
                formatter,
                "entry {entry_id:?} repeats WebSocket origin {origin:?}"
            ),
            Self::InvalidWebSocketSubprotocol {
                entry_id,
                subprotocol,
            } => write!(
                formatter,
                "entry {entry_id:?} WebSocket subprotocol {subprotocol:?} is invalid"
            ),
            Self::DuplicateWebSocketSubprotocol {
                entry_id,
                subprotocol,
            } => write!(
                formatter,
                "entry {entry_id:?} repeats WebSocket subprotocol {subprotocol:?}"
            ),
        }
    }
}

impl std::error::Error for ValidationError {}

/// One matched route in an immutable snapshot.
#[derive(Debug, Clone, Copy)]
pub struct RouteMatch<'a> {
    /// Owning service group.
    pub group: &'a ServiceGroup,
    /// Matched service entry.
    pub entry: &'a ServiceEntry,
    /// Registered endpoint path or empty for non-routable entries.
    pub endpoint: &'a str,
    /// Whether the registered endpoint is a prefix match.
    pub is_prefix: bool,
}

/// Immutable route snapshot published after a successful configuration commit.
///
/// The snapshot contains a validated, deterministic (sorted) view of all
/// service groups. It holds no database or transport handles, so route lookup
/// never queries SQLite.
#[derive(Debug, Clone)]
pub struct RouteSnapshot {
    version: u64,
    groups: Vec<ServiceGroup>,
}

impl RouteSnapshot {
    /// Builds a validated snapshot at `version`.
    ///
    /// Groups and entries are sorted by id. Duplicate group or entry ids and
    /// overlapping HTTP endpoints are rejected without modifying the inputs.
    pub fn build(version: u64, mut groups: Vec<ServiceGroup>) -> Result<Self, ValidationError> {
        groups.sort_by(|left, right| left.group_id.cmp(&right.group_id));
        let mut seen_groups = BTreeSet::new();
        let mut seen_group_names: std::collections::BTreeMap<String, (String, String)> =
            std::collections::BTreeMap::new();
        let mut seen_entries = BTreeSet::new();
        let mut http_endpoints: Vec<(String, String)> = Vec::new();
        for group in &mut groups {
            group.validate()?;
            if !seen_groups.insert(group.group_id.clone()) {
                return Err(ValidationError::DuplicateGroupId {
                    group_id: group.group_id.clone(),
                });
            }
            // Directories and files are separate namespaces: "a.toml" and
            // "a/b.toml" can share a parent, including with different casing.
            let file = format!("{}.toml", group.group_id);
            let directories = group
                .group_id
                .match_indices('/')
                .map(|(at, _)| &group.group_id[..at]);
            for path in directories.chain(std::iter::once(file.as_str())) {
                let normalized = path.to_ascii_lowercase();
                if let Some((existing, group_id)) = seen_group_names.get(&normalized) {
                    if existing != path {
                        return Err(ValidationError::CaseInsensitiveGroupCollision {
                            first: group_id.clone(),
                            second: group.group_id.clone(),
                        });
                    }
                } else {
                    seen_group_names.insert(normalized, (path.to_owned(), group.group_id.clone()));
                }
            }
            group
                .entries
                .sort_by(|left, right| left.entry_id.cmp(&right.entry_id));
            for entry in &group.entries {
                if !seen_entries.insert(entry.entry_id.clone()) {
                    return Err(ValidationError::DuplicateEntryId {
                        entry_id: entry.entry_id.clone(),
                    });
                }
                if entry.endpoint_type == EndpointType::HttpPath
                    && let Some(endpoint) = &entry.endpoint
                {
                    http_endpoints.push((entry.entry_id.clone(), endpoint.clone()));
                }
            }
        }

        for left in 0..http_endpoints.len() {
            for right in (left + 1)..http_endpoints.len() {
                let (left_id, left_endpoint) = &http_endpoints[left];
                let (right_id, right_endpoint) = &http_endpoints[right];
                if http_endpoints_overlap(left_endpoint, right_endpoint) {
                    return Err(ValidationError::EndpointConflict {
                        first_entry_id: left_id.clone(),
                        second_entry_id: right_id.clone(),
                        first_endpoint: left_endpoint.clone(),
                        second_endpoint: right_endpoint.clone(),
                    });
                }
            }
        }

        Ok(Self { version, groups })
    }

    /// Returns the snapshot version.
    pub fn version(&self) -> u64 {
        self.version
    }

    /// Returns the sorted service groups.
    pub fn groups(&self) -> &[ServiceGroup] {
        &self.groups
    }

    /// Finds one service group by id.
    pub fn group(&self, group_id: &str) -> Option<&ServiceGroup> {
        self.groups
            .binary_search_by(|group| group.group_id.as_str().cmp(group_id))
            .ok()
            .map(|index| &self.groups[index])
    }

    /// Iterates all `(group, entry)` pairs in deterministic order.
    pub fn iter_entries(&self) -> impl Iterator<Item = (&ServiceGroup, &ServiceEntry)> {
        self.groups
            .iter()
            .flat_map(|group| group.entries.iter().map(move |entry| (group, entry)))
    }

    /// Matches an HTTP request path against enabled HTTP entries.
    ///
    /// Query strings and fragments are ignored for matching. Exact endpoints
    /// match only the exact path; endpoints ending with `/` match any path with
    /// that prefix. Snapshot validation guarantees at most one match.
    pub fn match_http(&self, request_path: &str) -> Option<RouteMatch<'_>> {
        let path = request_path
            .split(['?', '#'])
            .next()
            .unwrap_or(request_path);
        if !path.starts_with('/') {
            return None;
        }
        for group in &self.groups {
            if !group.enabled {
                continue;
            }
            for entry in &group.entries {
                if entry.endpoint_type != EndpointType::HttpPath {
                    continue;
                }
                let Some(endpoint) = entry.endpoint.as_deref() else {
                    continue;
                };
                let is_prefix = endpoint.ends_with('/');
                let matched = if is_prefix {
                    path.starts_with(endpoint)
                } else {
                    path == endpoint
                };
                if matched {
                    return Some(RouteMatch {
                        group,
                        entry,
                        endpoint,
                        is_prefix,
                    });
                }
            }
        }
        None
    }
}

#[cfg(test)]
mod tests {
    use super::{
        EndpointType, HealthCheck, RouteSnapshot, ServiceEntry, ServiceGroup, Upstream,
        ValidationError, Visibility, WebSocketPolicy, http_endpoints_overlap, validate_group_id,
        validate_http_path,
    };

    fn group_with_id(group_id: &str) -> ServiceGroup {
        ServiceGroup {
            group_id: group_id.to_owned(),
            name: "Group".to_owned(),
            visibility: Visibility::Local,
            enabled: true,
            health_check: None,
            entries: vec![http_entry(
                &format!("entry-{group_id}"),
                &format!("/api-{group_id}/"),
            )],
        }
    }

    fn upstream(raw: &str, endpoint_type: EndpointType, entry_id: &str) -> Upstream {
        Upstream::parse(raw, endpoint_type, entry_id).expect("valid upstream")
    }

    fn http_entry(entry_id: &str, endpoint: &str) -> ServiceEntry {
        ServiceEntry {
            entry_id: entry_id.to_owned(),
            name: format!("Service {entry_id}"),
            endpoint_type: EndpointType::HttpPath,
            endpoint: Some(endpoint.to_owned()),
            upstream: upstream(
                "http://127.0.0.1:8080/api",
                EndpointType::HttpPath,
                entry_id,
            ),
            visibility: None,
            auth: false,
            health_check: None,
            ws: None,
        }
    }

    fn ws_entry(entry_id: &str, ws: WebSocketPolicy) -> ServiceEntry {
        ServiceEntry {
            ws: Some(ws),
            ..http_entry(entry_id, "/ws/")
        }
    }

    #[test]
    fn websocket_policy_accepts_valid_origins_and_subprotocols() {
        let entry = ws_entry(
            "ws",
            WebSocketPolicy {
                allowed_origins: vec![
                    "http://127.0.0.1:5080".to_owned(),
                    "https://localhost".to_owned(),
                    "http://[::1]:8080".to_owned(),
                ],
                allow_missing_origin: true,
                subprotocols: vec!["chat".to_owned(), "superchat".to_owned()],
            },
        );
        assert!(entry.validate().is_ok());
    }

    #[test]
    fn websocket_policy_rejects_malformed_or_duplicate_origins() {
        let mut entry = ws_entry("ws", WebSocketPolicy::default());
        entry.ws.as_mut().unwrap().allowed_origins = vec!["ftp://x".to_owned()];
        assert!(matches!(
            entry.validate(),
            Err(ValidationError::InvalidWebSocketOrigin { .. })
        ));
        let mut entry = ws_entry("ws", WebSocketPolicy::default());
        entry.ws.as_mut().unwrap().allowed_origins =
            vec!["http://a".to_owned(), "http://a".to_owned()];
        assert!(matches!(
            entry.validate(),
            Err(ValidationError::DuplicateWebSocketOrigin { .. })
        ));
        let mut entry = ws_entry("ws", WebSocketPolicy::default());
        entry.ws.as_mut().unwrap().allowed_origins = vec!["http://a/".to_owned()];
        assert!(matches!(
            entry.validate(),
            Err(ValidationError::InvalidWebSocketOrigin { .. })
        ));
        let mut entry = ws_entry("ws", WebSocketPolicy::default());
        entry.ws.as_mut().unwrap().allowed_origins = vec!["null".to_owned()];
        assert!(matches!(
            entry.validate(),
            Err(ValidationError::InvalidWebSocketOrigin { .. })
        ));
    }

    #[test]
    fn websocket_policy_rejects_malformed_or_duplicate_subprotocols() {
        let mut entry = ws_entry("ws", WebSocketPolicy::default());
        entry.ws.as_mut().unwrap().subprotocols = vec!["a b".to_owned()];
        assert!(matches!(
            entry.validate(),
            Err(ValidationError::InvalidWebSocketSubprotocol { .. })
        ));
        let mut entry = ws_entry("ws", WebSocketPolicy::default());
        entry.ws.as_mut().unwrap().subprotocols = vec!["a".to_owned(), "a".to_owned()];
        assert!(matches!(
            entry.validate(),
            Err(ValidationError::DuplicateWebSocketSubprotocol { .. })
        ));
    }

    #[test]
    fn websocket_policy_is_rejected_on_tcp_entries() {
        let mut entry = ws_entry("ws", WebSocketPolicy::default());
        entry.endpoint_type = EndpointType::TcpPort;
        entry.endpoint = None;
        entry.upstream = upstream("127.0.0.1:22", EndpointType::TcpPort, "ws");
        assert!(matches!(
            entry.validate(),
            Err(ValidationError::WebSocketOnTcpEntry { .. })
        ));
    }

    fn group(group_id: &str, enabled: bool, entries: Vec<ServiceEntry>) -> ServiceGroup {
        ServiceGroup {
            group_id: group_id.to_owned(),
            name: format!("Group {group_id}"),
            visibility: Visibility::Local,
            enabled,
            health_check: None,
            entries,
        }
    }

    #[test]
    fn visibility_and_endpoint_type_parse_canonical_names() {
        assert_eq!(Visibility::parse("local"), Some(Visibility::Local));
        assert_eq!(Visibility::parse("shared"), Some(Visibility::Shared));
        assert_eq!(Visibility::parse("other"), None);
        assert_eq!(Visibility::Shared.as_str(), "shared");
        assert_eq!(
            EndpointType::parse("http_path"),
            Some(EndpointType::HttpPath)
        );
        assert_eq!(EndpointType::parse("tcp_port"), Some(EndpointType::TcpPort));
        assert_eq!(EndpointType::parse("udp"), None);
        assert_eq!(EndpointType::TcpPort.to_string(), "tcp_port");
    }

    #[test]
    fn group_ids_accept_safe_relative_paths_only() {
        for valid in [
            "ollama",
            "gpu-01",
            "my_service",
            "a.b",
            "A1",
            "console",
            "conx",
            "llm/ollama",
            "a/b/c",
        ] {
            assert!(validate_group_id(valid).is_ok(), "expected {valid} valid");
        }
        assert!(validate_group_id(&"a".repeat(240)).is_ok());
        assert!(validate_group_id(&"a".repeat(250)).is_ok());
        assert!(validate_group_id(&"a".repeat(251)).is_err());
        for invalid in [
            "",
            ".hidden",
            "-dash",
            "_under",
            "a//b",
            "a/../b",
            "a.toml/b",
            "a.TOML/b",
            "a/COM1/b",
            "a/",
            "/a",
            "a\\b",
            "a b",
            "a:b",
            "组",
            "a.",
            "CON",
            "con",
            "nul.v1",
            "COM1",
            "com9.backup",
            "LPT1",
            "prn.toml",
        ] {
            assert!(
                validate_group_id(invalid).is_err(),
                "expected {invalid} invalid"
            );
        }
    }

    #[test]
    fn snapshot_rejects_case_insensitive_group_id_collisions() {
        let collision = vec![group_with_id("Alpha"), group_with_id("alpha")];
        let error = RouteSnapshot::build(1, collision).expect_err("case collision");
        assert!(matches!(
            error,
            super::ValidationError::CaseInsensitiveGroupCollision { .. }
        ));
        let distinct = vec![group_with_id("Alpha"), group_with_id("beta")];
        assert!(RouteSnapshot::build(1, distinct).is_ok());
    }

    #[test]
    fn upstream_parsing_preserves_path_presence_and_modes() {
        let bare = upstream("127.0.0.1:8080", EndpointType::HttpPath, "api");
        assert_eq!(bare.host(), "127.0.0.1");
        assert_eq!(bare.port(), 8080);
        assert_eq!(bare.path(), None);
        assert_eq!(bare.display(), "127.0.0.1:8080");

        let root = upstream("http://127.0.0.1:8080/", EndpointType::HttpPath, "api");
        assert_eq!(root.path(), Some("/"));
        let nested = upstream("http://127.0.0.1:8080/v1/", EndpointType::HttpPath, "api");
        assert_eq!(nested.path(), Some("/v1/"));

        let ipv6 = upstream("http://[::1]:9000/v1", EndpointType::HttpPath, "api");
        assert_eq!(ipv6.host(), "::1");
        assert_eq!(ipv6.port(), 9000);
        assert_eq!(ipv6.path(), Some("/v1"));

        let tcp = upstream("127.0.0.1:22", EndpointType::TcpPort, "ssh");
        assert_eq!(tcp.host(), "127.0.0.1");
        let tcp6 = upstream("[::1]:22", EndpointType::TcpPort, "ssh");
        assert_eq!(tcp6.host(), "::1");
        let local = upstream("localhost:5432", EndpointType::TcpPort, "db");
        assert_eq!(local.host(), "localhost");
    }

    #[test]
    fn upstream_https_scheme_is_parsed_and_marked() {
        let ip = upstream("https://127.0.0.1:443", EndpointType::HttpPath, "api");
        assert!(ip.is_https());
        assert_eq!(ip.host(), "127.0.0.1");
        assert_eq!(ip.port(), 443);
        assert_eq!(ip.path(), None);
        assert_eq!(ip.display(), "https://127.0.0.1:443");

        let nested = upstream(
            "https://example.test:8443/v1/",
            EndpointType::HttpPath,
            "api",
        );
        assert!(nested.is_https());
        assert_eq!(nested.host(), "example.test");
        assert_eq!(nested.port(), 8443);
        assert_eq!(nested.path(), Some("/v1/"));

        let ipv6 = upstream("https://[::1]:443", EndpointType::HttpPath, "api");
        assert!(ipv6.is_https());
        assert_eq!(ipv6.host(), "::1");
        assert_eq!(ipv6.port(), 443);

        let host = upstream("https://localhost:8443/", EndpointType::HttpPath, "api");
        assert!(host.is_https());
        assert_eq!(host.host(), "localhost");

        // Bare and http:// declarations stay plain HTTP.
        assert!(!upstream("127.0.0.1:8080", EndpointType::HttpPath, "api").is_https());
        assert!(!upstream("http://127.0.0.1:8080/", EndpointType::HttpPath, "api").is_https());
        assert!(!upstream("127.0.0.1:22", EndpointType::TcpPort, "ssh").is_https());
    }

    #[test]
    fn upstream_rejects_invalid_or_unsafe_forms() {
        let cases = [
            ("", EndpointType::HttpPath),
            (" 127.0.0.1:80", EndpointType::HttpPath),
            ("127.0.0.1", EndpointType::HttpPath),
            ("127.0.0.1:0", EndpointType::HttpPath),
            ("127.0.0.1:70000", EndpointType::HttpPath),
            ("0.0.0.0:80", EndpointType::HttpPath),
            ("http://::1:80", EndpointType::HttpPath),
            ("127.0.0.1:80/v1", EndpointType::HttpPath),
            ("http://127.0.0.1:80/v1?x=1", EndpointType::HttpPath),
            ("http://127.0.0.1:80/v1#frag", EndpointType::HttpPath),
            ("http://127.0.0.1:80/v 1", EndpointType::HttpPath),
            ("192.168.1.2:22", EndpointType::TcpPort),
            ("http://127.0.0.1:22", EndpointType::TcpPort),
            ("127.0.0.1:22/x", EndpointType::TcpPort),
            ("bad_host:80", EndpointType::HttpPath),
            ("-bad.example:80", EndpointType::HttpPath),
        ];
        for (raw, endpoint_type) in cases {
            assert!(
                Upstream::parse(raw, endpoint_type, "entry").is_err(),
                "expected {raw:?} ({endpoint_type}) rejected"
            );
        }
    }

    #[test]
    fn upstream_https_rejects_unsafe_forms() {
        // The frozen HTTPS contract extends http_path only and rejects
        // userinfo, query, fragment, invalid paths and invalid authorities.
        let cases = [
            ("https://user:pass@127.0.0.1:443", EndpointType::HttpPath),
            ("https://user@127.0.0.1:443", EndpointType::HttpPath),
            ("https://127.0.0.1:443/v1?x=1", EndpointType::HttpPath),
            ("https://127.0.0.1:443/v1#frag", EndpointType::HttpPath),
            ("https://127.0.0.1:443/v 1", EndpointType::HttpPath),
            ("https://127.0.0.1:443/v1\\x", EndpointType::HttpPath),
            ("https://127.0.0.1", EndpointType::HttpPath),
            ("https://127.0.0.1:0", EndpointType::HttpPath),
            ("https://127.0.0.1:70000", EndpointType::HttpPath),
            ("https://0.0.0.0:443", EndpointType::HttpPath),
            ("https://127.0.0.1:443/./x", EndpointType::HttpPath),
            ("https://127.0.0.1:443/..", EndpointType::HttpPath),
            ("https://bad_host:443", EndpointType::HttpPath),
            ("https://127.0.0.1:443", EndpointType::TcpPort),
            ("https://127.0.0.1:443/v1", EndpointType::TcpPort),
            ("ftp://127.0.0.1:443", EndpointType::HttpPath),
            ("HTTP://127.0.0.1:443", EndpointType::HttpPath),
            ("https://127.0.0.1:443 ", EndpointType::HttpPath),
        ];
        for (raw, endpoint_type) in cases {
            assert!(
                Upstream::parse(raw, endpoint_type, "entry").is_err(),
                "expected {raw:?} ({endpoint_type}) rejected"
            );
        }
        // Userinfo is rejected for http:// as well.
        assert!(
            Upstream::parse("http://user@127.0.0.1:80", EndpointType::HttpPath, "entry").is_err()
        );
    }

    #[test]
    fn entry_validation_enforces_type_specific_fields() {
        let mut http = http_entry("api", "/v1/");
        assert!(http.validate().is_ok());
        http.endpoint = None;
        assert!(http.validate().is_err());

        let mut tcp = ServiceEntry {
            entry_id: "ssh".to_owned(),
            name: "SSH".to_owned(),
            endpoint_type: EndpointType::TcpPort,
            endpoint: None,
            upstream: upstream("127.0.0.1:22", EndpointType::TcpPort, "ssh"),
            visibility: None,
            auth: false,
            health_check: None,
            ws: None,
        };
        assert!(tcp.validate().is_ok());
        tcp.endpoint = Some("/unexpected".to_owned());
        assert!(tcp.validate().is_err());
        tcp.endpoint = None;
        tcp.auth = true;
        assert!(tcp.validate().is_err());
    }

    #[test]
    fn entry_validation_rejects_bad_paths_and_health_checks() {
        for endpoint in ["", "v1/", "/bad path", "/bad?query", "/bad#frag"] {
            let entry = http_entry("api", endpoint);
            assert!(entry.validate().is_err(), "expected {endpoint:?} rejected");
        }
        let mut entry = http_entry("api", "/v1/");
        entry.health_check = Some(HealthCheck::Http {
            path: "health".to_owned(),
        });
        assert!(entry.validate().is_err());
        entry.health_check = Some(HealthCheck::Tcp {
            port: 0,
            payload: None,
        });
        assert!(entry.validate().is_err());
        entry.health_check = Some(HealthCheck::Tcp {
            port: 22,
            payload: Some("SSH-2.0-test\r\n".to_owned()),
        });
        assert!(entry.validate().is_ok());
    }

    #[test]
    fn http_path_validation_enforces_raw_encoding_and_no_dot_segments() {
        for valid in [
            "/",
            "/v1",
            "/ollama/v1/models",
            "/v1%2Fmodels",
            "/v1%2fmodels",
            "/caf%C3%A9/",
            "/a//b/",
            "/a.b/",
        ] {
            assert!(
                validate_http_path(valid).is_ok(),
                "expected {valid:?} valid"
            );
        }
        for invalid in [
            "",
            "v1/",
            "/bad path",
            "/bad?query",
            "/bad#frag",
            "/bad\\path",
            "/bad%",
            "/bad%2",
            "/bad%GG",
            "/a/./b",
            "/a/../b",
            "/..",
            "/.",
        ] {
            assert!(
                validate_http_path(invalid).is_err(),
                "expected {invalid:?} rejected"
            );
        }
    }

    #[test]
    fn group_validation_requires_entries_and_unique_entry_ids() {
        let empty = group("empty", true, Vec::new());
        assert!(empty.validate().is_err());

        let duplicate = group(
            "dup",
            true,
            vec![http_entry("api", "/a"), http_entry("api", "/b")],
        );
        assert!(duplicate.validate().is_err());

        let valid = group(
            "ollama",
            true,
            vec![
                http_entry("api", "/ollama/"),
                ServiceEntry {
                    entry_id: "ssh".to_owned(),
                    name: "SSH".to_owned(),
                    endpoint_type: EndpointType::TcpPort,
                    endpoint: None,
                    upstream: upstream("127.0.0.1:22", EndpointType::TcpPort, "ssh"),
                    visibility: None,
                    auth: false,
                    health_check: None,
                    ws: None,
                },
            ],
        );
        assert!(valid.validate().is_ok());
    }

    #[test]
    fn effective_visibility_and_health_check_inherit_group_defaults() {
        let group = ServiceGroup {
            group_id: "web".to_owned(),
            name: "Web".to_owned(),
            visibility: Visibility::Shared,
            enabled: true,
            health_check: Some(HealthCheck::Http {
                path: "/health".to_owned(),
            }),
            entries: vec![{
                let mut entry = http_entry("api", "/api/");
                entry.visibility = Some(Visibility::Local);
                entry
            }],
        };
        assert_eq!(
            group.entries[0].effective_visibility(&group),
            Visibility::Local
        );
        assert_eq!(
            group.entries[0].effective_health_check(&group),
            Some(&HealthCheck::Http {
                path: "/health".to_owned()
            })
        );
    }

    #[test]
    fn http_overlap_matrix_matches_exact_and_prefix_rules() {
        assert!(http_endpoints_overlap("/v1/models", "/v1/models"));
        assert!(http_endpoints_overlap("/v1/", "/v1/"));
        assert!(!http_endpoints_overlap("/v1", "/v1/"));
        assert!(http_endpoints_overlap("/v1/models", "/v1/"));
        assert!(http_endpoints_overlap("/v1/", "/v1/models"));
        assert!(http_endpoints_overlap("/v1/", "/v1/chat/"));
        assert!(http_endpoints_overlap("/v1/chat/", "/v1/"));
        assert!(!http_endpoints_overlap("/v1/", "/v2/"));
        assert!(!http_endpoints_overlap("/v1/", "/v10/"));
        assert!(!http_endpoints_overlap("/v1/chat", "/v1/models"));
        assert!(http_endpoints_overlap("/anything", "/"));
        assert!(http_endpoints_overlap("/", "/"));
    }

    #[test]
    fn snapshot_rejects_global_duplicates_and_endpoint_conflicts() {
        let duplicate_entry = vec![
            group("a", true, vec![http_entry("api", "/a")]),
            group("b", true, vec![http_entry("api", "/b")]),
        ];
        assert!(RouteSnapshot::build(1, duplicate_entry).is_err());

        let conflict = vec![
            group("a", true, vec![http_entry("exact", "/v1/models")]),
            group("b", true, vec![http_entry("prefix", "/v1/")]),
        ];
        assert!(RouteSnapshot::build(1, conflict).is_err());

        let duplicate_group = vec![
            group("a", true, vec![http_entry("one", "/one")]),
            group("a", true, vec![http_entry("two", "/two")]),
        ];
        assert!(RouteSnapshot::build(1, duplicate_group).is_err());

        let disabled_conflict = vec![
            group("a", false, vec![http_entry("one", "/v1/")]),
            group("b", true, vec![http_entry("two", "/v1/models")]),
        ];
        assert!(RouteSnapshot::build(1, disabled_conflict).is_err());
    }

    #[test]
    fn snapshot_sorts_groups_and_entries_deterministically() {
        let snapshot = RouteSnapshot::build(
            3,
            vec![
                group(
                    "zeta",
                    true,
                    vec![http_entry("b", "/b"), http_entry("a", "/a")],
                ),
                group("alpha", true, vec![http_entry("c", "/c")]),
            ],
        )
        .expect("valid snapshot");
        let ids: Vec<&str> = snapshot
            .groups()
            .iter()
            .map(|group| group.group_id.as_str())
            .collect();
        assert_eq!(ids, vec!["alpha", "zeta"]);
        let entries: Vec<&str> = snapshot
            .group("zeta")
            .expect("zeta")
            .entries
            .iter()
            .map(|entry| entry.entry_id.as_str())
            .collect();
        assert_eq!(entries, vec!["a", "b"]);
        assert_eq!(snapshot.version(), 3);
    }

    #[test]
    fn snapshot_matches_exact_prefix_query_and_skips_disabled_groups() {
        let snapshot = RouteSnapshot::build(
            1,
            vec![
                group(
                    "web",
                    true,
                    vec![
                        http_entry("exact", "/v1/models"),
                        http_entry("prefix", "/v1/chat/"),
                        ServiceEntry {
                            entry_id: "ssh".to_owned(),
                            name: "SSH".to_owned(),
                            endpoint_type: EndpointType::TcpPort,
                            endpoint: None,
                            upstream: upstream("127.0.0.1:22", EndpointType::TcpPort, "ssh"),
                            visibility: None,
                            auth: false,
                            health_check: None,
                            ws: None,
                        },
                    ],
                ),
                group("off", false, vec![http_entry("off", "/disabled/")]),
            ],
        )
        .expect("valid snapshot");

        let exact = snapshot.match_http("/v1/models").expect("exact match");
        assert_eq!(exact.entry.entry_id, "exact");
        assert!(!exact.is_prefix);
        assert!(snapshot.match_http("/v1/models/extra").is_none());

        let prefix = snapshot
            .match_http("/v1/chat/stream?x=1")
            .expect("prefix match with query");
        assert_eq!(prefix.entry.entry_id, "prefix");
        assert!(prefix.is_prefix);

        assert!(snapshot.match_http("/disabled/x").is_none());
        assert!(snapshot.match_http("/v1/").is_none());
        assert!(snapshot.match_http("relative").is_none());
    }

    #[test]
    fn snapshot_root_prefix_matches_every_absolute_path() {
        let snapshot =
            RouteSnapshot::build(1, vec![group("root", true, vec![http_entry("root", "/")])])
                .expect("valid snapshot");
        let matched = snapshot
            .match_http("/any/path?query=1")
            .expect("root match");
        assert_eq!(matched.entry.entry_id, "root");
        assert!(matched.is_prefix);
    }

    #[test]
    fn route_snapshot_iterates_entries_in_sorted_order() {
        let snapshot = RouteSnapshot::build(
            1,
            vec![
                group("b", true, vec![http_entry("two", "/two")]),
                group("a", true, vec![http_entry("one", "/one")]),
            ],
        )
        .expect("valid snapshot");
        let ids: Vec<&str> = snapshot
            .iter_entries()
            .map(|(_, entry)| entry.entry_id.as_str())
            .collect();
        assert_eq!(ids, vec!["one", "two"]);
    }
}
