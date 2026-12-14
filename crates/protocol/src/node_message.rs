//! Node protocol messages encoded as MessagePack named maps.
//!
//! Every message is a two-key MessagePack map with a string `type` discriminator
//! and a `body` map, for example:
//!
//! ```text
//! {"type": "hello", "body": {"node_id": "...", "addresses": ["..."],
//!  "protocol": {"major": 1, "minor": 0}, "capabilities": {}}}
//! ```
//!
//! Struct-like values are encoded as named maps (`rmp_serde::to_vec_named`).
//! Unknown fields in known message bodies are ignored so additive optional
//! fields can be introduced within one major version; unknown message types and
//! invalid field values are rejected. Trailing bytes after the MessagePack
//! value are rejected as malformed.

use std::fmt;

use serde::{Deserialize, Serialize};

use crate::version::{
    CapabilityError, CapabilityMap, ProtocolVersion, VersionError, validate_capabilities,
};

/// Canonical length of a node public-key fingerprint in hex characters.
pub const NODE_ID_HEX_LEN: usize = 64;

/// Node protocol message envelope.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", content = "body")]
pub enum NodeMessage {
    /// Session handshake metadata, protocol version, and optional capabilities.
    #[serde(rename = "hello")]
    Hello(Hello),
    /// Request the peer's full shared service directory snapshot.
    #[serde(rename = "directory.sync")]
    DirectorySync(DirectorySync),
    /// Full shared service directory snapshot pushed by the owner node.
    #[serde(rename = "directory.update")]
    DirectoryUpdate(DirectoryUpdate),
    /// Owner-node service invocation metadata carried inside a business channel.
    #[serde(rename = "service.invoke")]
    ServiceInvoke(ServiceInvoke),
    /// Node liveness and service health report tied to a directory version.
    #[serde(rename = "health.report")]
    HealthReport(HealthReport),
    /// Best-effort notification that a relation was removed.
    #[serde(rename = "unlink.notify")]
    UnlinkNotify(UnlinkNotify),
}

impl NodeMessage {
    /// Returns the wire message type name.
    pub const fn kind(&self) -> &'static str {
        match self {
            Self::Hello(_) => "hello",
            Self::DirectorySync(_) => "directory.sync",
            Self::DirectoryUpdate(_) => "directory.update",
            Self::ServiceInvoke(_) => "service.invoke",
            Self::HealthReport(_) => "health.report",
            Self::UnlinkNotify(_) => "unlink.notify",
        }
    }

    /// Validates message invariants before encoding and after decoding.
    pub fn validate(&self) -> Result<(), ValidationError> {
        match self {
            Self::Hello(hello) => hello.validate(),
            Self::DirectorySync(_) => Ok(()),
            Self::DirectoryUpdate(update) => update.validate(),
            Self::ServiceInvoke(invoke) => invoke.validate(),
            Self::HealthReport(report) => report.validate(),
            Self::UnlinkNotify(notify) => notify.validate(),
        }
    }
}

/// Handshake message exchanged by both sides in `hello`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Hello {
    /// Node public-key fingerprint in 64 hex characters.
    pub node_id: String,
    /// Reachable node addresses, ordered by priority.
    pub addresses: Vec<String>,
    /// Independent protocol version.
    pub protocol: ProtocolVersion,
    /// Optional session capabilities as explicit positive version lists.
    #[serde(default)]
    pub capabilities: CapabilityMap,
}

impl Hello {
    fn validate(&self) -> Result<(), ValidationError> {
        validate_node_id("hello.node_id", &self.node_id)?;
        for (index, address) in self.addresses.iter().enumerate() {
            if address.is_empty() || address.len() > 255 {
                return Err(ValidationError::InvalidAddress { index });
            }
        }
        self.protocol.validate().map_err(ValidationError::Version)?;
        validate_capabilities(&self.capabilities).map_err(ValidationError::Capability)?;
        Ok(())
    }
}

/// Request for a full shared directory snapshot (MVP has no request fields).
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct DirectorySync {}

/// Full replacement snapshot of one source node's shared service directory.
///
/// The source identity and monotonic snapshot version are carried once at the
/// snapshot level because replacement is per source and an empty snapshot must
/// still identify the source and clear its projection.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DirectoryUpdate {
    /// Source node public-key fingerprint in 64 hex characters.
    pub node_id: String,
    /// Source node display name.
    pub node_name: String,
    /// Monotonic directory snapshot version.
    pub version: u64,
    /// Shared service entries; an empty list clears the source projection.
    pub entries: Vec<DirectoryEntry>,
}

impl DirectoryUpdate {
    fn validate(&self) -> Result<(), ValidationError> {
        validate_node_id("directory_update.node_id", &self.node_id)?;
        validate_text("directory_update.node_name", &self.node_name, 128)?;
        let mut seen = std::collections::BTreeSet::new();
        for entry in &self.entries {
            entry.validate()?;
            if !seen.insert(entry.service.entry_id.as_str()) {
                return Err(ValidationError::DuplicateEntryId {
                    entry_id: entry.service.entry_id.clone(),
                });
            }
        }
        Ok(())
    }
}

/// One shared service entry in a directory snapshot.
///
/// The upstream address is intentionally absent: it never leaves the owner
/// node and is resolved only there when forwarding a call.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DirectoryEntry {
    /// Service metadata visible to authorized peers.
    pub service: ServiceSummary,
    /// Last known health status.
    pub status: ServiceStatus,
    /// Informational snapshot timestamp in Unix epoch seconds.
    pub last_updated: u64,
}

impl DirectoryEntry {
    fn validate(&self) -> Result<(), ValidationError> {
        self.service.validate()
    }
}

/// Service metadata exposed in the shared directory.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServiceSummary {
    /// Unique service entry identifier on the owner node.
    pub entry_id: String,
    /// Display name of the service.
    pub name: String,
    /// Entry endpoint type: `http_path` or `tcp_port`.
    pub endpoint_type: EndpointType,
    /// Registered HTTP path; absent for TCP services.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub endpoint: Option<String>,
    /// Owning service group identifier.
    pub group_id: String,
    /// Owning service group display name.
    pub group_name: String,
}

impl ServiceSummary {
    fn validate(&self) -> Result<(), ValidationError> {
        validate_text("service.entry_id", &self.entry_id, 256)?;
        validate_text("service.name", &self.name, 256)?;
        validate_text("service.group_id", &self.group_id, 256)?;
        validate_text("service.group_name", &self.group_name, 256)?;
        match (self.endpoint_type, &self.endpoint) {
            (EndpointType::HttpPath, None) => Err(ValidationError::MissingHttpEndpoint {
                entry_id: self.entry_id.clone(),
            }),
            (EndpointType::HttpPath, Some(endpoint)) => {
                if endpoint.len() > 4096 || !endpoint.starts_with('/') {
                    return Err(ValidationError::InvalidHttpEndpoint {
                        entry_id: self.entry_id.clone(),
                    });
                }
                Ok(())
            }
            (EndpointType::TcpPort, Some(_)) => Err(ValidationError::UnexpectedTcpEndpoint {
                entry_id: self.entry_id.clone(),
            }),
            (EndpointType::TcpPort, None) => Ok(()),
        }
    }
}

/// Supported directory endpoint types.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EndpointType {
    /// HTTP path registered on the owner gateway.
    HttpPath,
    /// TCP service published without an HTTP path or port in the directory.
    TcpPort,
}

/// Health status of a service in directory and health reports.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ServiceStatus {
    /// Health probe or recent passive traffic succeeded.
    Healthy,
    /// Health probe failed repeatedly.
    Unhealthy,
    /// No health confirmation yet.
    Unknown,
}

/// Service invocation metadata carried inside a business channel.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServiceInvoke {
    /// Registered service path requested by the entry node.
    pub service_path: String,
}

impl ServiceInvoke {
    fn validate(&self) -> Result<(), ValidationError> {
        if self.service_path.is_empty()
            || self.service_path.len() > 4096
            || !self.service_path.starts_with('/')
        {
            return Err(ValidationError::InvalidServicePath);
        }
        Ok(())
    }
}

/// Health report for a node's own services at one directory version.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HealthReport {
    /// Reporting node public-key fingerprint in 64 hex characters.
    pub node_id: String,
    /// Directory snapshot version this report refers to.
    pub directory_version: u64,
    /// Health statuses for services owned by the reporting node.
    pub services: Vec<ServiceHealth>,
}

impl HealthReport {
    fn validate(&self) -> Result<(), ValidationError> {
        validate_node_id("health_report.node_id", &self.node_id)?;
        let mut seen = std::collections::BTreeSet::new();
        for service in &self.services {
            validate_text("health_report.entry_id", &service.entry_id, 256)?;
            if !seen.insert(service.entry_id.as_str()) {
                return Err(ValidationError::DuplicateEntryId {
                    entry_id: service.entry_id.clone(),
                });
            }
        }
        Ok(())
    }
}

/// Health status of one service owned by the reporting node.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServiceHealth {
    /// Service entry identifier on the reporting node.
    pub entry_id: String,
    /// Reported health status.
    pub status: ServiceStatus,
}

/// Best-effort relation removal notification.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UnlinkNotify {
    /// Node that removed the relation, as 64 hex characters.
    pub node_id: String,
}

impl UnlinkNotify {
    fn validate(&self) -> Result<(), ValidationError> {
        validate_node_id("unlink_notify.node_id", &self.node_id)
    }
}

/// Message encoding, decoding, or validation failure.
#[derive(Debug)]
pub enum MessageError {
    /// A message invariant was violated.
    Validate(ValidationError),
    /// MessagePack encoding failed.
    Encode(rmp_serde::encode::Error),
    /// MessagePack decoding failed.
    Decode(rmp_serde::decode::Error),
    /// The `type` discriminator is not part of this protocol version.
    UnknownMessageType(String),
    /// Bytes remained after the single MessagePack message value.
    TrailingBytes { remaining: usize },
}

impl fmt::Display for MessageError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Validate(error) => write!(formatter, "node message validation failed: {error}"),
            Self::Encode(error) => write!(formatter, "node message encoding failed: {error}"),
            Self::Decode(error) => write!(formatter, "node message decoding failed: {error}"),
            Self::UnknownMessageType(kind) => {
                write!(formatter, "unknown node message type: {kind:?}")
            }
            Self::TrailingBytes { remaining } => write!(
                formatter,
                "{remaining} trailing bytes after node message payload"
            ),
        }
    }
}

impl std::error::Error for MessageError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Validate(error) => Some(error),
            Self::Encode(error) => Some(error),
            Self::Decode(error) => Some(error),
            Self::UnknownMessageType(_) | Self::TrailingBytes { .. } => None,
        }
    }
}

impl From<rmp_serde::encode::Error> for MessageError {
    fn from(error: rmp_serde::encode::Error) -> Self {
        Self::Encode(error)
    }
}

impl From<rmp_serde::decode::Error> for MessageError {
    fn from(error: rmp_serde::decode::Error) -> Self {
        Self::Decode(error)
    }
}

/// Invalid message field or invariant.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ValidationError {
    /// Protocol version failed validation.
    Version(VersionError),
    /// Capability map failed validation.
    Capability(CapabilityError),
    /// Node id must be exactly 64 ASCII hex characters.
    InvalidNodeId { field: &'static str },
    /// Required text field is empty or whitespace-only.
    EmptyField { field: &'static str },
    /// Text field exceeds its maximum length in bytes.
    FieldTooLong { field: &'static str, max: usize },
    /// Address list contains an empty or oversized address.
    InvalidAddress { index: usize },
    /// Service invoke path must start with `/`.
    InvalidServicePath,
    /// HTTP path service is missing its registered endpoint.
    MissingHttpEndpoint { entry_id: String },
    /// TCP service must not publish an endpoint path in the directory.
    UnexpectedTcpEndpoint { entry_id: String },
    /// HTTP endpoint path is too long or does not start with `/`.
    InvalidHttpEndpoint { entry_id: String },
    /// Service entry id appears more than once.
    DuplicateEntryId { entry_id: String },
}

impl fmt::Display for ValidationError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Version(error) => write!(formatter, "{error}"),
            Self::Capability(error) => write!(formatter, "{error}"),
            Self::InvalidNodeId { field } => write!(
                formatter,
                "{field} must be exactly {NODE_ID_HEX_LEN} ASCII hex characters"
            ),
            Self::EmptyField { field } => write!(formatter, "{field} must not be empty"),
            Self::FieldTooLong { field, max } => {
                write!(formatter, "{field} exceeds maximum length {max}")
            }
            Self::InvalidAddress { index } => {
                write!(formatter, "address at index {index} is empty or too long")
            }
            Self::InvalidServicePath => {
                write!(
                    formatter,
                    "service_path must start with '/' and fit the path limit"
                )
            }
            Self::MissingHttpEndpoint { entry_id } => write!(
                formatter,
                "http_path service {entry_id:?} requires an endpoint path"
            ),
            Self::UnexpectedTcpEndpoint { entry_id } => write!(
                formatter,
                "tcp_port service {entry_id:?} must not publish an endpoint path"
            ),
            Self::InvalidHttpEndpoint { entry_id } => write!(
                formatter,
                "http_path service {entry_id:?} has an invalid endpoint path"
            ),
            Self::DuplicateEntryId { entry_id } => {
                write!(formatter, "duplicate service entry id: {entry_id:?}")
            }
        }
    }
}

impl std::error::Error for ValidationError {}

impl From<VersionError> for ValidationError {
    fn from(error: VersionError) -> Self {
        Self::Version(error)
    }
}

impl From<CapabilityError> for ValidationError {
    fn from(error: CapabilityError) -> Self {
        Self::Capability(error)
    }
}

/// Encodes one node message after validating its invariants.
pub fn encode_message(message: &NodeMessage) -> Result<Vec<u8>, MessageError> {
    message.validate().map_err(MessageError::Validate)?;
    rmp_serde::to_vec_named(message).map_err(MessageError::Encode)
}

/// Decodes exactly one node message and validates its invariants.
///
/// Unknown message types are reported as [`MessageError::UnknownMessageType`];
/// malformed MessagePack, invalid field types, and trailing bytes are rejected
/// before any message is returned.
pub fn decode_message(bytes: &[u8]) -> Result<NodeMessage, MessageError> {
    let header: MessageTypeHeader = decode_exact(bytes)?;
    match header.kind.as_str() {
        "hello" | "directory.sync" | "directory.update" | "service.invoke" | "health.report"
        | "unlink.notify" => {}
        other => return Err(MessageError::UnknownMessageType(other.to_string())),
    }
    let message: NodeMessage = decode_exact(bytes)?;
    message.validate().map_err(MessageError::Validate)?;
    Ok(message)
}

#[derive(Deserialize)]
struct MessageTypeHeader {
    #[serde(rename = "type")]
    kind: String,
}

fn decode_exact<T>(bytes: &[u8]) -> Result<T, MessageError>
where
    T: for<'de> Deserialize<'de>,
{
    let mut deserializer = rmp_serde::Deserializer::new(std::io::Cursor::new(bytes));
    let value = T::deserialize(&mut deserializer).map_err(MessageError::Decode)?;
    let consumed = deserializer.position();
    let total = bytes.len() as u64;
    if consumed != total {
        return Err(MessageError::TrailingBytes {
            remaining: total.saturating_sub(consumed) as usize,
        });
    }
    Ok(value)
}

fn validate_node_id(field: &'static str, value: &str) -> Result<(), ValidationError> {
    if value.len() != NODE_ID_HEX_LEN || !value.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err(ValidationError::InvalidNodeId { field });
    }
    Ok(())
}

fn validate_text(field: &'static str, value: &str, max: usize) -> Result<(), ValidationError> {
    if value.trim().is_empty() {
        return Err(ValidationError::EmptyField { field });
    }
    if value.len() > max {
        return Err(ValidationError::FieldTooLong { field, max });
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{
        DirectoryEntry, DirectoryUpdate, EndpointType, NodeMessage, ServiceStatus, ServiceSummary,
        decode_message, encode_message,
    };
    use crate::version::ProtocolVersion;

    fn sample_message() -> NodeMessage {
        NodeMessage::DirectoryUpdate(DirectoryUpdate {
            node_id: "a".repeat(64),
            node_name: "gpu-01".to_string(),
            version: 3,
            entries: vec![DirectoryEntry {
                service: ServiceSummary {
                    entry_id: "entry-http".to_string(),
                    name: "ollama".to_string(),
                    endpoint_type: EndpointType::HttpPath,
                    endpoint: Some("/ollama/".to_string()),
                    group_id: "gpu".to_string(),
                    group_name: "GPU services".to_string(),
                },
                status: ServiceStatus::Healthy,
                last_updated: 1_734_000_000,
            }],
        })
    }

    #[test]
    fn roundtrips_directory_update() {
        let message = sample_message();
        let bytes = encode_message(&message).expect("encode message");
        assert_eq!(decode_message(&bytes).expect("decode message"), message);
    }

    #[test]
    fn rejects_trailing_bytes_after_message() {
        let mut bytes = encode_message(&sample_message()).expect("encode message");
        bytes.push(0);
        assert!(matches!(
            decode_message(&bytes),
            Err(super::MessageError::TrailingBytes { remaining: 1 })
        ));
    }

    #[test]
    fn rejects_protocol_major_zero() {
        let message = NodeMessage::Hello(super::Hello {
            node_id: "b".repeat(64),
            addresses: vec!["127.0.0.1:7040".to_string()],
            protocol: ProtocolVersion::new(0, 0),
            capabilities: Default::default(),
        });
        assert!(matches!(
            encode_message(&message),
            Err(super::MessageError::Validate(
                super::ValidationError::Version(_)
            ))
        ));
    }

    #[test]
    fn rejects_unknown_message_type() {
        let mut bytes = vec![0x82, 0xa4];
        bytes.extend_from_slice(b"type");
        bytes.push(0xae);
        bytes.extend_from_slice(b"future.message");
        bytes.push(0xa4);
        bytes.extend_from_slice(b"body");
        bytes.push(0x80);
        assert!(matches!(
            decode_message(&bytes),
            Err(super::MessageError::UnknownMessageType(kind)) if kind == "future.message"
        ));
    }
}
