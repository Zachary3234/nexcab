//! Node protocol messages encoded as MessagePack named maps.
//!
//! Every wire payload is wrapped in the explicit outer envelope
//! `nexcab.node.v1`: a two-key map with `envelope` and `message`, for example:
//!
//! ```text
//! {"envelope": "nexcab.node.v1",
//!  "message": {"type": "hello", "body": {"node_id": "...",
//!  "addresses": ["..."], "protocol": {"major": 1, "minor": 0},
//!  "capabilities": {}}}}
//! ```
//!
//! The outer map must be a named map with exactly the keys `envelope` and
//! `message` (no duplicate or unknown fields), the exact envelope string, and a
//! named map for `message`; any outer failure is rejected before inner
//! decoding. The inner message keeps the existing two-key `{type, body}`
//! envelope. Struct-like values are encoded as named maps
//! (`rmp_serde::to_vec_named`). Unknown fields in known inner message bodies
//! are ignored so additive optional fields can be introduced within one major
//! version; unknown message types and invalid field values are rejected.
//! Trailing bytes after the MessagePack value are rejected as malformed.

use std::fmt;
use std::net::SocketAddr;

use serde::{Deserialize, Serialize};

use crate::enrollment::GrantRef;
use crate::raw::{RawParseError, RawValue, parse_exact};
use crate::version::{
    CapabilityError, CapabilityMap, NegotiatedCapabilities, ProtocolVersion, VersionError,
    validate_capabilities, validate_negotiated_capabilities,
};

/// Canonical length of a node public-key fingerprint in hex characters.
pub const NODE_ID_HEX_LEN: usize = 64;

/// Exact outer envelope identifier for all node protocol messages.
pub const NODE_ENVELOPE: &str = "nexcab.node.v1";

/// Outer node wire envelope with the exact protocol identifier.
#[derive(Debug, Serialize)]
struct NodeOuterRef<'a> {
    envelope: &'a str,
    message: &'a NodeMessage,
}

/// Outer node wire envelope decoded after raw shape validation.
#[derive(Debug, Deserialize)]
struct NodeOuter {
    #[allow(dead_code)]
    envelope: String,
    message: NodeMessage,
}

/// Inner node message envelope.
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
    /// Handshake confirmation of the negotiated protocol and capabilities.
    #[serde(rename = "session.ready")]
    SessionReady(SessionReady),
    /// Authenticated session liveness heartbeat.
    #[serde(rename = "session.heartbeat")]
    SessionHeartbeat(SessionHeartbeat),
    /// Owner admission success for one service invocation.
    #[serde(rename = "service.accept")]
    ServiceAccept(ServiceAccept),
    /// Owner admission rejection for one service invocation.
    #[serde(rename = "service.reject")]
    ServiceReject(ServiceReject),
    /// Request to open one TCP forwarding channel to a service.
    #[serde(rename = "tcp.open")]
    TcpOpen(TcpOpen),
    /// Owner acceptance of one TCP forwarding channel.
    #[serde(rename = "tcp.accept")]
    TcpAccept(TcpAccept),
    /// Owner rejection of one TCP forwarding channel.
    #[serde(rename = "tcp.reject")]
    TcpReject(TcpReject),
    /// Directed relation revocation notification.
    #[serde(rename = "relation.revoke")]
    RelationRevoke(RelationRevoke),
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
            Self::SessionReady(_) => "session.ready",
            Self::SessionHeartbeat(_) => "session.heartbeat",
            Self::ServiceAccept(_) => "service.accept",
            Self::ServiceReject(_) => "service.reject",
            Self::TcpOpen(_) => "tcp.open",
            Self::TcpAccept(_) => "tcp.accept",
            Self::TcpReject(_) => "tcp.reject",
            Self::RelationRevoke(_) => "relation.revoke",
        }
    }

    /// Validates message invariants before encoding and after decoding.
    pub fn validate(&self) -> Result<(), ValidationError> {
        match self {
            Self::Hello(hello) => hello.validate(),
            Self::DirectorySync(sync) => sync.validate(),
            Self::DirectoryUpdate(update) => update.validate(),
            Self::ServiceInvoke(invoke) => invoke.validate(),
            Self::HealthReport(report) => report.validate(),
            Self::UnlinkNotify(notify) => notify.validate(),
            Self::SessionReady(ready) => ready.validate(),
            Self::SessionHeartbeat(heartbeat) => heartbeat.validate(),
            Self::ServiceAccept(accept) => accept.validate(),
            Self::ServiceReject(reject) => reject.validate(),
            Self::TcpOpen(open) => open.validate(),
            Self::TcpAccept(accept) => accept.validate(),
            Self::TcpReject(reject) => reject.validate(),
            Self::RelationRevoke(revoke) => revoke.validate(),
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
            if !is_valid_socket_address(address) {
                return Err(ValidationError::InvalidAddress { index });
            }
        }
        self.protocol.validate().map_err(ValidationError::Version)?;
        validate_capabilities(&self.capabilities).map_err(ValidationError::Capability)?;
        Ok(())
    }
}

/// Request for a full shared directory snapshot.
///
/// The optional `grant_id` binds the request to one directed authorization
/// edge; Ready sessions require it.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct DirectorySync {
    /// Authorization grant id bound to this request (64 lowercase hex).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub grant_id: Option<String>,
}

impl DirectorySync {
    fn validate(&self) -> Result<(), ValidationError> {
        if let Some(grant_id) = &self.grant_id {
            validate_grant_id(grant_id)?;
        }
        Ok(())
    }
}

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
    /// Authorization grant id bound to this response (64 lowercase hex).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub grant_id: Option<String>,
}

impl DirectoryUpdate {
    fn validate(&self) -> Result<(), ValidationError> {
        validate_node_id("directory_update.node_id", &self.node_id)?;
        validate_text("directory_update.node_name", &self.node_name, 128)?;
        if let Some(grant_id) = &self.grant_id {
            validate_grant_id(grant_id)?;
        }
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

/// Explicit upgrade intent carried by `service.invoke` and confirmed by
/// `service.accept`.
///
/// The field is optional and omitted when absent, so plain invocations and
/// plain admissions keep their existing wire bytes. The only legal value
/// today is `"websocket"`; the enumeration leaves room for future upgrade
/// kinds without a new message type.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum UpgradeKind {
    /// WebSocket upgrade intent (`Upgrade: websocket`); the frozen wire
    /// value is exactly `"websocket"`.
    #[serde(rename = "websocket")]
    WebSocket,
}

impl UpgradeKind {
    /// Returns the canonical wire name.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::WebSocket => "websocket",
        }
    }
}

/// Reserved `service_path` scheme prefix marking a WebSocket upgrade call.
///
/// A WebSocket-form invocation carries `service_path = "ws:" + <registered
/// path starting with '/'>` together with `upgrade: "websocket"`. The old
/// codec rejects the form through the existing "path must start with '/'"
/// rule (`InvalidServicePath`), so a business stream carrying it is shut
/// down without any reply frame instead of being misread as a plain call.
pub const WS_PATH_PREFIX: &str = "ws:";

/// Maximum total length in bytes of a `service.invoke` `service_path`,
/// including the reserved `ws:` prefix of the WebSocket form.
pub const SERVICE_PATH_MAX_BYTES: usize = 4096;

/// Service invocation metadata carried inside a business channel.
///
/// The optional `grant_id` binds the invocation to one directed authorization
/// edge; Ready sessions require it. The optional `upgrade` intent carries the
/// WebSocket form: a plain call has neither a `ws:` path prefix nor the field,
/// a WebSocket call carries both and the two must agree.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServiceInvoke {
    /// Registered service path requested by the entry node; plain form
    /// starts with `/`, WebSocket form starts with `ws:`.
    pub service_path: String,
    /// Authorization grant id bound to this invocation (64 lowercase hex).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub grant_id: Option<String>,
    /// Explicit upgrade intent; present only for WebSocket-form calls.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub upgrade: Option<UpgradeKind>,
}

impl ServiceInvoke {
    /// Returns whether this invocation uses the WebSocket wire form
    /// (`ws:` path prefix paired with the explicit upgrade intent).
    pub fn is_websocket_form(&self) -> bool {
        self.service_path.starts_with(WS_PATH_PREFIX) && self.upgrade.is_some()
    }

    /// Returns the registered path of a WebSocket-form invocation with the
    /// reserved `ws:` prefix removed, or `None` for a plain call.
    pub fn websocket_registered_path(&self) -> Option<&str> {
        self.service_path.strip_prefix(WS_PATH_PREFIX)
    }

    fn validate(&self) -> Result<(), ValidationError> {
        match self.service_path.strip_prefix(WS_PATH_PREFIX) {
            // WebSocket form: the reserved prefix requires the explicit
            // upgrade intent, a non-empty registered path starting with `/`,
            // and the frozen total-length bound including the prefix.
            Some(registered) => {
                if self.upgrade.is_none() {
                    return Err(ValidationError::UpgradeIntentMismatch);
                }
                if registered.is_empty()
                    || !registered.starts_with('/')
                    || self.service_path.len() > SERVICE_PATH_MAX_BYTES
                {
                    return Err(ValidationError::InvalidServicePath);
                }
            }
            // Plain form: the existing rules are unchanged, and a plain path
            // must not carry an upgrade intent (the field-only form would be
            // ignored by old endpoints and misread as a plain call).
            None => {
                if self.service_path.is_empty()
                    || self.service_path.len() > SERVICE_PATH_MAX_BYTES
                    || !self.service_path.starts_with('/')
                {
                    return Err(ValidationError::InvalidServicePath);
                }
                if self.upgrade.is_some() {
                    return Err(ValidationError::UpgradeIntentMismatch);
                }
            }
        }
        if let Some(grant_id) = &self.grant_id {
            validate_grant_id(grant_id)?;
        }
        Ok(())
    }
}

/// One-time admission success reply from the owner node.
///
/// The optional `upgrade` field confirms a WebSocket-form invocation; a
/// plain admission keeps the field absent so the existing empty-body wire
/// bytes are unchanged. An entry node must never treat a plain empty
/// `service.accept` as WebSocket admission.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct ServiceAccept {
    /// Upgrade kind confirmed for a WebSocket-form invocation.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub upgrade: Option<UpgradeKind>,
}

impl ServiceAccept {
    fn validate(&self) -> Result<(), ValidationError> {
        Ok(())
    }
}

/// Rejection code mapped to a gateway HTTP status by the caller.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ServiceRejectCode {
    /// Missing or revoked authorization edge; maps to HTTP 403.
    Unauthorized,
    /// No registered shared service matched; maps to HTTP 404.
    NotFound,
    /// No ready session or unsynchronized remote directory; maps to 503.
    Unavailable,
    /// Invocation budget exhausted; maps to HTTP 503.
    Overloaded,
    /// Owner failed to reach the upstream; maps to HTTP 502.
    UpstreamFailure,
    /// Protocol violation; maps to HTTP 502.
    ProtocolError,
    /// Admission or upstream deadline expired; maps to HTTP 504.
    Deadline,
    /// WebSocket is not enabled for the requested entry; maps to HTTP 501.
    ///
    /// Sent by the owner only on WebSocket-form invocations of sessions that
    /// negotiated the `websocket` capability; old endpoints never receive it
    /// (an unknown enum value fails closed as a decode error).
    NotImplemented,
}

impl ServiceRejectCode {
    /// Returns the canonical wire name.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Unauthorized => "unauthorized",
            Self::NotFound => "not_found",
            Self::Unavailable => "unavailable",
            Self::Overloaded => "overloaded",
            Self::UpstreamFailure => "upstream_failure",
            Self::ProtocolError => "protocol_error",
            Self::Deadline => "deadline",
            Self::NotImplemented => "not_implemented",
        }
    }
}

/// One-time admission rejection reply from the owner node.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServiceReject {
    /// Machine-readable rejection code.
    pub code: ServiceRejectCode,
}

impl ServiceReject {
    fn validate(&self) -> Result<(), ValidationError> {
        Ok(())
    }
}

/// Request to open one TCP forwarding channel.
///
/// Carried as the first and only frame of a new business channel. The target
/// is the owner-local service entry id; identity comes from the authenticated
/// SSH session, so no node id, upstream or port is carried.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TcpOpen {
    /// Service entry id inside the owner node (1..=256 bytes, non-blank).
    pub entry_id: String,
    /// Outbound grant id for the entry-to-owner direction (64 lowercase hex).
    pub grant_id: String,
}

impl TcpOpen {
    fn validate(&self) -> Result<(), ValidationError> {
        validate_text("tcp.open.entry_id", &self.entry_id, 256)?;
        validate_grant_id(&self.grant_id)?;
        Ok(())
    }
}

/// One-time owner acceptance of one TCP forwarding channel.
///
/// After this frame the same channel carries raw TCP bytes in both directions
/// and no further control frame is parsed.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct TcpAccept {}

impl TcpAccept {
    fn validate(&self) -> Result<(), ValidationError> {
        Ok(())
    }
}

/// Rejection code for one TCP forwarding channel.
///
/// Uses the same enumeration and wire names as `service.reject`.
pub type TcpRejectCode = ServiceRejectCode;

/// One-time owner rejection of one TCP forwarding channel.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TcpReject {
    /// Machine-readable rejection code.
    pub code: TcpRejectCode,
}

impl TcpReject {
    fn validate(&self) -> Result<(), ValidationError> {
        Ok(())
    }
}

/// Directed relation revocation notification.
///
/// Each item in `grants` identifies one directed edge by `(caller, owner,
/// grant_id)`. The sender never asks for a peer-wide deletion: matching edges
/// are revoked locally only when the current grant id equals the listed one.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RelationRevoke {
    /// Sending node id (64 lowercase hex characters); must equal the
    /// authenticated sender node id.
    pub node_id: String,
    /// Non-empty list of directed edge grants being revoked.
    pub grants: Vec<GrantRef>,
}

impl RelationRevoke {
    fn validate(&self) -> Result<(), ValidationError> {
        validate_lower_node_id("relation.revoke.node_id", &self.node_id)?;
        if self.grants.is_empty() {
            return Err(ValidationError::EmptyRevokeGrants);
        }
        for grant in &self.grants {
            validate_lower_hex_field("relation.revoke.grants[].caller", &grant.caller)?;
            validate_lower_hex_field("relation.revoke.grants[].owner", &grant.owner)?;
            validate_lower_hex_field("relation.revoke.grants[].grant_id", &grant.grant_id)?;
        }
        Ok(())
    }
}

/// Health report for a node's own services at one directory version.
///
/// `report_seq` must strictly increase within one session generation and
/// directory version, and `grant_id` binds the report to one directed edge.
/// Both remain optional at the codec layer; Ready consumers require them.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HealthReport {
    /// Reporting node public-key fingerprint in 64 hex characters.
    pub node_id: String,
    /// Directory snapshot version this report refers to.
    pub directory_version: u64,
    /// Health statuses for services owned by the reporting node.
    pub services: Vec<ServiceHealth>,
    /// Strictly increasing report sequence.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub report_seq: Option<u64>,
    /// Grant binding the report to one directed edge.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub grant_id: Option<String>,
}

impl HealthReport {
    fn validate(&self) -> Result<(), ValidationError> {
        validate_node_id("health_report.node_id", &self.node_id)?;
        if let Some(report_seq) = self.report_seq
            && report_seq == 0
        {
            return Err(ValidationError::InvalidReportSeq);
        }
        if let Some(grant_id) = &self.grant_id {
            validate_grant_id(grant_id)?;
        }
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

/// Handshake confirmation sent by both sides after negotiating.
///
/// Both sides must send the negotiated protocol version (major version 1) and
/// the negotiated single-version capability map; the two messages must be
/// equal. Protocol 1.0 is the baseline and is accepted.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionReady {
    /// Negotiated protocol version for this session; major version must be 1.
    pub protocol: ProtocolVersion,
    /// Negotiated capability name to single selected version.
    pub capabilities: NegotiatedCapabilities,
}

impl SessionReady {
    fn validate(&self) -> Result<(), ValidationError> {
        self.protocol.validate().map_err(ValidationError::Version)?;
        if self.protocol.major != 1 {
            return Err(ValidationError::UnsupportedProtocolVersion {
                version: self.protocol,
            });
        }
        validate_negotiated_capabilities(&self.capabilities)
            .map_err(ValidationError::Capability)?;
        Ok(())
    }
}

/// Authenticated session heartbeat.
///
/// `seq` is a positive integer that strictly increases per sender within one
/// session generation; duplicates and out-of-order values never refresh TTL.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionHeartbeat {
    /// Strictly increasing positive sequence number starting at 1.
    pub seq: u64,
}

impl SessionHeartbeat {
    fn validate(&self) -> Result<(), ValidationError> {
        if self.seq == 0 {
            return Err(ValidationError::NonPositiveHeartbeatSeq);
        }
        Ok(())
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
    /// Raw MessagePack bytes are not one valid value.
    Malformed(&'static str),
    /// A value that must be a MessagePack map (or list) has the wrong shape.
    InvalidShape {
        /// Schema path of the offending value.
        path: &'static str,
        /// Required MessagePack shape at that path.
        expected: &'static str,
    },
    /// A schema-defined map repeats a field key, which would otherwise let one
    /// value overwrite another during typed conversion.
    DuplicateKey {
        /// Schema path of the map containing the duplicate key.
        path: &'static str,
        /// Duplicated field key.
        key: String,
    },
    /// The `type` discriminator is not part of this protocol version.
    UnknownMessageType(String),
    /// The explicit outer node envelope is missing, malformed, or unsupported.
    UnsupportedEnvelope {
        /// Short reason describing the outer envelope violation.
        reason: &'static str,
    },
    /// Bytes remained after the single MessagePack message value.
    TrailingBytes { remaining: usize },
}

impl fmt::Display for MessageError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Validate(error) => write!(formatter, "node message validation failed: {error}"),
            Self::Encode(error) => write!(formatter, "node message encoding failed: {error}"),
            Self::Decode(error) => write!(formatter, "node message decoding failed: {error}"),
            Self::Malformed(reason) => write!(formatter, "malformed MessagePack payload: {reason}"),
            Self::InvalidShape { path, expected } => {
                write!(formatter, "{path} must be encoded as {expected}")
            }
            Self::DuplicateKey { path, key } => {
                write!(formatter, "duplicate key {key:?} in {path}")
            }
            Self::UnknownMessageType(kind) => {
                write!(formatter, "unknown node message type: {kind:?}")
            }
            Self::UnsupportedEnvelope { reason } => {
                write!(formatter, "unsupported node message envelope: {reason}")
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
            Self::Malformed(_)
            | Self::InvalidShape { .. }
            | Self::DuplicateKey { .. }
            | Self::UnknownMessageType(_)
            | Self::UnsupportedEnvelope { .. }
            | Self::TrailingBytes { .. } => None,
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
    /// The `ws:` path prefix and the `upgrade` intent must agree: a
    /// WebSocket-form path requires `upgrade: "websocket"` and a plain path
    /// must not carry any upgrade intent.
    UpgradeIntentMismatch,
    /// HTTP path service is missing its registered endpoint.
    MissingHttpEndpoint { entry_id: String },
    /// TCP service must not publish an endpoint path in the directory.
    UnexpectedTcpEndpoint { entry_id: String },
    /// HTTP endpoint path is too long or does not start with `/`.
    InvalidHttpEndpoint { entry_id: String },
    /// Service entry id appears more than once.
    DuplicateEntryId { entry_id: String },
    /// Handshake message selected a protocol major version other than 1.
    UnsupportedProtocolVersion { version: ProtocolVersion },
    /// Session heartbeat sequence number must be positive.
    NonPositiveHeartbeatSeq,
    /// Directory grant id must be 64 lowercase hex characters.
    InvalidGrantId { field: &'static str },
    /// Health report sequence number must be positive.
    InvalidReportSeq,
    /// Relation revoke grant list must not be empty.
    EmptyRevokeGrants,
    /// Relation revoke grant field is not 64 lowercase hex characters.
    InvalidRevokeGrantField { field: &'static str },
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
            Self::InvalidAddress { index } => write!(
                formatter,
                "address at index {index} must be a reachable IP:port socket address"
            ),
            Self::InvalidServicePath => {
                write!(
                    formatter,
                    "service_path must start with '/' and fit the path limit"
                )
            }
            Self::UpgradeIntentMismatch => write!(
                formatter,
                "service_path and upgrade must agree: a 'ws:' path requires \
                 upgrade 'websocket' and a plain path carries no upgrade intent"
            ),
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
            Self::UnsupportedProtocolVersion { version } => write!(
                formatter,
                "session.ready protocol version {version} must have major version 1"
            ),
            Self::NonPositiveHeartbeatSeq => {
                write!(
                    formatter,
                    "session.heartbeat.seq must be a positive integer"
                )
            }
            Self::InvalidGrantId { field } => write!(
                formatter,
                "{field} must be exactly {NODE_ID_HEX_LEN} lowercase ASCII hex characters"
            ),
            Self::EmptyRevokeGrants => {
                write!(formatter, "relation.revoke.grants must not be empty")
            }
            Self::InvalidRevokeGrantField { field } => {
                write!(formatter, "{field} must be 64 lowercase hex characters")
            }
            Self::InvalidReportSeq => write!(formatter, "report_seq must be positive"),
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

/// Encodes one node message inside the explicit node outer envelope after
/// validating its invariants.
pub fn encode_message(message: &NodeMessage) -> Result<Vec<u8>, MessageError> {
    message.validate().map_err(MessageError::Validate)?;
    let wire = NodeOuterRef {
        envelope: NODE_ENVELOPE,
        message,
    };
    rmp_serde::to_vec_named(&wire).map_err(MessageError::Encode)
}

/// Encodes one node message as the inner `{type, body}` map without the wire
/// outer envelope.
///
/// Persisted directory snapshots and their content digests use this inner
/// encoding; only online frames carry the explicit outer envelope.
pub fn encode_inner_message(message: &NodeMessage) -> Result<Vec<u8>, MessageError> {
    message.validate().map_err(MessageError::Validate)?;
    rmp_serde::to_vec_named(message).map_err(MessageError::Encode)
}

/// Decodes exactly one node message and validates its invariants.
///
/// The raw MessagePack value is parsed first. The outer envelope must be a
/// named map with exactly the two keys `envelope` and `message`, no duplicate
/// keys, the exact [`NODE_ENVELOPE`] value, and a named map for `message`; any
/// outer failure returns [`MessageError::UnsupportedEnvelope`] before the
/// inner message is interpreted. The inner message keeps the existing
/// `{type, body}` rules: its map, bodies, nested structures, and service
/// summaries must be actual MessagePack maps rather than positional sequences.
/// Raw shape validation rejects arrays used as maps, malformed payloads, and
/// trailing bytes. Unknown fields in known inner maps are ignored and remain
/// compatible; explicit `endpoint: nil` is distinguished from an absent key
/// (TCP services reject any `endpoint` key, HTTP services require a path).
/// After shape validation the message is decoded with serde and validated
/// again with [`NodeMessage::validate`].
pub fn decode_message(bytes: &[u8]) -> Result<NodeMessage, MessageError> {
    let raw = parse_exact(bytes).map_err(map_raw_error)?;
    let message = validate_outer(&raw)?;
    validate_inner_message(message)?;
    let wire: NodeOuter = decode_exact(bytes)?;
    wire.message.validate().map_err(MessageError::Validate)?;
    Ok(wire.message)
}

/// Decodes one persisted inner `{type, body}` node message without the wire
/// outer envelope and validates its invariants.
pub fn decode_inner_message(bytes: &[u8]) -> Result<NodeMessage, MessageError> {
    let raw = parse_exact(bytes).map_err(map_raw_error)?;
    validate_inner_message(&raw)?;
    let message: NodeMessage = rmp_serde::from_slice(bytes).map_err(MessageError::Decode)?;
    message.validate().map_err(MessageError::Validate)?;
    Ok(message)
}

fn map_raw_error(error: RawParseError) -> MessageError {
    match error {
        RawParseError::Malformed(reason) => MessageError::Malformed(reason),
        RawParseError::TrailingBytes { remaining } => MessageError::TrailingBytes { remaining },
    }
}

/// Validates the inner `{type, body}` message map shape.
fn validate_inner_message(message: &RawValue) -> Result<(), MessageError> {
    let envelope = expect_string_map(message, "envelope")?;
    let kind = envelope
        .iter()
        .find_map(|(key, value)| {
            if *key == "type" {
                match value {
                    RawValue::Str(text) => Some(Ok(text.as_str())),
                    _ => Some(Err(MessageError::InvalidShape {
                        path: "envelope.type",
                        expected: "string",
                    })),
                }
            } else {
                None
            }
        })
        .ok_or(MessageError::InvalidShape {
            path: "envelope.type",
            expected: "string",
        })??;
    let known = matches!(
        kind,
        "hello"
            | "directory.sync"
            | "directory.update"
            | "service.invoke"
            | "health.report"
            | "unlink.notify"
            | "session.ready"
            | "session.heartbeat"
            | "service.accept"
            | "service.reject"
            | "tcp.open"
            | "tcp.accept"
            | "tcp.reject"
            | "relation.revoke"
    );
    if !known {
        return Err(MessageError::UnknownMessageType(kind.to_string()));
    }
    let body = envelope
        .iter()
        .find_map(|(key, value)| if *key == "body" { Some(*value) } else { None })
        .ok_or(MessageError::InvalidShape {
            path: "envelope.body",
            expected: "map",
        })?;
    validate_message_shape(kind, body)
}

/// Validates the explicit outer node envelope and returns its `message` map.
fn validate_outer(raw: &RawValue) -> Result<&RawValue, MessageError> {
    let RawValue::Map(entries) = raw else {
        return Err(MessageError::UnsupportedEnvelope {
            reason: "outer envelope must be a named map",
        });
    };
    let mut envelope_seen = false;
    let mut message = None;
    for (key, value) in entries {
        let RawValue::Str(key) = key else {
            return Err(MessageError::UnsupportedEnvelope {
                reason: "outer envelope keys must be strings",
            });
        };
        match key.as_str() {
            "envelope" => {
                if envelope_seen {
                    return Err(MessageError::UnsupportedEnvelope {
                        reason: "duplicate outer envelope key",
                    });
                }
                envelope_seen = true;
                if !matches!(value, RawValue::Str(text) if text == NODE_ENVELOPE) {
                    return Err(MessageError::UnsupportedEnvelope {
                        reason: "unsupported outer envelope identifier",
                    });
                }
            }
            "message" => {
                if message.is_some() {
                    return Err(MessageError::UnsupportedEnvelope {
                        reason: "duplicate outer envelope key",
                    });
                }
                if !matches!(value, RawValue::Map(_)) {
                    return Err(MessageError::UnsupportedEnvelope {
                        reason: "outer message must be a named map",
                    });
                }
                message = Some(value);
            }
            _ => {
                return Err(MessageError::UnsupportedEnvelope {
                    reason: "unknown outer envelope field",
                });
            }
        }
    }
    match (envelope_seen, message) {
        (true, Some(message)) => Ok(message),
        _ => Err(MessageError::UnsupportedEnvelope {
            reason: "outer envelope must contain exactly envelope and message",
        }),
    }
}

fn expect_string_map<'a>(
    value: &'a RawValue,
    path: &'static str,
) -> Result<Vec<(&'a str, &'a RawValue)>, MessageError> {
    let RawValue::Map(entries) = value else {
        return Err(MessageError::InvalidShape {
            path,
            expected: "map",
        });
    };
    let mut fields = Vec::with_capacity(entries.len());
    let mut seen_keys = std::collections::BTreeSet::new();
    for (key, field_value) in entries {
        let RawValue::Str(key) = key else {
            return Err(MessageError::InvalidShape {
                path,
                expected: "string map keys",
            });
        };
        if !seen_keys.insert(key.as_str()) {
            return Err(MessageError::DuplicateKey {
                path,
                key: key.clone(),
            });
        }
        fields.push((key.as_str(), field_value));
    }
    Ok(fields)
}

fn validate_message_shape(kind: &str, body: &RawValue) -> Result<(), MessageError> {
    match kind {
        "hello" => validate_hello_shape(body),
        "directory.sync" => validate_directory_sync_shape(body),
        "directory.update" => validate_directory_update_shape(body),
        "service.invoke" => validate_service_invoke_shape(body),
        "health.report" => validate_health_report_shape(body),
        "unlink.notify" => validate_unlink_notify_shape(body),
        "session.ready" => validate_session_ready_shape(body),
        "session.heartbeat" => validate_session_heartbeat_shape(body),
        "service.accept" => validate_service_accept_shape(body),
        "service.reject" => validate_service_reject_shape(body),
        "tcp.open" => validate_tcp_open_shape(body),
        "tcp.accept" => validate_tcp_accept_shape(body),
        "tcp.reject" => validate_tcp_reject_shape(body),
        "relation.revoke" => validate_relation_revoke_shape(body),
        _ => unreachable!("unknown message kind is rejected before shape validation"),
    }
}

fn expect_str<'a>(value: &'a RawValue, path: &'static str) -> Result<&'a str, MessageError> {
    match value {
        RawValue::Str(text) => Ok(text.as_str()),
        _ => Err(MessageError::InvalidShape {
            path,
            expected: "string",
        }),
    }
}

fn expect_array<'a>(
    value: &'a RawValue,
    path: &'static str,
) -> Result<&'a [RawValue], MessageError> {
    match value {
        RawValue::Array(items) => Ok(items),
        _ => Err(MessageError::InvalidShape {
            path,
            expected: "array",
        }),
    }
}

fn expect_integer(value: &RawValue, path: &'static str) -> Result<(), MessageError> {
    match value {
        RawValue::Integer(_) => Ok(()),
        _ => Err(MessageError::InvalidShape {
            path,
            expected: "integer",
        }),
    }
}

fn validate_hello_shape(body: &RawValue) -> Result<(), MessageError> {
    for (key, value) in expect_string_map(body, "hello.body")? {
        match key {
            "node_id" => {
                expect_str(value, "hello.node_id")?;
            }
            "addresses" => {
                for address in expect_array(value, "hello.addresses")? {
                    expect_str(address, "hello.addresses[]")?;
                }
            }
            "protocol" => {
                for (protocol_key, protocol_value) in expect_string_map(value, "hello.protocol")? {
                    match protocol_key {
                        "major" => expect_integer(protocol_value, "hello.protocol.major")?,
                        "minor" => expect_integer(protocol_value, "hello.protocol.minor")?,
                        _ => {}
                    }
                }
            }
            "capabilities" => {
                for (_capability, versions) in expect_string_map(value, "hello.capabilities")? {
                    for version in expect_array(versions, "hello.capabilities[]")? {
                        expect_integer(version, "hello.capabilities[]")?;
                    }
                }
            }
            _ => {}
        }
    }
    Ok(())
}

fn validate_directory_sync_shape(body: &RawValue) -> Result<(), MessageError> {
    for (key, value) in expect_string_map(body, "directory.sync.body")? {
        if key == "grant_id" {
            expect_str(value, "directory.sync.grant_id")?;
        }
    }
    Ok(())
}

fn validate_directory_update_shape(body: &RawValue) -> Result<(), MessageError> {
    for (key, value) in expect_string_map(body, "directory.update.body")? {
        match key {
            "grant_id" => {
                expect_str(value, "directory.update.grant_id")?;
            }
            "node_id" => {
                expect_str(value, "directory.update.node_id")?;
            }
            "node_name" => {
                expect_str(value, "directory.update.node_name")?;
            }
            "version" => expect_integer(value, "directory.update.version")?,
            "entries" => {
                for entry in expect_array(value, "directory.update.entries")? {
                    validate_directory_entry_shape(entry)?;
                }
            }
            _ => {}
        }
    }
    Ok(())
}

fn validate_directory_entry_shape(entry: &RawValue) -> Result<(), MessageError> {
    for (key, value) in expect_string_map(entry, "directory.update.entries[]")? {
        match key {
            "service" => validate_service_shape(value)?,
            "status" => {
                expect_str(value, "directory.update.entries[].status")?;
            }
            "last_updated" => expect_integer(value, "directory.update.entries[].last_updated")?,
            _ => {}
        }
    }
    Ok(())
}

fn validate_service_shape(service: &RawValue) -> Result<(), MessageError> {
    let fields = expect_string_map(service, "directory.update.entries[].service")?;
    let mut entry_id: Option<&str> = None;
    let mut endpoint_type: Option<&str> = None;
    let mut endpoint_key_present = false;
    let mut endpoint_is_nil = false;
    let mut endpoint_is_string = false;
    for (key, value) in fields {
        match key {
            "entry_id" => {
                entry_id = Some(expect_str(
                    value,
                    "directory.update.entries[].service.entry_id",
                )?);
            }
            "name" => {
                expect_str(value, "directory.update.entries[].service.name")?;
            }
            "endpoint_type" => {
                endpoint_type = Some(expect_str(
                    value,
                    "directory.update.entries[].service.endpoint_type",
                )?);
            }
            "endpoint" => {
                endpoint_key_present = true;
                endpoint_is_nil = matches!(value, RawValue::Nil);
                endpoint_is_string = matches!(value, RawValue::Str(_));
            }
            "group_id" => {
                expect_str(value, "directory.update.entries[].service.group_id")?;
            }
            "group_name" => {
                expect_str(value, "directory.update.entries[].service.group_name")?;
            }
            _ => {}
        }
    }
    let Some(entry_id) = entry_id else {
        return Ok(());
    };
    match endpoint_type {
        Some("tcp_port") if endpoint_key_present => {
            return Err(MessageError::Validate(
                ValidationError::UnexpectedTcpEndpoint {
                    entry_id: entry_id.to_string(),
                },
            ));
        }
        Some("http_path") if !endpoint_key_present || endpoint_is_nil => {
            return Err(MessageError::Validate(
                ValidationError::MissingHttpEndpoint {
                    entry_id: entry_id.to_string(),
                },
            ));
        }
        Some("http_path") if !endpoint_is_string => {
            return Err(MessageError::InvalidShape {
                path: "directory.update.entries[].service.endpoint",
                expected: "string",
            });
        }
        _ => {}
    }
    Ok(())
}

fn validate_service_invoke_shape(body: &RawValue) -> Result<(), MessageError> {
    for (key, value) in expect_string_map(body, "service.invoke.body")? {
        match key {
            "service_path" => {
                expect_str(value, "service.invoke.service_path")?;
            }
            "grant_id" => {
                expect_str(value, "service.invoke.grant_id")?;
            }
            "upgrade" => {
                expect_str(value, "service.invoke.upgrade")?;
            }
            _ => {}
        }
    }
    Ok(())
}

fn validate_service_accept_shape(body: &RawValue) -> Result<(), MessageError> {
    for (key, value) in expect_string_map(body, "service.accept.body")? {
        if key == "upgrade" {
            expect_str(value, "service.accept.upgrade")?;
        }
    }
    Ok(())
}

fn validate_service_reject_shape(body: &RawValue) -> Result<(), MessageError> {
    for (key, value) in expect_string_map(body, "service.reject.body")? {
        if key == "code" {
            expect_str(value, "service.reject.code")?;
        }
    }
    Ok(())
}

fn validate_tcp_open_shape(body: &RawValue) -> Result<(), MessageError> {
    for (key, value) in expect_string_map(body, "tcp.open.body")? {
        match key {
            "entry_id" => {
                expect_str(value, "tcp.open.entry_id")?;
            }
            "grant_id" => {
                expect_str(value, "tcp.open.grant_id")?;
            }
            _ => {}
        }
    }
    Ok(())
}

fn validate_tcp_accept_shape(body: &RawValue) -> Result<(), MessageError> {
    expect_string_map(body, "tcp.accept.body")?;
    Ok(())
}

fn validate_tcp_reject_shape(body: &RawValue) -> Result<(), MessageError> {
    for (key, value) in expect_string_map(body, "tcp.reject.body")? {
        if key == "code" {
            expect_str(value, "tcp.reject.code")?;
        }
    }
    Ok(())
}

fn validate_health_report_shape(body: &RawValue) -> Result<(), MessageError> {
    for (key, value) in expect_string_map(body, "health.report.body")? {
        match key {
            "node_id" => {
                expect_str(value, "health.report.node_id")?;
            }
            "directory_version" => {
                expect_integer(value, "health.report.directory_version")?;
            }
            "report_seq" => {
                expect_integer(value, "health.report.report_seq")?;
            }
            "grant_id" => {
                expect_str(value, "health.report.grant_id")?;
            }
            "services" => {
                for service in expect_array(value, "health.report.services")? {
                    for (service_key, service_value) in
                        expect_string_map(service, "health.report.services[]")?
                    {
                        match service_key {
                            "entry_id" => {
                                expect_str(service_value, "health.report.services[].entry_id")?;
                            }
                            "status" => {
                                expect_str(service_value, "health.report.services[].status")?;
                            }
                            _ => {}
                        }
                    }
                }
            }
            _ => {}
        }
    }
    Ok(())
}

fn validate_unlink_notify_shape(body: &RawValue) -> Result<(), MessageError> {
    for (key, value) in expect_string_map(body, "unlink.notify.body")? {
        if key == "node_id" {
            expect_str(value, "unlink.notify.node_id")?;
        }
    }
    Ok(())
}

fn validate_relation_revoke_shape(body: &RawValue) -> Result<(), MessageError> {
    let mut grants_found = false;
    for (key, value) in expect_string_map(body, "relation.revoke.body")? {
        match key {
            "node_id" => {
                expect_str(value, "relation.revoke.node_id")?;
            }
            "grants" => {
                grants_found = true;
                let items = expect_array(value, "relation.revoke.grants")?;
                if items.is_empty() {
                    return Err(MessageError::InvalidShape {
                        path: "relation.revoke.grants",
                        expected: "non-empty array",
                    });
                }
                for item in items {
                    let mut caller = false;
                    let mut owner = false;
                    let mut grant_id = false;
                    for (field_key, field_value) in
                        expect_string_map(item, "relation.revoke.grants[]")?
                    {
                        match field_key {
                            "caller" => {
                                expect_str(field_value, "relation.revoke.grants[].caller")?;
                                caller = true;
                            }
                            "owner" => {
                                expect_str(field_value, "relation.revoke.grants[].owner")?;
                                owner = true;
                            }
                            "grant_id" => {
                                expect_str(field_value, "relation.revoke.grants[].grant_id")?;
                                grant_id = true;
                            }
                            _ => {}
                        }
                    }
                    if !(caller && owner && grant_id) {
                        return Err(MessageError::InvalidShape {
                            path: "relation.revoke.grants[]",
                            expected: "caller, owner and grant_id fields",
                        });
                    }
                }
            }
            _ => {}
        }
    }
    if !grants_found {
        return Err(MessageError::InvalidShape {
            path: "relation.revoke.grants",
            expected: "non-empty array",
        });
    }
    Ok(())
}

fn validate_session_ready_shape(body: &RawValue) -> Result<(), MessageError> {
    for (key, value) in expect_string_map(body, "session.ready.body")? {
        match key {
            "protocol" => {
                for (protocol_key, protocol_value) in
                    expect_string_map(value, "session.ready.protocol")?
                {
                    match protocol_key {
                        "major" => expect_integer(protocol_value, "session.ready.protocol.major")?,
                        "minor" => expect_integer(protocol_value, "session.ready.protocol.minor")?,
                        _ => {}
                    }
                }
            }
            "capabilities" => {
                for (_capability, version) in
                    expect_string_map(value, "session.ready.capabilities")?
                {
                    expect_integer(version, "session.ready.capabilities[]")?;
                }
            }
            _ => {}
        }
    }
    Ok(())
}

fn validate_session_heartbeat_shape(body: &RawValue) -> Result<(), MessageError> {
    for (key, value) in expect_string_map(body, "session.heartbeat.body")? {
        if key == "seq" {
            expect_integer(value, "session.heartbeat.seq")?;
        }
    }
    Ok(())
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

fn is_valid_socket_address(address: &str) -> bool {
    if address.is_empty() || address.len() > 255 {
        return false;
    }
    let Ok(parsed) = address.parse::<SocketAddr>() else {
        return false;
    };
    parsed.port() != 0 && !parsed.ip().is_unspecified()
}

fn validate_node_id(field: &'static str, value: &str) -> Result<(), ValidationError> {
    if value.len() != NODE_ID_HEX_LEN || !value.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err(ValidationError::InvalidNodeId { field });
    }
    Ok(())
}

fn validate_grant_id(value: &str) -> Result<(), ValidationError> {
    if value.len() != NODE_ID_HEX_LEN
        || !value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    {
        return Err(ValidationError::InvalidGrantId { field: "grant_id" });
    }
    Ok(())
}

fn validate_lower_node_id(field: &'static str, value: &str) -> Result<(), ValidationError> {
    validate_node_id(field, value)?;
    if !value
        .bytes()
        .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    {
        return Err(ValidationError::InvalidNodeId { field });
    }
    Ok(())
}

fn validate_lower_hex_field(field: &'static str, value: &str) -> Result<(), ValidationError> {
    if value.len() != NODE_ID_HEX_LEN
        || !value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    {
        return Err(ValidationError::InvalidRevokeGrantField { field });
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
            grant_id: None,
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
        #[derive(serde::Serialize)]
        struct Inner {
            #[serde(rename = "type")]
            kind: &'static str,
            body: std::collections::BTreeMap<String, u8>,
        }
        #[derive(serde::Serialize)]
        struct Outer {
            envelope: &'static str,
            message: Inner,
        }
        let bytes = rmp_serde::to_vec_named(&Outer {
            envelope: super::NODE_ENVELOPE,
            message: Inner {
                kind: "future.message",
                body: Default::default(),
            },
        })
        .expect("encode outer");
        assert!(matches!(
            decode_message(&bytes),
            Err(super::MessageError::UnknownMessageType(kind)) if kind == "future.message"
        ));
    }

    #[test]
    fn rejects_missing_or_wrong_outer_envelope() {
        #[derive(serde::Serialize)]
        struct WrongOuter<'a> {
            envelope: &'static str,
            message: &'a NodeMessage,
        }
        let message = sample_message();
        let wrong = rmp_serde::to_vec_named(&WrongOuter {
            envelope: "nexcab.node.v2",
            message: &message,
        })
        .expect("encode wrong outer");
        assert!(matches!(
            decode_message(&wrong),
            Err(super::MessageError::UnsupportedEnvelope { .. })
        ));
        assert!(matches!(
            decode_message(b"\x81\xa7message\x80"),
            Err(super::MessageError::UnsupportedEnvelope { .. })
        ));
    }
}
