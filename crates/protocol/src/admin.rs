//! Local management protocol.
//!
//! Management messages travel in the bounded local administration frames from
//! [`crate::frame`] as named MessagePack maps. Every request and response uses
//! the explicit outer envelope `nexcab.admin.v1`: a two-key map with
//! `envelope` and `message`, where `message` is the versioned
//! `{protocol, body}` map. The management protocol has its own `major.minor`
//! version, independent of the node protocol and of the software release
//! version: matching major versions are compatible and negotiate the lower
//! minor version; a different major version is rejected with an explicit error
//! response that carries the daemon protocol version.
//!
//! Protocol 1.0 contains the baseline management set: two baseline requests
//! (`ping` and `status`), service registration requests (`service_add`,
//! `service_update`, `service_remove`, `service_enable`, `service_disable`,
//! `service_list`, `service_show`, and `reload`), node invitation, enrollment
//! and revocation requests (`invite`, `link`, `unlink`), read-only node
//! diagnostics (`node_list`, `node_show`), local aliases
//! (`node_alias_show`, `node_alias_set`, `node_alias_clear`), dial address maintenance
//! (`node_address_list`, `node_address_set`, `node_address_clear`), and TCP
//! mapping management (`tcp_mapping_list`, `tcp_mapping_show`,
//! `tcp_mapping_set_port`, `tcp_mapping_set_auto`), together with all 18 typed
//! response bodies, the error response body, and all 27 error codes. Protocol
//! 1.1 adds a read-only service catalog and source-restricted invitations.
//! The outer envelope is validated before inner
//! decoding and before any business dispatch. Unknown request types and
//! malformed inner payloads are rejected with an `unsupported_request` error
//! response. Unknown fields inside a known inner message are ignored so that
//! compatible minor versions can append optional fields.

use std::fmt;

use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};

use crate::raw::{RawValue, parse_exact};

/// Exact outer envelope identifier for all management protocol messages.
pub const ADMIN_ENVELOPE: &str = "nexcab.admin.v1";

/// Highest supported local management protocol version.
pub const ADMIN_PROTOCOL_VERSION: AdminProtocolVersion =
    AdminProtocolVersion { major: 1, minor: 1 };

/// Management protocol version exchanged by local administration messages.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct AdminProtocolVersion {
    /// Major version. Receivers reject a different major version.
    pub major: u16,
    /// Minor version. Backward-compatible additions stay within one major.
    pub minor: u16,
}

/// Failures while validating or negotiating management protocol versions.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AdminVersionError {
    /// Protocol major version zero is reserved and not valid on the wire.
    InvalidMajor { version: AdminProtocolVersion },
    /// The two sides do not share a management protocol major version.
    IncompatibleMajor {
        local: AdminProtocolVersion,
        peer: AdminProtocolVersion,
    },
}

impl fmt::Display for AdminVersionError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidMajor { version } => write!(
                formatter,
                "management protocol version {version} has invalid major version zero"
            ),
            Self::IncompatibleMajor { local, peer } => write!(
                formatter,
                "incompatible management protocol major versions: local {local}, peer {peer}"
            ),
        }
    }
}

impl std::error::Error for AdminVersionError {}

impl AdminProtocolVersion {
    /// Creates a management protocol version.
    pub const fn new(major: u16, minor: u16) -> Self {
        Self { major, minor }
    }

    /// Rejects version zero majors reserved for invalid or absent values.
    pub fn validate(self) -> Result<(), AdminVersionError> {
        if self.major == 0 {
            Err(AdminVersionError::InvalidMajor { version: self })
        } else {
            Ok(())
        }
    }

    /// Negotiates one management session version with a peer.
    ///
    /// A different major version is rejected. Within the same major version the
    /// negotiated minor is the lower of both sides so neither side is required
    /// to understand features it did not announce.
    pub fn negotiate(self, peer: Self) -> Result<Self, AdminVersionError> {
        self.validate()?;
        peer.validate()?;
        if self.major != peer.major {
            return Err(AdminVersionError::IncompatibleMajor { local: self, peer });
        }
        Ok(Self {
            major: self.major,
            minor: self.minor.min(peer.minor),
        })
    }
}

impl fmt::Display for AdminProtocolVersion {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{}.{}", self.major, self.minor)
    }
}

/// Daemon status returned by a successful `status` request.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DaemonStatus {
    /// Software release version of the running daemon.
    pub software_version: String,
    /// Local node id as 64 lowercase hex characters.
    pub node_id: String,
    /// SQLite schema version applied by the daemon at startup.
    pub schema_version: u32,
}

/// Management request body, tagged by its `type` field on the wire.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum AdminRequestBody {
    /// Liveness request.
    Ping,
    /// Daemon status request.
    Status,
    /// Create or fully replace a service group from TOML content.
    ServiceAdd {
        /// Group id derived from the service file stem.
        group_id: String,
        /// Validated TOML document content.
        toml: String,
    },
    /// Replace an existing service group from TOML content.
    ServiceUpdate {
        /// Existing group id.
        group_id: String,
        /// Validated TOML document content.
        toml: String,
    },
    /// Remove an existing service group.
    ServiceRemove {
        /// Existing group id.
        group_id: String,
    },
    /// Enable an existing service group.
    ServiceEnable {
        /// Existing group id.
        group_id: String,
    },
    /// Disable an existing service group.
    ServiceDisable {
        /// Existing group id.
        group_id: String,
    },
    /// List service groups from the current snapshot.
    ServiceList,
    /// Show one service group from the current snapshot.
    ServiceShow {
        /// Group id to query.
        group_id: String,
    },
    /// Query visible service endpoints, optionally scoped to one peer.
    ServiceCatalog { query: CatalogQuery },
    /// Reload all service files from disk.
    Reload,
    /// Create a signed node invitation token.
    Invite {
        /// Invite mode: `outbound` or `mutual`.
        mode: String,
        /// Token validity in seconds (1..=3600).
        ttl_secs: u64,
    },
    /// Create a v2 invitation that restricts initial enrollment to source CIDRs (1.1).
    InviteRestricted {
        /// Invite mode: `outbound` or `mutual`.
        mode: String,
        /// Token validity in seconds (1..=3600).
        ttl_secs: u64,
        /// Nonempty list of allowed IPv4 or IPv6 source networks.
        allowed_source_cidrs: Vec<String>,
    },
    /// Consume an invitation and establish directed relations.
    Link {
        /// Issuer numeric socket address (`IP:port`).
        address: String,
        /// Signed invitation token.
        token: String,
        /// Pinned issuer SSH SHA-256 fingerprint (`SHA256:...`).
        pin: String,
    },
    /// Revoke one or both directions for a peer.
    Unlink {
        /// User-supplied peer reference, resolved by the local daemon.
        peer: String,
        /// Optional direction (`outbound` or `inbound`); absent revokes both.
        direction: Option<String>,
    },
    /// List nodes that currently have at least one active relation.
    NodeList,
    /// Show one node that currently has at least one active relation.
    NodeShow {
        /// User-supplied peer reference, resolved by the local daemon.
        peer: String,
    },
    /// Look up a local alias, even if the node has no active relation.
    NodeAliasShow {
        /// User-supplied peer reference.
        peer: String,
    },
    /// Assign a local alias to the selected node.
    NodeAliasSet {
        /// User-supplied peer reference.
        peer: String,
        /// Hostname-style alias whose original spelling is preserved.
        alias: String,
    },
    /// Remove the local alias for the selected node.
    NodeAliasClear {
        /// User-supplied peer reference.
        peer: String,
    },
    /// List the effective dial addresses of one enrolled peer.
    NodeAddressList {
        /// User-supplied peer reference, resolved by the local daemon.
        peer: String,
    },
    /// Replace the local dial address override of one enrolled peer.
    NodeAddressSet {
        /// User-supplied peer reference, resolved by the local daemon.
        peer: String,
        /// Numeric `IP:port` addresses in dial preference order; at least one.
        addresses: Vec<String>,
    },
    /// Remove the local dial address override, restoring recorded addresses.
    NodeAddressClear {
        /// User-supplied peer reference, resolved by the local daemon.
        peer: String,
    },
    /// List the TCP mappings currently held for remote entries.
    TcpMappingList,
    /// Show one TCP mapping of a remote entry.
    TcpMappingShow {
        /// User-supplied source node reference, resolved by the local daemon.
        source_node_ref: String,
        /// Remote entry id.
        entry_id: String,
    },
    /// Bind one remote TCP mapping to a fixed loopback port.
    TcpMappingSetPort {
        /// User-supplied source node reference, resolved by the local daemon.
        source_node_ref: String,
        /// Remote entry id.
        entry_id: String,
        /// Requested port; the daemon validates the 1..=65535 range.
        port: u32,
    },
    /// Restore pool-driven automatic port allocation for one mapping.
    TcpMappingSetAuto {
        /// User-supplied source node reference, resolved by the local daemon.
        source_node_ref: String,
        /// Remote entry id.
        entry_id: String,
    },
}

impl AdminRequestBody {
    /// Lowest negotiated minor that can execute this request.
    pub fn minimum_minor(&self) -> u16 {
        match self {
            Self::ServiceCatalog { .. } | Self::InviteRestricted { .. } => 1,
            _ => 0,
        }
    }
}

/// Scope of a service catalog query. Group details local to this daemon use service_show.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "scope", rename_all = "snake_case")]
pub enum CatalogQuery {
    All,
    Local,
    Node {
        peer: String,
    },
    Target {
        peer: String,
        target: String,
        group_only: bool,
    },
    Entry {
        peer: String,
        entry_id: String,
    },
}

/// Gateway and endpoints visible to this user. No HTTP upstream or credential fields.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServiceCatalog {
    pub snapshot_version: u64,
    pub gateway: String,
    pub local: Vec<CatalogGroup>,
    pub remote: Vec<CatalogNode>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CatalogNode {
    pub node: NodeSummaryView,
    /// Unambiguous raw reference, or absent if only the full ID resolves.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reference: Option<String>,
    pub cached: bool,
    pub groups: Vec<CatalogGroup>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CatalogGroup {
    pub group_id: String,
    pub name: String,
    pub enabled: bool,
    pub entries: Vec<CatalogEntry>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CatalogEntry {
    pub entry_id: String,
    pub name: String,
    pub status: crate::message::ServiceStatus,
    pub access: CatalogAccess,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum CatalogAccess {
    HttpPath {
        endpoint: String,
    },
    Direct {
        address: String,
    },
    TcpPort {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        mapping: Option<TcpMappingView>,
        ready: bool,
    },
}

/// Service entry endpoint type exposed by the management protocol.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ServiceEndpointType {
    /// HTTP gateway path registration.
    HttpPath,
    /// TCP upstream registration.
    TcpPort,
}

impl ServiceEndpointType {
    /// Returns the canonical lowercase name.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::HttpPath => "http_path",
            Self::TcpPort => "tcp_port",
        }
    }
}

impl fmt::Display for ServiceEndpointType {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

/// Visibility exposed by service management views.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ServiceVisibility {
    /// Only reachable on the local node.
    Local,
    /// Shared with authorized peers.
    Shared,
}

impl ServiceVisibility {
    /// Returns the canonical lowercase name.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Local => "local",
            Self::Shared => "shared",
        }
    }
}

impl fmt::Display for ServiceVisibility {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

/// Optional health-check declaration exposed by service views.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ServiceHealthCheck {
    /// HTTP probe path.
    Http {
        /// Probe path starting with `/`.
        path: String,
    },
    /// TCP connect probe.
    Tcp {
        /// Probe port.
        port: u16,
        /// Optional payload sent after connecting.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        payload: Option<String>,
    },
}

/// One service entry in a management view.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServiceEntryView {
    /// Unique entry identifier across the node snapshot.
    pub entry_id: String,
    /// Display name.
    pub name: String,
    /// Endpoint kind.
    pub endpoint_type: ServiceEndpointType,
    /// Registered HTTP path; absent for TCP entries.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub endpoint: Option<String>,
    /// Validated upstream declaration for local administration.
    pub upstream: String,
    /// Effective visibility after applying the group default.
    pub visibility: ServiceVisibility,
    /// Whether HTTP calls require a token.
    pub auth: bool,
    /// Effective health-check declaration.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub health_check: Option<ServiceHealthCheck>,
}

/// One service group in a management view.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServiceGroupView {
    /// Group identifier.
    pub group_id: String,
    /// Display name.
    pub name: String,
    /// Default visibility.
    pub visibility: ServiceVisibility,
    /// Whether the group is enabled.
    pub enabled: bool,
    /// Optional group-level health-check default.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub health_check: Option<ServiceHealthCheck>,
    /// Entries in deterministic entry-id order.
    pub entries: Vec<ServiceEntryView>,
}

/// Observable notification delivery status after a snapshot commit.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NotificationStatus {
    /// Notification was placed in the bounded queue; this is a hint, not proof
    /// that any module has consumed it.
    Enqueued,
    /// Bounded queue was full; the hint was dropped and the committed snapshot
    /// remains published for consumers to read.
    QueueFull,
    /// Consumer receiver was closed; the committed snapshot remains published.
    ReceiverClosed,
}

impl NotificationStatus {
    /// Returns the canonical lowercase name.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Enqueued => "enqueued",
            Self::QueueFull => "queue_full",
            Self::ReceiverClosed => "receiver_closed",
        }
    }
}

impl fmt::Display for NotificationStatus {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

/// Result of a successful service mutation or reload.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServiceChange {
    /// Snapshot version after the committed change.
    pub snapshot_version: u64,
    /// Notification outcome after publication.
    pub notification: NotificationStatus,
}

/// Result of a service list query.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServiceListResult {
    /// Current snapshot version.
    pub snapshot_version: u64,
    /// Sorted service groups.
    pub groups: Vec<ServiceGroupView>,
}

/// Result of a service show query.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServiceShowResult {
    /// Current snapshot version.
    pub snapshot_version: u64,
    /// Requested service group.
    pub group: ServiceGroupView,
}

/// One directed grant in a node operation view.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NodeGrantView {
    /// Calling node id.
    pub caller: String,
    /// Service-owning node id.
    pub owner: String,
    /// 256-bit grant id (64 lowercase hex characters).
    pub grant_id: String,
    /// Current grant state (`pending`, `committed`, `revoked`, `expired`, `superseded`).
    pub state: String,
}

/// Result of a successful `link` operation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NodeOperationView {
    /// Durable operation id.
    pub operation_id: String,
    /// Invite mode (`outbound` or `mutual`).
    pub mode: String,
    /// Overall operation state.
    pub state: String,
    /// Per-edge grants and states in deterministic order.
    pub grants: Vec<NodeGrantView>,
}

/// Result of a successful `invite` request.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NodeInviteResult {
    /// Signed bearer token (must be handled as a secret).
    pub token: String,
    /// Invite mode.
    pub mode: String,
    /// Unix expiry timestamp in seconds.
    pub expires_at: u64,
    /// Issuer node id.
    pub issuer: String,
}

/// One revoked directed relation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NodeRelationView {
    /// Peer node id.
    pub peer: String,
    /// Direction relative to the local node.
    pub direction: String,
    /// Relation state after the request.
    pub state: String,
    /// Local persistent epoch.
    pub epoch: u64,
    /// Grant id bound to this edge.
    pub grant_id: String,
    /// Operation that created this relation.
    pub operation_id: String,
}

/// Connection state of one node reported by the read-only node diagnostics.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NodeConnectionState {
    /// An active Ready session exists for this node.
    Online,
    /// A dial attempt or handshake is in flight.
    Connecting,
    /// No Ready session exists; `offline_reason` carries the category.
    Offline,
    /// No connection worker has published a state for this node yet.
    Unavailable,
}

impl NodeConnectionState {
    /// Returns the canonical lowercase name.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Online => "online",
            Self::Connecting => "connecting",
            Self::Offline => "offline",
            Self::Unavailable => "unavailable",
        }
    }
}

impl fmt::Display for NodeConnectionState {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

/// Categorized reason a node is offline.
///
/// The set is closed and carries no raw transport errors, addresses, pins,
/// keys or tokens, so a diagnostic response cannot leak sensitive material.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NodeOfflineReason {
    /// The connection worker or manager stopped.
    Stopped,
    /// Passive mode does not dial this node.
    PassiveOnly,
    /// No active relation exists for the node.
    NoActiveGrant,
    /// No dial address is configured or recorded.
    MissingAddress,
    /// No bound public key or fingerprint is available for dialing.
    MissingCredential,
    /// Transport failure while dialing.
    DialFailed,
    /// Handshake failure after connecting.
    HandshakeFailed,
    /// Peer credential was rejected or did not match the pin.
    CredentialRejected,
    /// Permanent protocol incompatibility.
    ProtocolIncompatible,
    /// No valid heartbeat within the node TTL.
    HeartbeatExpired,
    /// The peer closed the Ready session.
    SessionClosed,
}

impl NodeOfflineReason {
    /// Returns the canonical lowercase name.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Stopped => "stopped",
            Self::PassiveOnly => "passive_only",
            Self::NoActiveGrant => "no_active_grant",
            Self::MissingAddress => "missing_address",
            Self::MissingCredential => "missing_credential",
            Self::DialFailed => "dial_failed",
            Self::HandshakeFailed => "handshake_failed",
            Self::CredentialRejected => "credential_rejected",
            Self::ProtocolIncompatible => "protocol_incompatible",
            Self::HeartbeatExpired => "heartbeat_expired",
            Self::SessionClosed => "session_closed",
        }
    }
}

impl fmt::Display for NodeOfflineReason {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

/// Safe summary of one node with at least one active relation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NodeSummaryView {
    /// Peer node id (64 lowercase hex characters).
    pub node_id: String,
    /// Safe display name used by the local reference resolver.
    pub name: String,
    /// Private alias on this machine, if assigned.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub alias: Option<String>,
    /// Current connection state.
    pub state: NodeConnectionState,
    /// Categorized offline reason; present only when `state` is `offline`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub offline_reason: Option<NodeOfflineReason>,
}

/// Safe detail of one node with at least one active relation.
///
/// The field set is limited to the node id, display name, optional local alias,
/// connection state and a categorized offline reason; relation directions and
/// all addressing, pin, key, token or raw error material are excluded.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NodeDetailView {
    /// Peer node id (64 lowercase hex characters).
    pub node_id: String,
    /// Safe display name used by the local reference resolver.
    pub name: String,
    /// Private alias on this machine, if assigned.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub alias: Option<String>,
    /// Current connection state.
    pub state: NodeConnectionState,
    /// Categorized offline reason; present only when `state` is `offline`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub offline_reason: Option<NodeOfflineReason>,
}

/// Where the effective dial addresses of one peer come from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NodeAddressSource {
    /// A committed local dial address override applies; it replaces recorded
    /// enrollment and legacy configured addresses for dialing only.
    Override,
    /// No override exists; enrollment-derived and legacy configured addresses
    /// are used unchanged.
    Default,
}

impl NodeAddressSource {
    /// Returns the canonical lowercase name.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Override => "override",
            Self::Default => "default",
        }
    }
}

impl fmt::Display for NodeAddressSource {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

/// Effective dial address list of one enrolled peer.
///
/// The view carries only the peer node id, the address source and the ordered
/// numeric `IP:port` dial addresses. Keys, pins, tokens, relation directions
/// and raw storage errors are never included.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NodeAddressView {
    /// Peer node id (64 lowercase hex characters).
    pub node_id: String,
    /// Whether a local override or the default recorded addresses apply.
    pub source: NodeAddressSource,
    /// Effective dial addresses in preference order.
    pub addresses: Vec<String>,
}

/// Port allocation mode of one TCP mapping.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MappingMode {
    /// The port comes from pool-driven automatic allocation.
    Auto,
    /// The port was fixed by an explicit management command.
    Manual,
}

impl MappingMode {
    /// Returns the canonical lowercase name.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::Manual => "manual",
        }
    }
}

impl fmt::Display for MappingMode {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

/// Lifecycle state of one TCP mapping.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MappingState {
    /// A listener is bound and the mapping is usable.
    Active,
    /// No port is allocated yet; allocation is pending or blocked.
    Unallocated,
    /// The recorded port could not be bound; the port is preserved.
    Conflict,
}

impl MappingState {
    /// Returns the canonical lowercase name.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Active => "active",
            Self::Unallocated => "unallocated",
            Self::Conflict => "conflict",
        }
    }
}

impl fmt::Display for MappingState {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

/// Read-only view of one remote TCP mapping in the management protocol.
///
/// The view carries only the mapping identity, the assigned port, the
/// allocation mode, the lifecycle state and a short diagnostic code; upstream
/// declarations, display names, groups, health and owner-port material are
/// never included.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TcpMappingView {
    /// Source node id (64 lowercase hex characters).
    pub source_node_id: String,
    /// Remote entry id.
    pub entry_id: String,
    /// Assigned loopback port; the key is omitted while no port is allocated.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub assigned_port: Option<u16>,
    /// Port allocation mode.
    pub mode: MappingMode,
    /// Lifecycle state.
    pub state: MappingState,
    /// Short diagnostic code; the key is omitted when no error is recorded.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_error: Option<String>,
}

/// Machine-readable error codes returned by the daemon.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AdminErrorCode {
    /// The request used an incompatible management protocol version.
    IncompatibleVersion,
    /// The request payload was malformed or used an unknown request type.
    UnsupportedRequest,
    /// The daemon failed to serve a valid request.
    Internal,
    /// Service TOML or field validation failed.
    InvalidService,
    /// The target file exists on disk but is absent from the loaded snapshot.
    ServiceExists,
    /// Requested service group does not exist.
    ServiceNotFound,
    /// Service definition conflicts with existing entries or endpoints.
    ServiceConflict,
    /// Durable service file persistence failed; the previous snapshot remains.
    CommitFailed,
    /// The target service file changed on disk since it was loaded; reload first.
    ReloadRequired,
    /// The service change committed locally, but the remote directory
    /// publication failed; remote directory service stays unavailable until a
    /// later publish succeeds.
    PublicationFailed,
    /// A committed service could not be represented by a bounded query response.
    ResponseTooLarge,
    /// A node reference or node management request was invalid.
    InvalidNodeRequest,
    /// Enrollment invite/operation conflict or duplicate binding.
    NodeConflict,
    /// Invitation or uncommitted operation expired.
    NodeExpired,
    /// Invite token format/signature was invalid.
    NodeTokenInvalid,
    /// Caller identity does not own the operation or key pin mismatch.
    NodeIdentityMismatch,
    /// The reference, bound operation or relation was not found.
    NodeNotFound,
    /// The reference matches multiple distinct node IDs.
    AmbiguousNodeReference,
    /// The local alias is already bound to a different node.
    AliasConflict,
    /// There is no local alias to clear.
    AliasNotFound,
    /// Dialing or exchanging with the issuer failed.
    NodeNetwork,
    /// A TCP mapping request had invalid parameters or shape.
    InvalidTcpRequest,
    /// The requested TCP mapping target does not exist.
    TcpTargetNotFound,
    /// The requested target is not a remote `tcp_port` mapping.
    TcpTargetNotTcpPort,
    /// The requested port is already assigned to another mapping.
    TcpPortConflict,
    /// The requested port cannot be bound on the loopback addresses.
    TcpPortUnavailable,
    /// The configured TCP pool has no free port for automatic allocation.
    TcpPoolExhausted,
}

impl fmt::Display for AdminErrorCode {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let text = match self {
            Self::IncompatibleVersion => "incompatible_version",
            Self::UnsupportedRequest => "unsupported_request",
            Self::Internal => "internal",
            Self::InvalidService => "invalid_service",
            Self::ServiceExists => "service_exists",
            Self::ServiceNotFound => "service_not_found",
            Self::ServiceConflict => "service_conflict",
            Self::CommitFailed => "commit_failed",
            Self::ReloadRequired => "reload_required",
            Self::PublicationFailed => "publication_failed",
            Self::ResponseTooLarge => "response_too_large",
            Self::InvalidNodeRequest => "invalid_node_request",
            Self::NodeConflict => "node_conflict",
            Self::NodeExpired => "node_expired",
            Self::NodeTokenInvalid => "node_token_invalid",
            Self::NodeIdentityMismatch => "node_identity_mismatch",
            Self::NodeNotFound => "node_not_found",
            Self::AmbiguousNodeReference => "ambiguous_node_reference",
            Self::AliasConflict => "alias_conflict",
            Self::AliasNotFound => "alias_not_found",
            Self::NodeNetwork => "node_network",
            Self::InvalidTcpRequest => "invalid_tcp_request",
            Self::TcpTargetNotFound => "tcp_target_not_found",
            Self::TcpTargetNotTcpPort => "tcp_target_not_tcp_port",
            Self::TcpPortConflict => "tcp_port_conflict",
            Self::TcpPortUnavailable => "tcp_port_unavailable",
            Self::TcpPoolExhausted => "tcp_pool_exhausted",
        };
        formatter.write_str(text)
    }
}

/// Management response body, tagged by its `type` field on the wire.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum AdminResponseBody {
    /// Response to a liveness request.
    Pong,
    /// Response to a status request.
    Status {
        /// Daemon status snapshot.
        status: DaemonStatus,
    },
    /// Response to a successful service mutation or reload.
    ServiceChanged {
        /// Snapshot version after the committed change.
        snapshot_version: u64,
        /// Notification delivery outcome.
        notification: NotificationStatus,
    },
    /// Response to a service list request.
    ServiceList {
        /// Current snapshot version.
        snapshot_version: u64,
        /// Sorted service groups.
        groups: Vec<ServiceGroupView>,
    },
    /// Response to a service catalog request.
    ServiceCatalog { catalog: ServiceCatalog },
    /// Response to a service show request.
    ServiceShow {
        /// Current snapshot version.
        snapshot_version: u64,
        /// Requested service group.
        group: ServiceGroupView,
    },
    /// Response to a successful invite request.
    Invite {
        /// Invitation token metadata.
        invite: NodeInviteResult,
    },
    /// Response to a successful restricted invite request.
    InviteRestricted {
        /// Invitation token metadata.
        invite: NodeInviteResult,
        /// Canonical source networks signed into the token.
        allowed_source_cidrs: Vec<String>,
    },
    /// Response to a successful link request.
    Linked {
        /// Committed operation view.
        operation: NodeOperationView,
    },
    /// Response to a successful unlink request.
    Unlinked {
        /// Revoked relation edges.
        revoked: Vec<NodeRelationView>,
    },
    /// Response to a node list request.
    NodeList {
        /// Nodes with at least one active relation, sorted by node id.
        nodes: Vec<NodeSummaryView>,
    },
    /// Response to a node show request.
    NodeShow {
        /// Requested node detail.
        node: NodeDetailView,
    },
    /// Current alias after a lookup or assignment, or the alias just removed.
    NodeAlias {
        /// Canonical node ID, including for nodes without an active relation.
        node_id: String,
        /// Absent only when a lookup found no assignment.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        alias: Option<String>,
    },
    /// Response to a node address list request.
    NodeAddressList {
        /// Effective dial addresses of the requested peer.
        node: NodeAddressView,
    },
    /// Response to a successful node address set request.
    NodeAddressSet {
        /// Committed effective dial addresses of the requested peer.
        node: NodeAddressView,
    },
    /// Response to a successful node address clear request.
    NodeAddressClear {
        /// Effective dial addresses after removing the override.
        node: NodeAddressView,
    },
    /// Response to a TCP mapping list request.
    TcpMappingList {
        /// Mappings sorted by (source_node_id, entry_id).
        mappings: Vec<TcpMappingView>,
    },
    /// Response to a TCP mapping show request.
    TcpMappingShow {
        /// Requested mapping view.
        mapping: TcpMappingView,
    },
    /// Response to a successful manual port assignment.
    TcpMappingSetPort {
        /// Committed mapping view.
        mapping: TcpMappingView,
    },
    /// Response to a successful restore-auto command.
    TcpMappingSetAuto {
        /// Committed mapping view.
        mapping: TcpMappingView,
    },
    /// Error response carrying a stable code and a human-readable message.
    Error {
        /// Stable error code.
        code: AdminErrorCode,
        /// Human-readable explanation; never contains secrets.
        message: String,
    },
}

/// Outer management wire envelope with the exact protocol identifier.
#[derive(Debug, Serialize)]
struct AdminOuterRef<'a, T> {
    envelope: &'a str,
    message: &'a T,
}

/// Outer management wire envelope decoded after raw shape validation.
#[derive(Debug, Deserialize)]
struct AdminOuter<T> {
    #[allow(dead_code)]
    envelope: String,
    message: T,
}

/// Management request inner message carrying the client protocol version.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdminRequest {
    /// Management protocol version used by the client.
    pub protocol: AdminProtocolVersion,
    /// Request body.
    pub body: AdminRequestBody,
}

/// Management response inner message carrying the daemon protocol version.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdminResponse {
    /// Management protocol version used by the daemon (negotiated when majors match).
    pub protocol: AdminProtocolVersion,
    /// Response body.
    pub body: AdminResponseBody,
}

impl AdminResponse {
    /// Builds an error response envelope.
    pub fn error(
        protocol: AdminProtocolVersion,
        code: AdminErrorCode,
        message: impl Into<String>,
    ) -> Self {
        Self {
            protocol,
            body: AdminResponseBody::Error {
                code,
                message: message.into(),
            },
        }
    }
}

/// Failure to decode a management protocol payload.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AdminDecodeError {
    /// The payload is not a valid management protocol inner message.
    InvalidMessage,
    /// The explicit outer management envelope is missing, malformed, or
    /// unsupported. Callers reject the peer before any business dispatch.
    UnsupportedEnvelope,
}

impl fmt::Display for AdminDecodeError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidMessage => write!(formatter, "invalid management protocol message"),
            Self::UnsupportedEnvelope => {
                write!(formatter, "unsupported management protocol envelope")
            }
        }
    }
}

impl std::error::Error for AdminDecodeError {}

/// Failure to encode a management protocol message.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AdminEncodeError {
    /// The message could not be serialized.
    Failed,
}

impl fmt::Display for AdminEncodeError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Failed => write!(formatter, "failed to encode management protocol message"),
        }
    }
}

impl std::error::Error for AdminEncodeError {}

/// Encodes one management request inside the explicit management outer
/// envelope as a named MessagePack payload.
pub fn encode_request(request: &AdminRequest) -> Result<Vec<u8>, AdminEncodeError> {
    encode_wire(request)
}

/// Decodes one management request payload.
pub fn decode_request(payload: &[u8]) -> Result<AdminRequest, AdminDecodeError> {
    decode_wire(payload)
}

/// Encodes one management response inside the explicit management outer
/// envelope as a named MessagePack payload.
pub fn encode_response(response: &AdminResponse) -> Result<Vec<u8>, AdminEncodeError> {
    encode_wire(response)
}

/// Decodes one management response payload.
pub fn decode_response(payload: &[u8]) -> Result<AdminResponse, AdminDecodeError> {
    decode_wire(payload)
}

fn encode_wire<T: Serialize>(message: &T) -> Result<Vec<u8>, AdminEncodeError> {
    let wire = AdminOuterRef {
        envelope: ADMIN_ENVELOPE,
        message,
    };
    rmp_serde::to_vec_named(&wire).map_err(|_| AdminEncodeError::Failed)
}

fn decode_wire<T: DeserializeOwned>(payload: &[u8]) -> Result<T, AdminDecodeError> {
    if payload.is_empty() {
        return Err(AdminDecodeError::InvalidMessage);
    }
    let raw = parse_exact(payload).map_err(|_| AdminDecodeError::InvalidMessage)?;
    let message = validate_outer(&raw)?;
    validate_inner(message)?;
    let wire: AdminOuter<T> =
        rmp_serde::from_slice(payload).map_err(|_| AdminDecodeError::InvalidMessage)?;
    Ok(wire.message)
}

/// Validates the explicit outer management envelope and returns its `message`.
fn validate_outer(raw: &RawValue) -> Result<&RawValue, AdminDecodeError> {
    let RawValue::Map(entries) = raw else {
        return Err(AdminDecodeError::UnsupportedEnvelope);
    };
    let mut envelope_seen = false;
    let mut message = None;
    for (key, value) in entries {
        let RawValue::Str(key) = key else {
            return Err(AdminDecodeError::UnsupportedEnvelope);
        };
        match key.as_str() {
            "envelope" => {
                if envelope_seen {
                    return Err(AdminDecodeError::UnsupportedEnvelope);
                }
                envelope_seen = true;
                if !matches!(value, RawValue::Str(text) if text == ADMIN_ENVELOPE) {
                    return Err(AdminDecodeError::UnsupportedEnvelope);
                }
            }
            "message" => {
                if message.is_some() {
                    return Err(AdminDecodeError::UnsupportedEnvelope);
                }
                if !matches!(value, RawValue::Map(_)) {
                    return Err(AdminDecodeError::UnsupportedEnvelope);
                }
                message = Some(value);
            }
            _ => return Err(AdminDecodeError::UnsupportedEnvelope),
        }
    }
    match (envelope_seen, message) {
        (true, Some(message)) => Ok(message),
        _ => Err(AdminDecodeError::UnsupportedEnvelope),
    }
}

/// Validates the inner `{protocol, body}` map shape while keeping unknown
/// optional fields compatible.
fn validate_inner(message: &RawValue) -> Result<(), AdminDecodeError> {
    let RawValue::Map(entries) = message else {
        return Err(AdminDecodeError::InvalidMessage);
    };
    let mut seen = std::collections::BTreeSet::new();
    for (key, value) in entries {
        let RawValue::Str(key) = key else {
            return Err(AdminDecodeError::InvalidMessage);
        };
        if !seen.insert(key.as_str()) {
            return Err(AdminDecodeError::InvalidMessage);
        }
        match key.as_str() {
            "protocol" | "body" if !matches!(value, RawValue::Map(_)) => {
                return Err(AdminDecodeError::InvalidMessage);
            }
            _ => {}
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use serde::Serialize;

    use super::{
        ADMIN_ENVELOPE, ADMIN_PROTOCOL_VERSION, AdminDecodeError, AdminErrorCode,
        AdminProtocolVersion, AdminRequest, AdminRequestBody, AdminResponse, AdminResponseBody,
        DaemonStatus, MappingMode, MappingState, NodeAddressSource, NodeAddressView,
        NodeConnectionState, NodeDetailView, NodeOfflineReason, NodeSummaryView,
        NotificationStatus, ServiceEndpointType, ServiceEntryView, ServiceGroupView,
        ServiceHealthCheck, ServiceVisibility, TcpMappingView, decode_request, decode_response,
        encode_request, encode_response,
    };

    fn decode_hex(text: &str) -> Vec<u8> {
        text.as_bytes()
            .chunks(2)
            .map(|pair| {
                let pair = std::str::from_utf8(pair).expect("ascii hex");
                u8::from_str_radix(pair, 16).expect("valid hex")
            })
            .collect()
    }

    fn sample_node_summary(
        state: NodeConnectionState,
        offline_reason: Option<NodeOfflineReason>,
    ) -> NodeSummaryView {
        NodeSummaryView {
            node_id: "b".repeat(64),
            name: "node-b".to_owned(),
            alias: Some("Edge.Lan".to_owned()),
            state,
            offline_reason,
        }
    }

    fn raw_map(
        value: &crate::raw::RawValue,
    ) -> std::collections::BTreeMap<String, &crate::raw::RawValue> {
        match value {
            crate::raw::RawValue::Map(entries) => entries
                .iter()
                .map(|(key, value)| match key {
                    crate::raw::RawValue::Str(name) => (name.clone(), value),
                    other => panic!("non-string map key: {other:?}"),
                })
                .collect(),
            other => panic!("expected map, got {other:?}"),
        }
    }

    fn raw_keys(value: &crate::raw::RawValue) -> std::collections::BTreeSet<String> {
        raw_map(value).into_keys().collect()
    }

    fn inner_message(payload: &[u8]) -> crate::raw::RawValue {
        let raw = crate::raw::parse_exact(payload).expect("parse outer");
        let outer = raw_map(&raw);
        assert_eq!(
            raw_keys(&raw),
            ["envelope".to_owned(), "message".to_owned()]
                .into_iter()
                .collect(),
            "outer management envelope must have exactly two keys"
        );
        match outer["envelope"] {
            crate::raw::RawValue::Str(text) => assert_eq!(text, ADMIN_ENVELOPE),
            other => panic!("envelope must be string: {other:?}"),
        }
        outer["message"].clone()
    }

    #[test]
    fn outer_envelope_is_exact_and_flat_payloads_are_rejected() {
        let request = AdminRequest {
            protocol: ADMIN_PROTOCOL_VERSION,
            body: AdminRequestBody::Ping,
        };
        let payload = encode_request(&request).expect("encode request");
        let message = inner_message(&payload);
        assert_eq!(
            raw_keys(&message),
            ["body".to_owned(), "protocol".to_owned()]
                .into_iter()
                .collect()
        );

        let response = AdminResponse {
            protocol: ADMIN_PROTOCOL_VERSION,
            body: AdminResponseBody::Pong,
        };
        let payload = encode_response(&response).expect("encode response");
        let message = inner_message(&payload);
        assert_eq!(
            raw_keys(&message),
            ["body".to_owned(), "protocol".to_owned()]
                .into_iter()
                .collect()
        );

        let flat = rmp_serde::to_vec_named(&request).expect("encode flat request");
        assert_eq!(
            decode_request(&flat),
            Err(AdminDecodeError::UnsupportedEnvelope)
        );
        let flat_response = rmp_serde::to_vec_named(&response).expect("encode flat response");
        assert_eq!(
            decode_response(&flat_response),
            Err(AdminDecodeError::UnsupportedEnvelope)
        );

        for hex in [
            "81a76d65737361676582a870726f746f636f6c82a56d616a6f7201a56d696e6f7200a4626f647981a474797065a470696e67",
            "82a8656e76656c6f7065af6e65786361622e61646d696e2e7632a76d65737361676582a870726f746f636f6c82a56d616a6f7201a56d696e6f7200a4626f647981a474797065a470696e67",
            "83a8656e76656c6f7065af6e65786361622e61646d696e2e7631a76d65737361676582a870726f746f636f6c82a56d616a6f7201a56d696e6f7200a4626f647981a474797065a470696e67a5657874726101",
            "83a8656e76656c6f7065af6e65786361622e61646d696e2e7631a76d65737361676582a870726f746f636f6c82a56d616a6f7201a56d696e6f7200a4626f647981a474797065a470696e67a76d65737361676582a870726f746f636f6c82a56d616a6f7201a56d696e6f7200a4626f647981a474797065a470696e67",
            "92af6e65786361622e61646d696e2e763182a870726f746f636f6c82a56d616a6f7201a56d696e6f7200a4626f647981a474797065a470696e67",
        ] {
            let bytes = decode_hex(hex);
            assert_eq!(
                decode_request(&bytes),
                Err(AdminDecodeError::UnsupportedEnvelope),
                "request hex {hex}"
            );
            assert_eq!(
                decode_response(&bytes),
                Err(AdminDecodeError::UnsupportedEnvelope),
                "response hex {hex}"
            );
        }

        // Positive outer fixture decodes to the ping request.
        let ping = decode_hex(
            "82a8656e76656c6f7065af6e65786361622e61646d696e2e7631a76d65737361676582a870726f746f636f6c82a56d616a6f7201a56d696e6f7200a4626f647981a474797065a470696e67",
        );
        assert_eq!(
            decode_request(&ping),
            Ok(AdminRequest {
                protocol: AdminProtocolVersion::new(1, 0),
                ..request
            })
        );
    }

    #[test]
    fn node_view_wire_field_sets_are_exactly_allowlisted() {
        let list = encode_response(&AdminResponse {
            protocol: ADMIN_PROTOCOL_VERSION,
            body: AdminResponseBody::NodeList {
                nodes: vec![sample_node_summary(
                    NodeConnectionState::Offline,
                    Some(NodeOfflineReason::SessionClosed),
                )],
            },
        })
        .expect("encode node list");
        let message = inner_message(&list);
        let envelope = raw_map(&message);
        let body = raw_map(envelope["body"]);
        assert_eq!(
            raw_keys(envelope["body"]),
            ["nodes".to_owned(), "type".to_owned()]
                .into_iter()
                .collect()
        );
        let crate::raw::RawValue::Array(nodes) = body["nodes"] else {
            panic!("nodes must be an array");
        };
        assert_eq!(nodes.len(), 1);
        assert_eq!(
            raw_keys(&nodes[0]),
            ["alias", "name", "node_id", "offline_reason", "state"]
                .into_iter()
                .map(str::to_owned)
                .collect()
        );

        let show = encode_response(&AdminResponse {
            protocol: ADMIN_PROTOCOL_VERSION,
            body: AdminResponseBody::NodeShow {
                node: NodeDetailView {
                    node_id: "b".repeat(64),
                    name: "node-b".to_owned(),
                    alias: Some("Edge.Lan".to_owned()),
                    state: NodeConnectionState::Offline,
                    offline_reason: Some(NodeOfflineReason::SessionClosed),
                },
            },
        })
        .expect("encode node show");
        let message = inner_message(&show);
        let envelope = raw_map(&message);
        let body = raw_map(envelope["body"]);
        assert_eq!(
            raw_keys(envelope["body"]),
            ["node".to_owned(), "type".to_owned()].into_iter().collect(),
            "node_show body may only carry type and node"
        );
        let detail = raw_map(body["node"]);
        assert_eq!(
            detail
                .keys()
                .cloned()
                .collect::<std::collections::BTreeSet<_>>(),
            ["alias", "name", "node_id", "offline_reason", "state"]
                .into_iter()
                .map(str::to_owned)
                .collect()
        );
        for forbidden in [
            "directions",
            "direction",
            "address",
            "addresses",
            "pin",
            "key",
            "token",
        ] {
            assert!(
                !detail.contains_key(forbidden),
                "node detail must not carry field {forbidden}"
            );
        }

        // Absent optional fields are omitted from the wire map entirely.
        let minimal = encode_response(&AdminResponse {
            protocol: ADMIN_PROTOCOL_VERSION,
            body: AdminResponseBody::NodeShow {
                node: NodeDetailView {
                    node_id: "b".repeat(64),
                    name: "node-bbbbbbbb".to_owned(),
                    alias: None,
                    state: NodeConnectionState::Online,
                    offline_reason: None,
                },
            },
        })
        .expect("encode minimal node show");
        let message = inner_message(&minimal);
        let envelope = raw_map(&message);
        let body = raw_map(envelope["body"]);
        let detail = raw_map(body["node"]);
        assert_eq!(
            detail
                .keys()
                .cloned()
                .collect::<std::collections::BTreeSet<_>>(),
            ["name", "node_id", "state"]
                .into_iter()
                .map(str::to_owned)
                .collect()
        );
    }

    fn sample_status() -> DaemonStatus {
        DaemonStatus {
            software_version: "0.1.0".to_owned(),
            node_id: "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef".to_owned(),
            schema_version: 1,
        }
    }

    #[test]
    fn version_negotiation_matrix() {
        let v10 = AdminProtocolVersion::new(1, 0);
        let v11 = AdminProtocolVersion::new(1, 1);
        let v20 = AdminProtocolVersion::new(2, 0);
        assert_eq!(v10.negotiate(v10), Ok(v10));
        assert_eq!(v10.negotiate(v11), Ok(v10));
        assert_eq!(v11.negotiate(v10), Ok(v10));
        assert_eq!(ADMIN_PROTOCOL_VERSION, v11);
        assert_eq!(ADMIN_PROTOCOL_VERSION.negotiate(v11), Ok(v11));
        assert_eq!(ADMIN_PROTOCOL_VERSION.negotiate(v10), Ok(v10));
        assert!(matches!(
            v10.negotiate(v20),
            Err(super::AdminVersionError::IncompatibleMajor { local, peer })
                if local == v10 && peer == v20
        ));
        assert!(matches!(
            v20.negotiate(v10),
            Err(super::AdminVersionError::IncompatibleMajor { .. })
        ));
    }

    fn sample_tcp_mapping(assigned_port: Option<u16>, last_error: Option<&str>) -> TcpMappingView {
        TcpMappingView {
            source_node_id: "b".repeat(64),
            entry_id: "webui".to_owned(),
            assigned_port,
            mode: MappingMode::Manual,
            state: MappingState::Active,
            last_error: last_error.map(str::to_owned),
        }
    }

    #[test]
    fn tcp_mapping_view_wire_field_set_is_exact() {
        let full = encode_response(&AdminResponse {
            protocol: ADMIN_PROTOCOL_VERSION,
            body: AdminResponseBody::TcpMappingShow {
                mapping: sample_tcp_mapping(Some(50001), Some("bind_failed")),
            },
        })
        .expect("encode full tcp mapping show");
        let message = inner_message(&full);
        let envelope = raw_map(&message);
        assert_eq!(
            raw_keys(envelope["body"]),
            ["mapping".to_owned(), "type".to_owned()]
                .into_iter()
                .collect()
        );
        let body = raw_map(envelope["body"]);
        assert_eq!(
            raw_keys(body["mapping"]),
            [
                "assigned_port".to_owned(),
                "entry_id".to_owned(),
                "last_error".to_owned(),
                "mode".to_owned(),
                "source_node_id".to_owned(),
                "state".to_owned()
            ]
            .into_iter()
            .collect()
        );

        // Absent optional fields are omitted from the wire map entirely.
        let minimal = encode_response(&AdminResponse {
            protocol: ADMIN_PROTOCOL_VERSION,
            body: AdminResponseBody::TcpMappingList {
                mappings: vec![sample_tcp_mapping(None, None)],
            },
        })
        .expect("encode minimal tcp mapping list");
        let message = inner_message(&minimal);
        let envelope = raw_map(&message);
        let body = raw_map(envelope["body"]);
        assert_eq!(
            raw_keys(envelope["body"]),
            ["mappings".to_owned(), "type".to_owned()]
                .into_iter()
                .collect()
        );
        let crate::raw::RawValue::Array(mappings) = body["mappings"] else {
            panic!("mappings must be an array");
        };
        assert_eq!(mappings.len(), 1);
        assert_eq!(
            raw_keys(&mappings[0]),
            [
                "entry_id".to_owned(),
                "mode".to_owned(),
                "source_node_id".to_owned(),
                "state".to_owned()
            ]
            .into_iter()
            .collect()
        );
    }

    #[test]
    fn zero_major_is_rejected() {
        let invalid = AdminProtocolVersion::new(0, 0);
        assert!(matches!(
            invalid.validate(),
            Err(super::AdminVersionError::InvalidMajor { version }) if version == invalid
        ));
        assert!(matches!(
            invalid.negotiate(ADMIN_PROTOCOL_VERSION),
            Err(super::AdminVersionError::InvalidMajor { .. })
        ));
    }

    #[test]
    fn requests_roundtrip() {
        let sample_group = ServiceGroupView {
            group_id: "web".to_owned(),
            name: "Web".to_owned(),
            visibility: ServiceVisibility::Local,
            enabled: true,
            health_check: Some(ServiceHealthCheck::Http {
                path: "/health".to_owned(),
            }),
            entries: vec![ServiceEntryView {
                entry_id: "api".to_owned(),
                name: "API".to_owned(),
                endpoint_type: ServiceEndpointType::HttpPath,
                endpoint: Some("/api/".to_owned()),
                upstream: "http://127.0.0.1:8080/".to_owned(),
                visibility: ServiceVisibility::Shared,
                auth: true,
                health_check: Some(ServiceHealthCheck::Tcp {
                    port: 8080,
                    payload: Some("ping".to_owned()),
                }),
            }],
        };
        for body in [
            AdminRequestBody::Ping,
            AdminRequestBody::Status,
            AdminRequestBody::ServiceAdd {
                group_id: "web".to_owned(),
                toml: "name = \"Web\"\n".to_owned(),
            },
            AdminRequestBody::ServiceUpdate {
                group_id: "web".to_owned(),
                toml: "name = \"Web\"\n".to_owned(),
            },
            AdminRequestBody::ServiceRemove {
                group_id: "web".to_owned(),
            },
            AdminRequestBody::ServiceEnable {
                group_id: "web".to_owned(),
            },
            AdminRequestBody::ServiceDisable {
                group_id: "web".to_owned(),
            },
            AdminRequestBody::ServiceList,
            AdminRequestBody::ServiceShow {
                group_id: "web".to_owned(),
            },
            AdminRequestBody::Reload,
            AdminRequestBody::Invite {
                mode: "mutual".to_owned(),
                ttl_secs: 60,
            },
            AdminRequestBody::Link {
                address: "127.0.0.1:5022".to_owned(),
                token: "v1:token".to_owned(),
                pin: "SHA256:pin".to_owned(),
            },
            AdminRequestBody::Unlink {
                peer: "b".repeat(64),
                direction: Some("outbound".to_owned()),
            },
            AdminRequestBody::NodeList,
            AdminRequestBody::NodeShow {
                peer: "b".repeat(64),
            },
            AdminRequestBody::NodeAliasShow {
                peer: "ffff".to_owned(),
            },
            AdminRequestBody::NodeAliasSet {
                peer: "node-bbbbbbbb".to_owned(),
                alias: "Edge.Lan".to_owned(),
            },
            AdminRequestBody::NodeAliasClear {
                peer: "edge.lan".to_owned(),
            },
            AdminRequestBody::NodeAddressList {
                peer: "b".repeat(64),
            },
            AdminRequestBody::NodeAddressSet {
                peer: "b".repeat(64),
                addresses: vec!["127.0.0.1:5022".to_owned(), "[::1]:5023".to_owned()],
            },
            AdminRequestBody::NodeAddressClear {
                peer: "b".repeat(64),
            },
            AdminRequestBody::TcpMappingList,
            AdminRequestBody::TcpMappingShow {
                source_node_ref: "b".repeat(64),
                entry_id: "webui".to_owned(),
            },
            AdminRequestBody::TcpMappingSetPort {
                source_node_ref: "b".repeat(64),
                entry_id: "webui".to_owned(),
                port: 50001,
            },
            AdminRequestBody::TcpMappingSetAuto {
                source_node_ref: "b".repeat(64),
                entry_id: "webui".to_owned(),
            },
        ] {
            let request = AdminRequest {
                protocol: ADMIN_PROTOCOL_VERSION,
                body,
            };
            let payload = encode_request(&request).expect("encode request");
            let message = inner_message(&payload);
            let protocol = raw_map(&message);
            assert_eq!(
                raw_keys(protocol["protocol"]),
                ["major".to_owned(), "minor".to_owned()]
                    .into_iter()
                    .collect()
            );
            assert_eq!(decode_request(&payload), Ok(request));
        }
        assert_eq!(sample_group.entries.len(), 1);
    }

    #[test]
    fn responses_roundtrip() {
        let responses = [
            AdminResponse {
                protocol: ADMIN_PROTOCOL_VERSION,
                body: AdminResponseBody::Pong,
            },
            AdminResponse {
                protocol: ADMIN_PROTOCOL_VERSION,
                body: AdminResponseBody::Status {
                    status: sample_status(),
                },
            },
            AdminResponse::error(
                ADMIN_PROTOCOL_VERSION,
                AdminErrorCode::IncompatibleVersion,
                "incompatible management protocol version: daemon 1.0, client 2.0",
            ),
            AdminResponse::error(
                ADMIN_PROTOCOL_VERSION,
                AdminErrorCode::UnsupportedRequest,
                "malformed management request",
            ),
            AdminResponse::error(
                ADMIN_PROTOCOL_VERSION,
                AdminErrorCode::Internal,
                "status unavailable",
            ),
            AdminResponse {
                protocol: ADMIN_PROTOCOL_VERSION,
                body: AdminResponseBody::ServiceChanged {
                    snapshot_version: 2,
                    notification: NotificationStatus::Enqueued,
                },
            },
            AdminResponse {
                protocol: ADMIN_PROTOCOL_VERSION,
                body: AdminResponseBody::ServiceList {
                    snapshot_version: 2,
                    groups: vec![ServiceGroupView {
                        group_id: "web".to_owned(),
                        name: "Web".to_owned(),
                        visibility: ServiceVisibility::Local,
                        enabled: true,
                        health_check: None,
                        entries: vec![],
                    }],
                },
            },
            AdminResponse {
                protocol: ADMIN_PROTOCOL_VERSION,
                body: AdminResponseBody::ServiceShow {
                    snapshot_version: 2,
                    group: ServiceGroupView {
                        group_id: "web".to_owned(),
                        name: "Web".to_owned(),
                        visibility: ServiceVisibility::Local,
                        enabled: false,
                        health_check: None,
                        entries: vec![],
                    },
                },
            },
            AdminResponse {
                protocol: ADMIN_PROTOCOL_VERSION,
                body: AdminResponseBody::NodeList {
                    nodes: vec![sample_node_summary(NodeConnectionState::Online, None)],
                },
            },
            AdminResponse {
                protocol: ADMIN_PROTOCOL_VERSION,
                body: AdminResponseBody::NodeList { nodes: vec![] },
            },
            AdminResponse {
                protocol: ADMIN_PROTOCOL_VERSION,
                body: AdminResponseBody::NodeShow {
                    node: NodeDetailView {
                        node_id: "b".repeat(64),
                        name: "node-bbbbbbbb".to_owned(),
                        alias: None,
                        state: NodeConnectionState::Offline,
                        offline_reason: Some(NodeOfflineReason::SessionClosed),
                    },
                },
            },
            AdminResponse {
                protocol: ADMIN_PROTOCOL_VERSION,
                body: AdminResponseBody::NodeAlias {
                    node_id: "b".repeat(64),
                    alias: None,
                },
            },
            AdminResponse {
                protocol: ADMIN_PROTOCOL_VERSION,
                body: AdminResponseBody::NodeAddressList {
                    node: NodeAddressView {
                        node_id: "b".repeat(64),
                        source: NodeAddressSource::Default,
                        addresses: vec!["127.0.0.1:5022".to_owned()],
                    },
                },
            },
            AdminResponse {
                protocol: ADMIN_PROTOCOL_VERSION,
                body: AdminResponseBody::NodeAddressSet {
                    node: NodeAddressView {
                        node_id: "b".repeat(64),
                        source: NodeAddressSource::Override,
                        addresses: vec!["127.0.0.1:5023".to_owned()],
                    },
                },
            },
            AdminResponse {
                protocol: ADMIN_PROTOCOL_VERSION,
                body: AdminResponseBody::NodeAddressClear {
                    node: NodeAddressView {
                        node_id: "b".repeat(64),
                        source: NodeAddressSource::Default,
                        addresses: vec![],
                    },
                },
            },
            AdminResponse {
                protocol: ADMIN_PROTOCOL_VERSION,
                body: AdminResponseBody::TcpMappingList {
                    mappings: vec![sample_tcp_mapping(Some(50001), None)],
                },
            },
            AdminResponse {
                protocol: ADMIN_PROTOCOL_VERSION,
                body: AdminResponseBody::TcpMappingList { mappings: vec![] },
            },
            AdminResponse {
                protocol: ADMIN_PROTOCOL_VERSION,
                body: AdminResponseBody::TcpMappingShow {
                    mapping: sample_tcp_mapping(None, None),
                },
            },
            AdminResponse {
                protocol: ADMIN_PROTOCOL_VERSION,
                body: AdminResponseBody::TcpMappingSetPort {
                    mapping: sample_tcp_mapping(Some(50002), None),
                },
            },
            AdminResponse {
                protocol: ADMIN_PROTOCOL_VERSION,
                body: AdminResponseBody::TcpMappingSetAuto {
                    mapping: sample_tcp_mapping(Some(50000), None),
                },
            },
            AdminResponse {
                protocol: ADMIN_PROTOCOL_VERSION,
                body: AdminResponseBody::Invite {
                    invite: super::NodeInviteResult {
                        token: "v1:token".to_owned(),
                        mode: "mutual".to_owned(),
                        expires_at: 1,
                        issuer: "a".repeat(64),
                    },
                },
            },
            AdminResponse {
                protocol: ADMIN_PROTOCOL_VERSION,
                body: AdminResponseBody::Linked {
                    operation: super::NodeOperationView {
                        operation_id: "op".to_owned(),
                        mode: "mutual".to_owned(),
                        state: "committed".to_owned(),
                        grants: vec![],
                    },
                },
            },
            AdminResponse {
                protocol: ADMIN_PROTOCOL_VERSION,
                body: AdminResponseBody::Unlinked { revoked: vec![] },
            },
        ];
        for response in responses {
            let payload = encode_response(&response).expect("encode response");
            let message = inner_message(&payload);
            let inner = raw_map(&message);
            assert_eq!(
                raw_keys(&message),
                ["body".to_owned(), "protocol".to_owned()]
                    .into_iter()
                    .collect()
            );
            assert_eq!(raw_keys(inner["body"]).len(), {
                let body = raw_map(inner["body"]);
                body.len()
            });
            assert_eq!(decode_response(&payload), Ok(response));
        }
    }

    #[test]
    fn all_error_codes_roundtrip_with_outer_envelope() {
        let codes = [
            ("incompatible_version", AdminErrorCode::IncompatibleVersion),
            ("unsupported_request", AdminErrorCode::UnsupportedRequest),
            ("internal", AdminErrorCode::Internal),
            ("invalid_service", AdminErrorCode::InvalidService),
            ("service_exists", AdminErrorCode::ServiceExists),
            ("service_not_found", AdminErrorCode::ServiceNotFound),
            ("service_conflict", AdminErrorCode::ServiceConflict),
            ("commit_failed", AdminErrorCode::CommitFailed),
            ("reload_required", AdminErrorCode::ReloadRequired),
            ("publication_failed", AdminErrorCode::PublicationFailed),
            ("response_too_large", AdminErrorCode::ResponseTooLarge),
            ("invalid_node_request", AdminErrorCode::InvalidNodeRequest),
            ("node_conflict", AdminErrorCode::NodeConflict),
            ("node_expired", AdminErrorCode::NodeExpired),
            ("node_token_invalid", AdminErrorCode::NodeTokenInvalid),
            (
                "node_identity_mismatch",
                AdminErrorCode::NodeIdentityMismatch,
            ),
            ("node_not_found", AdminErrorCode::NodeNotFound),
            (
                "ambiguous_node_reference",
                AdminErrorCode::AmbiguousNodeReference,
            ),
            ("alias_conflict", AdminErrorCode::AliasConflict),
            ("alias_not_found", AdminErrorCode::AliasNotFound),
            ("node_network", AdminErrorCode::NodeNetwork),
            ("invalid_tcp_request", AdminErrorCode::InvalidTcpRequest),
            ("tcp_target_not_found", AdminErrorCode::TcpTargetNotFound),
            (
                "tcp_target_not_tcp_port",
                AdminErrorCode::TcpTargetNotTcpPort,
            ),
            ("tcp_port_conflict", AdminErrorCode::TcpPortConflict),
            ("tcp_port_unavailable", AdminErrorCode::TcpPortUnavailable),
            ("tcp_pool_exhausted", AdminErrorCode::TcpPoolExhausted),
        ];
        assert_eq!(codes.len(), 27);
        for (wire, code) in codes {
            assert_eq!(code.to_string(), wire);
            let response = AdminResponse::error(ADMIN_PROTOCOL_VERSION, code, "fixed message");
            let payload = encode_response(&response).expect("encode error response");
            assert_eq!(decode_response(&payload), Ok(response));
        }
    }

    #[test]
    fn unknown_fields_in_known_inner_messages_are_ignored() {
        #[derive(Serialize)]
        struct FutureRequest {
            protocol: AdminProtocolVersion,
            body: AdminRequestBody,
            future_field: u32,
        }
        #[derive(Serialize)]
        struct Outer<T> {
            envelope: &'static str,
            message: T,
        }

        let payload = rmp_serde::to_vec_named(&Outer {
            envelope: ADMIN_ENVELOPE,
            message: FutureRequest {
                protocol: ADMIN_PROTOCOL_VERSION,
                body: AdminRequestBody::Status,
                future_field: 7,
            },
        })
        .expect("encode future request");
        assert_eq!(
            decode_request(&payload),
            Ok(AdminRequest {
                protocol: ADMIN_PROTOCOL_VERSION,
                body: AdminRequestBody::Status,
            })
        );
    }

    #[test]
    fn unknown_request_type_is_rejected() {
        #[derive(Serialize)]
        #[serde(tag = "type", rename_all = "snake_case")]
        enum FutureRequestBody {
            FutureCommand,
        }

        #[derive(Serialize)]
        struct FutureRequest {
            protocol: AdminProtocolVersion,
            body: FutureRequestBody,
        }
        #[derive(Serialize)]
        struct Outer<T> {
            envelope: &'static str,
            message: T,
        }

        let payload = rmp_serde::to_vec_named(&Outer {
            envelope: ADMIN_ENVELOPE,
            message: FutureRequest {
                protocol: ADMIN_PROTOCOL_VERSION,
                body: FutureRequestBody::FutureCommand,
            },
        })
        .expect("encode unknown request");
        assert_eq!(
            decode_request(&payload),
            Err(AdminDecodeError::InvalidMessage)
        );
    }

    #[test]
    fn malformed_payloads_are_rejected() {
        for payload in [b"".as_slice(), b"nope".as_slice(), &[0xc1, 0xff]] {
            assert_eq!(
                decode_request(payload),
                Err(AdminDecodeError::InvalidMessage)
            );
            assert_eq!(
                decode_response(payload),
                Err(AdminDecodeError::InvalidMessage)
            );
        }
    }
}
