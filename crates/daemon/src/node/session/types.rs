//! Session handshake configuration, public events/errors and close reasons.

use std::fmt;
use std::time::Duration;

use nexcab_protocol::node_frame::NodeFrameError;
use nexcab_protocol::node_message::{
    DirectoryUpdate, HealthReport, MessageError, RelationRevoke, ServiceInvoke, TcpOpen,
};
use nexcab_protocol::version::{
    CapabilityError, CapabilityMap, NegotiatedCapabilities, ProtocolVersion, VersionError,
};
use nexcab_transport::{AuthenticatedPeer, TransportError, TransportStream};

/// Total deadline covering `hello` and `session.ready` exchange.
pub const SESSION_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);

/// Bound on reading the initial `service.invoke` frame of a new business stream.
pub const BUSINESS_CLASSIFY_TIMEOUT: Duration = Duration::from_secs(10);

/// Minimum protocol minor version required for P2 Ready business sessions.
pub const MINIMUM_P2_PROTOCOL_MINOR: u16 = 1;

/// Configuration for the handshake of one local node session endpoint.
#[derive(Debug, Clone)]
pub struct HandshakeConfig {
    /// Local node public-key fingerprint (64 lowercase hex characters).
    pub node_id: String,
    /// Local advertised addresses included in `hello`.
    pub addresses: Vec<String>,
    /// Local protocol version announced in `hello`.
    pub protocol: ProtocolVersion,
    /// Local capability versions announced in `hello`.
    pub capabilities: CapabilityMap,
    /// Total deadline covering `hello` and `session.ready` exchange.
    pub handshake_timeout: Duration,
    /// Deadline for classifying a peer-opened business stream.
    pub classify_timeout: Duration,
}

impl HandshakeConfig {
    /// Creates a protocol 1.1 configuration for the local node id.
    pub fn new(node_id: impl Into<String>) -> Self {
        Self {
            node_id: node_id.into(),
            addresses: Vec::new(),
            protocol: ProtocolVersion::new(1, MINIMUM_P2_PROTOCOL_MINOR),
            capabilities: CapabilityMap::new(),
            handshake_timeout: SESSION_HANDSHAKE_TIMEOUT,
            classify_timeout: BUSINESS_CLASSIFY_TIMEOUT,
        }
    }

    /// Overrides the advertised local addresses.
    pub fn with_addresses(mut self, addresses: Vec<String>) -> Self {
        self.addresses = addresses;
        self
    }

    /// Overrides the announced local protocol version.
    pub fn with_protocol(mut self, protocol: ProtocolVersion) -> Self {
        self.protocol = protocol;
        self
    }

    /// Overrides the announced local capability versions.
    pub fn with_capabilities(mut self, capabilities: CapabilityMap) -> Self {
        self.capabilities = capabilities;
        self
    }

    /// Overrides the total handshake deadline.
    pub fn with_handshake_timeout(mut self, timeout: Duration) -> Self {
        self.handshake_timeout = timeout;
        self
    }

    /// Overrides the business stream classification deadline.
    pub fn with_classify_timeout(mut self, timeout: Duration) -> Self {
        self.classify_timeout = timeout;
        self
    }
}

/// Negotiated session protocol version and single-version capabilities.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NegotiatedSession {
    /// Negotiated protocol version (at least 1.1 for P2 Ready sessions).
    pub protocol: ProtocolVersion,
    /// Negotiated capability name to selected version.
    pub capabilities: NegotiatedCapabilities,
}

/// Ready session context: authenticated peer, generation and negotiation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReadySession {
    /// Peer identity proven by SSH authentication.
    pub peer: AuthenticatedPeer,
    /// Local session generation, strictly increasing per dispatcher.
    pub generation: u64,
    /// Negotiated protocol version and capabilities.
    pub negotiated: NegotiatedSession,
}

/// Why a dispatched session closed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CloseReason {
    /// The peer closed the control stream or the transport session.
    PeerClosed,
    /// A control stream framing error ended the session.
    ControlFrame(String),
    /// The peer violated the control protocol.
    ProtocolError(String),
    /// The local dispatcher closed the session.
    LocalClosed,
}

/// Events dispatched for one Ready session.
pub enum SessionEvent {
    /// A strictly increasing heartbeat accepted for the current generation.
    Heartbeat {
        /// Session generation the heartbeat belongs to.
        generation: u64,
        /// Authenticated peer node id.
        peer_node_id: String,
        /// Accepted heartbeat sequence number.
        seq: u64,
    },
    /// A peer-opened business stream starting with `service.invoke`.
    BusinessStream {
        /// Session generation the stream belongs to.
        generation: u64,
        /// Authenticated peer node id.
        peer_node_id: String,
        /// Initial invocation metadata frame.
        invoke: ServiceInvoke,
        /// Remaining stream carrying HTTP bytes after the invoke frame.
        stream: Box<TransportStream>,
    },
    /// A peer-opened business stream starting with `directory.sync`.
    DirectorySyncStream {
        /// Session generation the stream belongs to.
        generation: u64,
        /// Authenticated peer node id.
        peer_node_id: String,
        /// Grant id binding the sync request to one directed edge.
        grant_id: String,
        /// Stream awaiting the `directory.update` response.
        stream: Box<TransportStream>,
    },
    /// A peer-opened business stream carrying a pushed `directory.update`.
    DirectoryUpdateStream {
        /// Session generation the stream belongs to.
        generation: u64,
        /// Authenticated peer node id.
        peer_node_id: String,
        /// Full snapshot pushed by the owner node.
        update: DirectoryUpdate,
        /// Stream that carried the update.
        stream: Box<TransportStream>,
    },
    /// A peer-opened business stream starting with protocol 1.2 `tcp.open`.
    ///
    /// Only produced when the session negotiated protocol minor at least 1.2
    /// and the `tcp` capability version exactly 3; other sessions close the
    /// violating stream without any reply frame.
    TcpStream {
        /// Session generation the stream belongs to.
        generation: u64,
        /// Authenticated peer node id.
        peer_node_id: String,
        /// Validated `tcp.open` request frame.
        open: TcpOpen,
        /// Stream awaiting the one-time `tcp.accept` or `tcp.reject` reply.
        stream: Box<TransportStream>,
    },
    /// A peer-opened stream carrying a display-only `health.report`.
    HealthReportStream {
        /// Session generation the stream belongs to.
        generation: u64,
        /// Authenticated peer node id.
        peer_node_id: String,
        /// Health report bound to a directory version and grant.
        report: HealthReport,
        /// Stream that carried the report.
        stream: Box<TransportStream>,
    },
    /// A protocol 1.1 `relation.revoke` notification arrived on the control
    /// stream.
    RelationRevoke {
        /// Session generation the notification belongs to.
        generation: u64,
        /// Authenticated peer node id.
        peer_node_id: String,
        /// Validated revocation notification (sender identity checked).
        revoke: RelationRevoke,
    },
    /// The session ended; no further events are produced.
    Closed {
        /// Session generation that closed.
        generation: u64,
        /// Authenticated peer node id.
        peer_node_id: String,
        /// Bound close reason.
        reason: CloseReason,
    },
}

impl fmt::Debug for SessionEvent {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Heartbeat {
                generation,
                peer_node_id,
                seq,
            } => formatter
                .debug_struct("Heartbeat")
                .field("generation", generation)
                .field("peer_node_id", peer_node_id)
                .field("seq", seq)
                .finish(),
            Self::BusinessStream {
                generation,
                peer_node_id,
                invoke,
                ..
            } => formatter
                .debug_struct("BusinessStream")
                .field("generation", generation)
                .field("peer_node_id", peer_node_id)
                .field("invoke", invoke)
                .finish_non_exhaustive(),
            Self::DirectorySyncStream {
                generation,
                peer_node_id,
                grant_id,
                ..
            } => formatter
                .debug_struct("DirectorySyncStream")
                .field("generation", generation)
                .field("peer_node_id", peer_node_id)
                .field("grant_id", grant_id)
                .finish_non_exhaustive(),
            Self::DirectoryUpdateStream {
                generation,
                peer_node_id,
                update,
                ..
            } => formatter
                .debug_struct("DirectoryUpdateStream")
                .field("generation", generation)
                .field("peer_node_id", peer_node_id)
                .field("version", &update.version)
                .field("grant_id", &update.grant_id)
                .finish_non_exhaustive(),
            Self::TcpStream {
                generation,
                peer_node_id,
                open,
                ..
            } => formatter
                .debug_struct("TcpStream")
                .field("generation", generation)
                .field("peer_node_id", peer_node_id)
                .field("entry_id", &open.entry_id)
                .finish_non_exhaustive(),
            Self::HealthReportStream {
                generation,
                peer_node_id,
                report,
                ..
            } => formatter
                .debug_struct("HealthReportStream")
                .field("generation", generation)
                .field("peer_node_id", peer_node_id)
                .field("directory_version", &report.directory_version)
                .field("report_seq", &report.report_seq)
                .field("grant_id", &report.grant_id)
                .finish_non_exhaustive(),
            Self::RelationRevoke {
                generation,
                peer_node_id,
                revoke,
            } => formatter
                .debug_struct("RelationRevoke")
                .field("generation", generation)
                .field("peer_node_id", peer_node_id)
                .field("grants", &revoke.grants.len())
                .finish_non_exhaustive(),
            Self::Closed {
                generation,
                peer_node_id,
                reason,
            } => formatter
                .debug_struct("Closed")
                .field("generation", generation)
                .field("peer_node_id", peer_node_id)
                .field("reason", reason)
                .finish(),
        }
    }
}

/// Handshake, framing or dispatch failures.
#[derive(Debug)]
pub enum SessionError {
    /// Transport-level failure.
    Transport(TransportError),
    /// Node frame encoding or decoding failure.
    Frame(NodeFrameError),
    /// Node message decoding or validation failure.
    Message(MessageError),
    /// Protocol version negotiation failed (for example different majors).
    Version(VersionError),
    /// Capability negotiation failed.
    Capability(CapabilityError),
    /// `hello.node_id` did not match the SSH-authenticated peer identity.
    IdentityMismatch {
        /// Node id claimed in `hello`.
        claimed: String,
        /// Node id derived from the authenticated SSH public key.
        authenticated: String,
    },
    /// Negotiated protocol is below 1.1; the session is closed without sending
    /// any 1.1 message.
    UnsupportedProtocol {
        /// Negotiated protocol version.
        negotiated: ProtocolVersion,
    },
    /// The peer `session.ready` did not match the negotiated result.
    ReadyMismatch {
        /// Local negotiated protocol version.
        local_protocol: ProtocolVersion,
        /// Peer selected protocol version.
        peer_protocol: ProtocolVersion,
        /// Whether the peer capabilities match the negotiated capabilities.
        capabilities_match: bool,
    },
    /// A handshake or control frame had an unexpected message type.
    UnexpectedMessage {
        /// Expected message type name.
        expected: &'static str,
        /// Actual message type name.
        actual: &'static str,
    },
    /// The control stream ended or was closed before completion.
    StreamClosed,
    /// The handshake did not finish within its deadline.
    HandshakeTimeout,
}

impl fmt::Display for SessionError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Transport(error) => write!(formatter, "session transport error: {error}"),
            Self::Frame(error) => write!(formatter, "session frame error: {error}"),
            Self::Message(error) => write!(formatter, "session message error: {error}"),
            Self::Version(error) => write!(formatter, "session version error: {error}"),
            Self::Capability(error) => write!(formatter, "session capability error: {error}"),
            Self::IdentityMismatch {
                claimed,
                authenticated,
            } => write!(
                formatter,
                "hello node id {claimed} does not match authenticated peer {authenticated}"
            ),
            Self::UnsupportedProtocol { negotiated } => write!(
                formatter,
                "unsupported_protocol: negotiated protocol {negotiated} is below 1.1"
            ),
            Self::ReadyMismatch {
                local_protocol,
                peer_protocol,
                capabilities_match,
            } => write!(
                formatter,
                "session.ready mismatch: local protocol {local_protocol}, peer protocol {peer_protocol}, capabilities_match={capabilities_match}"
            ),
            Self::UnexpectedMessage { expected, actual } => write!(
                formatter,
                "expected {expected} message but received {actual}"
            ),
            Self::StreamClosed => write!(formatter, "session stream closed unexpectedly"),
            Self::HandshakeTimeout => write!(formatter, "session handshake timed out"),
        }
    }
}

impl std::error::Error for SessionError {}

impl From<TransportError> for SessionError {
    fn from(error: TransportError) -> Self {
        Self::Transport(error)
    }
}

impl From<NodeFrameError> for SessionError {
    fn from(error: NodeFrameError) -> Self {
        Self::Frame(error)
    }
}
