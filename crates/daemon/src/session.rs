//! CAB-010 SSH session handshake, protocol negotiation and dispatcher.
//!
//! The active dialer opens exactly one control stream and both sides exchange
//! `hello` followed by `session.ready` (protocol 1.1). The dispatcher verifies
//! the claimed node id against the SSH-authenticated peer, negotiates the
//! protocol minor version and capabilities, enforces the 1.1 gate, assigns a
//! local session generation and dispatches `session.heartbeat` events per
//! generation. Business streams are classified after Ready by the initial
//! `service.invoke` frame; admission and call replies belong to CAB-014.
//!
//! Periodic heartbeat sending, node TTL expiry, offline state and reconnection
//! belong to CAB-011 (PeerManager) and are intentionally not implemented here.

use std::collections::BTreeMap;
use std::fmt;
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use nexcab_protocol::node_frame::encode_frame;
use nexcab_protocol::node_frame::{MAX_NODE_FRAME_BYTES, NODE_FRAME_HEADER_BYTES, NodeFrameError};
use nexcab_protocol::node_message::{
    DirectorySync, DirectoryUpdate, HealthReport, Hello, MessageError, NodeMessage, RelationRevoke,
    ServiceInvoke, SessionHeartbeat, SessionReady, decode_message, encode_message,
};
use nexcab_protocol::version::{
    CapabilityError, CapabilityMap, NegotiatedCapabilities, ProtocolVersion, VersionError,
    negotiate_capabilities,
};
use nexcab_transport::{AuthenticatedPeer, TransportError, TransportSession, TransportStream};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, WriteHalf};
use tokio::sync::mpsc;
use tokio::task::{JoinHandle, JoinSet};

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

/// Assigns generations and dispatches sessions for one local node endpoint.
#[derive(Debug)]
pub struct SessionDispatcher {
    config: HandshakeConfig,
    next_generation: AtomicU64,
}

impl SessionDispatcher {
    /// Creates a dispatcher with the given handshake configuration.
    pub fn new(config: HandshakeConfig) -> Self {
        Self {
            config,
            next_generation: AtomicU64::new(0),
        }
    }

    /// Returns the handshake configuration.
    pub fn config(&self) -> &HandshakeConfig {
        &self.config
    }

    /// Accepts a passive Ready-role session: the dialer-opened control stream
    /// must be the first stream opened on the session.
    pub async fn accept(
        &self,
        session: TransportSession,
    ) -> Result<DispatchedSession, SessionError> {
        self.handshake(session, false).await
    }

    /// Drives an active Ready session: opens exactly one control stream.
    pub async fn dial(&self, session: TransportSession) -> Result<DispatchedSession, SessionError> {
        self.handshake(session, true).await
    }

    async fn handshake(
        &self,
        mut session: TransportSession,
        active: bool,
    ) -> Result<DispatchedSession, SessionError> {
        let generation = self.next_generation.fetch_add(1, Ordering::SeqCst) + 1;
        let config = self.config.clone();
        let peer = session.peer().clone();
        let deadline = tokio::time::Instant::now() + config.handshake_timeout;
        let outcome = tokio::time::timeout_at(deadline, async {
            let mut control = if active {
                session
                    .open_stream()
                    .await
                    .map_err(SessionError::Transport)?
            } else {
                session
                    .accept_stream()
                    .await
                    .ok_or(SessionError::StreamClosed)?
            };
            let handshake = perform_handshake(&mut control, &peer, &config).await?;
            Ok::<_, SessionError>((control, handshake))
        })
        .await;
        match outcome {
            Ok(Ok((control, handshake))) => {
                // Both sides close peer-opened streams whose channel-open was
                // processed before the peer's `session.ready` frame (SSH packet
                // order). Streams opened after that boundary stay queued for
                // Ready classification even if they arrived before this drain.
                let _ = session
                    .close_streams_opened_before_ready_control_bytes(handshake.control_bytes_read)
                    .await;
                let ready = ReadySession {
                    peer,
                    generation,
                    negotiated: handshake.negotiated,
                };
                Ok(DispatchedSession::new(
                    session,
                    control,
                    ready,
                    config.classify_timeout,
                ))
            }
            Ok(Err(error)) => {
                let _ = session.disconnect().await;
                Err(error)
            }
            Err(_) => {
                let _ = session.disconnect().await;
                Err(SessionError::HandshakeTimeout)
            }
        }
    }
}

struct HandshakeResult {
    negotiated: NegotiatedSession,
    /// Total control-stream bytes read from the peer through the end of its
    /// `session.ready` frame (hello frame + ready frame).
    control_bytes_read: u64,
}

/// Exchange `hello` and `session.ready` on the control stream.
async fn perform_handshake(
    control: &mut TransportStream,
    peer: &AuthenticatedPeer,
    config: &HandshakeConfig,
) -> Result<HandshakeResult, SessionError> {
    let hello = Hello {
        node_id: config.node_id.clone(),
        addresses: config.addresses.clone(),
        protocol: config.protocol,
        capabilities: config.capabilities.clone(),
    };
    write_node_message(control, &NodeMessage::Hello(hello)).await?;

    let mut control_bytes_read = 0u64;
    let peer_hello = match read_node_message(control).await? {
        Some((NodeMessage::Hello(hello), frame_bytes)) => {
            control_bytes_read += frame_bytes as u64;
            hello
        }
        Some((other, _)) => {
            let actual = other.kind();
            return Err(SessionError::UnexpectedMessage {
                expected: "hello",
                actual,
            });
        }
        None => return Err(SessionError::StreamClosed),
    };
    if !peer_hello.node_id.eq_ignore_ascii_case(peer.node_id()) {
        return Err(SessionError::IdentityMismatch {
            claimed: peer_hello.node_id,
            authenticated: peer.node_id().to_owned(),
        });
    }
    let negotiated_protocol = config
        .protocol
        .negotiate(peer_hello.protocol)
        .map_err(SessionError::Version)?;
    if negotiated_protocol.minor < MINIMUM_P2_PROTOCOL_MINOR {
        // 1.0 sessions are rejected without sending any 1.1 message.
        return Err(SessionError::UnsupportedProtocol {
            negotiated: negotiated_protocol,
        });
    }
    let negotiated_capabilities =
        negotiate_capabilities(&config.capabilities, &peer_hello.capabilities)
            .map_err(SessionError::Capability)?;
    let negotiated = NegotiatedSession {
        protocol: negotiated_protocol,
        capabilities: negotiated_capabilities,
    };
    write_node_message(
        control,
        &NodeMessage::SessionReady(SessionReady {
            protocol: negotiated.protocol,
            capabilities: negotiated.capabilities.clone(),
        }),
    )
    .await?;

    let peer_ready = match read_node_message(control).await? {
        Some((NodeMessage::SessionReady(ready), frame_bytes)) => {
            control_bytes_read += frame_bytes as u64;
            ready
        }
        Some((other, _)) => {
            let actual = other.kind();
            return Err(SessionError::UnexpectedMessage {
                expected: "session.ready",
                actual,
            });
        }
        None => return Err(SessionError::StreamClosed),
    };
    if peer_ready.protocol != negotiated.protocol
        || peer_ready.capabilities != negotiated.capabilities
    {
        return Err(SessionError::ReadyMismatch {
            local_protocol: negotiated.protocol,
            peer_protocol: peer_ready.protocol,
            capabilities_match: peer_ready.capabilities == negotiated.capabilities,
        });
    }
    Ok(HandshakeResult {
        negotiated,
        control_bytes_read,
    })
}

enum ControlItem {
    Frame(Vec<u8>),
    Eof,
    Error(String),
}

enum ClassifiedStream {
    Invoke {
        invoke: ServiceInvoke,
        stream: TransportStream,
    },
    DirectorySync {
        grant_id: String,
        stream: TransportStream,
    },
    DirectoryUpdate {
        update: DirectoryUpdate,
        stream: TransportStream,
    },
    HealthReport {
        report: HealthReport,
        stream: TransportStream,
    },
}

/// One Ready session managed by the dispatcher.
pub struct DispatchedSession {
    ready: ReadySession,
    control_write: WriteHalf<TransportStream>,
    control_task: Option<JoinHandle<()>>,
    control_rx: mpsc::Receiver<ControlItem>,
    transport: TransportSession,
    classifiers: JoinSet<Result<ClassifiedStream, ()>>,
    classify_timeout: Duration,
    last_heartbeat_seq: u64,
    closed: Option<CloseReason>,
}

impl fmt::Debug for DispatchedSession {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("DispatchedSession")
            .field("ready", &self.ready)
            .field("last_heartbeat_seq", &self.last_heartbeat_seq)
            .field("closed", &self.closed)
            .finish_non_exhaustive()
    }
}

impl Drop for DispatchedSession {
    fn drop(&mut self) {
        if let Some(task) = self.control_task.take() {
            task.abort();
        }
        self.classifiers.abort_all();
    }
}

impl DispatchedSession {
    fn new(
        transport: TransportSession,
        control: TransportStream,
        ready: ReadySession,
        classify_timeout: Duration,
    ) -> Self {
        let (mut reader, writer) = tokio::io::split(control);
        let (tx, rx) = mpsc::channel(8);
        let control_task = tokio::spawn(async move {
            loop {
                match read_node_frame_async(&mut reader).await {
                    Ok(Some(payload)) => {
                        if tx.send(ControlItem::Frame(payload)).await.is_err() {
                            break;
                        }
                    }
                    Ok(None) => {
                        let _ = tx.send(ControlItem::Eof).await;
                        break;
                    }
                    Err(error) => {
                        let _ = tx.send(ControlItem::Error(error.to_string())).await;
                        break;
                    }
                }
            }
        });
        Self {
            ready,
            control_write: writer,
            control_task: Some(control_task),
            control_rx: rx,
            transport,
            classifiers: JoinSet::new(),
            classify_timeout,
            last_heartbeat_seq: 0,
            closed: None,
        }
    }

    /// Returns the Ready session context (peer, generation, negotiated).
    pub fn ready(&self) -> &ReadySession {
        &self.ready
    }

    /// Sends one `session.heartbeat` frame on the control stream.
    ///
    /// The caller owns sequence progression and timing; periodic sending and
    /// TTL expiry belong to CAB-011.
    pub async fn send_heartbeat(&mut self, seq: u64) -> Result<(), SessionError> {
        let message = NodeMessage::SessionHeartbeat(SessionHeartbeat { seq });
        write_node_message(&mut self.control_write, &message).await
    }

    /// Sends one protocol 1.1 `relation.revoke` notification on the control
    /// stream.
    pub async fn send_relation_revoke(
        &mut self,
        revoke: &RelationRevoke,
    ) -> Result<(), SessionError> {
        let message = NodeMessage::RelationRevoke(revoke.clone());
        write_node_message(&mut self.control_write, &message).await
    }

    /// Opens a business stream and writes its initial `service.invoke` frame.
    pub async fn open_business_stream(
        &self,
        invoke: &ServiceInvoke,
    ) -> Result<TransportStream, SessionError> {
        if self.closed.is_some() {
            return Err(SessionError::StreamClosed);
        }
        let mut stream = self
            .transport
            .open_stream()
            .await
            .map_err(SessionError::Transport)?;
        write_node_message(&mut stream, &NodeMessage::ServiceInvoke(invoke.clone())).await?;
        Ok(stream)
    }

    /// Opens a business stream and writes one `directory.update` push frame.
    pub async fn open_directory_update_stream(
        &self,
        update: &DirectoryUpdate,
    ) -> Result<TransportStream, SessionError> {
        if self.closed.is_some() {
            return Err(SessionError::StreamClosed);
        }
        let mut stream = self
            .transport
            .open_stream()
            .await
            .map_err(SessionError::Transport)?;
        write_node_message(&mut stream, &NodeMessage::DirectoryUpdate(update.clone())).await?;
        Ok(stream)
    }

    /// Opens a business stream and writes its initial `directory.sync` frame.
    ///
    /// The frame carries the grant id binding the full directory request to
    /// one directed authorization edge.
    pub async fn open_directory_sync_stream(
        &self,
        grant_id: &str,
    ) -> Result<TransportStream, SessionError> {
        if self.closed.is_some() {
            return Err(SessionError::StreamClosed);
        }
        let mut stream = self
            .transport
            .open_stream()
            .await
            .map_err(SessionError::Transport)?;
        write_node_message(
            &mut stream,
            &NodeMessage::DirectorySync(DirectorySync {
                grant_id: Some(grant_id.to_owned()),
            }),
        )
        .await?;
        Ok(stream)
    }

    /// Opens a business stream and writes one `health.report` frame.
    pub async fn open_health_report_stream(
        &self,
        report: &HealthReport,
    ) -> Result<TransportStream, SessionError> {
        if self.closed.is_some() {
            return Err(SessionError::StreamClosed);
        }
        let mut stream = self
            .transport
            .open_stream()
            .await
            .map_err(SessionError::Transport)?;
        write_node_message(&mut stream, &NodeMessage::HealthReport(report.clone())).await?;
        Ok(stream)
    }

    /// Waits for the next control or business event of this session.
    ///
    /// Duplicate or out-of-order heartbeats (sequence not greater than the
    /// largest accepted sequence of this generation) are dropped without an
    /// event. After the session closes, [`SessionEvent::Closed`] is returned
    /// for every subsequent call with the bound reason.
    pub async fn next_event(&mut self) -> SessionEvent {
        if let Some(reason) = self.closed.clone() {
            return self.closed_event(reason);
        }
        loop {
            enum Step {
                Control(Option<ControlItem>),
                Incoming(Option<TransportStream>),
                Classified(Option<Result<Result<ClassifiedStream, ()>, tokio::task::JoinError>>),
            }
            let step = {
                let classifiers_armed = !self.classifiers.is_empty();
                tokio::select! {
                    item = self.control_rx.recv() => Step::Control(item),
                    joined = self.classifiers.join_next(), if classifiers_armed => Step::Classified(joined),
                    incoming = self.transport.accept_stream() => Step::Incoming(incoming),
                }
            };
            match step {
                Step::Control(Some(ControlItem::Frame(payload))) => {
                    match decode_message(&payload) {
                        Ok(NodeMessage::SessionHeartbeat(heartbeat)) => {
                            if heartbeat.seq > self.last_heartbeat_seq {
                                self.last_heartbeat_seq = heartbeat.seq;
                                return SessionEvent::Heartbeat {
                                    generation: self.ready.generation,
                                    peer_node_id: self.ready.peer.node_id().to_owned(),
                                    seq: heartbeat.seq,
                                };
                            }
                        }
                        Ok(NodeMessage::RelationRevoke(revoke)) => {
                            let authenticated = self.ready.peer.node_id().to_owned();
                            if revoke.node_id != authenticated {
                                let reason = CloseReason::ProtocolError(format!(
                                    "relation.revoke sender {} does not match authenticated peer {}",
                                    revoke.node_id, authenticated
                                ));
                                return self.finish_closed(reason).await;
                            }
                            return SessionEvent::RelationRevoke {
                                generation: self.ready.generation,
                                peer_node_id: authenticated,
                                revoke,
                            };
                        }
                        Ok(other) => {
                            let reason = CloseReason::ProtocolError(format!(
                                "unexpected control message {}",
                                other.kind()
                            ));
                            return self.finish_closed(reason).await;
                        }
                        Err(error) => {
                            let reason = CloseReason::ProtocolError(format!(
                                "invalid control message: {error}"
                            ));
                            return self.finish_closed(reason).await;
                        }
                    }
                }
                Step::Control(Some(ControlItem::Eof)) | Step::Control(None) => {
                    return self.finish_closed(CloseReason::PeerClosed).await;
                }
                Step::Control(Some(ControlItem::Error(summary))) => {
                    return self.finish_closed(CloseReason::ControlFrame(summary)).await;
                }
                Step::Incoming(Some(stream)) => {
                    let timeout = self.classify_timeout;
                    self.classifiers
                        .spawn(async move { classify_business_stream(stream, timeout).await });
                }
                Step::Incoming(None) => {
                    return self.finish_closed(CloseReason::PeerClosed).await;
                }
                Step::Classified(Some(Ok(Ok(channel)))) => match channel {
                    ClassifiedStream::Invoke { invoke, stream } => {
                        return SessionEvent::BusinessStream {
                            generation: self.ready.generation,
                            peer_node_id: self.ready.peer.node_id().to_owned(),
                            invoke,
                            stream: Box::new(stream),
                        };
                    }
                    ClassifiedStream::DirectorySync { grant_id, stream } => {
                        return SessionEvent::DirectorySyncStream {
                            generation: self.ready.generation,
                            peer_node_id: self.ready.peer.node_id().to_owned(),
                            grant_id,
                            stream: Box::new(stream),
                        };
                    }
                    ClassifiedStream::DirectoryUpdate { update, stream } => {
                        return SessionEvent::DirectoryUpdateStream {
                            generation: self.ready.generation,
                            peer_node_id: self.ready.peer.node_id().to_owned(),
                            update,
                            stream: Box::new(stream),
                        };
                    }
                    ClassifiedStream::HealthReport { report, stream } => {
                        return SessionEvent::HealthReportStream {
                            generation: self.ready.generation,
                            peer_node_id: self.ready.peer.node_id().to_owned(),
                            report,
                            stream: Box::new(stream),
                        };
                    }
                },
                Step::Classified(Some(Ok(Err(())))) => {
                    // A violating business stream was closed; the session and
                    // other streams continue.
                }
                Step::Classified(Some(Err(_))) | Step::Classified(None) => {}
            }
        }
    }

    /// Closes the session, cancels and joins every task before returning.
    pub async fn close(mut self) -> Result<(), SessionError> {
        self.abort_tasks().await;
        self.closed = Some(CloseReason::LocalClosed);
        self.transport
            .disconnect()
            .await
            .map_err(SessionError::Transport)
    }

    async fn finish_closed(&mut self, reason: CloseReason) -> SessionEvent {
        self.closed = Some(reason.clone());
        self.abort_tasks().await;
        let _ = self.transport.disconnect().await;
        self.closed_event(reason)
    }

    fn closed_event(&self, reason: CloseReason) -> SessionEvent {
        SessionEvent::Closed {
            generation: self.ready.generation,
            peer_node_id: self.ready.peer.node_id().to_owned(),
            reason,
        }
    }

    async fn abort_tasks(&mut self) {
        if let Some(task) = self.control_task.take() {
            task.abort();
            let _ = task.await;
        }
        self.classifiers.abort_all();
        while self.classifiers.join_next().await.is_some() {}
    }
}

async fn classify_business_stream(
    mut stream: TransportStream,
    timeout: Duration,
) -> Result<ClassifiedStream, ()> {
    let payload = match tokio::time::timeout(timeout, read_node_frame_async(&mut stream)).await {
        Ok(Ok(Some(payload))) => payload,
        _ => {
            let _ = stream.shutdown().await;
            return Err(());
        }
    };
    match decode_message(&payload) {
        Ok(NodeMessage::ServiceInvoke(invoke)) => Ok(ClassifiedStream::Invoke { invoke, stream }),
        // P2 Ready sessions require the 1.1 grant binding on directory sync
        // requests; a missing grant closes the violating stream.
        Ok(NodeMessage::DirectorySync(DirectorySync {
            grant_id: Some(grant_id),
        })) if is_valid_grant_id(&grant_id) => {
            Ok(ClassifiedStream::DirectorySync { grant_id, stream })
        }
        // Pushed owner snapshots must carry the bound 1.1 grant id.
        Ok(NodeMessage::DirectoryUpdate(update))
            if update.grant_id.as_deref().is_some_and(is_valid_grant_id) =>
        {
            Ok(ClassifiedStream::DirectoryUpdate { update, stream })
        }
        // Protocol 1.1 health reports must carry both the strictly increasing
        // report sequence and the grant binding on Ready sessions.
        Ok(NodeMessage::HealthReport(report))
            if report.report_seq.is_some()
                && report.grant_id.as_deref().is_some_and(is_valid_grant_id) =>
        {
            Ok(ClassifiedStream::HealthReport { report, stream })
        }
        _ => {
            let _ = stream.shutdown().await;
            Err(())
        }
    }
}

fn is_valid_grant_id(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

/// Writes one node message frame and flushes the writer.
pub async fn write_node_message<W: AsyncWrite + Unpin + ?Sized>(
    writer: &mut W,
    message: &NodeMessage,
) -> Result<(), SessionError> {
    let payload = encode_message(message).map_err(SessionError::Message)?;
    let frame = encode_frame(&payload).map_err(SessionError::Frame)?;
    writer
        .write_all(&frame)
        .await
        .map_err(|error| SessionError::Frame(NodeFrameError::Io(error)))?;
    writer
        .flush()
        .await
        .map_err(|error| SessionError::Frame(NodeFrameError::Io(error)))?;
    Ok(())
}

/// Reads one node message frame, returning the message and frame byte count.
///
/// Returns `Ok(None)` on a clean EOF at a frame boundary.
pub async fn read_node_message<R: AsyncRead + Unpin + ?Sized>(
    reader: &mut R,
) -> Result<Option<(NodeMessage, usize)>, SessionError> {
    match read_node_frame_async(reader).await {
        Ok(Some(payload)) => {
            let frame_bytes = NODE_FRAME_HEADER_BYTES + payload.len();
            decode_message(&payload)
                .map(|message| Some((message, frame_bytes)))
                .map_err(SessionError::Message)
        }
        Ok(None) => Ok(None),
        Err(error) => Err(SessionError::Frame(error)),
    }
}

async fn read_node_frame_async<R: AsyncRead + Unpin + ?Sized>(
    reader: &mut R,
) -> Result<Option<Vec<u8>>, NodeFrameError> {
    let mut header = [0u8; NODE_FRAME_HEADER_BYTES];
    let mut filled = 0;
    while filled < NODE_FRAME_HEADER_BYTES {
        match reader.read(&mut header[filled..]).await {
            Ok(0) if filled == 0 => return Ok(None),
            Ok(0) => return Err(NodeFrameError::Truncated),
            Ok(read) => filled += read,
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(error) => return Err(NodeFrameError::Io(error)),
        }
    }
    let length = u32::from_be_bytes(header) as usize;
    if length == 0 {
        return Err(NodeFrameError::EmptyPayload);
    }
    if length > MAX_NODE_FRAME_BYTES {
        return Err(NodeFrameError::FrameTooLarge { length });
    }
    let mut payload = vec![0u8; length];
    reader.read_exact(&mut payload).await.map_err(|error| {
        if error.kind() == std::io::ErrorKind::UnexpectedEof {
            NodeFrameError::Truncated
        } else {
            NodeFrameError::Io(error)
        }
    })?;
    Ok(Some(payload))
}

/// Session registry and event pump for sessions accepted by the node listener.
///
/// CAB-010 keeps the latest Ready session per peer and records accepted
/// heartbeat sequence numbers. Connection state machines, TTL and reconnection
/// belong to CAB-011, which replaces this placeholder consumer.
#[derive(Debug)]
pub struct SessionHub {
    dispatcher: SessionDispatcher,
    state: Mutex<HubState>,
}

#[derive(Debug, Default)]
struct HubState {
    ready: BTreeMap<String, ReadySession>,
    heartbeat: BTreeMap<String, (u64, u64)>,
    last_handshake_error: Option<String>,
}

impl SessionHub {
    /// Creates a hub bound to the local node handshake configuration.
    pub fn new(config: HandshakeConfig) -> Self {
        Self {
            dispatcher: SessionDispatcher::new(config),
            state: Mutex::new(HubState::default()),
        }
    }

    /// Returns the underlying dispatcher.
    pub fn dispatcher(&self) -> &SessionDispatcher {
        &self.dispatcher
    }

    /// Returns the Ready sessions currently registered by peer node id.
    pub fn ready_sessions(&self) -> Vec<ReadySession> {
        self.state
            .lock()
            .expect("session hub")
            .ready
            .values()
            .cloned()
            .collect()
    }

    /// Returns the last accepted heartbeat `(generation, seq)` for a peer.
    pub fn last_heartbeat(&self, peer_node_id: &str) -> Option<(u64, u64)> {
        self.state
            .lock()
            .expect("session hub")
            .heartbeat
            .get(peer_node_id)
            .copied()
    }

    /// Returns the most recent handshake failure record, if any.
    pub fn last_handshake_error(&self) -> Option<String> {
        self.state
            .lock()
            .expect("session hub")
            .last_handshake_error
            .clone()
    }

    /// Runs one accepted passive session: handshake, registration and event
    /// pump until the session closes. Handshake failures are recorded and
    /// returned.
    pub async fn serve_session(
        &self,
        session: TransportSession,
    ) -> Result<ReadySession, SessionError> {
        let mut dispatched = match self.dispatcher.accept(session).await {
            Ok(dispatched) => dispatched,
            Err(error) => {
                self.state.lock().expect("session hub").last_handshake_error =
                    Some(error.to_string());
                return Err(error);
            }
        };
        let ready = dispatched.ready().clone();
        {
            let mut state = self.state.lock().expect("session hub");
            state
                .ready
                .insert(ready.peer.node_id().to_owned(), ready.clone());
            state.heartbeat.remove(ready.peer.node_id());
        }
        loop {
            match dispatched.next_event().await {
                SessionEvent::Heartbeat {
                    generation,
                    peer_node_id,
                    seq,
                } => {
                    // Filter by the current Ready generation under the same
                    // lock: an old-generation heartbeat arriving before or
                    // after the new generation must neither be recorded nor
                    // block the new generation from writing its heartbeat.
                    let mut state = self.state.lock().expect("session hub");
                    let current_generation =
                        state.ready.get(&peer_node_id).map(|ready| ready.generation);
                    if current_generation == Some(generation) {
                        state.heartbeat.insert(peer_node_id, (generation, seq));
                    }
                }
                SessionEvent::BusinessStream { stream, .. }
                | SessionEvent::DirectorySyncStream { stream, .. }
                | SessionEvent::DirectoryUpdateStream { stream, .. }
                | SessionEvent::HealthReportStream { stream, .. } => {
                    // CAB-014 owns admission and call replies; the peer driver
                    // owns directory sync serving. Close unhandled streams.
                    drop(stream);
                }
                SessionEvent::RelationRevoke { .. } => {
                    // Revocation notification dispatch belongs to the peer
                    // worker; the hub only tracks ready/heartbeat state.
                }
                SessionEvent::Closed {
                    generation,
                    peer_node_id,
                    ..
                } => {
                    let mut state = self.state.lock().expect("session hub");
                    if state
                        .ready
                        .get(&peer_node_id)
                        .is_some_and(|current| current.generation == generation)
                    {
                        state.ready.remove(&peer_node_id);
                    }
                    break;
                }
            }
        }
        Ok(ready)
    }
}
