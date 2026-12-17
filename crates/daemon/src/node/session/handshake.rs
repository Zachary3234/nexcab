//! Session dispatcher generation allocation and hello/session.ready handshake.

use std::sync::atomic::{AtomicU64, Ordering};

use nexcab_protocol::node_message::{Hello, NodeMessage, SessionReady};
use nexcab_protocol::version::negotiate_capabilities;
use nexcab_transport::{AuthenticatedPeer, TransportSession, TransportStream};

use super::dispatch::DispatchedSession;
use super::io::{read_node_message, write_node_message};
use super::types::{
    HandshakeConfig, MINIMUM_P2_PROTOCOL_MINOR, NegotiatedSession, ReadySession, SessionError,
};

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
