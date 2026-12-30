//! Dial, accept, and transport error-classification drivers for one peer.

use nexcab_protocol::message::RelationRevoke;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use nexcab_transport::{ClientConfig, NodeKeypair, TransportSession, dial};
use tokio::sync::mpsc;

use crate::directory_sync::DirectorySyncCoordinator;
use crate::health::HealthCoordinator;
use crate::invoke::InvocationCoordinator;
use crate::session::SessionDispatcher;
use crate::tcp::forward::TcpCoordinator;

use super::directory::DialCredential;
use super::session::run_ready_session;
use super::state::DialFailure;
use super::worker::{InvokeOpenRequest, OpenStreamRequest};

#[derive(Debug)]
pub(super) enum DriverEvent {
    Ready {
        io_id: u64,
        generation: u64,
        initiated_by_local: bool,
    },
    Heartbeat {
        io_id: u64,
        generation: u64,
        seq: u64,
    },
    SessionClosed {
        io_id: u64,
        generation: u64,
        // A fixed local category, never a peer-controlled error string.
        cause: &'static str,
    },
    DialFailed {
        io_id: u64,
        failure: DialFailure,
    },
    AcceptFailed {
        io_id: u64,
    },
    /// A `relation.revoke` notification arrived on the current generation's
    /// control stream.
    RelationRevoke {
        generation: u64,
        sender: String,
        revoke: RelationRevoke,
        deadline: tokio::time::Instant,
    },
    /// A reconnect full directory response carried an owner version below the
    /// durable watermark; routing for the peer is blocked.
    DirectoryRollback {
        generation: u64,
        local_version: u64,
        received_version: u64,
    },
}

fn classify_transport_error(error: &nexcab_transport::TransportError) -> DialFailure {
    use nexcab_transport::TransportError as E;
    match error {
        E::PinMismatch
        | E::AuthenticationRejected
        | E::InvalidInput(_)
        | E::Key(_)
        | E::UnsupportedKeyAlgorithm => DialFailure::Rejected,
        E::Io(_) | E::Ssh(_) | E::HandshakeTimeout | E::HandshakeFailed | E::SessionClosed => {
            DialFailure::Transport
        }
    }
}

fn classify_session_error(error: &crate::session::SessionError) -> DialFailure {
    use crate::session::SessionError as E;
    match error {
        // Actual observed protocol failures (outer envelope, framing shape,
        // version, identity, capability or session.ready disagreement) are
        // permanent rejections and never enter the automatic redial loop.
        E::Version(_)
        | E::Message(_)
        | E::Capability(_)
        | E::IdentityMismatch { .. }
        | E::ReadyMismatch { .. }
        | E::UnexpectedMessage { .. } => DialFailure::Protocol,
        E::Frame(nexcab_protocol::framing::NodeFrameError::Io(_)) => DialFailure::Transport,
        E::Frame(_) => DialFailure::Protocol,
        E::Transport(inner) => classify_transport_error(inner),
        E::StreamClosed | E::HandshakeTimeout => DialFailure::Transport,
    }
}

#[allow(clippy::too_many_arguments)]
pub(super) async fn run_dial_driver(
    io_id: u64,
    address: SocketAddr,
    credential: DialCredential,
    local_key: NodeKeypair,
    dispatcher: Arc<SessionDispatcher>,
    directory_sync: Option<Arc<DirectorySyncCoordinator>>,
    health: Option<Arc<HealthCoordinator>>,
    invoke: Option<Arc<InvocationCoordinator>>,
    tcp: Option<Arc<TcpCoordinator>>,
    events_tx: mpsc::Sender<DriverEvent>,
    mut close_rx: mpsc::Receiver<()>,
    push_rx: mpsc::Receiver<()>,
    invoke_rx: mpsc::Receiver<InvokeOpenRequest>,
    stream_rx: mpsc::Receiver<OpenStreamRequest>,
    revoke_rx: mpsc::Receiver<RelationRevoke>,
    heartbeat_interval: Duration,
) {
    let handshake_timeout = dispatcher.config().handshake_timeout;
    let dial_future = async {
        let result: Result<TransportSession, DialFailure> = match credential {
            DialCredential::PublicKey(key) => {
                let config = ClientConfig::new(local_key.private_key().clone(), key)
                    .with_handshake_timeout(handshake_timeout);
                dial(address, config)
                    .await
                    .map_err(|error| classify_transport_error(&error))
            }
            DialCredential::Fingerprint(fingerprint) => {
                match ClientConfig::with_fingerprint(local_key.private_key().clone(), &fingerprint)
                {
                    Ok(config) => dial(address, config.with_handshake_timeout(handshake_timeout))
                        .await
                        .map_err(|error| classify_transport_error(&error)),
                    Err(_) => Err(DialFailure::Rejected),
                }
            }
        };
        result
    };
    let session = tokio::select! {
        result = dial_future => match result {
            Ok(session) => session,
            Err(failure) => {
                let _ = events_tx.send(DriverEvent::DialFailed { io_id, failure }).await;
                return;
            }
        },
        _ = close_rx.recv() => return,
    };
    let dispatched = tokio::select! {
        result = dispatcher.dial(session) => result,
        _ = close_rx.recv() => return,
    };
    match dispatched {
        Ok(dispatched) => {
            run_ready_session(
                io_id,
                true,
                dispatched,
                directory_sync,
                health,
                invoke,
                tcp,
                events_tx,
                close_rx,
                push_rx,
                invoke_rx,
                stream_rx,
                revoke_rx,
                heartbeat_interval,
            )
            .await;
        }
        Err(error) => {
            let _ = events_tx
                .send(DriverEvent::DialFailed {
                    io_id,
                    failure: classify_session_error(&error),
                })
                .await;
        }
    }
}

#[allow(clippy::too_many_arguments)]
pub(super) async fn run_accept_driver(
    io_id: u64,
    session: TransportSession,
    dispatcher: Arc<SessionDispatcher>,
    directory_sync: Option<Arc<DirectorySyncCoordinator>>,
    health: Option<Arc<HealthCoordinator>>,
    invoke: Option<Arc<InvocationCoordinator>>,
    tcp: Option<Arc<TcpCoordinator>>,
    events_tx: mpsc::Sender<DriverEvent>,
    mut close_rx: mpsc::Receiver<()>,
    push_rx: mpsc::Receiver<()>,
    invoke_rx: mpsc::Receiver<InvokeOpenRequest>,
    stream_rx: mpsc::Receiver<OpenStreamRequest>,
    revoke_rx: mpsc::Receiver<RelationRevoke>,
    heartbeat_interval: Duration,
) {
    let dispatched = tokio::select! {
        result = dispatcher.accept(session) => result,
        _ = close_rx.recv() => return,
    };
    match dispatched {
        Ok(dispatched) => {
            run_ready_session(
                io_id,
                false,
                dispatched,
                directory_sync,
                health,
                invoke,
                tcp,
                events_tx,
                close_rx,
                push_rx,
                invoke_rx,
                stream_rx,
                revoke_rx,
                heartbeat_interval,
            )
            .await;
        }
        Err(_) => {
            let _ = events_tx.send(DriverEvent::AcceptFailed { io_id }).await;
        }
    }
}
