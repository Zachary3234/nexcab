//! Session registry and event pump used by the node listener.

use std::collections::BTreeMap;
use std::sync::Mutex;

use nexcab_transport::TransportSession;

use super::handshake::SessionDispatcher;
use super::types::{HandshakeConfig, ReadySession, SessionError, SessionEvent};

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
                | SessionEvent::HealthReportStream { stream, .. }
                | SessionEvent::TcpStream { stream, .. } => {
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
