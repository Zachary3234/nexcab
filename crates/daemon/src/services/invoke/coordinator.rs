//! Invocation coordinator state, construction, session fences and diagnostics.

use std::collections::BTreeMap;
use std::fmt;
use std::sync::atomic::AtomicU64;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use crate::directory_sync::DirectorySyncCoordinator;
use crate::peer::PeerManager;
use crate::services::ServiceRegistry;
use nexcab_gateway::{TrustLoader, WsAdmission, WsEntrySessions, WsLimits};
use nexcab_protocol::version::websocket_enabled;
use tokio::sync::watch;

use super::budget::{InvocationBudget, InvocationLimits};
use super::revocation::RevocationSnapshot;

/// Cross-node invocation coordinator for one daemon node.
pub struct InvocationCoordinator {
    pub(super) local_node_id: String,
    pub(super) directory_sync: Arc<DirectorySyncCoordinator>,
    pub(super) registry: Arc<ServiceRegistry>,
    pub(super) peers: Mutex<Option<PeerManager>>,
    pub(super) limits: InvocationLimits,
    pub(super) budget: Arc<InvocationBudget>,
    pub(super) leases: Mutex<BTreeMap<u64, LeaseRecord>>,
    pub(super) next_lease: AtomicU64,
    pub(super) generations: Mutex<BTreeMap<String, u64>>,
    /// Per-peer WebSocket enablement of the current Ready generation.
    ///
    /// Recorded at `session.ready` from the negotiated capabilities and
    /// cleared when the matching generation closes, so a reconnect without
    /// the `websocket:1` capability disables WS for that generation without
    /// inheriting the old one.
    pub(super) ws_enabled: Mutex<BTreeMap<String, bool>>,
    /// Per-peer admission/revocation serialization gates.
    pub(super) gates: Mutex<BTreeMap<String, Arc<Mutex<()>>>>,
    pub(super) revoked_inbound: Mutex<BTreeMap<String, BTreeMap<String, u64>>>,
    pub(super) revocations: Mutex<Vec<RevocationSnapshot>>,
    pub(super) next_revocation: AtomicU64,
    /// Bounded blocking pool for owner-path HTTPS trust loading. The owner
    /// path dials local upstreams like the gateway forwarding path, so it
    /// owns a dedicated pool rather than creating threads per dial.
    pub(super) trust: Arc<TrustLoader>,
    /// Concurrent WebSocket session admission for cross-node WS sessions.
    ///
    /// WebSocket business flows never enter the invocation pool (zero
    /// borrow, zero return per the frozen contract); this admission plus the
    /// handshake/no-progress/close limits are their only WS-specific bound.
    pub(super) ws_admission: Arc<WsAdmission>,
    /// Live cross-node WebSocket session table shared with the owner
    /// registry (frozen contract 裁决 D, cross-node).
    ///
    /// The startup path attaches the same table the gateway uses for local
    /// sessions: a registry commit that removes, disables, privatizes, or
    /// withdraws the WebSocket policy of an entry closes exactly the live
    /// cross-node WebSocket sessions routed through it. `None` leaves the
    /// WS stage without a registry-close trigger.
    pub(super) ws_sessions: Mutex<Option<Arc<WsEntrySessions>>>,
}

#[derive(Debug, Clone)]
pub(super) struct LeaseRecord {
    pub(super) peer: String,
    pub(super) grant_id: String,
    pub(super) epoch: u64,
    pub(super) entry_id: String,
    pub(super) generation: u64,
    /// Whether this lease admitted a WebSocket-form invocation.
    pub(super) websocket: bool,
    pub(super) cancel: watch::Sender<bool>,
}

impl fmt::Debug for InvocationCoordinator {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("InvocationCoordinator")
            .field("local_node_id", &self.local_node_id)
            .field("limits", &self.limits)
            .field("in_flight", &self.in_flight())
            .finish_non_exhaustive()
    }
}

impl InvocationCoordinator {
    /// Creates a coordinator using default invocation limits.
    pub fn new(
        local_node_id: impl Into<String>,
        directory_sync: Arc<DirectorySyncCoordinator>,
        registry: Arc<ServiceRegistry>,
    ) -> Self {
        Self::with_limits(
            local_node_id,
            directory_sync,
            registry,
            InvocationLimits::default(),
        )
    }

    /// Creates a coordinator with explicit limits.
    pub fn with_limits(
        local_node_id: impl Into<String>,
        directory_sync: Arc<DirectorySyncCoordinator>,
        registry: Arc<ServiceRegistry>,
        limits: InvocationLimits,
    ) -> Self {
        let limits = limits.normalized();
        Self {
            local_node_id: local_node_id.into(),
            directory_sync,
            registry,
            peers: Mutex::new(None),
            budget: Arc::new(InvocationBudget::new(limits.clone())),
            limits,
            leases: Mutex::new(BTreeMap::new()),
            next_lease: AtomicU64::new(1),
            generations: Mutex::new(BTreeMap::new()),
            ws_enabled: Mutex::new(BTreeMap::new()),
            gates: Mutex::new(BTreeMap::new()),
            revoked_inbound: Mutex::new(BTreeMap::new()),
            revocations: Mutex::new(Vec::new()),
            next_revocation: AtomicU64::new(1),
            trust: Arc::new(TrustLoader::new()),
            ws_admission: WsAdmission::new(WsLimits::default()),
            ws_sessions: Mutex::new(None),
        }
    }

    /// Attaches the gateway's live WebSocket session table shared with the
    /// owner registry.
    ///
    /// After this attachment, the WS-form admission registers each live
    /// cross-node WebSocket session against its route entry, and registry
    /// commits close those sessions through the shared table (裁决 D).
    pub fn attach_ws_sessions(&self, sessions: Arc<WsEntrySessions>) {
        *self.ws_sessions.lock().expect("invocation ws sessions") = Some(sessions);
    }

    /// Returns the attached live WebSocket session table, if any.
    pub(super) fn ws_sessions_table(&self) -> Option<Arc<WsEntrySessions>> {
        self.ws_sessions.lock().ok().and_then(|slot| slot.clone())
    }

    /// Attaches the peer manager used to open outbound business channels.
    pub fn attach_peer_manager(&self, peers: &PeerManager) {
        if let Ok(mut slot) = self.peers.lock() {
            *slot = Some(peers.clone());
        }
    }

    /// Returns the active invocation limits.
    pub fn limits(&self) -> &InvocationLimits {
        &self.limits
    }

    /// Returns the configured revocation grace period.
    pub fn grace_period(&self) -> Duration {
        self.limits.revocation_grace
    }

    /// Returns diagnostic snapshots of published local revocations.
    pub fn revocations(&self) -> Vec<RevocationSnapshot> {
        self.revocations
            .lock()
            .expect("revocation snapshots")
            .clone()
    }

    pub(super) fn peer_gate(&self, peer: &str) -> Arc<Mutex<()>> {
        let mut gates = self.gates.lock().expect("revocation gates");
        Arc::clone(
            gates
                .entry(peer.to_owned())
                .or_insert_with(|| Arc::new(Mutex::new(()))),
        )
    }

    pub(super) async fn acquire_gate(gate: &Mutex<()>) -> std::sync::MutexGuard<'_, ()> {
        loop {
            match gate.try_lock() {
                Ok(guard) => return guard,
                Err(std::sync::TryLockError::Poisoned(_)) => {
                    panic!("revocation gate poisoned")
                }
                Err(std::sync::TryLockError::WouldBlock) => {}
            }
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
    }

    /// Records that the peer session became Ready at `generation`.
    ///
    /// The WebSocket enablement of the current generation is recorded from
    /// the negotiated capabilities: a session enables WS only when the
    /// frozen predicate holds (protocol 1.x with minor >= 1 and a negotiated
    /// `websocket` capability version of exactly 1).
    pub fn on_session_ready(
        &self,
        peer: &str,
        generation: u64,
        negotiated: &crate::session::NegotiatedSession,
    ) {
        let enabled = websocket_enabled(negotiated.protocol, &negotiated.capabilities);
        let mut generations = self.generations.lock().expect("invocation generations");
        generations.insert(peer.to_owned(), generation);
        drop(generations);
        let mut ws_enabled = self.ws_enabled.lock().expect("invocation ws enablement");
        ws_enabled.insert(peer.to_owned(), enabled);
    }

    /// Clears the session fence when the matching generation closed.
    pub fn on_session_closed(&self, peer: &str, generation: u64) {
        let mut generations = self.generations.lock().expect("invocation generations");
        if generations.get(peer) == Some(&generation) {
            generations.remove(peer);
            drop(generations);
            let mut ws_enabled = self.ws_enabled.lock().expect("invocation ws enablement");
            ws_enabled.remove(peer);
        }
    }

    /// Returns whether the peer's current Ready generation negotiated
    /// `websocket:1` (the entry-side WebSocket gate).
    ///
    /// The flag is recorded per generation at Ready and cleared when the
    /// generation closes, so it is never consulted across generations.
    pub fn websocket_enabled(&self, peer: &str) -> bool {
        self.ws_enabled
            .lock()
            .expect("invocation ws enablement")
            .get(peer)
            .copied()
            .unwrap_or(false)
    }

    /// Returns the shared concurrent WebSocket session admission.
    pub fn ws_admission(&self) -> &Arc<WsAdmission> {
        &self.ws_admission
    }

    /// Returns whether `peer` currently has a Ready session at `generation`.
    pub fn generation_is_current(&self, peer: &str, generation: u64) -> bool {
        self.generations
            .lock()
            .expect("invocation generations")
            .get(peer)
            == Some(&generation)
    }

    /// Number of currently held invocation leases.
    pub fn in_flight(&self) -> usize {
        self.leases.lock().map(|leases| leases.len()).unwrap_or(0)
    }

    /// Returns `(total_in_flight, total_queued, per_service_max)` budget usage.
    pub fn budget_usage(&self) -> (usize, usize, usize) {
        self.budget.snapshot()
    }

    /// Returns an in-flight lease record for diagnostics.
    pub fn lease_record(&self, id: u64) -> Option<(String, String, u64, String, u64, bool)> {
        self.leases.lock().ok().and_then(|leases| {
            leases.get(&id).map(|record| {
                (
                    record.peer.clone(),
                    record.grant_id.clone(),
                    record.epoch,
                    record.entry_id.clone(),
                    record.generation,
                    record.websocket,
                )
            })
        })
    }
}
