//! Protocol 1.0 TCP forwarding over independent SSH business channels.
//!
//! One local TCP connection uses one SSH business channel on the peer's Ready
//! session. The entry node sends one `tcp.open { entry_id, grant_id }` frame as
//! the first and only control frame and waits for one `tcp.accept {}` or
//! `tcp.reject { code }` reply; after `tcp.accept` the same channel carries raw
//! TCP bytes in both directions.
//!
//! Owner admission runs steps 5.1–5.6 under one cross-peer admission lock that
//! also orders published revocation and entry-change events, registers the
//! lease before any reply write, connects the loopback upstream outside the
//! lock inside the `connect_timeout` deadline, and re-verifies the lease under
//! the same lock before writing `tcp.accept`.
//!
//! The entry side is not wired to the local listener or gateway in this stage:
//! callers obtain an [`TcpCoordinator`] and invoke [`TcpCoordinator::serve_local_connection`]
//! only after authorization integration enables the entry.

mod budget;
mod copy;
mod entry;
mod owner;
#[cfg(test)]
mod tests;

pub use budget::{
    DEFAULT_TCP_BUFFER_BYTES, DEFAULT_TCP_CONNECT_TIMEOUT, DEFAULT_TCP_ESTABLISH_TIMEOUT,
    DEFAULT_TCP_GLOBAL_IN_FLIGHT, DEFAULT_TCP_PER_SERVICE_IN_FLIGHT,
    DEFAULT_TCP_REPLY_WRITE_TIMEOUT, DEFAULT_TCP_REVOCATION_GRACE, TcpLimits, TcpPermit,
};
pub use copy::{ChannelSide, CopyOutcome, ForwardStream, PeerCloseKind, PeerClosedSignal};
pub use entry::{EntryDenial, EntryOutcome, EntryRejection};

/// Maximum number of entry-side rejection records kept for diagnostics.
///
/// Continuous rejections rotate the bounded record set instead of growing
/// memory without bound; the oldest record is dropped first.
pub const MAX_ENTRY_REJECTION_RECORDS: usize = 64;

use std::collections::{BTreeMap, VecDeque};
use std::fmt;
use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::atomic::AtomicU64;
use std::sync::{Arc, Mutex, MutexGuard, Weak};
use std::time::Duration;

use nexcab_protocol::message::ServiceRejectCode;
use tokio::net::TcpStream;
use tokio::sync::watch;
use tokio::time::Instant;

use crate::directory_sync::DirectorySyncCoordinator;
use crate::peer::PeerManager;
use crate::services::ServiceRegistry;
use crate::session::NegotiatedSession;

use super::listener::{ListenerRegistry, MappingKey};

pub(super) type SourceRevisions = BTreeMap<(String, String), u64>;
pub(super) type MappingStamps = BTreeMap<MappingKey, (u64, u64)>;

/// Owner-side admission or upstream failure mapped to a wire rejection code.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum TcpAdmitError {
    /// No active inbound grant matches, the grant was revoked or the entry is
    /// not effectively shared.
    Unauthorized,
    /// The entry does not exist in the current local snapshot or is not a
    /// `tcp_port` entry.
    NotFound,
    /// Session generation is not current or session state failed re-verification.
    Unavailable,
    /// Owner per-service or global TCP connection budget is exhausted.
    Overloaded,
}

impl TcpAdmitError {
    pub(super) fn reject_code(self) -> ServiceRejectCode {
        match self {
            Self::Unauthorized => ServiceRejectCode::Unauthorized,
            Self::NotFound => ServiceRejectCode::NotFound,
            Self::Unavailable => ServiceRejectCode::Unavailable,
            Self::Overloaded => ServiceRejectCode::Overloaded,
        }
    }
}

/// Future returned by an upstream dialer.
pub(super) type DialFuture = Pin<Box<dyn Future<Output = io::Result<TcpStream>> + Send>>;

/// Loopback upstream dialer used by owner step 5.7.
///
/// Production uses the operating system TCP connect; tests substitute a
/// deterministic dialer to hold or fail the dial.
pub(super) trait UpstreamDialer: Send + Sync {
    fn dial(&self, addr: SocketAddr) -> DialFuture;
}

struct LoopbackDialer;

impl UpstreamDialer for LoopbackDialer {
    fn dial(&self, addr: SocketAddr) -> DialFuture {
        Box::pin(TcpStream::connect(addr))
    }
}

/// Entry-side tunnel record enabling session-close cancellation.
struct EntryTunnelRecord {
    grant_id: String,
    entry_id: String,
    grace: Option<Instant>,
    peer: String,
    generation: u64,
    cancel: watch::Sender<bool>,
}

/// Tracked Ready session state used for generation fences and entry gating.
#[derive(Debug, Clone)]
struct SessionState {
    generation: u64,
    negotiated: NegotiatedSession,
}

/// Owner-side lease record registered before any reply write.
struct LeaseRecord {
    peer: String,
    grant_id: String,
    epoch: u64,
    entry_id: String,
    generation: u64,
    cancel: watch::Sender<bool>,
    /// Grace deadline set when a revocation or entry change captures the lease.
    grace: Arc<Mutex<Option<Instant>>>,
}

impl fmt::Debug for LeaseRecord {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("LeaseRecord")
            .field("peer", &self.peer)
            .field("grant_id", &self.grant_id)
            .field("epoch", &self.epoch)
            .field("entry_id", &self.entry_id)
            .field("generation", &self.generation)
            .finish_non_exhaustive()
    }
}

/// Active owner-side lease guard: holds both budget permits and the lease
/// record entry.
///
/// Dropping the guard removes the lease record and releases the permits
/// exactly once; callers close the channel/upstream before dropping it so the
/// lease remains in the cancellation set until the channel is closed.
pub struct TcpLease {
    coordinator: Arc<TcpCoordinator>,
    id: u64,
    permit: Option<TcpPermit>,
    peer: String,
    grant_id: String,
    epoch: u64,
    entry_id: String,
    generation: u64,
    cancel: watch::Receiver<bool>,
    grace: Arc<Mutex<Option<Instant>>>,
}

impl fmt::Debug for TcpLease {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("TcpLease")
            .field("id", &self.id)
            .field("peer", &self.peer)
            .field("grant_id", &self.grant_id)
            .field("epoch", &self.epoch)
            .field("entry_id", &self.entry_id)
            .field("generation", &self.generation)
            .finish_non_exhaustive()
    }
}

impl TcpLease {
    /// Lease identifier within the coordinator.
    pub fn id(&self) -> u64 {
        self.id
    }

    /// Caller node id (authenticated peer).
    pub fn peer(&self) -> &str {
        &self.peer
    }

    /// Grant id bound to the lease.
    pub fn grant_id(&self) -> &str {
        &self.grant_id
    }

    /// Local persistent epoch of the inbound edge at admission time.
    pub fn epoch(&self) -> u64 {
        self.epoch
    }

    /// Registered entry id admitted for this connection.
    pub fn entry_id(&self) -> &str {
        &self.entry_id
    }

    /// Session generation at admission time.
    pub fn generation(&self) -> u64 {
        self.generation
    }

    /// Forced-cancellation receiver signalled when the grace deadline fires.
    pub fn cancel_receiver(&self) -> watch::Receiver<bool> {
        self.cancel.clone()
    }

    fn grace_deadline(&self) -> Option<Instant> {
        *self
            .grace
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }
}

impl Drop for TcpLease {
    fn drop(&mut self) {
        if let Ok(mut leases) = self.coordinator.leases.lock() {
            leases.remove(&self.id);
        }
        // Dropping the permit releases the global and per-service budget once.
        let _ = self.permit.take();
    }
}

/// Cross-node TCP forwarding coordinator for one daemon node.
pub struct TcpCoordinator {
    local_node_id: String,
    directory_sync: Arc<DirectorySyncCoordinator>,
    registry: Arc<ServiceRegistry>,
    peers: Mutex<Option<PeerManager>>,
    limits: TcpLimits,
    budget: Arc<budget::TcpBudget>,
    leases: Mutex<BTreeMap<u64, LeaseRecord>>,
    next_lease: AtomicU64,
    entry_tunnels: Mutex<BTreeMap<u64, EntryTunnelRecord>>,
    next_entry_tunnel: AtomicU64,
    sessions: Mutex<BTreeMap<String, SessionState>>,
    /// Single admission/event lock shared across all peers on the owner side.
    admission_lock: Mutex<()>,
    revoked_inbound: Mutex<BTreeMap<String, BTreeMap<String, u64>>>,
    entry_rejections: Mutex<VecDeque<EntryRejection>>,
    grace_changes: watch::Sender<u64>,
    invalidated_sources: Mutex<SourceRevisions>,
    invalidated_entries: Mutex<BTreeMap<MappingKey, u64>>,
    mapping_listeners: Mutex<Weak<ListenerRegistry>>,
    pub(super) active_mappings: Mutex<MappingStamps>,
    dialer: Arc<dyn UpstreamDialer>,
}

impl fmt::Debug for TcpCoordinator {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("TcpCoordinator")
            .field("local_node_id", &self.local_node_id)
            .field("limits", &self.limits)
            .field("in_flight", &self.in_flight())
            .finish_non_exhaustive()
    }
}

impl TcpCoordinator {
    /// Creates a coordinator using default TCP limits.
    pub fn new(
        local_node_id: impl Into<String>,
        directory_sync: Arc<DirectorySyncCoordinator>,
        registry: Arc<ServiceRegistry>,
    ) -> Self {
        Self::with_limits(
            local_node_id,
            directory_sync,
            registry,
            TcpLimits::default(),
        )
    }

    /// Creates a coordinator with explicit TCP limits.
    pub fn with_limits(
        local_node_id: impl Into<String>,
        directory_sync: Arc<DirectorySyncCoordinator>,
        registry: Arc<ServiceRegistry>,
        limits: TcpLimits,
    ) -> Self {
        let normalized = limits.normalized();
        Self::with_dialer(
            local_node_id,
            directory_sync,
            registry,
            normalized,
            Arc::new(LoopbackDialer),
        )
    }

    fn with_dialer(
        local_node_id: impl Into<String>,
        directory_sync: Arc<DirectorySyncCoordinator>,
        registry: Arc<ServiceRegistry>,
        limits: TcpLimits,
        dialer: Arc<dyn UpstreamDialer>,
    ) -> Self {
        let limits = limits.normalized();
        Self {
            local_node_id: local_node_id.into(),
            directory_sync,
            registry,
            peers: Mutex::new(None),
            budget: Arc::new(budget::TcpBudget::new(limits.clone())),
            limits,
            leases: Mutex::new(BTreeMap::new()),
            next_lease: AtomicU64::new(1),
            entry_tunnels: Mutex::new(BTreeMap::new()),
            next_entry_tunnel: AtomicU64::new(1),
            sessions: Mutex::new(BTreeMap::new()),
            admission_lock: Mutex::new(()),
            revoked_inbound: Mutex::new(BTreeMap::new()),
            entry_rejections: Mutex::new(VecDeque::new()),
            grace_changes: watch::channel(0).0,
            invalidated_sources: Mutex::new(BTreeMap::new()),
            invalidated_entries: Mutex::new(BTreeMap::new()),
            mapping_listeners: Mutex::new(Weak::new()),
            active_mappings: Mutex::new(BTreeMap::new()),
            dialer,
        }
    }

    /// Attaches the peer manager used to open outbound business channels.
    pub fn attach_peer_manager(&self, peers: &PeerManager) {
        if let Ok(mut slot) = self.peers.lock() {
            *slot = Some(peers.clone());
        }
    }

    /// Returns the local node id.
    pub fn local_node_id(&self) -> &str {
        &self.local_node_id
    }

    /// Returns the active TCP forwarding limits.
    pub fn limits(&self) -> &TcpLimits {
        &self.limits
    }

    /// Returns the configured revocation grace period.
    pub fn grace_period(&self) -> Duration {
        self.limits.revocation_grace
    }

    /// Records that the peer session became Ready at `generation`.
    pub fn on_session_ready(&self, peer: &str, generation: u64, negotiated: &NegotiatedSession) {
        let _admission = self.lock_admission();
        self.sessions.lock().expect("tcp sessions").insert(
            peer.to_owned(),
            SessionState {
                generation,
                negotiated: negotiated.clone(),
            },
        );
    }

    /// Clears the session fence when the matching generation closed.
    ///
    /// Entry-side tunnels and owner leases on the closing generation are
    /// cancelled so their connections and permits can be released.
    pub fn on_session_closed(&self, peer: &str, generation: u64) {
        let _admission = self.lock_admission();
        let mut sessions = self.sessions.lock().expect("tcp sessions");
        if sessions
            .get(peer)
            .is_some_and(|state| state.generation == generation)
        {
            sessions.remove(peer);
        }
        drop(sessions);
        let tunnels = self.entry_tunnels.lock().expect("tcp entry tunnels");
        for record in tunnels.values() {
            if record.peer == peer && record.generation == generation {
                record.cancel.send_replace(true);
            }
        }
        drop(tunnels);
        let leases = self.leases.lock().expect("tcp leases");
        for record in leases.values() {
            if record.peer == peer && record.generation == generation {
                record.cancel.send_replace(true);
            }
        }
    }

    /// Number of currently held entry-side tunnels (diagnostics).
    pub fn entry_tunnels(&self) -> usize {
        self.entry_tunnels
            .lock()
            .map(|tunnels| tunnels.len())
            .unwrap_or(0)
    }

    /// Returns whether `peer` currently has a Ready session at `generation`.
    pub fn generation_is_current(&self, peer: &str, generation: u64) -> bool {
        self.sessions
            .lock()
            .expect("tcp sessions")
            .get(peer)
            .is_some_and(|state| state.generation == generation)
    }

    /// Returns the negotiated session state for `peer`, if Ready.
    pub fn session_negotiated(&self, peer: &str) -> Option<NegotiatedSession> {
        self.sessions
            .lock()
            .expect("tcp sessions")
            .get(peer)
            .map(|state| state.negotiated.clone())
    }

    /// Number of currently held owner-side TCP leases.
    pub fn in_flight(&self) -> usize {
        self.leases.lock().map(|leases| leases.len()).unwrap_or(0)
    }

    /// Returns `(total_in_flight, max_per_service_in_flight)` budget usage.
    pub fn budget_usage(&self) -> (usize, usize) {
        self.budget.snapshot()
    }

    /// Returns an in-flight owner lease record for diagnostics.
    pub fn lease_record(&self, id: u64) -> Option<(String, String, u64, String, u64)> {
        self.leases.lock().ok().and_then(|leases| {
            leases.get(&id).map(|record| {
                (
                    record.peer.clone(),
                    record.grant_id.clone(),
                    record.epoch,
                    record.entry_id.clone(),
                    record.generation,
                )
            })
        })
    }

    /// Records on the entry node a rejection code received from an owner.
    ///
    /// Retention is bounded by [`MAX_ENTRY_REJECTION_RECORDS`]: the oldest
    /// record is dropped first when the set is full, so continuous rejections
    /// cannot grow memory without bound.
    pub(super) fn record_entry_rejection(
        &self,
        peer: &str,
        entry_id: &str,
        code: ServiceRejectCode,
    ) {
        let mut rejections = self.entry_rejections.lock().expect("tcp entry rejections");
        if rejections.len() >= MAX_ENTRY_REJECTION_RECORDS {
            rejections.pop_front();
        }
        rejections.push_back(EntryRejection {
            peer: peer.to_owned(),
            entry_id: entry_id.to_owned(),
            code,
        });
    }

    /// Returns a bounded snapshot of the entry-side rejection diagnostics.
    pub fn entry_rejections(&self) -> Vec<EntryRejection> {
        self.entry_rejections
            .lock()
            .expect("tcp entry rejections")
            .iter()
            .cloned()
            .collect()
    }

    /// Locks the single cross-peer admission/event lock.
    pub(crate) fn lock_admission(&self) -> MutexGuard<'_, ()> {
        self.admission_lock
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    /// Returns whether `grant_id` is in the revoked inbound fence for `peer`.
    pub(super) fn is_revoked_inbound(&self, peer: &str, grant_id: &str) -> bool {
        self.revoked_inbound
            .lock()
            .expect("revoked tcp grants")
            .get(peer)
            .is_some_and(|grants| grants.contains_key(grant_id))
    }

    /// Publishes a revoked inbound grant fence and captures affected leases.
    ///
    /// Runs under the same admission lock that orders admission sections: the
    /// revoked fence is visible to later admissions before the lock is
    /// released, and every lease already registered on the `(peer, grant_id,
    /// old_epoch)` edge is captured (its grace deadline is set to `t0 +
    /// revocation_grace`). Capture is not cancellation: callers (the
    /// revocation integration stage) are responsible for signalling
    /// [`TcpCoordinator::force_cancel_captured`] at the grace deadline.
    pub fn publish_inbound_revocation(
        &self,
        peer: &str,
        grant_id: &str,
        old_epoch: u64,
        t0: Instant,
    ) -> Vec<u64> {
        let _lock = self.lock_admission();
        self.publish_inbound_revocation_locked(peer, grant_id, old_epoch, t0)
    }

    pub(crate) fn publish_inbound_revocation_locked(
        &self,
        peer: &str,
        grant_id: &str,
        old_epoch: u64,
        t0: Instant,
    ) -> Vec<u64> {
        {
            let mut revoked = self.revoked_inbound.lock().expect("revoked tcp grants");
            revoked
                .entry(peer.to_owned())
                .or_default()
                .insert(grant_id.to_owned(), old_epoch.saturating_add(1));
        }
        let deadline = t0 + self.limits.revocation_grace;
        self.capture_leases(deadline, |record| {
            record.peer == peer && record.grant_id == grant_id && record.epoch == old_epoch
        })
    }

    /// Captures leases bound to `entry_id` across all peers on an entry change.
    ///
    /// Must be called under the admission lock after the new registry snapshot
    /// is published (the caller holds [`TcpCoordinator::lock_admission`] or
    /// uses this method which takes the lock itself). Capture sets the grace
    /// deadline; forced cancellation and closing follow at the deadline.
    pub fn publish_entry_change(&self, entry_id: &str, t0: Instant) -> Vec<u64> {
        let _lock = self.lock_admission();
        self.publish_entry_change_locked(entry_id, t0)
    }

    pub(crate) fn publish_entry_change_locked(&self, entry_id: &str, t0: Instant) -> Vec<u64> {
        let deadline = t0 + self.limits.revocation_grace;
        self.capture_leases(deadline, |record| record.entry_id == entry_id)
    }

    pub(crate) fn schedule_captured(
        &self,
        ids: &[u64],
        _t0: Instant,
    ) -> Option<std::time::Instant> {
        let leases = self.leases.lock().expect("tcp leases");
        let entries = self.entry_tunnels.lock().expect("tcp entry tunnels");
        let deadline = ids
            .iter()
            .filter_map(|id| {
                if let Some(record) = leases.get(id) {
                    *record.grace.lock().unwrap_or_else(|p| p.into_inner())
                } else {
                    entries.get(id).and_then(|record| record.grace)
                }
            })
            .min();
        if deadline.is_some() {
            self.grace_changes
                .send_modify(|revision| *revision = revision.wrapping_add(1));
        }
        deadline.map(Instant::into_std)
    }

    pub(super) fn attach_mapping_listeners(&self, listeners: &Arc<ListenerRegistry>) {
        *self
            .mapping_listeners
            .lock()
            .expect("tcp mapping listeners") = Arc::downgrade(listeners);
    }

    fn mapping_listeners(&self) -> Option<Arc<ListenerRegistry>> {
        self.mapping_listeners
            .lock()
            .expect("tcp mapping listeners")
            .upgrade()
    }

    pub(super) fn admit_mapping_listener(&self, key: &MappingKey, stamp: (u64, u64)) {
        let _admission = self.lock_admission();
        let Some(listeners) = self.mapping_listeners() else {
            return;
        };
        let mut active = self.active_mappings.lock().expect("tcp active mappings");
        if self.mapping_revision(key) != stamp {
            active.remove(key);
            listeners.begin_remove(key);
        } else if listeners.active_port(key).is_some() {
            active.insert(key.clone(), stamp);
        }
    }

    fn retire_mapping_listeners(&self, matches: impl Fn(&MappingKey) -> bool) {
        self.active_mappings
            .lock()
            .expect("tcp active mappings")
            .retain(|key, _| !matches(key));
        if let Some(listeners) = self.mapping_listeners() {
            for listener in listeners.active() {
                if matches(&listener.key) {
                    listeners.begin_remove(&listener.key);
                }
            }
        }
    }

    pub(super) fn invalidated_sources(&self) -> SourceRevisions {
        self.invalidated_sources
            .lock()
            .expect("tcp invalidations")
            .clone()
    }

    pub(super) fn mapping_revision(&self, key: &MappingKey) -> (u64, u64) {
        let source = self
            .invalidated_sources
            .lock()
            .expect("tcp invalidations")
            .get(&(key.source_node_id.clone(), key.grant_id.clone()))
            .copied()
            .unwrap_or_default();
        let entry = self
            .invalidated_entries
            .lock()
            .expect("tcp entry invalidations")
            .get(key)
            .copied()
            .unwrap_or_default();
        (source, entry)
    }

    pub(super) fn invalidated_entries(&self) -> BTreeMap<MappingKey, u64> {
        self.invalidated_entries
            .lock()
            .expect("tcp entry invalidations")
            .clone()
    }

    pub(crate) fn invalidate_remote_entries_locked(
        &self,
        peer: &str,
        grant_id: &str,
        entries: &[String],
    ) {
        if entries.is_empty() {
            return;
        }
        {
            let mut revisions = self
                .invalidated_entries
                .lock()
                .expect("tcp entry invalidations");
            for entry in entries {
                let revision = revisions
                    .entry(MappingKey::for_grant(peer, entry, grant_id))
                    .or_default();
                *revision = revision.saturating_add(1);
            }
        }
        self.retire_mapping_listeners(|key| {
            key.source_node_id == peer
                && key.grant_id == grant_id
                && entries.contains(&key.entry_id)
        });
    }

    pub(crate) fn publish_outbound_revocation_locked(
        &self,
        peer: &str,
        grant_id: &str,
        t0: Instant,
    ) -> Vec<u64> {
        self.invalidated_sources
            .lock()
            .expect("tcp invalidations")
            .entry((peer.to_owned(), grant_id.to_owned()))
            .or_insert(1);
        self.retire_mapping_listeners(|key| key.source_node_id == peer && key.grant_id == grant_id);
        self.directory_sync.notify_projection_change();
        self.capture_entries(t0 + self.limits.revocation_grace, |record| {
            record.peer == peer && record.grant_id == grant_id
        })
    }

    pub(crate) fn publish_remote_entries_locked(
        &self,
        peer: &str,
        grant_id: &str,
        entries: &[String],
    ) {
        let t0 = Instant::now();
        let ids = self.capture_entries(t0 + self.limits.revocation_grace, |record| {
            record.peer == peer
                && record.grant_id == grant_id
                && !entries.contains(&record.entry_id)
        });
        self.schedule_captured(&ids, t0);
    }

    fn capture_entries(
        &self,
        deadline: Instant,
        predicate: impl Fn(&EntryTunnelRecord) -> bool,
    ) -> Vec<u64> {
        let mut tunnels = self.entry_tunnels.lock().expect("tcp entry tunnels");
        let mut captured = Vec::new();
        for (id, record) in tunnels.iter_mut() {
            if predicate(record) {
                record.grace.get_or_insert(deadline);
                captured.push(*id);
            }
        }
        captured
    }

    pub(crate) fn subscribe_grace(&self) -> watch::Receiver<u64> {
        self.grace_changes.subscribe()
    }

    pub(crate) fn next_grace_deadline(&self) -> Option<Instant> {
        self.leases
            .lock()
            .expect("tcp leases")
            .values()
            .filter(|record| !*record.cancel.borrow())
            .filter_map(|record| {
                *record
                    .grace
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner())
            })
            .chain(
                self.entry_tunnels
                    .lock()
                    .expect("tcp entry tunnels")
                    .values()
                    .filter(|record| !*record.cancel.borrow())
                    .filter_map(|record| record.grace),
            )
            .min()
    }

    pub(crate) fn cancel_expired_grace(&self) {
        let now = Instant::now();
        for record in self
            .entry_tunnels
            .lock()
            .expect("tcp entry tunnels")
            .values()
        {
            if record.grace.is_some_and(|deadline| deadline <= now) {
                record.cancel.send_replace(true);
            }
        }
        for record in self.leases.lock().expect("tcp leases").values() {
            if record
                .grace
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .is_some_and(|deadline| deadline <= now)
            {
                record.cancel.send_replace(true);
            }
        }
    }

    fn capture_leases(
        &self,
        deadline: Instant,
        predicate: impl Fn(&LeaseRecord) -> bool,
    ) -> Vec<u64> {
        let leases = self.leases.lock().expect("tcp leases");
        let mut captured = Vec::new();
        for (id, record) in leases.iter() {
            if predicate(record) {
                let mut grace = record
                    .grace
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                if grace.is_none() {
                    *grace = Some(deadline);
                }
                captured.push(*id);
            }
        }
        captured
    }

    /// Signals forced cancellation for one still-registered lease.
    ///
    /// Returns `true` when the lease was still present in the lease set.
    pub fn cancel_lease(&self, id: u64) -> bool {
        let leases = self.leases.lock().expect("tcp leases");
        let Some(record) = leases.get(&id) else {
            return false;
        };
        record.cancel.send_replace(true);
        true
    }

    /// Signals forced cancellation for all still-registered captured leases.
    ///
    /// Leases that already finished are skipped; returns how many were
    /// signalled.
    pub fn force_cancel_captured(&self, ids: &[u64]) -> usize {
        let leases = self.leases.lock().expect("tcp leases");
        let mut cancelled = 0usize;
        for id in ids {
            if let Some(record) = leases.get(id) {
                record.cancel.send_replace(true);
                cancelled += 1;
            }
        }
        cancelled
    }
}
