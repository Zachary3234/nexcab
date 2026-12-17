//! CAB-014 cross-node HTTP invocation coordinator.
//!
//! The entry node routes `/api/node:{node_ref}/{path...}` requests to the
//! owner node over one SSH business channel per invocation. The owner node
//! independently re-verifies the active inbound grant, the shared registered
//! entry and the session generation, returns a one-time `service.accept` or
//! `service.reject` reply, and then serves raw HTTP/1.1 bytes on the same
//! channel.
//!
//! Invariants:
//! - Admission re-checks the current inbound `(grant_id, epoch)`, the current
//!   session generation and the current local registry snapshot; health views
//!   never participate in admission.
//! - Every accepted invocation holds an `InvocationLease` with one global and
//!   one per-service budget permit; dropping or cancelling the channel releases
//!   both permits and removes the lease.
//! - Requests beyond the in-flight budget queue only while both global and
//!   per-service queue slots are available, for at most the queue timeout, and
//!   otherwise fail immediately with `overloaded` (HTTP 503).

use std::collections::BTreeMap;
use std::fmt;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use nexcab_core::{EndpointType, RouteSnapshot, Visibility};
use nexcab_gateway::{
    BoxBody, GatewayResolution, OwnerForwardPolicy, RemoteNodeRouter, RemoteRouteError,
    RemoteStream, RequestMeta, forward_owner_request_with_policy, plain_error_response,
    route_request, serve_authorized_stream,
};
use nexcab_protocol::node_message::{
    NodeMessage, ServiceAccept, ServiceInvoke, ServiceReject, ServiceRejectCode,
};
use tokio::io::AsyncWriteExt;
use tokio::sync::Notify;
use tokio::sync::watch;

use crate::directory_sync::DirectorySyncCoordinator;
use crate::peer::PeerManager;
use crate::services::ServiceRegistry;
use crate::session::{read_node_message, write_node_message};

/// Default per-service in-flight invocation budget.
pub const DEFAULT_PER_SERVICE_IN_FLIGHT: usize = 16;
/// Default global in-flight invocation budget.
pub const DEFAULT_GLOBAL_IN_FLIGHT: usize = 128;
/// Default per-service queued invocation budget.
pub const DEFAULT_PER_SERVICE_QUEUE: usize = 16;
/// Default global queued invocation budget.
pub const DEFAULT_GLOBAL_QUEUE: usize = 128;
/// Default queue deadline before an invocation is refused.
pub const DEFAULT_QUEUE_TIMEOUT: Duration = Duration::from_secs(1);
/// Default deadline for owner admission acceptance on a business channel.
pub const DEFAULT_ACCEPT_TIMEOUT: Duration = Duration::from_secs(10);
/// Default owner-side upstream connect deadline (5 seconds).
pub const DEFAULT_CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
/// Default no-progress timeout across the service channel (60 seconds).
pub const DEFAULT_NO_PROGRESS_TIMEOUT: Duration = Duration::from_secs(60);
/// Default grace period after a revocation commit before forced cancellation.
pub const DEFAULT_REVOCATION_GRACE: Duration = Duration::from_secs(5);

/// Configurable invocation limits.
///
/// All values are positive; per-service in-flight and queue limits are clamped
/// to at most half of the corresponding global limit so one failing service
/// cannot exhaust the whole node budget.
#[derive(Debug, Clone)]
pub struct InvocationLimits {
    /// In-flight invocations allowed for one service entry.
    pub per_service_in_flight: usize,
    /// In-flight invocations allowed across the node.
    pub global_in_flight: usize,
    /// Queued invocations allowed for one service entry.
    pub per_service_queue: usize,
    /// Queued invocations allowed across the node.
    pub global_queue: usize,
    /// Maximum time a queued invocation waits for a permit.
    pub queue_timeout: Duration,
    /// Maximum time the entry node waits for `service.accept`/`reject`.
    pub accept_timeout: Duration,
    /// Maximum time the owner spends connecting to its local upstream.
    pub connect_timeout: Duration,
    /// Maximum time without request/response progress before failing the call.
    pub no_progress_timeout: Duration,
    /// Grace period between a revocation commit (t0) and forced cancellation of
    /// leases admitted before the revocation.
    pub revocation_grace: Duration,
}

impl Default for InvocationLimits {
    fn default() -> Self {
        Self {
            per_service_in_flight: DEFAULT_PER_SERVICE_IN_FLIGHT,
            global_in_flight: DEFAULT_GLOBAL_IN_FLIGHT,
            per_service_queue: DEFAULT_PER_SERVICE_QUEUE,
            global_queue: DEFAULT_GLOBAL_QUEUE,
            queue_timeout: DEFAULT_QUEUE_TIMEOUT,
            accept_timeout: DEFAULT_ACCEPT_TIMEOUT,
            connect_timeout: DEFAULT_CONNECT_TIMEOUT,
            no_progress_timeout: DEFAULT_NO_PROGRESS_TIMEOUT,
            revocation_grace: DEFAULT_REVOCATION_GRACE,
        }
    }
}

impl InvocationLimits {
    fn normalized(mut self) -> Self {
        self.global_in_flight = self.global_in_flight.max(1);
        self.per_service_in_flight = self
            .per_service_in_flight
            .clamp(1, (self.global_in_flight / 2).max(1));
        self.global_queue = self.global_queue.max(1);
        self.per_service_queue = self
            .per_service_queue
            .clamp(1, (self.global_queue / 2).max(1));
        if self.queue_timeout.is_zero() {
            self.queue_timeout = DEFAULT_QUEUE_TIMEOUT;
        }
        if self.accept_timeout.is_zero() {
            self.accept_timeout = DEFAULT_ACCEPT_TIMEOUT;
        }
        if self.connect_timeout.is_zero() {
            self.connect_timeout = DEFAULT_CONNECT_TIMEOUT;
        }
        if self.no_progress_timeout.is_zero() {
            self.no_progress_timeout = DEFAULT_NO_PROGRESS_TIMEOUT;
        }
        if self.revocation_grace.is_zero() {
            self.revocation_grace = DEFAULT_REVOCATION_GRACE;
        }
        self
    }
}

/// Owner admission failure or budget rejection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AdmitError {
    /// No active inbound grant matches, or the service is not shared.
    Unauthorized,
    /// No registered shared HTTP entry matched the registered path.
    NotFound,
    /// The session generation fence is not current.
    Unavailable,
    /// In-flight and queue budgets are exhausted.
    Overloaded,
}

impl AdmitError {
    fn reject_code(self) -> ServiceRejectCode {
        match self {
            Self::Unauthorized => ServiceRejectCode::Unauthorized,
            Self::NotFound => ServiceRejectCode::NotFound,
            Self::Unavailable => ServiceRejectCode::Unavailable,
            Self::Overloaded => ServiceRejectCode::Overloaded,
        }
    }
}

#[derive(Debug, Default, Clone)]
struct ServiceBudget {
    in_flight: usize,
    queued: usize,
}

#[derive(Debug, Default)]
struct BudgetState {
    total_in_flight: usize,
    total_queued: usize,
    per_service: BTreeMap<String, ServiceBudget>,
}

struct InvocationBudget {
    limits: InvocationLimits,
    state: Mutex<BudgetState>,
    notify: Notify,
}

impl InvocationBudget {
    fn new(limits: InvocationLimits) -> Self {
        Self {
            limits,
            state: Mutex::new(BudgetState::default()),
            notify: Notify::new(),
        }
    }

    async fn acquire(
        self: &Arc<Self>,
        service: &str,
        timeout: Duration,
    ) -> Option<InvocationPermit> {
        let deadline = tokio::time::Instant::now() + timeout;
        // Cancellation-safe queue accounting: dropping this future while
        // waiting releases both queue counters through the ticket guard.
        let mut ticket: Option<QueueTicket> = None;
        loop {
            let (granted, overloaded, expired) = {
                let mut state = self.state.lock().expect("invocation budget");
                // A waiter that already queued must not be granted after its
                // deadline even if a permit became available while it was not
                // polled (scheduling delay). Immediate admission (no queue
                // ticket) stays unconditional.
                if ticket.is_some() && tokio::time::Instant::now() >= deadline {
                    (false, false, true)
                } else {
                    let per_service = state.per_service.get(service).cloned().unwrap_or_default();
                    if state.total_in_flight < self.limits.global_in_flight
                        && per_service.in_flight < self.limits.per_service_in_flight
                    {
                        state.total_in_flight += 1;
                        state
                            .per_service
                            .entry(service.to_owned())
                            .or_default()
                            .in_flight += 1;
                        if let Some(mut slot) = ticket.take() {
                            state.total_queued = state.total_queued.saturating_sub(1);
                            if let Some(entry) = state.per_service.get_mut(service) {
                                entry.queued = entry.queued.saturating_sub(1);
                            }
                            slot.counted = false;
                        }
                        (true, false, false)
                    } else if ticket.is_none() {
                        if state.total_queued >= self.limits.global_queue
                            || per_service.queued >= self.limits.per_service_queue
                        {
                            (false, true, false)
                        } else {
                            state.total_queued += 1;
                            state
                                .per_service
                                .entry(service.to_owned())
                                .or_default()
                                .queued += 1;
                            ticket = Some(QueueTicket {
                                budget: Arc::clone(self),
                                service: service.to_owned(),
                                counted: true,
                            });
                            (false, false, false)
                        }
                    } else {
                        (false, false, false)
                    }
                }
            };
            if granted {
                return Some(InvocationPermit {
                    budget: Arc::clone(self),
                    service: service.to_owned(),
                });
            }
            if overloaded || expired {
                return None;
            }
            let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
            if remaining.is_zero() {
                break;
            }
            let wait = remaining.min(Duration::from_millis(10));
            let _ = tokio::time::timeout(wait, self.notify.notified()).await;
        }
        None
    }

    #[cfg(test)]
    fn queued_for(&self, service: &str) -> usize {
        let state = self.state.lock().expect("invocation budget");
        state
            .per_service
            .get(service)
            .map(|entry| entry.queued)
            .unwrap_or(0)
    }

    fn release(&self, service: &str) {
        let mut state = self.state.lock().expect("invocation budget");
        state.total_in_flight = state.total_in_flight.saturating_sub(1);
        if let Some(entry) = state.per_service.get_mut(service) {
            entry.in_flight = entry.in_flight.saturating_sub(1);
        }
        drop(state);
        self.notify.notify_waiters();
    }

    fn snapshot(&self) -> (usize, usize, usize) {
        let state = self.state.lock().expect("invocation budget");
        let service_max = state
            .per_service
            .values()
            .map(|entry| entry.in_flight)
            .max()
            .unwrap_or(0);
        (state.total_in_flight, state.total_queued, service_max)
    }
}

/// RAII guard for one queued wait slot.
///
/// Dropping the guard (normal timeout, explicit break, or future cancellation)
/// releases both the global and per-service queue counters exactly once.
struct QueueTicket {
    budget: Arc<InvocationBudget>,
    service: String,
    counted: bool,
}

impl Drop for QueueTicket {
    fn drop(&mut self) {
        if !self.counted {
            return;
        }
        let mut state = self
            .budget
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        state.total_queued = state.total_queued.saturating_sub(1);
        if let Some(entry) = state.per_service.get_mut(&self.service) {
            entry.queued = entry.queued.saturating_sub(1);
        }
    }
}

/// One held in-flight invocation permit.
struct InvocationPermit {
    budget: Arc<InvocationBudget>,
    service: String,
}

impl Drop for InvocationPermit {
    fn drop(&mut self) {
        self.budget.release(&self.service);
    }
}

/// Admission lease for one in-flight invocation.
///
/// Dropping the lease releases both budget permits and removes the in-flight
/// record, which makes cancellation cleanup idempotent.
pub struct InvocationLease {
    coordinator: Arc<InvocationCoordinator>,
    id: u64,
    permit: Option<InvocationPermit>,
    peer: String,
    grant_id: String,
    epoch: u64,
    entry_id: String,
    generation: u64,
    snapshot: Arc<RouteSnapshot>,
    cancel: watch::Receiver<bool>,
}

impl fmt::Debug for InvocationLease {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("InvocationLease")
            .field("id", &self.id)
            .field("peer", &self.peer)
            .field("entry_id", &self.entry_id)
            .field("generation", &self.generation)
            .field("epoch", &self.epoch)
            .finish_non_exhaustive()
    }
}

impl InvocationLease {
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

    /// Fixed registered entry id admitted for this invocation.
    pub fn entry_id(&self) -> &str {
        &self.entry_id
    }

    /// Session generation at admission time.
    pub fn generation(&self) -> u64 {
        self.generation
    }

    /// Forced-cancellation receiver signalled when a revocation grace timer
    /// expires for this lease.
    pub fn cancel_receiver(&self) -> watch::Receiver<bool> {
        self.cancel.clone()
    }
}

impl Drop for InvocationLease {
    fn drop(&mut self) {
        if let Ok(mut leases) = self.coordinator.leases.lock() {
            leases.remove(&self.id);
        }
        let _ = self.permit.take();
    }
}

/// Cross-node invocation coordinator for one daemon node.
pub struct InvocationCoordinator {
    local_node_id: String,
    directory_sync: Arc<DirectorySyncCoordinator>,
    registry: Arc<ServiceRegistry>,
    peers: Mutex<Option<PeerManager>>,
    limits: InvocationLimits,
    budget: Arc<InvocationBudget>,
    leases: Mutex<BTreeMap<u64, LeaseRecord>>,
    next_lease: AtomicU64,
    generations: Mutex<BTreeMap<String, u64>>,
    /// Per-peer admission/revocation serialization gates.
    gates: Mutex<BTreeMap<String, Arc<Mutex<()>>>>,
    revoked_inbound: Mutex<BTreeMap<String, BTreeMap<String, u64>>>,
    revocations: Mutex<Vec<RevocationSnapshot>>,
    next_revocation: AtomicU64,
}

#[derive(Debug, Clone)]
struct LeaseRecord {
    peer: String,
    grant_id: String,
    epoch: u64,
    entry_id: String,
    generation: u64,
    cancel: watch::Sender<bool>,
}

/// One revoked inbound edge captured when the revocation transaction
/// committed, with the leases admitted on the pre-revocation epoch.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RevokedGrantCapture {
    /// Revoked inbound grant identifier.
    pub grant_id: String,
    /// Epoch bound to leases admitted before the revocation commit.
    pub old_epoch: u64,
    /// Epoch persisted by the revocation transaction.
    pub new_epoch: u64,
    /// Leases admitted on the old epoch when the revocation committed.
    pub lease_ids: Vec<u64>,
}

/// Diagnostic snapshot of one published local revocation.
#[derive(Debug, Clone)]
pub struct RevocationSnapshot {
    /// Monotonic revocation sequence number.
    pub id: u64,
    /// Authenticated caller peer whose inbound grant was revoked.
    pub peer: String,
    /// Captured revoked edges and their lease sets.
    pub grants: Vec<RevokedGrantCapture>,
    /// Configured grace period.
    pub grace: Duration,
    /// Monotonic t0 recorded immediately after the revocation commit.
    pub t0: Instant,
    /// Deadline `t0 + grace`.
    pub deadline: Instant,
    /// Moment the grace timer forced cancellation, if it fired.
    pub fired_at: Option<Instant>,
    /// Lease ids still held and signalled at the deadline.
    pub cancelled_lease_ids: Vec<u64>,
    /// Scheduling error between the deadline and the timer wake-up.
    pub schedule_error: Option<Duration>,
}

/// Result of publishing one revocation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RevocationOutcome {
    /// Monotonic t0 recorded immediately after the commit.
    pub t0: Instant,
    /// Configured grace period.
    pub grace: Duration,
    /// Number of leases captured across all revoked edges.
    pub captured_leases: usize,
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
            gates: Mutex::new(BTreeMap::new()),
            revoked_inbound: Mutex::new(BTreeMap::new()),
            revocations: Mutex::new(Vec::new()),
            next_revocation: AtomicU64::new(1),
        }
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

    fn peer_gate(&self, peer: &str) -> Arc<Mutex<()>> {
        let mut gates = self.gates.lock().expect("revocation gates");
        Arc::clone(
            gates
                .entry(peer.to_owned())
                .or_insert_with(|| Arc::new(Mutex::new(()))),
        )
    }

    async fn acquire_gate(gate: &Mutex<()>) -> std::sync::MutexGuard<'_, ()> {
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

    /// Serializes one revocation commit against admissions for the same peer
    /// only, and publishes the resulting rejection state and grace timer
    /// before that peer's admission gate is released.
    ///
    /// `commit` runs while the gate is held and must return its own result
    /// plus the revoked inbound `(grant_id, pre_revoke_epoch)` pairs. When the
    /// closure returns no revoked inbound edge, nothing is published and the
    /// gate is released immediately; a failed commit simply returns without
    /// publishing any rejection state or timer.
    pub fn commit_revocation<T, F>(
        self: &Arc<Self>,
        peer: &str,
        commit: F,
    ) -> (T, Option<RevocationOutcome>)
    where
        F: FnOnce() -> (T, Vec<(String, u64)>),
    {
        let gate = self.peer_gate(peer);
        let _gate = gate.lock().expect("revocation gate");
        let (value, revoked_inbound) = commit();
        let outcome = if revoked_inbound.is_empty() {
            None
        } else {
            Some(self.publish_revocation(peer, &revoked_inbound))
        };
        (value, outcome)
    }

    fn publish_revocation(
        self: &Arc<Self>,
        peer: &str,
        revoked_inbound: &[(String, u64)],
    ) -> RevocationOutcome {
        // t0: monotonic instant immediately after the revocation commit.
        let t0 = Instant::now();
        let grace = self.limits.revocation_grace;
        let deadline = t0 + grace;

        let captures: Vec<RevokedGrantCapture> = {
            let leases = self.leases.lock().expect("invocation leases");
            revoked_inbound
                .iter()
                .map(|(grant_id, old_epoch)| {
                    let lease_ids: Vec<u64> = leases
                        .iter()
                        .filter(|(_, record)| {
                            record.peer == peer
                                && record.grant_id == *grant_id
                                && record.epoch == *old_epoch
                        })
                        .map(|(id, _)| *id)
                        .collect();
                    RevokedGrantCapture {
                        grant_id: grant_id.clone(),
                        old_epoch: *old_epoch,
                        new_epoch: old_epoch.saturating_add(1),
                        lease_ids,
                    }
                })
                .collect()
        };

        // Publish the rejection state while the admission gate is still held.
        {
            let mut revoked = self.revoked_inbound.lock().expect("revoked grants");
            let peer_entry = revoked.entry(peer.to_owned()).or_default();
            for capture in &captures {
                peer_entry.insert(capture.grant_id.clone(), capture.new_epoch);
            }
        }

        let id = self.next_revocation.fetch_add(1, Ordering::SeqCst);
        let captured_leases: usize = captures.iter().map(|c| c.lease_ids.len()).sum();
        let snapshot = RevocationSnapshot {
            id,
            peer: peer.to_owned(),
            grants: captures.clone(),
            grace,
            t0,
            deadline,
            fired_at: None,
            cancelled_lease_ids: Vec::new(),
            schedule_error: None,
        };
        self.revocations
            .lock()
            .expect("revocation snapshots")
            .push(snapshot);

        // Capture the cancel signal senders under the lease lock so a lease
        // finishing before the deadline is simply skipped.
        let cancel_targets: Vec<(u64, watch::Sender<bool>)> = {
            let leases = self.leases.lock().expect("invocation leases");
            captures
                .iter()
                .flat_map(|capture| capture.lease_ids.iter().map(move |id| (*id, capture)))
                .filter_map(|(id, capture)| {
                    leases.get(&id).and_then(|record| {
                        if record.peer == peer
                            && record.grant_id == capture.grant_id
                            && record.epoch == capture.old_epoch
                        {
                            Some((id, record.cancel.clone()))
                        } else {
                            None
                        }
                    })
                })
                .collect()
        };

        // Schedule the grace timer while the admission gate is still held so
        // no admission can observe published rejection ahead of the deadline.
        let coordinator = Arc::clone(self);
        let peer_owned = peer.to_owned();
        let fallback_targets = cancel_targets.clone();
        let spawn = std::thread::Builder::new()
            .name("nexcab-revoke-grace".to_owned())
            .spawn(move || {
                let now = Instant::now();
                if deadline > now {
                    std::thread::sleep(deadline - now);
                }
                coordinator.fire_grace_cancel(id, peer_owned, deadline, cancel_targets);
            });
        if spawn.is_err() {
            // If no timer thread can be started, cancel immediately rather
            // than leaving leases unbounded past the grace deadline.
            self.fire_grace_cancel(id, peer.to_owned(), deadline, fallback_targets);
        }
        RevocationOutcome {
            t0,
            grace,
            captured_leases,
        }
    }

    fn fire_grace_cancel(
        &self,
        id: u64,
        peer: String,
        deadline: Instant,
        targets: Vec<(u64, watch::Sender<bool>)>,
    ) {
        let fired_at = Instant::now();
        let schedule_error = fired_at.saturating_duration_since(deadline);
        let mut cancelled = Vec::new();
        // Re-check the lease table at the deadline: only leases still bound to
        // the captured ids are cancelled, so completed leases, re-linked
        // grants and later epochs are unaffected.
        let leases = self.leases.lock().expect("invocation leases");
        for (lease_id, sender) in targets {
            let still_matches = leases
                .get(&lease_id)
                .is_some_and(|record| record.peer == peer);
            if still_matches && sender.send(true).is_ok() {
                cancelled.push(lease_id);
            }
        }
        drop(leases);
        let mut snapshots = self.revocations.lock().expect("revocation snapshots");
        if let Some(entry) = snapshots.iter_mut().find(|entry| entry.id == id) {
            entry.fired_at = Some(fired_at);
            entry.cancelled_lease_ids = cancelled;
            entry.schedule_error = Some(schedule_error);
        }
    }

    /// Records that the peer session became Ready at `generation`.
    pub fn on_session_ready(&self, peer: &str, generation: u64) {
        let mut generations = self.generations.lock().expect("invocation generations");
        generations.insert(peer.to_owned(), generation);
    }

    /// Clears the session fence when the matching generation closed.
    pub fn on_session_closed(&self, peer: &str, generation: u64) {
        let mut generations = self.generations.lock().expect("invocation generations");
        if generations.get(peer) == Some(&generation) {
            generations.remove(peer);
        }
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

    /// Verifies generation, active inbound grant, shared visibility and the
    /// registered HTTP entry against the current registry snapshot.
    fn verify_admission(
        &self,
        peer: &str,
        generation: u64,
        grant_id: &str,
        service_path: &str,
    ) -> Result<(String, u64, Arc<RouteSnapshot>), AdmitError> {
        if !self.generation_is_current(peer, generation) {
            return Err(AdmitError::Unavailable);
        }
        let active = self
            .directory_sync
            .active_inbound_relation(peer)
            .map_err(|_| AdmitError::Unavailable)?;
        let Some((active_grant, epoch)) = active else {
            return Err(AdmitError::Unauthorized);
        };
        if active_grant != grant_id {
            return Err(AdmitError::Unauthorized);
        }
        if self
            .revoked_inbound
            .lock()
            .expect("revoked grants")
            .get(peer)
            .is_some_and(|grants| grants.contains_key(grant_id))
        {
            return Err(AdmitError::Unauthorized);
        }
        let snapshot = self.registry.current_snapshot();
        let Some(matched) = snapshot.match_http(service_path) else {
            return Err(AdmitError::NotFound);
        };
        if matched.entry.endpoint_type != EndpointType::HttpPath {
            return Err(AdmitError::NotFound);
        }
        if matched.entry.effective_visibility(matched.group) != Visibility::Shared {
            return Err(AdmitError::Unauthorized);
        }
        if matched.entry.endpoint.as_deref() != Some(service_path) {
            return Err(AdmitError::NotFound);
        }
        Ok((matched.entry.entry_id.clone(), epoch, snapshot))
    }

    /// Owner-side admission: re-verifies grant, generation, shared visibility
    /// and the registered HTTP entry against the current registry snapshot.
    ///
    /// The verification runs both before queueing (fail fast) and again after
    /// a queue wait obtains the budget permit, so changes made while queued
    /// cannot bypass admission. The post-wait snapshot is bound to the lease.
    pub async fn admit(
        self: &Arc<Self>,
        peer: &str,
        generation: u64,
        service_path: &str,
        grant_id: Option<&str>,
    ) -> Result<InvocationLease, AdmitError> {
        let Some(grant_id) = grant_id else {
            return Err(AdmitError::Unauthorized);
        };
        let (requested_entry_id, _, _) =
            self.verify_admission(peer, generation, grant_id, service_path)?;
        let Some(permit) = self
            .budget
            .acquire(&requested_entry_id, self.limits.queue_timeout)
            .await
        else {
            return Err(AdmitError::Overloaded);
        };
        // Re-verify after the queue wait under the admission/revocation gate:
        // registry edits (private/removal) and grant or generation changes
        // while queued must reject and release the just-acquired permit, and
        // a revocation that commits concurrently either captures this lease
        // (admitted before the commit) or rejects it (after the commit).
        // Wait for any in-progress revocation commit for this peer without
        // blocking the async worker thread; once acquired, this peer's
        // revocation state and lease capture are serialized with this
        // admission section. Other peers are unaffected.
        let gate = self.peer_gate(peer);
        let _admission = Self::acquire_gate(&gate).await;
        let (entry_id, epoch, snapshot) =
            match self.verify_admission(peer, generation, grant_id, service_path) {
                Ok(verified) => verified,
                Err(error) => {
                    drop(permit);
                    return Err(error);
                }
            };
        if entry_id != requested_entry_id {
            drop(permit);
            return Err(AdmitError::NotFound);
        }
        let id = self.next_lease.fetch_add(1, Ordering::SeqCst);
        let (cancel_tx, cancel_rx) = watch::channel(false);
        let record = LeaseRecord {
            peer: peer.to_owned(),
            grant_id: grant_id.to_owned(),
            epoch,
            entry_id: entry_id.clone(),
            generation,
            cancel: cancel_tx,
        };
        self.leases
            .lock()
            .expect("invocation leases")
            .insert(id, record);
        Ok(InvocationLease {
            coordinator: Arc::clone(self),
            id,
            permit: Some(permit),
            peer: peer.to_owned(),
            grant_id: grant_id.to_owned(),
            epoch,
            entry_id,
            generation,
            snapshot,
            cancel: cancel_rx,
        })
    }

    /// Serves one inbound business stream on the owner node.
    ///
    /// Sends a one-time `service.accept` or `service.reject` reply after
    /// admission. After accept, only raw HTTP/1.1 bytes flow on the channel:
    /// the owner re-matches the actual request URI against the fixed snapshot
    /// and admitted entry (HTTP 400 on mismatch) and proxies to its upstream.
    pub async fn serve_inbound<S>(
        self: Arc<Self>,
        peer: String,
        generation: u64,
        invoke: ServiceInvoke,
        mut stream: S,
    ) where
        S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
    {
        let grant_id = invoke.grant_id.as_deref();
        if grant_id.is_none() || !is_valid_grant_id(grant_id.unwrap_or_default()) {
            let _ = write_node_message(
                &mut stream,
                &NodeMessage::ServiceReject(ServiceReject {
                    code: ServiceRejectCode::Unauthorized,
                }),
            )
            .await;
            let _ = stream.shutdown().await;
            return;
        }
        let lease = match self
            .admit(&peer, generation, &invoke.service_path, grant_id)
            .await
        {
            Ok(lease) => Arc::new(lease),
            Err(error) => {
                let _ = write_node_message(
                    &mut stream,
                    &NodeMessage::ServiceReject(ServiceReject {
                        code: error.reject_code(),
                    }),
                )
                .await;
                let _ = stream.shutdown().await;
                return;
            }
        };
        let snapshot = lease.snapshot.clone();
        let lease_for_handler = Arc::clone(&lease);
        let policy = OwnerForwardPolicy {
            connect_timeout: self.limits.connect_timeout,
            no_progress_timeout: self.limits.no_progress_timeout,
        };
        let served = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let (_stop_tx, stop_rx) = watch::channel(false);
        let mut cancel_rx = lease.cancel_receiver();
        // Everything after lease registration must be cancel-aware: the
        // grace deadline may arrive while writing/flushing `service.accept`
        // or while awaiting the post-failure `shutdown`, and none of those
        // waits may keep the channel open or the lease/permits held.
        let post_admission = async move {
            if write_node_message(&mut stream, &NodeMessage::ServiceAccept(ServiceAccept {}))
                .await
                .is_err()
            {
                let _ = stream.shutdown().await;
                return;
            }
            let _ = serve_authorized_stream(
                stream,
                move |request| {
                    let snapshot = Arc::clone(&snapshot);
                    let lease = Arc::clone(&lease_for_handler);
                    let policy = policy;
                    let served = Arc::clone(&served);
                    async move {
                        if served.swap(true, Ordering::SeqCst) {
                            return Ok(owner_error_response(400, b"bad request\n"));
                        }
                        let (method, target) = match request.extensions().get::<RequestMeta>() {
                            Some(meta) => (meta.method.clone(), meta.target.clone()),
                            None => (
                                request.method().as_str().to_owned(),
                                request.uri().to_string(),
                            ),
                        };
                        if !target.starts_with('/') {
                            return Ok(owner_error_response(400, b"bad request\n"));
                        }
                        let public_target = format!("/api{target}");
                        match route_request(&snapshot, &method, &public_target) {
                            GatewayResolution::Service(route)
                                if route.entry_id == lease.entry_id =>
                            {
                                Ok(forward_owner_request_with_policy(request, route, policy).await)
                            }
                            GatewayResolution::BadRequest(_)
                            | GatewayResolution::NotFound
                            | GatewayResolution::Service(_) => {
                                Ok(owner_error_response(400, b"bad request\n"))
                            }
                            _ => Ok(owner_error_response(400, b"bad request\n")),
                        }
                    }
                },
                stop_rx,
            )
            .await;
        };
        let mut post_admission = Box::pin(post_admission);
        tokio::select! {
            biased;
            _ = wait_for_cancel(&mut cancel_rx) => {
                // Grace deadline expired (or was already expired): drop the
                // entire post-admission future before polling it, so no
                // accept write starts after the deadline and any pending
                // accept write/flush/shutdown is cancelled immediately. The
                // future owns the stream; dropping it releases the channel,
                // then the lease drop releases permits and the in-flight
                // record.
                drop(post_admission);
            }
            _ = post_admission.as_mut() => {}
        }
        drop(lease);
    }

    fn resolve_node(&self, node_ref: &str) -> Result<String, RemoteRouteError> {
        if is_node_id(node_ref) {
            return Ok(node_ref.to_owned());
        }
        match self.directory_sync.resolve_display_name(node_ref) {
            Ok(Some(node_id)) => Ok(node_id),
            _ => Err(RemoteRouteError::NotFound),
        }
    }

    fn match_remote_entry(
        &self,
        peer: &str,
        service_path: &str,
    ) -> Result<Option<String>, RemoteRouteError> {
        let projection = self
            .directory_sync
            .projection(peer)
            .map_err(|_| RemoteRouteError::Unavailable)?;
        let Some(update) = projection else {
            return Ok(None);
        };
        for entry in &update.entries {
            if entry.service.endpoint_type != nexcab_protocol::node_message::EndpointType::HttpPath
            {
                continue;
            }
            let Some(endpoint) = entry.service.endpoint.as_deref() else {
                continue;
            };
            let matched = if endpoint.ends_with('/') {
                service_path.starts_with(endpoint)
            } else {
                service_path == endpoint
            };
            if matched {
                return Ok(Some(endpoint.to_owned()));
            }
        }
        Ok(None)
    }
}

async fn wait_for_cancel(cancel: &mut watch::Receiver<bool>) {
    let _ = cancel.wait_for(|cancelled| *cancelled).await;
}

fn owner_error_response(status: u16, body: &'static [u8]) -> hyper::Response<BoxBody> {
    plain_error_response(status, body)
}

fn is_node_id(value: &str) -> bool {
    value.len() == 64 && is_valid_grant_id(value)
}

fn is_valid_grant_id(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

impl RemoteNodeRouter for InvocationCoordinator {
    fn open_service<'a>(
        &'a self,
        node_ref: &'a str,
        service_path: &'a str,
    ) -> nexcab_gateway::remote::RemoteOpenFuture<'a> {
        Box::pin(async move {
            let peer = self.resolve_node(node_ref)?;
            let outbound = self
                .directory_sync
                .active_outbound_grant(&peer)
                .map_err(|_| RemoteRouteError::Unavailable)?;
            let Some(grant_id) = outbound else {
                return Err(RemoteRouteError::Unauthorized);
            };
            let Some(registered_path) = self.match_remote_entry(&peer, service_path)? else {
                return Err(RemoteRouteError::NotFound);
            };
            let routable = self
                .directory_sync
                .is_routable(&peer)
                .map_err(|_| RemoteRouteError::Unavailable)?;
            if !routable {
                return Err(RemoteRouteError::Unavailable);
            }
            let Some(peers) = self.peers.lock().ok().and_then(|slot| slot.clone()) else {
                return Err(RemoteRouteError::Unavailable);
            };
            let Some(generation) = peers.current_generation(&peer) else {
                return Err(RemoteRouteError::Unavailable);
            };
            let invoke = ServiceInvoke {
                service_path: registered_path,
                grant_id: Some(grant_id),
            };
            let deadline = tokio::time::Instant::now() + self.limits.accept_timeout;
            let mut stream = match tokio::time::timeout_at(
                deadline,
                peers.open_invoke_stream(&peer, generation, invoke),
            )
            .await
            {
                Ok(Ok(stream)) => stream,
                Ok(Err(_)) => return Err(RemoteRouteError::Unavailable),
                Err(_) => return Err(RemoteRouteError::Deadline),
            };
            let reply =
                match tokio::time::timeout_at(deadline, read_node_message(&mut stream)).await {
                    Ok(Ok(Some((message, _)))) => message,
                    Ok(Ok(None)) | Ok(Err(_)) => return Err(RemoteRouteError::ProtocolError),
                    Err(_) => return Err(RemoteRouteError::Deadline),
                };
            match reply {
                NodeMessage::ServiceAccept(_) => Ok(Box::new(stream) as Box<dyn RemoteStream>),
                NodeMessage::ServiceReject(reject) => Err(match reject.code {
                    ServiceRejectCode::Unauthorized => RemoteRouteError::Unauthorized,
                    ServiceRejectCode::NotFound => RemoteRouteError::NotFound,
                    ServiceRejectCode::Unavailable => RemoteRouteError::Unavailable,
                    ServiceRejectCode::Overloaded => RemoteRouteError::Overloaded,
                    ServiceRejectCode::UpstreamFailure => RemoteRouteError::UpstreamFailure,
                    ServiceRejectCode::ProtocolError => RemoteRouteError::ProtocolError,
                    ServiceRejectCode::Deadline => RemoteRouteError::Deadline,
                }),
                _ => Err(RemoteRouteError::ProtocolError),
            }
        })
    }
}

#[cfg(test)]
mod budget_tests {
    use super::*;

    fn tight_limits(queue_timeout: Duration) -> InvocationLimits {
        InvocationLimits {
            per_service_in_flight: 1,
            global_in_flight: 1,
            per_service_queue: 1,
            global_queue: 1,
            queue_timeout,
            ..InvocationLimits::default()
        }
        .normalized()
    }

    #[tokio::test]
    async fn cancelled_queue_wait_releases_global_and_per_service_counters() {
        let budget = Arc::new(InvocationBudget::new(tight_limits(Duration::from_millis(
            500,
        ))));
        let first = budget
            .acquire("svc-a", Duration::from_millis(50))
            .await
            .expect("first permit");
        assert_eq!(budget.snapshot(), (1, 0, 1));

        let waiter_budget = Arc::clone(&budget);
        let waiter = tokio::spawn(async move {
            waiter_budget
                .acquire("svc-a", Duration::from_millis(500))
                .await
        });
        tokio::time::sleep(Duration::from_millis(15)).await;
        assert_eq!(budget.snapshot(), (1, 1, 1), "waiter queued before cancel");
        assert_eq!(budget.queued_for("svc-a"), 1);

        waiter.abort();
        let _ = waiter.await;
        assert_eq!(
            budget.snapshot(),
            (1, 0, 1),
            "cancelling the waiter must clear total_queued"
        );
        assert_eq!(
            budget.queued_for("svc-a"),
            0,
            "cancelling the waiter must clear per-service queued"
        );

        drop(first);
        assert_eq!(budget.snapshot(), (0, 0, 0));

        // Queue capacity is usable again: a new waiter queues instead of
        // hitting a stale overloaded decision, and acquires once released.
        let holder = budget
            .acquire("svc-a", Duration::from_millis(10))
            .await
            .expect("permit reacquired");
        let waiter_budget = Arc::clone(&budget);
        let waiter = tokio::spawn(async move {
            waiter_budget
                .acquire("svc-a", Duration::from_millis(200))
                .await
        });
        tokio::time::sleep(Duration::from_millis(15)).await;
        assert_eq!(budget.snapshot(), (1, 1, 1));
        drop(holder);
        let acquired = waiter.await.expect("waiter join").expect("permit granted");
        assert_eq!(budget.snapshot().0, 1);
        assert_eq!(budget.snapshot().1, 0);
        drop(acquired);
        assert_eq!(budget.snapshot(), (0, 0, 0));
        assert_eq!(budget.queued_for("svc-a"), 0);
    }

    #[tokio::test]
    async fn queue_deadline_and_release_race_stays_consistent() {
        for iteration in 0..40u64 {
            let budget = Arc::new(InvocationBudget::new(tight_limits(Duration::from_millis(
                8,
            ))));
            let first = budget
                .acquire("svc-a", Duration::from_millis(50))
                .await
                .expect("first permit");
            let waiter_budget = Arc::clone(&budget);
            let waiter = tokio::spawn(async move {
                waiter_budget
                    .acquire("svc-a", Duration::from_millis(8))
                    .await
            });
            tokio::time::sleep(Duration::from_micros(iteration * 250)).await;
            drop(first);
            let acquired = waiter.await.expect("waiter join");
            assert_eq!(
                budget.snapshot().1,
                0,
                "iteration {iteration}: queued cleaned"
            );
            assert_eq!(budget.queued_for("svc-a"), 0);
            match acquired {
                Some(permit) => {
                    assert_eq!(budget.snapshot().0, 1, "iteration {iteration}");
                    drop(permit);
                }
                None => assert_eq!(budget.snapshot().0, 0, "iteration {iteration}"),
            }
            assert_eq!(budget.snapshot(), (0, 0, 0), "iteration {iteration}");
        }
    }

    #[tokio::test]
    async fn expired_queued_waiter_never_receives_late_permit() {
        use std::future::Future;
        use std::task::{Context, Poll, Waker};

        let budget = Arc::new(InvocationBudget::new(tight_limits(Duration::from_millis(
            30,
        ))));
        let first = budget
            .acquire("svc-a", Duration::from_millis(50))
            .await
            .expect("first permit");
        let mut waiter = Box::pin(budget.acquire("svc-a", Duration::from_millis(30)));
        let waker = Waker::noop();
        let mut context = Context::from_waker(waker);
        // First poll without releasing the holder: the waiter queues and pends.
        assert!(matches!(waiter.as_mut().poll(&mut context), Poll::Pending));
        assert_eq!(
            budget.snapshot(),
            (1, 1, 1),
            "waiter queued: (in_flight, queued)"
        );
        assert_eq!(budget.queued_for("svc-a"), 1);

        // Release the holder only after the queue deadline passed while the
        // waiter was not polled (scheduling delay): resuming the waiter must
        // reject instead of granting a late permit.
        drop(first);
        std::thread::sleep(Duration::from_millis(60));
        let resumed = waiter.as_mut().poll(&mut context);
        assert!(
            matches!(resumed, Poll::Ready(None)),
            "expired queued waiter must return None, not a late permit"
        );
        assert_eq!(budget.snapshot(), (0, 0, 0));
        assert_eq!(budget.queued_for("svc-a"), 0);

        // The budget and queue capacity stay usable for a fresh caller.
        let fresh = budget
            .acquire("svc-a", Duration::from_millis(50))
            .await
            .expect("fresh permit after expired waiter");
        assert_eq!(budget.snapshot(), (1, 0, 1));
        drop(fresh);
        assert_eq!(budget.snapshot(), (0, 0, 0));
    }

    #[tokio::test]
    async fn queued_waiter_granted_before_deadline_keeps_counts_balanced() {
        use std::future::Future;
        use std::task::{Context, Poll, Waker};

        let budget = Arc::new(InvocationBudget::new(tight_limits(Duration::from_millis(
            80,
        ))));
        let first = budget
            .acquire("svc-a", Duration::from_millis(50))
            .await
            .expect("first permit");
        let mut waiter = Box::pin(budget.acquire("svc-a", Duration::from_millis(80)));
        let waker = Waker::noop();
        let mut context = Context::from_waker(waker);
        assert!(matches!(waiter.as_mut().poll(&mut context), Poll::Pending));
        assert_eq!(budget.snapshot(), (1, 1, 1));

        // Release before the deadline and resume: the waiter is granted.
        drop(first);
        match waiter.as_mut().poll(&mut context) {
            Poll::Ready(Some(permit)) => {
                assert_eq!(budget.snapshot(), (1, 0, 1));
                assert_eq!(budget.queued_for("svc-a"), 0);
                drop(permit);
            }
            other => panic!(
                "expected permit before deadline, got {:?}",
                other.is_ready()
            ),
        }
        assert_eq!(budget.snapshot(), (0, 0, 0));
        assert_eq!(budget.queued_for("svc-a"), 0);
    }

    #[tokio::test]
    async fn queue_full_rejects_without_leaking_counters() {
        let budget = Arc::new(InvocationBudget::new(tight_limits(Duration::from_millis(
            500,
        ))));
        let first = budget
            .acquire("svc-a", Duration::from_millis(50))
            .await
            .expect("first permit");
        let waiter_budget = Arc::clone(&budget);
        let waiter = tokio::spawn(async move {
            waiter_budget
                .acquire("svc-a", Duration::from_millis(500))
                .await
        });
        tokio::time::sleep(Duration::from_millis(15)).await;
        assert_eq!(budget.snapshot(), (1, 1, 1));
        // Queue is full: an additional acquire fails immediately and does not
        // alter the counters.
        assert!(
            budget
                .acquire("svc-a", Duration::from_millis(500))
                .await
                .is_none()
        );
        assert_eq!(budget.snapshot(), (1, 1, 1));
        assert_eq!(budget.queued_for("svc-a"), 1);
        waiter.abort();
        let _ = waiter.await;
        drop(first);
        assert_eq!(budget.snapshot(), (0, 0, 0));
        assert_eq!(budget.queued_for("svc-a"), 0);
    }
}
