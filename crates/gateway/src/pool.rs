//! Upstream HTTP connection pool (CAB-008/CAB-014, P5).
//!
//! Frozen contract (P5 ruling C, 2026-12-22): the pool manages reusable
//! upstream HTTP(S) connections only on the node that performs the dial.
//! Business flows (cross-node SSH channels) never enter the pool. Each key
//! isolates one upstream connection identity: service entry plus the
//! non-reusable registration authority, plus the caller security domain.
//! Limits are conservative initial values, not SLAs: per service 16 in
//! flight / 2 idle, node-wide 128 in flight / 32 idle shared across the two
//! runtimes, wait queue 16 per service / 128 global with a 1 second cap;
//! pool full or wait timeout map to 503 at the caller. Idle connections are
//! evicted after 30 seconds, idle connections after 5 minutes of total age,
//! and eviction removes the oldest idle entry first.
//!
//! Connection lifecycle rules implemented here:
//!
//! - At most one in-flight request per connection; a connection is returned
//!   to the pool only when the lease is marked clean before drop, the key is
//!   still valid, and both idle budgets allow it. Every other release closes
//!   the connection. Trailer state and framing confirmation are the caller's
//!   responsibility before [`Lease::mark_clean`]; the pool never reuses a
//!   connection the caller did not confirm.
//! - After a queued wait completes, the validity closure is re-checked; an
//!   invalidated key (service removed/disabled, upstream changed, grant or
//!   session revoked) closes idle connections and refuses returns from
//!   in-flight leases.
//! - The first version never retries a request that was handed to the
//!   upstream driver. Inside one acquire, a stale idle entry (the caller's
//!   pre-send probe reports it dead) is discarded and the connection is
//!   re-selected at most once, sharing the caller's deadline. A second stale
//!   entry exhausts the budget and yields [`AcquireError::Stale`]; the caller
//!   may then fall back to a fresh dial outside the pool.
//! - Stop uses the process-level T0: idle connections close immediately,
//!   queued waiters are cancelled, new acquires are refused, and leases
//!   released after stop close instead of returning to the pool. The pool
//!   owns no clock of its own and never extends the shared budget.
//!
//! The pool performs no I/O on pooled streams beyond dropping them; dialing
//! is injected and carries its own connect deadline (local 10s, owner 5s).
//! Admission to a just-invalidated key is the caller's responsibility through
//! the validity closure; the pool guarantees that invalidated connections are
//! never reused or returned.
//!
//! State discipline: every mutation of [`PoolState`] keeps field borrows
//! disjoint through the `MutexGuard`; scalars are read into locals before a
//! `KeyState` borrow starts and written back after it ends.

use std::collections::{HashMap, VecDeque};
use std::future::Future;
use std::io;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use tokio::sync::Notify;

/// Default per-service in-flight cap (frozen initial value).
pub const DEFAULT_PER_SERVICE_IN_FLIGHT: usize = 16;
/// Default per-service idle cap (frozen initial value).
pub const DEFAULT_PER_SERVICE_IDLE: usize = 2;
/// Default node-wide in-flight cap shared across runtimes (frozen initial value).
pub const DEFAULT_GLOBAL_IN_FLIGHT: usize = 128;
/// Default node-wide idle cap (frozen initial value).
pub const DEFAULT_GLOBAL_IDLE: usize = 32;
/// Default per-service wait queue cap (frozen initial value).
pub const DEFAULT_PER_SERVICE_QUEUED: usize = 16;
/// Default node-wide wait queue cap (frozen initial value).
pub const DEFAULT_GLOBAL_QUEUED: usize = 128;
/// Default wait budget before a queued request fails (frozen initial value).
pub const DEFAULT_WAIT_BUDGET: Duration = Duration::from_secs(1);
/// Default idle eviction horizon (frozen initial value).
pub const DEFAULT_IDLE_TIMEOUT: Duration = Duration::from_secs(30);
/// Default total-age eviction horizon for idle entries (frozen initial
/// value). In-flight requests are never age-killed by the pool; long streams
/// stay governed by their own request lifecycle.
pub const DEFAULT_CONNECTION_LIFETIME: Duration = Duration::from_secs(5 * 60);
/// Default reaper scan interval. Lazy take/release checks already enforce
/// the idle horizon exactly; the reaper bounds idle FDs when no request
/// arrives for a key.
pub const DEFAULT_REAP_INTERVAL: Duration = Duration::from_secs(1);
/// Polling granularity for queued waiters, mirroring the invocation budget.
const WAIT_POLL_GRANULARITY: Duration = Duration::from_millis(10);

/// Boxed future produced by an [`UpstreamDialer`].
pub type DialFuture<S> = Pin<Box<dyn Future<Output = io::Result<S>> + Send + 'static>>;

/// Dials one fresh upstream connection for a pool key.
///
/// The dialer owns the connect deadline (local gateway 10 seconds mapped to
/// 502, owner path 5 seconds mapped to 504 on timeout); the pool awaits it
/// inside a reserved in-flight slot and adds no timeout of its own.
pub type UpstreamDialer<S> = Arc<dyn Fn(&PoolKey) -> DialFuture<S> + Send + Sync>;

/// Identity of a pooled upstream connection.
///
/// Frozen key dimensions: service entry ID with its registration authority
/// (an upstream change produces a different authority and therefore a new
/// key; removal/disable invalidates the key), the protocol/trust generation
/// (plain HTTP with OS trust in this round; a future TLS generation extends
/// the key), and the caller security domain.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct PoolKey {
    /// Service entry ID; unique within a node snapshot.
    pub entry_id: String,
    /// Upstream authority (`host:port`), the non-reusable registration
    /// identity of the entry.
    pub authority: String,
    /// Caller security domain of the lease execution context.
    pub domain: CallerDomain,
}

impl PoolKey {
    /// Builds a key for the local gateway request domain.
    pub fn local(entry_id: impl Into<String>, authority: impl Into<String>) -> Self {
        Self {
            entry_id: entry_id.into(),
            authority: authority.into(),
            domain: CallerDomain::Local,
        }
    }
}

/// Caller security domain of a pooled connection.
///
/// The local gateway path only ever uses [`CallerDomain::Local`]. The owner
/// variant carries the frozen peer + grant/epoch + session generation
/// dimensions for CAB-014 owner enablement; until that path is wired, no
/// connection is pooled across terminal users.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum CallerDomain {
    /// Local gateway request domain (trusted loopback entry).
    Local,
    /// Owner-side domain: peer node, inbound `(grant_id, epoch)`, and the
    /// session generation the lease was admitted under.
    Owner {
        /// Peer node ID that owns the upstream service.
        peer_node_id: String,
        /// Inbound grant epoch at admission time.
        grant_epoch: u64,
        /// Ready session generation at admission time.
        session_generation: u64,
    },
}

/// Pool limits. Zero values fall back to the frozen defaults; per-service
/// caps are clamped to their global counterparts.
#[derive(Clone, Debug)]
pub struct PoolLimits {
    /// Concurrent leases per service entry.
    pub per_service_in_flight: usize,
    /// Idle connections kept per service entry.
    pub per_service_idle: usize,
    /// Concurrent leases node-wide across both runtimes.
    pub global_in_flight: usize,
    /// Idle connections kept node-wide.
    pub global_idle: usize,
    /// Queued waiters per service entry.
    pub per_service_queued: usize,
    /// Queued waiters node-wide.
    pub global_queued: usize,
    /// Maximum time a queued request waits for a slot.
    pub wait_budget: Duration,
    /// Idle horizon before an idle connection is evicted.
    pub idle_timeout: Duration,
    /// Total-age horizon for idle connections.
    pub connection_lifetime: Duration,
}

impl Default for PoolLimits {
    fn default() -> Self {
        Self {
            per_service_in_flight: DEFAULT_PER_SERVICE_IN_FLIGHT,
            per_service_idle: DEFAULT_PER_SERVICE_IDLE,
            global_in_flight: DEFAULT_GLOBAL_IN_FLIGHT,
            global_idle: DEFAULT_GLOBAL_IDLE,
            per_service_queued: DEFAULT_PER_SERVICE_QUEUED,
            global_queued: DEFAULT_GLOBAL_QUEUED,
            wait_budget: DEFAULT_WAIT_BUDGET,
            idle_timeout: DEFAULT_IDLE_TIMEOUT,
            connection_lifetime: DEFAULT_CONNECTION_LIFETIME,
        }
    }
}

impl PoolLimits {
    fn normalized(mut self) -> Self {
        let defaults = PoolLimits::default();
        if self.per_service_in_flight == 0 {
            self.per_service_in_flight = defaults.per_service_in_flight;
        }
        if self.per_service_idle == 0 {
            self.per_service_idle = defaults.per_service_idle;
        }
        if self.global_in_flight == 0 {
            self.global_in_flight = defaults.global_in_flight;
        }
        if self.global_idle == 0 {
            self.global_idle = defaults.global_idle;
        }
        if self.per_service_queued == 0 {
            self.per_service_queued = defaults.per_service_queued;
        }
        if self.global_queued == 0 {
            self.global_queued = defaults.global_queued;
        }
        if self.wait_budget.is_zero() {
            self.wait_budget = defaults.wait_budget;
        }
        if self.idle_timeout.is_zero() {
            self.idle_timeout = defaults.idle_timeout;
        }
        if self.connection_lifetime.is_zero() {
            self.connection_lifetime = defaults.connection_lifetime;
        }
        self.per_service_in_flight = self.per_service_in_flight.min(self.global_in_flight);
        self.per_service_idle = self.per_service_idle.min(self.global_idle);
        self.per_service_queued = self.per_service_queued.min(self.global_queued);
        self
    }
}

/// Outcome of a failed or refused pool acquire.
#[derive(Debug)]
pub enum AcquireError {
    /// In-flight budget exhausted and the wait queue is full; caller maps
    /// to 503.
    PoolFull,
    /// Queued request exceeded the wait budget; caller maps to 503.
    WaitTimeout,
    /// The key became invalid (entry removed/disabled, upstream changed, or
    /// grant/session revoked). The caller re-resolves the route instead of
    /// reusing the old key.
    InvalidKey,
    /// The pool was stopped at T0; caller maps to 503 during drain.
    Stopped,
    /// A stale idle entry exhausted the single re-selection budget. The
    /// caller may fall back to a fresh dial outside the pool; no request
    /// byte may have been sent at this point.
    Stale,
    /// Dialing a fresh connection failed. The caller applies its existing
    /// connect-failure mapping (local 502, owner timeout 504).
    Dial(io::Error),
}

impl AcquireError {
    /// Whether the error maps to 503 at the caller.
    pub fn is_unavailable(&self) -> bool {
        matches!(
            self,
            AcquireError::PoolFull | AcquireError::WaitTimeout | AcquireError::Stopped
        )
    }
}

/// RAII guard for a reserved in-flight pool slot.
///
/// Releases the reserved slot on drop unless disarmed. `dial_fresh` arms a
/// guard for the slot reserved in `acquire`; if the dialer future is dropped
/// (cancelled) or fails before a `Lease` is produced, the guard's drop releases
/// the slot instead of leaking it. On success the guard is disarmed because the
/// `Lease` now owns the slot and releases it via `release`.
struct SlotGuard<S> {
    pool: Arc<UpstreamPool<S>>,
    key: PoolKey,
    armed: bool,
}

impl<S> SlotGuard<S> {
    fn new(pool: Arc<UpstreamPool<S>>, key: PoolKey) -> Self {
        Self {
            pool,
            key,
            armed: true,
        }
    }

    /// Take ownership of the slot elsewhere (a `Lease` is being produced).
    fn disarm(&mut self) {
        self.armed = false;
    }
}

impl<S> Drop for SlotGuard<S> {
    fn drop(&mut self) {
        if self.armed {
            self.pool.release_slot(&self.key);
        }
    }
}

/// One checked-out upstream connection.
///
/// The connection is returned to the pool only when [`mark_clean`] is called
/// before drop and the key is still valid with idle budget available; every
/// other path closes it. A lease must never hand the same connection to a
/// second concurrent request.
pub struct Lease<S> {
    pool: Arc<UpstreamPool<S>>,
    key: PoolKey,
    stream: Option<S>,
    clean: bool,
    /// When this connection was first established (dial time).
    /// Carried across reuse so a repeatedly-reused connection still ages
    /// out at `connection_lifetime` instead of resetting on every release.
    created: Instant,
}

impl<S> Lease<S> {
    /// Mutable access to the pooled stream for the single in-flight request.
    pub fn stream_mut(&mut self) -> &mut S {
        self.stream
            .as_mut()
            .expect("lease stream consumed after release")
    }

    /// Confirms the request/response transaction completed cleanly (no
    /// truncation, no I/O error, no early response with unconfirmed upload,
    /// framing confirmed, and per-request trailer state reset by the caller).
    /// Only a clean lease may return to the pool.
    pub fn mark_clean(&mut self) {
        self.clean = true;
    }

    /// The key this lease was acquired under.
    pub fn key(&self) -> &PoolKey {
        &self.key
    }
}

impl<S> Drop for Lease<S> {
    fn drop(&mut self) {
        if let Some(stream) = self.stream.take() {
            self.pool
                .release(self.key.clone(), stream, self.clean, self.created);
        }
    }
}

impl<S> std::fmt::Debug for Lease<S> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Lease")
            .field("key", &self.key)
            .field("clean", &self.clean)
            .field("stream_held", &self.stream.is_some())
            .finish()
    }
}

/// One connection waiting in the idle set.
struct PooledEntry<S> {
    stream: S,
    created: Instant,
    idle_since: Instant,
}

/// Per-entry pool state.
struct KeyState<S> {
    /// Idle connections, oldest idle first at the front.
    idle: VecDeque<PooledEntry<S>>,
    in_flight: usize,
    queued: usize,
    invalid: bool,
}

impl<S> KeyState<S> {
    fn new() -> Self {
        Self {
            idle: VecDeque::new(),
            in_flight: 0,
            queued: 0,
            invalid: false,
        }
    }
}

/// Whole-pool state guarded by a single mutex; contention is bounded by the
/// frozen caps (128 in flight, 32 idle, 128 queued).
struct PoolState<S> {
    limits: PoolLimits,
    keys: HashMap<PoolKey, KeyState<S>>,
    idle_total: usize,
    in_flight_total: usize,
    queued_total: usize,
    stopped: bool,
}

/// Snapshot of pool counters for tests and diagnostics.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PoolStats {
    /// Number of tracked keys (including invalidated keys with leases).
    pub keys: usize,
    /// Idle connections across all keys.
    pub idle_total: usize,
    /// Checked-out leases across all keys.
    pub in_flight_total: usize,
    /// Queued waiters across all keys.
    pub queued_total: usize,
    /// Whether the pool was stopped at T0.
    pub stopped: bool,
}

/// Per-key counters for tests and diagnostics.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct KeyStats {
    /// Checked-out leases.
    pub in_flight: usize,
    /// Idle connections.
    pub idle: usize,
    /// Queued waiters.
    pub queued: usize,
    /// Whether the key was invalidated.
    pub invalid: bool,
}

/// Outcome of one acquire scheduling step, evaluated under the state lock.
/// Caller-provided code (validity closure) is never invoked while the lock
/// is held.
enum Schedule {
    Reserved,
    PoolFull,
    WaitTimeout,
    Stopped,
    InvalidKey,
    KeepWaiting,
}

/// Upstream connection pool keyed by [`PoolKey`].
///
/// Create one pool per dialing node and share it across the execution
/// domains it serves (gateway runtime and owner runtime) with `Arc`; the
/// global caps are shared by every holder.
pub struct UpstreamPool<S> {
    dialer: UpstreamDialer<S>,
    state: Mutex<PoolState<S>>,
    notify: Notify,
}

impl<S> UpstreamPool<S> {
    /// Creates a pool with the given dialer and limits.
    pub fn new(dialer: UpstreamDialer<S>, limits: PoolLimits) -> Arc<Self> {
        Arc::new(Self {
            dialer,
            state: Mutex::new(PoolState {
                limits: limits.normalized(),
                keys: HashMap::new(),
                idle_total: 0,
                in_flight_total: 0,
                queued_total: 0,
                stopped: false,
            }),
            notify: Notify::new(),
        })
    }

    /// Acquires one upstream connection for `key`.
    ///
    /// `validity` is re-checked before the first queue entry and after a
    /// queued wait completes (the frozen "re-verify generation and permission
    /// after the pool wait" rule). `on_stale` is a pre-send liveness probe
    /// for idle entries only; a stale entry is discarded and the connection
    /// re-selected at most once within this acquire. Fresh dials are not
    /// probed. The whole acquire shares the caller's deadline.
    pub async fn acquire<V, F>(
        self: &Arc<Self>,
        key: PoolKey,
        validity: V,
        mut on_stale: F,
    ) -> Result<Lease<S>, AcquireError>
    where
        V: Fn() -> bool,
        F: FnMut(&mut S) -> bool,
    {
        let limits = self.limits();
        if self.is_stopped() {
            return Err(AcquireError::Stopped);
        }
        if !validity() {
            return Err(AcquireError::InvalidKey);
        }
        let deadline = Instant::now() + limits.wait_budget;
        // Cancellation-safe queue accounting: dropping this future while
        // waiting releases both queue counters through the ticket guard.
        let mut ticket: Option<QueueTicket<S>> = None;
        loop {
            // A queued waiter re-checks validity each poll so an
            // invalidation fails fast instead of waiting out the budget.
            if ticket.is_some() && !validity() {
                return Err(AcquireError::InvalidKey);
            }
            let schedule = {
                let mut state = self.lock_state();
                if state.stopped {
                    Schedule::Stopped
                } else if ticket.is_some() && Instant::now() >= deadline {
                    // A waiter that already queued must not be granted after
                    // its deadline even if a slot became available while it
                    // was not polled (scheduling delay). Late permits are
                    // refused, never granted after the wait budget.
                    Schedule::WaitTimeout
                } else if state
                    .keys
                    .get(&key)
                    .map(|entry| entry.invalid)
                    .unwrap_or(false)
                {
                    Schedule::InvalidKey
                } else if state.in_flight_total < limits.global_in_flight
                    && state
                        .keys
                        .get(&key)
                        .map(|entry| entry.in_flight)
                        .unwrap_or(0)
                        < limits.per_service_in_flight
                {
                    state.in_flight_total += 1;
                    if let Some(mut slot) = ticket.take() {
                        state.queued_total = state.queued_total.saturating_sub(1);
                        if let Some(entry) = state.keys.get_mut(&key) {
                            entry.queued = entry.queued.saturating_sub(1);
                        }
                        slot.counted = false;
                    }
                    if let Some(entry) = state.keys.get_mut(&key) {
                        entry.in_flight += 1;
                    } else {
                        let entry = state.keys.entry(key.clone()).or_insert_with(KeyState::new);
                        entry.in_flight += 1;
                    }
                    Schedule::Reserved
                } else if ticket.is_none() {
                    let queue_full = state.queued_total >= limits.global_queued
                        || state
                            .keys
                            .get(&key)
                            .map(|entry| entry.queued >= limits.per_service_queued)
                            .unwrap_or(false);
                    if queue_full {
                        Schedule::PoolFull
                    } else {
                        state.queued_total += 1;
                        if let Some(entry) = state.keys.get_mut(&key) {
                            entry.queued += 1;
                        } else {
                            let entry = state.keys.entry(key.clone()).or_insert_with(KeyState::new);
                            entry.queued += 1;
                        }
                        ticket = Some(QueueTicket {
                            pool: Arc::clone(self),
                            key: key.clone(),
                            counted: true,
                        });
                        Schedule::KeepWaiting
                    }
                } else {
                    // Already queued; keep waiting for a release or the
                    // poll granularity to re-evaluate.
                    Schedule::KeepWaiting
                }
            };
            match schedule {
                Schedule::Reserved => {
                    // Frozen rule: re-verify generation and permission after
                    // the pool wait completes; an invalidated key never uses
                    // the slot.
                    if !validity() {
                        self.release_slot(&key);
                        return Err(AcquireError::InvalidKey);
                    }
                    return self.take_or_dial(key, &mut on_stale).await;
                }
                Schedule::PoolFull => return Err(AcquireError::PoolFull),
                Schedule::WaitTimeout => return Err(AcquireError::WaitTimeout),
                Schedule::Stopped => return Err(AcquireError::Stopped),
                Schedule::InvalidKey => return Err(AcquireError::InvalidKey),
                Schedule::KeepWaiting => {
                    let remaining = deadline.saturating_duration_since(Instant::now());
                    if remaining.is_zero() {
                        return Err(AcquireError::WaitTimeout);
                    }
                    let wait = remaining.min(WAIT_POLL_GRANULARITY);
                    let _ = tokio::time::timeout(wait, self.notify.notified()).await;
                }
            }
        }
    }

    /// Takes an idle entry or dials a fresh one inside the reserved slot,
    /// applying the single stale re-selection budget to idle entries.
    async fn take_or_dial<F>(
        self: &Arc<Self>,
        key: PoolKey,
        on_stale: &mut F,
    ) -> Result<Lease<S>, AcquireError>
    where
        F: FnMut(&mut S) -> bool,
    {
        let limits = self.limits();
        let mut reselects = 0usize;
        loop {
            // Lazy age eviction: an expired idle entry is discarded without
            // consuming the stale re-selection budget.
            let taken = {
                let mut state = self.lock_state();
                let now = Instant::now();
                let mut taken: Option<PooledEntry<S>> = None;
                let mut removed = 0usize;
                if let Some(key_state) = state.keys.get_mut(&key) {
                    while let Some(candidate) = key_state.idle.pop_front() {
                        removed += 1;
                        let expired = now.saturating_duration_since(candidate.idle_since)
                            >= limits.idle_timeout
                            || now.saturating_duration_since(candidate.created)
                                >= limits.connection_lifetime;
                        if expired {
                            drop(candidate);
                            continue;
                        }
                        taken = Some(candidate);
                        break;
                    }
                }
                state.idle_total = state.idle_total.saturating_sub(removed);
                taken
            };
            if let Some(entry) = taken {
                let PooledEntry {
                    mut stream,
                    created,
                    idle_since: _,
                } = entry;
                if on_stale(&mut stream) {
                    // Stale idle entry: discard and re-select once, sharing
                    // the caller's deadline. No request byte may have been
                    // sent; this never depends on the HTTP method.
                    reselects += 1;
                    if reselects > 1 {
                        self.release_slot(&key);
                        return Err(AcquireError::Stale);
                    }
                    continue;
                }
                return Ok(Lease {
                    pool: Arc::clone(self),
                    key,
                    stream: Some(stream),
                    clean: false,
                    created,
                });
            }
            return self.dial_fresh(key).await;
        }
    }

    /// Dials a fresh connection inside the reserved slot. Fresh connections
    /// are never stale-probed.
    async fn dial_fresh(self: &Arc<Self>, key: PoolKey) -> Result<Lease<S>, AcquireError> {
        // RAII guard for the reserved in-flight slot. The dialer future can be
        // cancelled while awaiting; without a guard the reserved slot leaks
        // (in_flight_total / key.in_flight never decremented). The guard
        // releases the slot on drop unless disarmed, which happens exactly
        // when a Lease is produced and takes ownership of the slot (the Lease
        // releases it through `release` on drop).
        let mut slot = SlotGuard::new(Arc::clone(self), key.clone());
        match (self.dialer)(&key).await {
            Ok(stream) => {
                slot.disarm();
                Ok(Lease {
                    pool: Arc::clone(self),
                    key,
                    stream: Some(stream),
                    clean: false,
                    created: Instant::now(),
                })
            }
            Err(error) => Err(AcquireError::Dial(error)),
        }
    }

    /// Releases a reserved slot without a connection (invalid key after wait,
    /// stale budget exhausted, dial failure) and wakes queued waiters.
    fn release_slot(&self, key: &PoolKey) {
        let mut state = self.lock_state();
        state.in_flight_total = state.in_flight_total.saturating_sub(1);
        if let Some(entry) = state.keys.get_mut(key) {
            entry.in_flight = entry.in_flight.saturating_sub(1);
        }
        drop(state);
        self.notify.notify_waiters();
    }

    /// Returns a connection to the pool or closes it.
    ///
    /// A connection returns only when the lease was marked clean, the pool
    /// was not stopped, and the key is still valid. When an idle budget is
    /// exceeded, the oldest idle entry is evicted first (frozen rule).
    fn release(&self, key: PoolKey, stream: S, clean: bool, created: Instant) {
        let now = Instant::now();
        let limits = self.limits();
        let mut state = self.lock_state();
        state.in_flight_total = state.in_flight_total.saturating_sub(1);
        let stopped = state.stopped;
        let mut returnable = false;
        {
            if let Some(key_state) = state.keys.get_mut(&key) {
                key_state.in_flight = key_state.in_flight.saturating_sub(1);
                returnable = clean && !stopped && !key_state.invalid;
            }
        }
        let mut stream_slot = Some(stream);
        if returnable {
            // Oldest idle first: make room within the global budget, then
            // within the per-key budget, before returning.
            if state.idle_total >= limits.global_idle
                && let Some(evicted) = Self::evict_oldest_idle_global(&mut state)
            {
                drop(evicted);
            }
            let mut evicted = 0usize;
            let mut room = false;
            {
                if let Some(key_state) = state.keys.get_mut(&key) {
                    while key_state.idle.len() >= limits.per_service_idle {
                        if key_state.idle.pop_front().is_some() {
                            evicted += 1;
                        } else {
                            break;
                        }
                    }
                    room = key_state.idle.len() < limits.per_service_idle;
                }
            }
            state.idle_total = state.idle_total.saturating_sub(evicted);
            room = room && state.idle_total < limits.global_idle;
            let mut pushed = false;
            if room
                && let Some(key_state) = state.keys.get_mut(&key)
                && let Some(pooled) = stream_slot.take()
            {
                key_state.idle.push_back(PooledEntry {
                    stream: pooled,
                    created,
                    idle_since: now,
                });
                pushed = true;
            }
            if pushed {
                state.idle_total += 1;
            }
        }
        drop(state);
        if let Some(pooled) = stream_slot {
            // Closed outside the lock: early response with unconfirmed
            // upload, `Connection: close`, truncation, I/O error, invalid
            // key, or stop all end here instead of re-entering the pool.
            drop(pooled);
        }
        self.notify.notify_waiters();
    }

    /// Evicts the globally oldest idle connection, returning it for closure.
    fn evict_oldest_idle_global(state: &mut PoolState<S>) -> Option<PooledEntry<S>> {
        let mut oldest_key: Option<PoolKey> = None;
        let mut oldest_at: Option<Instant> = None;
        for (key, key_state) in state.keys.iter() {
            if let Some(front) = key_state.idle.front()
                && (oldest_at.is_none() || front.idle_since < oldest_at.unwrap())
            {
                oldest_at = Some(front.idle_since);
                oldest_key = Some(key.clone());
            }
        }
        let key = oldest_key?;
        let mut entry = None;
        if let Some(key_state) = state.keys.get_mut(&key) {
            entry = key_state.idle.pop_front();
        }
        let entry = entry?;
        state.idle_total = state.idle_total.saturating_sub(1);
        Some(entry)
    }

    /// Invalidates every key of one service entry: idle connections close
    /// immediately and in-flight leases can no longer return to the pool.
    /// Queued waiters are woken so they re-check validity instead of waiting
    /// out the budget.
    pub fn invalidate_entry(&self, entry_id: &str) {
        {
            let mut state = self.lock_state();
            let matched: Vec<PoolKey> = state
                .keys
                .iter()
                .filter(|(key, _)| key.entry_id == entry_id)
                .map(|(key, _)| key.clone())
                .collect();
            let mut closed_idle = 0usize;
            for key in &matched {
                if let Some(key_state) = state.keys.get_mut(key) {
                    key_state.invalid = true;
                    closed_idle += key_state.idle.len();
                    key_state.idle.clear();
                }
            }
            state.idle_total = state.idle_total.saturating_sub(closed_idle);
            // Remove emptied invalidated keys so long runs do not accumulate
            // dead identities; keys with leases or waiters stay tracked.
            let emptied: Vec<PoolKey> = state
                .keys
                .iter()
                .filter(|(key, key_state)| {
                    key.entry_id == entry_id
                        && key_state.invalid
                        && key_state.in_flight == 0
                        && key_state.queued == 0
                })
                .map(|(key, _)| key.clone())
                .collect();
            for key in emptied {
                state.keys.remove(&key);
            }
        }
        self.notify.notify_waiters();
    }

    /// Stops the pool at the process-level T0: idle connections close
    /// immediately, queued waiters are cancelled, new acquires are refused,
    /// and later releases close instead of returning. The pool owns no clock
    /// and never extends the shared budget.
    pub fn stop(&self) {
        {
            let mut state = self.lock_state();
            if state.stopped {
                return;
            }
            state.stopped = true;
            let mut closed_idle = 0usize;
            for key_state in state.keys.values_mut() {
                closed_idle += key_state.idle.len();
                key_state.idle.clear();
            }
            state.idle_total = state.idle_total.saturating_sub(closed_idle);
        }
        self.notify.notify_waiters();
    }

    /// Whether the pool was stopped.
    pub fn is_stopped(&self) -> bool {
        self.lock_state().stopped
    }

    /// One reaper pass: evicts idle entries past the idle horizon or the
    /// total-age horizon, enforces the global idle cap (oldest idle first),
    /// and sweeps empty invalidated keys. Returns `true` once the pool is
    /// stopped so the reaper task can exit.
    fn reap_once(&self) -> bool {
        let mut state = self.lock_state();
        if state.stopped {
            return true;
        }
        let now = Instant::now();
        let idle_timeout = state.limits.idle_timeout;
        let lifetime = state.limits.connection_lifetime;
        let global_idle = state.limits.global_idle;
        let mut evicted = 0usize;
        for key_state in state.keys.values_mut() {
            let before = key_state.idle.len();
            key_state.idle.retain(|entry| {
                let idle_for = now.saturating_duration_since(entry.idle_since);
                let age = now.saturating_duration_since(entry.created);
                idle_for < idle_timeout && age < lifetime
            });
            evicted += before - key_state.idle.len();
        }
        state.idle_total = state.idle_total.saturating_sub(evicted);
        while state.idle_total > global_idle {
            match Self::evict_oldest_idle_global(&mut state) {
                Some(_) => {}
                None => break,
            }
        }
        let emptied: Vec<PoolKey> = state
            .keys
            .iter()
            .filter(|(_, key_state)| {
                key_state.invalid && key_state.in_flight == 0 && key_state.queued == 0
            })
            .map(|(key, _)| key.clone())
            .collect();
        for key in emptied {
            state.keys.remove(&key);
        }
        false
    }

    /// Current pool counters.
    pub fn stats(&self) -> PoolStats {
        let state = self.lock_state();
        PoolStats {
            keys: state.keys.len(),
            idle_total: state.idle_total,
            in_flight_total: state.in_flight_total,
            queued_total: state.queued_total,
            stopped: state.stopped,
        }
    }

    /// Current per-key counters, if the key is tracked.
    pub fn key_stats(&self, key: &PoolKey) -> Option<KeyStats> {
        let state = self.lock_state();
        state.keys.get(key).map(|entry| KeyStats {
            in_flight: entry.in_flight,
            idle: entry.idle.len(),
            queued: entry.queued,
            invalid: entry.invalid,
        })
    }

    fn limits(&self) -> PoolLimits {
        self.lock_state().limits.clone()
    }

    fn lock_state(&self) -> std::sync::MutexGuard<'_, PoolState<S>> {
        self.state.lock().expect("upstream pool state")
    }
}

impl<S: Send + 'static> UpstreamPool<S> {
    /// Spawns the background reaper task. The task exits as soon as the pool
    /// is stopped; the caller still owns the join handle for the shared T0
    /// budget.
    pub fn spawn_reaper(self: &Arc<Self>, interval: Duration) -> tokio::task::JoinHandle<()> {
        let pool = Arc::clone(self);
        tokio::spawn(async move {
            let mut ticker = tokio::time::interval(interval);
            loop {
                ticker.tick().await;
                if pool.reap_once() {
                    break;
                }
            }
        })
    }
}

/// RAII guard for one queued wait slot.
///
/// Dropping the guard (normal timeout, explicit break, or future
/// cancellation) releases both the global and per-service queue counters
/// exactly once, mirroring the invocation budget ticket.
struct QueueTicket<S> {
    pool: Arc<UpstreamPool<S>>,
    key: PoolKey,
    counted: bool,
}

impl<S> Drop for QueueTicket<S> {
    fn drop(&mut self) {
        if !self.counted {
            return;
        }
        let mut state = self.pool.lock_state();
        state.queued_total = state.queued_total.saturating_sub(1);
        if let Some(entry) = state.keys.get_mut(&self.key) {
            entry.queued = entry.queued.saturating_sub(1);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn frozen_limits_match_the_p5_ruling() {
        let limits = PoolLimits::default();
        assert_eq!(limits.per_service_in_flight, 16);
        assert_eq!(limits.per_service_idle, 2);
        assert_eq!(limits.global_in_flight, 128);
        assert_eq!(limits.global_idle, 32);
        assert_eq!(limits.per_service_queued, 16);
        assert_eq!(limits.global_queued, 128);
        assert_eq!(limits.wait_budget, Duration::from_secs(1));
        assert_eq!(limits.idle_timeout, Duration::from_secs(30));
        assert_eq!(limits.connection_lifetime, Duration::from_secs(5 * 60));
    }

    #[test]
    fn zero_limits_fall_back_to_defaults_and_per_service_clamps_to_global() {
        let limits = PoolLimits {
            per_service_in_flight: 0,
            per_service_idle: 999,
            global_in_flight: 4,
            global_idle: 2,
            per_service_queued: 0,
            global_queued: 8,
            wait_budget: Duration::ZERO,
            idle_timeout: Duration::ZERO,
            connection_lifetime: Duration::ZERO,
        }
        .normalized();
        assert_eq!(limits.per_service_in_flight, 4);
        assert_eq!(limits.per_service_idle, 2);
        assert_eq!(limits.global_in_flight, 4);
        assert_eq!(limits.global_idle, 2);
        assert_eq!(limits.per_service_queued, 8);
        assert_eq!(limits.wait_budget, DEFAULT_WAIT_BUDGET);
        assert_eq!(limits.idle_timeout, DEFAULT_IDLE_TIMEOUT);
        assert_eq!(limits.connection_lifetime, DEFAULT_CONNECTION_LIFETIME);
    }

    #[test]
    fn keys_isolate_entry_authority_and_domain() {
        let base = PoolKey::local("svc", "127.0.0.1:8080");
        assert_eq!(base, PoolKey::local("svc", "127.0.0.1:8080"));
        assert_ne!(base, PoolKey::local("other", "127.0.0.1:8080"));
        assert_ne!(base, PoolKey::local("svc", "127.0.0.1:8081"));
        assert_ne!(
            base,
            PoolKey {
                entry_id: "svc".into(),
                authority: "127.0.0.1:8080".into(),
                domain: CallerDomain::Owner {
                    peer_node_id: "peer".into(),
                    grant_epoch: 1,
                    session_generation: 1,
                },
            }
        );
    }

    #[test]
    fn unavailable_errors_are_the_503_family() {
        assert!(AcquireError::PoolFull.is_unavailable());
        assert!(AcquireError::WaitTimeout.is_unavailable());
        assert!(AcquireError::Stopped.is_unavailable());
        assert!(!AcquireError::InvalidKey.is_unavailable());
        assert!(!AcquireError::Stale.is_unavailable());
    }
}
