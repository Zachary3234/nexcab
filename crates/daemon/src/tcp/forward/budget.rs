//! TCP connection budgets, limits and in-flight permits.
//!
//! TCP forwarding uses its own budget, independent from HTTP invocation
//! budgets. There is no wait queue: a connection either obtains both the
//! per-service and the global permit immediately or fails at once
//! (`overloaded` on the owner side, immediate local close on the entry side).

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

/// Default per-service in-flight TCP connection budget.
pub const DEFAULT_TCP_PER_SERVICE_IN_FLIGHT: usize = 16;
/// Default global in-flight TCP connection budget.
pub const DEFAULT_TCP_GLOBAL_IN_FLIGHT: usize = 128;
/// Default entry-side establishment deadline (10 seconds).
pub const DEFAULT_TCP_ESTABLISH_TIMEOUT: Duration = Duration::from_secs(10);
/// Default owner-side loopback upstream connect deadline (5 seconds).
pub const DEFAULT_TCP_CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
/// Default owner-side reply write deadline (5 seconds).
pub const DEFAULT_TCP_REPLY_WRITE_TIMEOUT: Duration = Duration::from_secs(5);
/// Default grace period between a revocation/entry change and forced cancel.
pub const DEFAULT_TCP_REVOCATION_GRACE: Duration = Duration::from_secs(5);
/// Default per-direction application copy buffer (64 KiB).
pub const DEFAULT_TCP_BUFFER_BYTES: usize = 64 * 1024;

/// Configurable TCP forwarding limits.
///
/// All values are positive; the per-service in-flight limit is clamped to the
/// global in-flight limit so a single service can never exceed the node
/// budget. These values are code constants and are not written to
/// `config.toml`.
#[derive(Debug, Clone)]
pub struct TcpLimits {
    /// In-flight connections allowed for one service entry / mapping.
    pub per_service_in_flight: usize,
    /// In-flight connections allowed across the node.
    pub global_in_flight: usize,
    /// Entry-side deadline covering channel open, `tcp.open` write and reply.
    pub establish_timeout: Duration,
    /// Owner-side deadline for connecting the loopback upstream (5.7).
    pub connect_timeout: Duration,
    /// Owner-side deadline for writing one `tcp.accept`/`tcp.reject` reply.
    pub reply_write_timeout: Duration,
    /// Grace period between a revocation or entry change and forced cancel.
    pub revocation_grace: Duration,
    /// Bounded application buffer used per copy direction.
    pub buffer_bytes: usize,
}

impl Default for TcpLimits {
    fn default() -> Self {
        Self {
            per_service_in_flight: DEFAULT_TCP_PER_SERVICE_IN_FLIGHT,
            global_in_flight: DEFAULT_TCP_GLOBAL_IN_FLIGHT,
            establish_timeout: DEFAULT_TCP_ESTABLISH_TIMEOUT,
            connect_timeout: DEFAULT_TCP_CONNECT_TIMEOUT,
            reply_write_timeout: DEFAULT_TCP_REPLY_WRITE_TIMEOUT,
            revocation_grace: DEFAULT_TCP_REVOCATION_GRACE,
            buffer_bytes: DEFAULT_TCP_BUFFER_BYTES,
        }
    }
}

impl TcpLimits {
    pub(super) fn normalized(mut self) -> Self {
        self.global_in_flight = self.global_in_flight.max(1);
        self.per_service_in_flight = self.per_service_in_flight.clamp(1, self.global_in_flight);
        if self.establish_timeout.is_zero() {
            self.establish_timeout = DEFAULT_TCP_ESTABLISH_TIMEOUT;
        }
        if self.connect_timeout.is_zero() {
            self.connect_timeout = DEFAULT_TCP_CONNECT_TIMEOUT;
        }
        if self.reply_write_timeout.is_zero() {
            self.reply_write_timeout = DEFAULT_TCP_REPLY_WRITE_TIMEOUT;
        }
        if self.revocation_grace.is_zero() {
            self.revocation_grace = DEFAULT_TCP_REVOCATION_GRACE;
        }
        // Zero falls back to the R7 default; any other value is clamped into
        // `1..=DEFAULT_TCP_BUFFER_BYTES` so one direction never buffers more
        // than 64 KiB regardless of configuration input.
        if self.buffer_bytes == 0 {
            self.buffer_bytes = DEFAULT_TCP_BUFFER_BYTES;
        }
        self.buffer_bytes = self.buffer_bytes.clamp(1, DEFAULT_TCP_BUFFER_BYTES);
        self
    }
}

#[derive(Debug, Default)]
struct BudgetState {
    total_in_flight: usize,
    per_service: BTreeMap<String, usize>,
}

/// In-flight permit accounting shared by owner and entry sides of one node.
pub(super) struct TcpBudget {
    limits: TcpLimits,
    state: Mutex<BudgetState>,
}

impl TcpBudget {
    pub(super) fn new(limits: TcpLimits) -> Self {
        Self {
            limits,
            state: Mutex::new(BudgetState::default()),
        }
    }

    /// Acquires both the global and the per-service permit without waiting.
    pub(super) fn try_acquire(self: &Arc<Self>, key: &str) -> Option<TcpPermit> {
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let per_service = state.per_service.get(key).copied().unwrap_or(0);
        if state.total_in_flight >= self.limits.global_in_flight
            || per_service >= self.limits.per_service_in_flight
        {
            return None;
        }
        state.total_in_flight += 1;
        *state.per_service.entry(key.to_owned()).or_insert(0) += 1;
        Some(TcpPermit {
            budget: Arc::clone(self),
            key: key.to_owned(),
        })
    }

    fn release(&self, key: &str) {
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        state.total_in_flight = state.total_in_flight.saturating_sub(1);
        if let Some(entry) = state.per_service.get_mut(key) {
            *entry = entry.saturating_sub(1);
        }
    }

    /// Returns `(total_in_flight, max_per_service_in_flight)`.
    pub(super) fn snapshot(&self) -> (usize, usize) {
        let state = self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let max_service = state.per_service.values().copied().max().unwrap_or(0);
        (state.total_in_flight, max_service)
    }
}

/// One held global + per-service permit.
///
/// Dropping the permit releases both counters exactly once; callers never
/// release manually.
pub struct TcpPermit {
    budget: Arc<TcpBudget>,
    key: String,
}

impl std::fmt::Debug for TcpPermit {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("TcpPermit")
            .field("key", &self.key)
            .finish_non_exhaustive()
    }
}

impl TcpPermit {
    /// Budget key (service entry id, or `peer/entry_id` on the entry side).
    pub fn key(&self) -> &str {
        &self.key
    }
}

impl Drop for TcpPermit {
    fn drop(&mut self) {
        self.budget.release(&self.key);
    }
}
