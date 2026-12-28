//! Invocation budgets, limits and queued permit accounting.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use nexcab_protocol::message::ServiceRejectCode;
use tokio::sync::Notify;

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
    pub(super) fn normalized(mut self) -> Self {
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
    /// Admission did not finish before the owner acceptance deadline.
    Deadline,
}

impl AdmitError {
    pub(super) fn reject_code(self) -> ServiceRejectCode {
        match self {
            Self::Unauthorized => ServiceRejectCode::Unauthorized,
            Self::NotFound => ServiceRejectCode::NotFound,
            Self::Unavailable => ServiceRejectCode::Unavailable,
            Self::Overloaded => ServiceRejectCode::Overloaded,
            Self::Deadline => ServiceRejectCode::Deadline,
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

pub(super) struct InvocationBudget {
    limits: InvocationLimits,
    state: Mutex<BudgetState>,
    notify: Notify,
}

impl InvocationBudget {
    pub(super) fn new(limits: InvocationLimits) -> Self {
        Self {
            limits,
            state: Mutex::new(BudgetState::default()),
            notify: Notify::new(),
        }
    }

    pub(super) async fn acquire(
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

    pub(super) fn release(&self, service: &str) {
        let mut state = self.state.lock().expect("invocation budget");
        state.total_in_flight = state.total_in_flight.saturating_sub(1);
        if let Some(entry) = state.per_service.get_mut(service) {
            entry.in_flight = entry.in_flight.saturating_sub(1);
        }
        drop(state);
        self.notify.notify_waiters();
    }

    pub(super) fn snapshot(&self) -> (usize, usize, usize) {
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
pub(super) struct InvocationPermit {
    budget: Arc<InvocationBudget>,
    service: String,
}

impl Drop for InvocationPermit {
    fn drop(&mut self) {
        self.budget.release(&self.service);
    }
}

#[cfg(test)]
mod tests;
