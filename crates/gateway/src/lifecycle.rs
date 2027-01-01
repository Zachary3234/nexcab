//! Shared stop coordination and absolute shutdown deadlines.
//!
//! One process-level [`StopCoordinator`] records the first observed stop origin
//! `T0` once, accumulates failure bits without replacing the first cause, and
//! tracks gateway thread exit and active connection task count. All
//! participants compute absolute deadlines from the same `T0`.

use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

/// Relative drain budget after the gateway observes stop.
pub const GATEWAY_DRAIN_BUDGET: Duration = Duration::from_millis(100);
/// Absolute drain and task-collection cap relative to T0.
pub const DRAIN_HARD_DEADLINE: Duration = Duration::from_millis(120);
/// Target time to collect tasks and join the gateway thread relative to T0.
pub const THREAD_TARGET: Duration = Duration::from_millis(160);
/// Runtime release budget relative to T0, before storage and log close.
pub const TOTAL_SHUTDOWN_BUDGET: Duration = Duration::from_millis(200);

/// Failure bit: administrative listener/loop failure.
pub const FAILURE_ADMIN: u64 = 1 << 0;
/// Failure bit: gateway listener accept error.
pub const FAILURE_LISTENER: u64 = 1 << 1;
/// Failure bit: gateway thread panic.
pub const FAILURE_PANIC: u64 = 1 << 2;
/// Failure bit: gateway thread exited unexpectedly.
pub const FAILURE_THREAD_EXIT: u64 = 1 << 3;
/// Failure bit: control/ready channel lost.
pub const FAILURE_CONTROL_LOST: u64 = 1 << 4;
/// Failure bit: startup failure.
pub const FAILURE_STARTUP: u64 = 1 << 5;
/// Failure bit: drain budget expired with in-flight tasks.
pub const FAILURE_DRAIN_TIMEOUT: u64 = 1 << 6;
/// Failure bit: in-flight tasks had to be aborted.
pub const FAILURE_TASKS_ABORTED: u64 = 1 << 7;
/// Failure bit: task collection exceeded the +120 ms deadline.
pub const FAILURE_TASK_COLLECT_TIMEOUT: u64 = 1 << 8;
/// Failure bit: thread join returned after the +160 ms target.
pub const FAILURE_THREAD_TARGET: u64 = 1 << 9;
/// Failure bit: runtime release exceeded the +200 ms budget.
pub const FAILURE_TOTAL_BUDGET: u64 = 1 << 10;
/// Failure bit: a connection task panicked.
pub const FAILURE_TASK_PANIC: u64 = 1 << 11;
/// Failure bit: tasks remained active after join.
pub const FAILURE_TASKS_REMAIN: u64 = 1 << 12;
/// Failure bit: log flush/write failure.
pub const FAILURE_LOG_FLUSH: u64 = 1 << 13;
/// Failure bit: cleanup/release failure.
pub const FAILURE_CLEANUP: u64 = 1 << 14;
/// Failure bit: a connection task was cancelled unexpectedly before abort.
pub const FAILURE_TASK_UNEXPECTED_CANCEL: u64 = 1 << 15;
/// Failure bit: health probe thread stop failed or timed out.
pub const FAILURE_HEALTH_PROBE: u64 = 1 << 16;
/// Failure bit: one or more component threads were not joined before release.
pub const FAILURE_THREADS_UNJOINED: u64 = 1 << 17;
/// Failure bit: storage/log close failed or did not complete within budget.
pub const FAILURE_STORAGE_CLOSE: u64 = 1 << 18;
/// Failure bit: a daemon node component failed during serving.
pub const FAILURE_NODE: u64 = 1 << 19;

/// Reason for the first stop observation or a later failure.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StopCause {
    /// SIGINT/SIGTERM signal observed.
    Signal,
    /// Administrative listener/loop failure.
    AdminFailure,
    /// Gateway listener accept error.
    GatewayListenerError,
    /// Gateway thread/connection panic.
    GatewayPanic,
    /// Gateway thread ended unexpectedly.
    ThreadExitedUnexpected,
    /// Ready/control channel lost.
    ControlLost,
    /// Startup failure before serving.
    StartupFailure,
    /// Gateway stopped without a specific cause.
    GatewayFailed,
    /// A connection task panicked.
    TaskPanic,
    /// The daemon node component failed during serving.
    NodeFailure,
}

impl StopCause {
    /// Returns the failure bit for abnormal causes, or `None` for a normal
    /// signal stop.
    pub const fn failure_bit(self) -> Option<u64> {
        match self {
            Self::Signal => None,
            Self::AdminFailure => Some(FAILURE_ADMIN),
            Self::GatewayListenerError => Some(FAILURE_LISTENER),
            Self::GatewayPanic => Some(FAILURE_PANIC),
            Self::ThreadExitedUnexpected => Some(FAILURE_THREAD_EXIT),
            Self::ControlLost => Some(FAILURE_CONTROL_LOST),
            Self::StartupFailure => Some(FAILURE_STARTUP),
            Self::GatewayFailed => Some(FAILURE_THREAD_EXIT),
            Self::TaskPanic => Some(FAILURE_TASK_PANIC),
            Self::NodeFailure => Some(FAILURE_NODE),
        }
    }

    /// Stable lowercase diagnostic name.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Signal => "signal",
            Self::AdminFailure => "admin_failure",
            Self::GatewayListenerError => "gateway_listener_error",
            Self::GatewayPanic => "gateway_panic",
            Self::ThreadExitedUnexpected => "thread_exited_unexpected",
            Self::ControlLost => "control_lost",
            Self::StartupFailure => "startup_failure",
            Self::GatewayFailed => "gateway_failed",
            Self::TaskPanic => "task_panic",
            Self::NodeFailure => "node_failure",
        }
    }
}

/// Immutable first stop observation.
#[derive(Debug, Clone, Copy)]
pub struct StopRecord {
    /// First software observation of stop (`T0`).
    pub origin: Instant,
    /// First cause observed (never replaced).
    pub first_cause: StopCause,
}

/// Signal observation callback (no side effects; usually reads an atomic flag).
pub type SignalCheck = Arc<dyn Fn() -> bool + Send + Sync>;

/// Process-level stop coordinator shared by management, gateway listener and
/// the gateway thread guard.
pub struct StopCoordinator {
    record: OnceLock<StopRecord>,
    failures: AtomicU64,
    thread_exited: AtomicBool,
    active_tasks: AtomicUsize,
    signal_check: Option<SignalCheck>,
}

impl Default for StopCoordinator {
    fn default() -> Self {
        Self::new()
    }
}

impl StopCoordinator {
    /// Creates a coordinator without a signal callback.
    pub fn new() -> Self {
        Self {
            record: OnceLock::new(),
            failures: AtomicU64::new(0),
            thread_exited: AtomicBool::new(false),
            active_tasks: AtomicUsize::new(0),
            signal_check: None,
        }
    }

    /// Creates a coordinator that observes a shared signal flag.
    pub fn with_signal(signal_check: SignalCheck) -> Self {
        Self {
            record: OnceLock::new(),
            failures: AtomicU64::new(0),
            thread_exited: AtomicBool::new(false),
            active_tasks: AtomicUsize::new(0),
            signal_check: Some(signal_check),
        }
    }

    /// Publishes the first stop record exactly once. The initializer only takes
    /// the clock and constructs the record; it performs no logging or blocking.
    pub fn request_stop(&self, cause: StopCause) -> Instant {
        let record = self.record.get_or_init(|| StopRecord {
            origin: Instant::now(),
            first_cause: cause,
        });
        self.mark_failure_cause(cause);
        record.origin
    }

    /// Existing stop origin if a stop was already published.
    pub fn origin(&self) -> Option<Instant> {
        self.record.get().map(|record| record.origin)
    }

    /// First published cause (immutable after first request).
    pub fn first_cause(&self) -> Option<StopCause> {
        self.record.get().map(|record| record.first_cause)
    }

    /// Whether a stop has been published.
    pub fn is_stopped(&self) -> bool {
        self.record.get().is_some()
    }

    /// Observes the shared signal flag and publishes a Signal stop if set.
    pub fn observe_signal(&self) -> bool {
        if let Some(check) = self.signal_check.as_ref()
            && check()
        {
            self.request_stop(StopCause::Signal);
        }
        self.is_stopped()
    }

    /// Common ordinary-execution stop observation: checks the signal, failure
    /// bits and thread exit flag; publishes `fallback` if a failure/exit was
    /// observed without a stop record yet.
    pub fn observe_stop(&self, fallback: StopCause) -> bool {
        self.observe_signal();
        if !self.is_stopped() && (self.has_failure() || self.thread_exited()) {
            self.request_stop(fallback);
        }
        self.is_stopped()
    }

    /// ORs a failure bit into the accumulator (Release).
    pub fn mark_failure(&self, bit: u64) {
        self.failures.fetch_or(bit, Ordering::Release);
    }

    /// Marks the failure bit corresponding to `cause` (Release).
    pub fn mark_failure_cause(&self, cause: StopCause) {
        if let Some(bit) = cause.failure_bit() {
            self.mark_failure(bit);
        }
    }

    /// Returns accumulated failure bits (Acquire).
    pub fn failures(&self) -> u64 {
        self.failures.load(Ordering::Acquire)
    }

    /// Whether any failure bit is set.
    pub fn has_failure(&self) -> bool {
        self.failures() != 0
    }

    /// Marks the gateway thread as exited (atomic only; safe in Drop/unwind).
    pub fn mark_thread_exited(&self) {
        self.thread_exited.store(true, Ordering::Release);
    }

    /// Whether the gateway thread has exited.
    pub fn thread_exited(&self) -> bool {
        self.thread_exited.load(Ordering::Acquire)
    }

    /// Records one active connection task.
    pub fn note_task_started(&self) {
        self.active_tasks.fetch_add(1, Ordering::AcqRel);
    }

    /// Records one connection task finished/dropped.
    pub fn note_task_finished(&self) {
        let _ = self.active_tasks.fetch_sub(1, Ordering::AcqRel);
    }

    /// Current active connection task count.
    pub fn active_tasks(&self) -> usize {
        self.active_tasks.load(Ordering::Acquire)
    }

    /// Absolute drain deadline: `min(G + 100 ms, T0 + 120 ms)`.
    pub fn drain_deadline(&self, gateway_observed: Instant) -> Option<Instant> {
        self.origin()
            .map(|t0| drain_deadline_for(t0, gateway_observed))
    }

    /// Absolute +120 ms task-collection deadline from T0.
    pub fn task_collection_deadline(&self) -> Option<Instant> {
        self.origin().map(task_collection_deadline_for)
    }

    /// Absolute +160 ms thread/task target from T0.
    pub fn thread_target(&self) -> Option<Instant> {
        self.origin().map(thread_target_for)
    }

    /// Absolute +200 ms runtime release deadline from T0.
    pub fn total_deadline(&self) -> Option<Instant> {
        self.origin().map(total_deadline_for)
    }

    /// Names of set failure bits for diagnostics.
    pub fn failure_names(&self) -> String {
        let bits = self.failures();
        let names = [
            (FAILURE_ADMIN, "admin"),
            (FAILURE_LISTENER, "listener"),
            (FAILURE_PANIC, "panic"),
            (FAILURE_THREAD_EXIT, "thread_exit"),
            (FAILURE_CONTROL_LOST, "control_lost"),
            (FAILURE_STARTUP, "startup"),
            (FAILURE_DRAIN_TIMEOUT, "drain_timeout"),
            (FAILURE_TASKS_ABORTED, "tasks_aborted"),
            (FAILURE_TASK_COLLECT_TIMEOUT, "task_collect_timeout"),
            (FAILURE_THREAD_TARGET, "thread_target"),
            (FAILURE_TOTAL_BUDGET, "total_budget"),
            (FAILURE_TASK_PANIC, "task_panic"),
            (FAILURE_TASKS_REMAIN, "tasks_remain"),
            (FAILURE_LOG_FLUSH, "log_flush"),
            (FAILURE_CLEANUP, "cleanup"),
            (FAILURE_TASK_UNEXPECTED_CANCEL, "task_unexpected_cancel"),
            (FAILURE_HEALTH_PROBE, "health_probe"),
            (FAILURE_THREADS_UNJOINED, "threads_unjoined"),
            (FAILURE_STORAGE_CLOSE, "storage_close"),
            (FAILURE_NODE, "node"),
        ];
        let mut output = Vec::new();
        for (bit, name) in names {
            if bits & bit != 0 {
                output.push(name);
            }
        }
        if output.is_empty() {
            "none".to_owned()
        } else {
            output.join(",")
        }
    }
}

/// Pure drain deadline computation with strict upper bound.
pub fn drain_deadline_for(t0: Instant, gateway_observed: Instant) -> Instant {
    let relative = gateway_observed + GATEWAY_DRAIN_BUDGET;
    let hard = t0 + DRAIN_HARD_DEADLINE;
    if relative < hard { relative } else { hard }
}

/// Absolute task-collection deadline `T0 + 120 ms`.
pub fn task_collection_deadline_for(t0: Instant) -> Instant {
    t0 + DRAIN_HARD_DEADLINE
}

/// Absolute thread/task target `T0 + 160 ms`.
pub fn thread_target_for(t0: Instant) -> Instant {
    t0 + THREAD_TARGET
}

/// Absolute runtime release budget `T0 + 200 ms`.
pub fn total_deadline_for(t0: Instant) -> Instant {
    t0 + TOTAL_SHUTDOWN_BUDGET
}

/// Strict deadline check: completion at the exact deadline is not overrun.
pub fn deadline_exceeded(now: Instant, deadline: Instant) -> bool {
    now > deadline
}

/// Returns elapsed since `t0` if `now` is after it.
pub fn elapsed_since(t0: Instant, now: Instant) -> Duration {
    now.saturating_duration_since(t0)
}

/// Independent timeline overrun assessment for diagnostics/injection tests.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TimelineOverruns {
    /// Tasks were not fully collected by T0+120 ms.
    pub task_collection: bool,
    /// The gateway thread join returned after T0+160 ms.
    pub thread_target: bool,
    /// Runtime release completed after T0+200 ms.
    pub total_budget: bool,
}

impl TimelineOverruns {
    /// True if any timeline overrun was observed.
    pub fn any(self) -> bool {
        self.task_collection || self.thread_target || self.total_budget
    }
}

/// Assesses all completion times strictly against the shared absolute
/// deadlines; completion at an exact deadline is not an overrun.
pub fn assess_completion_times(
    t0: Instant,
    tasks_collected: Option<Instant>,
    join_returned: Instant,
    runtime_released: Instant,
) -> TimelineOverruns {
    TimelineOverruns {
        task_collection: tasks_collected
            .is_some_and(|time| deadline_exceeded(time, task_collection_deadline_for(t0))),
        thread_target: deadline_exceeded(join_returned, thread_target_for(t0)),
        total_budget: deadline_exceeded(runtime_released, total_deadline_for(t0)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn deadlines_use_shared_origin_and_never_extend_late_observation() {
        let t0 = Instant::now();
        let cases = [
            (0u64, 100u64, 100u64),
            (30, 120, 90),
            (120, 120, 0),
            (125, 120, 0),
        ];
        for (observed_ms, expected_deadline_ms, expected_remaining_ms) in cases {
            let g = t0 + Duration::from_millis(observed_ms);
            let d = drain_deadline_for(t0, g);
            let expected = t0 + Duration::from_millis(expected_deadline_ms);
            assert_eq!(d, expected);
            let g_remaining = expected.saturating_duration_since(g);
            assert_eq!(g_remaining, Duration::from_millis(expected_remaining_ms));
            assert_eq!(
                task_collection_deadline_for(t0),
                t0 + Duration::from_millis(120)
            );
            assert_eq!(thread_target_for(t0), t0 + Duration::from_millis(160));
            assert_eq!(total_deadline_for(t0), t0 + Duration::from_millis(200));
        }
        assert!(!deadline_exceeded(
            t0 + Duration::from_millis(120),
            t0 + Duration::from_millis(120)
        ));
        assert!(deadline_exceeded(
            t0 + Duration::from_millis(121),
            t0 + Duration::from_millis(120)
        ));
    }

    #[test]
    fn first_cause_is_immutable_and_failures_accumulate() {
        let coordinator = Arc::new(StopCoordinator::new());
        let t0 = coordinator.request_stop(StopCause::Signal);
        assert_eq!(coordinator.first_cause(), Some(StopCause::Signal));
        assert!(!coordinator.has_failure());
        let t1 = coordinator.request_stop(StopCause::GatewayPanic);
        assert_eq!(t1, t0);
        assert_eq!(coordinator.first_cause(), Some(StopCause::Signal));
        assert_eq!(coordinator.failures() & FAILURE_PANIC, FAILURE_PANIC);

        let coordinator = Arc::new(StopCoordinator::new());
        let _ = coordinator.request_stop(StopCause::GatewayListenerError);
        let _ = coordinator.request_stop(StopCause::Signal);
        assert_eq!(
            coordinator.first_cause(),
            Some(StopCause::GatewayListenerError)
        );
        assert!(coordinator.has_failure());
        assert_eq!(coordinator.failure_names(), "listener");
    }

    #[test]
    fn thread_exit_and_task_counts_are_observable_without_channels() {
        let coordinator = Arc::new(StopCoordinator::new());
        assert!(!coordinator.thread_exited());
        coordinator.note_task_started();
        coordinator.note_task_started();
        assert_eq!(coordinator.active_tasks(), 2);
        coordinator.note_task_finished();
        assert_eq!(coordinator.active_tasks(), 1);
        coordinator.mark_thread_exited();
        assert!(coordinator.thread_exited());
        assert!(coordinator.observe_stop(StopCause::ThreadExitedUnexpected));
        assert_eq!(
            coordinator.first_cause(),
            Some(StopCause::ThreadExitedUnexpected)
        );
        assert_eq!(
            coordinator.failures() & FAILURE_THREAD_EXIT,
            FAILURE_THREAD_EXIT
        );
    }
    #[test]
    fn overrun_assessment_reports_each_deadline_independently() {
        let t0 = Instant::now();
        let task_at = t0 + Duration::from_millis(121);
        let thread_at = t0 + Duration::from_millis(161);
        let total_at = t0 + Duration::from_millis(201);
        let assessment = assess_completion_times(t0, Some(task_at), thread_at, total_at);
        assert_eq!(
            assessment,
            TimelineOverruns {
                task_collection: true,
                thread_target: true,
                total_budget: true,
            }
        );
        let exact = assess_completion_times(
            t0,
            Some(t0 + Duration::from_millis(120)),
            t0 + Duration::from_millis(160),
            t0 + Duration::from_millis(200),
        );
        assert!(!exact.any());
        let task_only = assess_completion_times(
            t0,
            Some(t0 + Duration::from_millis(121)),
            t0 + Duration::from_millis(160),
            t0 + Duration::from_millis(200),
        );
        assert!(task_only.task_collection && !task_only.thread_target && !task_only.total_budget);
        let thread_only = assess_completion_times(
            t0,
            Some(t0 + Duration::from_millis(120)),
            t0 + Duration::from_millis(161),
            t0 + Duration::from_millis(200),
        );
        assert!(
            !thread_only.task_collection && thread_only.thread_target && !thread_only.total_budget
        );
        let total_only = assess_completion_times(
            t0,
            Some(t0 + Duration::from_millis(120)),
            t0 + Duration::from_millis(160),
            t0 + Duration::from_millis(201),
        );
        assert!(
            !total_only.task_collection && !total_only.thread_target && total_only.total_budget
        );
    }
    #[test]
    fn concurrent_stop_publication_keeps_one_origin_and_accumulates_failures() {
        use std::sync::Barrier;
        let coordinator = Arc::new(StopCoordinator::new());
        let barrier = Arc::new(Barrier::new(8));
        let mut handles = Vec::new();
        for index in 0..8 {
            let coordinator = Arc::clone(&coordinator);
            let barrier = Arc::clone(&barrier);
            handles.push(std::thread::spawn(move || {
                barrier.wait();
                let cause = match index % 4 {
                    0 => StopCause::Signal,
                    1 => StopCause::GatewayPanic,
                    2 => StopCause::GatewayListenerError,
                    _ => StopCause::AdminFailure,
                };
                coordinator.request_stop(cause)
            }));
        }
        let origins: Vec<Instant> = handles
            .into_iter()
            .map(|handle| handle.join().expect("stop thread"))
            .collect();
        let first = origins[0];
        assert!(origins.iter().all(|origin| *origin == first));
        assert_eq!(coordinator.origin(), Some(first));
        let first_cause = coordinator.first_cause().expect("first cause");
        assert!(matches!(
            first_cause,
            StopCause::Signal
                | StopCause::GatewayPanic
                | StopCause::GatewayListenerError
                | StopCause::AdminFailure
        ));
        let bits = coordinator.failures();
        assert_ne!(bits, 0);
        assert!(bits & (FAILURE_PANIC | FAILURE_LISTENER | FAILURE_ADMIN) != 0);
    }
}
