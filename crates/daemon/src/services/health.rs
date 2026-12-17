//! CAB-013 service health views, report intake and probe bookkeeping.
//!
//! Health is display-only. Nothing in this module may change directory
//! versions, routing, authorisation or session liveness. Views are kept in
//! memory per peer and are fenced by the current Ready session generation, the
//! active outbound grant, the consumer's current directory projection version
//! and a strictly increasing report sequence.
//!
//! Rules implemented here:
//!
//! - A new Ready generation clears every health view for that peer; reports
//!   from any other generation are rejected, so a report that arrives late
//!   after a session rebuild can never repopulate an old generation.
//! - A report is accepted only for the current directory projection version.
//!   Older versions are ignored; future versions never overwrite health and
//!   signal the caller to trigger an authorised full directory pull.
//! - Within one generation and directory version `report_seq` must strictly
//!   increase. Duplicate or out-of-order reports are ignored without
//!   refreshing the view time.
//! - Entries unknown to the current directory projection are ignored and never
//!   added to the view.
//! - 90 seconds without a new accepted report turns the displayed status into
//!   `unknown` while keeping the last result and receive time.

mod probe;
mod report;
mod store;
#[cfg(test)]
mod tests;
mod types;
mod view;

pub use probe::{
    HealthProbeService, ProbeState, ProbeStatus, ProbeTracker, probe_snapshot,
    probe_snapshot_with_shutdown, probe_target,
};
pub use types::{
    HEALTH_PROBE_CONCURRENCY, HEALTH_PROBE_FAILURE_THRESHOLD, HEALTH_PROBE_INTERVAL_MS,
    HEALTH_PROBE_MAX_BODY_BYTES, HEALTH_PROBE_STOP_BUDGET, HEALTH_PROBE_TIMEOUT_MS,
    HEALTH_REPORT_TTL_MS, HealthCoordinator, HealthError, HealthLogSink, HealthView, ReportOutcome,
    monotonic_now_ms, wall_clock_ms,
};
