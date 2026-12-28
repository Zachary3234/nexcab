//! Health constants, errors, shared state and clock helpers.

use std::collections::BTreeMap;
use std::fmt;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use crate::storage::scheduler::Database;
use nexcab_protocol::message::{MessageError, ServiceStatus};

use crate::storage::StorageError;

use super::probe::ProbeTracker;

/// Default health report expiry window: 90 seconds without a new report.
pub const HEALTH_REPORT_TTL_MS: i64 = 90_000;
/// Default active probe interval: 30 seconds.
pub const HEALTH_PROBE_INTERVAL_MS: u64 = 30_000;
/// Default active probe timeout: 5 seconds.
pub const HEALTH_PROBE_TIMEOUT_MS: u64 = 5_000;
/// Consecutive probe failures required before an entry turns `unhealthy`.
pub const HEALTH_PROBE_FAILURE_THRESHOLD: u32 = 3;
/// Maximum number of active probes running concurrently.
pub const HEALTH_PROBE_CONCURRENCY: usize = 8;
/// Maximum number of probe response body bytes drained to reach the message
/// boundary; larger bodies are not required for a health decision.
pub const HEALTH_PROBE_MAX_BODY_BYTES: usize = 64 * 1024;
/// Bounded join budget for stopping the active-probe thread.
pub const HEALTH_PROBE_STOP_BUDGET: Duration = Duration::from_millis(150);

/// Errors raised by health state transitions.
#[derive(Debug)]
pub enum HealthError {
    /// SQLite statement failed.
    Sqlite(rusqlite::Error),
    /// Opening or migrating the database failed.
    Storage(StorageError),
    /// Message encoding or decoding failed.
    Codec(MessageError),
    /// The peer has no Ready session generation.
    NotReady {
        /// Peer node id.
        peer: String,
    },
    /// The supplied generation is not the current Ready generation.
    GenerationMismatch {
        /// Peer node id.
        peer: String,
        /// Generation currently fenced for the peer.
        expected: u64,
        /// Generation supplied by the caller.
        actual: u64,
    },
    /// The report claims a source node other than the authenticated peer.
    SourceMismatch {
        /// Authenticated peer node id.
        peer: String,
        /// Source node id claimed by the report.
        claimed: String,
    },
    /// No active directed outbound grant authorises health reports.
    Unauthorized {
        /// Peer node id.
        peer: String,
        /// Grant id attempted by the caller, if any.
        grant_id: Option<String>,
    },
    /// The report grant id does not match the active outbound grant.
    GrantMismatch {
        /// Grant id currently active for the outbound edge.
        expected: String,
        /// Grant id carried by the report.
        actual: Option<String>,
    },
    /// The peer has no synced directory projection to bind health to.
    NoDirectory {
        /// Peer node id.
        peer: String,
    },
    /// A protocol 1.1 health report is missing `report_seq`.
    MissingReportSeq {
        /// Peer node id.
        peer: String,
    },
    /// A protocol 1.1 health report is missing `grant_id`.
    MissingGrantId {
        /// Peer node id.
        peer: String,
    },
    /// The stored projection row does not match its decoded snapshot.
    ProjectionCorrupt {
        /// Peer node id.
        source: String,
    },
}

impl fmt::Display for HealthError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Sqlite(error) => write!(formatter, "health SQLite error: {error}"),
            Self::Storage(error) => write!(formatter, "health storage error: {error}"),
            Self::Codec(error) => write!(formatter, "health codec error: {error}"),
            Self::NotReady { peer } => {
                write!(formatter, "peer {peer} has no Ready session generation")
            }
            Self::GenerationMismatch {
                peer,
                expected,
                actual,
            } => write!(
                formatter,
                "peer {peer} generation {actual} is not the current Ready generation {expected}"
            ),
            Self::SourceMismatch { peer, claimed } => write!(
                formatter,
                "health report source {claimed} does not match authenticated peer {peer}"
            ),
            Self::Unauthorized { peer, grant_id } => write!(
                formatter,
                "no active outbound grant for peer {peer} and grant {grant_id:?}"
            ),
            Self::GrantMismatch { expected, actual } => write!(
                formatter,
                "health report grant {actual:?} does not match active outbound grant {expected}"
            ),
            Self::NoDirectory { peer } => {
                write!(formatter, "peer {peer} has no synced directory projection")
            }
            Self::MissingReportSeq { peer } => {
                write!(formatter, "health report from {peer} is missing report_seq")
            }
            Self::MissingGrantId { peer } => {
                write!(formatter, "health report from {peer} is missing grant_id")
            }
            Self::ProjectionCorrupt { source } => {
                write!(formatter, "stored projection for {source} is corrupt")
            }
        }
    }
}

impl std::error::Error for HealthError {}

impl From<rusqlite::Error> for HealthError {
    fn from(error: rusqlite::Error) -> Self {
        Self::Sqlite(error)
    }
}

impl From<StorageError> for HealthError {
    fn from(error: StorageError) -> Self {
        Self::Storage(error)
    }
}

impl From<MessageError> for HealthError {
    fn from(error: MessageError) -> Self {
        Self::Codec(error)
    }
}

/// Result of applying one received health report.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReportOutcome {
    /// The report was current and its known entries were updated.
    Applied {
        /// Number of entries whose view was refreshed.
        updated: usize,
        /// Number of reported entries absent from the directory projection.
        ignored_unknown: usize,
    },
    /// The report refers to an older directory version; ignored.
    StaleVersion {
        /// Current projection version.
        current: u64,
        /// Version carried by the report.
        reported: u64,
    },
    /// The report refers to a future directory version. Health is not
    /// overwritten; the caller triggers an authorised full directory pull.
    FutureVersion {
        /// Current projection version.
        current: u64,
        /// Version carried by the report.
        reported: u64,
    },
    /// `report_seq` was not strictly greater than the last accepted value for
    /// this generation and directory version. Health and time are untouched.
    Replay {
        /// Last accepted report sequence.
        last_seq: u64,
        /// Sequence carried by the rejected report.
        reported: u64,
    },
}

/// One display-only service health view.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HealthView {
    /// Peer node id that owns the entry.
    pub peer: String,
    /// Directory entry identifier.
    pub entry_id: String,
    /// Directory version the latest accepted report was bound to.
    pub directory_version: u64,
    /// Session generation the latest accepted report was bound to.
    pub generation: u64,
    /// Displayed status; `Unknown` once the report expired.
    pub status: ServiceStatus,
    /// Last reported status, kept for display after expiry.
    pub last_status: ServiceStatus,
    /// Wall-clock receive time of the latest accepted report in ms (display only).
    pub observed_at_ms: i64,
    /// Sequence number of the latest accepted report.
    pub report_seq: u64,
    /// Monotonic receive time used exclusively for TTL decisions.
    pub(super) received_mono_ms: i64,
}

/// In-memory health state for one peer generation.
#[derive(Debug, Clone)]
pub(super) struct PeerHealth {
    pub(super) generation: u64,
    pub(super) grant_id: Option<String>,
    pub(super) previous_directory_version: Option<u64>,
    pub(super) last_seq: Option<(u64, u64)>,
    pub(super) views: BTreeMap<String, HealthView>,
}

/// Outcome of validating a read against the current grant and projection.
pub(super) enum ReadAuthorization {
    /// Authorized read for the given current directory version.
    Authorized {
        /// Current projection version.
        current_version: u64,
    },
    /// No view may be disclosed; cached watermark handling already applied.
    Hidden,
}

#[derive(Debug)]
pub(super) struct HealthState {
    pub(super) connection: Database,
    pub(super) peers: BTreeMap<String, PeerHealth>,
}

/// Callback receiving concise, secret-free health diagnostics.
pub type HealthLogSink = Arc<dyn Fn(&str) + Send + Sync>;

/// Coordinator for display-only service health views.
pub struct HealthCoordinator {
    pub(super) local_node_id: String,
    pub(super) report_ttl_ms: i64,
    pub(super) report_interval: Duration,
    pub(super) state: Mutex<HealthState>,
    pub(super) probes: Mutex<ProbeTracker>,
    pub(super) log_sink: Mutex<Option<HealthLogSink>>,
}

impl fmt::Debug for HealthCoordinator {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("HealthCoordinator")
            .field("local_node_id", &self.local_node_id)
            .finish_non_exhaustive()
    }
}

static MONOTONIC_ORIGIN: std::sync::OnceLock<Instant> = std::sync::OnceLock::new();

/// Returns process-monotonic milliseconds since the first call.
///
/// Health report TTL is evaluated exclusively on this clock; wall-clock jumps
/// only change the displayed receive timestamp.
pub fn monotonic_now_ms() -> i64 {
    let origin = MONOTONIC_ORIGIN.get_or_init(Instant::now);
    i64::try_from(origin.elapsed().as_millis()).unwrap_or(i64::MAX)
}

/// Returns the current wall-clock time in milliseconds since the Unix epoch.
pub fn wall_clock_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| i64::try_from(duration.as_millis()).unwrap_or(i64::MAX))
        .unwrap_or(0)
}
