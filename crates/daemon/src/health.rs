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

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use bytes::Bytes;
use http_body_util::{BodyExt, Empty};
use hyper::Request;
use hyper_util::rt::TokioIo;
use nexcab_core::{HealthCheck, RouteSnapshot, Visibility};
use nexcab_protocol::node_message::{
    DirectoryUpdate, HealthReport, MessageError, NodeMessage, ServiceHealth, ServiceStatus,
    decode_message, encode_message,
};
use rusqlite::{Connection, OptionalExtension, params};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::task::JoinSet;

use crate::services::ServiceRegistry;
use crate::storage::{StorageError, open_database};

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
    received_mono_ms: i64,
}

/// In-memory health state for one peer generation.
#[derive(Debug, Clone)]
struct PeerHealth {
    generation: u64,
    grant_id: Option<String>,
    previous_directory_version: Option<u64>,
    last_seq: Option<(u64, u64)>,
    views: BTreeMap<String, HealthView>,
}

/// Outcome of validating a read against the current grant and projection.
enum ReadAuthorization {
    /// Authorized read for the given current directory version.
    Authorized {
        /// Current projection version.
        current_version: u64,
    },
    /// No view may be disclosed; cached watermark handling already applied.
    Hidden,
}

#[derive(Debug)]
struct HealthState {
    connection: Connection,
    peers: BTreeMap<String, PeerHealth>,
}

/// Callback receiving concise, secret-free health diagnostics.
pub type HealthLogSink = Arc<dyn Fn(&str) + Send + Sync>;

/// Coordinator for display-only service health views.
pub struct HealthCoordinator {
    local_node_id: String,
    report_ttl_ms: i64,
    report_interval: Duration,
    state: Mutex<HealthState>,
    probes: Mutex<ProbeTracker>,
    log_sink: Mutex<Option<HealthLogSink>>,
}

impl fmt::Debug for HealthCoordinator {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("HealthCoordinator")
            .field("local_node_id", &self.local_node_id)
            .finish_non_exhaustive()
    }
}

fn status_label(status: ServiceStatus) -> &'static str {
    match status {
        ServiceStatus::Healthy => "healthy",
        ServiceStatus::Unhealthy => "unhealthy",
        ServiceStatus::Unknown => "unknown",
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

impl HealthCoordinator {
    /// Opens the shared database and prepares the coordinator.
    pub fn open(path: &Path, local_node_id: impl Into<String>) -> Result<Self, HealthError> {
        let (connection, _) = open_database(path)?;
        Ok(Self {
            local_node_id: local_node_id.into(),
            report_ttl_ms: HEALTH_REPORT_TTL_MS,
            report_interval: Duration::from_millis(30_000),
            state: Mutex::new(HealthState {
                connection,
                peers: BTreeMap::new(),
            }),
            probes: Mutex::new(ProbeTracker::default()),
            log_sink: Mutex::new(None),
        })
    }

    /// Attaches a diagnostics sink; records never contain secrets or upstream
    /// addresses beyond the entry id.
    pub fn set_log_sink(&self, sink: HealthLogSink) {
        *self.log_sink.lock().expect("health log sink") = Some(sink);
    }

    fn log(&self, message: &str) {
        if let Some(sink) = self.log_sink.lock().expect("health log sink").as_ref() {
            sink(message);
        }
    }

    /// Overrides the report expiry window (tests and configuration).
    pub fn with_report_ttl_ms(mut self, report_ttl_ms: i64) -> Self {
        self.report_ttl_ms = report_ttl_ms.max(1);
        self
    }

    /// Overrides the interval between outgoing owner health reports.
    pub fn with_report_interval(mut self, interval: Duration) -> Self {
        if !interval.is_zero() {
            self.report_interval = interval;
        }
        self
    }

    /// Returns the interval between outgoing owner health reports.
    pub fn report_interval(&self) -> Duration {
        self.report_interval
    }

    /// Returns the local node id.
    pub fn local_node_id(&self) -> &str {
        &self.local_node_id
    }

    /// Releases the SQLite file handle held by this coordinator.
    pub fn close(&self) -> Result<(), HealthError> {
        let mut state = self.state.lock().expect("health state");
        state.peers.clear();
        let placeholder = Connection::open_in_memory()?;
        let old = std::mem::replace(&mut state.connection, placeholder);
        old.close().map_err(|(_, error)| HealthError::Sqlite(error))
    }

    /// Records that a new session generation became Ready for `peer`.
    ///
    /// All previous health for that peer is cleared: a reconnected session must
    /// rebind health from a report on the new generation, even when the
    /// directory version is unchanged.
    pub fn on_session_ready(&self, peer: &str, generation: u64) {
        let mut state = self.state.lock().expect("health state");
        state.peers.insert(
            peer.to_owned(),
            PeerHealth {
                generation,
                grant_id: None,
                previous_directory_version: None,
                last_seq: None,
                views: BTreeMap::new(),
            },
        );
        self.log(&format!(
            "health: cleared peer={peer} generation={generation}"
        ));
    }

    /// Records that the Ready generation for `peer` closed.
    ///
    /// Health for the matching generation is cleared. A late report arriving
    /// afterwards has no Ready generation and is rejected with
    /// [`HealthError::NotReady`].
    pub fn on_session_closed(&self, peer: &str, generation: u64) {
        let mut state = self.state.lock().expect("health state");
        let matches = state
            .peers
            .get(peer)
            .is_some_and(|peer_health| peer_health.generation == generation);
        if matches {
            state.peers.remove(peer);
        }
        self.log(&format!(
            "health: session closed peer={peer} generation={generation}"
        ));
    }

    /// Clears health for a peer whose outbound grant was revoked.
    pub fn revoke_outbound(&self, peer: &str) {
        let mut state = self.state.lock().expect("health state");
        if let Some(peer_health) = state.peers.get_mut(peer) {
            peer_health.views.clear();
            peer_health.last_seq = None;
            peer_health.grant_id = None;
            peer_health.previous_directory_version = None;
        }
    }

    /// Applies one received health report with one synthetic clock value used
    /// for both monotonic TTL ordering and display time.
    pub fn apply_report(
        &self,
        peer: &str,
        generation: u64,
        grant_id: Option<&str>,
        report: &HealthReport,
        now_ms: i64,
    ) -> Result<ReportOutcome, HealthError> {
        self.apply_report_at(peer, generation, grant_id, report, now_ms, now_ms)
    }

    /// Applies one received health report.
    ///
    /// `mono_now_ms` is the monotonic receipt time used for TTL decisions;
    /// `wall_now_ms` is the display-only wall-clock receive timestamp.
    pub fn apply_report_at(
        &self,
        peer: &str,
        generation: u64,
        grant_id: Option<&str>,
        report: &HealthReport,
        mono_now_ms: i64,
        wall_now_ms: i64,
    ) -> Result<ReportOutcome, HealthError> {
        // Encoding validates the report shape, unknown fields and ranges.
        encode_message(&NodeMessage::HealthReport(report.clone()))?;

        if report.node_id != peer {
            self.log(&format!(
                "health: report rejected peer={peer} generation={generation} error=source_mismatch claimed={}",
                report.node_id
            ));
            return Err(HealthError::SourceMismatch {
                peer: peer.to_owned(),
                claimed: report.node_id.clone(),
            });
        }
        let Some(grant_id) = grant_id else {
            self.log(&format!(
                "health: report rejected peer={peer} generation={generation} error=missing_grant_id"
            ));
            return Err(HealthError::MissingGrantId {
                peer: peer.to_owned(),
            });
        };
        if report.grant_id.as_deref() != Some(grant_id) {
            self.log(&format!(
                "health: report rejected peer={peer} generation={generation} error=grant_mismatch"
            ));
            return Err(HealthError::GrantMismatch {
                expected: grant_id.to_owned(),
                actual: report.grant_id.clone(),
            });
        }
        let Some(report_seq) = report.report_seq else {
            self.log(&format!(
                "health: report rejected peer={peer} generation={generation} error=missing_report_seq"
            ));
            return Err(HealthError::MissingReportSeq {
                peer: peer.to_owned(),
            });
        };

        let mut state = self.state.lock().expect("health state");
        let active_grant: Option<String> = state
            .connection
            .query_row(
                "SELECT grant_id FROM relations \
                 WHERE peer = ?1 AND direction = 'outbound' AND state = 'active'",
                params![peer],
                |row| row.get(0),
            )
            .optional()?;
        match active_grant {
            Some(active) if active == grant_id => {}
            Some(active) => {
                self.log(&format!(
                    "health: report rejected peer={peer} generation={generation} error=grant_mismatch"
                ));
                return Err(HealthError::GrantMismatch {
                    expected: active,
                    actual: report.grant_id.clone(),
                });
            }
            None => {
                self.log(&format!(
                    "health: report rejected peer={peer} generation={generation} error=unauthorized"
                ));
                return Err(HealthError::Unauthorized {
                    peer: peer.to_owned(),
                    grant_id: Some(grant_id.to_owned()),
                });
            }
        }

        let current_version =
            current_projection_version(&state.connection, peer)?.ok_or_else(|| {
                HealthError::NoDirectory {
                    peer: peer.to_owned(),
                }
            })?;

        {
            let peer_health = state
                .peers
                .get_mut(peer)
                .ok_or_else(|| HealthError::NotReady {
                    peer: peer.to_owned(),
                })?;
            if peer_health.generation != generation {
                return Err(HealthError::GenerationMismatch {
                    peer: peer.to_owned(),
                    expected: peer_health.generation,
                    actual: generation,
                });
            }
            if peer_health.grant_id.as_deref() != Some(grant_id) {
                // A re-authorized edge starts with fresh health; old-grant
                // views must never mix into the new authorization.
                peer_health.grant_id = Some(grant_id.to_owned());
                peer_health.views.clear();
                peer_health.last_seq = None;
                peer_health.previous_directory_version = None;
            }
            if peer_health.previous_directory_version != Some(current_version) {
                // A new directory version invalidates every earlier view
                // (removed entries disappear) and starts a new sequence space.
                peer_health.previous_directory_version = Some(current_version);
                peer_health.last_seq = None;
                peer_health.views.clear();
            }
            if report.directory_version < current_version {
                self.log(&format!(
                    "health: report peer={peer} generation={generation} outcome=stale_version current={current_version} reported={}",
                    report.directory_version
                ));
                return Ok(ReportOutcome::StaleVersion {
                    current: current_version,
                    reported: report.directory_version,
                });
            }
            if report.directory_version > current_version {
                self.log(&format!(
                    "health: report peer={peer} generation={generation} outcome=future_version current={current_version} reported={}",
                    report.directory_version
                ));
                return Ok(ReportOutcome::FutureVersion {
                    current: current_version,
                    reported: report.directory_version,
                });
            }
            if let Some((version, last_seq)) = peer_health.last_seq {
                if version == current_version && report_seq <= last_seq {
                    self.log(&format!(
                        "health: report peer={peer} generation={generation} outcome=replay last_seq={last_seq} reported={report_seq}"
                    ));
                    return Ok(ReportOutcome::Replay {
                        last_seq,
                        reported: report_seq,
                    });
                }
            }
        }

        let known = projection_entry_ids(&state.connection, peer)?;
        let mut updated = 0usize;
        let mut ignored_unknown = 0usize;
        let mut statuses: Vec<String> = Vec::new();
        let peer_health = state
            .peers
            .get_mut(peer)
            .expect("peer health checked above");
        peer_health.last_seq = Some((current_version, report_seq));
        for service in &report.services {
            if !known.contains(&service.entry_id) {
                ignored_unknown += 1;
                continue;
            }
            peer_health.views.insert(
                service.entry_id.clone(),
                HealthView {
                    peer: peer.to_owned(),
                    entry_id: service.entry_id.clone(),
                    directory_version: current_version,
                    generation,
                    status: service.status,
                    last_status: service.status,
                    observed_at_ms: wall_now_ms,
                    report_seq,
                    received_mono_ms: mono_now_ms,
                },
            );
            statuses.push(format!(
                "{}={}",
                service.entry_id,
                status_label(service.status)
            ));
            updated += 1;
        }
        self.log(&format!(
            "health: report peer={peer} generation={generation} outcome=applied version={current_version} seq={report_seq} updated={updated} ignored_unknown={ignored_unknown} statuses={}",
            statuses.join(",")
        ));
        Ok(ReportOutcome::Applied {
            updated,
            ignored_unknown,
        })
    }

    /// Returns the displayed status for one entry at monotonic time `now_ms`.
    ///
    /// A view whose report is older than the TTL on the monotonic clock
    /// displays `unknown` while the stored `last_status` and `observed_at_ms`
    /// (wall clock) remain available. Reads are limited to entries present in
    /// the current directory projection and require an active outbound grant;
    /// authorization or projection read errors hide the view without resetting
    /// cached views or the anti-replay watermark.
    pub fn view(&self, peer: &str, entry_id: &str, now_ms: i64) -> Option<HealthView> {
        self.view_internal(peer, entry_id, now_ms)
    }

    /// Returns the displayed status for one entry at monotonic time `now_ms`.
    pub fn view_at(&self, peer: &str, entry_id: &str, now_mono_ms: i64) -> Option<HealthView> {
        self.view_internal(peer, entry_id, now_mono_ms)
    }

    /// Returns the displayed status for one entry using the process monotonic
    /// clock.
    pub fn view_now(&self, peer: &str, entry_id: &str) -> Option<HealthView> {
        self.view_internal(peer, entry_id, monotonic_now_ms())
    }

    fn view_internal(&self, peer: &str, entry_id: &str, now_mono_ms: i64) -> Option<HealthView> {
        let mut state = self.state.lock().expect("health state");
        let ReadAuthorization::Authorized { current_version } =
            self.revalidate_cached_health(&mut state, peer)
        else {
            return None;
        };
        let peer_health = state.peers.get(peer)?;
        let view = peer_health.views.get(entry_id)?;
        if view.directory_version != current_version {
            return None;
        }
        Some(self.expire(view.clone(), now_mono_ms))
    }

    /// Validates cached health against the peer's current active outbound
    /// grant and current directory projection version.
    ///
    /// Query or decode errors hide views without touching cached views or the
    /// anti-replay watermark: an unavailable read must never be mistaken for a
    /// new grant or directory version. Only confirmed transitions reset the
    /// corresponding watermark: a confirmed revoked/replaced grant clears the
    /// views, sequence and version fence, and a confirmed different directory
    /// version clears the views and sequence while keeping the grant. A
    /// confirmed missing projection hides views without resetting the
    /// sequence watermark.
    fn revalidate_cached_health(&self, state: &mut HealthState, peer: &str) -> ReadAuthorization {
        let active_grant = match current_outbound_grant(&state.connection, peer) {
            Ok(grant) => grant,
            Err(_) => return ReadAuthorization::Hidden,
        };
        let current_version = match current_projection_version(&state.connection, peer) {
            Ok(version) => version,
            Err(_) => return ReadAuthorization::Hidden,
        };
        let Some(active_grant) = active_grant else {
            // Confirmed revocation: no active outbound grant, so the cached
            // views and watermark for the old grant are invalid.
            let mut invalidated = false;
            if let Some(peer_health) = state.peers.get_mut(peer) {
                invalidated |= !peer_health.views.is_empty();
                peer_health.views.clear();
                peer_health.last_seq = None;
                peer_health.previous_directory_version = None;
                peer_health.grant_id = None;
            }
            if invalidated {
                self.log(&format!(
                    "health: cache invalidated peer={peer} reason=outbound_revoked"
                ));
            }
            return ReadAuthorization::Hidden;
        };
        let mut invalidated = false;
        let mut revoked_by_grant_change = false;
        if let Some(peer_health) = state.peers.get_mut(peer) {
            if peer_health.grant_id.as_deref() != Some(active_grant.as_str()) {
                invalidated |= !peer_health.views.is_empty();
                peer_health.views.clear();
                peer_health.last_seq = None;
                peer_health.previous_directory_version = None;
                peer_health.grant_id = Some(active_grant);
                revoked_by_grant_change = true;
            }
        }
        let Some(version) = current_version else {
            // Confirmed missing projection hides reads but keeps the replay
            // watermark so a later same-version projection cannot accept a
            // repeated sequence number.
            if invalidated {
                self.log(&format!(
                    "health: cache invalidated peer={peer} reason=grant_changed"
                ));
            }
            return ReadAuthorization::Hidden;
        };
        if let Some(peer_health) = state.peers.get_mut(peer) {
            if peer_health.previous_directory_version != Some(version) {
                invalidated |= !peer_health.views.is_empty();
                peer_health.views.clear();
                peer_health.last_seq = None;
                peer_health.previous_directory_version = Some(version);
            }
        }
        if invalidated {
            let reason = if revoked_by_grant_change {
                "grant_changed"
            } else {
                "directory_version_changed"
            };
            self.log(&format!(
                "health: cache invalidated peer={peer} reason={reason} version={version}"
            ));
        }
        ReadAuthorization::Authorized {
            current_version: version,
        }
    }

    /// Returns all views for one peer at monotonic time `now_ms`, sorted by
    /// entry id. Views from an older directory version, removed entries and
    /// revoked/regranted edges are excluded.
    pub fn views(&self, peer: &str, now_ms: i64) -> Vec<HealthView> {
        self.views_internal(peer, now_ms)
    }

    /// Returns all views for one peer at monotonic time `now_ms`.
    pub fn views_at(&self, peer: &str, now_mono_ms: i64) -> Vec<HealthView> {
        self.views_internal(peer, now_mono_ms)
    }

    /// Returns all views for one peer using the process monotonic clock.
    pub fn views_now(&self, peer: &str) -> Vec<HealthView> {
        self.views_internal(peer, monotonic_now_ms())
    }

    fn views_internal(&self, peer: &str, now_mono_ms: i64) -> Vec<HealthView> {
        let mut state = self.state.lock().expect("health state");
        let ReadAuthorization::Authorized { current_version } =
            self.revalidate_cached_health(&mut state, peer)
        else {
            return Vec::new();
        };
        state
            .peers
            .get(peer)
            .map(|peer_health| {
                peer_health
                    .views
                    .values()
                    .filter(|view| view.directory_version == current_version)
                    .cloned()
                    .map(|view| self.expire(view, now_mono_ms))
                    .collect()
            })
            .unwrap_or_default()
    }

    /// Records one active probe outcome for a local service entry.
    pub fn record_probe(&self, entry_id: &str, success: bool, now_ms: i64) {
        let mut probes = self.probes.lock().expect("health probes");
        let before = probes
            .get(entry_id)
            .map(ProbeState::service_status)
            .unwrap_or(ServiceStatus::Unknown);
        probes.record(entry_id, success, now_ms);
        let after = probes
            .get(entry_id)
            .map(ProbeState::service_status)
            .unwrap_or(ServiceStatus::Unknown);
        drop(probes);
        if before != after || after == ServiceStatus::Unhealthy {
            self.log(&format!(
                "health: probe entry={entry_id} success={success} status={after:?} at_ms={now_ms}"
            ));
        }
    }

    /// Returns the current display status for one local entry.
    pub fn local_service_status(&self, entry_id: &str) -> ServiceStatus {
        self.probes
            .lock()
            .expect("health probes")
            .get(entry_id)
            .map(ProbeState::service_status)
            .unwrap_or(ServiceStatus::Unknown)
    }

    /// Builds an owner health report for the given published entry ids.
    pub fn build_report(
        &self,
        node_id: &str,
        directory_version: u64,
        grant_id: &str,
        report_seq: u64,
        entry_ids: &[String],
    ) -> HealthReport {
        let probes = self.probes.lock().expect("health probes");
        let services = entry_ids
            .iter()
            .map(|entry_id| ServiceHealth {
                entry_id: entry_id.clone(),
                status: probes
                    .get(entry_id)
                    .map(ProbeState::service_status)
                    .unwrap_or(ServiceStatus::Unknown),
            })
            .collect();
        HealthReport {
            node_id: node_id.to_owned(),
            directory_version,
            services,
            report_seq: Some(report_seq),
            grant_id: Some(grant_id.to_owned()),
        }
    }

    fn expire(&self, mut view: HealthView, now_mono_ms: i64) -> HealthView {
        if now_mono_ms.saturating_sub(view.received_mono_ms) > self.report_ttl_ms {
            view.status = ServiceStatus::Unknown;
        } else {
            view.status = view.last_status;
        }
        view
    }
}

fn current_outbound_grant(
    connection: &Connection,
    peer: &str,
) -> Result<Option<String>, HealthError> {
    let grant: Option<String> = connection
        .query_row(
            "SELECT grant_id FROM relations \
             WHERE peer = ?1 AND direction = 'outbound' AND state = 'active'",
            params![peer],
            |row| row.get(0),
        )
        .optional()?;
    Ok(grant)
}

fn current_projection_version(
    connection: &Connection,
    source: &str,
) -> Result<Option<u64>, HealthError> {
    let row: Option<(i64, Vec<u8>)> = connection
        .query_row(
            "SELECT version, snapshot FROM remote_directory_projections \
             WHERE source_node_id = ?1",
            params![source],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .optional()?;
    let Some((version, snapshot)) = row else {
        return Ok(None);
    };
    match decode_message(&snapshot)? {
        NodeMessage::DirectoryUpdate(update) if update.node_id == source => {
            let version = u64::try_from(version).map_err(|_| HealthError::ProjectionCorrupt {
                source: source.to_owned(),
            })?;
            if update.version != version {
                return Err(HealthError::ProjectionCorrupt {
                    source: source.to_owned(),
                });
            }
            Ok(Some(version))
        }
        _ => Err(HealthError::ProjectionCorrupt {
            source: source.to_owned(),
        }),
    }
}

fn projection_entry_ids(
    connection: &Connection,
    source: &str,
) -> Result<BTreeSet<String>, HealthError> {
    let snapshot: Option<Vec<u8>> = connection
        .query_row(
            "SELECT snapshot FROM remote_directory_projections WHERE source_node_id = ?1",
            params![source],
            |row| row.get(0),
        )
        .optional()?;
    let Some(snapshot) = snapshot else {
        return Ok(BTreeSet::new());
    };
    let update: DirectoryUpdate = match decode_message(&snapshot)? {
        NodeMessage::DirectoryUpdate(update) => update,
        _ => {
            return Err(HealthError::ProjectionCorrupt {
                source: source.to_owned(),
            });
        }
    };
    Ok(update
        .entries
        .into_iter()
        .map(|entry| entry.service.entry_id)
        .collect())
}

/// Outcome of active probes for one local entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProbeStatus {
    /// No probe outcome recorded yet.
    Unknown,
    /// Last probe succeeded.
    Healthy,
    /// At least `HEALTH_PROBE_FAILURE_THRESHOLD` consecutive probes failed.
    Unhealthy,
    /// Fewer than the threshold of consecutive failures so far.
    Degraded,
}

/// Per-entry active probe bookkeeping.
#[derive(Debug, Clone)]
pub struct ProbeState {
    consecutive_failures: u32,
    last_success: bool,
    last_observed_ms: i64,
    status: ProbeStatus,
}

impl Default for ProbeState {
    fn default() -> Self {
        Self {
            consecutive_failures: 0,
            last_success: false,
            last_observed_ms: 0,
            status: ProbeStatus::Unknown,
        }
    }
}

impl ProbeState {
    /// Records one probe outcome at `now_ms`.
    pub fn record(&mut self, success: bool, now_ms: i64) {
        self.last_observed_ms = now_ms;
        self.last_success = success;
        if success {
            self.consecutive_failures = 0;
            self.status = ProbeStatus::Healthy;
        } else {
            self.consecutive_failures = self.consecutive_failures.saturating_add(1);
            self.status = if self.consecutive_failures >= HEALTH_PROBE_FAILURE_THRESHOLD {
                ProbeStatus::Unhealthy
            } else {
                ProbeStatus::Degraded
            };
        }
    }

    /// Current probe status.
    pub fn status(&self) -> ProbeStatus {
        self.status
    }

    /// Consecutive failures recorded so far.
    pub fn consecutive_failures(&self) -> u32 {
        self.consecutive_failures
    }

    /// Whether the last probe succeeded.
    pub fn last_success(&self) -> bool {
        self.last_success
    }

    /// Wall-clock time of the last probe outcome in ms.
    pub fn last_observed_ms(&self) -> i64 {
        self.last_observed_ms
    }

    /// Maps the probe status to a directory health status.
    pub fn service_status(&self) -> ServiceStatus {
        match self.status {
            ProbeStatus::Healthy => ServiceStatus::Healthy,
            ProbeStatus::Unhealthy => ServiceStatus::Unhealthy,
            ProbeStatus::Unknown | ProbeStatus::Degraded => ServiceStatus::Unknown,
        }
    }
}

/// Tracks active probe state for all configured local entries.
#[derive(Debug, Default)]
pub struct ProbeTracker {
    entries: BTreeMap<String, ProbeState>,
}

impl ProbeTracker {
    /// Records a probe result for `entry_id`.
    pub fn record(&mut self, entry_id: &str, success: bool, now_ms: i64) {
        self.entries
            .entry(entry_id.to_owned())
            .or_default()
            .record(success, now_ms);
    }

    /// Returns the probe state for one entry.
    pub fn get(&self, entry_id: &str) -> Option<&ProbeState> {
        self.entries.get(entry_id)
    }

    /// Builds the display report for the configured entries at one directory
    /// version and sequence number.
    pub fn report(
        &self,
        node_id: &str,
        directory_version: u64,
        grant_id: Option<String>,
        report_seq: u64,
    ) -> HealthReport {
        HealthReport {
            node_id: node_id.to_owned(),
            directory_version,
            report_seq: Some(report_seq),
            grant_id,
            services: self
                .entries
                .iter()
                .map(
                    |(entry_id, state)| nexcab_protocol::node_message::ServiceHealth {
                        entry_id: entry_id.clone(),
                        status: state.service_status(),
                    },
                )
                .collect(),
        }
    }
}

/// Runs one active probe round for every enabled shared entry that declares a
/// health check, bounded to [`HEALTH_PROBE_CONCURRENCY`] concurrent probes.
///
/// Probes are display-only: results are recorded on the coordinator and never
/// affect routing, directories or session liveness.
pub async fn probe_snapshot(
    health: &Arc<HealthCoordinator>,
    snapshot: &RouteSnapshot,
    timeout: Duration,
) {
    let (_shutdown, shutdown_rx) = tokio::sync::watch::channel(false);
    probe_snapshot_with_shutdown(health, snapshot, timeout, shutdown_rx).await;
}

/// Runs one active probe round that stops as soon as `shutdown` flips.
///
/// Queued probes are never started and in-flight probes are aborted, so the
/// caller can honour a bounded process stop budget regardless of how many
/// probe targets hang. A `true` value (or a dropped shutdown sender) ends the
/// round immediately without recording results for cancelled probes.
pub async fn probe_snapshot_with_shutdown(
    health: &Arc<HealthCoordinator>,
    snapshot: &RouteSnapshot,
    timeout: Duration,
    mut shutdown: tokio::sync::watch::Receiver<bool>,
) {
    if *shutdown.borrow() {
        return;
    }
    let semaphore = Arc::new(tokio::sync::Semaphore::new(HEALTH_PROBE_CONCURRENCY));
    let mut tasks = JoinSet::new();
    for (group, entry) in snapshot.iter_entries() {
        if !group.enabled {
            continue;
        }
        let visibility = entry.visibility.unwrap_or(group.visibility);
        if visibility != Visibility::Shared {
            continue;
        }
        let Some(check) = entry.effective_health_check(group) else {
            continue;
        };
        let check = check.clone();
        let host = entry.upstream.host().to_owned();
        let port = entry.upstream.port();
        let entry_id = entry.entry_id.clone();
        let permit_source = Arc::clone(&semaphore);
        let mut task_shutdown = shutdown.clone();
        tasks.spawn(async move {
            if *task_shutdown.borrow() {
                return None;
            }
            let _permit = tokio::select! {
                biased;
                _ = task_shutdown.changed() => return None,
                permit = permit_source.acquire_owned() => match permit {
                    Ok(permit) => permit,
                    Err(_) => return None,
                },
            };
            if *task_shutdown.borrow() {
                return None;
            }
            let success = tokio::select! {
                biased;
                _ = task_shutdown.changed() => return None,
                success = probe_target(&host, port, &check, timeout) => success,
            };
            Some((entry_id, success))
        });
    }
    loop {
        tokio::select! {
            biased;
            changed = shutdown.changed() => {
                if changed.is_err() || *shutdown.borrow() {
                    break;
                }
            }
            joined = tasks.join_next() => {
                match joined {
                    Some(Ok(Some((entry_id, success)))) => {
                        health.record_probe(&entry_id, success, wall_clock_ms());
                    }
                    Some(Ok(None)) | Some(Err(_)) => {}
                    None => return,
                }
            }
        }
    }
    tasks.abort_all();
    while tasks.join_next().await.is_some() {}
}

/// Runs one probe attempt against `host` and the upstream or declared port.
pub async fn probe_target(
    host: &str,
    upstream_port: u16,
    check: &HealthCheck,
    timeout: Duration,
) -> bool {
    match check {
        HealthCheck::Http { path } => {
            tokio::time::timeout(timeout, probe_http(host, upstream_port, path))
                .await
                .unwrap_or(false)
        }
        HealthCheck::Tcp { port, payload } => {
            tokio::time::timeout(timeout, probe_tcp(host, *port, payload.as_deref()))
                .await
                .unwrap_or(false)
        }
    }
}

fn probe_authority(host: &str, port: u16) -> String {
    if host.contains(':') && !host.starts_with('[') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    }
}

struct AbortOnDrop(tokio::task::JoinHandle<()>);

impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        self.0.abort();
    }
}

async fn probe_http(host: &str, port: u16, path: &str) -> bool {
    let Ok(stream) = TcpStream::connect((host, port)).await else {
        return false;
    };
    let io = TokioIo::new(stream);
    let Ok((mut sender, connection)) = hyper::client::conn::http1::handshake(io).await else {
        return false;
    };
    // Drive the HTTP/1 connection in its own task so a server closing right
    // after the response cannot race the request future; dropping this guard
    // aborts the task on timeout or early return.
    let _connection_guard = AbortOnDrop(tokio::spawn(async move {
        let _ = connection.await;
    }));
    let authority = probe_authority(host, port);
    let Ok(request) = Request::builder()
        .method(hyper::Method::GET)
        .uri(path)
        .header(hyper::header::HOST, authority.as_str())
        .header(hyper::header::CONNECTION, "close")
        .body(Empty::<Bytes>::new())
    else {
        return false;
    };
    let Ok(mut response) = sender.send_request(request).await else {
        return false;
    };
    let status = response.status();
    let acceptable = status.is_success() || status.is_redirection();
    // Drain at most HEALTH_PROBE_MAX_BODY_BYTES of the body so the HTTP
    // message boundary is handled by hyper without depending on body text
    // encoding or on the server closing the connection.
    let mut drained = 0usize;
    while let Some(frame) = response.body_mut().frame().await {
        let Ok(frame) = frame else {
            break;
        };
        if let Some(data) = frame.data_ref() {
            drained = drained.saturating_add(data.len());
            if drained >= HEALTH_PROBE_MAX_BODY_BYTES {
                break;
            }
        }
    }
    acceptable
}

async fn probe_tcp(host: &str, port: u16, payload: Option<&str>) -> bool {
    let Ok(mut stream) = TcpStream::connect((host, port)).await else {
        return false;
    };
    let Some(payload) = payload else {
        return true;
    };
    if stream.write_all(payload.as_bytes()).await.is_err() {
        return false;
    }
    let _ = stream.flush().await;
    let mut buffer = [0u8; 64];
    matches!(stream.read(&mut buffer).await, Ok(read) if read > 0)
}

/// Background active-probe loop for the daemon runtime.
///
/// Runs on a dedicated thread and stops through a watch channel before the
/// health coordinator's database handle is released.
pub struct HealthProbeService {
    shutdown: tokio::sync::watch::Sender<bool>,
    join: Option<std::thread::JoinHandle<()>>,
}

impl std::fmt::Debug for HealthProbeService {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("HealthProbeService")
            .finish_non_exhaustive()
    }
}

impl HealthProbeService {
    /// Spawns the probe loop with the given interval and per-probe timeout.
    pub fn spawn(
        health: Arc<HealthCoordinator>,
        services: Arc<ServiceRegistry>,
        interval: Duration,
        timeout: Duration,
    ) -> Result<Self, String> {
        let (shutdown, mut shutdown_rx) = tokio::sync::watch::channel(false);
        let join = std::thread::Builder::new()
            .name("nexcab-health-probe".to_owned())
            .spawn(move || {
                let Ok(runtime) = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                else {
                    return;
                };
                runtime.block_on(async move {
                    loop {
                        if *shutdown_rx.borrow() {
                            break;
                        }
                        let snapshot = services.current_snapshot();
                        probe_snapshot_with_shutdown(
                            &health,
                            &snapshot,
                            timeout,
                            shutdown_rx.clone(),
                        )
                        .await;
                        tokio::select! {
                            changed = shutdown_rx.changed() => {
                                if changed.is_err() || *shutdown_rx.borrow() {
                                    break;
                                }
                            }
                            _ = tokio::time::sleep(interval) => {}
                        }
                    }
                });
                // Test-only fault hook: delays the thread return after the
                // probe loop exited, modelling a slow probe-thread teardown
                // without weakening the production path.
                #[cfg(test)]
                crate::app::test_hooks::inject_delay("probe_stop_delay");
            })
            .map_err(|error| format!("health probe thread: {error}"))?;
        Ok(Self {
            shutdown,
            join: Some(join),
        })
    }

    /// Delivers the probe-loop shutdown signal without waiting for the thread.
    pub fn request_stop(&self) {
        let _ = self.shutdown.send(true);
    }

    /// Signals shutdown and waits for the probe thread until `deadline`.
    ///
    /// Returns `(result, unjoined)`. On deadline expiry the join handle is
    /// dropped (the thread continues detached), `unjoined` is true and an
    /// error describes the unjoined probe thread so the caller can include the
    /// fact in its final shutdown diagnostics.
    pub fn stop_and_join_before(&mut self, deadline: Instant) -> (Result<(), String>, bool) {
        self.request_stop();
        let Some(join) = self.join.take() else {
            return (Ok(()), false);
        };
        while !join.is_finished() {
            if Instant::now() >= deadline {
                drop(join);
                return (
                    Err("health probe thread did not stop within budget".to_owned()),
                    true,
                );
            }
            std::thread::sleep(Duration::from_millis(1));
        }
        match join.join() {
            Ok(()) => (Ok(()), false),
            Err(_) => (Err("health probe thread panicked".to_owned()), false),
        }
    }

    /// Stops the probe loop and joins its thread within
    /// [`HEALTH_PROBE_STOP_BUDGET`].
    ///
    /// Returns an error when the thread does not finish inside the budget or
    /// panics; the shutdown signal has already been delivered in that case.
    pub fn stop_and_join(&mut self) -> Result<(), String> {
        let deadline = Instant::now() + HEALTH_PROBE_STOP_BUDGET;
        let (result, _unjoined) = self.stop_and_join_before(deadline);
        result
    }
}

impl Drop for HealthProbeService {
    fn drop(&mut self) {
        let _ = self.stop_and_join();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn probe_service_bounded_join_reports_unjoined_slow_thread() {
        let (shutdown, _rx) = tokio::sync::watch::channel(false);
        let join = std::thread::spawn(|| {
            std::thread::sleep(Duration::from_millis(350));
        });
        let mut service = HealthProbeService {
            shutdown,
            join: Some(join),
        };
        let started = Instant::now();
        let (result, unjoined) =
            service.stop_and_join_before(Instant::now() + Duration::from_millis(40));
        assert!(result.is_err(), "slow probe thread must not join in budget");
        assert!(unjoined, "slow probe thread must be reported unjoined");
        assert!(
            started.elapsed() < Duration::from_millis(200),
            "bounded join waited too long: {:?}",
            started.elapsed()
        );
    }

    #[test]
    fn probe_service_bounded_join_reports_clean_fast_thread() {
        let (shutdown, _rx) = tokio::sync::watch::channel(false);
        let join = std::thread::spawn(|| {});
        let mut service = HealthProbeService {
            shutdown,
            join: Some(join),
        };
        let (result, unjoined) =
            service.stop_and_join_before(Instant::now() + Duration::from_millis(100));
        assert!(result.is_ok(), "fast thread must join: {result:?}");
        assert!(!unjoined);
    }
}
