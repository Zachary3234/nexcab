//! Health coordinator lifecycle, report intake, probe bookkeeping and report building.

use std::collections::BTreeMap;
use std::path::Path;
use std::sync::Mutex;
use std::time::Duration;

use nexcab_protocol::message::{
    HealthReport, NodeMessage, ServiceHealth, ServiceStatus, encode_message,
};

use crate::storage::scheduler::{Database, Role, Scheduler};
use crate::storage::{FileIdentity, open_component_database, open_database};

use super::probe::{ProbeState, ProbeTracker};
use super::store::{current_outbound_grant, current_projection_version, projection_entry_ids};
use super::types::{
    HEALTH_REPORT_TTL_MS, HealthCoordinator, HealthError, HealthLogSink, HealthState, HealthView,
    PeerHealth, ReportOutcome,
};

fn status_label(status: ServiceStatus) -> &'static str {
    match status {
        ServiceStatus::Healthy => "healthy",
        ServiceStatus::Unhealthy => "unhealthy",
        ServiceStatus::Unknown => "unknown",
    }
}

impl HealthCoordinator {
    /// Opens the shared database and prepares the coordinator.
    pub fn open(path: &Path, local_node_id: impl Into<String>) -> Result<Self, HealthError> {
        let (connection, _) = open_database(path)?;
        Ok(Self::from_database(
            Database::isolated(connection, Role::Health),
            local_node_id,
        ))
    }

    pub(crate) fn open_attached(
        path: &Path,
        local_node_id: impl Into<String>,
        expected: &FileIdentity,
        scheduler: &std::sync::Arc<Scheduler>,
    ) -> Result<Self, HealthError> {
        let (connection, _) = open_component_database(path, Some(expected))?;
        Ok(Self::from_database(
            Database::new(connection, scheduler, Role::Health),
            local_node_id,
        ))
    }

    fn from_database(connection: Database, local_node_id: impl Into<String>) -> Self {
        Self {
            local_node_id: local_node_id.into(),
            report_ttl_ms: HEALTH_REPORT_TTL_MS,
            report_interval: Duration::from_millis(30_000),
            state: Mutex::new(HealthState {
                connection,
                peers: BTreeMap::new(),
            }),
            probes: Mutex::new(ProbeTracker::default()),
            log_sink: Mutex::new(None),
        }
    }

    /// Attaches a diagnostics sink; records never contain secrets or upstream
    /// addresses beyond the entry id.
    pub fn set_log_sink(&self, sink: HealthLogSink) {
        *self.log_sink.lock().expect("health log sink") = Some(sink);
    }

    pub(super) fn log(&self, message: &str) {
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
        state.connection.release().map_err(HealthError::Sqlite)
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
        let active_grant = current_outbound_grant(&*state.connection.read()?, peer)?;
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

        let current_version = current_projection_version(&*state.connection.read()?, peer)?
            .ok_or_else(|| HealthError::NoDirectory {
                peer: peer.to_owned(),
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
            if let Some((version, last_seq)) = peer_health.last_seq
                && version == current_version
                && report_seq <= last_seq
            {
                self.log(&format!(
                        "health: report peer={peer} generation={generation} outcome=replay last_seq={last_seq} reported={report_seq}"
                    ));
                return Ok(ReportOutcome::Replay {
                    last_seq,
                    reported: report_seq,
                });
            }
        }

        let known = projection_entry_ids(&*state.connection.read()?, peer)?;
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
}
