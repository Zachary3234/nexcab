//! Directory sync coordinator lifecycle, grants and session fences.

use std::collections::BTreeMap;
use std::fmt;
use std::path::Path;
use std::sync::{Arc, Mutex};

use crate::storage::scheduler::{Database, Role, Scheduler};
use rusqlite::{OptionalExtension, params};

use crate::storage::{open_database, verify_write_preconditions};

use super::types::{
    CoordinatorState, DirectorySyncError, DirectorySyncLogSink, PublicationListener, SyncEntry,
};

/// Owner publishing and consumer cache coordinator for remote directories.
pub struct DirectorySyncCoordinator {
    pub(super) local_node_id: String,
    pub(super) connection: Database,
    pub(super) state: Mutex<CoordinatorState>,
    projection_cleanup_failures: Mutex<std::collections::BTreeSet<String>>,
    pub(super) tcp: Mutex<Option<std::sync::Weak<crate::tcp::forward::TcpCoordinator>>>,
    pub(super) projection_changes: tokio::sync::watch::Sender<u64>,
    pub(super) listeners: Mutex<Vec<PublicationListener>>,
    log_sink: Mutex<Option<DirectorySyncLogSink>>,
}

impl fmt::Debug for DirectorySyncCoordinator {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("DirectorySyncCoordinator")
            .field("local_node_id", &self.local_node_id)
            .finish_non_exhaustive()
    }
}

impl DirectorySyncCoordinator {
    /// Opens the database and prepares the coordinator for `local_node_id`.
    pub fn open(path: &Path, local_node_id: impl Into<String>) -> Result<Self, DirectorySyncError> {
        let (connection, _) = open_database(path)?;
        Ok(Self::from_database(
            Database::isolated(connection, Role::Sync),
            local_node_id,
        ))
    }

    pub(crate) fn attached(
        local_node_id: impl Into<String>,
        scheduler: &std::sync::Arc<Scheduler>,
    ) -> Self {
        Self::from_database(Database::attached(scheduler, Role::Sync), local_node_id)
    }

    fn from_database(connection: Database, local_node_id: impl Into<String>) -> Self {
        Self {
            local_node_id: local_node_id.into(),
            connection,
            state: Mutex::new(CoordinatorState {
                sync: BTreeMap::new(),
                // Remote directory serving stays unavailable until the first
                // publication of this coordinator process succeeds.
                publication_version: None,
                publication_failure: None,
            }),
            listeners: Mutex::new(Vec::new()),
            tcp: Mutex::new(None),
            projection_cleanup_failures: Mutex::new(std::collections::BTreeSet::new()),
            projection_changes: tokio::sync::watch::channel(0).0,
            log_sink: Mutex::new(None),
        }
    }

    /// Attaches a diagnostics sink for startup publication contention.
    ///
    /// The bounded startup retry reports the first observed SQLite lock
    /// contention exactly once through this sink; records never carry
    /// secrets.
    pub fn set_log_sink(&self, sink: DirectorySyncLogSink) {
        *self.log_sink.lock().expect("directory sync log sink") = Some(sink);
    }

    pub(super) fn log(&self, message: &str) {
        if let Some(sink) = self
            .log_sink
            .lock()
            .expect("directory sync log sink")
            .as_ref()
        {
            sink(message);
        }
    }

    /// Registers a listener called after every persisted publication change.
    ///
    /// Listeners run without the coordinator state lock held so they may call
    /// back into read-only coordinator methods.
    pub fn subscribe(&self, listener: PublicationListener) {
        self.listeners
            .lock()
            .expect("directory sync listeners")
            .push(listener);
    }

    /// Subscribes to committed consumer projection changes. Notifications coalesce.
    pub(crate) fn subscribe_projection(&self) -> tokio::sync::watch::Receiver<u64> {
        self.projection_changes.subscribe()
    }

    pub(crate) fn attach_tcp(
        &self,
        tcp: &std::sync::Arc<crate::tcp::forward::TcpCoordinator>,
    ) -> Result<(), DirectorySyncError> {
        *self.tcp.lock().expect("directory tcp") = Some(std::sync::Arc::downgrade(tcp));
        Ok(())
    }

    pub(crate) fn notify_projection_change(&self) {
        self.projection_changes
            .send_modify(|revision| *revision = revision.wrapping_add(1));
    }

    /// Retires the role handle and closes any standalone database.
    pub fn close(&self) -> Result<(), DirectorySyncError> {
        self.connection.release()?;
        let mut state = self.state.lock().expect("directory sync state");
        state.publication_version = None;
        state.sync.clear();
        Ok(())
    }

    #[cfg(test)]
    pub(crate) fn fail_reads_busy(&self, active: bool) {
        self.connection
            .read_busy
            .store(active, std::sync::atomic::Ordering::Release);
    }

    /// Returns the local node id.
    pub fn local_node_id(&self) -> &str {
        &self.local_node_id
    }

    /// Deterministic local display name used for directory snapshots.
    pub fn node_display_name(&self) -> String {
        nexcab_core::default_node_name(&self.local_node_id)
    }

    /// Returns the active outbound grant id for `peer`, if any.
    pub fn active_outbound_grant(&self, peer: &str) -> Result<Option<String>, DirectorySyncError> {
        self.active_grant(peer, "outbound")
    }

    /// Returns the active inbound grant id for `peer`, if any.
    pub fn active_inbound_grant(&self, peer: &str) -> Result<Option<String>, DirectorySyncError> {
        self.active_grant(peer, "inbound")
    }

    /// Returns the active inbound `(grant_id, epoch)` for `peer`, if any.
    ///
    /// Owner admission uses this to re-verify that the presented grant still
    /// matches the current active inbound edge and its persistent epoch.
    pub fn active_inbound_relation(
        &self,
        peer: &str,
    ) -> Result<Option<(String, u64)>, DirectorySyncError> {
        let row: Option<(String, i64)> = self
            .connection
            .read()?
            .query_row(
                "SELECT grant_id, epoch FROM relations \
                 WHERE peer = ?1 AND direction = 'inbound' AND state = 'active'",
                params![peer],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()?;
        Ok(row.map(|(grant, epoch)| (grant, epoch.max(0) as u64)))
    }

    /// Resolves a selector against one read snapshot, without granting access.
    pub fn resolve_node_reference(
        &self,
        reference: &str,
    ) -> Result<super::NodeResolution, DirectorySyncError> {
        if nexcab_core::is_node_id(reference) {
            return Ok(super::NodeResolution::Found(reference.to_owned()));
        }
        if nexcab_core::validate_node_reference(reference).is_err() {
            return Ok(super::NodeResolution::NotFound);
        }
        let connection = self.connection.read()?;
        Ok(crate::enrollment::reference::resolve_snapshot(
            &connection,
            reference,
        )?)
    }

    fn active_grant(
        &self,
        peer: &str,
        direction: &str,
    ) -> Result<Option<String>, DirectorySyncError> {
        let grant: Option<String> = self
            .connection
            .read()?
            .query_row(
                "SELECT grant_id FROM relations \
                 WHERE peer = ?1 AND direction = ?2 AND state = 'active'",
                params![peer, direction],
                |row| row.get(0),
            )
            .optional()?;
        Ok(grant)
    }

    pub(super) fn generation_gate(
        &self,
        peer: &str,
        generation: u64,
    ) -> Result<Arc<Mutex<()>>, DirectorySyncError> {
        let state = self.state.lock().expect("directory sync state");
        let entry = state
            .sync
            .get(peer)
            .ok_or_else(|| DirectorySyncError::NotReady {
                peer: peer.to_owned(),
            })?;
        super::store::ensure_generation(entry, peer, generation)?;
        Ok(Arc::clone(&entry.gate))
    }

    pub(super) fn ensure_generation(
        &self,
        peer: &str,
        generation: u64,
    ) -> Result<(), DirectorySyncError> {
        self.generation_gate(peer, generation).map(|_| ())
    }

    // Never acquire the gate under the shared map lock. A close can
    // invalidate a captured gate even if a generation number is reused.
    pub(super) fn fenced_entry<'a>(
        state: &'a mut CoordinatorState,
        peer: &str,
        generation: u64,
        gate: &Arc<Mutex<()>>,
    ) -> Result<&'a mut SyncEntry, DirectorySyncError> {
        let entry = state
            .sync
            .get_mut(peer)
            .filter(|entry| Arc::ptr_eq(&entry.gate, gate))
            .ok_or_else(|| DirectorySyncError::NotReady {
                peer: peer.to_owned(),
            })?;
        super::store::ensure_generation(entry, peer, generation)?;
        Ok(entry)
    }

    /// Starting a generation never opens a reader. Only apply_update can
    /// advance the watermark, so its first transaction observes the exact
    /// pre-session value even when a push overtakes the initial response.
    pub fn on_session_ready(&self, peer: &str, generation: u64) {
        let gate = self
            .state
            .lock()
            .expect("directory sync state")
            .sync
            .entry(peer.to_owned())
            .or_default()
            .gate
            .clone();
        let _guard = gate.lock().expect("directory source");
        let mut state = self.state.lock().expect("directory sync state");
        if let Some(entry) = state
            .sync
            .get_mut(peer)
            .filter(|entry| Arc::ptr_eq(&entry.gate, &gate))
        {
            entry.generation = Some(generation);
            entry.confirmation = None;
            entry.ready_watermark = None;
        }
    }

    /// Older disconnects must not retire the replacement session.
    pub fn on_session_closed(&self, peer: &str, generation: u64) {
        let Ok(gate) = self.generation_gate(peer, generation) else {
            return;
        };
        let _guard = gate.lock().expect("directory source");
        let mut state = self.state.lock().expect("directory sync state");
        if let Ok(entry) = Self::fenced_entry(&mut state, peer, generation, &gate) {
            entry.generation = None;
            entry.confirmation = None;
            entry.ready_watermark = None;
        }
    }

    /// Handles revocation of the local `outbound` edge to `peer`.
    ///
    /// The visible projection is removed atomically while the watermark and
    /// digest are retained; a later re-authorization may rebuild the
    /// projection only with a new grant on the current generation.
    pub fn revoke_outbound(&self, peer: &str) -> Result<bool, DirectorySyncError> {
        let result = self.revoke_outbound_inner(peer);
        let mut failures = self
            .projection_cleanup_failures
            .lock()
            .expect("projection cleanup failures");
        if result.is_err() {
            if failures.len() < 64 {
                failures.insert(peer.to_owned());
            }
        } else {
            failures.remove(peer);
        }
        result
    }

    /// Publishes a revocation whose projection deletion already committed in
    /// the enrollment transaction. No second database write is required.
    pub(crate) fn observe_outbound_revocation(&self, peer: &str, grant_id: &str) {
        {
            let mut state = self.state.lock().expect("directory sync state");
            if let Some(entry) = state.sync.get_mut(peer)
                && entry
                    .confirmation
                    .as_ref()
                    .is_some_and(|snapshot| snapshot.grant_id == grant_id)
            {
                entry.confirmation = None;
            }
        }
        self.projection_cleanup_failures
            .lock()
            .expect("projection cleanup failures")
            .remove(peer);
        self.notify_projection_change();
    }

    fn revoke_outbound_inner(&self, peer: &str) -> Result<bool, DirectorySyncError> {
        let invalidate = || {
            let mut state = self.state.lock().expect("directory sync state");
            if let Some(entry) = state.sync.get_mut(peer) {
                entry.confirmation = None;
            }
        };
        invalidate();
        let mut connection = self.connection.directory_write(false)?;
        verify_write_preconditions(&connection)?;
        connection.check()?;
        let tx = connection.begin_immediate()?;
        let deleted = tx.execute(
            "DELETE FROM remote_directory_projections WHERE source_node_id = ?1",
            params![peer],
        )?;
        tx.commit()?;
        invalidate();
        drop(connection);
        self.projection_changes
            .send_modify(|version| *version = version.wrapping_add(1));
        Ok(deleted > 0)
    }
}
