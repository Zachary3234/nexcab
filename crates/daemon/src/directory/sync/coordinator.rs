//! Directory sync coordinator lifecycle, grants and session fences.

use std::collections::BTreeMap;
use std::fmt;
use std::path::Path;
use std::sync::Mutex;

use rusqlite::{Connection, OptionalExtension, params};

use crate::storage::open_database;

use super::types::{CoordinatorState, DirectorySyncError, PeerFence, PublicationListener};

/// Owner publishing and consumer cache coordinator for remote directories.
pub struct DirectorySyncCoordinator {
    pub(super) local_node_id: String,
    pub(super) state: Mutex<CoordinatorState>,
    pub(super) listeners: Mutex<Vec<PublicationListener>>,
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
        Ok(Self {
            local_node_id: local_node_id.into(),
            state: Mutex::new(CoordinatorState {
                connection,
                peers: BTreeMap::new(),
                sync: BTreeMap::new(),
                // Remote directory serving stays unavailable until the first
                // publication of this coordinator process succeeds.
                publication_available: false,
                publication_failure: None,
            }),
            listeners: Mutex::new(Vec::new()),
        })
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

    /// Releases the SQLite file handle held by this coordinator.
    ///
    /// The connection is replaced by an empty in-memory database so later
    /// calls fail closed instead of touching the released file. This is needed
    /// on Windows where an open handle blocks database removal.
    pub fn close(&self) -> Result<(), DirectorySyncError> {
        let mut state = self.state.lock().expect("directory sync state");
        state.peers.clear();
        state.sync.clear();
        let placeholder = Connection::open_in_memory()?;
        let old = std::mem::replace(&mut state.connection, placeholder);
        old.close()
            .map_err(|(_, error)| DirectorySyncError::Sqlite(error))
    }

    /// Returns the local node id.
    pub fn local_node_id(&self) -> &str {
        &self.local_node_id
    }

    /// Deterministic local display name used for directory snapshots.
    pub fn node_display_name(&self) -> String {
        let prefix = &self.local_node_id[..self.local_node_id.len().min(8)];
        format!("node-{prefix}")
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
        let state = self.state.lock().expect("directory sync state");
        let row: Option<(String, i64)> = state
            .connection
            .query_row(
                "SELECT grant_id, epoch FROM relations \
                 WHERE peer = ?1 AND direction = 'inbound' AND state = 'active'",
                params![peer],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()?;
        Ok(row.map(|(grant, epoch)| (grant, epoch.max(0) as u64)))
    }

    /// Resolves a node display name to a unique source node id among known
    /// remote directory projections.
    pub fn resolve_display_name(&self, name: &str) -> Result<Option<String>, DirectorySyncError> {
        let state = self.state.lock().expect("directory sync state");
        let mut statement = state.connection.prepare(
            "SELECT source_node_id FROM remote_directory_projections WHERE node_name = ?1",
        )?;
        let rows = statement.query_map(params![name], |row| row.get::<_, String>(0))?;
        let mut matches = Vec::new();
        for row in rows {
            matches.push(row?);
        }
        if matches.len() == 1 {
            Ok(matches.pop())
        } else {
            Ok(None)
        }
    }

    fn active_grant(
        &self,
        peer: &str,
        direction: &str,
    ) -> Result<Option<String>, DirectorySyncError> {
        let state = self.state.lock().expect("directory sync state");
        let grant: Option<String> = state
            .connection
            .query_row(
                "SELECT grant_id FROM relations \
                 WHERE peer = ?1 AND direction = ?2 AND state = 'active'",
                params![peer, direction],
                |row| row.get(0),
            )
            .optional()?;
        Ok(grant)
    }

    /// Records that a peer session became Ready at `generation`.
    ///
    /// A new generation replaces any previous fence; cached data for that
    /// source is offline until a current-generation full snapshot confirms it.
    pub fn on_session_ready(&self, peer: &str, generation: u64) {
        let mut state = self.state.lock().expect("directory sync state");
        state
            .peers
            .insert(peer.to_owned(), PeerFence { generation });
        let watermark: Option<i64> = state
            .connection
            .query_row(
                "SELECT version FROM remote_directory_watermarks WHERE source_node_id = ?1",
                params![peer],
                |row| row.get(0),
            )
            .optional()
            .ok()
            .flatten();
        let ready_watermark = watermark
            .and_then(|version| u64::try_from(version).ok())
            .unwrap_or(0);
        let entry = state.sync.entry(peer.to_owned()).or_default();
        entry.synced = false;
        entry.ready_watermark = Some(ready_watermark);
    }

    /// Records that the accepted generation closed; older generations are
    /// ignored. The watermark and projection are kept for offline display only.
    pub fn on_session_closed(&self, peer: &str, generation: u64) {
        let mut state = self.state.lock().expect("directory sync state");
        let matches = state
            .peers
            .get(peer)
            .is_some_and(|fence| fence.generation == generation);
        if matches {
            state.peers.remove(peer);
            let entry = state.sync.entry(peer.to_owned()).or_default();
            entry.synced = false;
            entry.ready_watermark = None;
        }
    }

    /// Handles revocation of the local `outbound` edge to `peer`.
    ///
    /// The visible projection is removed atomically while the watermark and
    /// digest are retained; a later re-authorization may rebuild the
    /// projection only with a new grant on the current generation.
    pub fn revoke_outbound(&self, peer: &str) -> Result<bool, DirectorySyncError> {
        let mut state = self.state.lock().expect("directory sync state");
        let tx = state
            .connection
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        let deleted = tx.execute(
            "DELETE FROM remote_directory_projections WHERE source_node_id = ?1",
            params![peer],
        )?;
        tx.commit()?;
        state.sync.entry(peer.to_owned()).or_default().synced = false;
        Ok(deleted > 0)
    }
}
