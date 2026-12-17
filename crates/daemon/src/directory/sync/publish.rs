//! Owner directory publication, listener notification and sync responses.

use nexcab_core::RouteSnapshot;
use nexcab_protocol::node_message::{DirectoryUpdate, NodeMessage, encode_message};
use rusqlite::{OptionalExtension, params};

use super::content::{content_digest, normalize_update, shared_entries};
use super::coordinator::DirectorySyncCoordinator;
use super::store::{decode_publication, ensure_generation};
use super::types::{CoordinatorState, DirectorySyncError, PublishOutcome, PublishedDirectory};

impl DirectorySyncCoordinator {
    /// Republishes the local shared directory from a route snapshot using the
    /// local display name.
    ///
    /// Runtime republish semantics: unchanged content keeps the persisted
    /// version. After an earlier publication failure the next attempt always
    /// persists a fresh version instead of returning `Unchanged`, so recovery
    /// requires a successful write.
    pub fn republish(
        &self,
        snapshot: &RouteSnapshot,
    ) -> Result<(PublishOutcome, PublishedDirectory), DirectorySyncError> {
        let node_name = self.node_display_name();
        self.publish_shared(&node_name, snapshot)
    }

    /// Rebuilds the local shared directory at daemon startup.
    ///
    /// The contract requires a strictly higher persisted version than the
    /// previous run even when the TOML content is unchanged, closing the window
    /// where a committed file was never published. Fails explicitly on version
    /// exhaustion or storage errors without regressing the persisted version;
    /// remote directory service stays unavailable until a publish succeeds.
    pub fn publish_at_startup(
        &self,
        node_name: &str,
        snapshot: &RouteSnapshot,
    ) -> Result<(PublishOutcome, PublishedDirectory), DirectorySyncError> {
        self.publish_mode(node_name, snapshot, true)
    }

    /// Startup rebuild using the local display name.
    pub fn republish_at_startup(
        &self,
        snapshot: &RouteSnapshot,
    ) -> Result<(PublishOutcome, PublishedDirectory), DirectorySyncError> {
        let node_name = self.node_display_name();
        self.publish_at_startup(&node_name, snapshot)
    }

    /// Returns whether remote directory serving/pushing is currently possible.
    pub fn publication_available(&self) -> bool {
        self.state
            .lock()
            .expect("directory sync state")
            .publication_available
    }

    /// Returns the sanitized last publication failure cause, if unavailable.
    pub fn publication_failure(&self) -> Option<String> {
        self.state
            .lock()
            .expect("directory sync state")
            .publication_failure
            .clone()
    }

    /// Publishes the local node's shared directory from a route snapshot.
    ///
    /// Only enabled `shared` groups and entries are included; local/private
    /// services and upstream addresses never enter the publication. For the
    /// running node the version increments only when the canonical content
    /// (node name and sorted service entries) changes; unchanged content keeps
    /// the persisted version. The startup rebuild uses
    /// [`DirectorySyncCoordinator::publish_at_startup`] which always allocates
    /// a higher version. A failed publication attempt marks remote directory
    /// service unavailable until a later attempt persists successfully.
    pub fn publish_shared(
        &self,
        node_name: &str,
        snapshot: &RouteSnapshot,
    ) -> Result<(PublishOutcome, PublishedDirectory), DirectorySyncError> {
        self.publish_mode(node_name, snapshot, false)
    }

    fn publish_mode(
        &self,
        node_name: &str,
        snapshot: &RouteSnapshot,
        startup: bool,
    ) -> Result<(PublishOutcome, PublishedDirectory), DirectorySyncError> {
        let mut state = self.state.lock().expect("directory sync state");
        let result = self.publish_locked(&mut state, node_name, snapshot, startup);
        match result {
            Ok((outcome, published, notify)) => {
                state.publication_available = true;
                state.publication_failure = None;
                drop(state);
                if notify {
                    let listeners = self
                        .listeners
                        .lock()
                        .expect("directory sync listeners")
                        .clone();
                    for listener in listeners {
                        listener(&published);
                    }
                }
                Ok((outcome, published))
            }
            Err(error) => {
                state.publication_available = false;
                state.publication_failure = Some(error.to_string());
                Err(error)
            }
        }
    }

    fn publish_locked(
        &self,
        state: &mut CoordinatorState,
        node_name: &str,
        snapshot: &RouteSnapshot,
        startup: bool,
    ) -> Result<(PublishOutcome, PublishedDirectory, bool), DirectorySyncError> {
        let entries = shared_entries(snapshot);
        let candidate = DirectoryUpdate {
            node_id: self.local_node_id.clone(),
            node_name: node_name.to_owned(),
            version: 1,
            entries,
            grant_id: None,
        };
        let normalized = normalize_update(&candidate);
        let digest = content_digest(&normalized);
        // Startup rebuild and recovery after a failed publish must persist a
        // fresh higher version instead of taking the unchanged shortcut.
        let force_new = startup || !state.publication_available;
        let tx = state
            .connection
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        let existing: Option<(i64, String)> = tx
            .query_row(
                "SELECT version, digest FROM local_directory_publications WHERE node_id = ?1",
                params![self.local_node_id],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()?;
        if let Some((stored_version, stored_digest)) = &existing {
            if !force_new && stored_digest == &digest {
                let version = u64::try_from(*stored_version).map_err(|_| {
                    DirectorySyncError::InvalidVersion {
                        version: *stored_version as u64,
                    }
                })?;
                tx.commit()?;
                let mut snapshot = normalized.clone();
                snapshot.version = version;
                return Ok((
                    PublishOutcome::Unchanged {
                        version,
                        digest: digest.clone(),
                    },
                    PublishedDirectory {
                        node_id: self.local_node_id.clone(),
                        version,
                        digest,
                        snapshot,
                    },
                    false,
                ));
            }
        }
        let version = match existing {
            Some((stored_version, _)) => {
                if stored_version == i64::MAX {
                    return Err(DirectorySyncError::VersionExhausted {
                        source: self.local_node_id.clone(),
                    });
                }
                let next = stored_version + 1;
                u64::try_from(next).map_err(|_| DirectorySyncError::InvalidVersion {
                    version: next as u64,
                })?
            }
            None => 1,
        };
        let mut published = normalized.clone();
        published.version = version;
        let encoded = encode_message(&NodeMessage::DirectoryUpdate(published.clone()))?;
        tx.execute(
            "INSERT INTO local_directory_publications (node_id, version, digest, snapshot) \
             VALUES (?1, ?2, ?3, ?4) \
             ON CONFLICT(node_id) DO UPDATE SET \
                 version = excluded.version, \
                 digest = excluded.digest, \
                 snapshot = excluded.snapshot",
            params![self.local_node_id, version as i64, digest, encoded],
        )?;
        tx.commit()?;
        let published = PublishedDirectory {
            node_id: self.local_node_id.clone(),
            version,
            digest: digest.clone(),
            snapshot: published,
        };
        Ok((
            PublishOutcome::Published { version, digest },
            published,
            true,
        ))
    }

    /// Loads the current local publication snapshot, if any.
    pub fn local_publication(&self) -> Result<Option<PublishedDirectory>, DirectorySyncError> {
        let state = self.state.lock().expect("directory sync state");
        let row: Option<(i64, String, Vec<u8>)> = state
            .connection
            .query_row(
                "SELECT version, digest, snapshot FROM local_directory_publications WHERE node_id = ?1",
                params![self.local_node_id],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
            )
            .optional()?;
        row.map(|(version, digest, snapshot)| {
            decode_publication(&self.local_node_id, version, digest, snapshot)
        })
        .transpose()
    }

    /// Serves one `directory.update` response for an authorized
    /// `directory.sync` request.
    ///
    /// The local side must have an active `inbound` grant for the authenticated
    /// peer matching `grant_id`, and `generation` must be the current Ready
    /// generation. Only the local node's own publication is ever returned.
    pub fn serve_directory_sync(
        &self,
        peer: &str,
        generation: u64,
        grant_id: &str,
    ) -> Result<DirectoryUpdate, DirectorySyncError> {
        let state = self.state.lock().expect("directory sync state");
        ensure_generation(&state, peer, generation)?;
        let authorized: Option<i64> = state
            .connection
            .query_row(
                "SELECT 1 FROM relations \
                 WHERE peer = ?1 AND direction = 'inbound' AND state = 'active' AND grant_id = ?2",
                params![peer, grant_id],
                |row| row.get(0),
            )
            .optional()?;
        if authorized.is_none() {
            return Err(DirectorySyncError::Unauthorized {
                peer: peer.to_owned(),
                grant_id: Some(grant_id.to_owned()),
            });
        }
        if !state.publication_available {
            return Err(DirectorySyncError::PublicationUnavailable {
                source: self.local_node_id.clone(),
            });
        }
        let row: Option<(i64, String, Vec<u8>)> = state
            .connection
            .query_row(
                "SELECT version, digest, snapshot FROM local_directory_publications WHERE node_id = ?1",
                params![self.local_node_id],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
            )
            .optional()?;
        let Some((version, digest, snapshot)) = row else {
            return Err(DirectorySyncError::NoPublication {
                source: self.local_node_id.clone(),
            });
        };
        let mut publication = decode_publication(&self.local_node_id, version, digest, snapshot)?;
        publication.snapshot.grant_id = Some(grant_id.to_owned());
        Ok(publication.snapshot)
    }
}
