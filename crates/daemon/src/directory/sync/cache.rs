//! Consumer cache application, watermark handling and routing status.

use nexcab_protocol::node_message::{DirectoryUpdate, NodeMessage, decode_message, encode_message};
use rusqlite::{OptionalExtension, params};

use super::content::{content_digest, normalize_update};
use super::coordinator::DirectorySyncCoordinator;
use super::store::{ensure_generation, store_projection, store_watermark};
use super::types::{
    ApplyOutcome, DirectorySyncError, RollbackDiagnostic, SyncState, SyncStatus, Watermark,
};

/// Delivery route of one received directory snapshot.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Delivery {
    /// Full snapshot returned in response to our `directory.sync` request.
    Response,
    /// Owner-initiated full snapshot push on the current session.
    Push,
}

impl DirectorySyncCoordinator {
    /// Applies one full snapshot received from `peer` for `grant_id`.
    ///
    /// Under the coordinator lock the Ready generation, authenticated source
    /// node id, active outbound grant, watermark and projection are checked and
    /// updated; the grant check and watermark comparison run in the same
    /// SQLite transaction as the projection write. Old-generation or
    /// revoked-grant snapshots return an error without touching disk.
    pub fn apply_snapshot(
        &self,
        peer: &str,
        generation: u64,
        grant_id: &str,
        update: &DirectoryUpdate,
    ) -> Result<ApplyOutcome, DirectorySyncError> {
        self.apply_update(peer, generation, grant_id, update, Delivery::Response)
    }

    /// Applies one owner-pushed snapshot received from `peer`.
    ///
    /// A pushed snapshot older than the durable watermark is a benign
    /// same-generation out-of-order delivery: it is ignored without blocking
    /// routing or raising a rollback diagnostic. All other checks match
    /// [`DirectorySyncCoordinator::apply_snapshot`].
    pub fn apply_push(
        &self,
        peer: &str,
        generation: u64,
        grant_id: &str,
        update: &DirectoryUpdate,
    ) -> Result<ApplyOutcome, DirectorySyncError> {
        self.apply_update(peer, generation, grant_id, update, Delivery::Push)
    }

    fn apply_update(
        &self,
        peer: &str,
        generation: u64,
        grant_id: &str,
        update: &DirectoryUpdate,
        delivery: Delivery,
    ) -> Result<ApplyOutcome, DirectorySyncError> {
        if update.grant_id.as_deref() != Some(grant_id) {
            return Err(DirectorySyncError::GrantMismatch {
                expected: grant_id.to_owned(),
                actual: update.grant_id.clone(),
            });
        }
        if update.node_id != peer {
            return Err(DirectorySyncError::SourceMismatch {
                peer: peer.to_owned(),
                claimed: update.node_id.clone(),
            });
        }
        if update.version == 0 || update.version > i64::MAX as u64 {
            return Err(DirectorySyncError::InvalidVersion {
                version: update.version,
            });
        }
        let mut state = self.state.lock().expect("directory sync state");
        ensure_generation(&state, peer, generation)?;
        let mut normalized = normalize_update(update);
        normalized.grant_id = None;
        let digest = content_digest(&normalized);
        let encoded = encode_message(&NodeMessage::DirectoryUpdate(normalized.clone()))?;

        let tx = state
            .connection
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        let authorized: Option<i64> = tx
            .query_row(
                "SELECT 1 FROM relations \
                 WHERE peer = ?1 AND direction = 'outbound' AND state = 'active' AND grant_id = ?2",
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
        let watermark: Option<(i64, String)> = tx
            .query_row(
                "SELECT version, digest FROM remote_directory_watermarks WHERE source_node_id = ?1",
                params![peer],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()?;
        let existing_projection: Option<String> = tx
            .query_row(
                "SELECT grant_id FROM remote_directory_projections WHERE source_node_id = ?1",
                params![peer],
                |row| row.get(0),
            )
            .optional()?;
        let version = update.version;
        let outcome = match watermark {
            None => {
                store_watermark(&tx, peer, version, &digest)?;
                store_projection(&tx, peer, version, grant_id, &normalized, &encoded)?;
                tx.commit()?;
                ApplyOutcome::Applied {
                    source: peer.to_owned(),
                    version,
                }
            }
            Some((stored_version, stored_digest)) => {
                let stored_version = u64::try_from(stored_version).map_err(|_| {
                    DirectorySyncError::InvalidVersion {
                        version: stored_version as u64,
                    }
                })?;
                if version < stored_version {
                    drop(tx);
                    if delivery == Delivery::Push {
                        // Same-generation out-of-order push: ignore without
                        // touching the watermark, routing state or diagnostics.
                        return Ok(ApplyOutcome::Stale {
                            source: peer.to_owned(),
                            local_version: stored_version,
                            received_version: version,
                        });
                    }
                    // A full response below the watermark observed when this
                    // Ready generation started means the owner regressed (for
                    // example restored from an older backup): block routing,
                    // keep the watermark and diagnostic for manual recovery.
                    // A full response at or above that starting watermark was
                    // merely overtaken by a higher-version push arriving first
                    // in the same generation; ignore it as stale without a
                    // rollback alarm.
                    let entry = state.sync.entry(peer.to_owned()).or_default();
                    let ready_watermark = entry.ready_watermark.unwrap_or(stored_version);
                    if version < ready_watermark {
                        entry.synced = false;
                        entry.rollback = Some(RollbackDiagnostic {
                            local_watermark_version: stored_version,
                            received_version: version,
                        });
                        return Ok(ApplyOutcome::OwnerRollback {
                            source: peer.to_owned(),
                            local_version: stored_version,
                            received_version: version,
                        });
                    }
                    return Ok(ApplyOutcome::Stale {
                        source: peer.to_owned(),
                        local_version: stored_version,
                        received_version: version,
                    });
                }
                if version == stored_version {
                    if stored_digest != digest {
                        return Err(DirectorySyncError::VersionConflict {
                            source: peer.to_owned(),
                            version,
                        });
                    }
                    let rebuild = !normalized.entries.is_empty()
                        && match existing_projection.as_deref() {
                            None => true,
                            Some(existing_grant) => existing_grant != grant_id,
                        };
                    if rebuild {
                        store_watermark(&tx, peer, version, &digest)?;
                        store_projection(&tx, peer, version, grant_id, &normalized, &encoded)?;
                        tx.commit()?;
                        ApplyOutcome::Rebuilt {
                            source: peer.to_owned(),
                            version,
                        }
                    } else {
                        // Empty snapshots keep the watermark and leave no
                        // visible projection; a repeated empty response still
                        // confirms the source as synced.
                        store_projection(&tx, peer, version, grant_id, &normalized, &encoded)?;
                        tx.commit()?;
                        ApplyOutcome::Synced {
                            source: peer.to_owned(),
                            version,
                        }
                    }
                } else {
                    store_watermark(&tx, peer, version, &digest)?;
                    store_projection(&tx, peer, version, grant_id, &normalized, &encoded)?;
                    tx.commit()?;
                    ApplyOutcome::Applied {
                        source: peer.to_owned(),
                        version,
                    }
                }
            }
        };
        let state_sync = state.sync.entry(peer.to_owned()).or_default();
        state_sync.synced = true;
        state_sync.rollback = None;
        Ok(outcome)
    }

    /// Returns the durable watermark for one source node.
    pub fn watermark(&self, source: &str) -> Result<Option<Watermark>, DirectorySyncError> {
        let state = self.state.lock().expect("directory sync state");
        let row: Option<(i64, String)> = state
            .connection
            .query_row(
                "SELECT version, digest FROM remote_directory_watermarks WHERE source_node_id = ?1",
                params![source],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()?;
        row.map(|(version, digest)| {
            let version =
                u64::try_from(version).map_err(|_| DirectorySyncError::InvalidVersion {
                    version: version as u64,
                })?;
            Ok(Watermark { version, digest })
        })
        .transpose()
    }

    /// Loads the visible projection for one source node.
    pub fn projection(&self, source: &str) -> Result<Option<DirectoryUpdate>, DirectorySyncError> {
        let state = self.state.lock().expect("directory sync state");
        let row: Option<(String, i64, String, Vec<u8>)> = state
            .connection
            .query_row(
                "SELECT node_name, version, grant_id, snapshot FROM remote_directory_projections \
                 WHERE source_node_id = ?1",
                params![source],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
            )
            .optional()?;
        let Some((node_name, version, _grant_id, snapshot)) = row else {
            return Ok(None);
        };
        let message = decode_message(&snapshot)?;
        let NodeMessage::DirectoryUpdate(mut update) = message else {
            return Err(DirectorySyncError::ProjectionCorrupt {
                source: source.to_owned(),
            });
        };
        let version = u64::try_from(version)
            .map_err(|_| DirectorySyncError::InvalidVersion { version: 0 })?;
        if update.node_id != source || update.node_name != node_name || update.version != version {
            return Err(DirectorySyncError::ProjectionCorrupt {
                source: source.to_owned(),
            });
        }
        update.grant_id = None;
        Ok(Some(update))
    }

    /// Returns the observable sync status for one source node.
    pub fn sync_status(&self, source: &str) -> Result<SyncStatus, DirectorySyncError> {
        let state = self.state.lock().expect("directory sync state");
        let watermark = {
            let row: Option<(i64, String)> = state
                .connection
                .query_row(
                    "SELECT version, digest FROM remote_directory_watermarks WHERE source_node_id = ?1",
                    params![source],
                    |row| Ok((row.get(0)?, row.get(1)?)),
                )
                .optional()?;
            row.map(
                |(version, digest)| -> Result<Watermark, DirectorySyncError> {
                    let version =
                        u64::try_from(version).map_err(|_| DirectorySyncError::InvalidVersion {
                            version: version as u64,
                        })?;
                    Ok(Watermark { version, digest })
                },
            )
            .transpose()?
        };
        let projection_version: Option<i64> = state
            .connection
            .query_row(
                "SELECT version FROM remote_directory_projections WHERE source_node_id = ?1",
                params![source],
                |row| row.get(0),
            )
            .optional()?;
        let projection_version = projection_version
            .map(|version| {
                u64::try_from(version).map_err(|_| DirectorySyncError::InvalidVersion {
                    version: version as u64,
                })
            })
            .transpose()?;
        let generation = state.peers.get(source).map(|fence| fence.generation);
        let entry = state.sync.get(source);
        let synced = entry.is_some_and(|entry| entry.synced);
        let rollback = entry.and_then(|entry| entry.rollback.clone());
        let state_label = if rollback.is_some() {
            SyncState::RollbackBlocked
        } else if synced {
            SyncState::Synced
        } else {
            SyncState::Offline
        };
        Ok(SyncStatus {
            source_node_id: source.to_owned(),
            state: state_label,
            watermark,
            projection_version,
            generation,
            rollback,
        })
    }

    /// Returns whether the cached projection may be routed to.
    ///
    /// Offline and rollback-blocked caches are display-only; routing requires
    /// a current-generation snapshot to have confirmed the visible projection
    /// and the owner version to be at or above the durable watermark.
    pub fn is_routable(&self, source: &str) -> Result<bool, DirectorySyncError> {
        Ok(self.sync_status(source)?.state == SyncState::Synced)
    }
}
