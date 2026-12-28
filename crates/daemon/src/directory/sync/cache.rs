//! Consumer cache application, watermark handling and routing status.

use nexcab_protocol::message::{DirectoryUpdate, NodeMessage};

use crate::storage::{TempPolicy, decode_snapshot, encode_snapshot, verify_write_preconditions};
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

    /// Applies a full response with cancellable contention retries.
    pub(crate) async fn apply_snapshot_until(
        &self,
        peer: &str,
        generation: u64,
        grant_id: &str,
        update: &DirectoryUpdate,
        deadline: tokio::time::Instant,
    ) -> Result<ApplyOutcome, DirectorySyncError> {
        super::retry_sqlite_until(deadline, || {
            self.apply_snapshot(peer, generation, grant_id, update)
        })
        .await
    }

    /// Applies a push within its original message-processing deadline.
    pub(crate) async fn apply_push_until(
        &self,
        peer: &str,
        generation: u64,
        grant_id: &str,
        update: &DirectoryUpdate,
        deadline: tokio::time::Instant,
    ) -> Result<ApplyOutcome, DirectorySyncError> {
        super::retry_sqlite_until(deadline, || {
            self.apply_push(peer, generation, grant_id, update)
        })
        .await
    }

    fn apply_update(
        &self,
        peer: &str,
        generation: u64,
        grant_id: &str,
        update: &DirectoryUpdate,
        delivery: Delivery,
    ) -> Result<ApplyOutcome, DirectorySyncError> {
        let tcp = self
            .tcp
            .lock()
            .expect("directory tcp")
            .as_ref()
            .and_then(std::sync::Weak::upgrade);
        let _admission = tcp.as_ref().map(|tcp| tcp.lock_admission());
        let previous = if tcp.is_some() {
            self.projection(peer)?
        } else {
            None
        };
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
        let valid_tcp_entries: Vec<_> = normalized
            .entries
            .iter()
            .filter(|entry| {
                entry.service.endpoint_type == nexcab_protocol::message::EndpointType::TcpPort
            })
            .map(|entry| entry.service.entry_id.clone())
            .collect();
        let removed_tcp_entries: Vec<_> = previous
            .iter()
            .flat_map(|update| update.entries.iter())
            .filter(|entry| {
                entry.service.endpoint_type == nexcab_protocol::message::EndpointType::TcpPort
                    && !valid_tcp_entries.contains(&entry.service.entry_id)
            })
            .map(|entry| entry.service.entry_id.clone())
            .collect();
        let digest = content_digest(&normalized);
        let encoded = encode_snapshot(&normalized)?;

        let mut connection = state.connection.write()?;
        verify_write_preconditions(&connection, TempPolicy::Empty)?;
        connection.check()?;
        let tx = connection.begin_immediate()?;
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
        for entry in &removed_tcp_entries {
            tx.execute(
                "DELETE FROM tcp_mappings WHERE source_node_id = ?1 AND entry_id = ?2",
                params![peer, entry],
            )?;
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
                    drop(connection);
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
        drop(connection);
        let state_sync = state.sync.entry(peer.to_owned()).or_default();
        state_sync.synced = true;
        state_sync.rollback = None;
        if let Some(tcp) = &tcp {
            tcp.invalidate_remote_entries_locked(peer, &removed_tcp_entries);
            tcp.publish_remote_entries_locked(peer, &valid_tcp_entries);
        }
        drop(state);
        self.projection_changes
            .send_modify(|version| *version = version.wrapping_add(1));
        Ok(outcome)
    }

    /// Returns the durable watermark for one source node.
    pub fn watermark(&self, source: &str) -> Result<Option<Watermark>, DirectorySyncError> {
        let state = self.state.lock().expect("directory sync state");
        let row: Option<(i64, String)> = state
            .connection
            .read()?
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
            .read()?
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
        let message = decode_snapshot(&snapshot)?;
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
        let connection = state.connection.read()?;
        let watermark = {
            let row: Option<(i64, String)> = connection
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
        let projection_version: Option<i64> = connection
            .query_row(
                "SELECT version FROM remote_directory_projections WHERE source_node_id = ?1",
                params![source],
                |row| row.get(0),
            )
            .optional()?;
        drop(connection);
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

#[cfg(test)]
mod sql_wait_tests {
    use super::*;
    use nexcab_protocol::message::{DirectoryEntry, EndpointType, ServiceStatus, ServiceSummary};
    use std::sync::Arc;
    use std::sync::mpsc;
    use std::time::Duration;
    use tokio::time::Instant;

    const PEER: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const GRANT: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

    fn setup() -> (
        tempfile::TempDir,
        Arc<DirectorySyncCoordinator>,
        rusqlite::Connection,
        DirectoryUpdate,
    ) {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("sync.sqlite");
        crate::storage::create_database(&path, PEER).expect("create database");
        let coordinator = Arc::new(DirectorySyncCoordinator::open(&path, "local").unwrap());
        coordinator
            .state
            .lock()
            .unwrap()
            .connection
            .use_nonblocking_busy_policy()
            .unwrap();
        let blocker = rusqlite::Connection::open(path).unwrap();
        blocker.execute("INSERT INTO relations (peer, direction, state, epoch, grant_id, operation_id) VALUES (?1, 'outbound', 'active', 1, ?2, 'op')", params![PEER, GRANT]).unwrap();
        coordinator.on_session_ready(PEER, 1);
        let update = DirectoryUpdate {
            node_id: PEER.into(),
            node_name: "Peer".into(),
            version: 1,
            entries: vec![],
            grant_id: Some(GRANT.into()),
        };
        blocker.execute_batch("BEGIN IMMEDIATE").unwrap();
        (temp, coordinator, blocker, update)
    }

    #[tokio::test(flavor = "current_thread")]
    async fn sql_busy_apply_yields_and_commits_after_unlock() {
        let (_temp, coord, blocker, update) = setup();
        let revision = *coord.subscribe_projection().borrow();
        let task = {
            let coord = Arc::clone(&coord);
            tokio::spawn(async move {
                coord
                    .apply_snapshot_until(
                        PEER,
                        1,
                        GRANT,
                        &update,
                        Instant::now() + Duration::from_secs(1),
                    )
                    .await
            })
        };
        tokio::time::sleep(Duration::from_millis(20)).await;
        assert!(!task.is_finished());
        assert_eq!(*coord.subscribe_projection().borrow(), revision);
        assert!(coord.watermark(PEER).unwrap().is_none());
        blocker.execute_batch("ROLLBACK").unwrap();
        assert!(matches!(
            task.await.unwrap().unwrap(),
            ApplyOutcome::Applied { .. }
        ));
        assert_eq!(coord.watermark(PEER).unwrap().unwrap().version, 1);
        assert_ne!(*coord.subscribe_projection().borrow(), revision);
    }

    #[tokio::test(flavor = "current_thread")]
    async fn sql_busy_apply_can_be_aborted_and_joined() {
        let (_temp, coord, _blocker, update) = setup();
        let task = {
            let coord = Arc::clone(&coord);
            tokio::spawn(async move {
                coord
                    .apply_push_until(
                        PEER,
                        1,
                        GRANT,
                        &update,
                        Instant::now() + Duration::from_secs(10),
                    )
                    .await
            })
        };
        tokio::time::sleep(Duration::from_millis(20)).await;
        task.abort();
        assert!(
            tokio::time::timeout(Duration::from_millis(100), task)
                .await
                .unwrap()
                .unwrap_err()
                .is_cancelled()
        );
        assert!(coord.watermark(PEER).unwrap().is_none());
    }

    #[tokio::test(flavor = "current_thread")]
    async fn sql_busy_apply_returns_error_at_original_deadline() {
        let (_temp, coord, blocker, update) = setup();
        let start = Instant::now();
        let error = coord
            .apply_snapshot_until(PEER, 1, GRANT, &update, start + Duration::from_millis(25))
            .await
            .unwrap_err();
        assert!(
            matches!(error, DirectorySyncError::Sqlite(ref error) if error.sqlite_error_code() == Some(rusqlite::ErrorCode::DatabaseBusy))
        );
        assert!(start.elapsed() < Duration::from_millis(200));
        blocker.execute_batch("ROLLBACK").unwrap();
        assert!(coord.watermark(PEER).unwrap().is_none());
        assert!(
            coord
                .apply_snapshot_until(PEER, 1, GRANT, &update, start)
                .await
                .is_err()
        );
        assert!(coord.watermark(PEER).unwrap().is_none());
    }

    #[tokio::test(flavor = "current_thread")]
    async fn sqlite_deadline_snapshot_cannot_apply_after_state_lock_wait() {
        assert_expired_state_lock_wait(Delivery::Response).await;
    }

    #[tokio::test(flavor = "current_thread")]
    async fn sqlite_deadline_push_cannot_apply_after_state_lock_wait() {
        assert_expired_state_lock_wait(Delivery::Push).await;
    }

    async fn assert_expired_state_lock_wait(delivery: Delivery) {
        let (_temp, coord, blocker, mut update) = setup();
        blocker.execute_batch("ROLLBACK").unwrap();
        update.entries.push(DirectoryEntry {
            service: ServiceSummary {
                entry_id: "service".into(),
                name: "Service".into(),
                endpoint_type: EndpointType::TcpPort,
                endpoint: None,
                group_id: "group".into(),
                group_name: "Group".into(),
            },
            status: ServiceStatus::Unknown,
            last_updated: 0,
        });
        coord.apply_snapshot(PEER, 1, GRANT, &update).unwrap();
        let status = coord.sync_status(PEER).unwrap();
        let projection = coord.projection(PEER).unwrap().unwrap();
        let notifications = coord.subscribe_projection();
        let revision = *notifications.borrow();
        assert_eq!(status.watermark.as_ref().unwrap().version, 1);
        assert_eq!(projection.version, 1);
        update.version = 2;
        update.node_name = "Updated peer".into();

        let (held, ready) = mpsc::channel();
        let (started, wait_for_expiry) = mpsc::channel::<std::time::Instant>();
        let holder = std::thread::spawn({
            let coord = Arc::clone(&coord);
            move || {
                // Hold only the coordinator mutex, with no SQLite transaction.
                let state = coord.state.lock().unwrap();
                assert!(state.connection.read().unwrap().is_autocommit());
                held.send(()).unwrap();
                let deadline = wait_for_expiry
                    .recv_timeout(Duration::from_secs(5))
                    .unwrap();
                std::thread::sleep(deadline.saturating_duration_since(std::time::Instant::now()));
                let release = std::time::Instant::now();
                drop(state);
                release
            }
        });
        ready.recv_timeout(Duration::from_secs(5)).unwrap();

        let apply = |deadline| {
            let coord = &coord;
            let update = &update;
            async move {
                match delivery {
                    Delivery::Response => {
                        coord
                            .apply_snapshot_until(PEER, 1, GRANT, update, deadline)
                            .await
                    }
                    Delivery::Push => {
                        coord
                            .apply_push_until(PEER, 1, GRANT, update, deadline)
                            .await
                    }
                }
            }
        };
        let deadline = Instant::now() + Duration::from_secs(1);
        started.send(deadline.into_std()).unwrap();
        assert!(Instant::now() < deadline, "apply must start before expiry");
        let result = apply(deadline).await;
        assert!(holder.join().unwrap() >= deadline.into_std());

        let after_status = coord.sync_status(PEER).unwrap();
        let after_projection = coord.projection(PEER).unwrap();
        let after_revision = *notifications.borrow();
        let applied = result.is_ok();
        assert!(
            !applied
                && after_status == status
                && after_projection.as_ref() == Some(&projection)
                && after_revision == revision
                && !notifications.has_changed().unwrap(),
            "{delivery:?} after expiry: applied={applied}, watermark={:?}, projection={:?}, revision={revision}->{after_revision}",
            after_status
                .watermark
                .as_ref()
                .map(|watermark| watermark.version),
            after_projection
                .as_ref()
                .map(|projection| projection.version),
        );

        assert!(matches!(
            apply(Instant::now() + Duration::from_secs(5))
                .await
                .unwrap(),
            ApplyOutcome::Applied { version: 2, .. }
        ));
        assert_eq!(coord.watermark(PEER).unwrap().unwrap().version, 2);
        assert_eq!(coord.projection(PEER).unwrap().unwrap().version, 2);
        assert_eq!(*notifications.borrow(), revision + 1);
    }

    #[tokio::test(flavor = "current_thread")]
    async fn sql_retry_preserves_non_contention_errors() {
        let mut attempts = 0;
        let result: Result<(), _> =
            super::super::retry_sqlite_until(Instant::now() + Duration::from_secs(1), || {
                attempts += 1;
                Err(DirectorySyncError::Sqlite(rusqlite::Error::InvalidQuery))
            })
            .await;
        assert!(matches!(
            result,
            Err(DirectorySyncError::Sqlite(rusqlite::Error::InvalidQuery))
        ));
        assert_eq!(attempts, 1);
    }
    #[tokio::test(flavor = "current_thread")]
    async fn sql_busy_initial_grant_lookup_recovers() {
        let (_temp, coord, blocker, _update) = setup();
        blocker.execute_batch("ROLLBACK; BEGIN EXCLUSIVE").unwrap();
        let task = {
            let coord = Arc::clone(&coord);
            tokio::spawn(async move {
                super::super::retry_sqlite_until(Instant::now() + Duration::from_secs(1), || {
                    coord.active_outbound_grant(PEER)
                })
                .await
            })
        };
        tokio::time::sleep(Duration::from_millis(20)).await;
        assert!(!task.is_finished());
        blocker.execute_batch("ROLLBACK").unwrap();
        assert_eq!(task.await.unwrap().unwrap().as_deref(), Some(GRANT));
    }

    #[tokio::test(flavor = "current_thread")]
    async fn sql_locked_retries_but_does_not_extend_deadline() {
        let mut attempts = 0;
        let result =
            super::super::retry_sqlite_until(Instant::now() + Duration::from_secs(1), || {
                attempts += 1;
                if attempts == 1 {
                    Err(DirectorySyncError::Sqlite(rusqlite::Error::SqliteFailure(
                        rusqlite::ffi::Error::new(rusqlite::ffi::SQLITE_LOCKED),
                        None,
                    )))
                } else {
                    Ok(42)
                }
            })
            .await
            .unwrap();
        assert_eq!(result, 42);
        assert_eq!(attempts, 2);
    }

    #[tokio::test(flavor = "current_thread")]
    async fn sqlite_wait_commit_busy_does_not_reapply_snapshot() {
        use std::future::Future;
        use std::task::{Context, Poll, Waker};

        let (_temp, coord, blocker, mut update) = setup();
        update.entries.push(DirectoryEntry {
            service: ServiceSummary {
                entry_id: "service".into(),
                name: "Service".into(),
                endpoint_type: EndpointType::TcpPort,
                endpoint: None,
                group_id: "group".into(),
                group_name: "Group".into(),
            },
            status: ServiceStatus::Unknown,
            last_updated: 0,
        });
        blocker
            .execute_batch("ROLLBACK; BEGIN; SELECT COUNT(*) FROM remote_directory_watermarks")
            .unwrap();
        let changes = coord.subscribe_projection();
        let revision = *changes.borrow();
        let apply = || {
            coord.apply_snapshot_until(
                PEER,
                1,
                GRANT,
                &update,
                Instant::now() + Duration::from_secs(5),
            )
        };

        // A rollback-journal reader lets the write start but prevents COMMIT.
        let mut attempt = std::pin::pin!(apply());
        let result = match attempt
            .as_mut()
            .poll(&mut Context::from_waker(Waker::noop()))
        {
            Poll::Ready(result) => result,
            Poll::Pending => {
                blocker.execute_batch("ROLLBACK").unwrap();
                panic!(
                    "COMMIT BUSY triggered backoff and replay: {:?}",
                    attempt.await
                );
            }
        };
        assert!(
            matches!(&result, Err(DirectorySyncError::Sqlite(error)) if error.sqlite_error_code() == Some(rusqlite::ErrorCode::DatabaseBusy)),
            "expected COMMIT BUSY, got {result:?}"
        );
        blocker.execute_batch("ROLLBACK").unwrap();
        assert!(coord.watermark(PEER).unwrap().is_none());
        assert!(coord.projection(PEER).unwrap().is_none());
        assert!(!changes.has_changed().unwrap());

        assert!(matches!(
            apply().await.unwrap(),
            ApplyOutcome::Applied { version: 1, .. }
        ));
        assert_eq!(coord.watermark(PEER).unwrap().unwrap().version, 1);
        assert_eq!(coord.projection(PEER).unwrap().unwrap().version, 1);
        assert_eq!(*changes.borrow(), revision + 1);
    }
}
