//! Owner directory publication, listener notification and sync responses.

use std::time::Instant;

use nexcab_core::RouteSnapshot;
use nexcab_protocol::message::DirectoryUpdate;

use crate::storage::{encode_snapshot, verify_write_preconditions};
use rusqlite::{Connection, OptionalExtension, params};

use super::content::{content_digest, normalize_update, shared_entries};
use super::coordinator::DirectorySyncCoordinator;
use super::store::decode_publication;
use super::types::{DirectorySyncError, PublishOutcome, PublishedDirectory};

use crate::storage::scheduler::{
    Access, Refusal,
    retry::{self, Failure, Limit},
};

type PublicationRow = (i64, String, Vec<u8>);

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
            .map(|value| self.notify_published(value))
    }

    /// Startup rebuild using the local display name.
    pub fn republish_at_startup(
        &self,
        snapshot: &RouteSnapshot,
    ) -> Result<(PublishOutcome, PublishedDirectory), DirectorySyncError> {
        let node_name = self.node_display_name();
        self.publish_at_startup(&node_name, snapshot)
    }

    /// Startup publication with a bounded retry under SQLite lock contention.
    ///
    /// Each attempt releases the writer before waiting for local admission or
    /// a failed BEGIN. Only pre-transaction `SQLITE_BUSY` and `SQLITE_LOCKED`
    /// can use the bounded backoff. Once BEGIN succeeds, the transaction is
    /// never repeated, including when COMMIT encounters contention. The
    /// wait never holds the coordinator state lock, so concurrent readers and
    /// publish-available queries stay responsive. The first contention error
    /// is reported once through the attached log sink, which makes the retry
    /// phase observable without logging every wake-up.
    ///
    /// Returns `Ok(Some(_))` when exactly one higher version was persisted in
    /// this call (retries never advance the version more than once), `Ok(None)`
    /// when the stop predicate was observed while waiting (the caller proceeds
    /// with its startup cancellation path), or the last contention error when
    /// the deadline expires. Failed attempts never change the persisted
    /// version; the coordinator stays marked unavailable with a sanitized
    /// failure diagnostic until a publish succeeds.
    pub fn publish_at_startup_until<F>(
        &self,
        node_name: &str,
        snapshot: &RouteSnapshot,
        deadline: Instant,
        should_stop: F,
    ) -> Result<Option<(PublishOutcome, PublishedDirectory)>, DirectorySyncError>
    where
        F: Fn() -> bool,
    {
        let cancelled = std::cell::Cell::new(false);
        let stop = || {
            cancelled.set(cancelled.get() || should_stop());
            cancelled.get()
        };
        if stop() {
            return Ok(None);
        }
        let result = retry::blocking(
            Limit::Until(deadline),
            stop,
            |error| {
                self.log(&format!(
                    "startup directory publication contended, bounded retry engaged: {error}"
                ))
            },
            |_| self.publish_mode(node_name, snapshot, true),
        );
        match result {
            Ok(value) => Ok(Some(self.notify_published(value))),
            Err(_) if cancelled.get() => Ok(None),
            Err(error) if matches!(error.refusal(), Some(Refusal::Closed | Refusal::Expired)) => {
                let mut state = self.state.lock().expect("directory sync state");
                state.publication_version = None;
                state.publication_failure = Some(error.to_string());
                Err(error)
            }
            Err(error) => Err(error),
        }
    }

    /// Startup rebuild with bounded contention retry using the local display
    /// name. See [`DirectorySyncCoordinator::publish_at_startup_until`].
    pub fn republish_at_startup_until<F>(
        &self,
        snapshot: &RouteSnapshot,
        deadline: Instant,
        should_stop: F,
    ) -> Result<Option<(PublishOutcome, PublishedDirectory)>, DirectorySyncError>
    where
        F: Fn() -> bool,
    {
        let node_name = self.node_display_name();
        self.publish_at_startup_until(&node_name, snapshot, deadline, should_stop)
    }

    /// Returns whether remote directory serving/pushing is currently possible.
    pub fn publication_available(&self) -> bool {
        self.publication_version().is_some()
    }

    fn publication_version(&self) -> Option<u64> {
        self.state
            .lock()
            .expect("directory sync state")
            .publication_version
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
            .map(|value| self.notify_published(value))
    }

    fn publish_mode(
        &self,
        node_name: &str,
        snapshot: &RouteSnapshot,
        startup: bool,
    ) -> Result<(PublishOutcome, PublishedDirectory, bool), DirectorySyncError> {
        // Record the committed version before releasing the writer while
        // keeping publication I/O independent of WAL readers.
        let mut writer = match self.connection.directory_write(startup) {
            Ok(writer) => writer,
            Err(error) => {
                let error = DirectorySyncError::from(error);
                if error.refusal() != Some(Refusal::Waiting) {
                    let mut state = self.state.lock().expect("directory sync state");
                    state.publication_version = None;
                    state.publication_failure = Some(error.to_string());
                }
                return Err(error);
            }
        };
        let result = self.publish_locked(&mut writer, node_name, snapshot, startup);
        let mut state = self.state.lock().expect("directory sync state");
        match &result {
            Ok((_, publication, _)) => {
                state.publication_version = Some(publication.version);
                state.publication_failure = None;
            }
            Err(error) if error.refusal() == Some(Refusal::Waiting) => {}
            Err(error) => {
                state.publication_version = None;
                state.publication_failure = Some(error.to_string());
            }
        }
        drop(state);
        if startup && result.is_ok() {
            self.connection.scheduler().published();
        }
        result
    }

    fn notify_published(
        &self,
        (outcome, published, notify): (PublishOutcome, PublishedDirectory, bool),
    ) -> (PublishOutcome, PublishedDirectory) {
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
        (outcome, published)
    }

    fn publish_locked(
        &self,
        connection: &mut Access<'_, &mut rusqlite::Connection>,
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
        let force_new = startup || !self.publication_available();
        verify_write_preconditions(connection)?;
        connection.check()?;
        let tx = connection.begin_immediate()?;
        let existing: Option<(i64, String)> = tx
            .query_row(
                "SELECT version, digest FROM local_directory_publications WHERE node_id = ?1",
                params![self.local_node_id],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()?;
        if let Some((stored_version, stored_digest)) = &existing
            && !force_new
            && stored_digest == &digest
        {
            let version =
                u64::try_from(*stored_version).map_err(|_| DirectorySyncError::InvalidVersion {
                    version: *stored_version as u64,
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
        let encoded = encode_snapshot(&published)?;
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
        let row = {
            let connection = self.connection.read()?;
            self.publication_row(&connection)?
        };
        row.map(|(version, digest, snapshot)| {
            decode_publication(&self.local_node_id, version, digest, snapshot)
        })
        .transpose()
    }

    fn publication_row(&self, connection: &Connection) -> rusqlite::Result<Option<PublicationRow>> {
        connection
            .prepare_cached(
                "SELECT version, digest, snapshot FROM local_directory_publications WHERE node_id = ?1",
            )?
            .query_row(params![self.local_node_id], |row| {
                Ok((row.get(0)?, row.get(1)?, row.get(2)?))
            })
            .optional()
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
        self.authorized_publication(peer, generation, Some(grant_id))
    }

    /// Reads the current publication bound to the peer's active inbound grant.
    pub(crate) fn authorized_publication(
        &self,
        peer: &str,
        generation: u64,
        expected_grant: Option<&str>,
    ) -> Result<DirectoryUpdate, DirectorySyncError> {
        self.ensure_generation(peer, generation)?;
        let version = self.publication_version();
        let connection = self.connection.read()?;
        self.read_authorized_publication(connection, peer, generation, expected_grant, version)
    }

    fn read_authorized_publication(
        &self,
        connection: Access<'_, &Connection>,
        peer: &str,
        generation: u64,
        expected_grant: Option<&str>,
        version: Option<u64>,
    ) -> Result<DirectoryUpdate, DirectorySyncError> {
        let grant_id: Option<String> = connection
            .query_row(
                "SELECT grant_id FROM relations \
                 WHERE peer = ?1 AND direction = 'inbound' AND state = 'active' \
                 AND (?2 IS NULL OR grant_id = ?2)",
                params![peer, expected_grant],
                |row| row.get(0),
            )
            .optional()?;
        let Some(grant_id) = grant_id else {
            return Err(DirectorySyncError::Unauthorized {
                peer: peer.to_owned(),
                grant_id: expected_grant.map(str::to_owned),
            });
        };
        let row = self.publication_row(&connection)?;
        drop(connection);

        let unavailable = || DirectorySyncError::PublicationUnavailable {
            source: self.local_node_id.clone(),
        };
        let version = version.ok_or_else(unavailable)?;
        let (stored_version, digest, snapshot) =
            row.ok_or_else(|| DirectorySyncError::NoPublication {
                source: self.local_node_id.clone(),
            })?;
        let mut publication =
            decode_publication(&self.local_node_id, stored_version, digest, snapshot)?;
        // A WAL snapshot can precede a successful startup or recovery publish.
        // Match the row to both observations of the serviceable version.
        self.ensure_generation(peer, generation)?;
        if publication.version != version || self.publication_version() != Some(version) {
            return Err(unavailable());
        }
        publication.snapshot.grant_id = Some(grant_id);
        Ok(publication.snapshot)
    }
}

#[cfg(test)]
mod startup_contention_tests {
    //! Deterministic startup-publication contention tests.
    //!
    //! Use a competing WAL writer with the production zero-wait policy.

    use std::cell::Cell;
    use std::path::Path;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::time::{Duration, Instant};

    use nexcab_core::{
        EndpointType as CoreEndpointType, RouteSnapshot, ServiceEntry, ServiceGroup, Upstream,
        Visibility,
    };
    use rusqlite::{Connection, ErrorCode, params};

    use super::*;

    const NODE_ID: &str = "a3f8c2d10123456789abcdef0123456789abcdef0123456789abcdef01234567";

    /// Opens a coordinator and installs the production zero-wait busy policy
    /// for a standalone connection.
    fn coordinator_zero_wait(path: &Path) -> DirectorySyncCoordinator {
        if !path.exists() {
            crate::storage::create_database(path, NODE_ID).expect("create database");
        }
        let coord = DirectorySyncCoordinator::open(path, NODE_ID).expect("open coordinator");
        coord
            .connection
            .use_nonblocking_busy_policy()
            .expect("zero busy timeout");
        coord
    }

    fn shared_snapshot() -> RouteSnapshot {
        RouteSnapshot::build(
            1,
            vec![ServiceGroup {
                group_id: "g".to_owned(),
                name: "Group".to_owned(),
                visibility: Visibility::Shared,
                enabled: true,
                health_check: None,
                entries: vec![ServiceEntry {
                    ws: None,
                    entry_id: "api".to_owned(),
                    name: "API".to_owned(),
                    endpoint_type: CoreEndpointType::TcpPort,
                    endpoint: None,
                    upstream: Upstream::parse("127.0.0.1:1001", CoreEndpointType::TcpPort, "api")
                        .expect("valid upstream"),
                    visibility: None,
                    auth: false,
                    health_check: None,
                }],
            }],
        )
        .expect("valid snapshot")
    }

    fn persisted_version(path: &Path) -> i64 {
        let connection = Connection::open(path).expect("open db for version read");
        connection
            .query_row(
                "SELECT version FROM local_directory_publications WHERE node_id = ?1",
                params![NODE_ID],
                |row| row.get(0),
            )
            .expect("read persisted version")
    }

    fn publication_rows(path: &Path) -> i64 {
        let connection = Connection::open(path).expect("open db for row count");
        connection
            .query_row(
                "SELECT COUNT(*) FROM local_directory_publications WHERE node_id = ?1",
                params![NODE_ID],
                |row| row.get(0),
            )
            .expect("read row count")
    }

    #[test]
    fn pinned_publications_are_rejected_across_startup_and_recovery() {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("sync.sqlite");
        let snapshot = shared_snapshot();
        let previous_run = coordinator_zero_wait(&path);
        previous_run
            .publish_at_startup("node-a", &snapshot)
            .unwrap();
        drop(previous_run);

        let peer = "b".repeat(64);
        let grant = "c".repeat(64);
        let owner = coordinator_zero_wait(&path);
        // Independent read leases keep SQLite snapshots pinned across real
        // commits without sharing the standalone coordinator's writer slot.
        let reader = coordinator_zero_wait(&path);
        let recovery_reader = coordinator_zero_wait(&path);
        let sql = Connection::open(&path).unwrap();
        sql.execute(
            "INSERT INTO relations (peer, direction, state, epoch, grant_id, operation_id) \
             VALUES (?1, 'inbound', 'active', 1, ?2, 'op-test')",
            params![peer, grant],
        )
        .unwrap();
        owner.on_session_ready(&peer, 1);

        assert!(matches!(
            owner.serve_directory_sync(&peer, 1, "wrong-grant"),
            Err(DirectorySyncError::Unauthorized { .. })
        ));
        let before_startup = owner.publication_version();
        assert!(before_startup.is_none());
        let stale = reader.connection.read().unwrap();
        let (_, startup) = owner.publish_at_startup("node-a", &snapshot).unwrap();
        assert_eq!(startup.version, 2);
        assert_eq!(owner.publication_row(&stale).unwrap().unwrap().0, 1);
        assert!(matches!(
            owner.read_authorized_publication(stale, &peer, 1, Some(&grant), before_startup),
            Err(DirectorySyncError::PublicationUnavailable { .. })
        ));
        assert_eq!(
            owner
                .serve_directory_sync(&peer, 1, &grant)
                .unwrap()
                .version,
            2
        );

        let before_failure = owner.publication_version();
        assert_eq!(before_failure, Some(2));
        let stale = reader.connection.read().unwrap();
        sql.execute_batch(
            "CREATE TRIGGER fail_publication BEFORE INSERT ON local_directory_publications \
             BEGIN SELECT RAISE(ABORT, 'injected publication failure'); END;",
        )
        .unwrap();
        assert!(matches!(
            owner.publish_shared("node-b", &snapshot),
            Err(DirectorySyncError::Sqlite(_))
        ));
        let before_recovery = owner.publication_version();
        assert!(before_recovery.is_none());
        let during_failure = recovery_reader.connection.read().unwrap();
        sql.execute_batch("DROP TRIGGER fail_publication").unwrap();
        let (_, recovery) = owner.publish_shared("node-a", &snapshot).unwrap();
        assert_eq!(recovery.version, 3);
        assert_eq!(owner.publication_row(&stale).unwrap().unwrap().0, 2);
        assert_eq!(
            owner.publication_row(&during_failure).unwrap().unwrap().0,
            2
        );
        assert!(matches!(
            owner.read_authorized_publication(stale, &peer, 1, None, before_failure),
            Err(DirectorySyncError::PublicationUnavailable { .. })
        ));
        assert!(matches!(
            owner.read_authorized_publication(during_failure, &peer, 1, None, before_recovery),
            Err(DirectorySyncError::PublicationUnavailable { .. })
        ));
        let update = owner.authorized_publication(&peer, 1, None).unwrap();
        assert_eq!(update.version, 3);
        assert_eq!(update.grant_id.as_deref(), Some(grant.as_str()));
        assert_eq!(
            owner.serve_directory_sync(&peer, 1, &grant).unwrap(),
            update
        );
    }

    /// Spawns an external writer holding a `BEGIN IMMEDIATE` write lock on the
    /// same database for `hold`. The first receiver resolves once the lock is
    /// held; the second resolves once the transaction is released.
    fn spawn_write_lock(
        path: &Path,
        hold: Duration,
    ) -> (
        std::sync::mpsc::Receiver<()>,
        std::sync::mpsc::Receiver<()>,
        std::thread::JoinHandle<()>,
    ) {
        let (held_tx, held_rx) = std::sync::mpsc::channel();
        let (done_tx, done_rx) = std::sync::mpsc::channel();
        let path = path.to_path_buf();
        let handle = std::thread::spawn(move || {
            let connection = Connection::open(&path).expect("open lock connection");
            connection
                .execute_batch("BEGIN IMMEDIATE")
                .expect("acquire BEGIN IMMEDIATE write lock");
            held_tx.send(()).expect("signal write lock held");
            std::thread::sleep(hold);
            connection
                .execute_batch("ROLLBACK")
                .expect("release write lock");
            done_tx.send(()).expect("signal write lock released");
        });
        (held_rx, done_rx, handle)
    }

    fn await_write_lock(held_rx: std::sync::mpsc::Receiver<()>) {
        held_rx
            .recv_timeout(Duration::from_secs(5))
            .expect("external write lock acquired within timeout");
    }

    fn await_write_lock_release(
        done_rx: std::sync::mpsc::Receiver<()>,
        handle: std::thread::JoinHandle<()>,
    ) {
        done_rx
            .recv_timeout(Duration::from_secs(5))
            .expect("external write lock released within timeout");
        handle.join().expect("write lock thread");
    }

    /// Reproduction of the startup publication contention gap: with the
    /// production zero-wait policy installed, the single-attempt startup entry
    /// fails immediately with lock contention while an external writer holds
    /// the database, without waiting for the lock to release and without
    /// changing the persisted version.
    #[test]
    fn single_attempt_startup_publish_fails_fast_under_write_lock() {
        let temp = tempfile::tempdir().expect("temp");
        let path = temp.path().join("sync.sqlite");
        let coord = coordinator_zero_wait(&path);
        let snapshot = shared_snapshot();
        let (outcome, _) = coord
            .publish_at_startup("node-a", &snapshot)
            .expect("startup v1");
        assert!(matches!(
            outcome,
            PublishOutcome::Published { version: 1, .. }
        ));

        let (held_rx, done_rx, handle) = spawn_write_lock(&path, Duration::from_millis(150));
        await_write_lock(held_rx);
        let started = Instant::now();
        let error = coord
            .publish_at_startup("node-a", &snapshot)
            .expect_err("zero-wait single attempt must fail under the write lock");
        let elapsed = started.elapsed();
        assert!(
            matches!(
                &error,
                DirectorySyncError::Sqlite(sqlite)
                    if matches!(
                        sqlite.sqlite_error_code(),
                        Some(ErrorCode::DatabaseBusy | ErrorCode::DatabaseLocked)
                    )
            ),
            "expected lock contention, got: {error:?}"
        );
        assert!(
            elapsed < Duration::from_millis(50),
            "single attempt must fail fast instead of waiting for the lock: {elapsed:?}"
        );
        await_write_lock_release(done_rx, handle);

        // The failed attempt never wrote and left the remote directory
        // unavailable until a later publish succeeds.
        assert_eq!(persisted_version(&path), 1);
        assert_eq!(publication_rows(&path), 1);
        assert!(!coord.publication_available());
        assert!(coord.publication_failure().is_some());
    }

    /// A brief external write lock releases within the deadline: the bounded
    /// entry succeeds exactly once and the persisted version advances by
    /// exactly one despite the retry attempts.
    #[test]
    fn bounded_startup_publish_succeeds_after_brief_lock_with_single_version_bump() {
        let temp = tempfile::tempdir().expect("temp");
        let path = temp.path().join("sync.sqlite");
        let coord = coordinator_zero_wait(&path);
        let snapshot = shared_snapshot();
        let (outcome, _) = coord
            .publish_at_startup("node-a", &snapshot)
            .expect("startup v1");
        assert!(matches!(
            outcome,
            PublishOutcome::Published { version: 1, .. }
        ));

        let (held_rx, done_rx, handle) = spawn_write_lock(&path, Duration::from_millis(150));
        await_write_lock(held_rx);
        let deadline = Instant::now() + Duration::from_secs(2);
        let (outcome, published) = coord
            .publish_at_startup_until("node-a", &snapshot, deadline, || false)
            .expect("bounded retry must succeed once the brief lock releases")
            .expect("the stop predicate never fires");
        assert!(matches!(
            outcome,
            PublishOutcome::Published { version: 2, .. }
        ));
        assert_eq!(published.version, 2);
        // Retries never advanced the version more than once.
        assert_eq!(persisted_version(&path), 2);
        assert_eq!(publication_rows(&path), 1);
        assert!(coord.publication_available());
        assert!(coord.publication_failure().is_none());
        await_write_lock_release(done_rx, handle);
    }

    /// A persistent external write lock exhausts an explicit short deadline:
    /// the bounded entry returns the last contention error within the deadline
    /// plus a small margin, never writes, keeps the remote directory
    /// unavailable, and a later publish after release advances the version by
    /// exactly one.
    #[test]
    fn bounded_startup_publish_expires_bounded_under_persistent_lock_and_recovers() {
        let temp = tempfile::tempdir().expect("temp");
        let path = temp.path().join("sync.sqlite");
        let coord = coordinator_zero_wait(&path);
        let snapshot = shared_snapshot();
        let (outcome, _) = coord
            .publish_at_startup("node-a", &snapshot)
            .expect("startup v1");
        assert!(matches!(
            outcome,
            PublishOutcome::Published { version: 1, .. }
        ));

        // Hold well past the deadline so the bounded wait must expire on its
        // own instead of waiting for the lock.
        let (held_rx, done_rx, handle) = spawn_write_lock(&path, Duration::from_secs(1));
        await_write_lock(held_rx);
        let deadline = Instant::now() + Duration::from_millis(150);
        let started = Instant::now();
        let error = coord
            .publish_at_startup_until("node-a", &snapshot, deadline, || false)
            .expect_err("persistent lock must expire the bounded wait");
        let elapsed = started.elapsed();
        assert!(
            error.is_sqlite_contention(),
            "expected bounded contention error, got: {error:?}"
        );
        assert!(
            matches!(
                &error,
                DirectorySyncError::Sqlite(sqlite)
                    if matches!(
                        sqlite.sqlite_error_code(),
                        Some(ErrorCode::DatabaseBusy | ErrorCode::DatabaseLocked)
                    )
            ),
            "unexpected error code: {error:?}"
        );
        // Zero-wait attempts fail immediately, so the wait stays bounded near
        // the deadline; a wait-for-lock implementation would take ~1s.
        assert!(
            elapsed <= Duration::from_millis(150 + 500),
            "bounded wait exceeded deadline plus margin: {elapsed:?}"
        );
        assert!(!coord.publication_available());
        assert!(coord.publication_failure().is_some());
        // The expired attempts never wrote; the persisted version is unchanged.
        assert_eq!(persisted_version(&path), 1);
        assert_eq!(publication_rows(&path), 1);

        // Recovery after the lock releases.
        await_write_lock_release(done_rx, handle);
        let (outcome, _) = coord
            .publish_at_startup("node-a", &snapshot)
            .expect("publish after lock release");
        assert!(matches!(
            outcome,
            PublishOutcome::Published { version: 2, .. }
        ));
        assert!(coord.publication_available());
        assert!(coord.publication_failure().is_none());
    }

    /// The retry wait does not hold the coordinator state lock: a concurrent
    /// read-only coordinator query returns promptly while the external lock is
    /// still held.
    #[test]
    fn bounded_startup_publish_releases_state_lock_while_waiting() {
        let temp = tempfile::tempdir().expect("temp");
        let path = temp.path().join("sync.sqlite");
        let coord = Arc::new(coordinator_zero_wait(&path));
        let snapshot = shared_snapshot();
        let (outcome, _) = coord
            .publish_at_startup("node-a", &snapshot)
            .expect("startup v1");
        assert!(matches!(
            outcome,
            PublishOutcome::Published { version: 1, .. }
        ));

        let (held_rx, done_rx, handle) = spawn_write_lock(&path, Duration::from_millis(400));
        await_write_lock(held_rx);
        let reader = {
            let coord = Arc::clone(&coord);
            std::thread::spawn(move || {
                // By now the bounded publish is inside its retry wait: the
                // first attempt already failed and each wake is <= ~5 ms away.
                std::thread::sleep(Duration::from_millis(100));
                let started = Instant::now();
                let available = coord.publication_available();
                (available, started.elapsed())
            })
        };
        let deadline = Instant::now() + Duration::from_secs(2);
        let (outcome, _) = coord
            .publish_at_startup_until("node-a", &snapshot, deadline, || false)
            .expect("retry succeeds once the lock releases")
            .expect("the stop predicate never fires");
        assert!(matches!(
            outcome,
            PublishOutcome::Published { version: 2, .. }
        ));
        let (available, elapsed) = reader.join().expect("reader thread");
        assert!(
            !available,
            "publication stays unavailable while the lock is held"
        );
        assert!(
            elapsed < Duration::from_millis(200),
            "coordinator state lock held across the retry wait: {elapsed:?}"
        );
        await_write_lock_release(done_rx, handle);
    }

    #[test]
    fn sqlite_deadline_startup_retry_cannot_publish_after_backoff() {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("sync.sqlite");
        let coord = coordinator_zero_wait(&path);
        let snapshot = shared_snapshot();
        coord.publish_at_startup("node-a", &snapshot).unwrap();
        assert_eq!(persisted_version(&path), 1);

        let notifications = Arc::new(AtomicUsize::new(0));
        coord.subscribe(Arc::new({
            let notifications = Arc::clone(&notifications);
            move |_| {
                notifications.fetch_add(1, Ordering::SeqCst);
            }
        }));
        let contended = Arc::new(AtomicBool::new(false));
        coord.set_log_sink(Arc::new({
            let contended = Arc::clone(&contended);
            move |_| contended.store(true, Ordering::SeqCst)
        }));

        let writer = Connection::open(&path).unwrap();
        writer.execute_batch("BEGIN IMMEDIATE").unwrap();
        let entered_backoff = Cell::new(false);
        let released_after_deadline = Cell::new(false);
        let deadline = Instant::now() + Duration::from_secs(1);
        let result = coord.publish_at_startup_until("node-a", &snapshot, deadline, || {
            if contended.load(Ordering::SeqCst)
                && entered_backoff.replace(true)
                && !released_after_deadline.get()
            {
                // Pause the caller on its next stop check, after contention
                // and before its next write. Keep the writer until expiry.
                {
                    let state = coord
                        .state
                        .try_lock()
                        .expect("stop predicate must run outside the coordinator state lock");
                    assert!(state.publication_version.is_none());
                }
                assert_eq!(persisted_version(&path), 1);
                std::thread::sleep(deadline.saturating_duration_since(Instant::now()));
                assert!(Instant::now() >= deadline);
                writer.execute_batch("ROLLBACK").unwrap();
                released_after_deadline.set(true);
            }
            false
        });
        assert!(
            released_after_deadline.get(),
            "fixture must release the SQLite writer from the retry after expiry"
        );
        let version = persisted_version(&path);
        let notified = notifications.load(Ordering::SeqCst);
        let available = coord.publication_available();
        let contention_error = result
            .as_ref()
            .is_err_and(DirectorySyncError::is_sqlite_contention);
        let published = matches!(result, Ok(Some(_)));
        assert!(
            contention_error && version == 1 && notified == 0 && !available,
            "expired startup retry: published={published}, contention_error={contention_error}, version={version}, notifications={notified}, available={available}"
        );
        assert!(coord.publication_failure().is_some());
        assert_eq!(publication_rows(&path), 1);
    }

    #[tokio::test(flavor = "current_thread")]
    async fn sqlite_wait_startup_has_capacity_during_concurrent_projection_reads() {
        use crate::directory_sync::retry_sqlite_until;
        use crate::storage::scheduler::{Database, Role};
        use std::sync::mpsc;
        use std::task::{Context, Waker};

        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("sync.sqlite");
        let coord = coordinator_zero_wait(&path);
        let queue = Arc::clone(coord.connection.scheduler());
        queue.observe_stop(Arc::new(nexcab_gateway::StopCoordinator::new()));
        let (started, ready) = mpsc::channel();
        let (resume, done) = mpsc::channel();
        let mapping = Database::new(Connection::open(&path).unwrap(), &queue, Role::Mapping);
        let holder = std::thread::spawn(move || {
            let _access = mapping.read().unwrap();
            started.send(()).unwrap();
            let _ = done.recv_timeout(Duration::from_secs(4));
        });
        ready.recv_timeout(Duration::from_secs(2)).unwrap();
        let deadline = Instant::now() + Duration::from_secs(2);
        let mut parked = Vec::new();
        for _ in 0..4 {
            let mut read = Box::pin(retry_sqlite_until(deadline.into(), || {
                coord.projection(NODE_ID)
            }));
            if read
                .as_mut()
                .poll(&mut Context::from_waker(Waker::noop()))
                .is_pending()
            {
                parked.push(read);
            }
        }
        let release = Cell::new(Some(resume));
        let result = coord.publish_at_startup_until("node-a", &shared_snapshot(), deadline, || {
            if queue.waiting() > parked.len()
                && let Some(sender) = release.take()
            {
                assert!(coord.publication_failure().is_none());
                sender.send(()).unwrap();
            }
            false
        });
        drop(release.take());
        holder.join().unwrap();
        assert!(matches!(result, Ok(Some(_))), "startup failed: {result:?}");
        assert_eq!(parked.len(), 3);
        // The startup slot must be usable by ordinary calls immediately,
        // even if the other three readers have not resumed yet.
        assert_eq!(queue.waiting(), 3);
        assert_eq!(coord.local_publication().unwrap().unwrap().version, 1);
        for read in parked {
            assert!(read.await.unwrap().is_none());
        }
        assert_eq!(queue.waiting(), 0);
        assert_eq!(persisted_version(&path), 1);
    }

    #[test]
    fn sqlite_wait_stop_between_attempts_wins_over_previous_busy() {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("sync.sqlite");
        let coord = coordinator_zero_wait(&path);
        let queue = Arc::clone(coord.connection.scheduler());
        let writer = Connection::open(&path).unwrap();
        writer.execute_batch("BEGIN IMMEDIATE").unwrap();
        let busy = Arc::new(AtomicBool::new(false));
        coord.set_log_sink(Arc::new({
            let busy = Arc::clone(&busy);
            move |_| busy.store(true, Ordering::SeqCst)
        }));
        let awake = Cell::new(false);
        let result = coord.publish_at_startup_until(
            "node-a",
            &shared_snapshot(),
            Instant::now() + Duration::from_secs(2),
            || {
                // The shared stop flag changes just after a successful stop
                // check. Admission sees it before the next BEGIN can run.
                let stopped = queue.check().is_err();
                if busy.load(Ordering::SeqCst) && awake.replace(true) {
                    queue.close();
                }
                stopped
            },
        );
        assert!(awake.get() && queue.check().is_err());
        assert!(
            matches!(result, Ok(None)),
            "expected cancellation, got {result:?}"
        );
        assert!(!coord.publication_available());
        assert_eq!(publication_rows(&path), 0);
    }

    #[test]
    fn expired_first_publication_does_not_invent_contention_and_notification_can_read() {
        use crate::storage::scheduler::{Refusal, refusal};
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("sync.sqlite");
        let coord = Arc::new(coordinator_zero_wait(&path));
        let notifications = Arc::new(AtomicUsize::new(0));
        let snapshot = shared_snapshot();
        coord.subscribe(Arc::new({
            let weak = Arc::downgrade(&coord);
            let notifications = Arc::clone(&notifications);
            move |published| {
                let owner = weak.upgrade().unwrap();
                let current = owner.local_publication().unwrap().unwrap();
                assert_eq!(current.version, published.version);
                notifications.fetch_add(1, Ordering::SeqCst);
            }
        }));
        let error = coord
            .publish_at_startup_until("node-a", &snapshot, Instant::now(), || false)
            .unwrap_err();
        assert!(
            matches!(error, DirectorySyncError::Storage(ref e) if refusal(e) == Some(Refusal::Expired))
        );
        assert!(!coord.publication_available());
        assert_eq!(notifications.load(Ordering::SeqCst), 0);
        assert_eq!(publication_rows(&path), 0);
        let deadline = Instant::now() + Duration::from_secs(2);
        coord
            .publish_at_startup_until("node-a", &snapshot, deadline, || false)
            .unwrap()
            .unwrap();
        assert_eq!(notifications.load(Ordering::SeqCst), 1);
        assert_eq!(persisted_version(&path), 1);
    }

    /// The stop predicate cancels the wait: the bounded entry returns `Ok(None)`
    /// without writing, well before the deadline.
    #[test]
    fn bounded_startup_publish_returns_none_when_stop_observed() {
        let temp = tempfile::tempdir().expect("temp");
        let path = temp.path().join("sync.sqlite");
        let coord = coordinator_zero_wait(&path);
        let snapshot = shared_snapshot();
        let (outcome, _) = coord
            .publish_at_startup("node-a", &snapshot)
            .expect("startup v1");
        assert!(matches!(
            outcome,
            PublishOutcome::Published { version: 1, .. }
        ));

        let (held_rx, done_rx, handle) = spawn_write_lock(&path, Duration::from_secs(1));
        await_write_lock(held_rx);
        let stop = Arc::new(AtomicBool::new(false));
        let stopper = {
            let stop = Arc::clone(&stop);
            std::thread::spawn(move || {
                std::thread::sleep(Duration::from_millis(100));
                stop.store(true, Ordering::SeqCst);
            })
        };
        let deadline = Instant::now() + Duration::from_secs(3);
        let started = Instant::now();
        let result = coord.publish_at_startup_until("node-a", &snapshot, deadline, || {
            stop.load(Ordering::SeqCst)
        });
        let elapsed = started.elapsed();
        assert!(
            matches!(result, Ok(None)),
            "stop must cancel the wait: {result:?}"
        );
        assert!(
            elapsed < Duration::from_secs(1),
            "stop must cut the wait short of the deadline: {elapsed:?}"
        );
        stopper.join().expect("stopper thread");
        await_write_lock_release(done_rx, handle);

        // Cancellation never wrote: version and row count unchanged.
        assert_eq!(persisted_version(&path), 1);
        assert_eq!(publication_rows(&path), 1);
    }

    /// Non-contention errors are never retried: a trigger abort fails the
    /// bounded startup publish after a single attempt, and removing the
    /// trigger lets a later publish recover.
    #[test]
    fn bounded_startup_publish_does_not_retry_non_contention_errors() {
        let temp = tempfile::tempdir().expect("temp");
        let path = temp.path().join("sync.sqlite");
        let coord = coordinator_zero_wait(&path);
        let snapshot = shared_snapshot();
        let (outcome, _) = coord
            .publish_at_startup("node-a", &snapshot)
            .expect("startup v1");
        assert!(matches!(
            outcome,
            PublishOutcome::Published { version: 1, .. }
        ));

        {
            let connection = Connection::open(&path).expect("open db");
            connection
                .execute_batch(
                    "CREATE TRIGGER fail_publication BEFORE INSERT ON local_directory_publications \
                     BEGIN SELECT RAISE(ABORT, 'injected publication failure'); END;",
                )
                .expect("create failure trigger");
        }
        let deadline = Instant::now() + Duration::from_secs(3);
        let started = Instant::now();
        let error = coord
            .publish_at_startup_until("node-a", &snapshot, deadline, || false)
            .expect_err("trigger abort must fail the bounded startup publish");
        let elapsed = started.elapsed();
        assert!(
            matches!(error, DirectorySyncError::Sqlite(_)),
            "trigger abort is a SQLite failure: {error:?}"
        );
        assert!(
            !error.is_sqlite_contention(),
            "non-contention SQLite error must not be retried: {error:?}"
        );
        assert!(
            elapsed < Duration::from_millis(200),
            "must fail after a single attempt without retrying: {elapsed:?}"
        );
        assert!(!coord.publication_available());
        assert!(coord.publication_failure().is_some());
        assert_eq!(persisted_version(&path), 1);

        // Recovery after removing the trigger.
        {
            let connection = Connection::open(&path).expect("open db");
            connection
                .execute_batch("DROP TRIGGER fail_publication;")
                .expect("drop failure trigger");
        }
        let (outcome, _) = coord
            .publish_at_startup("node-a", &snapshot)
            .expect("recovery publish");
        assert!(matches!(
            outcome,
            PublishOutcome::Published { version: 2, .. }
        ));
        assert!(coord.publication_available());
        assert!(coord.publication_failure().is_none());
    }

    /// The display-name wrapper delegates to the bounded startup entry and
    /// persists exactly one higher version using the deterministic display
    /// name.
    #[test]
    fn bounded_republish_at_startup_until_uses_display_name_and_bumps_once() {
        let temp = tempfile::tempdir().expect("temp");
        let path = temp.path().join("sync.sqlite");
        let coord = coordinator_zero_wait(&path);
        let snapshot = shared_snapshot();
        let (outcome, _) = coord
            .publish_at_startup("node-a", &snapshot)
            .expect("startup v1");
        assert!(matches!(
            outcome,
            PublishOutcome::Published { version: 1, .. }
        ));

        let (held_rx, done_rx, handle) = spawn_write_lock(&path, Duration::from_millis(150));
        await_write_lock(held_rx);
        let deadline = Instant::now() + Duration::from_secs(2);
        let (outcome, published) = coord
            .republish_at_startup_until(&snapshot, deadline, || false)
            .expect("bounded retry must succeed once the brief lock releases")
            .expect("the stop predicate never fires");
        assert!(matches!(
            outcome,
            PublishOutcome::Published { version: 2, .. }
        ));
        assert_eq!(published.version, 2);
        assert_eq!(published.snapshot.node_name, coord.node_display_name());
        assert_eq!(persisted_version(&path), 2);
        assert_eq!(publication_rows(&path), 1);
        await_write_lock_release(done_rx, handle);
    }

    /// The bounded startup entry reports the first lock-contention error once
    /// through the attached diagnostics sink: the retry loop keeps waiting
    /// without reporting again, and a successful retry leaves exactly one
    /// diagnostic line.
    #[test]
    fn bounded_startup_publish_reports_first_contention_once_through_sink() {
        let temp = tempfile::tempdir().expect("temp");
        let path = temp.path().join("sync.sqlite");
        let coord = coordinator_zero_wait(&path);
        let snapshot = shared_snapshot();
        let (outcome, _) = coord
            .publish_at_startup("node-a", &snapshot)
            .expect("startup v1");
        assert!(matches!(
            outcome,
            PublishOutcome::Published { version: 1, .. }
        ));

        let lines = Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
        let recorder = {
            let lines = Arc::clone(&lines);
            move |line: &str| lines.lock().expect("lines").push(line.to_owned())
        };
        coord.set_log_sink(Arc::new(recorder));

        let (held_rx, done_rx, handle) = spawn_write_lock(&path, Duration::from_millis(300));
        await_write_lock(held_rx);
        let deadline = Instant::now() + Duration::from_secs(2);
        let (outcome, _) = coord
            .publish_at_startup_until("node-a", &snapshot, deadline, || false)
            .expect("bounded retry succeeds once the brief lock releases")
            .expect("the stop predicate never fires");
        assert!(matches!(
            outcome,
            PublishOutcome::Published { version: 2, .. }
        ));
        await_write_lock_release(done_rx, handle);

        let observed = lines.lock().expect("lines").clone();
        assert_eq!(
            observed.len(),
            1,
            "exactly one contention diagnostic for the bounded retry: {observed:?}"
        );
        assert!(
            observed[0].starts_with(
                "startup directory publication contended, bounded retry engaged: directory sync SQLite error:"
            ),
            "unexpected diagnostic shape: {}",
            observed[0]
        );
    }
}
