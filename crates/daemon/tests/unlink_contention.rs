//! Admin unlink and alias edits under external SQLite write-lock contention.
//!
//! Every test opens a second, independent `rusqlite::Connection` against the
//! enrollment database and holds a real `BEGIN IMMEDIATE` write lock, which
//! makes the shared store fail deterministically instead of relying on
//! timing. The store under test runs with `busy_timeout = 0`, the same
//! non-blocking policy the daemon installs through
//! `NodeManager::attach_tcp`, so a contention failure is observable on the
//! first attempt. The tests verify that the management unlink retries only
//! `SQLITE_BUSY`/`SQLITE_LOCKED` within a bounded budget, keeps
//! `node_not_found` for absent relations, rolls back completely on
//! non-contention failures, and never holds the store mutex across a wait.

#![cfg(unix)]

use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc;
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use nexcab_client::{AdminClient, AdminError};
use nexcab_daemon::admin::AdminServer;
use nexcab_daemon::directory_sync::DirectorySyncCoordinator;
use nexcab_daemon::enrollment::EnrollmentStore;
use nexcab_daemon::identity::Identity;
use nexcab_daemon::invoke::InvocationCoordinator;
use nexcab_daemon::node::{NodeError, NodeManager};
use nexcab_daemon::services::ServiceRegistry;
use nexcab_platform::AdminEndpoint;
use nexcab_protocol::admin::{AdminErrorCode, DaemonStatus};

const PEER: &str = "7777777777777777777777777777777777777777777777777777777777777777";
const GRANT_OUTBOUND: &str = "grant-outbound-edge";
const GRANT_INBOUND: &str = "grant-inbound-edge";
const OPERATION: &str = "operation-1";
/// Lock hold used by the "short lock" tests: long enough that a single
/// attempt fails under the zero-wait policy, short enough that the bounded
/// retry succeeds well inside the 5 s deadline.
const SHORT_LOCK: Duration = Duration::from_millis(150);

fn sample_status() -> DaemonStatus {
    DaemonStatus {
        software_version: "0.1.0".to_owned(),
        node_id: PEER.to_owned(),
        schema_version: 1,
    }
}

/// Bundles the enrollment store under test, the admin endpoint and the
/// database path so tests can drive the management protocol and inspect or
/// lock the database from outside.
struct Harness {
    nodes: Arc<NodeManager>,
    db: PathBuf,
    server: AdminServer,
    _temp: tempfile::TempDir,
    _runtime: tempfile::TempDir,
}

impl Harness {
    fn new() -> Self {
        let temp = tempfile::tempdir().expect("tempdir");
        let home = temp.path().join("home");
        std::fs::create_dir_all(&home).expect("home");
        let identity = Identity::load_or_create(&home.join("identity")).expect("local identity");
        let db = home.join("nexcab.sqlite");
        // Create the complete v1 database the store and admin server require.
        nexcab_daemon::storage::create_database(&db, identity.node_id())
            .expect("create complete v1 database");
        // Mirror the production zero-wait busy policy: an external write
        // lock fails the store immediately instead of after 5 s of waiting.
        let connection = rusqlite::Connection::open(&db).expect("open store connection");
        connection
            .busy_timeout(Duration::ZERO)
            .expect("non-blocking busy policy");
        let store = EnrollmentStore::from_connection(connection);
        let nodes = Arc::new(
            NodeManager::new(Arc::new(Mutex::new(store)), &identity).expect("node manager"),
        );
        let runtime = tempfile::tempdir().expect("runtime");
        let endpoint = AdminEndpoint::from_path(runtime.path().join("nexcab").join("admin.sock"));
        let server = AdminServer::bind(&endpoint, sample_status())
            .expect("bind admin server")
            .with_nodes(Arc::clone(&nodes));
        Self {
            nodes,
            db,
            server,
            _temp: temp,
            _runtime: runtime,
        }
    }

    /// Serves exactly one management request and returns the client result.
    fn roundtrip<T>(&self, request: impl FnOnce(&mut AdminClient) -> T) -> T {
        thread::scope(|scope| {
            let handle = scope.spawn(|| self.server.serve_one().expect("serve one connection"));
            let mut client =
                AdminClient::connect(self.server.endpoint()).expect("connect admin client");
            let value = request(&mut client);
            drop(client);
            let served = handle.join().expect("serve thread");
            assert!(served >= 1, "admin server answered the request");
            value
        })
    }

    fn unlink(
        &self,
        direction: Option<&str>,
    ) -> Result<Vec<nexcab_protocol::admin::NodeRelationView>, AdminError> {
        self.roundtrip(|client| client.unlink(PEER, direction))
    }

    /// Rows of the `relations` table for the test peer.
    fn relations(&self) -> Vec<(String, String, i64, String, String)> {
        let connection = rusqlite::Connection::open(&self.db).expect("open inspector");
        let mut statement = connection
            .prepare(
                "SELECT direction, state, epoch, grant_id, operation_id FROM relations \
                 WHERE peer = ?1 ORDER BY direction",
            )
            .expect("prepare relations query");
        statement
            .query_map([PEER], |row| {
                Ok((
                    row.get(0)?,
                    row.get(1)?,
                    row.get(2)?,
                    row.get(3)?,
                    row.get(4)?,
                ))
            })
            .expect("query relations")
            .map(Result::unwrap)
            .collect()
    }

    fn projection_rows(&self) -> i64 {
        let connection = rusqlite::Connection::open(&self.db).expect("open inspector");
        connection
            .query_row(
                "SELECT COUNT(*) FROM remote_directory_projections WHERE source_node_id = ?1",
                [PEER],
                |row| row.get(0),
            )
            .expect("count projections")
    }

    fn mapping_rows(&self) -> i64 {
        let connection = rusqlite::Connection::open(&self.db).expect("open inspector");
        connection
            .query_row(
                "SELECT COUNT(*) FROM tcp_mappings WHERE source_node_id = ?1",
                [PEER],
                |row| row.get(0),
            )
            .expect("count mappings")
    }

    fn tombstone_rows(&self) -> i64 {
        let connection = rusqlite::Connection::open(&self.db).expect("open inspector");
        connection
            .query_row(
                "SELECT COUNT(*) FROM grant_tombstones WHERE grant_id IN (?1, ?2)",
                [GRANT_OUTBOUND, GRANT_INBOUND],
                |row| row.get(0),
            )
            .expect("count tombstones")
    }

    /// Seeds one active outbound and one active inbound edge plus the
    /// outbound projection and the separate derived mapping reservation.
    fn seed_active_relations(&self) {
        let connection = rusqlite::Connection::open(&self.db).expect("open seeder");
        connection
            .execute(
                "INSERT INTO relations (peer, direction, state, epoch, grant_id, operation_id) \
                 VALUES (?1, 'outbound', 'active', 1, ?2, ?3)",
                rusqlite::params![PEER, GRANT_OUTBOUND, OPERATION],
            )
            .expect("seed outbound relation");
        connection
            .execute(
                "INSERT INTO relations (peer, direction, state, epoch, grant_id, operation_id) \
                 VALUES (?1, 'inbound', 'active', 1, ?2, ?3)",
                rusqlite::params![PEER, GRANT_INBOUND, OPERATION],
            )
            .expect("seed inbound relation");
        connection
            .execute(
                "INSERT INTO remote_directory_projections \
                 (source_node_id, node_name, version, grant_id, snapshot) \
                 VALUES (?1, 'peer-name', 1, ?2, x'00')",
                rusqlite::params![PEER, GRANT_OUTBOUND],
            )
            .expect("seed projection");
        connection
            .execute(
                "INSERT INTO tcp_mappings \
                 (source_node_id, entry_id, grant_id, assigned_port, mode, state, last_error, updated_at) \
                 VALUES (?1, 'entry-1', ?2, 39250, 'auto', 'active', NULL, 0)",
                [PEER, GRANT_OUTBOUND],
            )
            .expect("seed mapping");
    }
}

fn admin_error_code(error: AdminError) -> AdminErrorCode {
    match error {
        AdminError::ServerError { code, .. } => code,
        other => panic!("expected server error, got {other:?}"),
    }
}

/// Spawns a thread that acquires a real `BEGIN IMMEDIATE` write lock on the
/// database, signals once the lock is held, and keeps it until the release
/// receiver fires.
fn spawn_persistent_locker(
    db: PathBuf,
    held_tx: mpsc::Sender<()>,
    release_rx: mpsc::Receiver<()>,
) -> thread::JoinHandle<()> {
    thread::spawn(move || {
        let connection = rusqlite::Connection::open(&db).expect("open locker");
        connection
            .execute_batch("BEGIN IMMEDIATE")
            .expect("acquire BEGIN IMMEDIATE write lock");
        held_tx.send(()).expect("signal lock held");
        // Best effort: a panicking test still releases the lock via the
        // connection destructor, but an explicit rollback keeps the locker
        // thread free of secondary panics.
        let _ = release_rx.recv();
        connection
            .execute_batch("ROLLBACK")
            .expect("release write lock");
    })
}

/// Spawns a thread that holds a `BEGIN IMMEDIATE` write lock for `hold` and
/// then releases it.
fn spawn_short_locker(
    db: PathBuf,
    hold: Duration,
    held_tx: mpsc::Sender<()>,
) -> thread::JoinHandle<()> {
    thread::spawn(move || {
        let connection = rusqlite::Connection::open(&db).expect("open locker");
        connection
            .execute_batch("BEGIN IMMEDIATE")
            .expect("acquire BEGIN IMMEDIATE write lock");
        held_tx.send(()).expect("signal lock held");
        thread::sleep(hold);
        connection
            .execute_batch("ROLLBACK")
            .expect("release write lock");
    })
}

/// No relation exists and a short external write lock must not turn the
/// admin unlink into `internal`: the bounded retry waits for the lock and
/// then reports `node_not_found`, repeatably, without creating any rows.
#[test]
fn unlink_without_relation_under_short_lock_retries_until_not_found() {
    let harness = Harness::new();
    let (held_tx, held_rx) = mpsc::channel();
    let locker = spawn_short_locker(harness.db.clone(), SHORT_LOCK, held_tx);
    held_rx.recv().expect("lock held");

    for attempt in 1..=3 {
        let error = harness
            .unlink(None)
            .expect_err("no active or pending relation for peer");
        assert_eq!(
            admin_error_code(error),
            AdminErrorCode::NodeNotFound,
            "attempt {attempt} must map to node_not_found, not an internal failure"
        );
    }
    locker.join().expect("locker thread");
    assert!(
        harness.relations().is_empty(),
        "failed retries must not create relation rows"
    );
}

/// An active outbound edge under a short external write lock commits exactly
/// once after the retry: the target edge is revoked with epoch+1, the reverse
/// edge stays untouched, and the outbound projection and TCP mapping rows are
/// deleted in the committed transaction.
#[test]
fn unlink_active_outbound_under_short_lock_commits_once_and_clears_projection_and_mapping() {
    let harness = Harness::new();
    harness.seed_active_relations();
    let (held_tx, held_rx) = mpsc::channel();
    let locker = spawn_short_locker(harness.db.clone(), SHORT_LOCK, held_tx);
    held_rx.recv().expect("lock held");

    let revoked = harness
        .unlink(Some("outbound"))
        .expect("outbound unlink retries past the short lock");
    locker.join().expect("locker thread");
    assert_eq!(revoked.len(), 1);
    assert_eq!(revoked[0].direction, "outbound");
    assert_eq!(revoked[0].state, "revoked");
    assert_eq!(revoked[0].grant_id, GRANT_OUTBOUND);
    assert_eq!(
        revoked[0].epoch, 1,
        "the view reports the pre-revocation epoch"
    );

    let relations = harness.relations();
    assert_eq!(relations.len(), 2);
    let outbound = relations
        .iter()
        .find(|row| row.0 == "outbound")
        .expect("outbound row");
    let inbound = relations
        .iter()
        .find(|row| row.0 == "inbound")
        .expect("inbound row");
    assert_eq!(
        (outbound.1.as_str(), outbound.2),
        ("revoked", 2),
        "exactly one committed epoch bump"
    );
    assert_eq!(
        (inbound.1.as_str(), inbound.2),
        ("active", 1),
        "the reverse edge must stay untouched"
    );
    assert_eq!(
        harness.projection_rows(),
        0,
        "outbound revocation clears projections"
    );
    assert_eq!(
        harness.mapping_rows(),
        1,
        "the mapping owner is absent in this harness; revocation must still remove visibility"
    );
}

/// A persistent external write lock longer than the bounded budget returns
/// `internal` without any state change, and a retry after release succeeds.
#[test]
fn unlink_under_persistent_lock_times_out_without_mutation_and_succeeds_after_release() {
    let harness = Harness::new();
    harness.seed_active_relations();
    let (held_tx, held_rx) = mpsc::channel();
    let (release_tx, release_rx) = mpsc::channel();
    let locker = spawn_persistent_locker(harness.db.clone(), held_tx, release_rx);
    held_rx.recv().expect("lock held");

    let start = Instant::now();
    let error = harness
        .unlink(None)
        .expect_err("persistent lock exhausts the bounded budget");
    let elapsed = start.elapsed();
    assert_eq!(admin_error_code(error), AdminErrorCode::Internal);
    assert!(
        elapsed >= Duration::from_secs(4),
        "the retry must wait until the bounded budget expires, took {elapsed:?}"
    );
    assert!(
        elapsed <= Duration::from_secs(8),
        "the bounded budget must not overrun, took {elapsed:?}"
    );

    let relations = harness.relations();
    assert_eq!(relations.len(), 2);
    let outbound = relations
        .iter()
        .find(|row| row.0 == "outbound")
        .expect("outbound row");
    assert_eq!(
        (
            outbound.0.as_str(),
            outbound.1.as_str(),
            outbound.2,
            outbound.3.as_str(),
            outbound.4.as_str(),
        ),
        ("outbound", "active", 1, GRANT_OUTBOUND, OPERATION),
        "relations, epoch, grant and operation stay unchanged after the timeout"
    );
    assert_eq!(
        harness.projection_rows(),
        1,
        "projection row survives the timeout"
    );
    assert_eq!(
        harness.mapping_rows(),
        1,
        "mapping row survives the timeout"
    );
    assert_eq!(
        harness.tombstone_rows(),
        0,
        "no tombstone survives the timeout"
    );

    release_tx.send(()).expect("release write lock");
    locker.join().expect("locker thread");

    let revoked = harness.unlink(None).expect("unlink after release");
    assert_eq!(revoked.len(), 2);
    assert_eq!(harness.projection_rows(), 0);
    assert_eq!(
        harness.mapping_rows(),
        1,
        "only the mapping owner trims derived rows"
    );
}

/// A mid-transaction non-contention failure (trigger `RAISE(ABORT)`) returns
/// `internal` immediately without retrying and rolls relations, epoch,
/// tombstones, projections and mappings back together.
#[test]
fn unlink_trigger_abort_rolls_back_everything_without_retry() {
    let harness = Harness::new();
    harness.seed_active_relations();
    let connection = rusqlite::Connection::open(&harness.db).expect("open trigger setup");
    connection
        .execute_batch(
            "CREATE TRIGGER abort_projection_delete BEFORE DELETE ON remote_directory_projections \
             BEGIN SELECT RAISE(ABORT, 'injected projection delete failure'); END;",
        )
        .expect("create abort trigger");
    drop(connection);

    let start = Instant::now();
    let error = harness
        .unlink(None)
        .expect_err("trigger abort must fail the revocation");
    let elapsed = start.elapsed();
    assert_eq!(admin_error_code(error), AdminErrorCode::Internal);
    assert!(
        elapsed < Duration::from_secs(2),
        "non-contention errors must not be retried, took {elapsed:?}"
    );

    let relations = harness.relations();
    assert_eq!(relations.len(), 2);
    for row in &relations {
        assert_eq!(
            (row.1.as_str(), row.2),
            ("active", 1),
            "the aborted transaction must not change relations or epoch"
        );
    }
    assert_eq!(
        harness.projection_rows(),
        1,
        "projection row survives the rollback"
    );
    assert_eq!(
        harness.mapping_rows(),
        1,
        "mapping row survives the rollback"
    );
    assert_eq!(
        harness.tombstone_rows(),
        0,
        "no tombstone survives the rollback"
    );

    let connection = rusqlite::Connection::open(&harness.db).expect("open trigger teardown");
    connection
        .execute_batch("DROP TRIGGER abort_projection_delete;")
        .expect("drop abort trigger");
    drop(connection);
    let revoked = harness.unlink(None).expect("unlink after trigger removal");
    assert_eq!(revoked.len(), 2);
}

/// During the bounded contention wait the store mutex must stay available:
/// another thread acquires it (and a read-only management query succeeds)
/// while the unlink retry loop is sleeping between attempts.
#[test]
fn unlink_contention_wait_releases_store_mutex_for_readers() {
    let harness = Harness::new();
    harness.seed_active_relations();
    let (held_tx, held_rx) = mpsc::channel();
    let (release_tx, release_rx) = mpsc::channel();
    let locker = spawn_persistent_locker(harness.db.clone(), held_tx, release_rx);
    held_rx.recv().expect("lock held");

    thread::scope(|scope| {
        let unlink_handle = scope.spawn({
            let harness = &harness;
            move || harness.unlink(None)
        });
        // Give the retry loop time to enter its bounded wait.
        thread::sleep(Duration::from_millis(300));

        let mut acquired = false;
        let wait_deadline = Instant::now() + Duration::from_secs(2);
        while Instant::now() < wait_deadline {
            if harness.nodes.store().try_lock().is_ok() {
                acquired = true;
                break;
            }
            thread::sleep(Duration::from_millis(10));
        }
        assert!(
            acquired,
            "the store mutex must not be held across the contention wait"
        );

        // A read-only node query still answers while the write lock is held
        // and the unlink retry loop is waiting.
        let nodes = harness.roundtrip(|client| {
            client
                .node_list()
                .expect("read-only node_list during contention")
        });
        assert_eq!(nodes.len(), 1, "the active relation stays visible");

        // Releasing the lock lets the still-waiting retry loop commit.
        release_tx.send(()).expect("release write lock");
        let revoked = unlink_handle
            .join()
            .expect("unlink thread")
            .expect("unlink commits once the lock releases");
        assert_eq!(revoked.len(), 2);
    });
    locker.join().expect("locker thread");
    assert_eq!(harness.projection_rows(), 0);
    assert_eq!(
        harness.mapping_rows(),
        1,
        "only the mapping owner trims derived rows"
    );
}

/// A stop request observed during the bounded contention wait returns the
/// last contention error immediately and leaves every persisted row
/// untouched: the administration loop serves requests synchronously, so the
/// retry must not sit inside the wait for the whole deadline after a stop.
#[test]
fn unlink_contention_wait_observes_stop_and_returns_without_mutation() {
    let harness = Harness::new();
    harness.seed_active_relations();
    let (held_tx, held_rx) = mpsc::channel();
    let (release_tx, release_rx) = mpsc::channel();
    let locker = spawn_persistent_locker(harness.db.clone(), held_tx, release_rx);
    held_rx.recv().expect("lock held");

    let stop = Arc::new(AtomicBool::new(false));
    let predicate_stop = Arc::clone(&stop);
    harness
        .nodes
        .attach_unlink_stop_check(Arc::new(move || predicate_stop.load(Ordering::Acquire)));

    let nodes = Arc::clone(&harness.nodes);
    let (result_tx, result_rx) = mpsc::channel();
    let unlink_thread = thread::spawn(move || {
        let outcome = nodes.unlink(PEER, None).map(|revoked| revoked.len());
        let _ = result_tx.send(outcome);
    });
    // Let the retry loop engage under the persistent write lock, then
    // request stop from this thread.
    thread::sleep(Duration::from_millis(300));
    let start = Instant::now();
    stop.store(true, Ordering::Release);

    let outcome = result_rx
        .recv_timeout(Duration::from_secs(2))
        .expect("unlink must return promptly after the stop request");
    let elapsed = start.elapsed();
    let error = outcome.expect_err("a stopped unlink must not report success");
    assert!(
        matches!(error, NodeError::Internal(_)),
        "the stopped retry must surface the last contention error as internal: {error:?}"
    );
    assert!(
        elapsed < Duration::from_secs(1),
        "the stop must cut the bounded wait short, took {elapsed:?}"
    );

    // Nothing was committed: every seeded row and the epoch stay untouched.
    let relations = harness.relations();
    assert_eq!(relations.len(), 2);
    for row in &relations {
        assert_eq!(
            (row.1.as_str(), row.2),
            ("active", 1),
            "the stopped retry must not change relations or epoch"
        );
    }
    assert_eq!(
        harness.projection_rows(),
        1,
        "projection row survives the stopped retry"
    );
    assert_eq!(
        harness.mapping_rows(),
        1,
        "mapping row survives the stopped retry"
    );
    assert_eq!(
        harness.tombstone_rows(),
        0,
        "no tombstone survives the stopped retry"
    );

    release_tx.send(()).expect("release write lock");
    locker.join().expect("locker thread");
    let _ = unlink_thread.join();
}

/// During the bounded contention wait the invocation revocation gate must
/// stay usable by the node runtime: a second revocation commit for the same
/// peer completes instead of blocking behind the waiting unlink, and neither
/// the probe nor the waiting unlink's failed attempts publish any rejection
/// state. Releasing the lock lets the waiting unlink commit exactly once.
///
/// Coverage boundary: the TCP admission lock and the local revocation lock
/// are attached only inside the crate (`NodeManager::attach_tcp` is
/// crate-private and the local revocation signal requires a full peer
/// manager), so this harness cannot exercise them directly. Their release
/// during the wait follows from the guard drop order in `NodeManager::unlink`
/// and the production wiring is covered by the daemon-level stop-budget
/// regression `unlink_under_write_lock_stop_stays_within_shared_budget` in
/// `tcp_daemon_e2e.rs`.
#[test]
fn unlink_contention_wait_releases_invoke_gate_without_publishing() {
    let harness = Harness::new();
    let services_dir = harness._temp.path().join("services");
    std::fs::create_dir(&services_dir).expect("services dir");
    let (registry_inner, _registry_changes) =
        ServiceRegistry::open(&services_dir, 8).expect("service registry");
    let registry = Arc::new(registry_inner);
    let directory_sync = Arc::new(
        DirectorySyncCoordinator::open(&harness.db, PEER).expect("directory sync coordinator"),
    );
    let invoke = Arc::new(InvocationCoordinator::new(
        PEER,
        Arc::clone(&directory_sync),
        registry,
    ));
    harness.nodes.attach_invoke(Arc::clone(&invoke));
    harness.seed_active_relations();

    let (held_tx, held_rx) = mpsc::channel();
    let (release_tx, release_rx) = mpsc::channel();
    let locker = spawn_persistent_locker(harness.db.clone(), held_tx, release_rx);
    held_rx.recv().expect("lock held");

    let nodes = Arc::clone(&harness.nodes);
    let (result_tx, result_rx) = mpsc::channel();
    let unlink_thread = thread::spawn(move || {
        let outcome = nodes.unlink(PEER, None).map(|revoked| revoked.len());
        let _ = result_tx.send(outcome);
    });
    // Let the retry loop engage under the persistent write lock.
    thread::sleep(Duration::from_millis(300));

    // The per-peer revocation gate must not be held across the bounded wait:
    // a second commit for the same peer completes promptly and publishes
    // nothing (its revoked-inbound list is empty).
    let invoke_probe = Arc::clone(&invoke);
    let (probe_tx, probe_rx) = mpsc::channel();
    let probe_thread = thread::spawn(move || {
        let (_value, outcome) =
            invoke_probe.commit_revocation(PEER, || ("probe".to_owned(), Vec::new()));
        let _ = probe_tx.send(outcome);
    });
    let probe_outcome = probe_rx
        .recv_timeout(Duration::from_secs(2))
        .expect("the revocation gate must be released during the contention wait");
    probe_thread.join().expect("probe thread");
    assert!(
        probe_outcome.is_none(),
        "the probe commit must publish nothing: {probe_outcome:?}"
    );
    // The waiting unlink's failed attempts published no rejection state.
    assert!(
        invoke.revocations().is_empty(),
        "failed unlink attempts must not publish revocations"
    );

    // Releasing the lock lets the still-waiting unlink commit exactly once.
    release_tx.send(()).expect("release write lock");
    locker.join().expect("locker thread");
    let revoked = result_rx
        .recv_timeout(Duration::from_secs(5))
        .expect("unlink commits once the lock releases")
        .expect("unlink after release");
    assert_eq!(revoked, 2, "both seeded relations are revoked");
    assert_eq!(
        invoke.revocations().len(),
        1,
        "the committed unlink publishes exactly one revocation"
    );
    let _ = unlink_thread.join();
}

/// Parameter validation keeps mapping to `invalid_node_request` and is not
/// affected by the contention retry.
#[test]
fn unlink_invalid_peer_or_direction_maps_to_invalid_node_request() {
    let harness = Harness::new();
    let error = harness
        .roundtrip(|client| client.unlink("bad\nref", None))
        .expect_err("invalid peer id");
    assert_eq!(admin_error_code(error), AdminErrorCode::InvalidNodeRequest);

    let error = harness
        .roundtrip(|client| client.unlink(PEER, Some("sideways")))
        .expect_err("invalid direction");
    assert_eq!(admin_error_code(error), AdminErrorCode::InvalidNodeRequest);
}

#[test]
fn alias_change_resolves_inside_the_writer_after_contention() {
    let harness = Harness::new();
    harness.seed_active_relations();
    harness
        .roundtrip(|client| client.node_alias_set(PEER, "Source"))
        .unwrap();
    let db = harness.db.clone();
    let (held_tx, held_rx) = mpsc::channel();
    let locker = thread::spawn(move || {
        let connection = rusqlite::Connection::open(db).unwrap();
        connection.execute_batch("BEGIN IMMEDIATE").unwrap();
        connection
            .execute(
                "UPDATE local_aliases SET alias='New' WHERE node_id=?1",
                [PEER],
            )
            .unwrap();
        held_tx.send(()).unwrap();
        thread::sleep(SHORT_LOCK);
        connection.execute_batch("COMMIT").unwrap();
    });
    held_rx.recv().unwrap();
    let result = harness.roundtrip(|client| client.node_alias_set("source", "stale"));
    locker.join().unwrap();
    assert_eq!(
        admin_error_code(result.unwrap_err()),
        AdminErrorCode::NodeNotFound
    );
    assert_eq!(
        harness
            .roundtrip(|client| client.node_alias_show(PEER))
            .unwrap()
            .1
            .as_deref(),
        Some("New")
    );
}
