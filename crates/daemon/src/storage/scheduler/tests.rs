//! Admission, busy rollback, and shutdown across real SQLite connections.

mod directory;
mod drain;
mod workload;

use super::*;
use crate::storage::verify_write_preconditions;
use nexcab_gateway::{StopCause, StopCoordinator};
use std::sync::mpsc;
use std::thread;

fn bound() -> Instant {
    Instant::now() + Duration::from_secs(3)
}

fn wait_for(queue: &Scheduler, count: usize) {
    let deadline = bound();
    while queue.waiting() != count {
        assert!(Instant::now() < deadline, "queue did not reach {count}");
        thread::yield_now();
    }
}

#[test]
fn fifo_rejects_reentry_and_overload_without_losing_a_turn() {
    let queue = Arc::new(Scheduler::default());
    let other = Scheduler::default();
    let mapping = Database::new(Connection::open_in_memory().unwrap(), &queue, Role::Mapping);
    let first = mapping.read().unwrap();
    assert_eq!(queue.enter(bound(), None).err(), Some(Refusal::Reentrant));
    drop(other.enter(bound(), None).unwrap());
    let (tx, rx) = mpsc::channel();
    thread::scope(|threads| {
        let shared = &queue;
        for i in 1..=4 {
            let tx = tx.clone();
            threads.spawn(move || {
                let _turn = shared.enter(bound(), None).unwrap();
                tx.send(i).unwrap();
            });
            wait_for(shared, i);
        }
        let rejected = threads.spawn(|| queue.enter(bound(), None).err());
        assert_eq!(rejected.join().unwrap(), Some(Refusal::Full));
        drop(first);
    });
    drop(tx);
    assert_eq!(rx.into_iter().collect::<Vec<_>>(), [1, 2, 3, 4]);
    assert_eq!(queue.waiting(), 0);
}

#[test]
fn expired_waiters_leave_the_queue_and_first_opportunity_never_extends_wait() {
    let queue = Scheduler::default();
    let holder = queue.enter(bound(), None).unwrap();
    thread::scope(|threads| {
        for (limit, budget, reason) in [
            (
                bound(),
                Some(Budget {
                    deadline: Instant::now(),
                    first: true,
                }),
                Refusal::Expired,
            ),
            (Instant::now(), None, Refusal::Timeout),
            (
                bound(),
                Some(Budget {
                    deadline: Instant::now() + Duration::from_millis(10),
                    first: false,
                }),
                Refusal::Expired,
            ),
        ] {
            let shared = &queue;
            let error = threads
                .spawn(move || shared.enter(limit, budget).err())
                .join()
                .unwrap();
            assert_eq!(error, Some(reason));
            assert_eq!(queue.waiting(), 0);
        }
        let next = threads.spawn(|| drop(queue.enter(bound(), None).unwrap()));
        wait_for(&queue, 1);
        drop(holder);
        next.join().unwrap();
    });
}

#[test]
fn waiting_for_sql_observes_signal_even_if_the_owner_and_admin_are_blocked() {
    let queue = Scheduler::default();
    let process = Arc::new(StopCoordinator::new());
    queue.observe_stop(Arc::clone(&process));
    let holder = queue.enter(bound(), None).unwrap();
    thread::scope(|threads| {
        let waiter = threads.spawn(|| queue.enter(bound(), None).err());
        wait_for(&queue, 1);
        let origin = process.request_stop(StopCause::Signal);
        assert_eq!(waiter.join().unwrap(), Some(Refusal::Closed));
        assert!(origin.elapsed() < Duration::from_millis(150));
        assert_eq!(holder.check(), Err(Refusal::Closed));
    });
    drop(holder);
    assert_eq!(queue.enter(bound(), None).err(), Some(Refusal::Closed));
}

#[test]
fn preflight_is_not_permission_to_start_a_late_write() {
    let conn = Connection::open_in_memory().unwrap();
    conn.execute_batch("PRAGMA foreign_keys = ON").unwrap();
    let mut db = Database::isolated(conn, Role::Directory);
    let deadline = Instant::now() + Duration::from_millis(50);
    until(deadline, || {
        let conn = db.write().unwrap();
        verify_write_preconditions(&conn).unwrap();
        thread::sleep(deadline.saturating_duration_since(Instant::now()));
        assert_eq!(refusal(&conn.check().unwrap_err()), Some(Refusal::Expired));
        assert!(conn.is_autocommit());
    });
    first_attempt(deadline, || db.write().unwrap().check().unwrap());
    until(deadline, || {
        first_attempt(bound(), || {
            assert_eq!(refusal(&db.read().err().unwrap()), Some(Refusal::Expired));
        })
    });
    let queue = Arc::clone(db.scheduler());
    let conn = db.write().unwrap();
    verify_write_preconditions(&conn).unwrap();
    queue.close();
    assert_eq!(refusal(&conn.check().unwrap_err()), Some(Refusal::Closed));
}

#[tokio::test]
async fn async_budget_survives_a_gate_but_is_not_inherited_by_other_polls() {
    let expiry = tokio::time::Instant::now();
    let db = Database::isolated(Connection::open_in_memory().unwrap(), Role::Sync);
    let lookup = || db.read().map(|_| ());
    tokio::join!(
        until_async(expiry, || {
            assert_eq!(refusal(&lookup().unwrap_err()), Some(Refusal::Expired));
            async {
                tokio::task::yield_now().await;
                assert_eq!(refusal(&lookup().unwrap_err()), Some(Refusal::Expired));
            }
        }),
        async { lookup().unwrap() }
    );
    lookup().unwrap();
}

#[test]
fn external_reader_blocks_commit_but_rollback_allows_the_next_writer() {
    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join("db.sqlite");
    let connection = Connection::open(&path).unwrap();
    connection
        .execute_batch("CREATE TABLE t(id INTEGER PRIMARY KEY)")
        .unwrap();
    connection.busy_timeout(Duration::ZERO).unwrap();
    let reader = Connection::open(&path).unwrap();
    reader.execute_batch("BEGIN; SELECT * FROM t").unwrap();
    let mut db = Database::isolated(connection, Role::Enrollment);
    {
        let mut access = db.write().unwrap();
        let tx = access.transaction().unwrap();
        tx.execute("INSERT INTO t VALUES (1)", []).unwrap();
        let failure = tx.commit().unwrap_err();
        assert_eq!(
            failure.sqlite_error_code(),
            Some(rusqlite::ErrorCode::DatabaseBusy)
        );
    }
    reader.execute_batch("ROLLBACK").unwrap();
    let queue = Arc::clone(db.scheduler());
    let mut access = db.write().unwrap();
    let tx = access.transaction().unwrap();
    tx.execute("INSERT INTO t VALUES (1)", []).unwrap();
    // Once started, the real commit result still belongs to this writer.
    queue.close();
    tx.commit().unwrap();
    assert_eq!(
        reader
            .query_row("SELECT count(*) FROM t", [], |row| row.get::<_, i64>(0))
            .unwrap(),
        1
    );
}

#[test]
fn abandoned_transaction_or_panicking_owner_seals_the_entire_instance() {
    for abandon in [true, false] {
        let queue = Arc::new(Scheduler::default());
        let mut first = Database::new(Connection::open_in_memory().unwrap(), &queue, Role::Sync);
        let other = Database::new(Connection::open_in_memory().unwrap(), &queue, Role::Health);
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let conn = first.write().unwrap();
            if abandon {
                conn.execute_batch("BEGIN").unwrap();
            } else {
                panic!("simulated SQL owner panic");
            }
        }));
        assert_eq!(result.is_ok(), abandon);
        assert_eq!(refusal(&other.read().err().unwrap()), Some(Refusal::Dirty));
        assert_eq!(refusal(&first.read().err().unwrap()), Some(Refusal::Dirty));
        first.close().unwrap();
        other.close().unwrap();
    }
}

pub(super) fn start_runtime() -> (tempfile::TempDir, crate::runtime::DaemonRuntime) {
    let temp = tempfile::tempdir().unwrap();
    let home = temp.path().join("home");
    nexcab_platform::ensure_directory(&home, nexcab_platform::DirectoryPolicy::OwnerOnly).unwrap();
    let config = home.join("config.toml");
    std::fs::write(
        &config,
        "[daemon]\nport = 0\nmode = \"passive\"\nlisten = [\"127.0.0.1\"]\ngateway = \"127.0.0.1:0\"\n",
    )
    .unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(config, std::fs::Permissions::from_mode(0o600)).unwrap();
    }
    let runtime = crate::runtime::DaemonRuntime::initialize(Some(&home)).unwrap();
    (temp, runtime)
}

#[test]
fn runtime_coordinates_all_five_roles_and_ends_a_queued_management_call_at_stop() {
    use crate::directory_store::StoreError;
    use crate::directory_sync::DirectorySyncError;
    use crate::health::HealthError;
    use crate::node::NodeError;
    use nexcab_protocol::message::{HealthReport, ServiceHealth, ServiceStatus};

    let (_temp, mut runtime) = start_runtime();
    let process = Arc::new(StopCoordinator::new());
    let scheduler = Arc::clone(&runtime.scheduler);
    scheduler.observe_stop(Arc::clone(&process));
    let peer = "b".repeat(64);
    let grant = "1".repeat(64);
    let report = HealthReport {
        node_id: peer.clone(),
        directory_version: 1,
        services: vec![ServiceHealth {
            entry_id: "api".into(),
            status: ServiceStatus::Healthy,
        }],
        report_seq: Some(1),
        grant_id: Some(grant.clone()),
    };
    let health = || {
        runtime
            .health()
            .apply_report(&peer, 1, Some(&grant), &report, 0)
    };
    // Same-thread calls still reject nesting. Independent callers can
    // read committed data without waiting for the active writer.
    let turn = scheduler.enter(bound(), None).unwrap();
    assert!(
        matches!(runtime.store().unwrap().load_all(), Err(StoreError::Storage(e)) if refusal(&e)==Some(Refusal::Reentrant))
    );
    assert!(matches!(
        runtime.nodes().node_list(),
        Err(NodeError::Internal(_))
    ));
    assert!(matches!(
        runtime.nodes().node_show(&peer),
        Err(NodeError::Internal(_))
    ));
    assert!(
        matches!(runtime.directory_sync().watermark(&peer),Err(DirectorySyncError::Storage(e)) if refusal(&e)==Some(Refusal::Reentrant))
    );
    assert!(
        matches!(health(),Err(HealthError::Storage(e)) if refusal(&e)==Some(Refusal::Reentrant))
    );
    let handle = runtime.tcp_mappings();
    let query = thread::spawn(move || handle.list_blocking());
    assert!(query.join().unwrap().unwrap().is_empty());
    drop(turn);
    assert!(runtime.store().unwrap().load_all().unwrap().is_empty());
    assert!(runtime.nodes().node_list().unwrap().is_empty());
    assert!(matches!(
        runtime.nodes().node_show(&peer),
        Err(NodeError::NotFound(_))
    ));
    assert!(runtime.directory_sync().watermark(&peer).unwrap().is_none());
    assert!(matches!(health(), Err(HealthError::Unauthorized { .. })));
    runtime.health().fail_reads_busy(true);
    assert!(
        matches!(health(), Err(HealthError::Storage(StorageError::Sqlite(ref error))) if retry::busy(error))
    );
    assert!(runtime.nodes().node_list().unwrap().is_empty());
    runtime.health().fail_reads_busy(false);
    assert!(matches!(health(), Err(HealthError::Unauthorized { .. })));

    thread::scope(|threads| {
        let (tx, rx) = mpsc::channel();
        let release = Arc::new(std::sync::Barrier::new(queue::READERS + 1));
        for _ in 0..queue::READERS {
            let release = Arc::clone(&release);
            let tx = tx.clone();
            let db = Database::attached(&scheduler, Role::Health);
            threads.spawn(move || {
                let _snapshot = db.read().unwrap();
                tx.send(()).unwrap();
                release.wait();
            });
        }
        for _ in 0..queue::READERS {
            rx.recv_timeout(Duration::from_secs(2)).unwrap();
        }
        let handle = runtime.tcp_mappings();
        let query = thread::spawn(move || handle.list_blocking());
        wait_for(&scheduler, 1);
        let origin = process.request_stop(StopCause::Signal);
        let result = query.join().unwrap();
        release.wait();
        assert!(result.is_err());
        assert!(origin.elapsed() < Duration::from_millis(150));
    });
    runtime.shutdown().unwrap();
    assert!(runtime.is_shutdown());
}

#[test]
fn node_diagnostics_pass_a_mapping_writer_waiting_on_an_external_reservation() {
    let (_temp, mut runtime) = start_runtime();
    let peer = "b".repeat(64);
    let outside = Connection::open(runtime.home().database_path()).unwrap();
    outside
        .execute(
            "INSERT INTO relations (peer,direction,state,epoch,grant_id,operation_id)
        VALUES (?1,'inbound','active',1,'grant','op')",
            [&peer],
        )
        .unwrap();
    outside
        .execute(
            "INSERT INTO tcp_mappings VALUES (?1,'item','grant',NULL,'auto','unallocated',NULL,0)",
            [&peer],
        )
        .unwrap();
    outside.execute_batch("BEGIN IMMEDIATE").unwrap();
    let tcp = runtime.tcp();
    {
        let _admission = tcp.lock_admission();
        tcp.invalidate_remote_entries_locked(&peer, "grant", &["item".to_owned()]);
    }
    let holder = runtime.scheduler.enter(bound(), None).unwrap();
    runtime.directory_sync().notify_projection_change();
    wait_for(&runtime.scheduler, 1);
    drop(holder);

    // A listing on the same mapping thread cannot complete until the
    // invalidation commits. Keep RESERVED held past the ordinary queue cap.
    let (tx, rx) = mpsc::channel();
    let handle = runtime.tcp_mappings();
    let query = thread::spawn(move || tx.send(handle.list_blocking()).unwrap());
    assert!(matches!(
        rx.recv_timeout(Duration::from_millis(100)),
        Err(mpsc::RecvTimeoutError::Timeout)
    ));
    let nodes = runtime.nodes();
    assert_eq!(nodes.node_list().unwrap().len(), 1);
    assert_eq!(nodes.node_show(&peer).unwrap().node_id, peer);
    outside.execute_batch("ROLLBACK").unwrap();
    assert!(
        rx.recv_timeout(Duration::from_secs(2))
            .unwrap()
            .unwrap()
            .is_empty()
    );
    query.join().unwrap();

    // WAL makes BEGIN EXCLUSIVE equivalent to IMMEDIATE for readers.
    outside.execute_batch("BEGIN EXCLUSIVE").unwrap();
    assert_eq!(nodes.node_list().unwrap().len(), 1);
    assert_eq!(nodes.node_show(&peer).unwrap().node_id, peer);
    outside.execute_batch("ROLLBACK").unwrap();
    assert_eq!(nodes.node_list().unwrap().len(), 1);
    assert_eq!(nodes.node_show(&peer).unwrap().node_id, peer);
    // A separate writer holds SQLite's WAL handles even after ROLLBACK.
    outside.close().unwrap();
    runtime.shutdown().unwrap();
}

#[test]
fn directory_reads_keep_the_last_commit_while_a_publication_owns_the_writer() {
    let (_temp, mut runtime) = start_runtime();
    runtime.publish_directory_at_startup().unwrap();
    let directory = runtime.directory_sync();
    let before = directory.local_publication().unwrap().unwrap();
    let peer = "b".repeat(64);
    let queue = &runtime.scheduler;
    let snapshot = runtime.services().current_snapshot();
    let slot = &queue.pool.as_ref().unwrap().writer;
    let (entered, held) = mpsc::channel();
    let (release, resume) = mpsc::channel();
    let mut entered = Some(entered);
    slot.lock()
        .unwrap()
        .as_mut()
        .unwrap()
        .progress_handler(
            1,
            Some(move || {
                if let Some(entered) = entered.take() {
                    let _ = entered.send(());
                    return resume.recv_timeout(Duration::from_secs(3)).is_err();
                }
                false
            }),
        )
        .unwrap();
    thread::scope(|threads| {
        let writer = threads.spawn(|| directory.publish_shared("new-name", &snapshot));
        held.recv_timeout(Duration::from_secs(2)).unwrap();
        let observed = directory.local_publication().unwrap().unwrap();
        assert_eq!(observed, before);
        assert_eq!(directory.active_outbound_grant(&peer).unwrap(), None);
        assert_eq!(directory.active_inbound_relation(&peer).unwrap(), None);
        assert!(directory.projection(&peer).unwrap().is_none());
        assert!(directory.watermark(&peer).unwrap().is_none());
        assert!(directory.sync_status(&peer).unwrap().generation.is_none());
        assert!(directory.publication_available());
        release.send(()).unwrap();
        let (_, after) = writer.join().unwrap().unwrap();
        assert_eq!(after.version, before.version + 1);
    });
    slot.lock()
        .unwrap()
        .as_mut()
        .unwrap()
        .progress_handler(0, None::<fn() -> bool>)
        .unwrap();
    assert_eq!(
        directory.local_publication().unwrap().unwrap().version,
        before.version + 1
    );
    runtime.shutdown().unwrap();
}

#[test]
fn live_runtime_does_not_admit_a_second_component_writer() {
    let (_temp, mut runtime) = start_runtime();
    let path = runtime.home().database_path();
    assert!(crate::storage::open_database(&path).is_err());
    assert!(crate::enrollment::EnrollmentStore::open(&path).is_err());
    assert!(runtime.nodes().node_list().unwrap().is_empty());
    runtime.shutdown().unwrap();
    crate::storage::open_database(&path)
        .unwrap()
        .0
        .close()
        .unwrap();
}

#[cfg(unix)]
#[test]
fn live_admission_rechecks_private_mode_on_all_database_files() {
    use std::os::unix::fs::PermissionsExt;
    let (_temp, mut runtime) = start_runtime();
    let path = runtime.home().database_path();
    let mut db = Database::attached(&runtime.scheduler, Role::Enrollment);
    for suffix in ["", "-wal", "-shm"] {
        let mut name = path.as_os_str().to_owned();
        name.push(suffix);
        let original = std::fs::metadata(&name).unwrap().permissions();
        std::fs::set_permissions(&name, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert!(db.read().is_err());
        assert!(db.write().is_err());
        std::fs::set_permissions(&name, original).unwrap();
        drop(db.read().unwrap());
    }
    runtime.shutdown().unwrap();
}

#[test]
fn only_a_timely_startup_handoff_removes_the_original_deadline() {
    let abandoned = Arc::new(Scheduler::default());
    drop(abandoned.startup(bound()));
    assert_eq!(abandoned.check(), Err(Refusal::Closed));

    let late = Arc::new(Scheduler::default());
    let cached_ready = late.startup(Instant::now());
    assert_eq!(cached_ready.accept(), Err(Refusal::Expired));
    assert_eq!(late.check(), Err(Refusal::Closed));

    let cancelled = Arc::new(Scheduler::default());
    let process = Arc::new(StopCoordinator::new());
    cancelled.observe_stop(Arc::clone(&process));
    let pending = cancelled.startup(bound());
    process.request_stop(StopCause::Signal);
    assert_eq!(pending.accept(), Err(Refusal::Closed));
    assert_eq!(process.first_cause(), Some(StopCause::Signal));

    let running = Arc::new(Scheduler::default());
    let deadline = Instant::now() + Duration::from_millis(50);
    running.startup(deadline).accept().unwrap();
    thread::sleep(deadline.saturating_duration_since(Instant::now()));
    let db = Database::new(
        Connection::open_in_memory().unwrap(),
        &running,
        Role::Mapping,
    );
    db.read().unwrap().execute_batch("SELECT 1").unwrap();
}

#[test]
fn in_flight_mapping_keeps_the_instance_lock_until_its_commit_settles() {
    use crate::runtime::{DaemonRuntime, RuntimeError};
    use nexcab_platform::paths::LockError;

    let (_temp, mut runtime) = start_runtime();
    let root = runtime.home().root().to_owned();
    let path = runtime.home().database_path();
    let mut db = Database::attached(&runtime.scheduler, Role::Mapping);
    let (started, ready) = mpsc::channel();
    let (allow, finish) = mpsc::channel();
    let worker = thread::spawn(move || {
        let mut conn = db.write().unwrap();
        verify_write_preconditions(&conn).unwrap();
        conn.check().unwrap();
        let tx = conn
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
            .unwrap();
        tx.execute(
            "INSERT INTO tcp_mappings VALUES (?1,'item','grant',NULL,'auto','unallocated',NULL,0)",
            ["b".repeat(64)],
        )
        .unwrap();
        started.send(()).unwrap();
        finish.recv_timeout(Duration::from_secs(5)).unwrap();
        tx.commit().unwrap();
    });
    ready.recv_timeout(Duration::from_secs(5)).unwrap();
    // The close worker waits for the in-flight transaction even if its
    // original owner has gone away. A retired role cannot retain the lock.
    let closed = runtime.directory_sync();
    runtime.stop_components_before(bound());
    let closables = runtime.take_closables();
    runtime.shutdown().unwrap();
    drop(runtime);
    let closing = thread::spawn(move || closables.close_storage_and_log());
    let blocked = DaemonRuntime::initialize(Some(&root));
    allow.send(()).unwrap();
    worker.join().unwrap();
    closing.join().unwrap().unwrap();
    assert!(matches!(
        blocked,
        Err(RuntimeError::Lock(LockError::Busy(_)))
    ));
    let count: i64 = Connection::open(&path)
        .unwrap()
        .query_row("SELECT count(*) FROM tcp_mappings", [], |row| row.get(0))
        .unwrap();
    assert_eq!(count, 1);
    let mut restarted = DaemonRuntime::initialize(Some(&root)).unwrap();
    assert!(closed.local_publication().is_err());
    restarted.shutdown().unwrap();
}

#[test]
fn sqlite_wait_invite_uses_its_deadline_and_releases_the_store_while_queued() {
    use std::sync::atomic::{AtomicBool, Ordering};

    let (_temp, mut runtime) = start_runtime();
    let queue = Arc::clone(&runtime.scheduler);
    let nodes = runtime.nodes();
    let holder = queue.enter(bound(), None).unwrap();
    let store = nodes.store();
    let saw_free = Arc::new(AtomicBool::new(false));
    nodes.attach_unlink_stop_check(Arc::new({
        let saw_free = Arc::clone(&saw_free);
        move || {
            saw_free.store(store.try_lock().is_ok(), Ordering::SeqCst);
            false
        }
    }));
    thread::scope(|threads| {
        let result = threads.spawn(|| nodes.invite("outbound", 120));
        wait_for(&queue, 1);
        // Exceed the old per-access cap with most of the request window left.
        thread::sleep(Duration::from_millis(110));
        let still_waiting = !result.is_finished();
        drop(holder);
        let success = result.join().unwrap().is_ok();
        assert!(
            still_waiting && success,
            "the request lost its business deadline"
        );
        assert!(saw_free.load(Ordering::SeqCst));
    });
    assert_eq!(queue.waiting(), 0);
    runtime.shutdown().unwrap();
}

#[tokio::test(flavor = "current_thread")]
async fn sqlite_wait_async_queue_yields_and_reclaims_cancelled_waiters() {
    use crate::directory_sync::{DirectorySyncError, retry_sqlite_until};
    use std::task::{Context, Poll, Waker};

    let scheduler = Arc::new(Scheduler::default());
    let db = Database::new(
        Connection::open_in_memory().unwrap(),
        &scheduler,
        Role::Sync,
    );
    let (held, ready) = mpsc::channel();
    let (release, done) = mpsc::channel();
    let owner = thread::spawn({
        let scheduler = Arc::clone(&scheduler);
        move || {
            let _turn = scheduler.enter(bound(), None).unwrap();
            held.send(()).unwrap();
            done.recv_timeout(Duration::from_secs(5)).unwrap();
        }
    });
    ready.recv().unwrap();
    let read = || {
        retry_sqlite_until(bound().into(), || {
            let access = db.read()?;
            access
                .query_row("SELECT 1", [], |row| row.get::<_, i64>(0))
                .map_err(DirectorySyncError::from)
        })
    };
    let mut pending = Box::pin(read());
    let first = pending
        .as_mut()
        .poll(&mut Context::from_waker(Waker::noop()));
    let waiting = scheduler.waiting();
    drop(pending);
    assert_eq!(scheduler.waiting(), 0);
    let mut retry = Box::pin(read());
    let second = retry.as_mut().poll(&mut Context::from_waker(Waker::noop()));
    release.send(()).unwrap();
    owner.join().unwrap();
    assert!(
        matches!(first, Poll::Pending) && waiting == 1,
        "expected a cancellable queue wait, got {first:?}"
    );
    assert!(matches!(second, Poll::Pending));
    assert_eq!(retry.await.unwrap(), 1);
    assert_eq!(scheduler.waiting(), 0);
}

#[tokio::test(flavor = "current_thread")]
async fn sqlite_wait_binding_only_limits_queue_time_before_first_busy() {
    use crate::enrollment::EnrollmentError;
    use retry::{Failure, Limit};
    let mut db = Database::isolated(Connection::open_in_memory().unwrap(), Role::Enrollment);
    let mut first = || {
        // Time preparing the first call is not time spent waiting for a turn.
        thread::sleep(Duration::from_millis(85));
        let mut access = db.write()?;
        access.check()?;
        access.begin_immediate()?.commit()?;
        Ok::<_, EnrollmentError>(())
    };
    retry::asynchronous(Limit::Binding, || false, |_| std::future::ready(first()))
        .await
        .unwrap();
    let end = tokio::time::Instant::now() + Duration::from_millis(30);
    let err = until_async(end, || {
        retry::asynchronous(Limit::Binding, || false, |_| std::future::ready(first()))
    })
    .await
    .unwrap_err();
    assert_eq!(err.refusal(), Some(Refusal::Expired));
}

#[tokio::test(flavor = "current_thread")]
async fn sqlite_wait_parked_requests_share_capacity_and_wake_on_close() {
    use crate::directory_sync::{DirectorySyncError, retry_sqlite_until};
    use retry::Failure;
    use std::task::{Context, Waker};

    let scheduler = Arc::new(Scheduler::default());
    let db = Database::new(
        Connection::open_in_memory().unwrap(),
        &scheduler,
        Role::Sync,
    );
    let (held, ready) = mpsc::channel();
    let (release, done) = mpsc::channel();
    let owner = thread::spawn({
        let scheduler = Arc::clone(&scheduler);
        move || {
            let mapping = Database::new(
                Connection::open_in_memory().unwrap(),
                &scheduler,
                Role::Mapping,
            );
            let _turn = mapping.read().unwrap();
            held.send(()).unwrap();
            done.recv_timeout(Duration::from_secs(5)).unwrap();
        }
    });
    ready.recv().unwrap();
    let read = |end: Instant| {
        retry_sqlite_until(end.into(), || {
            let _access = db.read()?;
            Ok::<_, DirectorySyncError>(())
        })
    };
    let mut parked = Vec::new();
    for _ in 0..4 {
        let mut pending = Box::pin(read(bound()));
        assert!(
            pending
                .as_mut()
                .poll(&mut Context::from_waker(Waker::noop()))
                .is_pending()
        );
        parked.push(pending);
    }
    assert_eq!(scheduler.waiting(), 4);
    let full = read(bound()).await.unwrap_err();
    assert_eq!(full.refusal(), Some(Refusal::Full));
    drop(parked.pop());
    let end = Instant::now() + Duration::from_millis(40);
    let expired = read(end).await.unwrap_err();
    assert_eq!(expired.refusal(), Some(Refusal::Expired));
    assert_eq!(scheduler.waiting(), 3);
    scheduler.close();
    for waiter in parked {
        let closed = waiter.await.unwrap_err();
        assert_eq!(closed.refusal(), Some(Refusal::Closed));
    }
    assert_eq!(scheduler.waiting(), 0);
    release.send(()).unwrap();
    owner.join().unwrap();
}

#[test]
fn readers_pin_distinct_committed_snapshots_without_occupying_the_writer() {
    let (_temp, mut runtime) = start_runtime();
    let queue = &runtime.scheduler;
    let count = |conn: &Connection| {
        conn.query_row("SELECT count(*) FROM local_aliases", [], |row| {
            row.get::<_, i64>(0)
        })
        .unwrap()
    };
    thread::scope(|threads| {
        let mut owner = Database::attached(queue, Role::Enrollment);
        let mut writer = owner.write().unwrap();
        let tx = writer.begin_immediate().unwrap();
        tx.execute(
            "INSERT INTO local_aliases VALUES (?1, 'before-commit')",
            ["a".repeat(64)],
        )
        .unwrap();
        let mut releases = Vec::new();
        let (held, ready) = mpsc::channel();
        for _ in 0..queue::READERS {
            let db = Database::attached(queue, Role::Health);
            let (release, resume) = mpsc::channel();
            releases.push(release);
            let held = held.clone();
            threads.spawn(move || {
                let snapshot = db.read().unwrap();
                assert_eq!(count(&snapshot), 0);
                assert!(snapshot.execute("DELETE FROM local_aliases", []).is_err());
                held.send(()).unwrap();
                resume.recv_timeout(Duration::from_secs(5)).unwrap();
                assert_eq!(count(&snapshot), 0);
            });
        }
        for _ in 0..queue::READERS {
            ready.recv_timeout(Duration::from_secs(2)).unwrap();
        }
        let mut second = Database::attached(queue, Role::Directory);
        let next = threads.spawn(move || {
            let mut writer = second.write().unwrap();
            let tx = writer.begin_immediate().unwrap();
            assert_eq!(count(&tx), 1);
            tx.commit().unwrap();
        });
        wait_for(queue, 1);
        tx.commit().unwrap();
        drop(writer);
        next.join().unwrap();
        releases.pop().unwrap().send(()).unwrap();
        let fresh = Database::attached(queue, Role::Sync);
        // Only the released slot can be reused. Its cached schema probe must
        // establish a new snapshot before any application query runs.
        let reused = fresh.read().unwrap();
        assert_eq!(
            reused.transaction_state(rusqlite::DEFAULT_NAME).unwrap(),
            TransactionState::Read
        );
        assert_eq!(count(&reused), 1);
        drop(reused);
        for release in releases {
            release.send(()).unwrap();
        }
    });
    assert_eq!(queue.waiting(), 0);
    runtime.shutdown().unwrap();
}

#[test]
fn interrupted_snapshot_is_released_and_its_handler_does_not_leak() {
    let (_temp, mut runtime) = start_runtime();
    let reader = Database::attached(&runtime.scheduler, Role::Health);
    let end = Instant::now() + Duration::from_millis(50);
    until(end, || {
        let conn = reader.read().unwrap();
        thread::sleep(end.saturating_duration_since(Instant::now()));
        let failure = conn
            .query_row(
                "WITH RECURSIVE seq(n) AS (VALUES(1) UNION ALL SELECT n+1 FROM seq WHERE n<100000)
                 SELECT sum(n) FROM seq",
                [],
                |row| row.get::<_, i64>(0),
            )
            .unwrap_err();
        assert_eq!(
            failure.sqlite_error_code(),
            Some(rusqlite::ErrorCode::OperationInterrupted)
        );
    });
    assert!(runtime.scheduler.oldest().is_none());
    let fresh = reader.read().unwrap();
    assert_eq!(
        fresh
            .query_row("SELECT 1", [], |row| row.get::<_, i64>(0))
            .unwrap(),
        1
    );
    drop(fresh);
    runtime.shutdown().unwrap();
}

#[test]
fn a_busy_body_rolls_back_without_retrying_or_losing_the_writer() {
    use crate::enrollment::EnrollmentError;
    let mut db = Database::isolated(Connection::open_in_memory().unwrap(), Role::Enrollment);
    let mut attempts = 0;
    let result: Result<(), EnrollmentError> = retry::blocking(
        retry::Limit::Until(bound()),
        || false,
        |_| {},
        |_| {
            attempts += 1;
            let mut connection = db.write()?;
            let tx = connection.begin_immediate()?;
            tx.execute("CREATE TABLE discarded (n INTEGER)", [])?;
            Err(rusqlite::Error::SqliteFailure(
                rusqlite::ffi::Error::new(rusqlite::ffi::SQLITE_BUSY),
                None,
            )
            .into())
        },
    );
    assert!(result.unwrap_err().is_sqlite_contention());
    assert_eq!(attempts, 1);
    db.write()
        .unwrap()
        .execute("CREATE TABLE discarded (n INTEGER)", [])
        .unwrap();
}
