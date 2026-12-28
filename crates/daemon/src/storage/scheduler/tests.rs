//! Admission, busy rollback, and shutdown across real SQLite connections.

use super::*;
use crate::storage::{TempPolicy, verify_write_preconditions};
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
        verify_write_preconditions(&conn, TempPolicy::Empty).unwrap();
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
    verify_write_preconditions(&conn, TempPolicy::Empty).unwrap();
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
        let first = Database::new(Connection::open_in_memory().unwrap(), &queue, Role::Sync);
        let other = Database::new(Connection::open_in_memory().unwrap(), &queue, Role::Health);
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let conn = first.read().unwrap();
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

fn start_runtime() -> (tempfile::TempDir, crate::runtime::DaemonRuntime) {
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
    // Each ordinary synchronous route must encounter the same owner. The
    // mapping worker, on a separate thread, must wait instead of bypassing it.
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
    wait_for(&scheduler, 1);
    drop(turn);
    assert!(query.join().unwrap().unwrap().is_empty());
    assert!(runtime.store().unwrap().load_all().unwrap().is_empty());
    assert!(runtime.nodes().node_list().unwrap().is_empty());
    assert!(matches!(
        runtime.nodes().node_show(&peer),
        Err(NodeError::NotFound(_))
    ));
    assert!(runtime.directory_sync().watermark(&peer).unwrap().is_none());
    assert!(matches!(health(), Err(HealthError::Unauthorized { .. })));

    let holder = scheduler.enter(bound(), None).unwrap();
    let handle = runtime.tcp_mappings();
    let query = thread::spawn(move || handle.list_blocking());
    wait_for(&scheduler, 1);
    let origin = process.request_stop(StopCause::Signal);
    assert!(query.join().unwrap().is_err());
    assert!(origin.elapsed() < Duration::from_millis(150));
    drop(holder);
    runtime.shutdown().unwrap();
    assert!(runtime.is_shutdown());
}

#[test]
fn node_diagnostics_pass_a_mapping_writer_waiting_on_an_external_reservation() {
    use crate::node::NodeError;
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
            "INSERT INTO tcp_mappings VALUES (?1,'item',NULL,'auto','unallocated',NULL,0)",
            [&peer],
        )
        .unwrap();
    outside.execute_batch("BEGIN IMMEDIATE").unwrap();
    let tcp = runtime.tcp();
    {
        let _admission = tcp.lock_admission();
        tcp.invalidate_remote_entries_locked(&peer, &["item".to_owned()]);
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

    // A genuinely exclusive external lock still fails both reads. Once
    // released the same live connections work without reopening the daemon.
    outside.execute_batch("BEGIN EXCLUSIVE").unwrap();
    assert!(matches!(nodes.node_list(), Err(NodeError::Internal(_))));
    assert!(matches!(
        nodes.node_show(&peer),
        Err(NodeError::Internal(_))
    ));
    outside.execute_batch("ROLLBACK").unwrap();
    assert_eq!(nodes.node_list().unwrap().len(), 1);
    assert_eq!(nodes.node_show(&peer).unwrap().node_id, peer);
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
    let (connection, _) = crate::storage::open_tcp_mapping_database(&path).unwrap();
    let mut db = Database::new(connection, &runtime.scheduler, Role::Mapping);
    let (started, ready) = mpsc::channel();
    let (allow, finish) = mpsc::channel();
    let worker = thread::spawn(move || {
        let mut conn = db.write().unwrap();
        verify_write_preconditions(&conn, TempPolicy::TcpFence).unwrap();
        conn.check().unwrap();
        let tx = conn
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
            .unwrap();
        tx.execute(
            "INSERT INTO tcp_mappings VALUES (?1,'item',NULL,'auto','unallocated',NULL,0)",
            ["b".repeat(64)],
        )
        .unwrap();
        started.send(()).unwrap();
        finish.recv_timeout(Duration::from_secs(5)).unwrap();
        tx.commit().unwrap();
    });
    ready.recv_timeout(Duration::from_secs(5)).unwrap();
    // Simulate the original owner finishing cleanup before an unjoined SQL
    // thread has returned. Retain a closed public handle across the restart.
    let closed = runtime.directory_sync();
    runtime.shutdown().unwrap();
    let blocked = DaemonRuntime::initialize(Some(&root));
    allow.send(()).unwrap();
    worker.join().unwrap();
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
