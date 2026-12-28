//! CAB-015 R2 regression tests: cancellation covers every post-admission
//! wait and revocation serialization is per peer.

use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::Duration;

use nexcab_daemon::directory_sync::DirectorySyncCoordinator;
use nexcab_daemon::enrollment::{Direction, EnrollmentStore};
use nexcab_daemon::invoke::{InvocationCoordinator, InvocationLimits};
use nexcab_daemon::services::ServiceRegistry;
use nexcab_protocol::message::ServiceInvoke;
use rusqlite::{Connection, params};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

const LOCAL: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const CALLER_B: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
const CALLER_C: &str = "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc";
const GRANT_B: &str = "1111111111111111111111111111111111111111111111111111111111111111";
const GRANT_C: &str = "2222222222222222222222222222222222222222222222222222222222222222";
const NEW_GRANT: &str = "3333333333333333333333333333333333333333333333333333333333333333";
const REVERSE_GRANT: &str = "4444444444444444444444444444444444444444444444444444444444444444";

const GROUP: &str = "name = \"Api\"\nvisibility = \"shared\"\n\n[[entries]]\nid = \"api\"\nendpoint_type = \"http_path\"\nendpoint = \"/v1/\"\nupstream = \"http://127.0.0.1:9/\"\n";

/// Plain protocol 1.1 session with no negotiated capabilities: the WS gate
/// is disabled, matching the plain-invocation scenarios these tests cover.
fn plain_session() -> nexcab_daemon::session::NegotiatedSession {
    nexcab_daemon::session::NegotiatedSession {
        protocol: nexcab_protocol::version::ProtocolVersion::new(1, 0),
        capabilities: nexcab_protocol::version::NegotiatedCapabilities::new(),
    }
}

fn seed(db: &std::path::Path, peer: &str, direction: &str, state: &str, epoch: i64, grant: &str) {
    let conn = Connection::open(db).expect("open db");
    conn.execute(
        "INSERT INTO relations (peer, direction, state, epoch, grant_id, operation_id) \
         VALUES (?1, ?2, ?3, ?4, ?5, 'op-test') \
         ON CONFLICT(peer, direction) DO UPDATE SET state = excluded.state, \
         epoch = excluded.epoch, grant_id = excluded.grant_id",
        params![peer, direction, state, epoch, grant],
    )
    .expect("seed relation");
}

fn relation(db: &std::path::Path, peer: &str, direction: &str) -> (String, i64, String) {
    let conn = Connection::open(db).expect("open db");
    conn.query_row(
        "SELECT state, epoch, grant_id FROM relations WHERE peer = ?1 AND direction = ?2",
        params![peer, direction],
        |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
    )
    .expect("relation row")
}

struct Setup {
    _temp: tempfile::TempDir,
    db: std::path::PathBuf,
    store: Arc<Mutex<EnrollmentStore>>,
    coordinator: Arc<InvocationCoordinator>,
}

fn setup() -> Setup {
    let temp = tempfile::tempdir().expect("temp");
    let db = temp.path().join("r2.sqlite");
    let services = temp.path().join("services");
    std::fs::create_dir(&services).expect("services dir");
    let (registry, _rx) = ServiceRegistry::open(&services, 8).expect("registry");
    registry.add_group("v1", GROUP).expect("add group");
    nexcab_daemon::storage::create_database(&db, LOCAL).expect("create complete v1 database");
    let directory = Arc::new(DirectorySyncCoordinator::open(&db, LOCAL).expect("directory"));
    let store = Arc::new(Mutex::new(EnrollmentStore::open(&db).expect("store")));
    let coordinator = Arc::new(InvocationCoordinator::with_limits(
        LOCAL,
        directory,
        Arc::new(registry),
        InvocationLimits {
            per_service_in_flight: 1,
            global_in_flight: 1,
            per_service_queue: 1,
            global_queue: 1,
            queue_timeout: Duration::from_millis(50),
            revocation_grace: Duration::from_millis(150),
            ..InvocationLimits::default()
        },
    ));
    Setup {
        _temp: temp,
        db,
        store,
        coordinator,
    }
}

fn commit_unlink(s: &Setup, peer: &str, grant: &str) {
    let store = Arc::clone(&s.store);
    let peer_owned = peer.to_owned();
    let (removed, outcome) = s.coordinator.commit_revocation(peer, || {
        let mut guard = store.lock().expect("store lock");
        let removed = guard
            .unlink(peer, Some(Direction::Inbound), 1000)
            .expect("unlink inbound");
        let pairs = removed
            .iter()
            .filter(|record| record.direction == Direction::Inbound)
            .map(|record| (record.grant_id.clone(), record.epoch))
            .collect();
        ((removed.len(), peer_owned), pairs)
    });
    assert_eq!(removed.0, 1, "one inbound relation revoked");
    assert_eq!(grant.len(), 64);
    assert!(
        outcome.is_some(),
        "committed inbound revocation must publish capture and timer"
    );
}

#[derive(Clone, Copy)]
enum Behavior {
    StallWrite,
    StallFlush,
    FailWriteStallShutdown,
}

struct ControlledStream {
    behavior: Behavior,
    dropped: Arc<AtomicBool>,
    writes: Arc<AtomicUsize>,
    flushes: Arc<AtomicUsize>,
    shutdowns: Arc<AtomicUsize>,
}

impl ControlledStream {
    fn new(
        behavior: Behavior,
    ) -> (
        Self,
        Arc<AtomicBool>,
        Arc<AtomicUsize>,
        Arc<AtomicUsize>,
        Arc<AtomicUsize>,
    ) {
        let dropped = Arc::new(AtomicBool::new(false));
        let writes = Arc::new(AtomicUsize::new(0));
        let flushes = Arc::new(AtomicUsize::new(0));
        let shutdowns = Arc::new(AtomicUsize::new(0));
        (
            Self {
                behavior,
                dropped: Arc::clone(&dropped),
                writes: Arc::clone(&writes),
                flushes: Arc::clone(&flushes),
                shutdowns: Arc::clone(&shutdowns),
            },
            dropped,
            writes,
            flushes,
            shutdowns,
        )
    }
}

impl Drop for ControlledStream {
    fn drop(&mut self) {
        self.dropped.store(true, Ordering::SeqCst);
    }
}

impl AsyncRead for ControlledStream {
    fn poll_read(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        _buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        Poll::Pending
    }
}

impl AsyncWrite for ControlledStream {
    fn poll_write(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        match self.behavior {
            Behavior::StallWrite => Poll::Pending,
            Behavior::FailWriteStallShutdown => Poll::Ready(Err(std::io::Error::new(
                std::io::ErrorKind::BrokenPipe,
                "injected accept write failure",
            ))),
            Behavior::StallFlush => {
                self.writes.fetch_add(1, Ordering::SeqCst);
                Poll::Ready(Ok(buf.len()))
            }
        }
    }
    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        match self.behavior {
            Behavior::StallFlush => Poll::Pending,
            _ => {
                self.flushes.fetch_add(1, Ordering::SeqCst);
                Poll::Ready(Ok(()))
            }
        }
    }
    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        match self.behavior {
            Behavior::FailWriteStallShutdown => Poll::Pending,
            _ => {
                self.shutdowns.fetch_add(1, Ordering::SeqCst);
                Poll::Ready(Ok(()))
            }
        }
    }
}

async fn run_stalled_accept_case(behavior: Behavior, label: &str) {
    let s = setup();
    seed(&s.db, CALLER_B, "inbound", "active", 1, GRANT_B);
    seed(&s.db, CALLER_B, "outbound", "active", 1, REVERSE_GRANT);
    s.coordinator
        .on_session_ready(CALLER_B, 1, &plain_session());
    let (stream, dropped, writes, flushes, shutdowns) = ControlledStream::new(behavior);
    let coordinator = Arc::clone(&s.coordinator);
    let task = tokio::spawn(coordinator.serve_inbound(
        CALLER_B.to_owned(),
        1,
        plain_session(),
        ServiceInvoke {
            service_path: "/v1/".to_owned(),
            grant_id: Some(GRANT_B.to_owned()),
            upgrade: None,
        },
        stream,
    ));
    let deadline = std::time::Instant::now() + Duration::from_secs(2);
    while s.coordinator.in_flight() == 0 {
        assert!(
            std::time::Instant::now() < deadline,
            "{label}: lease was never registered"
        );
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    assert_eq!(
        s.coordinator.budget_usage(),
        (1, 0, 1),
        "{label}: lease must hold both permits"
    );

    commit_unlink(&s, CALLER_B, GRANT_B);
    assert_eq!(
        relation(&s.db, CALLER_B, "inbound"),
        ("revoked".to_owned(), 2, GRANT_B.to_owned()),
        "{label}: real unlink transaction must persist revoked + next epoch"
    );

    // Grace is 150 ms; wait well past the deadline for the serving task to exit.
    let grace_deadline = std::time::Instant::now() + Duration::from_millis(150 + 300);
    while !task.is_finished() && std::time::Instant::now() < grace_deadline {
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    let finished = task.is_finished();
    let in_flight = s.coordinator.in_flight();
    let usage = s.coordinator.budget_usage();
    let was_dropped = dropped.load(Ordering::SeqCst);
    if !finished {
        task.abort();
        let _ = task.await;
    }
    assert!(
        finished,
        "{label}: task still running after grace deadline (in_flight={in_flight}, usage={usage:?}, dropped={was_dropped}, writes={}, flushes={}, shutdowns={})",
        writes.load(Ordering::SeqCst),
        flushes.load(Ordering::SeqCst),
        shutdowns.load(Ordering::SeqCst)
    );
    assert!(
        was_dropped,
        "{label}: controlled stream/channel was not released"
    );
    assert_eq!(in_flight, 0, "{label}: lease still registered after grace");
    assert_eq!(
        usage,
        (0, 0, 0),
        "{label}: two-level permits not released after grace"
    );

    // Reverse edge untouched.
    let (state, epoch, grant) = relation(&s.db, CALLER_B, "outbound");
    assert_eq!(
        (state.as_str(), epoch, grant.as_str()),
        ("active", 1, REVERSE_GRANT)
    );

    // Both budget levels are reusable: rebuild the inbound edge with a new
    // grant/epoch and admit one invocation on the same tight limits.
    seed(&s.db, CALLER_B, "inbound", "active", 3, NEW_GRANT);
    let lease = tokio::time::timeout(
        Duration::from_millis(500),
        s.coordinator
            .admit(CALLER_B, 1, "/v1/", Some(NEW_GRANT), false),
    )
    .await
    .unwrap_or_else(|_| panic!("{label}: permits were not reusable after grace"))
    .expect("admit after release");
    assert_eq!(s.coordinator.budget_usage(), (1, 0, 1));
    drop(lease);
    assert_eq!(s.coordinator.budget_usage(), (0, 0, 0));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn grace_deadline_exits_when_accept_write_stalls() {
    run_stalled_accept_case(Behavior::StallWrite, "write_pending").await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn grace_deadline_exits_when_accept_flush_stalls() {
    run_stalled_accept_case(Behavior::StallFlush, "flush_pending").await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn grace_deadline_exits_when_write_failure_shutdown_stalls() {
    run_stalled_accept_case(
        Behavior::FailWriteStallShutdown,
        "write_fail_shutdown_pending",
    )
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn revocation_commit_for_peer_b_does_not_block_peer_c_admission() {
    let s = setup();
    seed(&s.db, CALLER_B, "inbound", "active", 1, GRANT_B);
    seed(&s.db, CALLER_C, "inbound", "active", 1, GRANT_C);
    s.coordinator
        .on_session_ready(CALLER_B, 1, &plain_session());
    s.coordinator
        .on_session_ready(CALLER_C, 1, &plain_session());

    let store = Arc::clone(&s.store);
    let coordinator = Arc::clone(&s.coordinator);
    let (entered_tx, entered_rx) = std::sync::mpsc::channel();
    let (release_tx, release_rx) = std::sync::mpsc::channel::<()>();
    let committer = std::thread::spawn(move || {
        coordinator.commit_revocation(CALLER_B, || {
            entered_tx.send(()).expect("entered");
            let _ = release_rx.recv_timeout(Duration::from_secs(3));
            let mut guard = store.lock().expect("store lock");
            let removed = guard
                .unlink(CALLER_B, Some(Direction::Inbound), 1000)
                .expect("unlink inbound");
            let pairs = removed
                .iter()
                .filter(|record| record.direction == Direction::Inbound)
                .map(|record| (record.grant_id.clone(), record.epoch))
                .collect();
            ((), pairs)
        })
    });
    tokio::task::spawn_blocking(move || {
        entered_rx
            .recv_timeout(Duration::from_secs(3))
            .expect("commit entered");
    })
    .await
    .expect("entered wait");

    let admission = tokio::time::timeout(
        Duration::from_millis(250),
        s.coordinator
            .admit(CALLER_C, 1, "/v1/", Some(GRANT_C), false),
    )
    .await;
    let _ = release_tx.send(());
    let _ = committer.join();

    let lease = admission.unwrap_or_else(|_| {
        panic!("peer C admission blocked while peer B revocation commit was in progress")
    });
    let lease = lease.expect("peer C admission succeeds");
    assert_eq!(lease.peer(), CALLER_C);
    drop(lease);
    // Peer B revocation published after commit.
    assert_eq!(relation(&s.db, CALLER_B, "inbound").0, "revoked");
}
