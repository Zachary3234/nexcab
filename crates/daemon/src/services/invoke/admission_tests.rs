use super::*;
use crate::directory_sync::DirectorySyncCoordinator;
use crate::services::invoke::InvocationLimits;
use crate::services::registry::ServiceRegistry;
use crate::tcp::forward::TcpCoordinator;
use rusqlite::Connection;
use std::time::Duration;

const LOCAL: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const PEER: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

struct Fixture {
    _temp: tempfile::TempDir,
    _tcp: Arc<TcpCoordinator>,
    invoke: Arc<InvocationCoordinator>,
    writer: Connection,
}

impl Fixture {
    fn new(accept_timeout: Duration) -> Self {
        let temp = tempfile::tempdir().unwrap();
        let database = temp.path().join("db.sqlite");
        crate::storage::create_database(&database, LOCAL).unwrap();
        let (writer, _) = crate::storage::open_database(&database).unwrap();
        writer
            .execute(
                "INSERT INTO relations (peer, direction, state, epoch, grant_id, operation_id)
                 VALUES (?1, 'inbound', 'active', 1, ?2, 'op')",
                rusqlite::params![PEER, LOCAL],
            )
            .unwrap();
        let (registry, _consumer) = ServiceRegistry::open(temp.path(), 8).unwrap();
        registry
            .add_group(
                "echo",
                r#"
visibility = "shared"
[[entries]]
id = "echo"
endpoint_type = "http_path"
endpoint = "/echo"
upstream = "http://127.0.0.1:1/"
"#,
            )
            .unwrap();
        let registry = Arc::new(registry);
        let directory = Arc::new(DirectorySyncCoordinator::open(&database, LOCAL).unwrap());
        let tcp = Arc::new(TcpCoordinator::new(
            LOCAL,
            directory.clone(),
            registry.clone(),
        ));
        directory.attach_tcp(&tcp).unwrap();
        let invoke = Arc::new(InvocationCoordinator::with_limits(
            LOCAL,
            directory,
            registry,
            InvocationLimits {
                accept_timeout,
                per_service_in_flight: 1,
                ..InvocationLimits::default()
            },
        ));
        invoke
            .generations
            .lock()
            .unwrap()
            .insert(PEER.to_owned(), 1);
        Self {
            _temp: temp,
            _tcp: tcp,
            invoke,
            writer,
        }
    }

    async fn admit(&self) -> Result<InvocationLease, AdmitError> {
        self.invoke
            .admit(PEER, 1, "/echo", Some(LOCAL), false)
            .await
    }
}

#[tokio::test]
async fn uncommitted_revocation_does_not_block_a_wal_snapshot() {
    let fixture = Fixture::new(Duration::from_secs(1));
    fixture
        .writer
        .execute_batch("BEGIN IMMEDIATE; UPDATE relations SET state = 'revoked', epoch = 2")
        .unwrap();
    drop(fixture.admit().await.unwrap());
    fixture.writer.execute_batch("COMMIT").unwrap();
    assert!(matches!(
        fixture.admit().await,
        Err(AdmitError::Unauthorized)
    ));
    assert_eq!(fixture.invoke.in_flight(), 0);
}

#[tokio::test]
async fn owner_waits_for_sqlite_contention_before_admitting() {
    let fixture = Fixture::new(Duration::from_secs(1));
    fixture.invoke.directory_sync.fail_reads_busy(true);
    let request = fixture.admit();
    tokio::pin!(request);
    assert!(
        timeout_at(Instant::now() + Duration::from_millis(25), &mut request)
            .await
            .is_err()
    );
    fixture.invoke.directory_sync.fail_reads_busy(false);
    drop(request.await.unwrap());
    assert_eq!(fixture.invoke.in_flight(), 0);
}

#[tokio::test]
async fn owner_rechecks_contended_grant_after_queueing() {
    let fixture = Fixture::new(Duration::from_secs(1));
    let occupying = fixture.admit().await.unwrap();
    let request = fixture.admit();
    tokio::pin!(request);
    assert!(
        timeout_at(Instant::now() + Duration::from_millis(25), &mut request)
            .await
            .is_err()
    );

    fixture.invoke.directory_sync.fail_reads_busy(true);
    drop(occupying);
    assert!(
        timeout_at(Instant::now() + Duration::from_millis(25), &mut request)
            .await
            .is_err()
    );
    // The gate must be free while the queued call waits for SQLite.
    let gate = fixture.invoke.peer_gate(PEER);
    let _revocation = gate.try_lock().unwrap();
    fixture
        .writer
        .execute_batch("UPDATE relations SET state = 'revoked', epoch = 2")
        .unwrap();
    fixture.invoke.directory_sync.fail_reads_busy(false);
    drop(_revocation);
    assert!(matches!(request.await, Err(AdmitError::Unauthorized)));
    assert_eq!(fixture.invoke.in_flight(), 0);
}

#[tokio::test]
async fn owner_sqlite_deadline_releases_queued_permit() {
    let fixture = Fixture::new(Duration::from_millis(120));
    let occupying = fixture.admit().await.unwrap();
    let request = fixture.admit();
    tokio::pin!(request);
    assert!(
        timeout_at(Instant::now() + Duration::from_millis(25), &mut request)
            .await
            .is_err()
    );
    fixture.invoke.directory_sync.fail_reads_busy(true);
    drop(occupying);
    assert!(matches!(request.await, Err(AdmitError::Deadline)));
    assert_eq!(fixture.invoke.in_flight(), 0);
    fixture.invoke.directory_sync.fail_reads_busy(false);
    drop(fixture.admit().await.unwrap());
}
