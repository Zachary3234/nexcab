//! CAB-013 wire-level health reports over real SSH sessions driven by the peer
//! manager: owner probes, report delivery, timeout/recovery, report expiry and
//! session-rebuild clearing.

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use nexcab_core::{
    EndpointType as CoreEndpointType, RouteSnapshot, ServiceEntry, ServiceGroup, Upstream,
    Visibility,
};
use nexcab_daemon::config::NodeMode;
use nexcab_daemon::directory_sync::DirectorySyncCoordinator;
use nexcab_daemon::health::HealthCoordinator;
use nexcab_daemon::peer::{
    DialCredential, PeerConnectionState, PeerDirectory, PeerEnvironment, PeerManager,
    PeerRuntimeConfig,
};
use nexcab_daemon::session::{HandshakeConfig, SessionDispatcher};
use nexcab_protocol::message::ServiceStatus;
use nexcab_protocol::version::CapabilityMap;
use nexcab_transport::{NodeKeypair, PublicKey, ServerConfig, TransportListener};
use rusqlite::{Connection, params};
use tokio::task::JoinHandle;

const BOUND: Duration = Duration::from_secs(15);
const GRANT: &str = "c7d8e9f00123456789abcdef0123456789abcdef0123456789abcdef01234567";

struct TestDirectory {
    entries: Mutex<BTreeMap<String, PeerEnvironment>>,
}

impl TestDirectory {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            entries: Mutex::new(BTreeMap::new()),
        })
    }

    fn set(&self, peer: &str, env: PeerEnvironment) {
        self.entries
            .lock()
            .expect("directory")
            .insert(peer.to_owned(), env);
    }
}

impl PeerDirectory for TestDirectory {
    fn peers(&self) -> Vec<String> {
        self.entries
            .lock()
            .expect("directory")
            .keys()
            .cloned()
            .collect()
    }

    fn environment(&self, peer: &str) -> PeerEnvironment {
        self.entries
            .lock()
            .expect("directory")
            .get(peer)
            .cloned()
            .unwrap_or(PeerEnvironment {
                mode: NodeMode::Passive,
                has_active_grant: false,
                addresses: Vec::new(),
                credential: None,
            })
    }
}

fn dispatcher(node_id: &str) -> Arc<SessionDispatcher> {
    Arc::new(SessionDispatcher::new(
        HandshakeConfig::new(node_id.to_owned())
            .with_capabilities(CapabilityMap::new())
            .with_handshake_timeout(Duration::from_secs(5)),
    ))
}

fn runtime_config() -> PeerRuntimeConfig {
    PeerRuntimeConfig {
        heartbeat_interval: Duration::from_millis(40),
        heartbeat_ttl: Duration::from_millis(1500),
        backoff_base: Duration::from_millis(20),
        backoff_max: Duration::from_millis(80),
        jitter_percent: 0,
    }
}

fn set_relation(path: &Path, peer: &str, direction: &str, grant_id: &str) {
    let connection = Connection::open(path).expect("open db");
    connection
        .execute(
            "INSERT INTO relations (peer, direction, state, epoch, grant_id, operation_id) \
             VALUES (?1, ?2, 'active', 1, ?3, 'op-test') \
             ON CONFLICT(peer, direction) DO UPDATE SET state = 'active', grant_id = excluded.grant_id",
            params![peer, direction, grant_id],
        )
        .expect("upsert relation");
}

fn snapshot(entry_id: &str) -> RouteSnapshot {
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
                entry_id: entry_id.to_owned(),
                name: entry_id.to_owned(),
                endpoint_type: CoreEndpointType::HttpPath,
                endpoint: Some("/api/".to_owned()),
                upstream: Upstream::parse("127.0.0.1:18080", CoreEndpointType::HttpPath, entry_id)
                    .expect("upstream"),
                visibility: None,
                auth: false,
                health_check: None,
            }],
        }],
    )
    .expect("snapshot")
}

struct TestNode {
    keypair: NodeKeypair,
    manager: PeerManager,
    directory: Arc<TestDirectory>,
    listener: Option<JoinHandle<()>>,
}

impl TestNode {
    fn new(
        keypair: NodeKeypair,
        coordinator: Arc<DirectorySyncCoordinator>,
        health: Arc<HealthCoordinator>,
    ) -> Self {
        let node_id = keypair.node_id();
        let directory = TestDirectory::new();
        let manager = PeerManager::new_with_coordinators(
            node_id.clone(),
            keypair.clone(),
            dispatcher(&node_id),
            directory.clone(),
            runtime_config(),
            None,
            Some(coordinator),
            Some(health),
        );
        Self {
            keypair,
            manager,
            directory,
            listener: None,
        }
    }

    async fn listen(&mut self, authorized: Vec<PublicKey>) -> SocketAddr {
        let config = ServerConfig::new(self.keypair.private_key().clone(), authorized);
        let listener = TransportListener::bind(SocketAddr::from(([127, 0, 0, 1], 0)), config)
            .await
            .expect("bind listener");
        let addr = listener.local_addr().expect("listener addr");
        let manager = self.manager.clone();
        let join = tokio::spawn(async move {
            loop {
                match listener.accept().await {
                    Ok(session) => manager.offer_accepted(session).await,
                    Err(_) => tokio::time::sleep(Duration::from_millis(5)).await,
                }
            }
        });
        self.listener = Some(join);
        addr
    }

    async fn stop(&mut self) {
        self.manager.shutdown().await;
        if let Some(join) = self.listener.take() {
            join.abort();
        }
    }
}

async fn wait_until<F>(mut condition: F, label: &str)
where
    F: FnMut() -> bool,
{
    let deadline = tokio::time::Instant::now() + BOUND;
    loop {
        if condition() {
            return;
        }
        if tokio::time::Instant::now() >= deadline {
            panic!("timed out waiting for {label}");
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

fn passive_env(peer_key: &NodeKeypair) -> PeerEnvironment {
    PeerEnvironment {
        mode: NodeMode::Passive,
        has_active_grant: true,
        addresses: Vec::new(),
        credential: Some(DialCredential::PublicKey(peer_key.public_key().clone())),
    }
}

fn active_env(address: SocketAddr, peer_key: &NodeKeypair) -> PeerEnvironment {
    PeerEnvironment {
        mode: NodeMode::Active,
        has_active_grant: true,
        addresses: vec![address],
        credential: Some(DialCredential::PublicKey(peer_key.public_key().clone())),
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn health_reports_cover_recovery_expiry_and_session_rebuild() {
    let temp = tempfile::tempdir().expect("temp");
    let db_a = temp.path().join("a.sqlite");
    let db_b = temp.path().join("b.sqlite");
    let key_a = NodeKeypair::generate().expect("key a");
    let key_b = NodeKeypair::generate().expect("key b");
    let id_a = key_a.node_id();
    let id_b = key_b.node_id();

    // A is the owner: publishes shared services, has inbound B. Reports are
    // sent every 400 ms so a 150 ms consumer TTL can expire between reports.
    // The coordinators and health stores require existing complete v1
    // databases, so create each fixture before opening.
    nexcab_daemon::storage::create_database(&db_a, &id_a).expect("create database a fixture");
    nexcab_daemon::storage::create_database(&db_b, &id_b).expect("create database b fixture");
    let coord_a = Arc::new(DirectorySyncCoordinator::open(&db_a, &id_a).expect("coord a"));
    set_relation(&db_a, &id_b, "inbound", GRANT);
    let (_, published) = coord_a
        .publish_shared("node-a", &snapshot("api"))
        .expect("publish");
    assert_eq!(published.version, 1);
    let health_a = Arc::new(
        HealthCoordinator::open(&db_a, &id_a)
            .expect("health a")
            .with_report_interval(Duration::from_millis(400)),
    );

    // B is the consumer with outbound A and a 150 ms report expiry window.
    let coord_b = Arc::new(DirectorySyncCoordinator::open(&db_b, &id_b).expect("coord b"));
    set_relation(&db_b, &id_a, "outbound", GRANT);
    let health_b = Arc::new(
        HealthCoordinator::open(&db_b, &id_b)
            .expect("health b")
            .with_report_ttl_ms(150),
    );

    let mut node_a = TestNode::new(key_a.clone(), Arc::clone(&coord_a), Arc::clone(&health_a));
    node_a.directory.set(&id_b, passive_env(&key_b));
    let mut addr_a = node_a.listen(vec![key_b.public_key().clone()]).await;

    let mut node_b = TestNode::new(key_b.clone(), Arc::clone(&coord_b), Arc::clone(&health_b));
    node_b.directory.set(&id_a, active_env(addr_a, &key_a));
    node_b.manager.start();
    node_b.manager.ensure_connected(&id_a);

    // Wait for the directory projection and the first health report.
    health_a.record_probe("api", true, 1_000);
    wait_until(
        || {
            health_b
                .view_now(&id_a, "api")
                .is_some_and(|view| view.status == ServiceStatus::Healthy)
        },
        "healthy report applied on B",
    )
    .await;
    let first = health_b.view_now(&id_a, "api").expect("view");
    assert_eq!(first.directory_version, 1);
    assert_eq!(first.last_status, ServiceStatus::Healthy);
    let generation_1 = first.generation;
    assert!(first.report_seq >= 1);

    // Probe failures: three consecutive failures turn unhealthy on A, and the
    // next report carries unhealthy to B.
    health_a.record_probe("api", false, 2_000);
    health_a.record_probe("api", false, 2_100);
    health_a.record_probe("api", false, 2_200);
    assert_eq!(
        health_a.local_service_status("api"),
        ServiceStatus::Unhealthy
    );
    wait_until(
        || {
            health_b
                .view_now(&id_a, "api")
                .is_some_and(|view| view.last_status == ServiceStatus::Unhealthy)
        },
        "unhealthy report applied on B",
    )
    .await;
    let unhealthy = health_b.view_now(&id_a, "api").expect("view");
    assert!(unhealthy.report_seq > first.report_seq);

    // Recovery: one successful probe restores healthy and reaches B.
    health_a.record_probe("api", true, 3_000);
    assert_eq!(health_a.local_service_status("api"), ServiceStatus::Healthy);
    wait_until(
        || {
            health_b
                .view_now(&id_a, "api")
                .is_some_and(|view| view.last_status == ServiceStatus::Healthy)
        },
        "recovered report applied on B",
    )
    .await;

    // Expiry: with a 150 ms TTL and a 400 ms report interval there is a window
    // where B displays unknown while keeping the last result and receive time.
    // The session must stay Ready across that window (heartbeat continues).
    wait_until(
        || {
            health_b
                .view_now(&id_a, "api")
                .is_some_and(|view| view.status == ServiceStatus::Unknown)
        },
        "report expires to unknown on B",
    )
    .await;
    let expired = health_b.view_now(&id_a, "api").expect("view");
    assert_eq!(expired.last_status, ServiceStatus::Healthy);
    assert_eq!(expired.generation, generation_1);
    assert!(expired.observed_at_ms > 0);
    assert!(
        matches!(
            node_b.manager.status(&id_a).expect("peer status").state,
            PeerConnectionState::Ready { .. }
        ),
        "health expiry must not close the session"
    );

    // A later report restores healthy without a reconnect (same generation).
    wait_until(
        || {
            health_b
                .view_now(&id_a, "api")
                .is_some_and(|view| view.status == ServiceStatus::Healthy)
        },
        "report refreshes after expiry",
    )
    .await;
    let refreshed = health_b.view_now(&id_a, "api").expect("view");
    assert_eq!(refreshed.generation, generation_1);

    // A new grant on the same session must restore the deleted projection
    // even when the owner has not changed its publication version.
    let renewed = "d7d8e9f00123456789abcdef0123456789abcdef0123456789abcdef01234567";
    health_b.revoke_outbound(&id_a);
    assert!(coord_b.revoke_outbound(&id_a).expect("delete projection"));
    set_relation(&db_b, &id_a, "outbound", renewed);
    set_relation(&db_a, &id_b, "inbound", renewed);
    wait_until(
        || {
            coord_b.projection(&id_a).expect("projection").is_some()
                && health_b.view_now(&id_a, "api").is_some_and(|view| {
                    view.generation == generation_1 && view.directory_version == 1
                })
        },
        "new grant restores the projection without reconnecting",
    )
    .await;

    // Session rebuild: restart the owner; B clears health on the new Ready
    // generation and rebinds from a fresh report on that generation.
    node_a.stop().await;
    let mut node_a = TestNode::new(key_a.clone(), Arc::clone(&coord_a), Arc::clone(&health_a));
    node_a.directory.set(&id_b, passive_env(&key_b));
    addr_a = node_a.listen(vec![key_b.public_key().clone()]).await;
    node_b.directory.set(&id_a, active_env(addr_a, &key_a));
    node_b.manager.refresh_peer(&id_a);

    wait_until(
        || {
            health_b.view_now(&id_a, "api").is_some_and(|view| {
                view.generation > generation_1 && view.status == ServiceStatus::Healthy
            })
        },
        "health rebound on the new generation",
    )
    .await;
    let rebound = health_b.view_now(&id_a, "api").expect("view");
    assert!(rebound.generation > generation_1);
    assert_eq!(rebound.directory_version, 1);
    assert!(rebound.report_seq >= 1);

    node_a.stop().await;
    node_b.stop().await;
}
