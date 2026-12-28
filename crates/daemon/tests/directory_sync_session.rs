//! CAB-012 wire-level directory sync over real SSH sessions driven by the
//! CAB-011 peer manager: full pull on Ready, serving authorized requests,
//! reconnect at a new generation and equal-version resync.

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
use nexcab_daemon::directory_sync::{DirectorySyncCoordinator, SyncState, content_digest};
use nexcab_daemon::peer::{
    DialCredential, PeerConnectionState, PeerDirectory, PeerEnvironment, PeerManager,
    PeerRuntimeConfig,
};
use nexcab_daemon::session::{HandshakeConfig, SessionDispatcher};
use nexcab_protocol::message::{
    DirectoryEntry, DirectoryUpdate, EndpointType, NodeMessage, ServiceStatus, ServiceSummary,
    encode_inner_message,
};
use nexcab_protocol::version::CapabilityMap;
use nexcab_transport::{NodeKeypair, PublicKey, ServerConfig, TransportListener};
use rusqlite::{Connection, params};
use tokio::task::JoinHandle;

const BOUND: Duration = Duration::from_secs(15);
const GRANT: &str = "c7d8e9f00123456789abcdef0123456789abcdef0123456789abcdef01234567";

/// Ensures a complete v1 database exists at `path` before a coordinator opens
/// it; the store requires an existing database and never creates one.
fn ensure_database(path: &Path, node_id: &str) {
    if !path.exists() {
        nexcab_daemon::storage::create_database(path, node_id)
            .expect("create complete v1 database fixture");
    }
}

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
        heartbeat_interval: Duration::from_millis(20),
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

fn http_entry(entry_id: &str, name: &str, endpoint: &str) -> ServiceEntry {
    ServiceEntry {
        ws: None,
        entry_id: entry_id.to_owned(),
        name: name.to_owned(),
        endpoint_type: CoreEndpointType::HttpPath,
        endpoint: Some(endpoint.to_owned()),
        upstream: Upstream::parse("127.0.0.1:18080", CoreEndpointType::HttpPath, entry_id)
            .expect("upstream"),
        visibility: None,
        auth: false,
        health_check: None,
    }
}

fn snapshot(entry_id: &str, name: &str) -> RouteSnapshot {
    RouteSnapshot::build(
        1,
        vec![ServiceGroup {
            group_id: "g".to_owned(),
            name: "Group".to_owned(),
            visibility: Visibility::Shared,
            enabled: true,
            health_check: None,
            entries: vec![http_entry(entry_id, name, "/api/")],
        }],
    )
    .expect("snapshot")
}

struct TestNode {
    keypair: NodeKeypair,
    manager: PeerManager,
    directory: Arc<TestDirectory>,
    logs: Arc<Mutex<Vec<String>>>,
    listener: Option<JoinHandle<()>>,
}

impl TestNode {
    fn new(keypair: NodeKeypair, coordinator: Arc<DirectorySyncCoordinator>) -> Self {
        let node_id = keypair.node_id();
        let directory = TestDirectory::new();
        let logs = Arc::new(Mutex::new(Vec::new()));
        let sink_logs = Arc::clone(&logs);
        let sink: nexcab_daemon::peer::PeerLogSink = Arc::new(move |line: &str| {
            sink_logs.lock().expect("peer logs").push(line.to_owned());
        });
        let manager = PeerManager::new_with_directory_sync(
            node_id.clone(),
            keypair.clone(),
            dispatcher(&node_id),
            directory.clone(),
            runtime_config(),
            Some(sink),
            Some(coordinator),
        );
        Self {
            keypair,
            manager,
            directory,
            logs,
            listener: None,
        }
    }

    fn log_lines(&self) -> Vec<String> {
        self.logs.lock().expect("peer logs").clone()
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
async fn ready_session_pulls_full_snapshot_and_reconnect_resyncs() {
    let temp = tempfile::tempdir().expect("temp");
    let db_a = temp.path().join("a.sqlite");
    let db_b = temp.path().join("b.sqlite");
    let key_a = NodeKeypair::generate().expect("key a");
    let key_b = NodeKeypair::generate().expect("key b");
    let id_a = key_a.node_id();
    let id_b = key_b.node_id();

    // A is the owner (publishes shared services, has inbound B).
    ensure_database(&db_a, &id_a);
    let coord_a = Arc::new(DirectorySyncCoordinator::open(&db_a, &id_a).expect("coord a"));
    set_relation(&db_a, &id_b, "inbound", GRANT);
    let (_, published) = coord_a
        .publish_shared("node-a", &snapshot("api", "API v1"))
        .expect("publish v1");
    assert_eq!(published.version, 1);

    // B is the consumer (has outbound A).
    ensure_database(&db_b, &id_b);
    let coord_b = Arc::new(DirectorySyncCoordinator::open(&db_b, &id_b).expect("coord b"));
    set_relation(&db_b, &id_a, "outbound", GRANT);

    let mut node_a = TestNode::new(key_a.clone(), Arc::clone(&coord_a));
    node_a.directory.set(&id_b, passive_env(&key_b));
    let mut addr_a = node_a.listen(vec![key_b.public_key().clone()]).await;

    let mut node_b = TestNode::new(key_b.clone(), Arc::clone(&coord_b));
    node_b.directory.set(&id_a, active_env(addr_a, &key_a));
    node_b.manager.start();
    node_b.manager.ensure_connected(&id_a);

    wait_until(
        || {
            coord_b
                .projection(&id_a)
                .map(|projection| projection.is_some_and(|p| p.version == 1))
                .unwrap_or(false)
        },
        "initial full snapshot applied on B",
    )
    .await;
    let projection = coord_b.projection(&id_a).expect("projection").unwrap();
    assert_eq!(projection.entries.len(), 1);
    assert_eq!(projection.entries[0].service.name, "API v1");
    assert_eq!(
        coord_b.sync_status(&id_a).expect("status").state,
        SyncState::Synced
    );
    assert!(coord_b.is_routable(&id_a).expect("routable"));
    // Owner never reports a remote projection for itself and keeps serving only
    // its own publication; B's cache stays source-isolated.
    assert!(format!("{projection:?}").find("18080").is_none());

    // Owner changes shared services (v2) and the session reconnects; B pulls the
    // full snapshot again on the new Ready generation.
    let (_, published2) = coord_a
        .publish_shared("node-a", &snapshot("api", "API v2"))
        .expect("publish v2");
    assert_eq!(published2.version, 2);
    node_a.stop().await;
    let mut node_a = TestNode::new(key_a.clone(), Arc::clone(&coord_a));
    node_a.directory.set(&id_b, passive_env(&key_b));
    addr_a = node_a.listen(vec![key_b.public_key().clone()]).await;
    node_b.directory.set(&id_a, active_env(addr_a, &key_a));
    node_b.manager.refresh_peer(&id_a);

    wait_until(
        || {
            coord_b
                .projection(&id_a)
                .map(|projection| projection.is_some_and(|p| p.version == 2))
                .unwrap_or(false)
        },
        "reconnected session applied v2",
    )
    .await;
    let projection = coord_b.projection(&id_a).expect("projection").unwrap();
    assert_eq!(projection.entries[0].service.name, "API v2");
    assert_eq!(
        coord_b
            .watermark(&id_a)
            .expect("watermark")
            .unwrap()
            .version,
        2
    );

    // Reconnect again with unchanged content: the equal-version full response
    // confirms synced and clears the offline state without a new version.
    node_a.stop().await;
    let mut node_a = TestNode::new(key_a.clone(), Arc::clone(&coord_a));
    node_a.directory.set(&id_b, passive_env(&key_b));
    addr_a = node_a.listen(vec![key_b.public_key().clone()]).await;
    node_b.directory.set(&id_a, active_env(addr_a, &key_a));
    node_b.manager.refresh_peer(&id_a);
    wait_until(
        || {
            node_b
                .manager
                .status(&id_a)
                .is_some_and(|status| matches!(status.state, PeerConnectionState::Ready { .. }))
                && coord_b.sync_status(&id_a).expect("status").state == SyncState::Synced
        },
        "equal-version reconnect confirmed synced",
    )
    .await;
    assert_eq!(
        coord_b
            .watermark(&id_a)
            .expect("watermark")
            .unwrap()
            .version,
        2
    );
    assert_eq!(
        coord_b
            .projection(&id_a)
            .expect("projection")
            .unwrap()
            .version,
        2
    );

    node_b.stop().await;
    node_a.stop().await;
}

fn snapshot2(first: (&str, &str), second: Option<(&str, &str)>) -> RouteSnapshot {
    let mut entries = vec![http_entry(first.0, first.1, "/api/")];
    if let Some((id, name)) = second {
        entries.push(http_entry(id, name, "/metrics/"));
    }
    RouteSnapshot::build(
        1,
        vec![ServiceGroup {
            group_id: "g".to_owned(),
            name: "Group".to_owned(),
            visibility: Visibility::Shared,
            enabled: true,
            health_check: None,
            entries,
        }],
    )
    .expect("snapshot")
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn owner_pushes_online_changes_until_empty_snapshot_on_same_generation() {
    let temp = tempfile::tempdir().expect("temp");
    let db_a = temp.path().join("a.sqlite");
    let db_b = temp.path().join("b.sqlite");
    let key_a = NodeKeypair::generate().expect("key a");
    let key_b = NodeKeypair::generate().expect("key b");
    let id_a = key_a.node_id();
    let id_b = key_b.node_id();

    ensure_database(&db_a, &id_a);
    let coord_a = Arc::new(DirectorySyncCoordinator::open(&db_a, &id_a).expect("coord a"));
    set_relation(&db_a, &id_b, "inbound", GRANT);
    let (_, published) = coord_a
        .publish_shared("node-a", &snapshot("api", "API v1"))
        .expect("publish v1");
    assert_eq!(published.version, 1);

    ensure_database(&db_b, &id_b);
    let coord_b = Arc::new(DirectorySyncCoordinator::open(&db_b, &id_b).expect("coord b"));
    set_relation(&db_b, &id_a, "outbound", GRANT);

    let mut node_a = TestNode::new(key_a.clone(), Arc::clone(&coord_a));
    node_a.directory.set(&id_b, passive_env(&key_b));
    let addr_a = node_a.listen(vec![key_b.public_key().clone()]).await;

    let mut node_b = TestNode::new(key_b.clone(), Arc::clone(&coord_b));
    node_b.directory.set(&id_a, active_env(addr_a, &key_a));
    node_b.manager.start();
    node_b.manager.ensure_connected(&id_a);

    wait_until(
        || {
            coord_b
                .projection(&id_a)
                .map(|projection| projection.is_some_and(|p| p.version == 1))
                .unwrap_or(false)
        },
        "initial snapshot applied on B",
    )
    .await;
    let ready_generation = match node_b.manager.status(&id_a).map(|status| status.state) {
        Some(PeerConnectionState::Ready { generation, .. }) => generation,
        other => panic!("expected Ready session, got {other:?}"),
    };

    // Same Ready generation from here on: the consumer does not request
    // anything; the owner pushes each persisted publication version.
    let (outcome, published) = coord_a
        .publish_shared(
            "node-a",
            &snapshot2(("api", "API v2"), Some(("metrics", "Metrics"))),
        )
        .expect("publish v2 add");
    assert!(matches!(
        outcome,
        nexcab_daemon::directory_sync::PublishOutcome::Published { version: 2, .. }
    ));
    assert_eq!(published.version, 2);
    wait_until(
        || {
            coord_b
                .projection(&id_a)
                .map(|projection| {
                    projection.is_some_and(|p| p.version == 2 && p.entries.len() == 2)
                })
                .unwrap_or(false)
        },
        "pushed add converged on B",
    )
    .await;
    let projection = coord_b.projection(&id_a).expect("projection").unwrap();
    assert_eq!(projection.entries[1].service.name, "Metrics");

    let (outcome, published) = coord_a
        .publish_shared(
            "node-a",
            &snapshot2(("api", "API v3"), Some(("metrics", "Metrics"))),
        )
        .expect("publish v3 modify");
    assert!(matches!(
        outcome,
        nexcab_daemon::directory_sync::PublishOutcome::Published { version: 3, .. }
    ));
    assert_eq!(published.version, 3);
    wait_until(
        || {
            coord_b
                .projection(&id_a)
                .map(|projection| {
                    projection.is_some_and(|p| {
                        p.version == 3
                            && p.entries.iter().any(|entry| entry.service.name == "API v3")
                    })
                })
                .unwrap_or(false)
        },
        "pushed modify converged on B",
    )
    .await;

    // Remove the last shared service: empty snapshot clears the projection but
    // keeps the watermark.
    let (outcome, published) = coord_a
        .publish_shared(
            "node-a",
            &RouteSnapshot::build(1, Vec::new()).expect("empty"),
        )
        .expect("publish v4 empty");
    assert!(matches!(
        outcome,
        nexcab_daemon::directory_sync::PublishOutcome::Published { version: 4, .. }
    ));
    assert!(published.snapshot.entries.is_empty());
    assert!(published.version == 4);
    wait_until(
        || {
            coord_b
                .watermark(&id_a)
                .map(|watermark| watermark.is_some_and(|w| w.version == 4))
                .unwrap_or(false)
        },
        "pushed empty snapshot converged on B",
    )
    .await;
    assert!(coord_b.projection(&id_a).expect("projection").is_none());
    let status = coord_b.sync_status(&id_a).expect("status");
    assert_eq!(status.state, SyncState::Synced);
    assert_eq!(status.projection_version, None);
    assert_eq!(status.watermark.as_ref().unwrap().version, 4);

    // The whole push sequence stayed on the same Ready generation; no reconnect
    // or consumer-initiated pull happened.
    match node_b.manager.status(&id_a).map(|status| status.state) {
        Some(PeerConnectionState::Ready { generation, .. }) => {
            assert_eq!(generation, ready_generation)
        }
        other => panic!("expected the same Ready session, got {other:?}"),
    }

    node_b.stop().await;
    node_a.stop().await;
}

fn directory_entry(entry_id: &str, name: &str, endpoint: &str) -> DirectoryEntry {
    DirectoryEntry {
        service: ServiceSummary {
            entry_id: entry_id.to_owned(),
            name: name.to_owned(),
            endpoint_type: EndpointType::HttpPath,
            endpoint: Some(endpoint.to_owned()),
            group_id: "g".to_owned(),
            group_name: "Group".to_owned(),
        },
        status: ServiceStatus::Unknown,
        last_updated: 0,
    }
}

fn write_local_publication(path: &Path, node_id: &str, version: u64, entries: Vec<DirectoryEntry>) {
    let update = DirectoryUpdate {
        node_id: node_id.to_owned(),
        node_name: "node-a".to_owned(),
        version,
        entries,
        grant_id: None,
    };
    let digest = content_digest(&update);
    let encoded =
        encode_inner_message(&NodeMessage::DirectoryUpdate(update)).expect("encode snapshot");
    let connection = Connection::open(path).expect("open owner db");
    connection
        .execute(
            "UPDATE local_directory_publications \
             SET version = ?1, digest = ?2, snapshot = ?3 WHERE node_id = ?4",
            params![version as i64, digest, encoded, node_id],
        )
        .expect("restore owner publication row");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn reconnect_after_owner_version_rollback_logs_sanitized_diagnostic() {
    let temp = tempfile::tempdir().expect("temp");
    let db_a = temp.path().join("a.sqlite");
    let db_b = temp.path().join("b.sqlite");
    let key_a = NodeKeypair::generate().expect("key a");
    let key_b = NodeKeypair::generate().expect("key b");
    let id_a = key_a.node_id();
    let id_b = key_b.node_id();

    ensure_database(&db_a, &id_a);
    let coord_a = Arc::new(DirectorySyncCoordinator::open(&db_a, &id_a).expect("coord a"));
    set_relation(&db_a, &id_b, "inbound", GRANT);
    coord_a
        .publish_shared("node-a", &snapshot("api", "API v1"))
        .expect("publish v1");

    ensure_database(&db_b, &id_b);
    let coord_b = Arc::new(DirectorySyncCoordinator::open(&db_b, &id_b).expect("coord b"));
    set_relation(&db_b, &id_a, "outbound", GRANT);

    let mut node_a = TestNode::new(key_a.clone(), Arc::clone(&coord_a));
    node_a.directory.set(&id_b, passive_env(&key_b));
    let mut addr_a = node_a.listen(vec![key_b.public_key().clone()]).await;

    let mut node_b = TestNode::new(key_b.clone(), Arc::clone(&coord_b));
    node_b.directory.set(&id_a, active_env(addr_a, &key_a));
    node_b.manager.start();
    node_b.manager.ensure_connected(&id_a);
    wait_until(
        || {
            coord_b
                .projection(&id_a)
                .map(|projection| projection.is_some_and(|p| p.version == 1))
                .unwrap_or(false)
        },
        "initial v1 synced on B",
    )
    .await;

    // Publisher advances to v3 through online pushes on the same generation.
    coord_a
        .publish_shared(
            "node-a",
            &snapshot2(("api", "API v2"), Some(("metrics", "Metrics"))),
        )
        .expect("publish v2");
    wait_until(
        || {
            coord_b
                .watermark(&id_a)
                .map(|watermark| watermark.is_some_and(|w| w.version == 2))
                .unwrap_or(false)
        },
        "v2 pushed",
    )
    .await;
    coord_a
        .publish_shared(
            "node-a",
            &snapshot2(("api", "API v3"), Some(("metrics", "Metrics"))),
        )
        .expect("publish v3");
    wait_until(
        || {
            coord_b
                .watermark(&id_a)
                .map(|watermark| watermark.is_some_and(|w| w.version == 3))
                .unwrap_or(false)
        },
        "v3 pushed",
    )
    .await;
    assert_eq!(coord_b.watermark(&id_a).expect("wm").unwrap().version, 3);

    // Owner loses/restores its database: its full publication version drops
    // below B's durable watermark. Reconnect leads to a full resync response
    // carrying the lower version.
    node_a.stop().await;
    write_local_publication(
        &db_a,
        &id_a,
        2,
        vec![directory_entry("api", "API v2 restored", "/api/")],
    );
    let mut node_a = TestNode::new(key_a.clone(), Arc::clone(&coord_a));
    node_a.directory.set(&id_b, passive_env(&key_b));
    addr_a = node_a.listen(vec![key_b.public_key().clone()]).await;
    node_b.directory.set(&id_a, active_env(addr_a, &key_a));
    node_b.manager.refresh_peer(&id_a);

    wait_until(
        || coord_b.sync_status(&id_a).expect("status").state == SyncState::RollbackBlocked,
        "rollback diagnostic blocked routing",
    )
    .await;
    let status = coord_b.sync_status(&id_a).expect("status");
    assert_eq!(status.watermark.as_ref().unwrap().version, 3);
    assert_eq!(status.projection_version, Some(3));
    let diagnostic = status.rollback.expect("rollback diagnostic");
    assert_eq!(diagnostic.local_watermark_version, 3);
    assert_eq!(diagnostic.received_version, 2);
    assert!(!coord_b.is_routable(&id_a).expect("not routable"));

    // Sanitized operator diagnostic is written through the peer log sink and
    // contains no grant id, upstream address or service details.
    wait_until(
        || {
            node_b
                .log_lines()
                .iter()
                .any(|line| line.contains("directory_version_rollback"))
        },
        "rollback log line",
    )
    .await;
    let lines = node_b.log_lines();
    let rollback_line = lines
        .iter()
        .find(|line| line.contains("directory_version_rollback"))
        .expect("rollback log line");
    assert!(rollback_line.contains(&format!("peer {id_a}")));
    assert!(rollback_line.contains("local_watermark=3"));
    assert!(rollback_line.contains("received=2"));
    println!("SANITIZED_ROLLBACK_DIAGNOSTIC: {rollback_line}");
    assert!(rollback_line.contains("action=manual_recovery_required"));
    assert!(rollback_line.contains("cached_projection=offline_unroutable"));
    for sensitive in [GRANT, "18080", "18081", "Metrics", "/api/", "/metrics/"] {
        assert!(
            !rollback_line.contains(sensitive),
            "diagnostic must stay sanitized, found {sensitive:?} in {rollback_line}"
        );
    }

    // Manual recovery restores the owner version; the reconnected full
    // response with the equal watermark version and content re-enables synced
    // routing.
    node_a.stop().await;
    write_local_publication(
        &db_a,
        &id_a,
        3,
        vec![
            directory_entry("api", "API v3", "/api/"),
            directory_entry("metrics", "Metrics", "/metrics/"),
        ],
    );
    let mut node_a = TestNode::new(key_a.clone(), Arc::clone(&coord_a));
    node_a.directory.set(&id_b, passive_env(&key_b));
    addr_a = node_a.listen(vec![key_b.public_key().clone()]).await;
    node_b.directory.set(&id_a, active_env(addr_a, &key_a));
    node_b.manager.refresh_peer(&id_a);
    wait_until(
        || {
            let status = coord_b.sync_status(&id_a).expect("status");
            status.state == SyncState::Synced
                && status.rollback.is_none()
                && coord_b.is_routable(&id_a).unwrap_or(false)
        },
        "manual recovery re-enabled routing",
    )
    .await;
    assert_eq!(coord_b.watermark(&id_a).expect("wm").unwrap().version, 3);

    node_b.stop().await;
    node_a.stop().await;
}

const GRANT_AB: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const GRANT_BA: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn mutual_outbound_grants_sync_both_sides_within_pull_deadline() {
    let temp = tempfile::tempdir().expect("temp");
    let db_a = temp.path().join("a.sqlite");
    let db_b = temp.path().join("b.sqlite");
    let key_a = NodeKeypair::generate().expect("key a");
    let key_b = NodeKeypair::generate().expect("key b");
    let id_a = key_a.node_id();
    let id_b = key_b.node_id();

    // Mutual authorization with one distinct grant per direction.
    // B -> A edge: B outbound(A)=GRANT_BA, A inbound(B)=GRANT_BA.
    // A -> B edge: A outbound(B)=GRANT_AB, B inbound(A)=GRANT_AB.
    ensure_database(&db_a, &id_a);
    let coord_a = Arc::new(DirectorySyncCoordinator::open(&db_a, &id_a).expect("coord a"));
    set_relation(&db_a, &id_b, "inbound", GRANT_BA);
    set_relation(&db_a, &id_b, "outbound", GRANT_AB);
    coord_a
        .publish_shared("node-a", &snapshot("a_api", "A API"))
        .expect("publish A");

    ensure_database(&db_b, &id_b);
    let coord_b = Arc::new(DirectorySyncCoordinator::open(&db_b, &id_b).expect("coord b"));
    set_relation(&db_b, &id_a, "outbound", GRANT_BA);
    set_relation(&db_b, &id_a, "inbound", GRANT_AB);
    coord_b
        .publish_shared("node-b", &snapshot("b_api", "B API"))
        .expect("publish B");

    let mut node_a = TestNode::new(key_a.clone(), Arc::clone(&coord_a));
    node_a.directory.set(&id_b, passive_env(&key_b));
    let addr_a = node_a.listen(vec![key_b.public_key().clone()]).await;

    let mut node_b = TestNode::new(key_b.clone(), Arc::clone(&coord_b));
    node_b.directory.set(&id_a, active_env(addr_a, &key_a));
    node_b.manager.start();
    node_b.manager.ensure_connected(&id_a);

    // Both sides must finish their first Ready pull well before the pull
    // deadline (10 seconds) without any subsequent change triggering it.
    let start = tokio::time::Instant::now();
    let bound = Duration::from_secs(3);
    loop {
        let a_has_b = coord_a
            .projection(&id_b)
            .map(|projection| projection.is_some_and(|p| p.version == 1))
            .unwrap_or(false);
        let b_has_a = coord_b
            .projection(&id_a)
            .map(|projection| projection.is_some_and(|p| p.version == 1))
            .unwrap_or(false);
        if a_has_b && b_has_a {
            break;
        }
        assert!(
            start.elapsed() < bound,
            "mutual initial pull did not converge before pull deadline (a_has_b={a_has_b}, b_has_a={b_has_a}) a_status={:?} b_status={:?} a_logs={:?} b_logs={:?}",
            coord_a.sync_status(&id_b),
            coord_b.sync_status(&id_a),
            node_a.log_lines(),
            node_b.log_lines()
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    let a_projection = coord_a.projection(&id_b).expect("A projection").unwrap();
    assert_eq!(a_projection.entries[0].service.name, "B API");
    let b_projection = coord_b.projection(&id_a).expect("B projection").unwrap();
    assert_eq!(b_projection.entries[0].service.name, "A API");
    assert!(coord_a.is_routable(&id_b).expect("A routable"));
    assert!(coord_b.is_routable(&id_a).expect("B routable"));

    // Reconnect at new Ready generations: both sides re-pull within the bound.
    node_a.stop().await;
    let mut node_a = TestNode::new(key_a.clone(), Arc::clone(&coord_a));
    node_a.directory.set(&id_b, passive_env(&key_b));
    let addr_a = node_a.listen(vec![key_b.public_key().clone()]).await;
    node_b.directory.set(&id_a, active_env(addr_a, &key_a));
    node_b.manager.refresh_peer(&id_a);
    let start = tokio::time::Instant::now();
    loop {
        let a_synced = coord_a.sync_status(&id_b).expect("A status").state == SyncState::Synced;
        let b_synced = coord_b.sync_status(&id_a).expect("B status").state == SyncState::Synced;
        let generations_ready = matches!(
            node_b.manager.status(&id_a).map(|s| s.state),
            Some(PeerConnectionState::Ready { generation, .. }) if generation >= 2
        );
        if a_synced && b_synced && generations_ready {
            break;
        }
        assert!(
            start.elapsed() < bound,
            "mutual reconnect pull did not converge before pull deadline (a_synced={a_synced}, b_synced={b_synced})"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }

    node_b.stop().await;
    node_a.stop().await;
}
