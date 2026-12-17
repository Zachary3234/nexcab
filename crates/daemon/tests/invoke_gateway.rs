//! CAB-014 cross-node HTTP gateway integration tests over real SSH sessions:
//! entry routing, owner re-verification, streaming, error mapping, budget
//! overload and cancellation cleanup.

use std::collections::BTreeMap;
use std::fs;
use std::net::SocketAddr;
use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use nexcab_daemon::config::NodeMode;
use nexcab_daemon::directory_sync::DirectorySyncCoordinator;
use nexcab_daemon::gateway::RegistryRouteSource;
use nexcab_daemon::invoke::{DEFAULT_ACCEPT_TIMEOUT, InvocationCoordinator, InvocationLimits};
use nexcab_daemon::peer::{
    DialCredential, PeerConnectionState, PeerDirectory, PeerEnvironment, PeerManager,
    PeerRuntimeConfig,
};
use nexcab_daemon::services::ServiceRegistry;
use nexcab_daemon::session::{HandshakeConfig, SessionDispatcher};
use nexcab_gateway::{GatewayServer, RemoteNodeRouter};
use nexcab_protocol::node_message::{NodeMessage, ServiceInvoke, ServiceRejectCode};
use nexcab_protocol::version::CapabilityMap;
use nexcab_transport::{NodeKeypair, PublicKey, ServerConfig, TransportListener};
use rusqlite::{Connection, params};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;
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

fn set_relation_state(path: &Path, peer: &str, direction: &str, state: &str) {
    let connection = Connection::open(path).expect("open db");
    connection
        .execute(
            "UPDATE relations SET state = ?3 WHERE peer = ?1 AND direction = ?2",
            params![peer, direction, state],
        )
        .expect("update relation state");
}

struct UpstreamRecord {
    target: String,
    host: String,
}

struct TestUpstream {
    addr: SocketAddr,
    requests: Arc<Mutex<Vec<UpstreamRecord>>>,
    closed_streams: Arc<AtomicUsize>,
}

impl TestUpstream {
    async fn start() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind upstream");
        let addr = listener.local_addr().expect("upstream addr");
        let requests = Arc::new(Mutex::new(Vec::new()));
        let closed_streams = Arc::new(AtomicUsize::new(0));
        let requests_clone = Arc::clone(&requests);
        let closed_clone = Arc::clone(&closed_streams);
        tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = listener.accept().await else {
                    break;
                };
                let requests = Arc::clone(&requests_clone);
                let closed = Arc::clone(&closed_clone);
                tokio::spawn(async move {
                    handle_upstream(stream, requests, closed).await;
                });
            }
        });
        Self {
            addr,
            requests,
            closed_streams,
        }
    }

    fn url(&self) -> String {
        format!("http://127.0.0.1:{}", self.addr.port())
    }

    fn request_count(&self) -> usize {
        self.requests.lock().expect("requests").len()
    }
}

async fn handle_upstream(
    mut stream: TcpStream,
    requests: Arc<Mutex<Vec<UpstreamRecord>>>,
    closed: Arc<AtomicUsize>,
) {
    let mut head = Vec::new();
    let pending_body;
    let mut temp = [0u8; 1024];
    loop {
        if let Some(position) = head.windows(4).position(|window| window == b"\r\n\r\n") {
            pending_body = head[position + 4..].to_vec();
            head.truncate(position);
            break;
        }
        let read = match stream.read(&mut temp).await {
            Ok(0) | Err(_) => return,
            Ok(read) => read,
        };
        head.extend_from_slice(&temp[..read]);
        if head.len() > 64 * 1024 {
            return;
        }
    }
    let text = String::from_utf8_lossy(&head).into_owned();
    let mut lines = text.lines();
    let first = lines.next().unwrap_or_default();
    let target = first.split(' ').nth(1).unwrap_or("").to_owned();
    let mut host = String::new();
    let mut content_length = 0usize;
    for line in lines {
        if let Some((name, value)) = line.split_once(':') {
            let name = name.trim().to_ascii_lowercase();
            if name == "host" {
                host = value.trim().to_owned();
            } else if name == "content-length" {
                content_length = value.trim().parse().unwrap_or(0);
            }
        }
    }
    let mut body = pending_body;
    if body.len() > content_length {
        body.truncate(content_length);
    }
    if body.len() < content_length {
        let remaining = content_length - body.len();
        let mut rest = vec![0u8; remaining];
        if stream.read_exact(&mut rest).await.is_err() {
            return;
        }
        body.extend_from_slice(&rest);
    }
    requests.lock().expect("requests").push(UpstreamRecord {
        target: target.clone(),
        host,
    });

    if target.starts_with("/v1/slow") {
        let _ = stream
            .write_all(
                b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n9\r\ndata: one\r\n",
            )
            .await;
        let _ = stream.flush().await;
        for _ in 0..100 {
            tokio::time::sleep(Duration::from_millis(50)).await;
            if stream.write_all(b"9\r\ndata: two\r\n").await.is_err() {
                closed.fetch_add(1, Ordering::SeqCst);
                return;
            }
            let _ = stream.flush().await;
        }
        let _ = stream.write_all(b"0\r\n\r\n").await;
        return;
    }
    if target.starts_with("/v1/sse") {
        let _ = stream
            .write_all(
                b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n9\r\ndata: one\r\n",
            )
            .await;
        let _ = stream.flush().await;
        tokio::time::sleep(Duration::from_millis(250)).await;
        let _ = stream.write_all(b"9\r\ndata: two\r\n0\r\n\r\n").await;
        let _ = stream.flush().await;
        return;
    }
    if target.starts_with("/v1/silent") {
        // Accept the request and never send a response; detect client close.
        let mut probe = [0u8; 1];
        loop {
            match tokio::time::timeout(Duration::from_millis(100), stream.read(&mut probe)).await {
                Ok(Ok(0)) | Ok(Err(_)) => {
                    closed.fetch_add(1, Ordering::SeqCst);
                    return;
                }
                Ok(Ok(_)) => {}
                Err(_) => {}
            }
        }
    }
    if target.starts_with("/v1/stallbody") {
        let _ = stream
            .write_all(
                b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n9\r\ndata: one\r\n",
            )
            .await;
        let _ = stream.flush().await;
        let mut probe = [0u8; 1];
        loop {
            match tokio::time::timeout(Duration::from_millis(100), stream.read(&mut probe)).await {
                Ok(Ok(0)) | Ok(Err(_)) => {
                    closed.fetch_add(1, Ordering::SeqCst);
                    return;
                }
                Ok(Ok(_)) => {}
                Err(_) => {}
            }
        }
    }
    if target.starts_with("/v1/trickle") {
        let _ = stream
            .write_all(
                b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n",
            )
            .await;
        let _ = stream.flush().await;
        for index in 0..6 {
            let chunk = format!("data: tick{index}\n");
            let frame = format!("{:x}\r\n{}\r\n", chunk.len(), chunk);
            tokio::time::sleep(Duration::from_millis(100)).await;
            if stream.write_all(frame.as_bytes()).await.is_err() {
                closed.fetch_add(1, Ordering::SeqCst);
                return;
            }
            let _ = stream.flush().await;
        }
        let _ = stream.write_all(b"0\r\n\r\n").await;
        let _ = stream.flush().await;
        return;
    }
    if target.starts_with("/v1/fail503") {
        let body = b"upstream-says-no";
        let response = format!(
            "HTTP/1.1 503 Service Unavailable\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            body.len()
        );
        let _ = stream.write_all(response.as_bytes()).await;
        let _ = stream.write_all(body).await;
        let _ = stream.flush().await;
        return;
    }
    let body = format!("echo:{}:{}", target, body.len());
    let response = format!(
        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        body.len(),
        body
    );
    let _ = stream.write_all(response.as_bytes()).await;
    let _ = stream.flush().await;
}

struct TestNode {
    keypair: NodeKeypair,
    manager: PeerManager,
    listener: Option<JoinHandle<()>>,
}

impl TestNode {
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

#[allow(dead_code)]
struct Harness {
    _temp: tempfile::TempDir,
    id_a: String,
    id_b: String,
    db_a: std::path::PathBuf,
    db_b: std::path::PathBuf,
    upstream: TestUpstream,
    registry_a: Arc<ServiceRegistry>,
    coord_a: Arc<DirectorySyncCoordinator>,
    coord_b: Arc<DirectorySyncCoordinator>,
    invoke_a: Arc<InvocationCoordinator>,
    invoke_b: Arc<InvocationCoordinator>,
    node_a: TestNode,
    node_b: TestNode,
    gateway_addr: SocketAddr,
    gateway_shutdown: watch::Sender<bool>,
}

fn group_toml(entry_id: &str, endpoint: &str, upstream: &str, visibility: &str) -> String {
    format!(
        "name = \"Group {entry_id}\"\nvisibility = \"{visibility}\"\n[[entries]]\nid = \"{entry_id}\"\nendpoint_type = \"http_path\"\nendpoint = \"{endpoint}\"\nupstream = \"{upstream}\"\n"
    )
}

struct HarnessOptions {
    upstream_override: Option<String>,
    limits: InvocationLimits,
}

impl Default for HarnessOptions {
    fn default() -> Self {
        Self {
            upstream_override: None,
            limits: InvocationLimits {
                accept_timeout: DEFAULT_ACCEPT_TIMEOUT,
                ..InvocationLimits::default()
            },
        }
    }
}

async fn start_harness(options: HarnessOptions) -> Harness {
    let temp = tempfile::tempdir().expect("temp");
    let db_a = temp.path().join("a.sqlite");
    let db_b = temp.path().join("b.sqlite");
    let key_a = NodeKeypair::generate().expect("key a");
    let key_b = NodeKeypair::generate().expect("key b");
    let id_a = key_a.node_id();
    let id_b = key_b.node_id();

    let upstream = TestUpstream::start().await;
    let upstream_url = options.upstream_override.unwrap_or_else(|| upstream.url());

    let services_a = temp.path().join("services-a");
    fs::create_dir(&services_a).expect("services a");
    let (registry_a, _consumer_a) = ServiceRegistry::open(&services_a, 8).expect("registry a");
    registry_a
        .add_group("v1", &group_toml("api", "/v1/", &upstream_url, "shared"))
        .expect("add shared group");
    registry_a
        .add_group("v2", &group_toml("other", "/v2/", &upstream_url, "shared"))
        .expect("add second shared group");

    let services_b = temp.path().join("services-b");
    fs::create_dir(&services_b).expect("services b");
    let (registry_b, _consumer_b) = ServiceRegistry::open(&services_b, 8).expect("registry b");

    let registry_a = Arc::new(registry_a);
    let registry_b = Arc::new(registry_b);

    let coord_a = Arc::new(DirectorySyncCoordinator::open(&db_a, &id_a).expect("coord a"));
    let coord_b = Arc::new(DirectorySyncCoordinator::open(&db_b, &id_b).expect("coord b"));
    set_relation(&db_a, &id_b, "inbound", GRANT);
    set_relation(&db_b, &id_a, "outbound", GRANT);
    coord_a
        .publish_shared("node-a", &registry_a.current_snapshot())
        .expect("publish");

    let invoke_a = Arc::new(InvocationCoordinator::with_limits(
        &id_a,
        Arc::clone(&coord_a),
        Arc::clone(&registry_a),
        options.limits.clone(),
    ));
    let no_progress_timeout = options.limits.no_progress_timeout;
    let invoke_b = Arc::new(InvocationCoordinator::with_limits(
        &id_b,
        Arc::clone(&coord_b),
        Arc::clone(&registry_b),
        options.limits,
    ));

    let dir_a = TestDirectory::new();
    let dir_b = TestDirectory::new();
    let manager_a = PeerManager::new_with_coordinators(
        id_a.clone(),
        key_a.clone(),
        dispatcher(&id_a),
        dir_a.clone(),
        runtime_config(),
        None,
        Some(Arc::clone(&coord_a)),
        None,
    );
    manager_a.attach_invocation(Arc::clone(&invoke_a));
    invoke_a.attach_peer_manager(&manager_a);
    let manager_b = PeerManager::new_with_coordinators(
        id_b.clone(),
        key_b.clone(),
        dispatcher(&id_b),
        dir_b.clone(),
        runtime_config(),
        None,
        Some(Arc::clone(&coord_b)),
        None,
    );
    manager_b.attach_invocation(Arc::clone(&invoke_b));
    invoke_b.attach_peer_manager(&manager_b);

    let mut node_a = TestNode {
        keypair: key_a.clone(),
        manager: manager_a,
        listener: None,
    };
    let node_b = TestNode {
        keypair: key_b.clone(),
        manager: manager_b,
        listener: None,
    };

    dir_a.set(
        &id_b,
        PeerEnvironment {
            mode: NodeMode::Passive,
            has_active_grant: true,
            addresses: Vec::new(),
            credential: Some(DialCredential::PublicKey(key_b.public_key().clone())),
        },
    );
    let addr_a = node_a.listen(vec![key_b.public_key().clone()]).await;
    dir_b.set(
        &id_a,
        PeerEnvironment {
            mode: NodeMode::Active,
            has_active_grant: true,
            addresses: vec![addr_a],
            credential: Some(DialCredential::PublicKey(key_a.public_key().clone())),
        },
    );
    node_b.manager.start();
    node_b.manager.ensure_connected(&id_a);

    wait_until(
        || {
            matches!(
                node_b.manager.status(&id_a).map(|status| status.state),
                Some(PeerConnectionState::Ready { .. })
            ) && coord_b.is_routable(&id_a).unwrap_or(false)
        },
        "session ready and directory projection synced",
    )
    .await;

    let routes = Arc::new(RegistryRouteSource::new(Arc::clone(&registry_b), None));
    let router: Arc<dyn RemoteNodeRouter> = invoke_b.clone();
    let server = Arc::new(
        GatewayServer::new(routes)
            .with_remote_router(router)
            .with_remote_no_progress_timeout(no_progress_timeout),
    );
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind gateway");
    let gateway_addr = listener.local_addr().expect("gateway addr");
    let (gateway_shutdown, shutdown_rx) = watch::channel(false);
    tokio::spawn(async move {
        let _ = server.serve_listener(listener, shutdown_rx).await;
    });

    Harness {
        _temp: temp,
        id_a,
        id_b,
        db_a,
        db_b,
        upstream,
        registry_a,
        coord_a,
        coord_b,
        invoke_a,
        invoke_b,
        node_a,
        node_b,
        gateway_addr,
        gateway_shutdown,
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

async fn http_request(addr: SocketAddr, raw: &[u8]) -> Vec<u8> {
    let mut stream = TcpStream::connect(addr).await.expect("connect gateway");
    stream.write_all(raw).await.expect("write request");
    stream.flush().await.expect("flush request");
    let mut response = Vec::new();
    let _ = tokio::time::timeout(Duration::from_secs(10), stream.read_to_end(&mut response)).await;
    response
}

#[allow(clippy::let_and_return)]
fn simple_get(addr: SocketAddr, target: &str) -> impl std::future::Future<Output = (u16, String)> {
    let raw = format!("GET {target} HTTP/1.1\r\nHost: gateway.test\r\nConnection: close\r\n\r\n");
    async move {
        let response = http_request(addr, raw.as_bytes()).await;
        let text = String::from_utf8_lossy(&response).into_owned();
        let (head, body) = text.split_once("\r\n\r\n").unwrap_or((text.as_str(), ""));
        let status = head
            .lines()
            .next()
            .and_then(|line| line.split(' ').nth(1))
            .and_then(|value| value.parse().ok())
            .unwrap_or(0);
        (status, body.to_owned())
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cross_node_routing_forwards_matching_entry_and_preserves_path_and_query() {
    let mut harness = start_harness(HarnessOptions::default()).await;
    let target = format!("/api/node:{}/v1/echo?k=1&k=2", harness.id_a);
    let response = http_request(
        harness.gateway_addr,
        format!("GET {target} HTTP/1.1\r\nHost: gateway.test\r\nConnection: close\r\n\r\n")
            .as_bytes(),
    )
    .await;
    let text = String::from_utf8_lossy(&response).into_owned();
    assert!(text.starts_with("HTTP/1.1 200"), "response: {text}");
    assert!(text.contains("echo:/v1/echo?k=1&k=2:0"), "response: {text}");
    {
        let records = harness.upstream.requests.lock().expect("requests");
        assert_eq!(records.len(), 1);
        assert_eq!(records[0].target, "/v1/echo?k=1&k=2");
        assert_eq!(
            records[0].host,
            format!("127.0.0.1:{}", harness.upstream.addr.port())
        );
    }

    // Display-name reference resolves to the same owner node.
    let (status, body) = simple_get(harness.gateway_addr, "/api/node:node-a/v1/echo").await;
    assert_eq!(status, 200, "body: {body}");
    assert!(body.contains("echo:/v1/echo:0"));

    // Unknown path on the known node: 404 without touching upstream.
    let before = harness.upstream.request_count();
    let (status, _) = simple_get(harness.gateway_addr, "/api/node:node-a/unknown").await;
    assert_eq!(status, 404);
    assert_eq!(harness.upstream.request_count(), before);

    // Unknown node reference: 404 without touching upstream.
    let (status, _) = simple_get(harness.gateway_addr, "/api/node:missing/v1/echo").await;
    assert_eq!(status, 404);
    assert_eq!(harness.upstream.request_count(), before);

    harness.gateway_shutdown.send(true).ok();
    harness.node_b.stop().await;
    harness.node_a.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn owner_reverifies_registered_entry_and_grant_on_every_call() {
    let mut harness = start_harness(HarnessOptions::default()).await;
    let target = format!("/api/node:{}/v1/echo", harness.id_a);

    // Baseline call succeeds and reaches the upstream.
    let (status, _) = simple_get(harness.gateway_addr, &target).await;
    assert_eq!(status, 200);
    assert_eq!(harness.upstream.request_count(), 1);

    // Owner makes the entry private: the stale entry-side projection still
    // matches, but the owner re-verification rejects with unauthorized (403).
    harness
        .registry_a
        .update_group(
            "v1",
            &group_toml("api", "/v1/", &harness.upstream.url(), "local"),
        )
        .expect("make group local");
    let (status, body) = simple_get(harness.gateway_addr, &target).await;
    assert_eq!(status, 403, "body: {body}");
    assert_eq!(
        harness.upstream.request_count(),
        1,
        "rejected call must not reach upstream"
    );

    // Restore shared visibility, then remove the registered entry entirely.
    harness
        .registry_a
        .update_group(
            "v1",
            &group_toml("api", "/v1/", &harness.upstream.url(), "shared"),
        )
        .expect("restore shared");
    let (status, _) = simple_get(harness.gateway_addr, &target).await;
    assert_eq!(status, 200);
    assert_eq!(harness.upstream.request_count(), 2);

    harness.registry_a.remove_group("v1").expect("remove group");
    let (status, body) = simple_get(harness.gateway_addr, &target).await;
    assert_eq!(status, 404, "body: {body}");
    assert_eq!(
        harness.upstream.request_count(),
        2,
        "deregistered call must not reach upstream"
    );

    harness
        .registry_a
        .add_group(
            "v1",
            &group_toml("api", "/v1/", &harness.upstream.url(), "shared"),
        )
        .expect("restore group");
    let (status, _) = simple_get(harness.gateway_addr, &target).await;
    assert_eq!(status, 200);
    assert_eq!(harness.upstream.request_count(), 3);

    // Revoke the owner inbound relation: the grant no longer matches.
    set_relation_state(&harness.db_a, &harness.id_b, "inbound", "revoked");
    let (status, body) = simple_get(harness.gateway_addr, &target).await;
    assert_eq!(status, 403, "body: {body}");
    assert_eq!(
        harness.upstream.request_count(),
        3,
        "revoked grant must not reach upstream"
    );

    // Restore the relation but present a different (stale/other) grant id from
    // the entry side; the owner compares against its current active grant.
    set_relation_state(&harness.db_a, &harness.id_b, "inbound", "active");
    let other_grant = "a".repeat(64);
    set_relation(&harness.db_b, &harness.id_a, "outbound", &other_grant);
    let (status, body) = simple_get(harness.gateway_addr, &target).await;
    assert_eq!(status, 403, "body: {body}");
    assert_eq!(
        harness.upstream.request_count(),
        3,
        "mismatched grant must not reach upstream"
    );

    set_relation(&harness.db_b, &harness.id_a, "outbound", GRANT);
    let (status, _) = simple_get(harness.gateway_addr, &target).await;
    assert_eq!(status, 200);
    assert_eq!(harness.upstream.request_count(), 4);

    harness.gateway_shutdown.send(true).ok();
    harness.node_b.stop().await;
    harness.node_a.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn raw_channel_path_mismatch_returns_400_and_unknown_grant_rejects() {
    let mut harness = start_harness(HarnessOptions::default()).await;
    let generation = harness
        .node_b
        .manager
        .current_generation(&harness.id_a)
        .expect("ready generation");

    // Unknown grant: one-time reject before any HTTP bytes flow.
    let mut stream = harness
        .node_b
        .manager
        .open_invoke_stream(
            &harness.id_a,
            generation,
            ServiceInvoke {
                service_path: "/v1/".to_owned(),
                grant_id: Some("b".repeat(64)),
            },
        )
        .await
        .expect("open business stream");
    let (message, _) = nexcab_daemon::session::read_node_message(&mut stream)
        .await
        .expect("read reply")
        .expect("message");
    match message {
        NodeMessage::ServiceReject(reject) => {
            assert_eq!(reject.code, ServiceRejectCode::Unauthorized)
        }
        other => panic!("expected service.reject, got {other:?}"),
    }
    let _ = stream.shutdown().await;
    assert_eq!(harness.upstream.request_count(), 0);

    // Admitted registered path /v1/ followed by an HTTP request for a
    // different URI path must be rejected with HTTP 400 by the owner.
    let mut stream = harness
        .node_b
        .manager
        .open_invoke_stream(
            &harness.id_a,
            generation,
            ServiceInvoke {
                service_path: "/v1/".to_owned(),
                grant_id: Some(GRANT.to_owned()),
            },
        )
        .await
        .expect("open business stream");
    let (message, _) = nexcab_daemon::session::read_node_message(&mut stream)
        .await
        .expect("read accept")
        .expect("message");
    assert!(matches!(message, NodeMessage::ServiceAccept(_)));
    stream
        .write_all(b"GET /elsewhere HTTP/1.1\r\nHost: gateway.test\r\nConnection: close\r\n\r\n")
        .await
        .expect("write http");
    stream.flush().await.expect("flush");
    let mut response = Vec::new();
    let _ = tokio::time::timeout(Duration::from_secs(5), stream.read_to_end(&mut response)).await;
    let text = String::from_utf8_lossy(&response).into_owned();
    assert!(text.starts_with("HTTP/1.1 400"), "response: {text}");
    assert_eq!(harness.upstream.request_count(), 0);

    harness.gateway_shutdown.send(true).ok();
    harness.node_b.stop().await;
    harness.node_a.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn large_request_body_and_streaming_response_and_upstream_errors() {
    let mut harness = start_harness(HarnessOptions::default()).await;

    // Large request body (512 KiB) streams to the owner's upstream intact.
    let body = vec![b'x'; 512 * 1024];
    let head = format!(
        "POST /api/node:{}/v1/upload HTTP/1.1\r\nHost: gateway.test\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        harness.id_a,
        body.len()
    );
    let mut raw = head.into_bytes();
    raw.extend_from_slice(&body);
    let response = http_request(harness.gateway_addr, &raw).await;
    let text = String::from_utf8_lossy(&response).into_owned();
    assert!(text.starts_with("HTTP/1.1 200"), "response: {text}");
    assert!(
        text.contains(&format!("echo:/v1/upload:{}", body.len())),
        "response: {text}"
    );

    // SSE: first chunk is visible before the upstream finishes.
    let target = format!("/api/node:{}/v1/sse", harness.id_a);
    let mut stream = TcpStream::connect(harness.gateway_addr)
        .await
        .expect("connect gateway");
    stream
        .write_all(
            format!("GET {target} HTTP/1.1\r\nHost: gateway.test\r\nConnection: close\r\n\r\n")
                .as_bytes(),
        )
        .await
        .expect("write");
    let mut first = vec![0u8; 512];
    let read = tokio::time::timeout(Duration::from_millis(200), stream.read(&mut first))
        .await
        .expect("first chunk arrives before upstream finishes")
        .expect("read");
    assert!(read > 0);
    let first_text = String::from_utf8_lossy(&first[..read]).into_owned();
    assert!(first_text.contains("data: one"), "first: {first_text}");
    let mut rest = Vec::new();
    let _ = tokio::time::timeout(Duration::from_secs(5), stream.read_to_end(&mut rest)).await;
    let all = format!("{first_text}{}", String::from_utf8_lossy(&rest));
    assert!(all.contains("data: two"), "stream: {all}");

    // Upstream's own 503 and body pass through unchanged.
    let (status, body) = simple_get(
        harness.gateway_addr,
        &format!("/api/node:{}/v1/fail503", harness.id_a),
    )
    .await;
    assert_eq!(status, 503);
    assert_eq!(body, "upstream-says-no");

    harness.gateway_shutdown.send(true).ok();
    harness.node_b.stop().await;
    harness.node_a.stop().await;

    // Unreachable upstream: owner accepted, then returns HTTP 502.
    let mut harness = start_harness(HarnessOptions {
        upstream_override: Some("http://127.0.0.1:1".to_owned()),
        ..HarnessOptions::default()
    })
    .await;
    let (status, _) = simple_get(
        harness.gateway_addr,
        &format!("/api/node:{}/v1/echo", harness.id_a),
    )
    .await;
    assert_eq!(status, 502);
    harness.gateway_shutdown.send(true).ok();
    harness.node_b.stop().await;
    harness.node_a.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cancellation_mid_stream_releases_lease_and_upstream_connection() {
    let mut harness = start_harness(HarnessOptions::default()).await;
    let target = format!("/api/node:{}/v1/slow", harness.id_a);
    let mut client = TcpStream::connect(harness.gateway_addr)
        .await
        .expect("connect gateway");
    client
        .write_all(
            format!("GET {target} HTTP/1.1\r\nHost: gateway.test\r\nConnection: close\r\n\r\n")
                .as_bytes(),
        )
        .await
        .expect("write");
    let mut first = vec![0u8; 512];
    let read = tokio::time::timeout(Duration::from_secs(5), client.read(&mut first))
        .await
        .expect("headers within deadline")
        .expect("read");
    assert!(read > 0);
    assert!(String::from_utf8_lossy(&first[..read]).contains("data: one"));
    wait_until(
        || harness.invoke_a.in_flight() == 1,
        "lease held while streaming",
    )
    .await;

    // Client cancels mid-stream.
    drop(client);
    wait_until(
        || harness.invoke_a.in_flight() == 0,
        "lease released after cancellation",
    )
    .await;
    let (in_flight, queued, per_service_max) = harness.invoke_a.budget_usage();
    assert_eq!((in_flight, queued, per_service_max), (0, 0, 0));
    wait_until(
        || harness.upstream.closed_streams.load(Ordering::SeqCst) >= 1,
        "upstream connection closed after cancellation",
    )
    .await;

    // Other invocations continue unaffected on the same session.
    let (status, body) = simple_get(
        harness.gateway_addr,
        &format!("/api/node:{}/v1/echo", harness.id_a),
    )
    .await;
    assert_eq!(status, 200, "body: {body}");
    assert!(body.contains("echo:/v1/echo:0"));
    assert_eq!(harness.invoke_a.in_flight(), 0);

    harness.gateway_shutdown.send(true).ok();
    harness.node_b.stop().await;
    harness.node_a.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn overloaded_budget_returns_503_and_recovers_after_release() {
    let mut harness = start_harness(HarnessOptions {
        limits: InvocationLimits {
            per_service_in_flight: 1,
            global_in_flight: 2,
            per_service_queue: 1,
            global_queue: 1,
            queue_timeout: Duration::from_millis(50),
            ..InvocationLimits::default()
        },
        ..HarnessOptions::default()
    })
    .await;
    assert_eq!(harness.invoke_a.limits().per_service_in_flight, 1);
    let target = format!("/api/node:{}/v1/slow", harness.id_a);
    let mut holder = TcpStream::connect(harness.gateway_addr)
        .await
        .expect("connect gateway");
    holder
        .write_all(
            format!("GET {target} HTTP/1.1\r\nHost: gateway.test\r\nConnection: close\r\n\r\n")
                .as_bytes(),
        )
        .await
        .expect("write");
    let mut first = vec![0u8; 512];
    let _ = tokio::time::timeout(Duration::from_secs(5), holder.read(&mut first))
        .await
        .expect("headers within deadline")
        .expect("read");
    wait_until(|| harness.invoke_a.in_flight() == 1, "first lease held").await;
    let upstream_before = harness.upstream.request_count();

    // Second call queues for at most 50 ms, then fails with overloaded (503)
    // and never reaches the upstream.
    let started = std::time::Instant::now();
    let (status, _) = simple_get(harness.gateway_addr, &target).await;
    assert_eq!(status, 503);
    assert!(started.elapsed() >= Duration::from_millis(40));
    assert_eq!(
        harness.upstream.request_count(),
        upstream_before,
        "overloaded call must not reach upstream"
    );
    // The expired waiter cleaned its queue counters while the holder still
    // owns the only per-service in-flight permit.
    assert_eq!(
        harness.invoke_a.budget_usage(),
        (1, 0, 1),
        "expired queued call must leave no queued counter residue"
    );

    drop(holder);
    wait_until(|| harness.invoke_a.in_flight() == 0, "lease released").await;
    assert_eq!(harness.invoke_a.budget_usage(), (0, 0, 0));
    let echo_before = harness.upstream.request_count();
    let (status, body) = simple_get(
        harness.gateway_addr,
        &format!("/api/node:{}/v1/echo", harness.id_a),
    )
    .await;
    assert_eq!(status, 200, "body: {body}");
    assert_eq!(harness.upstream.request_count(), echo_before + 1);
    assert_eq!(harness.invoke_a.in_flight(), 0);
    assert_eq!(harness.invoke_a.budget_usage(), (0, 0, 0));

    harness.gateway_shutdown.send(true).ok();
    harness.node_b.stop().await;
    harness.node_a.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn invocation_default_timeouts_match_cross_node_contract() {
    use nexcab_daemon::invoke::{DEFAULT_CONNECT_TIMEOUT, DEFAULT_NO_PROGRESS_TIMEOUT};
    let defaults = InvocationLimits::default();
    assert_eq!(DEFAULT_CONNECT_TIMEOUT, Duration::from_secs(5));
    assert_eq!(DEFAULT_NO_PROGRESS_TIMEOUT, Duration::from_secs(60));
    assert_eq!(defaults.connect_timeout, Duration::from_secs(5));
    assert_eq!(defaults.no_progress_timeout, Duration::from_secs(60));
    assert_eq!(
        nexcab_gateway::REMOTE_UPSTREAM_CONNECT_TIMEOUT,
        Duration::from_secs(5)
    );
    assert_eq!(
        nexcab_gateway::REMOTE_NO_PROGRESS_TIMEOUT,
        Duration::from_secs(60)
    );
    let temp = tempfile::tempdir().expect("temp");
    let db = temp.path().join("z.sqlite");
    let services = temp.path().join("svc");
    std::fs::create_dir(&services).expect("services dir");
    let (registry, _consumer) = ServiceRegistry::open(&services, 4).expect("registry");
    let coord = Arc::new(DirectorySyncCoordinator::open(&db, "a".repeat(64)).expect("coord"));
    let coordinator = InvocationCoordinator::with_limits(
        "a".repeat(64),
        coord,
        Arc::new(registry),
        InvocationLimits {
            connect_timeout: Duration::ZERO,
            no_progress_timeout: Duration::ZERO,
            queue_timeout: Duration::ZERO,
            ..InvocationLimits::default()
        },
    );
    assert_eq!(coordinator.limits().connect_timeout, Duration::from_secs(5));
    assert_eq!(
        coordinator.limits().no_progress_timeout,
        Duration::from_secs(60)
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn no_progress_before_response_head_returns_504_releases_lease_and_keeps_other_services_available()
 {
    let mut harness = start_harness(HarnessOptions {
        limits: InvocationLimits {
            per_service_in_flight: 1,
            global_in_flight: 2,
            per_service_queue: 1,
            global_queue: 1,
            queue_timeout: Duration::from_millis(50),
            accept_timeout: DEFAULT_ACCEPT_TIMEOUT,
            connect_timeout: Duration::from_millis(200),
            no_progress_timeout: Duration::from_millis(300),
        },
        ..HarnessOptions::default()
    })
    .await;
    let silent_target = format!("/api/node:{}/v1/silent", harness.id_a);
    let other_target = format!("/api/node:{}/v2/echo", harness.id_a);
    let silent_addr = harness.gateway_addr;
    let silent = tokio::spawn(async move { simple_get(silent_addr, &silent_target).await });
    wait_until(|| harness.invoke_a.in_flight() == 1, "silent lease held").await;

    // A second service remains available while the first service is stalled
    // with its only per-service permit occupied.
    let (status, body) = simple_get(harness.gateway_addr, &other_target).await;
    assert_eq!(status, 200, "other service body: {body}");
    assert!(body.contains("echo:/v2/echo:0"));

    let started = std::time::Instant::now();
    let (status, _) = silent.await.expect("silent task");
    let elapsed = started.elapsed();
    assert_eq!(status, 504, "silent upstream must map to 504 before head");
    assert!(
        elapsed >= Duration::from_millis(250),
        "elapsed: {elapsed:?}"
    );
    assert!(elapsed < Duration::from_secs(5), "elapsed: {elapsed:?}");
    wait_until(
        || harness.invoke_a.in_flight() == 0,
        "lease released after timeout",
    )
    .await;
    assert_eq!(harness.invoke_a.budget_usage(), (0, 0, 0));
    let silent_calls = harness
        .upstream
        .requests
        .lock()
        .expect("requests")
        .iter()
        .filter(|record| record.target == "/v1/silent")
        .count();
    assert_eq!(
        silent_calls, 1,
        "timed out request must not be retried upstream"
    );

    harness.gateway_shutdown.send(true).ok();
    harness.node_b.stop().await;
    harness.node_a.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn no_progress_after_response_headers_only_truncates_stream_without_second_response() {
    let mut harness = start_harness(HarnessOptions {
        limits: InvocationLimits {
            connect_timeout: Duration::from_millis(200),
            no_progress_timeout: Duration::from_millis(300),
            ..InvocationLimits::default()
        },
        ..HarnessOptions::default()
    })
    .await;
    let target = format!("/api/node:{}/v1/stallbody", harness.id_a);
    let started = std::time::Instant::now();
    let response = http_request(
        harness.gateway_addr,
        format!("GET {target} HTTP/1.1\r\nHost: gateway.test\r\nConnection: close\r\n\r\n")
            .as_bytes(),
    )
    .await;
    let elapsed = started.elapsed();
    let text = String::from_utf8_lossy(&response).into_owned();
    assert!(
        text.starts_with("HTTP/1.1 200"),
        "response head must be preserved: {text}"
    );
    assert!(
        text.contains("data: one"),
        "first chunk must be relayed: {text}"
    );
    assert_eq!(
        text.matches("HTTP/1.1 ").count(),
        1,
        "no second HTTP response may be appended: {text}"
    );
    assert!(
        !text.contains("0\r\n\r\n"),
        "truncated stream must not complete chunked body: {text}"
    );
    assert!(
        elapsed >= Duration::from_millis(250),
        "elapsed: {elapsed:?}"
    );
    wait_until(
        || harness.invoke_a.in_flight() == 0,
        "lease released after body timeout",
    )
    .await;
    assert_eq!(harness.invoke_a.budget_usage(), (0, 0, 0));
    let stall_calls = harness
        .upstream
        .requests
        .lock()
        .expect("requests")
        .iter()
        .filter(|record| record.target == "/v1/stallbody")
        .count();
    assert_eq!(
        stall_calls, 1,
        "stalled request must not be retried upstream"
    );

    harness.gateway_shutdown.send(true).ok();
    harness.node_b.stop().await;
    harness.node_a.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn continuous_sse_progress_is_not_killed_by_no_progress_timeout() {
    let mut harness = start_harness(HarnessOptions {
        limits: InvocationLimits {
            connect_timeout: Duration::from_millis(200),
            no_progress_timeout: Duration::from_millis(250),
            ..InvocationLimits::default()
        },
        ..HarnessOptions::default()
    })
    .await;
    let target = format!("/api/node:{}/v1/trickle", harness.id_a);
    let started = std::time::Instant::now();
    let (status, body) = simple_get(harness.gateway_addr, &target).await;
    let elapsed = started.elapsed();
    assert_eq!(status, 200, "trickle body: {body}");
    for index in 0..6 {
        assert!(
            body.contains(&format!("data: tick{index}")),
            "missing tick{index}: {body}"
        );
    }
    assert!(
        elapsed >= Duration::from_millis(500),
        "stream must have exceeded the no-progress window while progressing: {elapsed:?}"
    );
    wait_until(
        || harness.invoke_a.in_flight() == 0,
        "lease released after SSE complete",
    )
    .await;
    assert_eq!(harness.invoke_a.budget_usage(), (0, 0, 0));

    harness.gateway_shutdown.send(true).ok();
    harness.node_b.stop().await;
    harness.node_a.stop().await;
}

async fn start_slow_holder(harness: &Harness) -> TcpStream {
    let target = format!("/api/node:{}/v1/slow", harness.id_a);
    let mut client = TcpStream::connect(harness.gateway_addr)
        .await
        .expect("connect gateway");
    client
        .write_all(
            format!("GET {target} HTTP/1.1\r\nHost: gateway.test\r\nConnection: close\r\n\r\n")
                .as_bytes(),
        )
        .await
        .expect("write slow request");
    let mut first = vec![0u8; 256];
    let _ = tokio::time::timeout(Duration::from_secs(5), client.read(&mut first))
        .await
        .expect("slow headers within deadline")
        .expect("read");
    wait_until(|| harness.invoke_a.in_flight() == 1, "holder lease held").await;
    client
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn session_close_while_queued_clears_in_flight_and_queue_counters() {
    let mut harness = start_harness(HarnessOptions {
        limits: InvocationLimits {
            per_service_in_flight: 1,
            global_in_flight: 1,
            per_service_queue: 1,
            global_queue: 1,
            queue_timeout: Duration::from_secs(3),
            ..InvocationLimits::default()
        },
        ..HarnessOptions::default()
    })
    .await;
    let _holder = start_slow_holder(&harness).await;
    let waiter_target = format!("/api/node:{}/v1/echo", harness.id_a);
    let waiter_addr = harness.gateway_addr;
    let waiter = tokio::spawn(async move { simple_get(waiter_addr, &waiter_target).await });
    wait_until(
        || harness.invoke_a.budget_usage().1 == 1,
        "waiter queued behind holder",
    )
    .await;
    assert_eq!(
        harness.invoke_a.budget_usage(),
        (1, 1, 1),
        "before session close: one in-flight, one queued, per-service in-flight 1"
    );

    // Closing the SSH session aborts the queued owner admission future; the
    // queue ticket guard must release both queue counters on cancellation.
    harness.node_b.manager.shutdown().await;
    wait_until(
        || harness.invoke_a.budget_usage() == (0, 0, 0),
        "budget counters cleared after session close",
    )
    .await;
    assert_eq!(harness.invoke_a.budget_usage(), (0, 0, 0));
    assert_eq!(harness.invoke_a.in_flight(), 0);
    waiter.abort();
    let _ = waiter.await;

    harness.gateway_shutdown.send(true).ok();
    harness.node_a.stop().await;
}

async fn run_queued_admission_case(harness: &mut Harness, case: &str, expected_status: u16) {
    let echo_before = harness
        .upstream
        .requests
        .lock()
        .expect("requests")
        .iter()
        .filter(|record| record.target == "/v1/echo")
        .count();
    let holder = start_slow_holder(harness).await;
    let waiter_target = format!("/api/node:{}/v1/echo", harness.id_a);
    let spawn_target = waiter_target.clone();
    let waiter_addr = harness.gateway_addr;
    let waiter = tokio::spawn(async move { simple_get(waiter_addr, &spawn_target).await });
    wait_until(
        || harness.invoke_a.budget_usage().1 == 1,
        "waiter queued behind holder",
    )
    .await;
    assert_eq!(harness.invoke_a.budget_usage(), (1, 1, 1), "case {case}");

    match case {
        "private" => {
            harness
                .registry_a
                .update_group(
                    "v1",
                    &group_toml("api", "/v1/", &harness.upstream.url(), "local"),
                )
                .expect("make local");
        }
        "removed" => {
            harness.registry_a.remove_group("v1").expect("remove group");
        }
        "revoked" => {
            set_relation_state(&harness.db_a, &harness.id_b, "inbound", "revoked");
        }
        other => panic!("unknown case {other}"),
    }

    // Release the holder: the queued admission acquires the permit and must
    // re-verify current state before creating a lease.
    drop(holder);
    let (status, body) = waiter.await.expect("waiter task");
    assert_eq!(status, expected_status, "case {case} body: {body}");
    wait_until(
        || harness.invoke_a.budget_usage() == (0, 0, 0),
        "budget cleared after re-verification rejection",
    )
    .await;
    assert_eq!(harness.invoke_a.budget_usage(), (0, 0, 0), "case {case}");
    assert_eq!(harness.invoke_a.in_flight(), 0, "case {case}");
    let echo_calls = harness
        .upstream
        .requests
        .lock()
        .expect("requests")
        .iter()
        .filter(|record| record.target == "/v1/echo")
        .count();
    assert_eq!(
        echo_calls, echo_before,
        "case {case}: rejected queued call must not reach upstream"
    );

    // Restore state and verify the service still serves normally afterwards.
    match case {
        "private" => {
            harness
                .registry_a
                .update_group(
                    "v1",
                    &group_toml("api", "/v1/", &harness.upstream.url(), "shared"),
                )
                .expect("restore shared");
        }
        "removed" => {
            harness
                .registry_a
                .add_group(
                    "v1",
                    &group_toml("api", "/v1/", &harness.upstream.url(), "shared"),
                )
                .expect("restore group");
        }
        "revoked" => {
            set_relation_state(&harness.db_a, &harness.id_b, "inbound", "active");
        }
        _ => unreachable!(),
    }
    let (status, body) = simple_get(harness.gateway_addr, &waiter_target).await;
    assert_eq!(status, 200, "case {case} restored body: {body}");
    let echo_after = harness
        .upstream
        .requests
        .lock()
        .expect("requests")
        .iter()
        .filter(|record| record.target == "/v1/echo")
        .count();
    assert_eq!(
        echo_after,
        echo_before + 1,
        "case {case}: restored service must reach upstream once"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn queued_admission_reverifies_registration_and_grant_after_permit() {
    let mut harness = start_harness(HarnessOptions {
        limits: InvocationLimits {
            per_service_in_flight: 1,
            global_in_flight: 1,
            per_service_queue: 1,
            global_queue: 1,
            queue_timeout: Duration::from_secs(3),
            ..InvocationLimits::default()
        },
        ..HarnessOptions::default()
    })
    .await;
    run_queued_admission_case(&mut harness, "private", 403).await;
    run_queued_admission_case(&mut harness, "removed", 404).await;
    run_queued_admission_case(&mut harness, "revoked", 403).await;

    harness.gateway_shutdown.send(true).ok();
    harness.node_b.stop().await;
    harness.node_a.stop().await;
}
