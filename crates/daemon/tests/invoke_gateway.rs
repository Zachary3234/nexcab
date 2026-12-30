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

use nexcab_client::AdminClient;
use nexcab_daemon::admin::AdminServer;
use nexcab_daemon::config::NodeMode;
use nexcab_daemon::directory_sync::DirectorySyncCoordinator;
use nexcab_daemon::enrollment::EnrollmentStore;
use nexcab_daemon::gateway::RegistryRouteSource;
use nexcab_daemon::identity::Identity;
use nexcab_daemon::invoke::{DEFAULT_ACCEPT_TIMEOUT, InvocationCoordinator, InvocationLimits};
use nexcab_daemon::node::{NodeManager, RemoteRevocationApplier};
use nexcab_daemon::peer::{
    DialCredential, PeerConnectionState, PeerDirectory, PeerEnvironment, PeerManager,
    PeerRuntimeConfig,
};
use nexcab_daemon::services::ServiceRegistry;
use nexcab_daemon::session::{HandshakeConfig, SessionDispatcher};
use nexcab_gateway::{GatewayServer, RemoteNodeRouter};
use nexcab_platform::AdminEndpoint;
use nexcab_protocol::admin::{DaemonStatus, NodeRelationView};
use nexcab_protocol::message::{NodeMessage, ServiceInvoke, ServiceRejectCode};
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

/// Per-node `websocket` capability declaration for the frozen mixed-version
/// matrix (P5 W4). Production declares `websocket:[1]` unconditionally;
/// the harness mirrors that and the old/future variants cell by cell.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum WsDecl {
    /// Old node: no `websocket` key in `hello.capabilities`.
    Absent,
    /// Current node: `websocket:[1]` (the production declaration).
    V1,
    /// Future-only declaration: `websocket:[2]` (no common version with V1).
    V2,
}

impl WsDecl {
    fn capability_map(self) -> CapabilityMap {
        let mut capabilities = CapabilityMap::new();
        if self != WsDecl::Absent {
            let version = if self == WsDecl::V2 {
                2
            } else {
                nexcab_protocol::version::WEBSOCKET_CAPABILITY_VERSION
            };
            capabilities.insert(
                nexcab_protocol::version::CAPABILITY_WEBSOCKET.to_owned(),
                vec![version],
            );
        }
        capabilities
    }
}

fn dispatcher_with_decl(node_id: &str, decl: WsDecl) -> Arc<SessionDispatcher> {
    Arc::new(SessionDispatcher::new(
        HandshakeConfig::new(node_id.to_owned())
            .with_capabilities(decl.capability_map())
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
    ws_handshakes: Arc<AtomicUsize>,
}

impl TestUpstream {
    async fn start() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind upstream");
        let addr = listener.local_addr().expect("upstream addr");
        let requests = Arc::new(Mutex::new(Vec::new()));
        let closed_streams = Arc::new(AtomicUsize::new(0));
        let ws_handshakes = Arc::new(AtomicUsize::new(0));
        let requests_clone = Arc::clone(&requests);
        let closed_clone = Arc::clone(&closed_streams);
        let ws_clone = Arc::clone(&ws_handshakes);
        tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = listener.accept().await else {
                    break;
                };
                let requests = Arc::clone(&requests_clone);
                let closed = Arc::clone(&closed_clone);
                let ws = Arc::clone(&ws_clone);
                tokio::spawn(async move {
                    handle_upstream(stream, requests, closed, ws).await;
                });
            }
        });
        Self {
            addr,
            requests,
            closed_streams,
            ws_handshakes,
        }
    }

    fn url(&self) -> String {
        format!("http://127.0.0.1:{}", self.addr.port())
    }

    fn request_count(&self) -> usize {
        self.requests.lock().expect("requests").len()
    }

    fn ws_handshake_count(&self) -> usize {
        self.ws_handshakes.load(Ordering::SeqCst)
    }
}

async fn handle_upstream(
    mut stream: TcpStream,
    requests: Arc<Mutex<Vec<UpstreamRecord>>>,
    closed: Arc<AtomicUsize>,
    ws_handshakes: Arc<AtomicUsize>,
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
    let mut ws_key = String::new();
    let mut ws_upgrade = false;
    for line in lines {
        if let Some((name, value)) = line.split_once(':') {
            let name = name.trim().to_ascii_lowercase();
            if name == "host" {
                host = value.trim().to_owned();
            } else if name == "content-length" {
                content_length = value.trim().parse().unwrap_or(0);
            } else if name == "sec-websocket-key" {
                ws_key = value.trim().to_owned();
            } else if name == "upgrade" && value.trim().eq_ignore_ascii_case("websocket") {
                ws_upgrade = true;
            }
        }
    }
    // P5 WebSocket: an upgrade candidate on the WS entry completes the
    // handshake (test-only minimal codec) and echoes every frame back.
    if target.starts_with("/ws") && ws_upgrade && !ws_key.is_empty() {
        let accept = nexcab_gateway::websocket_accept(&ws_key);
        let response = format!(
            "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {accept}\r\n\r\n"
        );
        if stream.write_all(response.as_bytes()).await.is_err() {
            closed.fetch_add(1, Ordering::SeqCst);
            return;
        }
        let _ = stream.flush().await;
        ws_handshakes.fetch_add(1, Ordering::SeqCst);
        loop {
            let Some((opcode, payload)) = read_ws_test_frame(&mut stream).await else {
                closed.fetch_add(1, Ordering::SeqCst);
                return;
            };
            let frame = encode_ws_test_frame(opcode, &payload, None);
            if stream.write_all(&frame).await.is_err() {
                closed.fetch_add(1, Ordering::SeqCst);
                return;
            }
            let _ = stream.flush().await;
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
    if target.starts_with("/v1/redirect") {
        let _ = stream
            .write_all(
                b"HTTP/1.1 307 Temporary Redirect\r\nServer: service-fixture\r\nLocation: /other%2fpath?k=2&k=1\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
            )
            .await;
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
    key_a: NodeKeypair,
    key_b: NodeKeypair,
    dir_a: Arc<TestDirectory>,
    dir_b: Arc<TestDirectory>,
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
    admin: Arc<AdminServer>,
    admin_endpoint: AdminEndpoint,
    nodes_a: Arc<NodeManager>,
}

fn group_toml(entry_id: &str, endpoint: &str, upstream: &str, visibility: &str) -> String {
    format!(
        "name = \"Group {entry_id}\"\nvisibility = \"{visibility}\"\n[[entries]]\nid = \"{entry_id}\"\nendpoint_type = \"http_path\"\nendpoint = \"{endpoint}\"\nupstream = \"{upstream}\"\n"
    )
}

struct HarnessOptions {
    upstream_override: Option<String>,
    limits: InvocationLimits,
    remote_revocation: bool,
    /// Declares `websocket:[1]` on both session handshakes and registers a
    /// WebSocket-enabled `/v1/ws/` entry on the owner (P5 W2 scenarios).
    websocket: bool,
    /// Per-node capability declarations overriding `websocket` for the
    /// frozen mixed-version matrix cells (P5 W4). `None` falls back to
    /// `websocket`: both nodes V1 when enabled, both Absent when not.
    owner_ws: Option<WsDecl>,
    entry_ws: Option<WsDecl>,
}

impl Default for HarnessOptions {
    fn default() -> Self {
        Self {
            upstream_override: None,
            limits: InvocationLimits {
                accept_timeout: DEFAULT_ACCEPT_TIMEOUT,
                ..InvocationLimits::default()
            },
            remote_revocation: false,
            websocket: false,
            owner_ws: None,
            entry_ws: None,
        }
    }
}

async fn start_harness(options: HarnessOptions) -> Harness {
    let temp = tempfile::tempdir().expect("temp");
    let db_a = temp.path().join("a.sqlite");
    let db_b = temp.path().join("b.sqlite");
    let identity_a = Identity::load_or_create(&temp.path().join("identity-a")).expect("identity a");
    let identity_b = Identity::load_or_create(&temp.path().join("identity-b")).expect("identity b");
    let key_a = identity_a.keypair().clone();
    let key_b = identity_b.keypair().clone();
    let id_a = identity_a.node_id().to_owned();
    let id_b = identity_b.node_id().to_owned();

    let upstream = TestUpstream::start().await;
    let upstream_url = options.upstream_override.unwrap_or_else(|| upstream.url());
    let websocket = options.websocket;
    // Frozen mixed-version matrix (P5 W4): per-node capability declarations,
    // falling back to the scenario-wide `websocket` flag.
    let owner_ws = options.owner_ws.unwrap_or(if websocket {
        WsDecl::V1
    } else {
        WsDecl::Absent
    });
    let entry_ws = options.entry_ws.unwrap_or(if websocket {
        WsDecl::V1
    } else {
        WsDecl::Absent
    });

    let services_a = temp.path().join("services-a");
    fs::create_dir(&services_a).expect("services a");
    let (registry_a, _consumer_a) = ServiceRegistry::open(&services_a, 8).expect("registry a");
    registry_a
        .add_group("v1", &group_toml("api", "/v1/", &upstream_url, "shared"))
        .expect("add shared group");
    registry_a
        .add_group("v2", &group_toml("other", "/v2/", &upstream_url, "shared"))
        .expect("add second shared group");
    if websocket {
        // P5 W2: a WebSocket-enabled owner entry backed by the same test
        // upstream (its `/ws` path completes the handshake and echoes).
        registry_a
            .add_group(
                "ws",
                &format!(
                    "name = \"WebSocket Group\"\nvisibility = \"shared\"\n[[entries]]\nid = \"rt\"\nendpoint_type = \"http_path\"\nendpoint = \"/ws/\"\nupstream = \"{upstream_url}\"\nwebsocket = true\nws_allow_missing_origin = true\n"
                ),
            )
            .expect("add websocket group");
    }

    let services_b = temp.path().join("services-b");
    fs::create_dir(&services_b).expect("services b");
    let (registry_b, _consumer_b) = ServiceRegistry::open(&services_b, 8).expect("registry b");

    let registry_a = Arc::new(registry_a);
    let registry_b = Arc::new(registry_b);

    let coord_a = {
        nexcab_daemon::storage::create_database(&db_a, &id_a).expect("create database a fixture");
        Arc::new(DirectorySyncCoordinator::open(&db_a, &id_a).expect("coord a"))
    };
    let coord_b = {
        nexcab_daemon::storage::create_database(&db_b, &id_b).expect("create database b fixture");
        Arc::new(DirectorySyncCoordinator::open(&db_b, &id_b).expect("coord b"))
    };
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

    let store_a = Arc::new(Mutex::new(
        EnrollmentStore::open(&db_a).expect("enrollment store a"),
    ));
    let nodes_a =
        Arc::new(NodeManager::new(Arc::clone(&store_a), &identity_a).expect("node manager a"));
    nodes_a.attach_invoke(Arc::clone(&invoke_a));
    let runtime_dir = temp.path().join("runtime");
    let admin_endpoint = admin_endpoint_for(&runtime_dir, &id_a);
    let admin = Arc::new(
        AdminServer::bind_with_services(
            &admin_endpoint,
            DaemonStatus {
                software_version: "0.1.0".to_owned(),
                node_id: id_a.clone(),
                schema_version: 2,
            },
            Arc::clone(&registry_a),
        )
        .expect("bind admin server")
        .with_nodes(Arc::clone(&nodes_a))
        .with_directory_sync(Arc::clone(&coord_a)),
    );

    let dir_a = TestDirectory::new();
    let dir_b = TestDirectory::new();
    let manager_a = PeerManager::new_with_coordinators(
        id_a.clone(),
        key_a.clone(),
        dispatcher_with_decl(&id_a, owner_ws),
        dir_a.clone(),
        runtime_config(),
        None,
        Some(Arc::clone(&coord_a)),
        None,
    );
    manager_a.attach_invocation(Arc::clone(&invoke_a));
    invoke_a.attach_peer_manager(&manager_a);
    nodes_a.attach_peer_manager(manager_a.clone());
    let manager_b = PeerManager::new_with_coordinators(
        id_b.clone(),
        key_b.clone(),
        dispatcher_with_decl(&id_b, entry_ws),
        dir_b.clone(),
        runtime_config(),
        None,
        Some(Arc::clone(&coord_b)),
        None,
    );
    manager_b.attach_invocation(Arc::clone(&invoke_b));
    invoke_b.attach_peer_manager(&manager_b);
    if options.remote_revocation {
        let store_b = Arc::new(Mutex::new(
            EnrollmentStore::open(&db_b).expect("enrollment store b"),
        ));
        manager_a.attach_revocation_handler(Arc::new(RemoteRevocationApplier::new(
            id_a.clone(),
            Arc::clone(&store_a),
            Some(Arc::clone(&invoke_a)),
            Some(Arc::clone(&coord_a)),
            None,
        )));
        manager_b.attach_revocation_handler(Arc::new(RemoteRevocationApplier::new(
            id_b.clone(),
            store_b,
            Some(Arc::clone(&invoke_b)),
            Some(Arc::clone(&coord_b)),
            None,
        )));
    }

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
        key_a,
        key_b,
        dir_a,
        dir_b,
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
        admin,
        admin_endpoint,
        nodes_a,
    }
}

impl Harness {
    /// Replaces the owner node's session dispatcher and listener with a
    /// fresh generation (frozen mixed-version matrix 换代/重连 cell, P5
    /// W4). The entry worker re-dials the new owner address; the new
    /// session generation negotiates independently and never inherits the
    /// old generation's capability or admission.
    async fn regenerate_owner(&mut self, decl: WsDecl) {
        // Capture the current Ready generation: the regenerated owner must
        // produce a *new* generation that never inherits the old generation's
        // capability or admission. The entry-side dispatcher assigns the
        // generation (first session 1, reconnect 2), so waiting for a
        // generation change also skips the stale old-generation Ready state.
        let old_generation = self.node_b.manager.current_generation(&self.id_a);
        self.node_a.stop().await;
        let manager_a = PeerManager::new_with_coordinators(
            self.id_a.clone(),
            self.key_a.clone(),
            dispatcher_with_decl(&self.id_a, decl),
            self.dir_a.clone(),
            runtime_config(),
            None,
            Some(Arc::clone(&self.coord_a)),
            None,
        );
        manager_a.attach_invocation(Arc::clone(&self.invoke_a));
        self.invoke_a.attach_peer_manager(&manager_a);
        self.nodes_a.attach_peer_manager(manager_a.clone());
        // Store the fresh manager before listening: `TestNode::listen` clones
        // `self.manager` into the accept loop, so the loop must offer accepted
        // sessions to the regenerated manager, not the shut-down original.
        self.node_a.manager = manager_a.clone();
        let addr_a = self
            .node_a
            .listen(vec![self.key_b.public_key().clone()])
            .await;
        self.dir_b.set(
            &self.id_a,
            PeerEnvironment {
                mode: NodeMode::Active,
                has_active_grant: true,
                addresses: vec![addr_a],
                credential: Some(DialCredential::PublicKey(self.key_a.public_key().clone())),
            },
        );
        manager_a.start();
        wait_until(
            || {
                let generation = self.node_b.manager.current_generation(&self.id_a);
                let new_generation_ready = generation.is_some() && generation != old_generation;
                new_generation_ready && self.coord_b.is_routable(&self.id_a).unwrap_or(false)
            },
            "regenerated owner session ready at a new generation and directory projection synced",
        )
        .await;
    }
}

async fn admin_unlink(
    harness: &Harness,
    peer: &str,
    direction: Option<&str>,
) -> Result<Vec<NodeRelationView>, nexcab_client::AdminError> {
    let admin = Arc::clone(&harness.admin);
    let endpoint = harness.admin_endpoint.clone();
    let peer = peer.to_owned();
    let direction = direction.map(str::to_owned);
    tokio::task::spawn_blocking(move || {
        let server = std::thread::spawn(move || admin.serve_one());
        let mut client = AdminClient::connect(&endpoint).expect("connect admin client");
        let outcome = client.unlink(&peer, direction.as_deref());
        drop(client);
        let served = server.join().expect("admin server thread");
        served.expect("admin serve one");
        outcome
    })
    .await
    .expect("blocking admin unlink")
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

fn response_header_values<'a>(response: &'a str, header: &str) -> Vec<&'a str> {
    response
        .split("\r\n\r\n")
        .next()
        .unwrap_or_default()
        .lines()
        .filter_map(|line| line.split_once(':'))
        .filter(|(name, _)| name.eq_ignore_ascii_case(header))
        .map(|(_, value)| value.trim())
        .collect()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cross_node_routing_forwards_matching_entry_and_preserves_path_and_query() {
    let mut harness = start_harness(HarnessOptions::default()).await;
    let service_target = "/v1/echo//a%2Fb?k=1&k=2%2f%zz";
    let target = format!("/node:{}/api{service_target}", harness.id_a);
    let response = http_request(
        harness.gateway_addr,
        format!("GET {target} HTTP/1.1\r\nHost: gateway.test\r\nConnection: close\r\n\r\n")
            .as_bytes(),
    )
    .await;
    let text = String::from_utf8_lossy(&response).into_owned();
    assert!(text.starts_with("HTTP/1.1 200"), "response: {text}");
    assert!(
        text.contains(&format!("echo:{service_target}:0")),
        "response: {text}"
    );
    assert_eq!(response_header_values(&text, "server"), ["nexcab-gateway"]);
    {
        let records = harness.upstream.requests.lock().expect("requests");
        assert_eq!(records.len(), 1);
        assert_eq!(records[0].target, service_target);
        assert_eq!(
            records[0].host,
            format!("127.0.0.1:{}", harness.upstream.addr.port())
        );
    }

    // An encoded display name and an ID prefix resolve to the same owner node.
    let (status, body) = simple_get(harness.gateway_addr, "/node:node%2Da/api/v1/echo").await;
    assert_eq!(status, 200, "body: {body}");
    assert!(body.contains("echo:/v1/echo:0"));
    let prefix = &harness.id_a[..8];
    let redirect = http_request(
        harness.gateway_addr,
        format!("GET /node:{prefix}/api/v1/redirect HTTP/1.1\r\nHost: gateway.test\r\nConnection: close\r\n\r\n")
            .as_bytes(),
    )
    .await;
    let redirect = String::from_utf8(redirect).expect("redirect response");
    assert!(redirect.starts_with("HTTP/1.1 307"), "response: {redirect}");
    assert_eq!(
        response_header_values(&redirect, "server"),
        ["service-fixture"]
    );
    assert_eq!(
        response_header_values(&redirect, "location"),
        ["/other%2fpath?k=2&k=1"]
    );

    // Unknown path on the known node: 404 without touching upstream.
    let before = harness.upstream.request_count();
    let (status, body) = simple_get(harness.gateway_addr, "/node:node-a/api/unknown").await;
    assert_eq!(status, 404);
    assert_eq!(body, "service not found\n");
    assert_eq!(harness.upstream.request_count(), before);

    // Unknown node reference: 404 without touching upstream.
    let (status, body) = simple_get(harness.gateway_addr, "/node:missing/api/v1/echo").await;
    assert_eq!(status, 404);
    assert_eq!(body, "node not found\n");
    assert_eq!(harness.upstream.request_count(), before);

    // A complete ID without an outbound grant follows the authorization gate.
    let absent_id = "c".repeat(64);
    let absent_target = format!("/node:{absent_id}/api/v1/echo");
    let (status, body) = simple_get(harness.gateway_addr, &absent_target).await;
    assert_eq!((status, body.as_str()), (403, "forbidden\n"));
    let head = ws_handshake_head(harness.gateway_addr, &absent_target).await;
    assert!(head.starts_with("HTTP/1.1 403"), "response: {head}");

    // An authorized offline node is unavailable even for an unmatched path.
    harness.node_a.stop().await;
    wait_until(
        || {
            harness
                .node_b
                .manager
                .current_generation(&harness.id_a)
                .is_none()
        },
        "owner session closes",
    )
    .await;
    let offline_target = format!("/node:{}/api/unknown", harness.id_a);
    let (status, body) = simple_get(harness.gateway_addr, &offline_target).await;
    assert_eq!((status, body.as_str()), (503, "unavailable\n"));
    let head = ws_handshake_head(harness.gateway_addr, &offline_target).await;
    assert!(head.starts_with("HTTP/1.1 503"), "response: {head}");
    assert_eq!(harness.upstream.request_count(), before);

    harness.gateway_shutdown.send(true).ok();
    harness.node_b.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn owner_reverifies_registered_entry_and_grant_on_every_call() {
    let mut harness = start_harness(HarnessOptions::default()).await;
    let target = format!("/node:{}/api/v1/echo", harness.id_a);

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

    // Change only the owner grant. The caller and its projection still
    // agree, so this request actually reaches the owner for revalidation.
    let other_grant = "a".repeat(64);
    set_relation(&harness.db_a, &harness.id_b, "inbound", &other_grant);
    assert!(harness.coord_b.is_routable(&harness.id_a).unwrap());
    let (status, body) = simple_get(harness.gateway_addr, &target).await;
    assert_eq!(status, 403, "body: {body}");
    assert_eq!(
        harness.upstream.request_count(),
        3,
        "mismatched grant must not reach upstream"
    );

    set_relation(&harness.db_a, &harness.id_b, "inbound", GRANT);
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
                upgrade: None,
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
                upgrade: None,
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
        "POST /node:{}/api/v1/upload HTTP/1.1\r\nHost: gateway.test\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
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
    let target = format!("/node:{}/api/v1/sse", harness.id_a);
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
        &format!("/node:{}/api/v1/fail503", harness.id_a),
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
        &format!("/node:{}/api/v1/echo", harness.id_a),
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
    let target = format!("/node:{}/api/v1/slow", harness.id_a);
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
        &format!("/node:{}/api/v1/echo", harness.id_a),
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
    let target = format!("/node:{}/api/v1/slow", harness.id_a);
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
        &format!("/node:{}/api/v1/echo", harness.id_a),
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
    use nexcab_daemon::invoke::{
        DEFAULT_CONNECT_TIMEOUT, DEFAULT_NO_PROGRESS_TIMEOUT, DEFAULT_REVOCATION_GRACE,
    };
    let defaults = InvocationLimits::default();
    assert_eq!(DEFAULT_CONNECT_TIMEOUT, Duration::from_secs(5));
    assert_eq!(DEFAULT_NO_PROGRESS_TIMEOUT, Duration::from_secs(60));
    assert_eq!(DEFAULT_REVOCATION_GRACE, Duration::from_secs(5));
    assert_eq!(defaults.connect_timeout, Duration::from_secs(5));
    assert_eq!(defaults.no_progress_timeout, Duration::from_secs(60));
    assert_eq!(defaults.revocation_grace, Duration::from_secs(5));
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
    nexcab_daemon::storage::create_database(&db, &"a".repeat(64)).expect("create database fixture");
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
            ..InvocationLimits::default()
        },
        ..HarnessOptions::default()
    })
    .await;
    let silent_target = format!("/node:{}/api/v1/silent", harness.id_a);
    let other_target = format!("/node:{}/api/v2/echo", harness.id_a);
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
    let target = format!("/node:{}/api/v1/stallbody", harness.id_a);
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
    let target = format!("/node:{}/api/v1/trickle", harness.id_a);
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
    let target = format!("/node:{}/api/v1/slow", harness.id_a);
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
    let waiter_target = format!("/node:{}/api/v1/echo", harness.id_a);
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
    let waiter_target = format!("/node:{}/api/v1/echo", harness.id_a);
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

fn admin_endpoint_for(runtime_dir: &Path, id_a: &str) -> AdminEndpoint {
    #[cfg(unix)]
    {
        let _ = id_a;
        AdminEndpoint::from_path(runtime_dir.join("nexcab").join("admin.sock"))
    }
    #[cfg(windows)]
    {
        let _ = runtime_dir;
        AdminEndpoint::from_pipe_name(format!("nexcab-m43-{}-{}", std::process::id(), &id_a[..8]))
            .expect("named pipe endpoint")
    }
}

fn relation_row(db: &Path, peer: &str, direction: &str) -> (String, i64, String) {
    let connection = Connection::open(db).expect("open db");
    connection
        .query_row(
            "SELECT state, epoch, grant_id FROM relations WHERE peer = ?1 AND direction = ?2",
            params![peer, direction],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        )
        .expect("relation row")
}

async fn wait_for_revocation_fired(
    coordinator: &InvocationCoordinator,
    id: u64,
) -> nexcab_daemon::invoke::RevocationSnapshot {
    let deadline = std::time::Instant::now() + Duration::from_secs(8);
    loop {
        if let Some(snapshot) = coordinator
            .revocations()
            .into_iter()
            .find(|snapshot| snapshot.id == id)
            && snapshot.fired_at.is_some()
        {
            return snapshot;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "revocation grace timer did not fire"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn admin_unlink_captures_inflight_lease_and_rejects_new_calls_after_grace() {
    let mut harness = start_harness(HarnessOptions {
        limits: InvocationLimits {
            revocation_grace: Duration::from_millis(200),
            ..InvocationLimits::default()
        },
        ..HarnessOptions::default()
    })
    .await;
    let silent_target = format!("/node:{}/api/v1/silent", harness.id_a);
    let silent_addr = harness.gateway_addr;
    let task_target = silent_target.clone();
    let slow = tokio::spawn(async move { simple_get(silent_addr, &task_target).await });
    wait_until(|| harness.invoke_a.in_flight() == 1, "captured lease held").await;
    wait_until(
        || harness.upstream.request_count() >= 1,
        "silent request reached upstream",
    )
    .await;
    let upstream_before = harness.upstream.request_count();
    let closed_before = harness.upstream.closed_streams.load(Ordering::SeqCst);

    // Real admin unlink path on the owner node.
    let revoked = admin_unlink(&harness, &harness.id_b, Some("inbound"))
        .await
        .expect("admin unlink inbound");
    assert_eq!(revoked.len(), 1, "revoked: {revoked:?}");
    assert_eq!(revoked[0].direction, "inbound");
    assert_eq!(revoked[0].grant_id, GRANT);
    assert_eq!(revoked[0].epoch, 1, "response reports the pre-revoke epoch");

    let snapshots = harness.invoke_a.revocations();
    assert_eq!(snapshots.len(), 1, "one published revocation");
    let snapshot = snapshots[0].clone();
    assert_eq!(snapshot.peer, harness.id_b);
    assert_eq!(snapshot.grants.len(), 1);
    let capture = &snapshot.grants[0];
    assert_eq!(capture.grant_id, GRANT);
    assert_eq!(
        capture.old_epoch, 1,
        "captured lease epoch is the old value"
    );
    assert_eq!(capture.new_epoch, 2, "commit persisted the next epoch");
    assert_eq!(capture.lease_ids.len(), 1, "one in-flight lease captured");
    let lease_id = capture.lease_ids[0];
    assert_eq!(snapshot.grace, Duration::from_millis(200));

    // The commit persisted revoked + incremented epoch; the new value differs
    // from the pre-revoke epoch bound to the captured lease.
    let (state, epoch, grant) = relation_row(&harness.db_a, &harness.id_b, "inbound");
    assert_eq!(state, "revoked");
    assert_eq!(epoch, 2);
    assert_eq!(grant, GRANT);

    // After t0 every new call is rejected by the owner (403) and never
    // reaches the upstream, including on the existing SSH session.
    let (status, body) = simple_get(harness.gateway_addr, &silent_target).await;
    assert_eq!(status, 403, "body: {body}");
    assert_eq!(
        harness.upstream.request_count(),
        upstream_before,
        "rejected call must not reach upstream"
    );

    // The captured lease keeps running until the grace deadline.
    let fired = wait_for_revocation_fired(&harness.invoke_a, snapshot.id).await;
    let t0 = fired.t0;
    let fired_at = fired.fired_at.expect("fired_at recorded");
    assert!(
        fired_at.duration_since(t0) >= Duration::from_millis(200),
        "forced cancellation happened before the grace deadline"
    );
    assert!(
        fired_at.duration_since(t0) < Duration::from_millis(900),
        "forced cancellation happened after the grace deadline window"
    );
    assert_eq!(fired.cancelled_lease_ids, vec![lease_id]);
    wait_until(
        || harness.invoke_a.in_flight() == 0,
        "captured lease released after forced cancellation",
    )
    .await;
    let closed_deadline = std::time::Instant::now() + Duration::from_secs(2);
    while harness.upstream.closed_streams.load(Ordering::SeqCst) <= closed_before {
        assert!(
            std::time::Instant::now() < closed_deadline,
            "upstream connection was not closed after forced cancellation"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let _ = tokio::time::timeout(Duration::from_secs(2), slow)
        .await
        .expect("entry request finishes after forced cancellation");

    harness.gateway_shutdown.send(true).ok();
    harness.node_b.stop().await;
    harness.node_a.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn admin_unlink_commit_failure_rolls_back_without_rejection_or_timer() {
    let mut harness = start_harness(HarnessOptions {
        limits: InvocationLimits {
            revocation_grace: Duration::from_millis(200),
            ..InvocationLimits::default()
        },
        ..HarnessOptions::default()
    })
    .await;
    let silent_target = format!("/node:{}/api/v1/silent", harness.id_a);
    let silent_addr = harness.gateway_addr;
    let target_for_task = silent_target.clone();
    let slow = tokio::spawn(async move { simple_get(silent_addr, &target_for_task).await });
    wait_until(|| harness.invoke_a.in_flight() == 1, "captured lease held").await;

    // Force the revocation UPDATE to fail inside the SQLite transaction.
    {
        let connection = Connection::open(&harness.db_a).expect("open db");
        connection
            .execute_batch(
                "CREATE TRIGGER inject_revoke_failure BEFORE UPDATE OF state ON relations \
                 WHEN NEW.state = 'revoked' BEGIN SELECT RAISE(ABORT, 'injected failure'); END;",
            )
            .expect("create failure trigger");
    }

    let failed = admin_unlink(&harness, &harness.id_b, Some("inbound")).await;
    assert!(
        failed.is_err(),
        "commit failure must surface as an error: {failed:?}"
    );
    assert!(
        harness.invoke_a.revocations().is_empty(),
        "failed commit must not publish rejection state or a timer"
    );
    let (state, epoch, _) = relation_row(&harness.db_a, &harness.id_b, "inbound");
    assert_eq!(state, "active", "failed transaction rolled back state");
    assert_eq!(epoch, 1, "failed transaction rolled back epoch");
    assert_eq!(
        harness.invoke_a.in_flight(),
        1,
        "captured lease stays held after rollback"
    );
    // Admissions were paused for the transaction and resume after rollback.
    let echo_target = format!("/node:{}/api/v1/echo", harness.id_a);
    let (status, body) = simple_get(harness.gateway_addr, &echo_target).await;
    assert_eq!(status, 200, "admission must resume after rollback: {body}");

    {
        let connection = Connection::open(&harness.db_a).expect("open db");
        connection
            .execute_batch("DROP TRIGGER inject_revoke_failure;")
            .expect("drop failure trigger");
    }
    let revoked = admin_unlink(&harness, &harness.id_b, Some("inbound"))
        .await
        .expect("unlink succeeds after failure removed");
    assert_eq!(revoked.len(), 1);
    let snapshot = harness.invoke_a.revocations();
    assert_eq!(snapshot.len(), 1);
    assert_eq!(snapshot[0].grants[0].lease_ids.len(), 1);
    let (state, epoch, _) = relation_row(&harness.db_a, &harness.id_b, "inbound");
    assert_eq!(state, "revoked");
    assert_eq!(epoch, 2);
    let (status, _) = simple_get(harness.gateway_addr, &silent_target).await;
    assert_eq!(status, 403);
    wait_for_revocation_fired(&harness.invoke_a, snapshot[0].id).await;
    wait_until(
        || harness.invoke_a.in_flight() == 0,
        "captured lease released after grace",
    )
    .await;
    let _ = tokio::time::timeout(Duration::from_secs(2), slow)
        .await
        .expect("entry request finishes after forced cancellation");

    harness.gateway_shutdown.send(true).ok();
    harness.node_b.stop().await;
    harness.node_a.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn revocation_pause_blocks_new_admission_until_commit_publishes() {
    let mut harness = start_harness(HarnessOptions {
        limits: InvocationLimits {
            revocation_grace: Duration::from_millis(200),
            ..InvocationLimits::default()
        },
        ..HarnessOptions::default()
    })
    .await;
    let silent_target = format!("/node:{}/api/v1/silent", harness.id_a);
    let echo_target = format!("/node:{}/api/v1/echo", harness.id_a);
    let silent_addr = harness.gateway_addr;
    let task_target = silent_target.clone();
    let slow = tokio::spawn(async move { simple_get(silent_addr, &task_target).await });
    wait_until(|| harness.invoke_a.in_flight() == 1, "captured lease held").await;
    wait_until(
        || harness.upstream.request_count() >= 1,
        "silent request reached upstream",
    )
    .await;
    let upstream_before = harness.upstream.request_count();

    // Hold the admission/revocation gate exactly like the real unlink path
    // does while its SQLite revocation transaction commits.
    let coordinator = Arc::clone(&harness.invoke_a);
    let peer = harness.id_b.clone();
    let db_a = harness.db_a.clone();
    let (entered_tx, entered_rx) = std::sync::mpsc::channel();
    let (release_tx, release_rx) = std::sync::mpsc::channel::<()>();
    let committer = tokio::task::spawn_blocking(move || {
        coordinator.commit_revocation(&peer, || {
            entered_tx.send(()).expect("entered");
            release_rx
                .recv_timeout(Duration::from_secs(5))
                .expect("release in time");
            let connection = Connection::open(&db_a).expect("open db");
            connection
                .execute(
                    "UPDATE relations SET state = 'revoked', epoch = epoch + 1 \
                     WHERE peer = ?1 AND direction = 'inbound'",
                    params![peer],
                )
                .expect("commit revocation");
            ((), vec![(GRANT.to_owned(), 1u64)])
        })
    });
    wait_until(
        || {
            entered_rx.try_recv().is_ok() || {
                // Once consumed, keep the flag observable via a second check.
                false
            }
        },
        "revocation commit entered",
    )
    .await;
    let echo_addr = harness.gateway_addr;
    let echo_task_target = echo_target.clone();
    let blocked = tokio::spawn(async move { simple_get(echo_addr, &echo_task_target).await });
    tokio::time::sleep(Duration::from_millis(150)).await;
    assert!(
        !blocked.is_finished(),
        "new admission must wait while revocation is being committed"
    );
    assert_eq!(
        harness.upstream.request_count(),
        upstream_before,
        "blocked admission must not reach upstream"
    );
    release_tx.send(()).expect("release commit");
    let ((), outcome) = committer.await.expect("commit task");
    let outcome = outcome.expect("published revocation");
    assert_eq!(outcome.captured_leases, 1);

    let (status, _) = tokio::time::timeout(Duration::from_secs(3), blocked)
        .await
        .expect("blocked admission completes after publish")
        .expect("blocked task");
    assert_eq!(status, 403, "admission rejected after commit published");
    assert_eq!(
        harness.upstream.request_count(),
        upstream_before,
        "rejected admission must not reach upstream"
    );
    assert_eq!(
        harness.invoke_a.in_flight(),
        1,
        "only the pre-commit lease remains tracked"
    );

    let snapshot = harness.invoke_a.revocations();
    assert_eq!(snapshot.len(), 1);
    assert_eq!(snapshot[0].grants[0].old_epoch, 1);
    assert_eq!(snapshot[0].grants[0].new_epoch, 2);
    wait_for_revocation_fired(&harness.invoke_a, snapshot[0].id).await;
    let deadline = std::time::Instant::now() + Duration::from_secs(3);
    while harness.invoke_a.in_flight() != 0 {
        assert!(
            std::time::Instant::now() < deadline,
            "captured lease was not released after grace: {:?}",
            harness.invoke_a.revocations()
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let _ = tokio::time::timeout(Duration::from_secs(2), slow)
        .await
        .expect("entry request finishes after forced cancellation");

    harness.gateway_shutdown.send(true).ok();
    harness.node_b.stop().await;
    harness.node_a.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn default_grace_is_five_seconds_and_old_timer_does_not_touch_new_grant_epoch() {
    let mut harness = start_harness(HarnessOptions::default()).await;
    assert_eq!(
        harness.invoke_a.grace_period(),
        Duration::from_secs(5),
        "default revocation grace must be five seconds"
    );
    let silent_target = format!("/node:{}/api/v1/silent", harness.id_a);
    let silent_addr = harness.gateway_addr;
    let target_one = silent_target.clone();
    let old_stream = tokio::spawn(async move { simple_get(silent_addr, &target_one).await });
    wait_until(|| harness.invoke_a.in_flight() == 1, "old lease held").await;

    let revoked = admin_unlink(&harness, &harness.id_b, Some("inbound"))
        .await
        .expect("admin unlink inbound");
    assert_eq!(revoked.len(), 1);
    let snapshot = harness.invoke_a.revocations();
    assert_eq!(snapshot.len(), 1);
    let first = snapshot[0].clone();
    assert_eq!(first.grace, Duration::from_secs(5));
    assert_eq!(first.grants[0].old_epoch, 1);
    assert_eq!(first.grants[0].new_epoch, 2);
    let old_lease_id = first.grants[0].lease_ids[0];
    let (state, epoch, _) = relation_row(&harness.db_a, &harness.id_b, "inbound");
    assert_eq!(state, "revoked");
    assert_eq!(epoch, 2);

    // The old lease is still alive during the grace period, and a rejected
    // call never reaches upstream.
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(
        harness.invoke_a.in_flight(),
        1,
        "old lease stays alive during grace"
    );

    // Rebuild the edge with a fresh grant id and the next epoch value. The old
    // timer must only cancel its captured lease, not the new grant's calls.
    let new_grant = "d".repeat(64);
    {
        let connection = Connection::open(&harness.db_a).expect("open db");
        connection
            .execute(
                "UPDATE relations SET state = 'active', epoch = 3, grant_id = ?2 \
                 WHERE peer = ?1 AND direction = 'inbound'",
                params![harness.id_b, new_grant],
            )
            .expect("relink inbound");
    }
    {
        let connection = Connection::open(&harness.db_b).expect("open db");
        connection
            .execute(
                "UPDATE relations SET grant_id = ?2 WHERE peer = ?1 AND direction = 'outbound'",
                params![harness.id_a, new_grant],
            )
            .expect("relink outbound");
    }
    // The old projection cannot authorize a new grant. Confirm the same
    // directory version for that grant before opening its first stream.
    assert!(!harness.coord_b.is_routable(&harness.id_a).unwrap());
    let count = harness.upstream.request_count();
    let probe = format!("/node:{}/api/v1/echo", harness.id_a);
    let (status, _) = simple_get(harness.gateway_addr, &probe).await;
    assert_eq!(status, 503);
    assert_eq!(harness.upstream.request_count(), count);
    let owner = harness
        .node_a
        .manager
        .current_generation(&harness.id_b)
        .unwrap();
    let caller = harness
        .node_b
        .manager
        .current_generation(&harness.id_a)
        .unwrap();
    let confirmed = harness
        .coord_a
        .serve_directory_sync(&harness.id_b, owner, &new_grant)
        .unwrap();
    harness
        .coord_b
        .apply_snapshot(&harness.id_a, caller, &new_grant, &confirmed)
        .unwrap();
    assert!(harness.coord_b.is_routable(&harness.id_a).unwrap());
    let target_two = silent_target.clone();
    let new_stream = tokio::spawn(async move { simple_get(silent_addr, &target_two).await });
    wait_until(|| harness.invoke_a.in_flight() == 2, "new lease held").await;
    let second_leases = harness
        .invoke_a
        .revocations()
        .into_iter()
        .next()
        .map(|_| ())
        .is_some();
    assert!(second_leases);
    let lease_records: Vec<(u64, String, u64)> = (1..64)
        .filter_map(|id| {
            harness.invoke_a.lease_record(id).map(
                |(peer, grant, epoch, _entry, _generation, _websocket)| {
                    (id, format!("{peer}:{grant}"), epoch)
                },
            )
        })
        .collect();
    assert_eq!(lease_records.len(), 2, "two leases tracked");
    let new_record = lease_records.iter().find(|(id, grant, epoch)| {
        *id != old_lease_id && grant.ends_with(&new_grant) && *epoch == 3
    });
    assert!(
        new_record.is_some(),
        "new grant lease must carry the post-commit epoch: {lease_records:?}"
    );
    let new_lease_id = new_record.expect("new lease").0;

    let fired = wait_for_revocation_fired(&harness.invoke_a, first.id).await;
    let fired_at = fired.fired_at.expect("fired_at recorded");
    assert!(
        fired_at.duration_since(fired.t0) >= Duration::from_secs(5),
        "default grace must not cancel before five seconds"
    );
    assert!(
        fired_at.duration_since(fired.t0) < Duration::from_secs(6),
        "default grace must fire close to five seconds"
    );
    assert_eq!(
        fired.cancelled_lease_ids,
        vec![old_lease_id],
        "old timer cancels only its captured pre-revoke lease"
    );
    wait_until(
        || harness.invoke_a.in_flight() == 1,
        "old lease cancelled while new lease survives",
    )
    .await;
    assert!(
        harness.invoke_a.lease_record(new_lease_id).is_some(),
        "new grant lease must survive the old grace timer"
    );
    assert_eq!(
        harness
            .invoke_a
            .lease_record(new_lease_id)
            .expect("new lease record")
            .2,
        3
    );

    harness.gateway_shutdown.send(true).ok();
    harness.node_b.stop().await;
    harness.node_a.stop().await;
    let _ = tokio::time::timeout(Duration::from_secs(2), old_stream)
        .await
        .expect("old entry request finishes");
    let _ = tokio::time::timeout(Duration::from_secs(2), new_stream)
        .await
        .expect("new entry request finishes after shutdown");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn admin_unlink_notifies_peer_to_revoke_matching_edge_only_once() {
    let mut harness = start_harness(HarnessOptions {
        limits: InvocationLimits {
            revocation_grace: Duration::from_millis(250),
            ..InvocationLimits::default()
        },
        remote_revocation: true,
        ..HarnessOptions::default()
    })
    .await;
    let silent_target = format!("/node:{}/api/v1/silent", harness.id_a);
    let silent_addr = harness.gateway_addr;
    let task_target = silent_target.clone();
    let slow = tokio::spawn(async move { simple_get(silent_addr, &task_target).await });
    wait_until(|| harness.invoke_a.in_flight() == 1, "captured lease held").await;

    let revoked = admin_unlink(&harness, &harness.id_b, Some("inbound"))
        .await
        .expect("admin unlink inbound");
    assert_eq!(revoked.len(), 1);
    let snapshot = harness.invoke_a.revocations();
    assert_eq!(snapshot.len(), 1);
    assert_eq!(snapshot[0].grants[0].old_epoch, 1);
    assert_eq!(snapshot[0].grants[0].new_epoch, 2);

    // The peer receives relation.revoke on the live control stream and revokes
    // its own outbound edge with the matching grant id (epoch advances once).
    let deadline = std::time::Instant::now() + Duration::from_secs(3);
    loop {
        let (state, epoch, grant) = relation_row(&harness.db_b, &harness.id_a, "outbound");
        if state == "revoked" {
            assert_eq!(epoch, 2, "peer epoch advances exactly once");
            assert_eq!(grant, GRANT);
            break;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "peer did not receive relation.revoke: {state}/{epoch}"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let (a_state, a_epoch, _) = relation_row(&harness.db_a, &harness.id_b, "inbound");
    assert_eq!(a_state, "revoked");
    assert_eq!(a_epoch, 2);
    assert!(
        !harness
            .coord_b
            .is_routable(&harness.id_a)
            .expect("routable"),
        "revoked outbound grant clears the peer projection"
    );
    let (status, _) = simple_get(harness.gateway_addr, &silent_target).await;
    assert_eq!(status, 403);

    // Duplicate and stale notifications are ignored without another epoch
    // bump; unrelated edge identities are ignored as well.
    let duplicate = nexcab_protocol::message::RelationRevoke {
        node_id: harness.id_a.clone(),
        grants: vec![nexcab_protocol::enrollment::GrantRef {
            caller: harness.id_b.clone(),
            owner: harness.id_a.clone(),
            grant_id: GRANT.to_owned(),
        }],
    };
    harness
        .node_a
        .manager
        .notify_relation_revoke(&harness.id_b, duplicate);
    let stale = nexcab_protocol::message::RelationRevoke {
        node_id: harness.id_a.clone(),
        grants: vec![nexcab_protocol::enrollment::GrantRef {
            caller: harness.id_b.clone(),
            owner: harness.id_a.clone(),
            grant_id: "e".repeat(64),
        }],
    };
    harness
        .node_a
        .manager
        .notify_relation_revoke(&harness.id_b, stale);
    let unrelated = nexcab_protocol::message::RelationRevoke {
        node_id: harness.id_a.clone(),
        grants: vec![nexcab_protocol::enrollment::GrantRef {
            caller: "f".repeat(64),
            owner: "9".repeat(64),
            grant_id: GRANT.to_owned(),
        }],
    };
    harness
        .node_a
        .manager
        .notify_relation_revoke(&harness.id_b, unrelated);
    tokio::time::sleep(Duration::from_millis(150)).await;
    let (state, epoch, _) = relation_row(&harness.db_b, &harness.id_a, "outbound");
    assert_eq!(state, "revoked");
    assert_eq!(epoch, 2, "duplicates/stale/unrelated must not bump epoch");

    let fired = wait_for_revocation_fired(&harness.invoke_a, snapshot[0].id).await;
    assert_eq!(fired.cancelled_lease_ids.len(), 1);
    wait_until(
        || harness.invoke_a.in_flight() == 0,
        "captured lease released after grace",
    )
    .await;
    let _ = tokio::time::timeout(Duration::from_secs(2), slow)
        .await
        .expect("entry request finishes after forced cancellation");

    harness.gateway_shutdown.send(true).ok();
    harness.node_b.stop().await;
    harness.node_a.stop().await;
}

// ===== P5 W2: cross-node WebSocket over real SSH sessions =====

/// RFC 6455 §1.3 canonical client key.
const WS_TEST_KEY: &str = "dGhlIHNhbXBsZSBub25jZQ==";

/// Encodes one WebSocket frame; `mask_key` `Some` produces a masked
/// client-to-server frame, `None` an unmasked server-to-client frame.
/// Test-only minimal codec (the production gateway never parses frames).
fn encode_ws_test_frame(opcode: u8, payload: &[u8], mask_key: Option<[u8; 4]>) -> Vec<u8> {
    let len = payload.len();
    assert!(len <= 0xffff, "test frame codec caps at 65535");
    let mut out = Vec::with_capacity(14 + len);
    out.push(0x80 | opcode);
    match mask_key {
        Some(key) => {
            if len < 126 {
                out.push(0x80 | len as u8);
            } else {
                out.push(0x80 | 126);
                out.extend_from_slice(&(len as u16).to_be_bytes());
            }
            out.extend_from_slice(&key);
            for (index, byte) in payload.iter().enumerate() {
                out.push(byte ^ key[index % 4]);
            }
        }
        None => {
            if len < 126 {
                out.push(len as u8);
            } else {
                out.push(126);
                out.extend_from_slice(&(len as u16).to_be_bytes());
            }
            out.extend_from_slice(payload);
        }
    }
    out
}

/// Reads one WebSocket frame from a stream (handles masked and unmasked
/// frames; 64-bit lengths are out of scope). Test-only.
async fn read_ws_test_frame(stream: &mut TcpStream) -> Option<(u8, Vec<u8>)> {
    let mut header = [0u8; 2];
    stream.read_exact(&mut header).await.ok()?;
    let opcode = header[0] & 0x0f;
    let masked = header[1] & 0x80 != 0;
    let mut length = (header[1] & 0x7f) as usize;
    if length == 126 {
        let mut extended = [0u8; 2];
        stream.read_exact(&mut extended).await.ok()?;
        length = u16::from_be_bytes(extended) as usize;
    } else if length == 127 {
        return None;
    }
    let mut mask = [0u8; 4];
    if masked {
        stream.read_exact(&mut mask).await.ok()?;
    }
    let mut payload = vec![0u8; length];
    stream.read_exact(&mut payload).await.ok()?;
    if masked {
        for (index, byte) in payload.iter_mut().enumerate() {
            *byte ^= mask[index % 4];
        }
    }
    Some((opcode, payload))
}

/// A TCP stream with a read buffer that preserves bytes beyond a consumed
/// head (the `101` head and the first frame may share a TCP segment).
/// Test-only.
struct BufferedTest {
    stream: TcpStream,
    buf: Vec<u8>,
    pos: usize,
}

impl BufferedTest {
    fn new(stream: TcpStream) -> Self {
        Self {
            stream,
            buf: Vec::new(),
            pos: 0,
        }
    }

    /// Reads up to and including the first `\r\n\r\n`, bounded at 64 KiB.
    async fn read_head(&mut self) -> std::io::Result<Vec<u8>> {
        loop {
            if let Some(position) = self.buf[self.pos..]
                .windows(4)
                .position(|window| window == b"\r\n\r\n")
            {
                let end = self.pos + position + 4;
                let head = self.buf[self.pos..end].to_vec();
                self.buf = self.buf[end..].to_vec();
                self.pos = 0;
                return Ok(head);
            }
            if self.buf.len() > 64 * 1024 {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "head too large",
                ));
            }
            self.buf.resize(self.buf.len() + 8192, 0);
            let start = self.buf.len() - 8192;
            let read = self.stream.read(&mut self.buf[start..]).await?;
            self.buf.truncate(start + read);
            if read == 0 {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::UnexpectedEof,
                    "closed before head complete",
                ));
            }
        }
    }

    /// Reads one WebSocket frame from the buffered stream.
    async fn read_frame(&mut self) -> Option<(u8, Vec<u8>)> {
        // Refill until two header bytes are available.
        while self.buf.len() - self.pos < 2 {
            self.buf.resize(self.buf.len() + 8192, 0);
            let start = self.buf.len() - 8192;
            let read = match self.stream.read(&mut self.buf[start..]).await {
                Ok(read) => read,
                Err(_) => return None,
            };
            self.buf.truncate(start + read);
            if read == 0 {
                return None;
            }
        }
        let header = [self.buf[self.pos], self.buf[self.pos + 1]];
        let opcode = header[0] & 0x0f;
        let masked = header[1] & 0x80 != 0;
        let mut length = (header[1] & 0x7f) as usize;
        let mut consumed = 2usize;
        if length == 126 {
            while self.buf.len() - self.pos < consumed + 2 {
                self.buf.resize(self.buf.len() + 8192, 0);
                let start = self.buf.len() - 8192;
                let read = self.stream.read(&mut self.buf[start..]).await.ok()?;
                self.buf.truncate(start + read);
                if read == 0 {
                    return None;
                }
            }
            length = u16::from_be_bytes([
                self.buf[self.pos + consumed],
                self.buf[self.pos + consumed + 1],
            ]) as usize;
            consumed += 2;
        } else if length == 127 {
            return None;
        }
        let mut mask = [0u8; 4];
        if masked {
            while self.buf.len() - self.pos < consumed + 4 {
                self.buf.resize(self.buf.len() + 8192, 0);
                let start = self.buf.len() - 8192;
                let read = self.stream.read(&mut self.buf[start..]).await.ok()?;
                self.buf.truncate(start + read);
                if read == 0 {
                    return None;
                }
            }
            mask.copy_from_slice(&self.buf[self.pos + consumed..self.pos + consumed + 4]);
            consumed += 4;
        }
        while self.buf.len() - self.pos < consumed + length {
            self.buf.resize(self.buf.len() + 8192, 0);
            let start = self.buf.len() - 8192;
            let read = self.stream.read(&mut self.buf[start..]).await.ok()?;
            self.buf.truncate(start + read);
            if read == 0 {
                return None;
            }
        }
        let mut payload = self.buf[self.pos + consumed..self.pos + consumed + length].to_vec();
        if masked {
            for (index, byte) in payload.iter_mut().enumerate() {
                *byte ^= mask[index % 4];
            }
        }
        self.pos += consumed + length;
        if self.pos == self.buf.len() {
            self.buf.clear();
            self.pos = 0;
        }
        Some((opcode, payload))
    }
}

/// Builds one WebSocket handshake GET for a gateway target.
fn ws_handshake_request(target: &str, key: &str) -> String {
    format!(
        "GET {target} HTTP/1.1\r\nHost: gateway.test\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: {key}\r\n\r\n"
    )
}

/// Sends one WebSocket handshake GET and returns the response head text.
async fn ws_handshake_head(addr: SocketAddr, target: &str) -> String {
    let mut stream = BufferedTest::new(TcpStream::connect(addr).await.expect("connect gateway"));
    stream
        .stream
        .write_all(ws_handshake_request(target, WS_TEST_KEY).as_bytes())
        .await
        .expect("write handshake");
    stream.stream.flush().await.expect("flush handshake");
    let head = stream.read_head().await.expect("response head");
    String::from_utf8_lossy(&head).into_owned()
}

/// The new→new cell of the frozen mixed-version matrix: both nodes declare
/// `websocket:[1]`, the entry session negotiates it, the owner admits the
/// WS-form invocation with the explicit upgrade confirmation, and the `101`
/// plus a transparent frame echo travel end to end over real SSH sessions.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cross_node_websocket_upgrade_end_to_end() {
    let mut harness = start_harness(HarnessOptions {
        websocket: true,
        ..HarnessOptions::default()
    })
    .await;

    let target = format!("/node:{}/api/ws/", harness.id_a);
    let mut stream = BufferedTest::new(
        TcpStream::connect(harness.gateway_addr)
            .await
            .expect("connect"),
    );
    stream
        .stream
        .write_all(ws_handshake_request(&target, WS_TEST_KEY).as_bytes())
        .await
        .expect("write handshake");
    stream.stream.flush().await.expect("flush handshake");

    // The owner validated the upstream 101 before committing its own; the
    // entry re-validates and commits to the client.
    let head = stream.read_head().await.expect("101 head");
    let head_text = String::from_utf8_lossy(&head).into_owned();
    assert!(
        head_text.starts_with("HTTP/1.1 101"),
        "expected the committed 101, got: {head_text}"
    );
    let expected_accept = nexcab_gateway::websocket_accept(WS_TEST_KEY);
    assert!(
        head_text
            .to_ascii_lowercase()
            .contains(&expected_accept.to_lowercase()),
        "accept value must match the client key: {head_text}"
    );
    assert_eq!(
        harness.upstream.ws_handshake_count(),
        1,
        "upstream dialed once"
    );

    // Transparent echo: a masked client frame comes back unmasked and
    // byte-exact through entry relay + owner relay + upstream.
    let payload = b"cross-node websocket echo".to_vec();
    let mask = [9u8, 8, 7, 6];
    let frame = encode_ws_test_frame(0x2, &payload, Some(mask));
    stream.stream.write_all(&frame).await.expect("write frame");
    stream.stream.flush().await.expect("flush frame");
    let (opcode, echoed) = stream.read_frame().await.expect("echo frame");
    assert_eq!(opcode, 0x2);
    assert_eq!(echoed, payload, "relay must be byte-exact");

    // The plain path on the same WS-capable sessions keeps its old
    // semantics (empty accept, plain forward).
    drop(stream);
    let (status, body) = simple_get(
        harness.gateway_addr,
        &format!("/node:{}/api/v1/echo", harness.id_a),
    )
    .await;
    assert_eq!(status, 200, "plain path regression: {body}");
    assert!(body.contains("echo:/v1/echo:0"), "body: {body}");

    harness.gateway_shutdown.send(true).ok();
    harness.node_b.stop().await;
    harness.node_a.stop().await;
}

/// The entry session did not negotiate `websocket:1` (harness without the
/// capability): a WS upgrade candidate is rejected with 501 before any
/// business stream opens — no WS-form frame, no plain GET, no upstream
/// touch (frozen mixed-version matrix, new→old cell).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cross_node_websocket_without_capability_is_501_before_business_stream() {
    let mut harness = start_harness(HarnessOptions::default()).await;
    let missing = format!("/node:{}/api/unregistered/", harness.id_a);
    let head = ws_handshake_head(harness.gateway_addr, &missing).await;
    assert!(
        head.starts_with("HTTP/1.1 404"),
        "a missing service must stay missing even without WS capability: {head}"
    );
    let target = format!("/node:{}/api/v1/echo", harness.id_a);
    let head = ws_handshake_head(harness.gateway_addr, &target).await;
    assert!(
        head.starts_with("HTTP/1.1 501"),
        "expected 501 before any business stream, got: {head}"
    );
    assert_eq!(harness.upstream.request_count(), 0, "never proxied plain");
    assert_eq!(
        harness.upstream.ws_handshake_count(),
        0,
        "never dialed the upstream"
    );

    harness.gateway_shutdown.send(true).ok();
    harness.node_b.stop().await;
    harness.node_a.stop().await;
}

/// The owner entry has no WebSocket policy: the owner rejects the WS-form
/// invocation with the new `not_implemented` code, which the entry maps to
/// 501; the upstream is never dialed and no plain fallback happens.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cross_node_websocket_owner_entry_without_policy_is_501() {
    let mut harness = start_harness(HarnessOptions {
        websocket: true,
        ..HarnessOptions::default()
    })
    .await;
    // The plain /v1/ entry carries no WebSocket policy.
    let target = format!("/node:{}/api/v1/echo", harness.id_a);
    let head = ws_handshake_head(harness.gateway_addr, &target).await;
    assert!(
        head.starts_with("HTTP/1.1 501"),
        "expected the owner not_implemented mapping, got: {head}"
    );
    assert_eq!(harness.upstream.request_count(), 0, "never proxied plain");
    assert_eq!(
        harness.upstream.ws_handshake_count(),
        0,
        "never dialed the upstream"
    );

    harness.gateway_shutdown.send(true).ok();
    harness.node_b.stop().await;
    harness.node_a.stop().await;
}

/// Frozen mixed-version matrix, new→old cell (P5 W4): the entry declares
/// `websocket:[1]` but the owner does not, so the session never negotiates
/// the capability. The entry rejects the WS upgrade candidate with 501
/// before any business stream opens — no WS-form frame, no plain GET, no
/// owner admission, no upstream touch.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cross_node_websocket_owner_without_capability_is_501() {
    let mut harness = start_harness(HarnessOptions {
        owner_ws: Some(WsDecl::Absent),
        entry_ws: Some(WsDecl::V1),
        ..HarnessOptions::default()
    })
    .await;
    let target = format!("/node:{}/api/v1/echo", harness.id_a);
    let head = ws_handshake_head(harness.gateway_addr, &target).await;
    assert!(
        head.starts_with("HTTP/1.1 501"),
        "expected 501 before any business stream, got: {head}"
    );
    assert_eq!(harness.upstream.request_count(), 0, "never proxied plain");
    assert_eq!(
        harness.upstream.ws_handshake_count(),
        0,
        "never dialed the upstream"
    );
    assert_eq!(
        harness.invoke_a.in_flight(),
        0,
        "owner never admitted: no WS-form frame reached it"
    );

    harness.gateway_shutdown.send(true).ok();
    harness.node_b.stop().await;
    harness.node_a.stop().await;
}

/// Frozen mixed-version matrix, old→new cell (P5 W4): the owner declares
/// `websocket:[1]` but the entry does not, so the session never negotiates
/// the capability. The entry rejects the WS upgrade candidate with 501
/// before any business stream opens; the old entry never sends a WS-form
/// frame, and the new owner never force-enables WS on a session without the
/// negotiated capability.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cross_node_websocket_entry_without_capability_is_501() {
    let mut harness = start_harness(HarnessOptions {
        websocket: true,
        owner_ws: Some(WsDecl::V1),
        entry_ws: Some(WsDecl::Absent),
        ..HarnessOptions::default()
    })
    .await;
    let target = format!("/node:{}/api/ws/", harness.id_a);
    let head = ws_handshake_head(harness.gateway_addr, &target).await;
    assert!(
        head.starts_with("HTTP/1.1 501"),
        "expected 501 before any business stream, got: {head}"
    );
    assert_eq!(harness.upstream.request_count(), 0, "never proxied plain");
    assert_eq!(
        harness.upstream.ws_handshake_count(),
        0,
        "never dialed the upstream"
    );
    assert_eq!(
        harness.invoke_a.in_flight(),
        0,
        "owner never admitted: no WS-form frame reached it"
    );

    harness.gateway_shutdown.send(true).ok();
    harness.node_b.stop().await;
    harness.node_a.stop().await;
}

/// Frozen mixed-version matrix, capability-conflict cell (P5 W4): both
/// nodes declare the capability but with disjoint versions (`websocket:[2]`
/// on the owner, `websocket:[1]` on the entry), so the negotiation result
/// has no `websocket` key. The entry rejects with 501 before any business
/// stream opens; a declared-but-unsolvable capability never enables WS.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cross_node_websocket_version_mismatch_is_501() {
    let mut harness = start_harness(HarnessOptions {
        owner_ws: Some(WsDecl::V2),
        entry_ws: Some(WsDecl::V1),
        ..HarnessOptions::default()
    })
    .await;
    let target = format!("/node:{}/api/v1/echo", harness.id_a);
    let head = ws_handshake_head(harness.gateway_addr, &target).await;
    assert!(
        head.starts_with("HTTP/1.1 501"),
        "expected 501 before any business stream, got: {head}"
    );
    assert_eq!(harness.upstream.request_count(), 0, "never proxied plain");
    assert_eq!(
        harness.upstream.ws_handshake_count(),
        0,
        "never dialed the upstream"
    );
    assert_eq!(
        harness.invoke_a.in_flight(),
        0,
        "owner never admitted: no WS-form frame reached it"
    );

    harness.gateway_shutdown.send(true).ok();
    harness.node_b.stop().await;
    harness.node_a.stop().await;
}

/// Frozen mixed-version matrix, generation-change cell (P5 W4): generation
/// one negotiates `websocket:1` and the WS path works end to end; the owner
/// then reconnects without the capability (fresh dispatcher and listener).
/// The new generation must not inherit the old capability: the WS candidate
/// is rejected with 501 before any business stream opens, and the plain
/// invoke on the new generation keeps its old semantics.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cross_node_websocket_generation_swap_drops_capability() {
    let mut harness = start_harness(HarnessOptions {
        websocket: true,
        ..HarnessOptions::default()
    })
    .await;
    // Generation one: both nodes declare `websocket:[1]`; the WS path works.
    let target = format!("/node:{}/api/ws/", harness.id_a);
    let mut stream = BufferedTest::new(
        TcpStream::connect(harness.gateway_addr)
            .await
            .expect("connect"),
    );
    stream
        .stream
        .write_all(ws_handshake_request(&target, WS_TEST_KEY).as_bytes())
        .await
        .expect("write handshake");
    stream.stream.flush().await.expect("flush handshake");
    let head = stream.read_head().await.expect("101 head");
    let head_text = String::from_utf8_lossy(&head).into_owned();
    assert!(
        head_text.starts_with("HTTP/1.1 101"),
        "generation one must negotiate WS: {head_text}"
    );
    let payload = b"generation one echo".to_vec();
    let mask = [1u8, 2, 3, 4];
    let frame = encode_ws_test_frame(0x1, &payload, Some(mask));
    stream.stream.write_all(&frame).await.expect("write frame");
    stream.stream.flush().await.expect("flush frame");
    let (opcode, echoed) = stream.read_frame().await.expect("echo frame");
    assert_eq!(opcode, 0x1);
    assert_eq!(echoed, payload);
    drop(stream);
    assert_eq!(harness.upstream.ws_handshake_count(), 1);

    // The owner reconnects without the capability: a fresh session
    // generation that must not inherit the old generation's negotiation.
    harness.regenerate_owner(WsDecl::Absent).await;

    let head = ws_handshake_head(harness.gateway_addr, &target).await;
    assert!(
        head.starts_with("HTTP/1.1 501"),
        "the new generation must reject WS before any business stream: {head}"
    );
    assert_eq!(
        harness.upstream.ws_handshake_count(),
        1,
        "no second upstream WS dial after the capability drop"
    );

    // The plain path on the new generation keeps its old semantics.
    let (status, body) = simple_get(
        harness.gateway_addr,
        &format!("/node:{}/api/v1/echo", harness.id_a),
    )
    .await;
    assert_eq!(
        status, 200,
        "plain path regression on new generation: {body}"
    );
    assert!(body.contains("echo:/v1/echo:0"), "body: {body}");

    harness.gateway_shutdown.send(true).ok();
    harness.node_b.stop().await;
    harness.node_a.stop().await;
}
