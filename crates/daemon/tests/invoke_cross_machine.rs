//! CAB-014 cross-machine HTTP gateway validation harness.
//!
//! Gated on environment variables so ordinary local runs skip it:
//!
//! - `NEXCAB_XMACHINE_ROLE` = `owner` or `entry`
//! - `NEXCAB_XMACHINE_BIND` = LAN `IP:port` in 39200-39299 (owner binds it)
//! - `NEXCAB_XMACHINE_OWNER_KEY_FILE` = owner Ed25519 OpenSSH private key PEM
//! - `NEXCAB_XMACHINE_ENTRY_KEY_FILE` = entry Ed25519 OpenSSH private key PEM
//!
//! The owner publishes one shared `/v1/` HTTP entry backed by a local echo
//! upstream and serves authorized business streams. The entry dials the owner,
//! waits for the directory projection, and performs two requests through its
//! local gateway (`/api/node:{owner_id}/...` and the display-name form). Swap
//! the two machines' roles for the reverse direction.

use std::collections::BTreeMap;
use std::fs;
use std::net::SocketAddr;
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use nexcab_daemon::config::NodeMode;
use nexcab_daemon::directory_sync::DirectorySyncCoordinator;
use nexcab_daemon::gateway::RegistryRouteSource;
use nexcab_daemon::invoke::InvocationCoordinator;
use nexcab_daemon::peer::{
    DialCredential, PeerConnectionState, PeerDirectory, PeerEnvironment, PeerManager,
    PeerRuntimeConfig,
};
use nexcab_daemon::services::ServiceRegistry;
use nexcab_daemon::session::{HandshakeConfig, SessionDispatcher};
use nexcab_gateway::{GatewayServer, RemoteNodeRouter};
use nexcab_protocol::version::CapabilityMap;
use nexcab_transport::{NodeKeypair, ServerConfig, TransportListener};
use rusqlite::{Connection, params};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;
use tokio::task::JoinHandle;

const BOUND: Duration = Duration::from_secs(20);
const GRANT: &str = "c7d8e9f00123456789abcdef0123456789abcdef0123456789abcdef01234567";

fn env(name: &str) -> Option<String> {
    std::env::var(name).ok().filter(|value| !value.is_empty())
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
        heartbeat_interval: Duration::from_millis(100),
        heartbeat_ttl: Duration::from_millis(1500),
        backoff_base: Duration::from_millis(50),
        backoff_max: Duration::from_millis(200),
        jitter_percent: 0,
    }
}

fn set_relation(path: &Path, peer: &str, direction: &str, grant_id: &str) {
    let connection = Connection::open(path).expect("open db");
    connection
        .execute(
            "INSERT INTO relations (peer, direction, state, epoch, grant_id, operation_id) \
             VALUES (?1, ?2, 'active', 1, ?3, 'op-xmachine') \
             ON CONFLICT(peer, direction) DO UPDATE SET state = 'active', grant_id = excluded.grant_id",
            params![peer, direction, grant_id],
        )
        .expect("upsert relation");
}

fn load_key(path: &str) -> NodeKeypair {
    let pem = fs::read_to_string(path).expect("read key file");
    NodeKeypair::from_openssh(&pem).expect("parse ed25519 openssh key")
}

fn group_toml(endpoint: &str, upstream: &str) -> String {
    format!(
        "name = \"Group\"\nvisibility = \"shared\"\n[[entries]]\nid = \"api\"\nendpoint_type = \"http_path\"\nendpoint = \"{endpoint}\"\nupstream = \"{upstream}\"\n"
    )
}

struct EchoUpstream {
    addr: SocketAddr,
    targets: Arc<Mutex<Vec<String>>>,
}

impl EchoUpstream {
    async fn start() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind upstream");
        let addr = listener.local_addr().expect("upstream addr");
        let targets = Arc::new(Mutex::new(Vec::new()));
        let targets_clone = Arc::clone(&targets);
        tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = listener.accept().await else {
                    break;
                };
                let targets = Arc::clone(&targets_clone);
                tokio::spawn(async move {
                    let mut head = Vec::new();
                    let mut temp = [0u8; 1024];
                    loop {
                        if let Some(position) = head.windows(4).position(|w| w == b"\r\n\r\n") {
                            head.truncate(position);
                            break;
                        }
                        let read = match stream.read(&mut temp).await {
                            Ok(0) | Err(_) => return,
                            Ok(read) => read,
                        };
                        head.extend_from_slice(&temp[..read]);
                        if head.len() > 16 * 1024 {
                            return;
                        }
                    }
                    let text = String::from_utf8_lossy(&head).into_owned();
                    let target = text
                        .lines()
                        .next()
                        .and_then(|line| line.split(' ').nth(1))
                        .unwrap_or("")
                        .to_owned();
                    targets.lock().expect("targets").push(target.clone());
                    let body = format!("remote-echo:{target}");
                    let response = format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        body.len(),
                        body
                    );
                    let _ = stream.write_all(response.as_bytes()).await;
                    let _ = stream.flush().await;
                });
            }
        });
        Self { addr, targets }
    }
}

async fn owner_role(owner_key: NodeKeypair, entry_id: String, bind: SocketAddr) {
    let temp = tempfile::tempdir().expect("temp");
    let db = temp.path().join("owner.sqlite");
    let services = temp.path().join("services");
    fs::create_dir(&services).expect("services dir");
    let upstream = EchoUpstream::start().await;
    let (registry, _consumer) = ServiceRegistry::open(&services, 8).expect("registry");
    registry
        .add_group(
            "v1",
            &group_toml(
                "/v1/",
                &format!("http://127.0.0.1:{}", upstream.addr.port()),
            ),
        )
        .expect("add group");
    let registry = Arc::new(registry);
    let coord = Arc::new(DirectorySyncCoordinator::open(&db, owner_key.node_id()).expect("coord"));
    set_relation(&db, &entry_id, "inbound", GRANT);
    coord
        .publish_shared("node-owner", &registry.current_snapshot())
        .expect("publish");
    let invoke = Arc::new(InvocationCoordinator::new(
        owner_key.node_id(),
        Arc::clone(&coord),
        Arc::clone(&registry),
    ));
    let directory = TestDirectory::new();
    let manager = PeerManager::new_with_coordinators(
        owner_key.node_id(),
        owner_key.clone(),
        dispatcher(&owner_key.node_id()),
        directory.clone(),
        runtime_config(),
        None,
        Some(Arc::clone(&coord)),
        None,
    );
    manager.attach_invocation(Arc::clone(&invoke));
    invoke.attach_peer_manager(&manager);
    directory.set(
        &entry_id,
        PeerEnvironment {
            mode: NodeMode::Passive,
            has_active_grant: true,
            addresses: Vec::new(),
            credential: None,
        },
    );

    let entry_key = load_key(&env("NEXCAB_XMACHINE_ENTRY_KEY_FILE").expect("entry key file"));
    let listener = TransportListener::bind(
        bind,
        ServerConfig::new(
            owner_key.private_key().clone(),
            vec![entry_key.public_key().clone()],
        ),
    )
    .await
    .expect("bind owner listener");
    let local_addr = listener.local_addr().expect("owner listener addr");
    println!(
        "OWNER_LISTENING {local_addr} owner_id={} entry_id={entry_id}",
        owner_key.node_id()
    );
    let _ = entry_id;
    let manager_clone = manager.clone();
    let accept_join: JoinHandle<()> = tokio::spawn(async move {
        loop {
            match listener.accept().await {
                Ok(session) => manager_clone.offer_accepted(session).await,
                Err(_) => tokio::time::sleep(Duration::from_millis(10)).await,
            }
        }
    });

    let deadline = tokio::time::Instant::now() + BOUND;
    loop {
        let served = upstream.targets.lock().expect("targets").len() >= 2;
        if served && invoke.in_flight() == 0 {
            break;
        }
        if tokio::time::Instant::now() >= deadline {
            panic!(
                "owner timed out waiting for remote invocations to finish: targets={:?} in_flight={}",
                upstream.targets.lock().expect("targets").clone(),
                invoke.in_flight()
            );
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let targets = upstream.targets.lock().expect("targets").clone();
    println!("OWNER_UPSTREAM_TARGETS {targets:?}");
    assert_eq!(targets.len(), 2);
    assert!(targets.iter().any(|target| target == "/v1/hello?x=1"));
    assert!(targets.iter().any(|target| target == "/v1/hello?y=2"));
    assert_eq!(invoke.in_flight(), 0);
    println!("CROSS_MACHINE_INVOKE_OWNER_PASS");
    accept_join.abort();
    manager.shutdown().await;
}

async fn entry_role(entry_key: NodeKeypair, owner_key: NodeKeypair, owner_addr: SocketAddr) {
    let temp = tempfile::tempdir().expect("temp");
    let db = temp.path().join("entry.sqlite");
    let services = temp.path().join("services");
    fs::create_dir(&services).expect("services dir");
    let (registry, _consumer) = ServiceRegistry::open(&services, 8).expect("registry");
    let registry = Arc::new(registry);
    let coord = Arc::new(DirectorySyncCoordinator::open(&db, entry_key.node_id()).expect("coord"));
    set_relation(&db, &owner_key.node_id(), "outbound", GRANT);
    let invoke = Arc::new(InvocationCoordinator::new(
        entry_key.node_id(),
        Arc::clone(&coord),
        Arc::clone(&registry),
    ));
    let directory = TestDirectory::new();
    let manager = PeerManager::new_with_coordinators(
        entry_key.node_id(),
        entry_key.clone(),
        dispatcher(&entry_key.node_id()),
        directory.clone(),
        runtime_config(),
        None,
        Some(Arc::clone(&coord)),
        None,
    );
    manager.attach_invocation(Arc::clone(&invoke));
    invoke.attach_peer_manager(&manager);
    directory.set(
        &owner_key.node_id(),
        PeerEnvironment {
            mode: NodeMode::Active,
            has_active_grant: true,
            addresses: vec![owner_addr],
            credential: Some(DialCredential::PublicKey(owner_key.public_key().clone())),
        },
    );
    manager.start();
    manager.ensure_connected(&owner_key.node_id());

    let deadline = tokio::time::Instant::now() + BOUND;
    loop {
        let ready = matches!(
            manager
                .status(&owner_key.node_id())
                .map(|status| status.state),
            Some(PeerConnectionState::Ready { .. })
        );
        let synced = coord.is_routable(&owner_key.node_id()).unwrap_or(false);
        if ready && synced {
            break;
        }
        if tokio::time::Instant::now() >= deadline {
            println!(
                "ENTRY owner_pin={} own_id={}",
                owner_key.node_id(),
                entry_key.node_id()
            );
            panic!(
                "entry timed out waiting for Ready session and directory projection: status={:?} sync={:?}",
                manager.status(&owner_key.node_id()).map(|s| s.state),
                coord.sync_status(&owner_key.node_id()).map(|s| s.state)
            );
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }

    let routes = Arc::new(RegistryRouteSource::new(Arc::clone(&registry), None));
    let router: Arc<dyn RemoteNodeRouter> = invoke.clone();
    let server = Arc::new(GatewayServer::new(routes).with_remote_router(router));
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind gateway");
    let gateway_addr = listener.local_addr().expect("gateway addr");
    let (shutdown, shutdown_rx) = watch::channel(false);
    tokio::spawn(async move {
        let _ = server.serve_listener(listener, shutdown_rx).await;
    });

    for (target, expected) in [
        (
            format!("/api/node:{}/v1/hello?x=1", owner_key.node_id()),
            "remote-echo:/v1/hello?x=1",
        ),
        (
            "/api/node:node-owner/v1/hello?y=2".to_owned(),
            "remote-echo:/v1/hello?y=2",
        ),
    ] {
        let mut stream = TcpStream::connect(gateway_addr)
            .await
            .expect("connect gateway");
        let raw = format!("GET {target} HTTP/1.1\r\nHost: entry.test\r\nConnection: close\r\n\r\n");
        stream.write_all(raw.as_bytes()).await.expect("write");
        stream.flush().await.expect("flush");
        let mut response = Vec::new();
        let _ =
            tokio::time::timeout(Duration::from_secs(10), stream.read_to_end(&mut response)).await;
        let text = String::from_utf8_lossy(&response).into_owned();
        assert!(text.starts_with("HTTP/1.1 200"), "target {target}: {text}");
        assert!(text.contains(expected), "target {target}: {text}");
    }
    println!("CROSS_MACHINE_INVOKE_ENTRY_PASS");
    let _ = shutdown.send(true);
    manager.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cross_machine_invoke_harness() {
    let Some(role) = env("NEXCAB_XMACHINE_ROLE") else {
        return;
    };
    if role == "genkeys" {
        for variable in [
            "NEXCAB_XMACHINE_OWNER_KEY_FILE",
            "NEXCAB_XMACHINE_ENTRY_KEY_FILE",
        ] {
            let path = env(variable).expect("key file path");
            let key = NodeKeypair::generate().expect("generate key");
            let mut file = fs::File::create(&path).expect("create key file");
            key.write_openssh(&mut file).expect("write key file");
        }
        println!("CROSS_MACHINE_GENKEYS_PASS");
        return;
    }
    let owner_key = load_key(&env("NEXCAB_XMACHINE_OWNER_KEY_FILE").expect("owner key"));
    let entry_key = load_key(&env("NEXCAB_XMACHINE_ENTRY_KEY_FILE").expect("entry key"));
    match role.as_str() {
        "owner" => {
            let bind: SocketAddr = env("NEXCAB_XMACHINE_BIND")
                .expect("bind addr")
                .parse()
                .expect("valid bind addr");
            owner_role(owner_key, entry_key.node_id(), bind).await;
        }
        "entry" => {
            let owner_addr: SocketAddr = env("NEXCAB_XMACHINE_BIND")
                .expect("owner addr")
                .parse()
                .expect("valid owner addr");
            entry_role(entry_key, owner_key, owner_addr).await;
        }
        other => panic!("unknown role: {other}"),
    }
}
