//! Protocol 1.2 TCP forwarding integration tests over real SSH sessions.
//!
//! Two in-process nodes (owner and entry) establish one real SSH transport
//! session with protocol 1.2 and capability `tcp:[3]`. The entry node handles
//! local client connections through [`TcpCoordinator::serve_local_connection`],
//! which opens a real SSH business channel, writes `tcp.open`, waits for
//! `tcp.accept`/`tcp.reject` and then copies bytes in both directions.
//!
//! Entry-side local client connections are represented by in-memory duplex
//! streams: wiring the entry to the local loopback listener and gateway is a
//! later stage, so this test exercises the full network path (local stream ->
//! SSH channel -> owner admission -> loopback upstream) without one.

use std::collections::BTreeMap;
use std::fs;
use std::net::SocketAddr;
use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use nexcab_daemon::config::NodeMode;
use nexcab_daemon::directory_sync::DirectorySyncCoordinator;
use nexcab_daemon::peer::{
    DialCredential, PeerConnectionState, PeerDirectory, PeerEnvironment, PeerManager,
    PeerRuntimeConfig,
};
use nexcab_daemon::services::ServiceRegistry;
use nexcab_daemon::session::{HandshakeConfig, SessionDispatcher, write_node_message};
use nexcab_daemon::tcp::forward::{
    EntryDenial, EntryOutcome, MAX_ENTRY_REJECTION_RECORDS, TcpCoordinator, TcpLimits,
};
use nexcab_protocol::message::{NodeMessage, ServiceRejectCode, TcpOpen};
use nexcab_protocol::version::{CapabilityMap, tcp_capability_map};
use nexcab_transport::{NodeKeypair, ServerConfig, TransportListener};
use rusqlite::{Connection, params};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::watch;
use tokio::task::JoinHandle;
use tokio::time::Instant;

const GRANT: &str = "c7d8e9f00123456789abcdef0123456789abcdef0123456789abcdef01234567";
const BOUND: Duration = Duration::from_secs(10);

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

#[derive(Clone, Copy)]
enum HandshakeProfile {
    PlainNoTcp,
    TcpComplete,
    TcpWithoutComplete,
}

fn dispatcher_profile(node_id: &str, profile: HandshakeProfile) -> Arc<SessionDispatcher> {
    let mut config =
        HandshakeConfig::new(node_id.to_owned()).with_handshake_timeout(Duration::from_secs(5));
    match profile {
        HandshakeProfile::PlainNoTcp => {}
        HandshakeProfile::TcpComplete => {
            config = config.with_capabilities(tcp_capability_map());
        }
        HandshakeProfile::TcpWithoutComplete => {
            let mut capabilities = CapabilityMap::new();
            capabilities.insert("tcp".to_owned(), vec![1]);
            config = config.with_capabilities(capabilities);
        }
    }
    Arc::new(SessionDispatcher::new(config))
}

fn runtime_config() -> PeerRuntimeConfig {
    PeerRuntimeConfig {
        heartbeat_interval: Duration::from_millis(50),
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
             VALUES (?1, ?2, 'active', 1, ?3, 'op-tcp') \
             ON CONFLICT(peer, direction) DO UPDATE SET state = 'active', grant_id = excluded.grant_id, epoch = 1",
            params![peer, direction, grant_id],
        )
        .expect("upsert relation");
}

fn revoke_inbound(path: &Path, peer: &str) {
    let connection = Connection::open(path).expect("open db");
    connection
        .execute(
            "UPDATE relations SET state = 'revoked', epoch = epoch + 1 \
             WHERE peer = ?1 AND direction = 'inbound'",
            params![peer],
        )
        .expect("revoke relation");
}

fn tcp_group_toml(entry_id: &str, upstream_port: u16) -> String {
    format!(
        "name = \"Group\"\nvisibility = \"shared\"\n[[entries]]\nid = \"{entry_id}\"\nendpoint_type = \"tcp_port\"\nupstream = \"127.0.0.1:{upstream_port}\"\n"
    )
}

/// Loopback upstream that reads until EOF, records accepts and replies once.
struct HalfCloseUpstream {
    addr: SocketAddr,
    accepts: Arc<AtomicUsize>,
    task: JoinHandle<()>,
}

impl HalfCloseUpstream {
    async fn start() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind upstream");
        let addr = listener.local_addr().expect("upstream addr");
        let accepts = Arc::new(AtomicUsize::new(0));
        let counter = Arc::clone(&accepts);
        let task = tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = listener.accept().await else {
                    break;
                };
                counter.fetch_add(1, Ordering::SeqCst);
                tokio::spawn(async move {
                    let mut received = Vec::new();
                    let mut buffer = [0u8; 1024];
                    loop {
                        match stream.read(&mut buffer).await {
                            Ok(0) => break,
                            Ok(read) => received.extend_from_slice(&buffer[..read]),
                            Err(_) => return,
                        }
                    }
                    let reply = format!("done:{}", String::from_utf8_lossy(&received));
                    let _ = stream.write_all(reply.as_bytes()).await;
                    let _ = stream.shutdown().await;
                });
            }
        });
        Self {
            addr,
            accepts,
            task,
        }
    }

    fn accepts(&self) -> usize {
        self.accepts.load(Ordering::SeqCst)
    }
}

impl Drop for HalfCloseUpstream {
    fn drop(&mut self) {
        self.task.abort();
    }
}

/// Loopback upstream that echoes every byte and keeps the connection open.
struct EchoUpstream {
    addr: SocketAddr,
    accepts: Arc<AtomicUsize>,
    task: JoinHandle<()>,
}

impl EchoUpstream {
    async fn start() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind upstream");
        let addr = listener.local_addr().expect("upstream addr");
        let accepts = Arc::new(AtomicUsize::new(0));
        let counter = Arc::clone(&accepts);
        let task = tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = listener.accept().await else {
                    break;
                };
                counter.fetch_add(1, Ordering::SeqCst);
                tokio::spawn(async move {
                    let mut buffer = [0u8; 4096];
                    loop {
                        match stream.read(&mut buffer).await {
                            Ok(0) | Err(_) => break,
                            Ok(read) => {
                                if stream.write_all(&buffer[..read]).await.is_err() {
                                    break;
                                }
                            }
                        }
                    }
                });
            }
        });
        Self {
            addr,
            accepts,
            task,
        }
    }

    fn accepts(&self) -> usize {
        self.accepts.load(Ordering::SeqCst)
    }
}

impl Drop for EchoUpstream {
    fn drop(&mut self) {
        self.task.abort();
    }
}

/// Loopback upstream that half-closes its write side first and keeps reading.
struct GreetingUpstream {
    addr: SocketAddr,
    accepts: Arc<AtomicUsize>,
    received: Arc<Mutex<Vec<u8>>>,
    task: JoinHandle<()>,
}

impl GreetingUpstream {
    async fn start(greeting: Vec<u8>) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind upstream");
        let addr = listener.local_addr().expect("upstream addr");
        let accepts = Arc::new(AtomicUsize::new(0));
        let received = Arc::new(Mutex::new(Vec::new()));
        let counter = Arc::clone(&accepts);
        let sink = Arc::clone(&received);
        let greeting = Arc::new(greeting);
        let task = tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = listener.accept().await else {
                    break;
                };
                counter.fetch_add(1, Ordering::SeqCst);
                let sink = Arc::clone(&sink);
                let greeting = Arc::clone(&greeting);
                tokio::spawn(async move {
                    // Half-close the upstream write side first, then drain the
                    // client direction until the client half-closes too.
                    let _ = stream.write_all(&greeting).await;
                    let _ = stream.shutdown().await;
                    let mut buffer = [0u8; 1024];
                    loop {
                        match stream.read(&mut buffer).await {
                            Ok(0) | Err(_) => break,
                            Ok(read) => sink
                                .lock()
                                .expect("received")
                                .extend_from_slice(&buffer[..read]),
                        }
                    }
                });
            }
        });
        Self {
            addr,
            accepts,
            received,
            task,
        }
    }

    fn accepts(&self) -> usize {
        self.accepts.load(Ordering::SeqCst)
    }

    fn received(&self) -> Vec<u8> {
        self.received.lock().expect("received").clone()
    }
}

impl Drop for GreetingUpstream {
    fn drop(&mut self) {
        self.task.abort();
    }
}

/// Loopback upstream that accepts connections and keeps them open without
/// ever reading, forcing sustained backpressure on the forwarding path.
struct HoldingUpstream {
    addr: SocketAddr,
    accepts: Arc<AtomicUsize>,
    accept_signal: watch::Sender<usize>,
    held: Arc<Mutex<Vec<tokio::net::TcpStream>>>,
    task: JoinHandle<()>,
}

impl HoldingUpstream {
    async fn start() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind upstream");
        let addr = listener.local_addr().expect("upstream addr");
        let accepts = Arc::new(AtomicUsize::new(0));
        let (accept_signal, _accept_watch) = watch::channel(0usize);
        let held = Arc::new(Mutex::new(Vec::new()));
        let counter = Arc::clone(&accepts);
        let signal = accept_signal.clone();
        let sink = Arc::clone(&held);
        let task = tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = listener.accept().await else {
                    break;
                };
                counter.fetch_add(1, Ordering::SeqCst);
                // Publish the new count right after the atomic counter
                // increments so tests can wait event-driven for a given
                // accept count instead of polling.
                let _ = signal.send(counter.load(Ordering::SeqCst));
                sink.lock().expect("held").push(stream);
            }
        });
        Self {
            addr,
            accepts,
            accept_signal,
            held,
            task,
        }
    }

    fn accepts(&self) -> usize {
        self.accepts.load(Ordering::SeqCst)
    }

    /// Subscribes a receiver tracking the accepted-connection count. The
    /// watch channel keeps the latest count, so a subscriber created after
    /// earlier accepts still observes those counts and is woken by every
    /// subsequent one.
    fn accept_watch(&self) -> watch::Receiver<usize> {
        self.accept_signal.subscribe()
    }
}

impl Drop for HoldingUpstream {
    fn drop(&mut self) {
        self.task.abort();
        self.held.lock().expect("held").clear();
    }
}

enum Upstream {
    HalfClose(HalfCloseUpstream),
    Echo(EchoUpstream),
    Greeting(GreetingUpstream),
    Holding(HoldingUpstream),
}

impl Upstream {
    fn port(&self) -> u16 {
        match self {
            Self::HalfClose(upstream) => upstream.addr.port(),
            Self::Echo(upstream) => upstream.addr.port(),
            Self::Greeting(upstream) => upstream.addr.port(),
            Self::Holding(upstream) => upstream.addr.port(),
        }
    }

    fn accepts(&self) -> usize {
        match self {
            Self::HalfClose(upstream) => upstream.accepts(),
            Self::Echo(upstream) => upstream.accepts(),
            Self::Greeting(upstream) => upstream.accepts(),
            Self::Holding(upstream) => upstream.accepts(),
        }
    }
}

struct Nodes {
    _owner_temp: tempfile::TempDir,
    _entry_temp: tempfile::TempDir,
    owner_key: NodeKeypair,
    entry_key: NodeKeypair,
    owner_db: std::path::PathBuf,
    entry_db: std::path::PathBuf,
    owner_mgr: PeerManager,
    entry_mgr: PeerManager,
    owner_tcp: Arc<TcpCoordinator>,
    entry_tcp: Arc<TcpCoordinator>,
    upstream: Upstream,
    accept_task: JoinHandle<()>,
}

impl Nodes {
    async fn start(
        owner_limits: TcpLimits,
        entry_limits: TcpLimits,
        tcp_handshake: bool,
        upstream: Upstream,
    ) -> Self {
        let profile = if tcp_handshake {
            HandshakeProfile::TcpComplete
        } else {
            HandshakeProfile::PlainNoTcp
        };
        Self::start_with_profiles(owner_limits, entry_limits, profile, profile, upstream).await
    }

    async fn start_with_profiles(
        owner_limits: TcpLimits,
        entry_limits: TcpLimits,
        owner_profile: HandshakeProfile,
        entry_profile: HandshakeProfile,
        upstream: Upstream,
    ) -> Self {
        let owner_key = NodeKeypair::generate().expect("owner key");
        let entry_key = NodeKeypair::generate().expect("entry key");
        let owner_id = owner_key.node_id();
        let entry_id = entry_key.node_id();
        let owner_temp = tempfile::tempdir().expect("owner temp");
        let entry_temp = tempfile::tempdir().expect("entry temp");
        let owner_db = owner_temp.path().join("owner.sqlite");
        let entry_db = entry_temp.path().join("entry.sqlite");
        let owner_services = owner_temp.path().join("services");
        fs::create_dir(&owner_services).expect("owner services");
        let entry_services = entry_temp.path().join("services");
        fs::create_dir(&entry_services).expect("entry services");

        let (owner_registry, _owner_changes) =
            ServiceRegistry::open(&owner_services, 8).expect("owner registry");
        owner_registry
            .add_group("g", &tcp_group_toml("webui-tcp", upstream.port()))
            .expect("add tcp group");
        let owner_registry = Arc::new(owner_registry);
        nexcab_daemon::storage::create_database(&owner_db, &owner_key.node_id())
            .expect("create owner database");
        let owner_directory = Arc::new(
            DirectorySyncCoordinator::open(&owner_db, owner_key.node_id()).expect("owner sync"),
        );
        set_relation(&owner_db, &entry_id, "inbound", GRANT);
        owner_directory
            .publish_shared("node-owner", &owner_registry.current_snapshot())
            .expect("publish owner directory");

        let owner_tcp = Arc::new(TcpCoordinator::with_limits(
            owner_id.clone(),
            Arc::clone(&owner_directory),
            Arc::clone(&owner_registry),
            owner_limits,
        ));
        let owner_peers = TestDirectory::new();
        let owner_mgr = PeerManager::new_with_coordinators(
            owner_id.clone(),
            owner_key.clone(),
            dispatcher_profile(&owner_id, owner_profile),
            owner_peers.clone(),
            runtime_config(),
            None,
            Some(Arc::clone(&owner_directory)),
            None,
        );
        owner_mgr.attach_tcp(Arc::clone(&owner_tcp));
        owner_tcp.attach_peer_manager(&owner_mgr);
        owner_peers.set(
            &entry_id,
            PeerEnvironment {
                mode: NodeMode::Passive,
                has_active_grant: true,
                addresses: Vec::new(),
                credential: None,
            },
        );

        let listener = TransportListener::bind(
            "127.0.0.1:0".parse().expect("addr"),
            ServerConfig::new(
                owner_key.private_key().clone(),
                vec![entry_key.public_key().clone()],
            ),
        )
        .await
        .expect("bind owner listener");
        let owner_addr = listener.local_addr().expect("owner listener addr");
        let accept_mgr = owner_mgr.clone();
        let accept_task = tokio::spawn(async move {
            loop {
                match listener.accept().await {
                    Ok(session) => accept_mgr.offer_accepted(session).await,
                    Err(_) => tokio::time::sleep(Duration::from_millis(10)).await,
                }
            }
        });

        let (entry_registry, _entry_changes) =
            ServiceRegistry::open(&entry_services, 8).expect("entry registry");
        let entry_registry = Arc::new(entry_registry);
        nexcab_daemon::storage::create_database(&entry_db, &entry_id)
            .expect("create entry database");
        let entry_directory =
            Arc::new(DirectorySyncCoordinator::open(&entry_db, &entry_id).expect("entry sync"));
        set_relation(&entry_db, &owner_id, "outbound", GRANT);
        let entry_tcp = Arc::new(TcpCoordinator::with_limits(
            entry_id.clone(),
            Arc::clone(&entry_directory),
            Arc::clone(&entry_registry),
            entry_limits,
        ));
        let entry_peers = TestDirectory::new();
        entry_peers.set(
            &owner_id,
            PeerEnvironment {
                mode: NodeMode::Active,
                has_active_grant: true,
                addresses: vec![owner_addr],
                credential: Some(DialCredential::PublicKey(owner_key.public_key().clone())),
            },
        );
        let entry_mgr = PeerManager::new_with_coordinators(
            entry_id.clone(),
            entry_key.clone(),
            dispatcher_profile(&entry_id, entry_profile),
            entry_peers,
            runtime_config(),
            None,
            Some(Arc::clone(&entry_directory)),
            None,
        );
        entry_mgr.attach_tcp(Arc::clone(&entry_tcp));
        entry_tcp.attach_peer_manager(&entry_mgr);
        entry_mgr.start();
        entry_mgr.ensure_connected(&owner_id);

        let nodes = Self {
            _owner_temp: owner_temp,
            _entry_temp: entry_temp,
            owner_key,
            entry_key,
            owner_db,
            entry_db,
            owner_mgr,
            entry_mgr,
            owner_tcp,
            entry_tcp,
            upstream,
            accept_task,
        };
        wait_ready(&nodes).await;
        nodes
    }

    fn spawn_entry_connection(
        &self,
        mapping_active: bool,
    ) -> (
        tokio::io::DuplexStream,
        tokio::task::JoinHandle<EntryOutcome>,
    ) {
        let (client, server_end) = tokio::io::duplex(128 * 1024);
        let coord = Arc::clone(&self.entry_tcp);
        let owner_id = self.owner_key.node_id();
        let task = tokio::spawn(async move {
            coord
                .serve_local_connection(
                    owner_id,
                    "webui-tcp".to_owned(),
                    mapping_active,
                    server_end,
                )
                .await
        });
        (client, task)
    }

    fn upstream_received(&self) -> Vec<u8> {
        match &self.upstream {
            Upstream::Greeting(upstream) => upstream.received(),
            _ => Vec::new(),
        }
    }

    fn assert_resources_released(&self) {
        assert_eq!(
            self.owner_tcp.in_flight(),
            0,
            "owner lease must be released"
        );
        assert_eq!(
            self.owner_tcp.budget_usage(),
            (0, 0),
            "owner permits released"
        );
        assert_eq!(
            self.entry_tcp.budget_usage(),
            (0, 0),
            "entry permits released"
        );
    }

    /// Waits briefly for the asynchronous graceful teardown (the owner
    /// releases after observing the entry closer's CHANNEL_CLOSE), then
    /// asserts every lease, permit and tunnel record is gone.
    async fn wait_resources_released(&self) {
        let deadline = Instant::now() + Duration::from_secs(2);
        while self.owner_tcp.in_flight() != 0
            || self.owner_tcp.budget_usage() != (0, 0)
            || self.entry_tcp.budget_usage() != (0, 0)
            || self.entry_tcp.entry_tunnels() != 0
        {
            assert!(
                Instant::now() < deadline,
                "resources did not release: owner={:?} entry={:?} tunnels={}",
                (self.owner_tcp.in_flight(), self.owner_tcp.budget_usage()),
                self.entry_tcp.budget_usage(),
                self.entry_tcp.entry_tunnels()
            );
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        self.assert_resources_released();
    }

    async fn shutdown(self) {
        self.accept_task.abort();
        self.entry_mgr.shutdown().await;
        self.owner_mgr.shutdown().await;
    }
}

async fn wait_ready(nodes: &Nodes) {
    let deadline = Instant::now() + BOUND;
    loop {
        let entry_ready = matches!(
            nodes
                .entry_mgr
                .status(&nodes.owner_key.node_id())
                .map(|status| status.state),
            Some(PeerConnectionState::Ready { .. })
        );
        let owner_ready = matches!(
            nodes
                .owner_mgr
                .status(&nodes.entry_key.node_id())
                .map(|status| status.state),
            Some(PeerConnectionState::Ready { .. })
        );
        let session_known = nodes
            .entry_tcp
            .session_negotiated(&nodes.owner_key.node_id())
            .is_some();
        // The entry only opens a channel after the owner's shared tcp_port
        // entry is in its own directory projection; wait for it here.
        let projection_listed = Connection::open(&nodes.entry_db)
            .ok()
            .and_then(|db| {
                db.query_row(
                    "SELECT COUNT(*) FROM remote_directory_projections WHERE source_node_id = ?1",
                    params![nodes.owner_key.node_id()],
                    |row| row.get::<_, i64>(0),
                )
                .ok()
            })
            .unwrap_or(0)
            > 0;
        if entry_ready && owner_ready && session_known && projection_listed {
            return;
        }
        assert!(
            Instant::now() < deadline,
            "nodes did not become ready (entry={entry_ready} owner={owner_ready} session={session_known} projection={projection_listed})"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tcp_forward_over_real_ssh_channel_preserves_half_close() {
    let upstream = HalfCloseUpstream::start().await;
    let nodes = Nodes::start(
        TcpLimits::default(),
        TcpLimits::default(),
        true,
        Upstream::HalfClose(upstream),
    )
    .await;
    let (mut client, task) = nodes.spawn_entry_connection(true);
    client.write_all(b"hello").await.expect("write payload");
    client.flush().await.expect("flush payload");
    // Half-close the client write side; the upstream replies after EOF.
    client.shutdown().await.expect("half close");
    let mut reply = Vec::new();
    tokio::time::timeout(BOUND, client.read_to_end(&mut reply))
        .await
        .expect("reply bound")
        .expect("read reply");
    assert_eq!(String::from_utf8_lossy(&reply), "done:hello");
    let outcome = tokio::time::timeout(BOUND, task)
        .await
        .expect("task bound")
        .expect("task join");
    assert_eq!(
        outcome,
        EntryOutcome::Forwarded {
            uploaded: 5,
            downloaded: 10
        }
    );
    assert_eq!(nodes.upstream.accepts(), 1);
    nodes.wait_resources_released().await;
    nodes.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tcp_forward_owner_rejection_is_forwarded_to_local_client() {
    let upstream = EchoUpstream::start().await;
    let nodes = Nodes::start(
        TcpLimits::default(),
        TcpLimits::default(),
        true,
        Upstream::Echo(upstream),
    )
    .await;
    // Revoke the owner-side inbound grant while the entry still believes the
    // outbound edge is active: the entry gate passes, the owner must reject.
    revoke_inbound(&nodes.owner_db, &nodes.entry_key.node_id());
    let (mut client, task) = nodes.spawn_entry_connection(true);
    let outcome = tokio::time::timeout(BOUND, task)
        .await
        .expect("task bound")
        .expect("task join");
    assert_eq!(
        outcome,
        EntryOutcome::Rejected(ServiceRejectCode::Unauthorized)
    );
    // No byte was forwarded to the client and the local connection is closed.
    let mut reply = Vec::new();
    tokio::time::timeout(BOUND, client.read_to_end(&mut reply))
        .await
        .expect("client close bound")
        .expect("read client");
    assert!(reply.is_empty(), "rejection must not forward any byte");
    assert_eq!(
        nodes.upstream.accepts(),
        0,
        "rejected open must not dial upstream"
    );
    let rejections = nodes.entry_tcp.entry_rejections();
    assert_eq!(rejections.len(), 1);
    assert_eq!(rejections[0].code, ServiceRejectCode::Unauthorized);
    assert_eq!(rejections[0].entry_id, "webui-tcp");
    nodes.wait_resources_released().await;
    nodes.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tcp_forward_owner_budget_rejects_overload_and_recovers() {
    let upstream = EchoUpstream::start().await;
    let limits = TcpLimits {
        per_service_in_flight: 1,
        global_in_flight: 8,
        ..TcpLimits::default()
    };
    // The owner node enforces the per-service limit under test; the entry
    // keeps its default budget so the channel is actually opened.
    let nodes = Nodes::start(limits, TcpLimits::default(), true, Upstream::Echo(upstream)).await;

    // First connection holds the single per-service permit while it echoes.
    let (mut first, first_task) = nodes.spawn_entry_connection(true);
    first.write_all(b"a").await.expect("write first");
    let mut echo = [0u8; 1];
    tokio::time::timeout(BOUND, first.read_exact(&mut echo))
        .await
        .expect("echo bound")
        .expect("echo read");
    assert_eq!(&echo, b"a");
    assert_eq!(nodes.owner_tcp.in_flight(), 1);

    // Second connection is rejected with overloaded over the real channel.
    let (mut second, second_task) = nodes.spawn_entry_connection(true);
    let outcome = tokio::time::timeout(BOUND, second_task)
        .await
        .expect("task bound")
        .expect("task join");
    assert_eq!(
        outcome,
        EntryOutcome::Rejected(ServiceRejectCode::Overloaded)
    );
    let mut second_reply = Vec::new();
    let _ = tokio::time::timeout(BOUND, second.read_to_end(&mut second_reply)).await;
    assert!(second_reply.is_empty());
    assert_eq!(nodes.upstream.accepts(), 1, "overloaded open must not dial");

    // Close the first connection; permits are released and a new connection
    // is admitted again.
    drop(first);
    let first_outcome = tokio::time::timeout(BOUND, first_task)
        .await
        .expect("first task bound")
        .expect("first task join");
    assert!(matches!(first_outcome, EntryOutcome::Forwarded { .. }));
    wait_until(&nodes.owner_tcp, |coord| coord.in_flight() == 0).await;

    let (mut third, third_task) = nodes.spawn_entry_connection(true);
    third.write_all(b"c").await.expect("write third");
    let mut echo = [0u8; 1];
    tokio::time::timeout(BOUND, third.read_exact(&mut echo))
        .await
        .expect("echo bound")
        .expect("echo read");
    assert_eq!(&echo, b"c");
    drop(third);
    let third_outcome = tokio::time::timeout(BOUND, third_task)
        .await
        .expect("third task bound")
        .expect("third task join");
    assert!(matches!(third_outcome, EntryOutcome::Forwarded { .. }));
    nodes.wait_resources_released().await;
    nodes.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tcp_forward_forced_cancel_closes_both_ends_over_real_ssh() {
    let upstream = EchoUpstream::start().await;
    let nodes = Nodes::start(
        TcpLimits::default(),
        TcpLimits::default(),
        true,
        Upstream::Echo(upstream),
    )
    .await;
    let (mut client, task) = nodes.spawn_entry_connection(true);
    client.write_all(b"x").await.expect("write");
    let mut echo = [0u8; 1];
    tokio::time::timeout(BOUND, client.read_exact(&mut echo))
        .await
        .expect("echo bound")
        .expect("echo read");
    assert_eq!(&echo, b"x");
    assert_eq!(nodes.owner_tcp.in_flight(), 1);

    // Capture and force-cancel the established lease on the owner side: the
    // channel and both ends close and the permits are released once.
    let captured = nodes
        .owner_tcp
        .publish_entry_change("webui-tcp", Instant::now());
    assert_eq!(captured.len(), 1);
    assert_eq!(nodes.owner_tcp.force_cancel_captured(&captured), 1);

    let mut remainder = Vec::new();
    tokio::time::timeout(BOUND, client.read_to_end(&mut remainder))
        .await
        .expect("client close bound")
        .expect("read client");
    assert!(remainder.is_empty(), "no bytes after the cancelled channel");
    // The local client stays open and idle (its write side is never closed):
    // the entry tunnel must still finish promptly because the SSH channel was
    // fully closed, not half-closed.
    let outcome = tokio::time::timeout(Duration::from_secs(2), task)
        .await
        .expect("entry tunnel must finish promptly with an idle local client")
        .expect("task join");
    assert!(
        matches!(outcome, EntryOutcome::Interrupted { .. }),
        "unexpected outcome after owner cancel: {outcome:?}"
    );
    assert_eq!(
        nodes.entry_tcp.entry_tunnels(),
        0,
        "entry tunnel record cleared"
    );
    nodes.wait_resources_released().await;
    assert_eq!(nodes.upstream.accepts(), 1);

    // Same SSH session is still usable and re-admits a new connection after
    // the forced cancel: no reconnect involved.
    let (mut reused, reused_task) = nodes.spawn_entry_connection(true);
    reused.write_all(b"z").await.expect("write reused");
    let mut echo = [0u8; 1];
    tokio::time::timeout(BOUND, reused.read_exact(&mut echo))
        .await
        .expect("reused echo bound")
        .expect("reused echo read");
    assert_eq!(&echo, b"z");
    drop(reused);
    drop(client);
    let reused_outcome = tokio::time::timeout(BOUND, reused_task)
        .await
        .expect("reused task bound")
        .expect("reused task join");
    assert!(
        matches!(reused_outcome, EntryOutcome::Forwarded { .. }),
        "reused connection must forward normally: {reused_outcome:?}"
    );
    assert_eq!(nodes.upstream.accepts(), 2);
    nodes.wait_resources_released().await;
    nodes.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tcp_forward_session_close_cancels_entry_tunnel_and_releases_permits() {
    let upstream = EchoUpstream::start().await;
    let nodes = Nodes::start(
        TcpLimits::default(),
        TcpLimits::default(),
        true,
        Upstream::Echo(upstream),
    )
    .await;
    let (mut client, task) = nodes.spawn_entry_connection(true);
    client.write_all(b"y").await.expect("write");
    let mut echo = [0u8; 1];
    tokio::time::timeout(BOUND, client.read_exact(&mut echo))
        .await
        .expect("echo bound")
        .expect("echo read");
    assert_eq!(&echo, b"y");
    assert_eq!(nodes.entry_tcp.entry_tunnels(), 1);
    // Close the entry peer session while the local client stays idle: the
    // tunnel is cancelled, the client connection closed and permits released.
    nodes.entry_mgr.shutdown().await;
    let mut remainder = Vec::new();
    tokio::time::timeout(BOUND, client.read_to_end(&mut remainder))
        .await
        .expect("client close bound")
        .expect("read client");
    assert!(remainder.is_empty());
    let outcome = tokio::time::timeout(BOUND, task)
        .await
        .expect("task bound")
        .expect("task join");
    assert_eq!(nodes.entry_tcp.entry_tunnels(), 0);
    assert!(
        matches!(outcome, EntryOutcome::Interrupted { .. }),
        "unexpected outcome after session close: {outcome:?}"
    );
    assert_eq!(nodes.entry_tcp.budget_usage(), (0, 0));
    nodes.accept_task.abort();
    nodes.owner_mgr.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tcp_forward_requires_tcp_capabilities_and_active_mapping() {
    let upstream = EchoUpstream::start().await;
    // Baseline session without tcp capabilities: the entry gate refuses before
    // opening any channel.
    let nodes = Nodes::start(
        TcpLimits::default(),
        TcpLimits::default(),
        false,
        Upstream::Echo(upstream),
    )
    .await;
    let (mut client, task) = nodes.spawn_entry_connection(true);
    let outcome = tokio::time::timeout(BOUND, task)
        .await
        .expect("task bound")
        .expect("task join");
    assert_eq!(outcome, EntryOutcome::Denied(EntryDenial::ProtocolNotReady));
    let mut reply = Vec::new();
    tokio::time::timeout(BOUND, client.read_to_end(&mut reply))
        .await
        .expect("client close bound")
        .expect("read client");
    assert!(reply.is_empty());
    assert_eq!(nodes.upstream.accepts(), 0);
    assert!(nodes.entry_tcp.entry_rejections().is_empty());

    // Session without tcp capabilities receiving a `tcp.open` on a business channel: it
    // is a protocol violation, the owner closes the channel and writes no
    // reply frame at all (no `tcp.reject`).
    let generation = match nodes
        .entry_mgr
        .status(&nodes.owner_key.node_id())
        .map(|status| status.state)
    {
        Some(PeerConnectionState::Ready { generation, .. }) => generation,
        other => panic!("entry session not ready: {other:?}"),
    };
    let mut stream = nodes
        .entry_mgr
        .open_stream(&nodes.owner_key.node_id(), generation)
        .await
        .expect("open channel on no-tcp session");
    write_node_message(
        &mut stream,
        &NodeMessage::TcpOpen(TcpOpen {
            entry_id: "webui-tcp".to_owned(),
            grant_id: GRANT.to_owned(),
        }),
    )
    .await
    .expect("write tcp.open");
    let mut violating_reply = Vec::new();
    tokio::time::timeout(BOUND, stream.read_to_end(&mut violating_reply))
        .await
        .expect("violating channel close bound")
        .expect("read violating channel");
    assert!(
        violating_reply.is_empty(),
        "no-tcp session must close a violating tcp.open channel without any reply frame"
    );
    nodes.wait_resources_released().await;
    nodes.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tcp_forward_denies_inactive_mapping_without_channel() {
    let upstream = EchoUpstream::start().await;
    let nodes = Nodes::start(
        TcpLimits::default(),
        TcpLimits::default(),
        true,
        Upstream::Echo(upstream),
    )
    .await;
    let (mut client, task) = nodes.spawn_entry_connection(false);
    let outcome = tokio::time::timeout(BOUND, task)
        .await
        .expect("task bound")
        .expect("task join");
    assert_eq!(outcome, EntryOutcome::Denied(EntryDenial::MappingInactive));
    let mut reply = Vec::new();
    tokio::time::timeout(BOUND, client.read_to_end(&mut reply))
        .await
        .expect("client close bound")
        .expect("read client");
    assert!(reply.is_empty());
    assert_eq!(nodes.upstream.accepts(), 0);
    nodes.wait_resources_released().await;
    nodes.shutdown().await;
}

async fn wait_until(coord: &TcpCoordinator, predicate: impl Fn(&TcpCoordinator) -> bool) {
    let deadline = Instant::now() + BOUND;
    while !predicate(coord) {
        assert!(Instant::now() < deadline, "condition timed out");
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tcp_forward_upstream_half_close_keeps_client_to_owner_flow() {
    let greeting: &'static [u8] = b"hello-from-upstream";
    let upstream = GreetingUpstream::start(greeting.to_vec()).await;
    let nodes = Nodes::start(
        TcpLimits::default(),
        TcpLimits::default(),
        true,
        Upstream::Greeting(upstream),
    )
    .await;

    let (mut client, task) = nodes.spawn_entry_connection(true);
    // The upstream half-closes its write side first: the client observes the
    // greeting followed by EOF while its own write side stays open.
    let mut received = Vec::new();
    tokio::time::timeout(BOUND, client.read_to_end(&mut received))
        .await
        .expect("greeting bound")
        .expect("read greeting");
    assert_eq!(received, greeting);
    // The reverse direction is still usable after the upstream half-close.
    client
        .write_all(b"late-request")
        .await
        .expect("write after upstream half-close");
    client.flush().await.expect("flush late request");
    client.shutdown().await.expect("half close client");

    let outcome = tokio::time::timeout(BOUND, task)
        .await
        .expect("task bound")
        .expect("task join");
    assert_eq!(
        outcome,
        EntryOutcome::Forwarded {
            uploaded: 12,
            downloaded: greeting.len() as u64,
        }
    );
    assert_eq!(nodes.upstream.accepts(), 1);
    // The upstream task drains asynchronously after the entry task finishes.
    let deadline = Instant::now() + BOUND;
    while nodes.upstream_received() != b"late-request" {
        assert!(
            Instant::now() < deadline,
            "bytes written after the upstream half-close must reach the upstream, got {:?}",
            nodes.upstream_received()
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    nodes.wait_resources_released().await;
    nodes.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tcp_forward_continuous_rejections_keep_diagnostics_bounded() {
    let upstream = EchoUpstream::start().await;
    let nodes = Nodes::start(
        TcpLimits::default(),
        TcpLimits::default(),
        true,
        Upstream::Echo(upstream),
    )
    .await;
    revoke_inbound(&nodes.owner_db, &nodes.entry_key.node_id());
    let attempts = MAX_ENTRY_REJECTION_RECORDS + 6;
    for index in 0..attempts {
        let (mut client, task) = nodes.spawn_entry_connection(true);
        let outcome = tokio::time::timeout(BOUND, task)
            .await
            .unwrap_or_else(|_| panic!("attempt {index} timed out"))
            .expect("task join");
        assert_eq!(
            outcome,
            EntryOutcome::Rejected(ServiceRejectCode::Unauthorized),
            "attempt {index}"
        );
        let mut reply = Vec::new();
        tokio::time::timeout(BOUND, client.read_to_end(&mut reply))
            .await
            .expect("client close bound")
            .expect("read client");
        assert!(reply.is_empty(), "attempt {index} forwarded bytes");
    }
    let rejections = nodes.entry_tcp.entry_rejections();
    assert_eq!(
        rejections.len(),
        MAX_ENTRY_REJECTION_RECORDS,
        "continuous rejections must stay bounded"
    );
    assert!(
        rejections
            .iter()
            .all(|record| record.code == ServiceRejectCode::Unauthorized)
    );
    assert_eq!(
        nodes.upstream.accepts(),
        0,
        "no rejected open dialed upstream"
    );
    nodes.wait_resources_released().await;
    nodes.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tcp_forward_tail_bytes_complete_on_clean_close() {
    // 200000 bytes delivered before a clean close must arrive completely.
    let payload: Vec<u8> = (0..200_000u32).map(|value| (value % 251) as u8).collect();
    let expected = payload.clone();
    let upstream = GreetingUpstream::start(payload).await;
    let nodes = Nodes::start(
        TcpLimits::default(),
        TcpLimits::default(),
        true,
        Upstream::Greeting(upstream),
    )
    .await;
    let (mut client, task) = nodes.spawn_entry_connection(true);
    let mut received = Vec::with_capacity(expected.len());
    tokio::time::timeout(BOUND, client.read_to_end(&mut received))
        .await
        .expect("tail bound")
        .expect("read tail");
    assert_eq!(received, expected, "tail bytes must arrive completely");
    client.shutdown().await.expect("half close client");
    let outcome = tokio::time::timeout(BOUND, task)
        .await
        .expect("task bound")
        .expect("task join");
    assert_eq!(
        outcome,
        EntryOutcome::Forwarded {
            uploaded: 0,
            downloaded: 200_000,
        }
    );
    // The owner task finishes its own teardown asynchronously right after the
    // entry side observed EOF; wait for its lease to be released.
    let release_deadline = Instant::now() + BOUND;
    while nodes.owner_tcp.in_flight() != 0 || nodes.owner_tcp.budget_usage() != (0, 0) {
        assert!(
            Instant::now() < release_deadline,
            "owner resources did not release"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    nodes.wait_resources_released().await;
    nodes.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn tcp_forward_forced_cancel_under_backpressure_releases_and_reuses() {
    let upstream = EchoUpstream::start().await;
    let nodes = Nodes::start(
        TcpLimits::default(),
        TcpLimits::default(),
        true,
        Upstream::Echo(upstream),
    )
    .await;
    let (mut client, task) = nodes.spawn_entry_connection(true);
    client.write_all(b"x").await.expect("write");
    let mut echo = [0u8; 1];
    tokio::time::timeout(BOUND, client.read_exact(&mut echo))
        .await
        .expect("echo bound")
        .expect("echo read");
    assert_eq!(&echo, b"x");

    // Sustained backpressure: write 700000 more bytes while the client reads
    // only 128 KiB and then stops (128 KiB duplex + 128 KiB read buffer cannot
    // absorb the echo, so the entry-to-local write blocks under backpressure).
    let (mut reader, mut writer) = tokio::io::split(client);
    let read_task = tokio::spawn(async move {
        let mut buf = vec![0u8; 64 * 1024];
        let mut total = 0usize;
        while total < 128 * 1024 {
            let want = (128 * 1024 - total).min(buf.len());
            let read = reader.read(&mut buf[..want]).await.expect("read echo");
            if read == 0 {
                break;
            }
            total += read;
        }
        // Stop reading and keep the local client alive.
        reader
    });
    let write_task = tokio::spawn(async move {
        let payload = vec![7u8; 700_000];
        let _ = writer.write_all(&payload).await;
        writer
    });
    tokio::time::sleep(Duration::from_millis(300)).await;
    let captured = nodes
        .owner_tcp
        .publish_entry_change("webui-tcp", Instant::now());
    assert_eq!(captured.len(), 1);
    assert_eq!(nodes.owner_tcp.force_cancel_captured(&captured), 1);

    // The bounded drain window releases the entry tunnel although the local
    // client stays alive and is not reading.
    let outcome = tokio::time::timeout(Duration::from_secs(3), task)
        .await
        .expect("entry tunnel must finish under backpressure within the drain window")
        .expect("task join");
    assert!(
        matches!(outcome, EntryOutcome::Interrupted { .. }),
        "unexpected outcome under backpressure cancel: {outcome:?}"
    );
    assert_eq!(nodes.entry_tcp.entry_tunnels(), 0);
    nodes.wait_resources_released().await;
    assert_eq!(nodes.upstream.accepts(), 1);

    // The same SSH session re-admits a new connection after the cancel.
    let (mut reused, reused_task) = nodes.spawn_entry_connection(true);
    reused.write_all(b"z").await.expect("write reused");
    let mut reused_echo = [0u8; 1];
    tokio::time::timeout(BOUND, reused.read_exact(&mut reused_echo))
        .await
        .expect("reused echo bound")
        .expect("reused echo read");
    assert_eq!(&reused_echo, b"z");
    drop(reused);
    let reused_outcome = tokio::time::timeout(BOUND, reused_task)
        .await
        .expect("reused task bound")
        .expect("reused task join");
    assert!(
        matches!(reused_outcome, EntryOutcome::Forwarded { .. }),
        "reused connection must forward normally: {reused_outcome:?}"
    );
    assert_eq!(nodes.upstream.accepts(), 2);

    read_task.abort();
    write_task.abort();
    nodes.wait_resources_released().await;
    nodes.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn tcp_forward_owner_side_backpressure_force_cancel_releases_and_reuses() {
    let upstream = HoldingUpstream::start().await;
    // Subscribe before the upstream moves into the node set so no accept can
    // be missed; the watch channel keeps the latest count.
    let mut accept_watch = upstream.accept_watch();
    let nodes = Nodes::start(
        TcpLimits::default(),
        TcpLimits::default(),
        true,
        Upstream::Holding(upstream),
    )
    .await;
    // The upstream never reads: the owner-to-upstream direction blocks under
    // backpressure, and the client never reads, so the entry-to-local
    // direction blocks as well. Both sides are under sustained backpressure.
    let (client, task) = nodes.spawn_entry_connection(true);
    let (_reader, mut writer) = tokio::io::split(client);
    let write_task = tokio::spawn(async move {
        let payload = vec![5u8; 700_000];
        let _ = writer.write_all(&payload).await;
        writer
    });
    tokio::time::sleep(Duration::from_millis(300)).await;
    let deadline = Instant::now() + BOUND;
    while nodes.owner_tcp.in_flight() == 0 {
        assert!(Instant::now() < deadline, "owner lease not registered");
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    // Owner force-cancel while its own upstream write is blocked and the
    // entry local write is blocked: both sides must release within the bound.
    let captured = nodes
        .owner_tcp
        .publish_entry_change("webui-tcp", Instant::now());
    assert_eq!(captured.len(), 1);
    assert_eq!(nodes.owner_tcp.force_cancel_captured(&captured), 1);
    let outcome = tokio::time::timeout(Duration::from_secs(3), task)
        .await
        .expect("entry tunnel must finish under owner+entry backpressure")
        .expect("task join");
    assert!(
        matches!(outcome, EntryOutcome::Interrupted { .. }),
        "unexpected outcome: {outcome:?}"
    );
    let release_deadline = Instant::now() + Duration::from_secs(3);
    while nodes.owner_tcp.in_flight() != 0
        || nodes.owner_tcp.budget_usage() != (0, 0)
        || nodes.entry_tcp.budget_usage() != (0, 0)
        || nodes.entry_tcp.entry_tunnels() != 0
    {
        assert!(
            Instant::now() < release_deadline,
            "backpressure cancel must release both sides: owner={:?} entry={:?} tunnels={}",
            (nodes.owner_tcp.in_flight(), nodes.owner_tcp.budget_usage()),
            nodes.entry_tcp.budget_usage(),
            nodes.entry_tcp.entry_tunnels(),
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert_eq!(nodes.upstream.accepts(), 1);

    // Same SSH session re-admits a new connection after the cancel. The
    // owner registers the lease (5.6) before dialing the upstream outside
    // the admission lock (5.7), so the second upstream accept can lag the
    // lease. Wait for both within the original BOUND, event-driven on the
    // upstream accept-completion signal instead of polling sleeps.
    let (mut reused, reused_task) = nodes.spawn_entry_connection(true);
    reused.write_all(b"q").await.expect("write reused");
    let reuse_deadline = Instant::now() + BOUND;
    loop {
        let lease_registered = nodes.owner_tcp.in_flight() != 0;
        let second_accept = *accept_watch.borrow_and_update() >= 2;
        if lease_registered && second_accept {
            break;
        }
        let remaining = reuse_deadline.saturating_duration_since(Instant::now());
        assert!(
            !remaining.is_zero(),
            "reused lease or second upstream accept not reached within BOUND: \
             lease_registered={lease_registered} second_accept={second_accept} \
             accepts={}",
            nodes.upstream.accepts(),
        );
        tokio::select! {
            changed = accept_watch.changed() => {
                assert!(changed.is_ok(), "upstream accept signal closed early");
            }
            // Deadline backstop: the lease registration has no event source,
            // so re-check it on every bounded wake even without a new accept.
            _ = tokio::time::sleep(remaining.min(Duration::from_millis(10))) => {}
        }
    }
    assert_eq!(nodes.upstream.accepts(), 2);
    // The reused connection is admitted and held by the silent upstream; force
    // cancel it as well so both sides release before shutdown.
    let captured = nodes
        .owner_tcp
        .publish_entry_change("webui-tcp", Instant::now());
    assert_eq!(captured.len(), 1);
    assert_eq!(nodes.owner_tcp.force_cancel_captured(&captured), 1);
    // The reused tunnel must finish within the same drain window as the
    // first one. The exact outcome depends on where the capture lands
    // relative to the owner re-check: after `tcp.accept` the forced cancel
    // aborts the copy (Interrupted); during establishment the owner may
    // close the channel without a frame or write one reject, which the
    // contract treats equivalently, so only completion is asserted here.
    // Outcome variants are deliberately not asserted: the capture races the
    // owner re-check by design.
    tokio::time::timeout(Duration::from_secs(3), reused_task)
        .await
        .expect("reused tunnel must finish after force cancel within the drain window")
        .expect("reused task join");
    drop(reused);
    let final_deadline = Instant::now() + Duration::from_secs(3);
    while nodes.owner_tcp.in_flight() != 0
        || nodes.owner_tcp.budget_usage() != (0, 0)
        || nodes.entry_tcp.budget_usage() != (0, 0)
        || nodes.entry_tcp.entry_tunnels() != 0
    {
        assert!(
            Instant::now() < final_deadline,
            "resources did not release after reuse: owner={:?} entry={:?}",
            (nodes.owner_tcp.in_flight(), nodes.owner_tcp.budget_usage()),
            nodes.entry_tcp.budget_usage(),
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    // The cancelled tunnel must not trigger any further upstream dial while
    // it is reclaimed: the whole test accepts exactly two connections.
    assert_eq!(nodes.upstream.accepts(), 2);
    write_task.abort();
    let _ = write_task.await;
    nodes.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn tcp_forward_half_closed_slow_reader_completes_tail_beyond_drain_window() {
    // 400000 bytes tail with the client half-closed first and then reading
    // slowly (8 KiB every 60 ms, about 2.9 s total). The local duplex buffer
    // (128 KiB) cannot absorb the tail, so the forwarding drain itself only
    // finishes after the client has read ~272 KiB at ~2 s. Every byte must
    // arrive; the graceful close path has no timer at all.
    let payload: Vec<u8> = (0..400_000u32).map(|value| (value % 251) as u8).collect();
    let expected = payload.clone();
    let upstream = GreetingUpstream::start(payload).await;
    let nodes = Nodes::start(
        TcpLimits::default(),
        TcpLimits::default(),
        true,
        Upstream::Greeting(upstream),
    )
    .await;
    let (mut client, task) = nodes.spawn_entry_connection(true);
    // Half-close the client write side first; the reverse direction keeps
    // transferring while the client reads slowly.
    client.shutdown().await.expect("half close client");
    let started = std::time::Instant::now();
    let mut received = Vec::with_capacity(expected.len());
    let mut chunk = vec![0u8; 8 * 1024];
    while received.len() < expected.len() {
        let want = (expected.len() - received.len()).min(chunk.len());
        let read = tokio::time::timeout(BOUND, client.read(&mut chunk[..want]))
            .await
            .expect("slow read bound")
            .expect("slow read");
        assert!(read > 0, "unexpected EOF after {} bytes", received.len());
        received.extend_from_slice(&chunk[..read]);
        tokio::time::sleep(Duration::from_millis(60)).await;
    }
    let elapsed = started.elapsed();
    assert!(
        elapsed > Duration::from_secs(2),
        "slow read must exceed any former stall window, elapsed={elapsed:?}"
    );
    assert_eq!(received, expected, "tail bytes must arrive completely");
    let mut trailing = [0u8; 1];
    let tail = tokio::time::timeout(BOUND, client.read(&mut trailing))
        .await
        .expect("final eof bound")
        .expect("final eof read");
    assert_eq!(tail, 0, "clean EOF after the full tail");
    let outcome = tokio::time::timeout(BOUND, task)
        .await
        .expect("task bound")
        .expect("task join");
    assert_eq!(
        outcome,
        EntryOutcome::Forwarded {
            uploaded: 0,
            downloaded: 400_000,
        }
    );
    let release_deadline = Instant::now() + BOUND;
    while nodes.owner_tcp.in_flight() != 0 || nodes.owner_tcp.budget_usage() != (0, 0) {
        assert!(
            Instant::now() < release_deadline,
            "owner resources did not release"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(nodes.upstream.accepts(), 1);
    nodes.wait_resources_released().await;
    nodes.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn tcp_forward_half_closed_paused_reader_completes_tail() {
    // 400000 bytes tail: the client half-closes its write side, then pauses
    // 1800 ms without reading at all before reading everything. The graceful
    // close path has no timer, so every byte must arrive.
    let payload: Vec<u8> = (0..400_000u32).map(|value| (value % 251) as u8).collect();
    let expected = payload.clone();
    let upstream = GreetingUpstream::start(payload).await;
    let nodes = Nodes::start(
        TcpLimits::default(),
        TcpLimits::default(),
        true,
        Upstream::Greeting(upstream),
    )
    .await;
    let (mut client, task) = nodes.spawn_entry_connection(true);
    client.shutdown().await.expect("half close client");
    tokio::time::sleep(Duration::from_millis(1800)).await;
    let mut received = Vec::with_capacity(expected.len());
    let mut chunk = vec![0u8; 8 * 1024];
    while received.len() < expected.len() {
        let want = (expected.len() - received.len()).min(chunk.len());
        let read = tokio::time::timeout(BOUND, client.read(&mut chunk[..want]))
            .await
            .expect("paused read bound")
            .expect("paused read");
        assert!(read > 0, "unexpected EOF after {} bytes", received.len());
        received.extend_from_slice(&chunk[..read]);
    }
    assert_eq!(
        received, expected,
        "paused-reader tail bytes must be complete"
    );
    let mut trailing = [0u8; 1];
    let tail = tokio::time::timeout(BOUND, client.read(&mut trailing))
        .await
        .expect("final eof bound")
        .expect("final eof read");
    assert_eq!(tail, 0, "clean EOF after the full tail");
    let outcome = tokio::time::timeout(BOUND, task)
        .await
        .expect("task bound")
        .expect("task join");
    assert_eq!(
        outcome,
        EntryOutcome::Forwarded {
            uploaded: 0,
            downloaded: 400_000,
        }
    );
    let release_deadline = Instant::now() + BOUND;
    while nodes.owner_tcp.in_flight() != 0 || nodes.owner_tcp.budget_usage() != (0, 0) {
        assert!(
            Instant::now() < release_deadline,
            "owner resources did not release"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(nodes.upstream.accepts(), 1);
    nodes.wait_resources_released().await;
    nodes.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn tcp_forward_strong_cancel_with_trickle_reader_releases_within_bound() {
    // After the owner force-cancels, a reader that keeps taking 1 byte every
    // 350 ms must NOT keep the entry tunnel alive: an owner close observed by
    // the entry while still copying is an abort and releases immediately.
    let upstream = EchoUpstream::start().await;
    let nodes = Nodes::start(
        TcpLimits::default(),
        TcpLimits::default(),
        true,
        Upstream::Echo(upstream),
    )
    .await;
    let (mut client, task) = nodes.spawn_entry_connection(true);
    client.write_all(b"x").await.expect("write");
    let mut echo = [0u8; 1];
    tokio::time::timeout(BOUND, client.read_exact(&mut echo))
        .await
        .expect("echo bound")
        .expect("echo read");
    assert_eq!(&echo, b"x");
    let (mut reader, mut writer) = tokio::io::split(client);
    let reader_task = tokio::spawn(async move {
        let mut buf = vec![0u8; 64 * 1024];
        let mut total = 0usize;
        while total < 128 * 1024 {
            let want = (128 * 1024 - total).min(buf.len());
            let read = reader.read(&mut buf[..want]).await.expect("read echo");
            if read == 0 {
                break;
            }
            total += read;
        }
        // Trickle 1 byte every 350 ms until the tunnel closes.
        let mut one = [0u8; 1];
        loop {
            match reader.read(&mut one).await {
                Ok(0) | Err(_) => break,
                Ok(_) => {}
            }
            tokio::time::sleep(Duration::from_millis(350)).await;
        }
        reader
    });
    let write_task = tokio::spawn(async move {
        let payload = vec![7u8; 700_000];
        let _ = writer.write_all(&payload).await;
        writer
    });
    // Let the fast 128 KiB phase finish and the trickle begin.
    tokio::time::sleep(Duration::from_millis(900)).await;
    let started = Instant::now();
    let captured = nodes
        .owner_tcp
        .publish_entry_change("webui-tcp", Instant::now());
    assert_eq!(captured.len(), 1);
    assert_eq!(nodes.owner_tcp.force_cancel_captured(&captured), 1);
    // Same 3 s bound as the existing strong-cancel assertions.
    let outcome = tokio::time::timeout(Duration::from_secs(3), task)
        .await
        .expect("entry tunnel must release within 3s even with a trickle reader")
        .expect("task join");
    assert!(
        matches!(outcome, EntryOutcome::Interrupted { .. }),
        "unexpected outcome after strong cancel: {outcome:?}"
    );
    assert_eq!(nodes.entry_tcp.entry_tunnels(), 0);
    nodes.wait_resources_released().await;
    assert!(
        started.elapsed() < Duration::from_secs(3),
        "release took {:?}",
        started.elapsed()
    );

    // Same SSH session re-admits a new connection afterwards.
    let (mut reused, reused_task) = nodes.spawn_entry_connection(true);
    reused.write_all(b"z").await.expect("write reused");
    let mut reused_echo = [0u8; 1];
    tokio::time::timeout(BOUND, reused.read_exact(&mut reused_echo))
        .await
        .expect("reused echo bound")
        .expect("reused echo read");
    assert_eq!(&reused_echo, b"z");
    drop(reused);
    let reused_outcome = tokio::time::timeout(BOUND, reused_task)
        .await
        .expect("reused task bound")
        .expect("reused task join");
    assert!(
        matches!(reused_outcome, EntryOutcome::Forwarded { .. }),
        "reused connection must forward normally: {reused_outcome:?}"
    );
    assert_eq!(nodes.upstream.accepts(), 2);
    reader_task.abort();
    write_task.abort();
    nodes.wait_resources_released().await;
    nodes.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn tcp_forward_entry_abort_after_eof_releases_owner_without_intervention() {
    // HoldingUpstream never reads and never sends EOF. The entry writes 3.5 MB
    // and half-closes (its outbound EOF is actually sent), then the entry task
    // is aborted. The owner never sent its own channel EOF, so the entry could
    // not have completed gracefully: the owner must release promptly on the
    // entry abort alone, without any extra force-cancel or session shutdown.
    let upstream = HoldingUpstream::start().await;
    // Subscribe before the upstream moves into the node set so no accept can
    // be missed; the watch channel keeps the latest count.
    let mut accept_watch = upstream.accept_watch();
    let nodes = Nodes::start(
        TcpLimits::default(),
        TcpLimits::default(),
        true,
        Upstream::Holding(upstream),
    )
    .await;
    let (mut client, task) = nodes.spawn_entry_connection(true);
    tokio::time::timeout(
        Duration::from_secs(4),
        client.write_all(&vec![42u8; 3_500_000]),
    )
    .await
    .expect("write bound")
    .expect("write");
    client.shutdown().await.expect("half close client");
    tokio::time::sleep(Duration::from_secs(1)).await;
    task.abort();
    let _ = task.await;
    let deadline = Instant::now() + Duration::from_secs(3);
    while nodes.owner_tcp.in_flight() != 0
        || nodes.owner_tcp.budget_usage() != (0, 0)
        || nodes.entry_tcp.budget_usage() != (0, 0)
        || nodes.entry_tcp.entry_tunnels() != 0
    {
        assert!(
            Instant::now() < deadline,
            "owner must release within 3s after the entry abort: owner={:?} entry={:?} tunnels={}",
            (nodes.owner_tcp.in_flight(), nodes.owner_tcp.budget_usage()),
            nodes.entry_tcp.budget_usage(),
            nodes.entry_tcp.entry_tunnels()
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert_eq!(nodes.upstream.accepts(), 1);

    // Same SSH session re-admits a new connection after the release. The
    // owner registers the lease (5.6) before dialing the upstream outside
    // the admission lock (5.7), so the second upstream accept can lag the
    // lease. Wait for both within the original BOUND, event-driven on the
    // upstream accept-completion signal instead of polling sleeps.
    let (mut reused, reused_task) = nodes.spawn_entry_connection(true);
    reused.write_all(b"q").await.expect("write reused");
    let reuse_deadline = Instant::now() + BOUND;
    loop {
        let lease_registered = nodes.owner_tcp.in_flight() != 0;
        let second_accept = *accept_watch.borrow_and_update() >= 2;
        if lease_registered && second_accept {
            break;
        }
        let remaining = reuse_deadline.saturating_duration_since(Instant::now());
        assert!(
            !remaining.is_zero(),
            "reused lease or second upstream accept not reached within BOUND: \
             lease_registered={lease_registered} second_accept={second_accept} \
             accepts={}",
            nodes.upstream.accepts(),
        );
        tokio::select! {
            changed = accept_watch.changed() => {
                assert!(changed.is_ok(), "upstream accept signal closed early");
            }
            // Deadline backstop: the lease registration has no event source,
            // so re-check it on every bounded wake even without a new accept.
            _ = tokio::time::sleep(remaining.min(Duration::from_millis(10))) => {}
        }
    }
    assert_eq!(nodes.upstream.accepts(), 2);
    let captured = nodes
        .owner_tcp
        .publish_entry_change("webui-tcp", Instant::now());
    assert_eq!(captured.len(), 1);
    assert_eq!(nodes.owner_tcp.force_cancel_captured(&captured), 1);
    let _ = tokio::time::timeout(BOUND, reused_task).await;
    drop(reused);
    nodes.wait_resources_released().await;
    nodes.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tcp_forward_requires_tcp_complete_capability_before_opening_channel() {
    let upstream = EchoUpstream::start().await;
    let nodes = Nodes::start_with_profiles(
        TcpLimits::default(),
        TcpLimits::default(),
        HandshakeProfile::TcpWithoutComplete,
        HandshakeProfile::TcpWithoutComplete,
        Upstream::Echo(upstream),
    )
    .await;
    // Entry gate denies before opening any SSH channel or reading client bytes.
    let (mut client, task) = nodes.spawn_entry_connection(true);
    let outcome = tokio::time::timeout(BOUND, task)
        .await
        .expect("task bound")
        .expect("task join");
    assert_eq!(outcome, EntryOutcome::Denied(EntryDenial::ProtocolNotReady));
    let mut reply = Vec::new();
    tokio::time::timeout(BOUND, client.read_to_end(&mut reply))
        .await
        .expect("client close bound")
        .expect("read client");
    assert!(reply.is_empty());
    assert_eq!(nodes.upstream.accepts(), 0);

    // A manually opened business channel carrying tcp.open on a session that
    // negotiated tcp:1 without tcp.complete:1 is closed without any reply
    // frame and never dials upstream.
    let generation = match nodes
        .entry_mgr
        .status(&nodes.owner_key.node_id())
        .map(|status| status.state)
    {
        Some(PeerConnectionState::Ready { generation, .. }) => generation,
        other => panic!("entry session not ready: {other:?}"),
    };
    let mut stream = nodes
        .entry_mgr
        .open_stream(&nodes.owner_key.node_id(), generation)
        .await
        .expect("open channel on missing-completion session");
    write_node_message(
        &mut stream,
        &NodeMessage::TcpOpen(TcpOpen {
            entry_id: "webui-tcp".to_owned(),
            grant_id: GRANT.to_owned(),
        }),
    )
    .await
    .expect("write tcp.open");
    let mut violating_reply = Vec::new();
    tokio::time::timeout(BOUND, stream.read_to_end(&mut violating_reply))
        .await
        .expect("violating channel close bound")
        .expect("read violating channel");
    assert!(
        violating_reply.is_empty(),
        "missing tcp.complete must close a violating tcp.open channel without any reply frame"
    );
    assert_eq!(nodes.upstream.accepts(), 0);
    nodes.wait_resources_released().await;
    nodes.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn tcp_forward_entry_abort_mid_drain_after_both_eof_releases_owner_without_marker() {
    // R6 counterexample with both sides' EOF sent: entry writes 3.5 MB then
    // half-closes; upstream replies 200 KB then half-closes and never reads.
    // Entry blocks draining the 200 KB to a non-reading local client and is
    // aborted before it can send the completion marker. Owner sees EOF + its
    // own EOF + CLOSE but no marker, so it must abort and release within 3 s
    // without force-cancel, session close or active drain.
    let upstream = HoldingUpstream::start().await;
    // Subscribe before the upstream moves into the node set so no accept can
    // be missed; the watch channel keeps the latest count.
    let mut accept_watch = upstream.accept_watch();
    let nodes = Nodes::start(
        TcpLimits::default(),
        TcpLimits::default(),
        true,
        Upstream::Holding(upstream),
    )
    .await;
    let (mut client, task) = nodes.spawn_entry_connection(true);
    tokio::time::timeout(
        Duration::from_secs(4),
        client.write_all(&vec![42u8; 3_500_000]),
    )
    .await
    .expect("write bound")
    .expect("write");
    client.shutdown().await.expect("half close client");
    let Upstream::Holding(holding) = &nodes.upstream else {
        panic!("expected holding upstream");
    };
    let mut upstream = holding
        .held
        .lock()
        .expect("held upstream")
        .pop()
        .expect("accepted upstream connection");
    upstream
        .write_all(&vec![77u8; 200_000])
        .await
        .expect("reply");
    upstream.shutdown().await.expect("upstream EOF");
    tokio::time::sleep(Duration::from_secs(1)).await;
    assert!(
        !task.is_finished(),
        "entry must still be draining the reply into the non-reading client"
    );
    task.abort();
    let _ = task.await;
    let deadline = Instant::now() + Duration::from_secs(3);
    while nodes.owner_tcp.in_flight() != 0
        || nodes.owner_tcp.budget_usage() != (0, 0)
        || nodes.entry_tcp.budget_usage() != (0, 0)
        || nodes.entry_tcp.entry_tunnels() != 0
    {
        assert!(
            Instant::now() < deadline,
            "owner must release within 3s after the entry abort: owner={:?} entry={:?} tunnels={}",
            (nodes.owner_tcp.in_flight(), nodes.owner_tcp.budget_usage()),
            nodes.entry_tcp.budget_usage(),
            nodes.entry_tcp.entry_tunnels()
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert_eq!(nodes.upstream.accepts(), 1);

    // The same SSH session re-admits a new tunnel after the release. The
    // owner registers the lease (5.6) before dialing the upstream outside
    // the admission lock (5.7), so the second upstream accept can lag the
    // lease. Wait for both within the original BOUND, event-driven on the
    // upstream accept-completion signal instead of polling sleeps.
    let (mut reused, reused_task) = nodes.spawn_entry_connection(true);
    reused.write_all(b"q").await.expect("write reused");
    let reuse_deadline = Instant::now() + BOUND;
    loop {
        let lease_registered = nodes.owner_tcp.in_flight() != 0;
        let second_accept = *accept_watch.borrow_and_update() >= 2;
        if lease_registered && second_accept {
            break;
        }
        let remaining = reuse_deadline.saturating_duration_since(Instant::now());
        assert!(
            !remaining.is_zero(),
            "reused lease or second upstream accept not reached within BOUND: \
             lease_registered={lease_registered} second_accept={second_accept} \
             accepts={}",
            nodes.upstream.accepts(),
        );
        tokio::select! {
            changed = accept_watch.changed() => {
                assert!(changed.is_ok(), "upstream accept signal closed early");
            }
            // Deadline backstop: the lease registration has no event source,
            // so re-check it on every bounded wake even without a new accept.
            _ = tokio::time::sleep(remaining.min(Duration::from_millis(10))) => {}
        }
    }
    assert_eq!(nodes.upstream.accepts(), 2);
    let captured = nodes
        .owner_tcp
        .publish_entry_change("webui-tcp", Instant::now());
    assert_eq!(captured.len(), 1);
    assert_eq!(nodes.owner_tcp.force_cancel_captured(&captured), 1);
    let _ = tokio::time::timeout(BOUND, reused_task).await;
    drop(upstream);
    drop(reused);
    nodes.wait_resources_released().await;
    nodes.shutdown().await;
}
