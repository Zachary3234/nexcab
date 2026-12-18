//! Network change and connection recovery tests for the peer state machine.
//!
//! These tests use real SSH transport on loopback ephemeral ports with short
//! injected timers, so they run on Linux and Windows without OS-level network
//! fault injection. They cover four recovery behaviours:
//!
//! - a local dial address change invalidates the Ready session established
//!   against the previous address and reconnects to the new address;
//! - dual-active convergence leaves exactly one live transport connection and
//!   does not flap afterwards;
//! - a peer outage produces growing, capped backoff retries and reconnects
//!   after the peer returns on the same address, more than once;
//! - a revocation during a backoff window or an in-flight dial cancels the
//!   pending retry and starts no further dial.

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use nexcab_daemon::config::NodeMode;
use nexcab_daemon::enrollment::EnrollmentStore;
use nexcab_daemon::identity::Identity;
use nexcab_daemon::node::NodeManager;
use nexcab_daemon::peer::{
    DialCredential, OfflineReason, PeerConnectionState, PeerDirectory, PeerEnvironment,
    PeerManager, PeerRuntimeConfig, PeerTransition, StorePeerDirectory,
};
use nexcab_daemon::session::{HandshakeConfig, SessionDispatcher};
use nexcab_protocol::version::CapabilityMap;
use nexcab_transport::{
    NodeKeypair, PublicKey, ServerConfig, TransportListener, public_key_openssh,
};
use tokio::task::JoinHandle;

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

fn dispatcher(node_id: &str) -> Arc<SessionDispatcher> {
    dispatcher_with_timeout(node_id, Duration::from_secs(5))
}

fn dispatcher_with_timeout(node_id: &str, handshake_timeout: Duration) -> Arc<SessionDispatcher> {
    Arc::new(SessionDispatcher::new(
        HandshakeConfig::new(node_id.to_owned())
            .with_capabilities(CapabilityMap::new())
            .with_handshake_timeout(handshake_timeout),
    ))
}

fn runtime_config(
    heartbeat_interval_ms: u64,
    heartbeat_ttl_ms: u64,
    backoff_base_ms: u64,
    backoff_max_ms: u64,
) -> PeerRuntimeConfig {
    PeerRuntimeConfig {
        heartbeat_interval: Duration::from_millis(heartbeat_interval_ms),
        heartbeat_ttl: Duration::from_millis(heartbeat_ttl_ms),
        backoff_base: Duration::from_millis(backoff_base_ms),
        backoff_max: Duration::from_millis(backoff_max_ms),
        jitter_percent: 0,
    }
}

fn key_credential(keypair: &NodeKeypair) -> DialCredential {
    DialCredential::PublicKey(keypair.public_key().clone())
}

fn active_env(addresses: Vec<SocketAddr>, credential: DialCredential) -> PeerEnvironment {
    PeerEnvironment {
        mode: NodeMode::Active,
        has_active_grant: true,
        addresses,
        credential: Some(credential),
    }
}

fn passive_env(credential: DialCredential) -> PeerEnvironment {
    PeerEnvironment {
        mode: NodeMode::Passive,
        has_active_grant: true,
        addresses: Vec::new(),
        credential: Some(credential),
    }
}

async fn wait_until<F>(bound: Duration, mut condition: F, label: &str)
where
    F: FnMut() -> bool,
{
    let deadline = tokio::time::Instant::now() + bound;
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

fn ready_generation(state: Option<PeerConnectionState>) -> Option<(u64, bool)> {
    match state {
        Some(PeerConnectionState::Ready {
            generation,
            initiated_by_local,
        }) => Some((generation, initiated_by_local)),
        _ => None,
    }
}

fn state_of(manager: &PeerManager, peer: &str) -> Option<PeerConnectionState> {
    manager.status(peer).map(|status| status.state)
}

struct TestNode {
    keypair: NodeKeypair,
    node_id: String,
    manager: PeerManager,
    directory: Arc<TestDirectory>,
    listeners: Vec<JoinHandle<()>>,
}

impl TestNode {
    fn new(keypair: NodeKeypair, config: PeerRuntimeConfig) -> Self {
        Self::new_with_handshake_timeout(keypair, config, Duration::from_secs(5))
    }

    fn new_with_handshake_timeout(
        keypair: NodeKeypair,
        config: PeerRuntimeConfig,
        handshake_timeout: Duration,
    ) -> Self {
        let node_id = keypair.node_id();
        let directory = TestDirectory::new();
        let manager = PeerManager::new(
            node_id.clone(),
            keypair.clone(),
            dispatcher_with_timeout(&node_id, handshake_timeout),
            directory.clone(),
            config,
            None,
        );
        Self {
            keypair,
            node_id,
            manager,
            directory,
            listeners: Vec::new(),
        }
    }

    /// Binds one listener and returns its address plus the accept counter.
    async fn listen_counted(
        &mut self,
        authorized: Vec<PublicKey>,
    ) -> (SocketAddr, Arc<AtomicUsize>) {
        let config = ServerConfig::new(self.keypair.private_key().clone(), authorized);
        let listener = TransportListener::bind(SocketAddr::from(([127, 0, 0, 1], 0)), config)
            .await
            .expect("bind listener");
        let addr = listener.local_addr().expect("listener addr");
        let accepts = Arc::new(AtomicUsize::new(0));
        let counted = Arc::clone(&accepts);
        let manager = self.manager.clone();
        let join = tokio::spawn(async move {
            loop {
                match listener.accept().await {
                    Ok(session) => {
                        counted.fetch_add(1, Ordering::SeqCst);
                        manager.offer_accepted(session).await;
                    }
                    Err(_) => {
                        tokio::time::sleep(Duration::from_millis(5)).await;
                    }
                }
            }
        });
        self.listeners.push(join);
        (addr, accepts)
    }

    async fn listen(&mut self, authorized: Vec<PublicKey>) -> SocketAddr {
        self.listen_counted(authorized).await.0
    }

    /// Binds one listener on an exact address, retrying briefly while the
    /// previous owner of the port releases it.
    async fn listen_on(&mut self, addr: SocketAddr, authorized: Vec<PublicKey>) -> SocketAddr {
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        let listener = loop {
            let config = ServerConfig::new(self.keypair.private_key().clone(), authorized.clone());
            match TransportListener::bind(addr, config).await {
                Ok(listener) => break listener,
                Err(error) if tokio::time::Instant::now() < deadline => {
                    let _ = error;
                    tokio::time::sleep(Duration::from_millis(20)).await;
                }
                Err(error) => panic!("bind listener on {addr}: {error}"),
            }
        };
        let bound = listener.local_addr().expect("listener addr");
        let manager = self.manager.clone();
        let join = tokio::spawn(async move {
            loop {
                match listener.accept().await {
                    Ok(session) => manager.offer_accepted(session).await,
                    Err(_) => tokio::time::sleep(Duration::from_millis(5)).await,
                }
            }
        });
        self.listeners.push(join);
        bound
    }

    async fn stop(&mut self) {
        self.manager.shutdown().await;
        for join in self.listeners.drain(..) {
            join.abort();
        }
    }

    fn state(&self, peer: &str) -> Option<PeerConnectionState> {
        self.manager.status(peer).map(|status| status.state)
    }
}

/// Minimal TCP forwarder that counts accepted and currently live connections,
/// used to observe the physical connections the transport keeps open.
struct CountingProxy {
    addr: SocketAddr,
    live: Arc<AtomicUsize>,
    total: Arc<AtomicUsize>,
    join: JoinHandle<()>,
}

impl CountingProxy {
    async fn start(target: SocketAddr) -> Self {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind proxy");
        let addr = listener.local_addr().expect("proxy addr");
        let live = Arc::new(AtomicUsize::new(0));
        let total = Arc::new(AtomicUsize::new(0));
        let live_loop = Arc::clone(&live);
        let total_loop = Arc::clone(&total);
        let join = tokio::spawn(async move {
            loop {
                let Ok((mut inbound, _)) = listener.accept().await else {
                    tokio::time::sleep(Duration::from_millis(5)).await;
                    continue;
                };
                total_loop.fetch_add(1, Ordering::SeqCst);
                live_loop.fetch_add(1, Ordering::SeqCst);
                let live = Arc::clone(&live_loop);
                tokio::spawn(async move {
                    if let Ok(mut outbound) = tokio::net::TcpStream::connect(target).await {
                        let _ = tokio::io::copy_bidirectional(&mut inbound, &mut outbound).await;
                    }
                    live.fetch_sub(1, Ordering::SeqCst);
                });
            }
        });
        Self {
            addr,
            live,
            total,
            join,
        }
    }

    fn live(&self) -> usize {
        self.live.load(Ordering::SeqCst)
    }

    fn total(&self) -> usize {
        self.total.load(Ordering::SeqCst)
    }

    fn stop(self) {
        self.join.abort();
    }
}

/// Acceptor that completes TCP and swallows every byte without ever speaking
/// the node protocol, holding a dial handshake open until the dialer closes.
struct StallAcceptor {
    addr: SocketAddr,
    live: Arc<AtomicUsize>,
    total: Arc<AtomicUsize>,
    join: JoinHandle<()>,
}

impl StallAcceptor {
    async fn start() -> Self {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind stall acceptor");
        let addr = listener.local_addr().expect("stall addr");
        let live = Arc::new(AtomicUsize::new(0));
        let total = Arc::new(AtomicUsize::new(0));
        let live_loop = Arc::clone(&live);
        let total_loop = Arc::clone(&total);
        let join = tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = listener.accept().await else {
                    tokio::time::sleep(Duration::from_millis(5)).await;
                    continue;
                };
                total_loop.fetch_add(1, Ordering::SeqCst);
                live_loop.fetch_add(1, Ordering::SeqCst);
                let live = Arc::clone(&live_loop);
                tokio::spawn(async move {
                    let mut buf = [0u8; 1024];
                    loop {
                        match tokio::io::AsyncReadExt::read(&mut stream, &mut buf).await {
                            Ok(0) | Err(_) => break,
                            Ok(_) => {}
                        }
                    }
                    live.fetch_sub(1, Ordering::SeqCst);
                });
            }
        });
        Self {
            addr,
            live,
            total,
            join,
        }
    }

    fn live(&self) -> usize {
        self.live.load(Ordering::SeqCst)
    }

    fn total(&self) -> usize {
        self.total.load(Ordering::SeqCst)
    }

    fn stop(self) {
        self.join.abort();
    }
}

/// Proxy that accepts a TCP dial and holds every byte until released, then
/// forwards the untouched stream to its target. A dial through it is paused in
/// the middle of the SSH handshake and can be released to complete later.
struct GatedProxy {
    addr: SocketAddr,
    live: Arc<AtomicUsize>,
    total: Arc<AtomicUsize>,
    released: Arc<AtomicBool>,
    join: JoinHandle<()>,
}

impl GatedProxy {
    async fn start(target: SocketAddr) -> Self {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind gated proxy");
        let addr = listener.local_addr().expect("gated proxy addr");
        let live = Arc::new(AtomicUsize::new(0));
        let total = Arc::new(AtomicUsize::new(0));
        let released = Arc::new(AtomicBool::new(false));
        let live_loop = Arc::clone(&live);
        let total_loop = Arc::clone(&total);
        let released_loop = Arc::clone(&released);
        let join = tokio::spawn(async move {
            loop {
                let Ok((mut inbound, _)) = listener.accept().await else {
                    tokio::time::sleep(Duration::from_millis(5)).await;
                    continue;
                };
                total_loop.fetch_add(1, Ordering::SeqCst);
                live_loop.fetch_add(1, Ordering::SeqCst);
                let live = Arc::clone(&live_loop);
                let released = Arc::clone(&released_loop);
                tokio::spawn(async move {
                    while !released.load(Ordering::SeqCst) {
                        tokio::time::sleep(Duration::from_millis(2)).await;
                    }
                    if let Ok(mut outbound) = tokio::net::TcpStream::connect(target).await {
                        let _ = tokio::io::copy_bidirectional(&mut inbound, &mut outbound).await;
                    }
                    live.fetch_sub(1, Ordering::SeqCst);
                });
            }
        });
        Self {
            addr,
            live,
            total,
            released,
            join,
        }
    }

    fn release(&self) {
        self.released.store(true, Ordering::SeqCst);
    }

    fn live(&self) -> usize {
        self.live.load(Ordering::SeqCst)
    }

    fn total(&self) -> usize {
        self.total.load(Ordering::SeqCst)
    }

    fn stop(self) {
        self.join.abort();
    }
}

/// Generates a keypair pair where `local` sorts before `peer`, so the local
/// node prefers its own dialed session under the dual-active tiebreak.
fn ordered_keypairs() -> (NodeKeypair, NodeKeypair) {
    loop {
        let local = NodeKeypair::generate().expect("local key");
        let peer = NodeKeypair::generate().expect("peer key");
        if local.node_id() < peer.node_id() {
            return (local, peer);
        }
    }
}

fn unused_loopback_addr() -> SocketAddr {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind ephemeral port");
    let address = listener.local_addr().expect("local addr");
    drop(listener);
    address
}

fn retry_delays(transitions: &[PeerTransition]) -> Vec<Duration> {
    transitions
        .iter()
        .filter_map(|transition| transition.retry_delay)
        .collect()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn address_change_closes_old_session_and_connects_to_new_address() {
    let temp = tempfile::tempdir().expect("tempdir");
    let identity_a = Identity::load_or_create(&temp.path().join("identity-a")).expect("identity a");
    let key_a = identity_a.keypair().clone();
    let node_a = identity_a.node_id().to_owned();
    let key_b = NodeKeypair::generate().expect("key b");
    let peer_b = key_b.node_id();

    // Seed a real enrollment store with one active outbound relation to B.
    let db = temp.path().join("nexcab.sqlite");
    {
        let store = EnrollmentStore::open(&db).expect("migrate database");
        drop(store);
    }
    {
        let connection = rusqlite::Connection::open(&db).expect("seed connection");
        connection
            .execute(
                "INSERT INTO peers (node_id, key, name, addresses) VALUES (?1, ?2, 'peer-b', '10.0.0.1:5022')",
                rusqlite::params![
                    peer_b,
                    public_key_openssh(key_b.public_key()).expect("public key")
                ],
            )
            .expect("insert peer");
        connection
            .execute(
                "INSERT INTO relations (peer, direction, state, epoch, grant_id, operation_id) \
                 VALUES (?1, 'outbound', 'active', 1, ?2, 'op-1')",
                rusqlite::params![peer_b, "g".repeat(64)],
            )
            .expect("insert relation");
    }
    let store = Arc::new(Mutex::new(
        EnrollmentStore::open(&db).expect("reopen store"),
    ));
    let node_manager = NodeManager::new(Arc::clone(&store), &identity_a).expect("node manager");

    let config = runtime_config(20, 200, 40, 160);
    let directory_a = StorePeerDirectory::new(
        Arc::clone(&store),
        node_a.clone(),
        NodeMode::Active,
        BTreeMap::new(),
    );
    let manager_a = PeerManager::new(
        node_a.clone(),
        key_a.clone(),
        dispatcher(&node_a),
        Arc::new(directory_a),
        config.clone(),
        None,
    );
    node_manager.attach_peer_manager(manager_a.clone());

    // Peer B listens on two addresses; both route accepted sessions to B.
    let mut node_b = TestNode::new(key_b.clone(), config.clone());
    node_b
        .directory
        .set(&node_a, passive_env(key_credential(&key_a)));
    let (addr_b1, accepts_b1) = node_b
        .listen_counted(vec![key_a.public_key().clone()])
        .await;
    let (addr_b2, accepts_b2) = node_b
        .listen_counted(vec![key_a.public_key().clone()])
        .await;

    // A starts on the first address, fronted by a counting proxy so the live
    // connection of the old path stays observable.
    let proxy_b1 = CountingProxy::start(addr_b1).await;
    node_manager
        .node_address_set(&peer_b, &[proxy_b1.addr.to_string()])
        .expect("initial dial address");
    manager_a.start();
    node_b.manager.start();
    wait_until(
        BOUND,
        || {
            ready_generation(state_of(&manager_a, &peer_b)).is_some()
                && ready_generation(node_b.state(&node_a)).is_some()
        },
        "initial Ready session over the first address",
    )
    .await;
    let (generation_a1, _) = ready_generation(state_of(&manager_a, &peer_b)).unwrap();
    let (generation_b1, _) = ready_generation(node_b.state(&node_a)).unwrap();
    assert_eq!(proxy_b1.live(), 1, "one live connection on the old path");
    assert_eq!(accepts_b1.load(Ordering::SeqCst), 1);

    // Re-home the peer through the same management entry point the CLI uses.
    node_manager
        .node_address_set(&peer_b, &[addr_b2.to_string()])
        .expect("address change");

    // The old Ready session must not survive the address change: the next
    // Ready session is a new generation dialed to the new address.
    wait_until(
        BOUND,
        || {
            ready_generation(state_of(&manager_a, &peer_b))
                .is_some_and(|(generation, _)| generation > generation_a1)
        },
        "new Ready generation after the address change",
    )
    .await;
    let status_a = manager_a.status(&peer_b).expect("status a");
    let (generation_a2, initiated_a2) =
        ready_generation(Some(status_a.state.clone())).expect("Ready after address change");
    assert!(
        generation_a2 > generation_a1,
        "address change must install a new session generation"
    );
    assert!(
        initiated_a2,
        "the re-homed session is dialed by the local node"
    );
    assert_eq!(
        status_a.last_dial_address,
        Some(addr_b2),
        "the re-homed session dials the new address"
    );
    assert_eq!(
        proxy_b1.live(),
        0,
        "the old transport connection must be closed after the address change"
    );
    assert_eq!(
        proxy_b1.total(),
        1,
        "no new dial goes to the replaced address"
    );
    assert_eq!(
        accepts_b1.load(Ordering::SeqCst),
        1,
        "the peer accepts no new connection on the old address"
    );
    wait_until(
        BOUND,
        || {
            node_b
                .state(&node_a)
                .is_some_and(|state| ready_generation(Some(state)).is_some())
        },
        "peer B Ready on the re-homed session",
    )
    .await;
    wait_until(
        BOUND,
        || accepts_b2.load(Ordering::SeqCst) >= 1,
        "the new address accepts the re-homed connection",
    )
    .await;
    wait_until(
        BOUND,
        || {
            ready_generation(node_b.state(&node_a))
                .is_some_and(|(generation, _)| generation != generation_b1)
        },
        "peer B replaces the old accepted session generation",
    )
    .await;
    // The stale address is never dialed again after the change.
    let transitions = manager_a.transitions();
    let rehomed: Vec<&PeerTransition> = transitions
        .iter()
        .filter(|transition| {
            matches!(
                &transition.state,
                PeerConnectionState::Ready { generation, .. } if *generation > generation_a1
            )
        })
        .collect();
    assert!(!rehomed.is_empty(), "a new Ready transition is recorded");
    for transition in &rehomed {
        assert_eq!(
            transition.address,
            Some(addr_b2),
            "the re-homed Ready transition carries the new dial address"
        );
    }
    tokio::time::sleep(Duration::from_millis(250)).await;
    assert_eq!(proxy_b1.live(), 0, "the replaced address never comes back");
    assert_eq!(
        ready_generation(state_of(&manager_a, &peer_b)),
        Some((generation_a2, initiated_a2)),
        "the re-homed session stays stable"
    );

    manager_a.shutdown().await;
    node_b.stop().await;
    proxy_b1.stop();
    drop(node_manager);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn dual_active_converges_to_single_live_connection_and_stays_stable() {
    let key_a = NodeKeypair::generate().expect("key a");
    let key_b = NodeKeypair::generate().expect("key b");
    let config = runtime_config(30, 600, 40, 160);
    let mut node_a = TestNode::new(key_a.clone(), config.clone());
    let mut node_b = TestNode::new(key_b.clone(), config);

    let addr_a = node_a.listen(vec![key_b.public_key().clone()]).await;
    let addr_b = node_b.listen(vec![key_a.public_key().clone()]).await;
    // Both sides dial through a counting proxy so the number of live
    // transport connections across both directions stays observable.
    let proxy_to_b = CountingProxy::start(addr_b).await;
    let proxy_to_a = CountingProxy::start(addr_a).await;
    node_a.directory.set(
        &node_b.node_id,
        active_env(vec![proxy_to_b.addr], key_credential(&key_b)),
    );
    node_b.directory.set(
        &node_a.node_id,
        active_env(vec![proxy_to_a.addr], key_credential(&key_a)),
    );

    node_a.manager.start();
    node_b.manager.start();
    wait_until(
        BOUND,
        || {
            ready_generation(node_a.state(&node_b.node_id)).is_some()
                && ready_generation(node_b.state(&node_a.node_id)).is_some()
        },
        "both nodes Ready",
    )
    .await;
    wait_until(
        BOUND,
        || proxy_to_a.live() + proxy_to_b.live() == 1,
        "exactly one live transport connection after dual-active convergence",
    )
    .await;

    let a_is_smaller = node_a.node_id < node_b.node_id;
    let (generation_a, initiated_a) = ready_generation(node_a.state(&node_b.node_id)).unwrap();
    let (generation_b, initiated_b) = ready_generation(node_b.state(&node_a.node_id)).unwrap();
    assert_eq!(initiated_a, a_is_smaller);
    assert_eq!(initiated_b, !a_is_smaller);
    assert_eq!(
        proxy_to_a.total() + proxy_to_b.total(),
        2,
        "each side dialed once before convergence"
    );
    assert_eq!(
        proxy_to_a.live() + proxy_to_b.live(),
        1,
        "the losing duplicate connection is closed"
    );

    // Stability: no further connection or generation churn.
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert_eq!(
        proxy_to_a.total() + proxy_to_b.total(),
        2,
        "convergence must not trigger additional dials"
    );
    assert_eq!(proxy_to_a.live() + proxy_to_b.live(), 1);
    assert_eq!(
        ready_generation(node_a.state(&node_b.node_id)),
        Some((generation_a, initiated_a))
    );
    assert_eq!(
        ready_generation(node_b.state(&node_a.node_id)),
        Some((generation_b, initiated_b))
    );

    // Shutdown releases the last connection.
    node_a.stop().await;
    node_b.stop().await;
    wait_until(
        BOUND,
        || proxy_to_a.live() + proxy_to_b.live() == 0,
        "all transport connections closed after shutdown",
    )
    .await;
    proxy_to_a.stop();
    proxy_to_b.stop();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn outage_backs_off_and_reconnects_after_peer_returns_twice() {
    let key_a = NodeKeypair::generate().expect("key a");
    let key_b = NodeKeypair::generate().expect("key b");
    let config = runtime_config(20, 150, 20, 80);
    let mut node_a = TestNode::new(key_a.clone(), config.clone());

    // 1. Peer address unreachable: retries follow the capped backoff schedule.
    let addr_b = unused_loopback_addr();
    node_a.directory.set(
        &key_b.node_id(),
        active_env(vec![addr_b], key_credential(&key_b)),
    );
    node_a.manager.start();
    wait_until(
        BOUND,
        || retry_delays(&node_a.manager.transitions()).len() >= 4,
        "four failed dial attempts during the outage",
    )
    .await;
    let delays = retry_delays(&node_a.manager.transitions());
    assert!(
        delays.len() >= 4,
        "each failed dial schedules a retry: {delays:?}"
    );
    assert_eq!(
        &delays[..4],
        &[
            Duration::from_millis(20),
            Duration::from_millis(40),
            Duration::from_millis(80),
            Duration::from_millis(80)
        ],
        "retry delays double up to the configured cap"
    );
    assert!(
        delays
            .iter()
            .all(|delay| *delay <= Duration::from_millis(80)),
        "no retry delay exceeds the cap: {delays:?}"
    );
    assert!(
        node_a
            .manager
            .transitions()
            .iter()
            .all(|transition| !matches!(transition.state, PeerConnectionState::Ready { .. })),
        "no Ready session during the outage"
    );

    // 2. Peer returns on the reserved address: the next retry connects.
    let mut node_b = TestNode::new(key_b.clone(), config.clone());
    node_b
        .directory
        .set(&node_a.node_id, passive_env(key_credential(&key_a)));
    let bound = node_b
        .listen_on(addr_b, vec![key_a.public_key().clone()])
        .await;
    assert_eq!(bound, addr_b);
    node_b.manager.start();
    wait_until(
        BOUND,
        || ready_generation(node_a.state(&key_b.node_id())).is_some(),
        "Ready after the peer returned",
    )
    .await;
    let (first_generation, _) = ready_generation(node_a.state(&key_b.node_id())).unwrap();

    // 3. Peer disappears again: the session closes and retries resume with a
    // fresh backoff schedule while the address stays unreachable.
    let settled_transitions = node_a.manager.transitions().len();
    node_b.stop().await;
    wait_until(
        BOUND,
        || {
            node_a.manager.transitions().iter().any(|transition| {
                transition.state == PeerConnectionState::Offline(OfflineReason::SessionClosed)
            })
        },
        "session close after the peer stopped",
    )
    .await;
    wait_until(
        BOUND,
        || {
            node_a.manager.transitions()[settled_transitions..]
                .iter()
                .filter(|transition| transition.retry_delay.is_some())
                .count()
                >= 3
        },
        "retries during the second outage",
    )
    .await;
    let all_transitions = node_a.manager.transitions();
    let second_outage = &all_transitions[settled_transitions..];
    assert_eq!(
        second_outage[0].state,
        PeerConnectionState::Offline(OfflineReason::SessionClosed),
        "the outage starts with the peer closing the session"
    );
    let delays = retry_delays(second_outage);
    assert!(
        delays.len() >= 3,
        "each failed dial schedules a retry: {delays:?}"
    );
    assert_eq!(
        &delays[..3],
        &[
            Duration::from_millis(20),
            Duration::from_millis(40),
            Duration::from_millis(80)
        ],
        "backoff restarts from the base delay after a Ready session"
    );

    // 4. Peer returns again on the same address and reconnects.
    let mut node_b2 = TestNode::new(key_b.clone(), config);
    node_b2
        .directory
        .set(&node_a.node_id, passive_env(key_credential(&key_a)));
    let rebound = node_b2
        .listen_on(addr_b, vec![key_a.public_key().clone()])
        .await;
    assert_eq!(rebound, addr_b);
    node_b2.manager.start();
    wait_until(
        BOUND,
        || {
            ready_generation(node_a.state(&key_b.node_id()))
                .is_some_and(|(generation, _)| generation > first_generation)
        },
        "second recovery after the peer returned again",
    )
    .await;
    let attempts = node_a
        .manager
        .status(&key_b.node_id())
        .expect("status")
        .dial_attempts;
    tokio::time::sleep(Duration::from_millis(250)).await;
    assert_eq!(
        node_a
            .manager
            .status(&key_b.node_id())
            .expect("status")
            .dial_attempts,
        attempts,
        "no further dial once the recovery session is Ready"
    );

    node_a.stop().await;
    node_b2.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn revocation_during_backoff_and_inflight_dial_starts_no_new_dial() {
    let key_a = NodeKeypair::generate().expect("key a");
    let key_b = NodeKeypair::generate().expect("key b");

    // Part 1: revocation while a retry deadline is pending.
    let config = runtime_config(20, 150, 200, 800);
    let mut node_a = TestNode::new(key_a.clone(), config.clone());
    let unreachable = unused_loopback_addr();
    node_a.directory.set(
        &key_b.node_id(),
        active_env(vec![unreachable], key_credential(&key_b)),
    );
    node_a.manager.start();
    wait_until(
        BOUND,
        || {
            node_a
                .manager
                .status(&key_b.node_id())
                .is_some_and(|status| {
                    status.state == PeerConnectionState::Offline(OfflineReason::DialFailed)
                        && status.dial_attempts == 1
                        && status.last_retry_delay == Some(Duration::from_millis(200))
                })
        },
        "first failed dial with a pending 200 ms retry",
    )
    .await;

    // Revoke the last active relation during the backoff window.
    node_a.directory.set(
        &key_b.node_id(),
        PeerEnvironment {
            mode: NodeMode::Active,
            has_active_grant: false,
            addresses: vec![unreachable],
            credential: Some(key_credential(&key_b)),
        },
    );
    node_a.manager.refresh_peer(&key_b.node_id());
    wait_until(
        BOUND,
        || {
            node_a.state(&key_b.node_id())
                == Some(PeerConnectionState::Offline(OfflineReason::NoActiveGrant))
        },
        "offline with no active grant after revocation",
    )
    .await;
    let status = node_a.manager.status(&key_b.node_id()).expect("status");
    assert_eq!(
        status.last_retry_delay, None,
        "the pending retry timer is cancelled by revocation"
    );
    assert_eq!(status.dial_attempts, 1);
    // Well past the original retry deadline and the backoff cap: no dial.
    tokio::time::sleep(Duration::from_millis(900)).await;
    let status = node_a.manager.status(&key_b.node_id()).expect("status");
    assert_eq!(
        status.dial_attempts, 1,
        "no new dial attempt after revocation during backoff"
    );
    assert_eq!(
        status.state,
        PeerConnectionState::Offline(OfflineReason::NoActiveGrant)
    );
    assert!(
        node_a
            .manager
            .transitions()
            .iter()
            .all(|transition| ready_generation(Some(transition.state.clone())).is_none()),
        "no Ready session is established while revoked"
    );

    // Re-granting plus refresh resumes dialing.
    node_a.directory.set(
        &key_b.node_id(),
        active_env(vec![unreachable], key_credential(&key_b)),
    );
    node_a.manager.refresh_peer(&key_b.node_id());
    wait_until(
        BOUND,
        || {
            node_a
                .manager
                .status(&key_b.node_id())
                .is_some_and(|status| status.dial_attempts >= 2)
        },
        "dialing resumes after the relation is granted again",
    )
    .await;
    node_a.stop().await;

    // Part 2: revocation while a dial/handshake is in flight to an acceptor
    // that completes TCP but never speaks the node protocol.
    let stall = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("stall listener");
    let stall_addr = stall.local_addr().expect("stall addr");
    let stall_task = tokio::spawn(async move {
        let mut held = Vec::new();
        loop {
            match stall.accept().await {
                Ok((stream, _)) => held.push(stream),
                Err(_) => tokio::time::sleep(Duration::from_millis(5)).await,
            }
        }
    });
    let mut dialer = TestNode::new(key_a.clone(), runtime_config(20, 150, 200, 800));
    dialer.directory.set(
        &key_b.node_id(),
        active_env(vec![stall_addr], key_credential(&key_b)),
    );
    dialer.manager.start();
    wait_until(
        BOUND,
        || dialer.state(&key_b.node_id()) == Some(PeerConnectionState::Connecting),
        "dial in flight to the stalled acceptor",
    )
    .await;
    dialer.directory.set(
        &key_b.node_id(),
        PeerEnvironment {
            mode: NodeMode::Active,
            has_active_grant: false,
            addresses: vec![stall_addr],
            credential: Some(key_credential(&key_b)),
        },
    );
    dialer.manager.refresh_peer(&key_b.node_id());
    wait_until(
        Duration::from_secs(2),
        || {
            dialer.state(&key_b.node_id())
                == Some(PeerConnectionState::Offline(OfflineReason::NoActiveGrant))
        },
        "in-flight dial cancelled by revocation",
    )
    .await;
    let attempts = dialer
        .manager
        .status(&key_b.node_id())
        .expect("status")
        .dial_attempts;
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(
        dialer
            .manager
            .status(&key_b.node_id())
            .expect("status")
            .dial_attempts,
        attempts,
        "no new dial attempt after revoking an in-flight dial"
    );
    dialer.stop().await;
    stall_task.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn address_change_cancels_inflight_old_handshake_and_dials_new_address_without_waiting() {
    let (key_a, key_b) = ordered_keypairs();
    let config = runtime_config(20, 300, 40, 160);
    // A long handshake timeout proves the recovery below does not wait for
    // the paused old-address handshake to time out.
    let mut node_a = TestNode::new_with_handshake_timeout(
        key_a.clone(),
        config.clone(),
        Duration::from_secs(20),
    );
    let addr_a = node_a.listen(vec![key_b.public_key().clone()]).await;
    let mut node_b = TestNode::new(key_b.clone(), config.clone());
    let (addr_b_new, accepts_b_new) = node_b
        .listen_counted(vec![key_a.public_key().clone()])
        .await;
    node_b.directory.set(
        &node_a.node_id,
        active_env(vec![addr_a], key_credential(&key_a)),
    );

    // A dials the old address, which accepts TCP but never answers the node
    // handshake, so the dial driver stays paused in flight.
    let stall_old = StallAcceptor::start().await;
    node_a.directory.set(
        &node_b.node_id,
        active_env(vec![stall_old.addr], key_credential(&key_b)),
    );
    node_a.manager.start();
    wait_until(
        BOUND,
        || {
            stall_old.total() == 1
                && stall_old.live() == 1
                && node_a.state(&node_b.node_id) == Some(PeerConnectionState::Connecting)
        },
        "paused old-address dial in flight",
    )
    .await;

    // The peer's inbound session arrives first and becomes Ready while the
    // old-address dial is still paused.
    node_b.manager.start();
    wait_until(
        BOUND,
        || {
            node_a
                .state(&node_b.node_id)
                .is_some_and(|state| matches!(ready_generation(Some(state)), Some((_, false))))
                && ready_generation(node_b.state(&node_a.node_id)).is_some()
        },
        "inbound session Ready while the old dial is paused",
    )
    .await;
    assert_eq!(
        stall_old.live(),
        1,
        "the paused dial is still in flight after the inbound session is Ready"
    );
    let status_a = node_a.manager.status(&node_b.node_id).expect("status");
    assert_eq!(status_a.dial_attempts, 1);
    assert_eq!(status_a.last_dial_address, Some(stall_old.addr));
    let (inbound_generation, _) =
        ready_generation(node_a.state(&node_b.node_id)).expect("inbound Ready");

    // Change the peer address to the new listener.
    node_a.directory.set(
        &node_b.node_id,
        active_env(vec![addr_b_new], key_credential(&key_b)),
    );
    node_a.manager.refresh_peer(&node_b.node_id);

    // The new address must be dialed immediately: the bound is far below the
    // 20 s handshake timeout of the paused old dial.
    wait_until(
        Duration::from_secs(5),
        || {
            node_a
                .manager
                .status(&node_b.node_id)
                .is_some_and(|status| {
                    matches!(
                        status.state,
                        PeerConnectionState::Ready {
                            initiated_by_local: true,
                            ..
                        }
                    ) && status.last_dial_address == Some(addr_b_new)
                })
        },
        "new address dialed without waiting for the old handshake timeout",
    )
    .await;
    let status_a = node_a.manager.status(&node_b.node_id).expect("status");
    assert_eq!(
        status_a.last_dial_address,
        Some(addr_b_new),
        "the re-homed session targets the new address"
    );
    assert_eq!(
        status_a.dial_attempts, 2,
        "one old-address dial plus one immediate new-address dial, no extra retry"
    );
    let (new_generation, initiated_by_local) =
        ready_generation(Some(status_a.state.clone())).expect("Ready on the new address");
    assert!(initiated_by_local);
    assert_ne!(new_generation, inbound_generation);

    // The paused old dial driver is cancelled and its connection closed.
    wait_until(
        BOUND,
        || stall_old.live() == 0,
        "old paused connection closed after the address change",
    )
    .await;
    assert_eq!(
        stall_old.total(),
        1,
        "no second dial to the replaced address"
    );
    wait_until(
        BOUND,
        || accepts_b_new.load(Ordering::SeqCst) >= 1,
        "new address accepted the re-homed connection",
    )
    .await;

    // Stability: no further dial, retry or generation change.
    let settled = node_a.manager.transitions().len();
    tokio::time::sleep(Duration::from_millis(400)).await;
    let status_a = node_a.manager.status(&node_b.node_id).expect("status");
    let final_generation = ready_generation(Some(status_a.state.clone())).expect("Ready");
    assert!(final_generation.1);
    assert!(final_generation.0 >= new_generation);
    assert_eq!(
        status_a.last_dial_address,
        Some(addr_b_new),
        "the old connection never becomes the current session"
    );
    assert_eq!(
        status_a.dial_attempts, 2,
        "no retry is triggered by the cancelled old dial"
    );
    assert_eq!(
        node_a.manager.transitions().len(),
        settled,
        "no transition follows the settled recovery"
    );

    node_a.stop().await;
    node_b.stop().await;
    stall_old.stop();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn address_list_expansion_cancels_paused_old_dial_and_late_handshake_cannot_install() {
    let (key_a, key_b) = ordered_keypairs();
    let config = runtime_config(20, 300, 40, 160);
    let mut node_a = TestNode::new_with_handshake_timeout(
        key_a.clone(),
        config.clone(),
        Duration::from_secs(20),
    );
    let addr_a = node_a.listen(vec![key_b.public_key().clone()]).await;
    let mut node_b = TestNode::new(key_b.clone(), config.clone());
    // Two real listeners on the peer: the old address and the new address.
    let (addr_b_old, _accepts_b_old) = node_b
        .listen_counted(vec![key_a.public_key().clone()])
        .await;
    let (addr_b_new, accepts_b_new) = node_b
        .listen_counted(vec![key_a.public_key().clone()])
        .await;
    node_b.directory.set(
        &node_a.node_id,
        active_env(vec![addr_a], key_credential(&key_a)),
    );

    // The old peer address is fronted by a gated proxy: A's dial reaches the
    // proxy and pauses mid-handshake until released, then would complete as a
    // valid session against the old listener.
    let gated_old = GatedProxy::start(addr_b_old).await;
    node_a.directory.set(
        &node_b.node_id,
        active_env(vec![gated_old.addr], key_credential(&key_b)),
    );
    node_a.manager.start();
    wait_until(
        BOUND,
        || {
            gated_old.total() == 1
                && gated_old.live() == 1
                && node_a.state(&node_b.node_id) == Some(PeerConnectionState::Connecting)
        },
        "gated old-address dial paused",
    )
    .await;

    // The peer's inbound session is Ready while the old dial stays paused.
    node_b.manager.start();
    wait_until(
        BOUND,
        || {
            node_a
                .state(&node_b.node_id)
                .is_some_and(|state| matches!(ready_generation(Some(state)), Some((_, false))))
                && ready_generation(node_b.state(&node_a.node_id)).is_some()
        },
        "inbound Ready with a paused old dial",
    )
    .await;
    assert_eq!(
        gated_old.live(),
        1,
        "the paused dial is still in flight after the inbound session is Ready"
    );

    // The address list changes while the paused dial is still in flight: the
    // old address stays listed and a new address is added. The old dial must
    // still be cancelled so the new list is dialed immediately, and the late
    // completion on the old path must not install or replace a session.
    node_a.directory.set(
        &node_b.node_id,
        active_env(vec![gated_old.addr, addr_b_new], key_credential(&key_b)),
    );
    node_a.manager.refresh_peer(&node_b.node_id);

    wait_until(
        Duration::from_secs(6),
        || {
            node_a
                .manager
                .status(&node_b.node_id)
                .is_some_and(|status| {
                    matches!(
                        status.state,
                        PeerConnectionState::Ready {
                            initiated_by_local: true,
                            ..
                        }
                    ) && status.last_dial_address == Some(addr_b_new)
                })
        },
        "the expanded address list is dialed without waiting for the paused old handshake",
    )
    .await;
    wait_until(
        BOUND,
        || accepts_b_new.load(Ordering::SeqCst) >= 1,
        "new address accepted the re-homed connection",
    )
    .await;

    // Now let the paused old handshake run to completion against the old
    // listener: it must not become or replace the current session.
    gated_old.release();
    wait_until(
        BOUND,
        || gated_old.live() == 0,
        "old path connection closed",
    )
    .await;
    assert_eq!(
        gated_old.total(),
        1,
        "the old address is not dialed a second time"
    );

    let settled = node_a.manager.transitions().len();
    tokio::time::sleep(Duration::from_millis(500)).await;
    let status_a = node_a.manager.status(&node_b.node_id).expect("status");
    let (generation, initiated_by_local) =
        ready_generation(Some(status_a.state.clone())).expect("Ready on the new address");
    assert!(initiated_by_local);
    assert_eq!(
        status_a.last_dial_address,
        Some(addr_b_new),
        "the late old handshake never becomes the current session"
    );
    assert_eq!(
        status_a.dial_attempts, 2,
        "exactly one dial to the old address and one to the new address"
    );
    assert_eq!(
        node_a.manager.transitions().len(),
        settled,
        "the late old handshake causes no transition, dial or retry"
    );
    assert_eq!(
        ready_generation(node_a.state(&node_b.node_id)),
        Some((generation, initiated_by_local)),
        "the recovered session stays current"
    );

    node_a.stop().await;
    node_b.stop().await;
    gated_old.stop();
}
