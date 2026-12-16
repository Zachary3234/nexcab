//! CAB-011 peer connection state machine integration tests.
//!
//! These tests run on Linux and Windows: they use real SSH transport,
//! loopback ephemeral ports and an injected directory with short timers, so no
//! Unix-only daemon paths or wall-clock sleeps are required.

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use nexcab_daemon::config::NodeMode;
use nexcab_daemon::peer::{
    DialCredential, OfflineReason, PeerConnectionState, PeerDirectory, PeerEnvironment,
    PeerLogSink, PeerManager, PeerRuntimeConfig, PeerTransition,
};
use nexcab_daemon::session::{HandshakeConfig, SessionDispatcher};
use nexcab_protocol::version::CapabilityMap;
use nexcab_transport::{
    ClientConfig, NodeKeypair, PublicKey, ServerConfig, TransportError, TransportListener, dial,
    public_key_fingerprint,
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
    Arc::new(SessionDispatcher::new(
        HandshakeConfig::new(node_id.to_owned())
            .with_capabilities(CapabilityMap::new())
            .with_handshake_timeout(Duration::from_secs(5)),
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

struct TestNode {
    keypair: NodeKeypair,
    node_id: String,
    manager: PeerManager,
    directory: Arc<TestDirectory>,
    listener: Option<JoinHandle<()>>,
    logs: Option<Arc<Mutex<Vec<String>>>>,
}

impl TestNode {
    fn new(keypair: NodeKeypair, config: PeerRuntimeConfig) -> Self {
        Self::new_logged(keypair, config, false)
    }

    fn new_logged(keypair: NodeKeypair, config: PeerRuntimeConfig, capture_logs: bool) -> Self {
        let node_id = keypair.node_id();
        let directory = TestDirectory::new();
        let logs = if capture_logs {
            Some(Arc::new(Mutex::new(Vec::new())))
        } else {
            None
        };
        let sink = logs.as_ref().map(|lines| {
            let lines = Arc::clone(lines);
            Arc::new(move |line: &str| {
                lines.lock().expect("logs").push(line.to_owned());
            }) as PeerLogSink
        });
        let manager = PeerManager::new(
            node_id.clone(),
            keypair.clone(),
            dispatcher(&node_id),
            directory.clone(),
            config,
            sink,
        );
        Self {
            keypair,
            node_id,
            manager,
            directory,
            listener: None,
            logs,
        }
    }

    fn log_lines(&self) -> Vec<String> {
        self.logs
            .as_ref()
            .map(|lines| lines.lock().expect("logs").clone())
            .unwrap_or_default()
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
                    Ok(session) => {
                        manager.offer_accepted(session).await;
                    }
                    Err(_) => {
                        tokio::time::sleep(Duration::from_millis(5)).await;
                    }
                }
            }
        });
        self.listener = Some(join);
        addr
    }

    async fn listen_on(&mut self, addr: SocketAddr, authorized: Vec<PublicKey>) -> SocketAddr {
        let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
        let listener = loop {
            let config = ServerConfig::new(self.keypair.private_key().clone(), authorized.clone());
            match TransportListener::bind(addr, config).await {
                Ok(listener) => break listener,
                Err(_) if tokio::time::Instant::now() < deadline => {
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
                    Ok(session) => {
                        manager.offer_accepted(session).await;
                    }
                    Err(_) => {
                        tokio::time::sleep(Duration::from_millis(5)).await;
                    }
                }
            }
        });
        self.listener = Some(join);
        bound
    }

    async fn stop(&mut self) {
        self.manager.shutdown().await;
        if let Some(join) = self.listener.take() {
            join.abort();
        }
    }

    fn state(&self, peer: &str) -> Option<PeerConnectionState> {
        self.manager.status(peer).map(|status| status.state)
    }

    fn transitions(&self) -> Vec<PeerTransition> {
        self.manager.transitions()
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

fn key_credential(keypair: &NodeKeypair) -> DialCredential {
    DialCredential::PublicKey(keypair.public_key().clone())
}

fn ready_generation_state(state: Option<PeerConnectionState>) -> Option<PeerConnectionState> {
    state.filter(|value| matches!(value, PeerConnectionState::Ready { .. }))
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

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn active_dials_passive_and_heartbeats_keep_session_alive() {
    let key_a = NodeKeypair::generate().expect("key a");
    let key_b = NodeKeypair::generate().expect("key b");
    let config = runtime_config(20, 150, 20, 80);
    let mut node_a = TestNode::new(key_a.clone(), config.clone());
    let mut node_b = TestNode::new(key_b.clone(), config);

    let addr_b = node_b.listen(vec![key_a.public_key().clone()]).await;
    node_b
        .directory
        .set(&node_a.node_id, passive_env(key_credential(&key_a)));
    node_a.directory.set(
        &node_b.node_id,
        active_env(vec![addr_b], key_credential(&key_b)),
    );

    node_a.manager.start();
    node_b.manager.start();

    wait_until(
        BOUND,
        || ready_generation(node_a.state(&node_b.node_id)).is_some(),
        "node A Ready",
    )
    .await;
    wait_until(
        BOUND,
        || ready_generation(node_b.state(&node_a.node_id)).is_some(),
        "node B Ready",
    )
    .await;
    let (generation_a, initiated_a) = ready_generation(node_a.state(&node_b.node_id)).unwrap();
    let (generation_b, initiated_b) = ready_generation(node_b.state(&node_a.node_id)).unwrap();
    assert!(initiated_a, "active side initiated the session");
    assert!(!initiated_b, "passive side accepted the session");
    assert_eq!(
        node_a
            .manager
            .status(&node_b.node_id)
            .unwrap()
            .dial_attempts,
        1
    );
    assert_eq!(
        node_b
            .manager
            .status(&node_a.node_id)
            .unwrap()
            .dial_attempts,
        0
    );

    // Run well past two heartbeat TTLs: both directions keep each other alive.
    tokio::time::sleep(Duration::from_millis(400)).await;
    assert_eq!(
        ready_generation(node_a.state(&node_b.node_id)),
        Some((generation_a, true))
    );
    assert_eq!(
        ready_generation(node_b.state(&node_a.node_id)),
        Some((generation_b, false))
    );
    let status_a = node_a.manager.status(&node_b.node_id).unwrap();
    let status_b = node_b.manager.status(&node_a.node_id).unwrap();
    assert!(status_a.last_heartbeat_seq >= 5, "{status_a:?}");
    assert!(status_b.last_heartbeat_seq >= 5, "{status_b:?}");

    node_a.stop().await;
    node_b.stop().await;
    assert_eq!(
        node_a.state(&node_b.node_id),
        Some(PeerConnectionState::Offline(OfflineReason::Stopped))
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ttl_expiry_without_peer_heartbeat_closes_and_reconnects() {
    let key_a = NodeKeypair::generate().expect("key a");
    let key_b = NodeKeypair::generate().expect("key b");
    // Node B rarely sends heartbeats, so A's TTL expires; B's TTL is long.
    let mut node_a = TestNode::new(key_a.clone(), runtime_config(20, 120, 30, 120));
    let mut node_b = TestNode::new(key_b.clone(), runtime_config(600, 5000, 30, 120));

    let addr_b = node_b.listen(vec![key_a.public_key().clone()]).await;
    node_b
        .directory
        .set(&node_a.node_id, passive_env(key_credential(&key_a)));
    node_a.directory.set(
        &node_b.node_id,
        active_env(vec![addr_b], key_credential(&key_b)),
    );

    node_a.manager.start();
    node_b.manager.start();
    wait_until(
        BOUND,
        || ready_generation(node_a.state(&node_b.node_id)).is_some(),
        "A Ready before expiry",
    )
    .await;
    let (first_generation, _) = ready_generation(node_a.state(&node_b.node_id)).unwrap();

    wait_until(
        BOUND,
        || {
            node_a.transitions().iter().any(|transition| {
                transition.state == PeerConnectionState::Offline(OfflineReason::HeartbeatExpired)
            })
        },
        "A heartbeat TTL expiry",
    )
    .await;
    wait_until(
        BOUND,
        || {
            ready_generation(node_a.state(&node_b.node_id))
                .is_some_and(|(generation, _)| generation > first_generation)
        },
        "A reconnect after expiry",
    )
    .await;
    assert!(
        node_a
            .manager
            .status(&node_b.node_id)
            .unwrap()
            .dial_attempts
            >= 2,
        "reconnect requires a new dial attempt"
    );
    // Node B observes the close and accepts the new session.
    wait_until(
        BOUND,
        || ready_generation(node_b.state(&node_a.node_id)).is_some(),
        "B Ready on reconnected session",
    )
    .await;

    node_a.stop().await;
    node_b.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn dual_active_converges_to_session_initiated_by_smaller_node_id() {
    let key_a = NodeKeypair::generate().expect("key a");
    let key_b = NodeKeypair::generate().expect("key b");
    let config = runtime_config(30, 600, 40, 160);
    let mut node_a = TestNode::new(key_a.clone(), config.clone());
    let mut node_b = TestNode::new(key_b.clone(), config);

    let addr_a = node_a.listen(vec![key_b.public_key().clone()]).await;
    let addr_b = node_b.listen(vec![key_a.public_key().clone()]).await;
    node_a.directory.set(
        &node_b.node_id,
        active_env(vec![addr_b], key_credential(&key_b)),
    );
    node_b.directory.set(
        &node_a.node_id,
        active_env(vec![addr_a], key_credential(&key_a)),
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
    // Give concurrent duplicates time to converge and settle.
    tokio::time::sleep(Duration::from_millis(400)).await;

    let a_is_smaller = node_a.node_id < node_b.node_id;
    let (generation_a, initiated_a) = ready_generation(node_a.state(&node_b.node_id)).unwrap();
    let (generation_b, initiated_b) = ready_generation(node_b.state(&node_a.node_id)).unwrap();
    assert_eq!(
        initiated_a, a_is_smaller,
        "smaller node keeps its own initiated session"
    );
    assert_eq!(
        initiated_b, !a_is_smaller,
        "larger node keeps the peer-initiated session"
    );
    // Convergence is stable: no further replacement generation appears.
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(
        ready_generation(node_a.state(&node_b.node_id)),
        Some((generation_a, initiated_a))
    );
    assert_eq!(
        ready_generation(node_b.state(&node_a.node_id)),
        Some((generation_b, initiated_b))
    );

    node_a.stop().await;
    node_b.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn same_direction_duplicate_keeps_ready_session_and_closes_newcomer() {
    let key_a = NodeKeypair::generate().expect("key a");
    let key_b = NodeKeypair::generate().expect("key b");
    let config = runtime_config(30, 600, 200, 400);
    let mut node_a = TestNode::new(key_a.clone(), config.clone());
    let mut node_b = TestNode::new(key_b.clone(), config);

    let addr_b = node_b.listen(vec![key_a.public_key().clone()]).await;
    node_b
        .directory
        .set(&node_a.node_id, passive_env(key_credential(&key_a)));
    node_a.directory.set(
        &node_b.node_id,
        active_env(vec![addr_b], key_credential(&key_b)),
    );

    node_a.manager.start();
    node_b.manager.start();
    wait_until(
        BOUND,
        || {
            ready_generation(node_a.state(&node_b.node_id)).is_some()
                && ready_generation(node_b.state(&node_a.node_id)).is_some()
        },
        "initial Ready",
    )
    .await;
    let (generation_b, _) = ready_generation(node_b.state(&node_a.node_id)).unwrap();

    // A second dialer authenticating as the same node id (for example a second
    // instance) opens a duplicate session in the same direction.
    let duplicate = TestNode::new(key_a.clone(), runtime_config(30, 600, 200, 400));
    duplicate.directory.set(
        &node_b.node_id,
        active_env(vec![addr_b], key_credential(&key_b)),
    );
    duplicate.manager.start();
    wait_until(
        BOUND,
        || {
            duplicate
                .manager
                .status(&node_b.node_id)
                .is_some_and(|status| status.dial_attempts >= 1)
        },
        "duplicate dialer attempted",
    )
    .await;
    tokio::time::sleep(Duration::from_millis(300)).await;

    // B keeps the already-Ready session; the duplicate never becomes current.
    assert_eq!(
        ready_generation(node_b.state(&node_a.node_id)),
        Some((generation_b, false))
    );
    for transition in node_b.transitions() {
        if let PeerConnectionState::Ready { generation, .. } = transition.state {
            assert_eq!(
                generation, generation_b,
                "duplicate session must not replace the Ready generation"
            );
        }
    }
    // B never dials in passive mode.
    assert_eq!(
        node_b
            .manager
            .status(&node_a.node_id)
            .unwrap()
            .dial_attempts,
        0
    );

    duplicate.manager.shutdown().await;
    node_a.stop().await;
    node_b.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn stop_cancels_dial_and_rejects_late_connections() {
    let key_a = NodeKeypair::generate().expect("key a");
    let key_b = NodeKeypair::generate().expect("key b");

    // Part 1: stop while a dial is in flight against a non-accepting socket.
    let stall = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("stall listener");
    let stall_addr = stall.local_addr().expect("stall addr");
    let dialer = TestNode::new(key_a.clone(), runtime_config(20, 200, 30, 90));
    dialer.directory.set(
        &key_b.node_id(),
        active_env(vec![stall_addr], key_credential(&key_b)),
    );
    dialer.manager.start();
    wait_until(
        BOUND,
        || {
            dialer.state(&key_b.node_id()) == Some(PeerConnectionState::Connecting)
                && dialer
                    .manager
                    .status(&key_b.node_id())
                    .is_some_and(|status| status.dial_attempts == 1)
        },
        "dial in flight",
    )
    .await;
    let started = tokio::time::Instant::now();
    dialer.manager.shutdown().await;
    assert!(
        started.elapsed() < Duration::from_secs(3),
        "stop must complete within the shutdown budget, took {:?}",
        started.elapsed()
    );
    assert_eq!(
        dialer.state(&key_b.node_id()),
        Some(PeerConnectionState::Offline(OfflineReason::Stopped))
    );
    let attempts_at_stop = dialer
        .manager
        .status(&key_b.node_id())
        .unwrap()
        .dial_attempts;
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(
        dialer
            .manager
            .status(&key_b.node_id())
            .unwrap()
            .dial_attempts,
        attempts_at_stop,
        "no new dial attempt after stop"
    );
    assert_eq!(
        dialer.state(&key_b.node_id()),
        Some(PeerConnectionState::Offline(OfflineReason::Stopped))
    );
    drop(stall);

    // Part 2: a session accepted after stop is disconnected, never registered.
    let stopped = TestNode::new(key_b.clone(), runtime_config(20, 200, 30, 90));
    stopped.manager.shutdown().await;
    let server_config = ServerConfig::new(
        key_b.private_key().clone(),
        vec![key_a.public_key().clone()],
    );
    let listener = TransportListener::bind(SocketAddr::from(([127, 0, 0, 1], 0)), server_config)
        .await
        .expect("late listener");
    let addr = listener.local_addr().expect("late addr");
    let accept = tokio::spawn(async move { listener.accept().await });
    let client = dial(
        addr,
        ClientConfig::new(key_a.private_key().clone(), key_b.public_key().clone()),
    )
    .await
    .expect("client session");
    let server_session = accept.await.expect("join accept").expect("server session");
    stopped.manager.offer_accepted(server_session).await;
    wait_until(
        Duration::from_secs(3),
        || client.is_closed(),
        "late accepted session closed after stop",
    )
    .await;
    assert!(
        stopped.manager.status(&key_a.node_id()).is_none(),
        "stopped manager must not register late sessions"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn dual_passive_nodes_never_dial_even_with_configured_addresses() {
    let key_a = NodeKeypair::generate().expect("key a");
    let key_b = NodeKeypair::generate().expect("key b");
    let config = runtime_config(30, 300, 20, 60);
    let mut node_a = TestNode::new(key_a.clone(), config.clone());
    let mut node_b = TestNode::new(key_b.clone(), config);

    let addr_a = node_a.listen(vec![key_b.public_key().clone()]).await;
    let addr_b = node_b.listen(vec![key_a.public_key().clone()]).await;
    // Both sides configure the peer address and an active grant, but remain
    // passive; both must stay offline without dialing and without sessions.
    node_a.directory.set(
        &node_b.node_id,
        PeerEnvironment {
            mode: NodeMode::Passive,
            has_active_grant: true,
            addresses: vec![addr_b],
            credential: Some(key_credential(&key_b)),
        },
    );
    node_b.directory.set(
        &node_a.node_id,
        PeerEnvironment {
            mode: NodeMode::Passive,
            has_active_grant: true,
            addresses: vec![addr_a],
            credential: Some(key_credential(&key_a)),
        },
    );

    node_a.manager.start();
    node_b.manager.start();
    wait_until(
        BOUND,
        || {
            node_a.state(&node_b.node_id)
                == Some(PeerConnectionState::Offline(OfflineReason::PassiveOnly))
                && node_b.state(&node_a.node_id)
                    == Some(PeerConnectionState::Offline(OfflineReason::PassiveOnly))
        },
        "both passive nodes report passive-only",
    )
    .await;
    tokio::time::sleep(Duration::from_millis(200)).await;
    for (local, peer) in [(&node_a, &node_b.node_id), (&node_b, &node_a.node_id)] {
        let status = local.manager.status(peer).expect("passive status");
        assert_eq!(status.dial_attempts, 0, "passive node must not dial");
        assert_eq!(
            status.state,
            PeerConnectionState::Offline(OfflineReason::PassiveOnly)
        );
    }
    assert!(
        node_a
            .manager
            .status(&node_b.node_id)
            .is_some_and(|status| status.last_heartbeat_seq == 0)
    );

    node_a.stop().await;
    node_b.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn revocation_refresh_closes_ready_session_and_suppresses_reconnect() {
    let key_a = NodeKeypair::generate().expect("key a");
    let key_b = NodeKeypair::generate().expect("key b");
    let config = runtime_config(20, 300, 30, 80);
    let mut node_a = TestNode::new(key_a.clone(), config.clone());
    let mut node_b = TestNode::new(key_b.clone(), config);

    let addr_b = node_b.listen(vec![key_a.public_key().clone()]).await;
    node_b
        .directory
        .set(&node_a.node_id, passive_env(key_credential(&key_a)));
    node_a.directory.set(
        &node_b.node_id,
        active_env(vec![addr_b], key_credential(&key_b)),
    );

    node_a.manager.start();
    node_b.manager.start();
    wait_until(
        BOUND,
        || {
            ready_generation(node_a.state(&node_b.node_id)).is_some()
                && ready_generation(node_b.state(&node_a.node_id)).is_some()
        },
        "initial Ready before revocation",
    )
    .await;
    let attempts_before = node_a
        .manager
        .status(&node_b.node_id)
        .unwrap()
        .dial_attempts;

    // Last active relation revoked: peer manager is notified via refresh.
    node_a.directory.set(
        &node_b.node_id,
        PeerEnvironment {
            mode: NodeMode::Active,
            has_active_grant: false,
            addresses: vec![addr_b],
            credential: Some(key_credential(&key_b)),
        },
    );
    node_a.manager.refresh_peer(&node_b.node_id);
    wait_until(
        BOUND,
        || {
            node_a.state(&node_b.node_id)
                == Some(PeerConnectionState::Offline(OfflineReason::NoActiveGrant))
        },
        "A offline after revocation",
    )
    .await;
    wait_until(
        BOUND,
        || node_b.state(&node_a.node_id) != ready_generation_state(node_b.state(&node_a.node_id)),
        "B observes closed session",
    )
    .await;
    tokio::time::sleep(Duration::from_millis(250)).await;
    let status = node_a.manager.status(&node_b.node_id).unwrap();
    assert_eq!(
        status.dial_attempts, attempts_before,
        "no dial after revoke"
    );
    assert_eq!(
        status.state,
        PeerConnectionState::Offline(OfflineReason::NoActiveGrant)
    );

    // A preserved reverse relation would keep the session: re-granting and
    // refreshing dials again and converges to Ready.
    node_a.directory.set(
        &node_b.node_id,
        active_env(vec![addr_b], key_credential(&key_b)),
    );
    node_a.manager.refresh_peer(&node_b.node_id);
    wait_until(
        BOUND,
        || ready_generation(node_a.state(&node_b.node_id)).is_some(),
        "A Ready after re-grant refresh",
    )
    .await;

    node_a.stop().await;
    node_b.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn fingerprint_pin_dial_verifies_identity_and_rejects_mismatch() {
    let key_a = NodeKeypair::generate().expect("key a");
    let key_b = NodeKeypair::generate().expect("key b");
    let server_config = ServerConfig::new(
        key_b.private_key().clone(),
        vec![key_a.public_key().clone()],
    );
    let listener = TransportListener::bind(SocketAddr::from(([127, 0, 0, 1], 0)), server_config)
        .await
        .expect("listener");
    let addr = listener.local_addr().expect("addr");

    let accept = tokio::spawn(async move { listener.accept().await });
    let good_pin = public_key_fingerprint(key_b.public_key());
    let config = ClientConfig::with_fingerprint(key_a.private_key().clone(), &good_pin)
        .expect("valid pin")
        .with_handshake_timeout(Duration::from_secs(5));
    let session = dial(addr, config).await.expect("pinned dial");
    assert_eq!(session.peer().node_id(), key_b.node_id());
    let server_session = accept.await.expect("join").expect("server session");
    drop(session);
    drop(server_session);

    let listener = TransportListener::bind(
        SocketAddr::from(([127, 0, 0, 1], 0)),
        ServerConfig::new(
            key_b.private_key().clone(),
            vec![key_a.public_key().clone()],
        ),
    )
    .await
    .expect("listener 2");
    let addr = listener.local_addr().expect("addr 2");
    let accept = tokio::spawn(async move { listener.accept().await });
    let outsider = NodeKeypair::generate().expect("outsider");
    let wrong_pin = public_key_fingerprint(outsider.public_key());
    let config = ClientConfig::with_fingerprint(key_a.private_key().clone(), &wrong_pin)
        .expect("pin syntax")
        .with_handshake_timeout(Duration::from_secs(5));
    match dial(addr, config).await {
        Err(TransportError::PinMismatch) => {}
        Err(other) => panic!("expected PinMismatch, got {other:?}"),
        Ok(_) => panic!("expected PinMismatch, dial succeeded"),
    }
    accept.abort();
    assert!(ClientConfig::with_fingerprint(key_a.private_key().clone(), "bad").is_err());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn peer_logs_record_retry_reason_interval_and_never_leak_pins() {
    let key_a = NodeKeypair::generate().expect("key a");
    let key_b = NodeKeypair::generate().expect("key b");
    // Reserve and release a loopback port so dialing fails with a transport
    // error without any peer listening.
    let unused = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind unused");
    let unused_addr = unused.local_addr().expect("unused addr");
    drop(unused);

    let dialer = TestNode::new_logged(key_a.clone(), runtime_config(20, 200, 20, 80), true);
    let pin = public_key_fingerprint(key_b.public_key());
    dialer.directory.set(
        &key_b.node_id(),
        PeerEnvironment {
            mode: NodeMode::Active,
            has_active_grant: true,
            addresses: vec![unused_addr],
            credential: Some(DialCredential::Fingerprint(pin)),
        },
    );
    dialer.manager.start();
    wait_until(
        BOUND,
        || {
            let lines = dialer.log_lines();
            lines.iter().any(|line| {
                line.contains("state=offline:dial_failed") && line.contains("retry_ms=20")
            }) && lines.iter().any(|line| line.contains("retry_ms=40"))
                && lines.iter().any(|line| line.contains("retry_ms=80"))
        },
        "backoff log lines with increasing retry intervals",
    )
    .await;
    let lines = dialer.log_lines();
    assert!(
        lines
            .iter()
            .any(|line| line.contains("state=connecting") && line.contains("attempt=1")),
        "dial attempt must be logged: {lines:?}"
    );
    let retry_line = lines
        .iter()
        .find(|line| line.contains("state=offline:dial_failed"))
        .expect("failure line");
    assert!(retry_line.contains(&format!("address={unused_addr}")));
    assert!(
        lines.iter().all(|line| !line.contains("SHA256:")),
        "log lines must not contain fingerprint pins"
    );
    dialer.manager.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn peer_logs_record_ready_and_recovery_after_peer_restart() {
    let key_a = NodeKeypair::generate().expect("key a");
    let key_b = NodeKeypair::generate().expect("key b");
    let config = runtime_config(20, 200, 30, 120);
    let mut node_a = TestNode::new_logged(key_a.clone(), config.clone(), true);
    let mut node_b = TestNode::new_logged(key_b.clone(), config.clone(), true);

    let addr_b = node_b.listen(vec![key_a.public_key().clone()]).await;
    node_b
        .directory
        .set(&node_a.node_id, passive_env(key_credential(&key_a)));
    node_a.directory.set(
        &key_b.node_id(),
        active_env(vec![addr_b], key_credential(&key_b)),
    );
    node_a.manager.start();
    node_b.manager.start();
    wait_until(
        BOUND,
        || {
            ready_generation(node_a.state(&node_b.node_id)).is_some()
                && ready_generation(node_b.state(&node_a.node_id)).is_some()
        },
        "initial Ready for log checks",
    )
    .await;
    wait_until(
        BOUND,
        || {
            node_a.log_lines().iter().any(|line| {
                line.contains("state=ready generation=") && line.contains("initiated_by_local=true")
            }) && node_b.log_lines().iter().any(|line| {
                line.contains("state=ready generation=")
                    && line.contains("initiated_by_local=false")
            })
        },
        "ready log lines on both sides",
    )
    .await;
    let (first_generation, _) = ready_generation(node_a.state(&node_b.node_id)).unwrap();

    // Stop the passive peer: the active side logs the close and retries.
    node_b.stop().await;
    wait_until(
        BOUND,
        || {
            let lines = node_a.log_lines();
            lines
                .iter()
                .any(|line| line.contains("state=offline:session_closed"))
                && lines.iter().any(|line| line.contains("retry_ms="))
        },
        "session close and retry logged on active side",
    )
    .await;

    // Restart the peer on the same address: active side recovers to exactly
    // one new Ready session.
    let mut node_b2 = TestNode::new_logged(key_b.clone(), config, true);
    let rebound = node_b2
        .listen_on(addr_b, vec![key_a.public_key().clone()])
        .await;
    assert_eq!(rebound, addr_b);
    node_b2
        .directory
        .set(&node_a.node_id, passive_env(key_credential(&key_a)));
    node_b2.manager.start();
    wait_until(
        BOUND,
        || {
            ready_generation(node_a.state(&key_b.node_id()))
                .is_some_and(|(generation, _)| generation > first_generation)
        },
        "recovery Ready after peer restart",
    )
    .await;
    let ready_lines = node_a
        .log_lines()
        .into_iter()
        .filter(|line| line.contains("state=ready generation="))
        .collect::<Vec<_>>();
    assert_eq!(
        ready_lines.len(),
        2,
        "one Ready log per session generation: {ready_lines:?}"
    );
    assert!(ready_lines[1].contains("initiated_by_local=true"));
    tokio::time::sleep(Duration::from_millis(250)).await;
    assert_eq!(
        node_a
            .log_lines()
            .into_iter()
            .filter(|line| line.contains("state=ready generation="))
            .count(),
        2,
        "no duplicate Ready after recovery stabilizes"
    );

    node_a.stop().await;
    node_b2.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ensure_connected_requests_do_not_reset_backoff_or_duplicate_retries() {
    let key_a = NodeKeypair::generate().expect("key a");
    let key_b = NodeKeypair::generate().expect("key b");
    let unused = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind unused");
    let unused_addr = unused.local_addr().expect("unused addr");
    drop(unused);

    // Base retry delays 500/1000/2000 ms with no jitter.
    let dialer = TestNode::new_logged(
        key_a.clone(),
        PeerRuntimeConfig {
            heartbeat_interval: Duration::from_millis(50),
            heartbeat_ttl: Duration::from_millis(300),
            backoff_base: Duration::from_millis(500),
            backoff_max: Duration::from_millis(2000),
            jitter_percent: 0,
        },
        true,
    );
    dialer.directory.set(
        &key_b.node_id(),
        PeerEnvironment {
            mode: NodeMode::Active,
            has_active_grant: true,
            addresses: vec![unused_addr],
            credential: Some(DialCredential::Fingerprint(
                "SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA".to_owned(),
            )),
        },
    );
    dialer.manager.start();
    wait_until(
        BOUND,
        || {
            dialer
                .manager
                .status(&key_b.node_id())
                .is_some_and(|status| {
                    status.state == PeerConnectionState::Offline(OfflineReason::DialFailed)
                        && status.dial_attempts == 1
                })
        },
        "first transient dial failure",
    )
    .await;
    let first_failure_at = tokio::time::Instant::now();

    // Ordinary connection requests must coalesce and never pull a retry early.
    for _ in 0..10 {
        dialer.manager.ensure_connected(&key_b.node_id());
    }
    tokio::time::sleep(Duration::from_millis(150)).await;
    assert_eq!(
        dialer
            .manager
            .status(&key_b.node_id())
            .unwrap()
            .dial_attempts,
        1,
        "ensure_connected must not dial before the backoff deadline"
    );

    // The scheduled retry fires exactly once when the delay elapses.
    wait_until(
        Duration::from_secs(3),
        || {
            dialer
                .manager
                .status(&key_b.node_id())
                .is_some_and(|status| status.dial_attempts == 2)
        },
        "second dial attempt at backoff deadline",
    )
    .await;
    let second_elapsed = first_failure_at.elapsed();
    assert!(
        second_elapsed >= Duration::from_millis(400),
        "second attempt fired early after {second_elapsed:?}"
    );
    tokio::time::sleep(Duration::from_millis(80)).await;
    assert_eq!(
        dialer
            .manager
            .status(&key_b.node_id())
            .unwrap()
            .dial_attempts,
        2,
        "one scheduled retry only after the deadline"
    );

    // Bursting requests during the next longer backoff still cannot dial early.
    for _ in 0..10 {
        dialer.manager.ensure_connected(&key_b.node_id());
    }
    tokio::time::sleep(Duration::from_millis(150)).await;
    assert_eq!(
        dialer
            .manager
            .status(&key_b.node_id())
            .unwrap()
            .dial_attempts,
        2
    );
    wait_until(
        Duration::from_secs(6),
        || {
            dialer
                .log_lines()
                .iter()
                .any(|line| line.contains("retry_ms=2000"))
        },
        "third dial attempt failure logged at increasing backoff deadline",
    )
    .await;

    // Logged retry intervals increase: 500 -> 1000 -> 2000 ms.
    let lines = dialer.log_lines();
    for expected in ["retry_ms=500", "retry_ms=1000", "retry_ms=2000"] {
        assert!(
            lines.iter().any(|line| line.contains(expected)),
            "missing {expected} in logs: {lines:?}"
        );
    }
    let connecting_lines = lines
        .iter()
        .filter(|line| line.contains("state=connecting"))
        .count();
    assert_eq!(
        connecting_lines, 3,
        "one dial attempt per scheduled retry: {lines:?}"
    );
    dialer.manager.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ensure_connected_keeps_permanent_failure_stopped_until_refresh() {
    let key_a = NodeKeypair::generate().expect("key a");
    let key_b = NodeKeypair::generate().expect("key b");
    let outsider = NodeKeypair::generate().expect("outsider");

    let config = runtime_config(50, 300, 60, 240);
    let mut node_a = TestNode::new_logged(key_a.clone(), config.clone(), true);
    let mut node_b = TestNode::new(key_b.clone(), config.clone());
    let addr_b = node_b.listen(vec![key_a.public_key().clone()]).await;
    node_b
        .directory
        .set(&node_a.node_id, passive_env(key_credential(&key_a)));
    node_b.manager.start();

    // Pin the wrong host key: the dial fails permanently with CredentialRejected.
    node_a.directory.set(
        &key_b.node_id(),
        PeerEnvironment {
            mode: NodeMode::Active,
            has_active_grant: true,
            addresses: vec![addr_b],
            credential: Some(key_credential(&outsider)),
        },
    );
    node_a.manager.start();
    wait_until(
        BOUND,
        || {
            node_a
                .manager
                .status(&key_b.node_id())
                .is_some_and(|status| {
                    status.state == PeerConnectionState::Offline(OfflineReason::CredentialRejected)
                        && status.dial_attempts == 1
                })
        },
        "permanent credential rejection",
    )
    .await;

    // Ordinary requests must not clear the permanent failure or schedule dials.
    for _ in 0..10 {
        node_a.manager.ensure_connected(&key_b.node_id());
    }
    tokio::time::sleep(Duration::from_millis(350)).await;
    let status = node_a.manager.status(&key_b.node_id()).unwrap();
    assert_eq!(
        status.dial_attempts, 1,
        "ensure_connected must not retry a permanent failure"
    );
    assert_eq!(
        status.state,
        PeerConnectionState::Offline(OfflineReason::CredentialRejected)
    );

    // An explicit refresh after fixing the bound credential restores dialing.
    node_a.directory.set(
        &key_b.node_id(),
        active_env(vec![addr_b], key_credential(&key_b)),
    );
    node_a.manager.refresh_peer(&key_b.node_id());
    wait_until(
        BOUND,
        || ready_generation(node_a.state(&key_b.node_id())).is_some(),
        "Ready after explicit refresh with corrected credential",
    )
    .await;
    assert!(
        node_a
            .manager
            .status(&key_b.node_id())
            .unwrap()
            .dial_attempts
            >= 2
    );

    node_a.stop().await;
    node_b.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn stopped_manager_ignores_connection_requests() {
    let key_a = NodeKeypair::generate().expect("key a");
    let key_b = NodeKeypair::generate().expect("key b");
    let unused = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind unused");
    let unused_addr = unused.local_addr().expect("unused addr");
    drop(unused);

    let dialer = TestNode::new(key_a.clone(), runtime_config(50, 300, 80, 160));
    dialer.directory.set(
        &key_b.node_id(),
        PeerEnvironment {
            mode: NodeMode::Active,
            has_active_grant: true,
            addresses: vec![unused_addr],
            credential: Some(key_credential(&key_b)),
        },
    );
    dialer.manager.start();
    wait_until(
        BOUND,
        || {
            dialer
                .manager
                .status(&key_b.node_id())
                .is_some_and(|status| status.dial_attempts >= 1)
        },
        "first dial before stop",
    )
    .await;
    dialer.manager.shutdown().await;
    let attempts_at_stop = dialer
        .manager
        .status(&key_b.node_id())
        .unwrap()
        .dial_attempts;
    for _ in 0..10 {
        dialer.manager.ensure_connected(&key_b.node_id());
        dialer.manager.refresh_peer(&key_b.node_id());
    }
    tokio::time::sleep(Duration::from_millis(300)).await;
    let status = dialer.manager.status(&key_b.node_id()).unwrap();
    assert_eq!(status.dial_attempts, attempts_at_stop);
    assert_eq!(
        status.state,
        PeerConnectionState::Offline(OfflineReason::Stopped)
    );
}

#[tokio::test(flavor = "current_thread")]
async fn explicit_refresh_is_delivered_when_command_queue_is_full() {
    let key_a = NodeKeypair::generate().expect("key a");
    let key_b = NodeKeypair::generate().expect("key b");
    let outsider = NodeKeypair::generate().expect("outsider");

    let config = runtime_config(50, 300, 60, 240);
    let mut node_a = TestNode::new_logged(key_a.clone(), config.clone(), true);
    let mut node_b = TestNode::new(key_b.clone(), config);
    let addr_b = node_b.listen(vec![key_a.public_key().clone()]).await;
    node_b
        .directory
        .set(&node_a.node_id, passive_env(key_credential(&key_a)));
    node_b.manager.start();

    node_a.directory.set(
        &key_b.node_id(),
        PeerEnvironment {
            mode: NodeMode::Active,
            has_active_grant: true,
            addresses: vec![addr_b],
            credential: Some(key_credential(&outsider)),
        },
    );
    node_a.manager.start();
    wait_until(
        BOUND,
        || {
            node_a
                .manager
                .status(&key_b.node_id())
                .is_some_and(|status| {
                    status.state == PeerConnectionState::Offline(OfflineReason::CredentialRejected)
                        && status.dial_attempts == 1
                })
        },
        "permanent credential rejection",
    )
    .await;

    // Correct the bound credential, then fill the worker command queue with
    // ordinary requests synchronously (no await in between), followed by one
    // explicit refresh that must still be delivered.
    node_a.directory.set(
        &key_b.node_id(),
        active_env(vec![addr_b], key_credential(&key_b)),
    );
    for _ in 0..8 {
        node_a.manager.ensure_connected(&key_b.node_id());
    }
    node_a.manager.refresh_peer(&key_b.node_id());
    wait_until(
        BOUND,
        || ready_generation(node_a.state(&key_b.node_id())).is_some(),
        "Ready after explicit refresh with corrected credential and full queue",
    )
    .await;
    assert_eq!(
        node_a
            .manager
            .status(&key_b.node_id())
            .unwrap()
            .dial_attempts,
        2,
        "one recovery dial after the coalesced refresh"
    );
    node_a.stop().await;
    node_b.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn repeated_explicit_refresh_restores_single_connection() {
    let key_a = NodeKeypair::generate().expect("key a");
    let key_b = NodeKeypair::generate().expect("key b");
    let outsider = NodeKeypair::generate().expect("outsider");

    let config = runtime_config(50, 300, 60, 240);
    let mut node_a = TestNode::new_logged(key_a.clone(), config.clone(), true);
    let mut node_b = TestNode::new(key_b.clone(), config);
    let addr_b = node_b.listen(vec![key_a.public_key().clone()]).await;
    node_b
        .directory
        .set(&node_a.node_id, passive_env(key_credential(&key_a)));
    node_b.manager.start();

    node_a.directory.set(
        &key_b.node_id(),
        PeerEnvironment {
            mode: NodeMode::Active,
            has_active_grant: true,
            addresses: vec![addr_b],
            credential: Some(key_credential(&outsider)),
        },
    );
    node_a.manager.start();
    wait_until(
        BOUND,
        || {
            node_a
                .manager
                .status(&key_b.node_id())
                .is_some_and(|status| {
                    status.state == PeerConnectionState::Offline(OfflineReason::CredentialRejected)
                        && status.dial_attempts == 1
                })
        },
        "permanent credential rejection",
    )
    .await;

    // Fix the credential and fire repeated explicit refreshes interleaved with
    // ordinary requests: they must coalesce into one recovery dial and one Ready.
    node_a.directory.set(
        &key_b.node_id(),
        active_env(vec![addr_b], key_credential(&key_b)),
    );
    for _ in 0..10 {
        node_a.manager.refresh_peer(&key_b.node_id());
        node_a.manager.ensure_connected(&key_b.node_id());
    }
    wait_until(
        BOUND,
        || ready_generation(node_a.state(&key_b.node_id())).is_some(),
        "Ready after repeated refreshes",
    )
    .await;
    let (generation, initiated) = ready_generation(node_a.state(&key_b.node_id())).unwrap();
    assert!(initiated);
    tokio::time::sleep(Duration::from_millis(300)).await;
    let status = node_a.manager.status(&key_b.node_id()).unwrap();
    assert_eq!(
        status.dial_attempts, 2,
        "repeated refreshes must coalesce into one recovery attempt"
    );
    let ready_lines = node_a
        .log_lines()
        .into_iter()
        .filter(|line| line.contains("state=ready"))
        .count();
    assert_eq!(ready_lines, 1, "single Ready log after recovery");

    // Refreshing while Ready re-evaluates the peer without reconnecting or
    // spawning another dial task.
    for _ in 0..10 {
        node_a.manager.refresh_peer(&key_b.node_id());
    }
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(
        ready_generation(node_a.state(&key_b.node_id())),
        Some((generation, initiated))
    );
    assert_eq!(
        node_a
            .manager
            .status(&key_b.node_id())
            .unwrap()
            .dial_attempts,
        2
    );
    assert_eq!(
        node_a
            .log_lines()
            .into_iter()
            .filter(|line| line.contains("state=ready"))
            .count(),
        1
    );

    node_a.stop().await;
    node_b.stop().await;
}

#[tokio::test(flavor = "current_thread")]
async fn shutdown_takes_priority_over_pending_refresh_and_full_queue() {
    let key_a = NodeKeypair::generate().expect("key a");
    let key_b = NodeKeypair::generate().expect("key b");
    let outsider = NodeKeypair::generate().expect("outsider");

    let config = runtime_config(50, 300, 60, 240);
    let node_a = TestNode::new_logged(key_a.clone(), config.clone(), true);
    let mut node_b = TestNode::new(key_b.clone(), config);
    let addr_b = node_b.listen(vec![key_a.public_key().clone()]).await;
    node_b
        .directory
        .set(&node_a.node_id, passive_env(key_credential(&key_a)));
    node_b.manager.start();

    node_a.directory.set(
        &key_b.node_id(),
        PeerEnvironment {
            mode: NodeMode::Active,
            has_active_grant: true,
            addresses: vec![addr_b],
            credential: Some(key_credential(&outsider)),
        },
    );
    node_a.manager.start();
    wait_until(
        BOUND,
        || {
            node_a
                .manager
                .status(&key_b.node_id())
                .is_some_and(|status| {
                    status.state == PeerConnectionState::Offline(OfflineReason::CredentialRejected)
                        && status.dial_attempts == 1
                })
        },
        "permanent credential rejection",
    )
    .await;

    // Fix the credential, fill the ordinary queue and queue one explicit
    // refresh, then start shutdown immediately without yielding. Stop must win:
    // the pending refresh may not start a dial attempt during shutdown.
    node_a.directory.set(
        &key_b.node_id(),
        active_env(vec![addr_b], key_credential(&key_b)),
    );
    for _ in 0..8 {
        node_a.manager.ensure_connected(&key_b.node_id());
    }
    node_a.manager.refresh_peer(&key_b.node_id());
    node_a.manager.shutdown().await;
    assert_eq!(
        node_a
            .manager
            .status(&key_b.node_id())
            .unwrap()
            .dial_attempts,
        1,
        "no dial during shutdown"
    );
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(
        node_a
            .manager
            .status(&key_b.node_id())
            .unwrap()
            .dial_attempts,
        1,
        "no dial after shutdown returns"
    );
    node_b.stop().await;
}

#[tokio::test(flavor = "current_thread")]
async fn shutdown_takes_priority_over_due_backoff_retry() {
    let key_a = NodeKeypair::generate().expect("key a");
    let key_b = NodeKeypair::generate().expect("key b");
    let unused = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind unused");
    let unused_addr = unused.local_addr().expect("unused addr");
    drop(unused);

    let dialer = TestNode::new(
        key_a.clone(),
        PeerRuntimeConfig {
            heartbeat_interval: Duration::from_millis(50),
            heartbeat_ttl: Duration::from_millis(300),
            backoff_base: Duration::from_millis(200),
            backoff_max: Duration::from_millis(800),
            jitter_percent: 0,
        },
    );
    dialer.directory.set(
        &key_b.node_id(),
        PeerEnvironment {
            mode: NodeMode::Active,
            has_active_grant: true,
            addresses: vec![unused_addr],
            credential: Some(DialCredential::Fingerprint(
                "SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA".to_owned(),
            )),
        },
    );
    dialer.manager.start();
    wait_until(
        BOUND,
        || {
            dialer
                .manager
                .status(&key_b.node_id())
                .is_some_and(|status| {
                    status.state == PeerConnectionState::Offline(OfflineReason::DialFailed)
                        && status.dial_attempts == 1
                })
        },
        "first transient dial failure",
    )
    .await;

    // Block the single runtime thread until the retry deadline has passed so
    // the backoff timer is already due when shutdown begins.
    std::thread::sleep(Duration::from_millis(250));
    dialer.manager.shutdown().await;
    let status = dialer.manager.status(&key_b.node_id()).unwrap();
    assert_eq!(
        status.dial_attempts, 1,
        "due retry must not start a dial during shutdown"
    );
    assert_eq!(
        status.state,
        PeerConnectionState::Offline(OfflineReason::Stopped)
    );
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(
        dialer
            .manager
            .status(&key_b.node_id())
            .unwrap()
            .dial_attempts,
        1
    );
}

#[tokio::test(flavor = "current_thread")]
async fn concurrent_worker_creation_during_shutdown_never_dials_or_leaks() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::{Arc as StdArc, Barrier};

    let key_a = NodeKeypair::generate().expect("key a");
    let key_b = NodeKeypair::generate().expect("key b");
    let unused = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind unused");
    let unused_addr = unused.local_addr().expect("unused addr");
    drop(unused);

    for iteration in 0..12u32 {
        let node = TestNode::new_logged(key_a.clone(), runtime_config(50, 300, 60, 240), true);
        let threads = 16usize;
        let peers: Vec<String> = (0..threads)
            .map(|index| format!("{:064x}", u64::from(iteration) * 64 + index as u64 + 1))
            .collect();
        for peer in &peers {
            node.directory.set(
                peer,
                PeerEnvironment {
                    mode: NodeMode::Active,
                    has_active_grant: true,
                    addresses: vec![unused_addr],
                    credential: Some(key_credential(&key_b)),
                },
            );
        }
        let barrier = StdArc::new(Barrier::new(threads + 1));
        let created = StdArc::new(AtomicUsize::new(0));
        let mut handles = Vec::new();
        for peer in peers.clone() {
            let manager = node.manager.clone();
            let barrier = StdArc::clone(&barrier);
            let created = StdArc::clone(&created);
            handles.push(std::thread::spawn(move || {
                barrier.wait();
                manager.refresh_peer(&peer);
                created.fetch_add(1, Ordering::SeqCst);
            }));
        }
        barrier.wait();
        // On current_thread runtime the spawned workers cannot run yet; wait
        // until every thread has requested its worker, then shut down.
        while created.load(Ordering::SeqCst) < threads {
            std::hint::spin_loop();
        }
        for handle in handles {
            handle.join().expect("thread join");
        }
        node.manager.shutdown().await;
        tokio::time::sleep(Duration::from_millis(60)).await;
        for status in node.manager.statuses() {
            assert_eq!(
                status.dial_attempts, 0,
                "worker created before stop must not dial during shutdown: {status:?}"
            );
            assert_eq!(
                status.state,
                PeerConnectionState::Offline(OfflineReason::Stopped),
                "worker must observe stop: {status:?}"
            );
        }
        assert!(
            node.manager.statuses().is_empty() || node.manager.statuses().len() <= threads,
            "no unexpected workers"
        );
    }
}
