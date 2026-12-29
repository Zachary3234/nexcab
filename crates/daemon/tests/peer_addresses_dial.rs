//! Dial environment and identity-check tests for per-peer dial address
//! overrides: an override replaces recorded addresses only, never the bound
//! credential, and pointing it at another node identity is refused.

use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use nexcab_daemon::config::NodeMode;
use nexcab_daemon::enrollment::EnrollmentStore;
use nexcab_daemon::identity::Identity;
use nexcab_daemon::peer::{
    DialCredential, OfflineReason, PeerConnectionState, PeerDirectory, PeerEnvironment,
    PeerManager, PeerRuntimeConfig, StorePeerDirectory,
};
use nexcab_daemon::session::{HandshakeConfig, SessionDispatcher};
use nexcab_protocol::version::CapabilityMap;
use nexcab_transport::{
    NodeKeypair, ServerConfig, TransportListener, public_key_fingerprint, public_key_openssh,
};

fn dispatcher(node_id: &str) -> Arc<SessionDispatcher> {
    Arc::new(SessionDispatcher::new(
        HandshakeConfig::new(node_id.to_owned())
            .with_capabilities(CapabilityMap::new())
            .with_handshake_timeout(Duration::from_secs(5)),
    ))
}

fn fast_config() -> PeerRuntimeConfig {
    PeerRuntimeConfig {
        heartbeat_interval: Duration::from_millis(20),
        heartbeat_ttl: Duration::from_millis(150),
        backoff_base: Duration::from_millis(20),
        backoff_max: Duration::from_millis(80),
        jitter_percent: 0,
    }
}

/// Directory for the passive peer side used by the identity test.
struct PassiveDirectory {
    remote: String,
    credential: DialCredential,
}

impl PeerDirectory for PassiveDirectory {
    fn peers(&self) -> Vec<String> {
        vec![self.remote.clone()]
    }

    fn environment(&self, _peer: &str) -> PeerEnvironment {
        PeerEnvironment {
            mode: NodeMode::Passive,
            has_active_grant: true,
            addresses: Vec::new(),
            credential: Some(self.credential.clone()),
        }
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

fn open_store_with_peer(
    temp: &tempfile::TempDir,
    peer_keypair: &NodeKeypair,
) -> (Arc<Mutex<EnrollmentStore>>, String, std::path::PathBuf) {
    let db = temp.path().join("nexcab.sqlite");
    nexcab_daemon::storage::create_database(&db, &"a".repeat(64))
        .expect("create complete v1 database");
    {
        let connection = rusqlite::Connection::open(&db).expect("seed connection");
        connection
            .execute(
                "INSERT INTO peers (node_id, key, name, addresses) VALUES (?1, ?2, 'peer-b', '10.0.0.1:5022')",
                rusqlite::params![
                    peer_keypair.node_id(),
                    public_key_openssh(peer_keypair.public_key()).expect("public key")
                ],
            )
            .expect("insert peer");
        connection
            .execute(
                "INSERT INTO relations (peer, direction, state, epoch, grant_id, operation_id) \
                 VALUES (?1, 'outbound', 'active', 1, ?2, 'op-1')",
                rusqlite::params![peer_keypair.node_id(), "g".repeat(64)],
            )
            .expect("insert relation");
    }
    let store = Arc::new(Mutex::new(
        EnrollmentStore::open(&db).expect("reopen store"),
    ));
    let peer = peer_keypair.node_id();
    (store, peer, db)
}

#[test]
fn override_replaces_enrollment_addresses_without_changing_credentials() {
    let temp = tempfile::tempdir().expect("tempdir");
    let identity = Identity::load_or_create(&temp.path().join("identity")).expect("identity");
    let peer_keypair = NodeKeypair::generate().expect("peer keypair");
    let (store, peer, db) = open_store_with_peer(&temp, &peer_keypair);
    let seeded_addresses = "127.0.0.1:5000,10.0.0.1:5022";
    rusqlite::Connection::open(&db)
        .expect("seed connection")
        .execute(
            "UPDATE peers SET addresses = ?1 WHERE node_id = ?2",
            rusqlite::params![seeded_addresses, peer],
        )
        .expect("record enrollment addresses");
    let directory = StorePeerDirectory::new(
        Arc::clone(&store),
        identity.node_id().to_owned(),
        NodeMode::Active,
    );

    let before = directory.environment(&peer);
    assert!(before.has_active_grant);
    assert_eq!(
        before
            .addresses
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>(),
        vec!["127.0.0.1:5000".to_owned(), "10.0.0.1:5022".to_owned()]
    );
    match &before.credential {
        Some(DialCredential::PublicKey(key)) => assert_eq!(key, peer_keypair.public_key()),
        other => panic!("expected enrolled public key credential, got {other:?}"),
    }

    {
        let mut store = store.lock().expect("store");
        store
            .set_peer_address_override(
                &peer,
                &["[::1]:6000".to_owned(), "127.0.0.1:6001".to_owned()],
                1,
            )
            .expect("set override");
    }

    let after = directory.environment(&peer);
    assert!(after.has_active_grant);
    assert_eq!(
        after
            .addresses
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>(),
        vec!["[::1]:6000".to_owned(), "127.0.0.1:6001".to_owned()],
        "override replaces all enrollment addresses"
    );
    match &after.credential {
        Some(DialCredential::PublicKey(key)) => assert_eq!(key, peer_keypair.public_key()),
        other => panic!("override must not change the dial credential, got {other:?}"),
    }

    // Enrollment hints remain recorded unchanged for the default list/clear.
    let hints = store
        .lock()
        .expect("store")
        .peer_dial_hints(identity.node_id(), &peer)
        .expect("hints");
    assert_eq!(hints.addresses, ["127.0.0.1:5000", "10.0.0.1:5022"]);
    assert!(hints.public_key_openssh.is_some());
    let connection = rusqlite::Connection::open(&db).expect("raw connection");
    let stored: String = connection
        .query_row(
            "SELECT addresses FROM peers WHERE node_id = ?1",
            rusqlite::params![peer],
            |row| row.get(0),
        )
        .expect("peer row");
    assert_eq!(stored, seeded_addresses);
    assert_eq!(
        public_key_fingerprint(peer_keypair.public_key()),
        public_key_fingerprint(peer_keypair.public_key())
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn changed_address_pointing_to_other_identity_is_rejected_and_correct_address_connects() {
    let temp = tempfile::tempdir().expect("tempdir");
    let identity_a = Identity::load_or_create(&temp.path().join("identity-a")).expect("identity a");
    let key_a = identity_a.keypair().clone();
    let key_b = NodeKeypair::generate().expect("key b");
    let key_c = NodeKeypair::generate().expect("key c");
    let (store, peer_b, _db) = open_store_with_peer(&temp, &key_b);
    let node_a = identity_a.node_id().to_owned();
    let node_b = key_b.node_id();

    // Impostor listener: a valid SSH node with a different host key.
    let listener_c = TransportListener::bind(
        SocketAddr::from(([127, 0, 0, 1], 0)),
        ServerConfig::new(
            key_c.private_key().clone(),
            vec![key_a.public_key().clone()],
        ),
    )
    .await
    .expect("bind impostor");
    let addr_c = listener_c.local_addr().expect("impostor addr");
    let impostor = tokio::spawn(async move {
        loop {
            if listener_c.accept().await.is_err() {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        }
    });

    // Real peer listener: accepts the local node and runs the handshake.
    let listener_b = TransportListener::bind(
        SocketAddr::from(([127, 0, 0, 1], 0)),
        ServerConfig::new(
            key_b.private_key().clone(),
            vec![key_a.public_key().clone()],
        ),
    )
    .await
    .expect("bind peer b");
    let addr_b = listener_b.local_addr().expect("peer b addr");

    store
        .lock()
        .expect("store")
        .set_peer_address_override(&peer_b, &[addr_c.to_string()], 1)
        .expect("point at impostor");

    let directory_a = StorePeerDirectory::new(Arc::clone(&store), node_a.clone(), NodeMode::Active);
    let manager_a = PeerManager::new(
        node_a.clone(),
        key_a.clone(),
        dispatcher(&node_a),
        Arc::new(directory_a),
        fast_config(),
        None,
    );
    let manager_b = PeerManager::new(
        node_b.clone(),
        key_b.clone(),
        dispatcher(&node_b),
        Arc::new(PassiveDirectory {
            remote: node_a.clone(),
            credential: DialCredential::PublicKey(key_a.public_key().clone()),
        }),
        fast_config(),
        None,
    );
    manager_b.start();
    let accept_peer = tokio::spawn(async move {
        loop {
            match listener_b.accept().await {
                Ok(session) => manager_b.offer_accepted(session).await,
                Err(_) => tokio::time::sleep(Duration::from_millis(5)).await,
            }
        }
    });
    manager_a.start();

    // The dial reaches the new address, but the bound host key does not
    // match: the connection is refused and never becomes Ready.
    wait_until(
        Duration::from_secs(10),
        || {
            matches!(
                manager_a.status(&peer_b).map(|status| status.state),
                Some(PeerConnectionState::Offline(
                    OfflineReason::CredentialRejected
                ))
            )
        },
        "credential rejection at the impostor address",
    )
    .await;
    let status = manager_a.status(&peer_b).expect("status");
    assert_eq!(
        status.last_dial_address,
        Some(addr_c),
        "the override address is the dial target"
    );
    assert!(
        manager_a
            .transitions()
            .iter()
            .all(|transition| !matches!(transition.state, PeerConnectionState::Ready { .. })),
        "a mismatched identity must never produce a Ready session"
    );

    // Correcting the address to the real peer identity connects after a
    // refresh, proving identity verification still uses the enrollment key.
    store
        .lock()
        .expect("store")
        .set_peer_address_override(&peer_b, &[addr_b.to_string()], 2)
        .expect("point at real peer");
    manager_a.refresh_peer(&peer_b);
    wait_until(
        Duration::from_secs(10),
        || {
            matches!(
                manager_a.status(&peer_b).map(|status| status.state),
                Some(PeerConnectionState::Ready { .. })
            )
        },
        "ready session with the correct address",
    )
    .await;
    assert_eq!(
        manager_a.status(&peer_b).expect("status").last_dial_address,
        Some(addr_b)
    );

    manager_a.shutdown().await;
    accept_peer.abort();
    impostor.abort();
}

/// Allocates a loopback address whose port is currently unbound so dials fail
/// fast without a server.
fn unused_loopback_addr() -> SocketAddr {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind ephemeral port");
    let address = listener.local_addr().expect("local addr");
    drop(listener);
    address
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn override_read_failure_pauses_dial_and_recovery_keeps_override_priority() {
    let temp = tempfile::tempdir().expect("tempdir");
    let identity = Identity::load_or_create(&temp.path().join("identity")).expect("identity");
    let peer_keypair = NodeKeypair::generate().expect("peer keypair");
    let (store, peer, db) = open_store_with_peer(&temp, &peer_keypair);
    let override_addr = unused_loopback_addr();
    {
        let mut store = store.lock().expect("store");
        store
            .set_peer_address_override(&peer, &[override_addr.to_string()], 1)
            .expect("set override");
    }
    let directory = Arc::new(StorePeerDirectory::new(
        Arc::clone(&store),
        identity.node_id().to_owned(),
        NodeMode::Active,
    ));
    assert_eq!(
        directory
            .environment(&peer)
            .addresses
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>(),
        vec![override_addr.to_string()]
    );

    // A storage read failure while resolving the override must pause dialing
    // instead of silently falling back to enrollment addresses.
    let fault = rusqlite::Connection::open(&db).expect("fault connection");
    fault
        .busy_timeout(Duration::from_secs(5))
        .expect("busy timeout");
    fault
        .execute_batch("ALTER TABLE peer_dial_addresses RENAME TO peer_dial_addresses_bak")
        .expect("hide override table");
    assert!(
        directory.environment(&peer).addresses.is_empty(),
        "an unreadable override table must pause dialing instead of using default addresses"
    );

    let manager = PeerManager::new(
        identity.node_id().to_owned(),
        identity.keypair().clone(),
        dispatcher(identity.node_id()),
        Arc::clone(&directory) as Arc<dyn PeerDirectory>,
        fast_config(),
        None,
    );
    manager.start();
    tokio::time::sleep(Duration::from_millis(200)).await;
    let status = manager.status(&peer).expect("status");
    assert_eq!(
        status.dial_attempts, 0,
        "no dial may be attempted while the override state is unreadable"
    );
    assert!(
        manager
            .transitions()
            .iter()
            .all(|transition| !matches!(transition.state, PeerConnectionState::Ready { .. })),
        "no Ready session may be established from fallback addresses"
    );
    assert!(
        matches!(
            status.state,
            PeerConnectionState::Offline(OfflineReason::MissingAddress)
        ),
        "an unreadable override pauses dialing as a missing address, got {:?}",
        status.state
    );
    assert!(
        manager
            .transitions()
            .iter()
            .all(|transition| transition.address.is_none()),
        "an unreadable override must not fall back to recorded/default dial targets"
    );

    // Recovering the table restores exactly the committed override target.
    fault
        .execute_batch("ALTER TABLE peer_dial_addresses_bak RENAME TO peer_dial_addresses")
        .expect("restore override table");
    assert_eq!(
        directory
            .environment(&peer)
            .addresses
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>(),
        vec![override_addr.to_string()]
    );
    manager.refresh_peer(&peer);
    wait_until(
        Duration::from_secs(10),
        || {
            manager
                .status(&peer)
                .map(|status| {
                    status.last_dial_address == Some(override_addr) && status.dial_attempts >= 1
                })
                .unwrap_or(false)
        },
        "dial attempt to the restored override address",
    )
    .await;
    let status = manager.status(&peer).expect("status after recovery");
    assert_eq!(status.last_dial_address, Some(override_addr));
    assert!(
        manager.transitions().iter().all(|transition| transition
            .address
            .is_none_or(|address| address == override_addr)),
        "recovery must dial only the override address, never the recorded default"
    );
    manager.shutdown().await;

    // Only a confirmed absence of a committed override row falls back to the
    // recorded enrollment address.
    {
        let mut store = store.lock().expect("store");
        assert!(store.clear_peer_address_override(&peer).expect("clear"));
    }
    assert_eq!(
        directory
            .environment(&peer)
            .addresses
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>(),
        vec!["10.0.0.1:5022".to_owned()]
    );
}
