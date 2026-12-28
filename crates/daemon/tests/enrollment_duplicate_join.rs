//! Duplicate-join and join-guard regression tests: concurrent joins for one
//! invitation must authorize exactly once (both at the issuer and in the
//! applicant's local operation store), distinct invitations must still make
//! progress after a slow join, expired/revoked joins must not authorize, and
//! daemon-side join errors must never echo invitation secrets.

#![cfg(unix)]

use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Barrier, Mutex};
use std::thread;
use std::time::Duration;

use nexcab_client::{AdminClient, AdminError};
use nexcab_daemon::admin::AdminServer;
use nexcab_daemon::enrollment::EnrollmentStore;
use nexcab_daemon::identity::Identity;
use nexcab_daemon::node::{EnrollmentService, NodeError, NodeManager};
use nexcab_platform::AdminEndpoint;
use nexcab_protocol::admin::{AdminErrorCode, DaemonStatus, NodeOperationView};
use nexcab_transport::public_key_fingerprint;
use rusqlite::Connection;

fn make_identity(home: &Path) -> Identity {
    Identity::load_or_create(&home.join("identity")).expect("identity")
}

fn open_store(db: &Path) -> Arc<Mutex<EnrollmentStore>> {
    if let Some(parent) = db.parent() {
        std::fs::create_dir_all(parent).expect("db parent");
    }
    // The store requires an existing complete v1 database; create the fixture
    // before the first open of each path.
    if !db.exists() {
        nexcab_daemon::storage::create_database(db, &"a".repeat(64))
            .expect("create complete v1 database");
    }
    Arc::new(Mutex::new(EnrollmentStore::open(db).expect("store")))
}

struct Issuer {
    identity: Identity,
    manager: Arc<NodeManager>,
    service: Option<EnrollmentService>,
    listen: SocketAddr,
    db: PathBuf,
}

fn start_issuer(home: PathBuf, listen: SocketAddr) -> Issuer {
    std::fs::create_dir_all(&home).expect("issuer home");
    let identity = make_identity(&home);
    let db = home.join("data").join("nexcab.sqlite");
    let store = open_store(&db);
    let manager = Arc::new(NodeManager::new(store, &identity).expect("manager"));
    let service = EnrollmentService::spawn(listen, &manager, &identity, Duration::from_secs(5))
        .expect("spawn enrollment service");
    let listen = service.local_addr();
    Issuer {
        identity,
        manager,
        service: Some(service),
        listen,
        db,
    }
}

impl Drop for Issuer {
    fn drop(&mut self) {
        if let Some(service) = self.service.take() {
            let _ = service.stop_and_join();
        }
    }
}

fn applicant_manager(home: &Path) -> (Identity, Arc<NodeManager>, PathBuf) {
    std::fs::create_dir_all(home).expect("applicant home");
    let identity = make_identity(home);
    let db = home.join("data").join("nexcab.sqlite");
    let store = open_store(&db);
    let manager = Arc::new(NodeManager::new(store, &identity).expect("applicant manager"));
    (identity, manager, db)
}

fn count(db: &Path, sql: &str) -> i64 {
    let connection = Connection::open(db).expect("open db");
    connection
        .query_row(sql, [], |row| row.get(0))
        .expect("query")
}

fn assert_issuer_authorized_once(issuer: &Issuer) {
    assert_eq!(
        count(&issuer.db, "SELECT COUNT(*) FROM enrollment_operations"),
        1,
        "issuer must hold exactly one enrollment operation"
    );
    assert_eq!(
        count(
            &issuer.db,
            "SELECT COUNT(*) FROM relations WHERE state = 'active'"
        ),
        2,
        "issuer must hold exactly one active mutual relation pair"
    );
    assert_eq!(
        count(&issuer.db, "SELECT COUNT(*) FROM grant_tombstones"),
        0,
        "duplicate joins must not leave tombstoned grants"
    );
}

fn assert_applicant_authorized_once(db: &Path) {
    assert_eq!(
        count(db, "SELECT COUNT(*) FROM enrollment_operations"),
        1,
        "applicant must persist exactly one operation for the invitation"
    );
    assert_eq!(
        count(db, "SELECT COUNT(*) FROM relations WHERE state = 'active'"),
        2,
        "applicant must hold exactly one active mutual relation pair"
    );
}

#[test]
fn concurrent_duplicate_join_authorizes_once_on_the_same_node() {
    let temp = tempfile::tempdir().expect("tempdir");
    let issuer = start_issuer(temp.path().join("a"), "127.0.0.1:0".parse().expect("addr"));
    let pin = public_key_fingerprint(issuer.identity.keypair().public_key());
    let invite = issuer.manager.invite("mutual", 600).expect("invite");
    let (_b_identity, b_manager, b_db) = applicant_manager(&temp.path().join("b"));
    let address = issuer.listen.to_string();

    let barrier = Arc::new(Barrier::new(2));
    let results: Vec<Result<NodeOperationView, NodeError>> = thread::scope(|scope| {
        let handles: Vec<_> = (0..2)
            .map(|_| {
                let barrier = Arc::clone(&barrier);
                let manager = &b_manager;
                let address = address.as_str();
                let token = invite.token.as_str();
                let pin = pin.as_str();
                scope.spawn(move || {
                    barrier.wait();
                    manager.link(address, token, pin)
                })
            })
            .collect();
        handles
            .into_iter()
            .map(|handle| handle.join().expect("join thread"))
            .collect()
    });

    let committed: Vec<&NodeOperationView> = results
        .iter()
        .filter_map(|item| item.as_ref().ok())
        .collect();
    assert_eq!(
        committed.len(),
        1,
        "exactly one concurrent duplicate join must commit: {results:?}"
    );
    assert_eq!(committed[0].state, "committed");
    assert_eq!(committed[0].grants.len(), 2, "one mutual grant pair");
    for result in &results {
        if let Err(error) = result {
            assert!(
                matches!(error, NodeError::Conflict(_)),
                "the losing concurrent join must fail with a conflict, got {error:?}"
            );
        }
    }
    assert_issuer_authorized_once(&issuer);
    assert_applicant_authorized_once(&b_db);

    // A later retry of the same invitation is refused and changes nothing.
    let retry = b_manager.link(&address, &invite.token, &pin);
    assert!(
        matches!(retry, Err(NodeError::Conflict(_))),
        "replaying a consumed invitation must conflict, got {retry:?}"
    );
    assert_issuer_authorized_once(&issuer);
    assert_applicant_authorized_once(&b_db);
}

#[test]
fn two_applicants_racing_one_invitation_authorize_once() {
    let temp = tempfile::tempdir().expect("tempdir");
    let issuer = start_issuer(temp.path().join("a"), "127.0.0.1:0".parse().expect("addr"));
    let pin = public_key_fingerprint(issuer.identity.keypair().public_key());
    let invite = issuer.manager.invite("mutual", 600).expect("invite");
    let (_b_identity, b_manager, b_db) = applicant_manager(&temp.path().join("b"));
    let (_c_identity, c_manager, c_db) = applicant_manager(&temp.path().join("c"));
    let address = issuer.listen.to_string();

    let barrier = Arc::new(Barrier::new(2));
    let results: Vec<Result<NodeOperationView, NodeError>> = thread::scope(|scope| {
        let managers = [Arc::clone(&b_manager), Arc::clone(&c_manager)];
        let handles: Vec<_> = managers
            .into_iter()
            .map(|manager| {
                let barrier = Arc::clone(&barrier);
                let address = address.as_str();
                let token = invite.token.as_str();
                let pin = pin.as_str();
                scope.spawn(move || {
                    barrier.wait();
                    manager.link(address, token, pin)
                })
            })
            .collect();
        handles
            .into_iter()
            .map(|handle| handle.join().expect("join thread"))
            .collect()
    });

    let winners = results.iter().filter(|item| item.is_ok()).count();
    assert_eq!(
        winners, 1,
        "one invitation must authorize at most one applicant: {results:?}"
    );
    for result in &results {
        if let Err(error) = result {
            assert!(
                matches!(
                    error,
                    NodeError::Conflict(_) | NodeError::TokenInvalid(_) | NodeError::Expired
                ),
                "losing applicant must be refused without a grant, got {error:?}"
            );
        }
    }
    assert_eq!(
        count(&issuer.db, "SELECT COUNT(*) FROM enrollment_operations"),
        1,
        "issuer must bind the invitation to one applicant only"
    );
    assert_eq!(
        count(
            &issuer.db,
            "SELECT COUNT(*) FROM relations WHERE state = 'active'"
        ),
        2,
        "issuer must hold one active mutual relation pair"
    );
    let (winner_db, loser_db) = if results[0].is_ok() {
        (&b_db, &c_db)
    } else {
        (&c_db, &b_db)
    };
    assert_eq!(
        count(
            winner_db,
            "SELECT COUNT(*) FROM relations WHERE state = 'active'"
        ),
        2,
        "winner holds the active relation pair"
    );
    assert_eq!(
        count(
            loser_db,
            "SELECT COUNT(*) FROM relations WHERE state = 'active'"
        ),
        0,
        "loser must not activate any relation"
    );
}

fn sample_status() -> DaemonStatus {
    DaemonStatus {
        software_version: "0.1.0".to_owned(),
        node_id: "a".repeat(64),
        schema_version: 1,
    }
}

#[test]
fn concurrent_join_requests_over_admin_ipc_authorize_once() {
    let temp = tempfile::tempdir().expect("tempdir");
    let issuer = start_issuer(temp.path().join("a"), "127.0.0.1:0".parse().expect("addr"));
    let pin = public_key_fingerprint(issuer.identity.keypair().public_key());
    let invite = issuer.manager.invite("mutual", 600).expect("invite");
    let (_b_identity, b_manager, b_db) = applicant_manager(&temp.path().join("b"));

    let runtime = tempfile::tempdir().expect("runtime");
    let admin_dir = runtime.path().join("nexcab");
    std::fs::create_dir_all(&admin_dir).expect("runtime dir");
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&admin_dir, std::fs::Permissions::from_mode(0o700))
            .expect("private admin dir");
    }
    let endpoint = AdminEndpoint::from_path(admin_dir.join("admin.sock"));
    let server = AdminServer::bind(&endpoint, sample_status())
        .expect("bind admin server")
        .with_nodes(Arc::clone(&b_manager));

    let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let server_stop = Arc::clone(&stop);
    let server_thread = thread::spawn(move || {
        while !server_stop.load(std::sync::atomic::Ordering::SeqCst) {
            match server.accept_timeout(Duration::from_millis(20)) {
                Ok(Some(mut stream)) => {
                    let _ = server.serve_connection(&mut stream);
                }
                Ok(None) => {}
                Err(_) => break,
            }
        }
    });

    let address = issuer.listen.to_string();
    let barrier = Arc::new(Barrier::new(2));
    let results: Vec<Result<Result<NodeOperationView, AdminError>, String>> =
        thread::scope(|scope| {
            let handles: Vec<_> = (0..2)
                .map(|_| {
                    let barrier = Arc::clone(&barrier);
                    let endpoint = &endpoint;
                    let address = address.as_str();
                    let token = invite.token.as_str();
                    let pin = pin.as_str();
                    scope.spawn(move || {
                        let mut client =
                            AdminClient::connect(endpoint).map_err(|e| e.to_string())?;
                        barrier.wait();
                        Ok(client.link(address, token, pin))
                    })
                })
                .collect();
            handles
                .into_iter()
                .map(|handle| handle.join().expect("join thread"))
                .collect()
        });

    stop.store(true, std::sync::atomic::Ordering::SeqCst);
    server_thread.join().expect("server thread");

    let mut committed = 0;
    let mut conflicts = 0;
    for result in results {
        let response = result.expect("client must connect");
        match response {
            Ok(operation) => {
                assert_eq!(operation.state, "committed");
                committed += 1;
            }
            Err(AdminError::ServerError { code, .. }) => {
                assert_eq!(code, AdminErrorCode::NodeConflict);
                conflicts += 1;
            }
            other => panic!("unexpected concurrent join outcome: {other:?}"),
        }
    }
    assert_eq!(committed, 1, "one duplicate join commits");
    assert_eq!(conflicts, 1, "the other duplicate join conflicts");
    assert_issuer_authorized_once(&issuer);
    assert_applicant_authorized_once(&b_db);
}

/// Minimal TCP proxy that delays each accepted connection before forwarding
/// it to the issuer, so two join attempts can overlap on one node.
struct DelayProxy {
    addr: SocketAddr,
    stop: Arc<std::sync::atomic::AtomicBool>,
    join: Option<thread::JoinHandle<()>>,
}

impl DelayProxy {
    fn spawn(target: SocketAddr, delay: Duration) -> Self {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind proxy");
        let addr = listener.local_addr().expect("proxy addr");
        listener.set_nonblocking(true).expect("nonblocking proxy");
        let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let stop_accept = Arc::clone(&stop);
        let join = thread::spawn(move || {
            while !stop_accept.load(std::sync::atomic::Ordering::SeqCst) {
                match listener.accept() {
                    Ok((client, _)) => {
                        thread::spawn(move || forward_delayed(client, target, delay));
                    }
                    Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(2));
                    }
                    Err(_) => break,
                }
            }
        });
        Self {
            addr,
            stop,
            join: Some(join),
        }
    }
}

impl Drop for DelayProxy {
    fn drop(&mut self) {
        self.stop.store(true, std::sync::atomic::Ordering::SeqCst);
        if let Some(join) = self.join.take() {
            let _ = join.join();
        }
    }
}

fn forward_delayed(client: std::net::TcpStream, target: SocketAddr, delay: Duration) {
    thread::sleep(delay);
    let Ok(upstream) = std::net::TcpStream::connect(target) else {
        return;
    };
    let _ = client.set_nodelay(true);
    let _ = upstream.set_nodelay(true);
    let (Ok(mut client_read), Ok(mut upstream_write)) = (client.try_clone(), upstream.try_clone())
    else {
        return;
    };
    let mut upstream_read = upstream;
    let mut client_write = client;
    let pump = thread::spawn(move || {
        let mut buf = [0u8; 16 * 1024];
        while let Ok(n) = std::io::Read::read(&mut client_read, &mut buf) {
            if n == 0 || std::io::Write::write_all(&mut upstream_write, &buf[..n]).is_err() {
                break;
            }
        }
        let _ = upstream_write.shutdown(std::net::Shutdown::Both);
    });
    let mut buf = [0u8; 16 * 1024];
    while let Ok(n) = std::io::Read::read(&mut upstream_read, &mut buf) {
        if n == 0 || std::io::Write::write_all(&mut client_write, &buf[..n]).is_err() {
            break;
        }
    }
    let _ = client_write.shutdown(std::net::Shutdown::Both);
    let _ = pump.join();
}

#[test]
fn distinct_invitations_recover_after_a_slow_concurrent_join() {
    let temp = tempfile::tempdir().expect("tempdir");
    let issuer = start_issuer(temp.path().join("a"), "127.0.0.1:0".parse().expect("addr"));
    let pin = public_key_fingerprint(issuer.identity.keypair().public_key());
    let first = issuer.manager.invite("mutual", 600).expect("invite one");
    let second = issuer.manager.invite("mutual", 600).expect("invite two");
    let (_b_identity, b_manager, b_db) = applicant_manager(&temp.path().join("b"));
    let proxy = DelayProxy::spawn(issuer.listen, Duration::from_millis(350));
    let address = proxy.addr.to_string();

    let barrier = Arc::new(Barrier::new(2));
    let results: Vec<Result<NodeOperationView, NodeError>> = thread::scope(|scope| {
        let tokens = [first.token.clone(), second.token.clone()];
        let handles: Vec<_> = tokens
            .into_iter()
            .map(|token| {
                let barrier = Arc::clone(&barrier);
                let manager = &b_manager;
                let address = address.as_str();
                let pin = pin.as_str();
                scope.spawn(move || {
                    barrier.wait();
                    manager.link(address, &token, pin)
                })
            })
            .collect();
        handles
            .into_iter()
            .map(|handle| handle.join().expect("join thread"))
            .collect()
    });

    for (index, result) in results.iter().enumerate() {
        let operation = result.as_ref().unwrap_or_else(|error| {
            panic!("invitation {index} must recover after the slow join: {error:?}")
        });
        assert_eq!(operation.state, "committed");
        assert_eq!(operation.grants.len(), 2);
    }
    assert_eq!(
        count(&issuer.db, "SELECT COUNT(*) FROM enrollment_operations"),
        2,
        "each invitation authorizes once"
    );
    // Both invitations are for the same peer pair, so the newer active
    // operation supersedes the older edges while one active pair remains.
    assert_eq!(
        count(
            &issuer.db,
            "SELECT COUNT(*) FROM relations WHERE state = 'active'"
        ),
        2,
        "one active relation pair remains for the peer"
    );
    assert_eq!(
        count(&b_db, "SELECT COUNT(*) FROM enrollment_operations"),
        2
    );
    assert_eq!(
        count(
            &b_db,
            "SELECT COUNT(*) FROM relations WHERE state = 'active'"
        ),
        2
    );
}

#[test]
fn expired_invitation_refuses_join_without_authorizing() {
    let temp = tempfile::tempdir().expect("tempdir");
    let issuer = start_issuer(temp.path().join("a"), "127.0.0.1:0".parse().expect("addr"));
    let pin = public_key_fingerprint(issuer.identity.keypair().public_key());
    let invite = issuer.manager.invite("mutual", 1).expect("invite");
    let (_b_identity, b_manager, b_db) = applicant_manager(&temp.path().join("b"));
    let address = issuer.listen.to_string();
    thread::sleep(Duration::from_millis(1100));

    let result = b_manager.link(&address, &invite.token, &pin);
    assert!(
        matches!(result, Err(NodeError::Expired)),
        "expired invitation must be refused as expired, got {result:?}"
    );
    assert_eq!(
        count(
            &issuer.db,
            "SELECT COUNT(*) FROM relations WHERE state = 'active'"
        ),
        0,
        "expired invitation must not authorize on the issuer"
    );
    assert_eq!(
        count(
            &b_db,
            "SELECT COUNT(*) FROM relations WHERE state = 'active'"
        ),
        0,
        "expired invitation must not authorize on the applicant"
    );
}

#[test]
fn revoked_relation_is_not_reactivated_by_replaying_the_invitation() {
    let temp = tempfile::tempdir().expect("tempdir");
    let issuer = start_issuer(temp.path().join("a"), "127.0.0.1:0".parse().expect("addr"));
    let pin = public_key_fingerprint(issuer.identity.keypair().public_key());
    let invite = issuer.manager.invite("mutual", 600).expect("invite");
    let (_b_identity, b_manager, b_db) = applicant_manager(&temp.path().join("b"));
    let address = issuer.listen.to_string();

    let joined = b_manager
        .link(&address, &invite.token, &pin)
        .expect("initial join commits");
    assert_eq!(joined.state, "committed");
    let revoked = b_manager
        .unlink(issuer.manager.node_id(), None)
        .expect("remove both directions");
    assert_eq!(revoked.len(), 2);
    assert_eq!(
        count(
            &b_db,
            "SELECT COUNT(*) FROM relations WHERE state = 'active'"
        ),
        0,
        "removed node must have no active relation left"
    );

    let replay = b_manager.link(&address, &invite.token, &pin);
    assert!(
        matches!(
            replay,
            Err(NodeError::Conflict(_)) | Err(NodeError::TokenInvalid(_)) | Err(NodeError::Expired)
        ),
        "replaying a consumed invitation after removal must be refused, got {replay:?}"
    );
    assert_eq!(
        count(
            &b_db,
            "SELECT COUNT(*) FROM relations WHERE state = 'active'"
        ),
        0,
        "replaying the invitation must not reactivate revoked relations"
    );
    assert_eq!(
        count(&issuer.db, "SELECT COUNT(*) FROM enrollment_operations"),
        1,
        "no second authorization is created for the revoked peer"
    );
}

#[test]
fn daemon_link_errors_never_echo_invitation_token_or_pin() {
    let temp = tempfile::tempdir().expect("tempdir");
    let issuer = start_issuer(temp.path().join("a"), "127.0.0.1:0".parse().expect("addr"));
    let pin = public_key_fingerprint(issuer.identity.keypair().public_key());
    let invite = issuer.manager.invite("mutual", 600).expect("invite");
    let (_b_identity, b_manager, _b_db) = applicant_manager(&temp.path().join("b"));

    const TOKEN_MARKER: &str = "SECRETTOKENMARKER123";
    let malformed_tokens = [
        format!("v1:issuer:nonce:{TOKEN_MARKER}:1:aa"),
        format!("v1:issuer:nonce:mutual:{TOKEN_MARKER}:aa"),
        format!("v1:issuer:nonce:mutual:1:{TOKEN_MARKER}"),
        TOKEN_MARKER.to_owned(),
    ];
    for token in malformed_tokens {
        let result = b_manager.link("127.0.0.1:1", &token, &pin);
        let error = result.expect_err("malformed token must be rejected");
        let text = error.to_string();
        assert!(
            !text.contains(TOKEN_MARKER),
            "daemon error leaked the invitation token: {text}"
        );
        assert!(
            !text.contains(&pin),
            "daemon error leaked the host key pin: {text}"
        );
    }

    // A well-formed invitation that cannot reach the issuer fails with a
    // transport error that must not repeat the token or pin either.
    let unreachable = b_manager.link("127.0.0.1:1", &invite.token, &pin);
    let error = unreachable.expect_err("unreachable issuer must fail");
    let text = error.to_string();
    assert!(
        !text.contains(&invite.token),
        "daemon error leaked token: {text}"
    );
    assert!(!text.contains(&pin), "daemon error leaked pin: {text}");
}
