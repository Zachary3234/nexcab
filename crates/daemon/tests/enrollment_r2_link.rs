//! R2 real-link-path regressions for lost prepared/committed responses and
//! invitation-to-operation association.

#![cfg(unix)]

use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

use nexcab_daemon::enrollment::EnrollmentStore;
use nexcab_daemon::identity::Identity;
use nexcab_daemon::node::{EnrollmentService, NodeError, NodeManager};
use nexcab_transport::public_key_fingerprint;
use rusqlite::Connection;

struct ProxyShared {
    armed: AtomicBool,
    drop_now: AtomicBool,
    immediate: AtomicBool,
    stop: AtomicBool,
}

struct FaultProxy {
    addr: SocketAddr,
    shared: Arc<ProxyShared>,
    join: Option<thread::JoinHandle<()>>,
}

impl FaultProxy {
    fn spawn(target: SocketAddr) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind proxy");
        let addr = listener.local_addr().expect("proxy addr");
        listener.set_nonblocking(true).expect("nonblocking proxy");
        let shared = Arc::new(ProxyShared {
            armed: AtomicBool::new(false),
            drop_now: AtomicBool::new(false),
            immediate: AtomicBool::new(false),
            stop: AtomicBool::new(false),
        });
        let shared_accept = Arc::clone(&shared);
        let join = thread::spawn(move || {
            while !shared_accept.stop.load(Ordering::SeqCst) {
                match listener.accept() {
                    Ok((client, _)) => {
                        let shared = Arc::clone(&shared_accept);
                        thread::spawn(move || handle_connection(client, target, shared));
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
            shared,
            join: Some(join),
        }
    }

    fn arm(&self) {
        self.shared.drop_now.store(false, Ordering::SeqCst);
        self.shared.armed.store(true, Ordering::SeqCst);
    }

    fn disarm(&self) {
        self.shared.armed.store(false, Ordering::SeqCst);
        self.shared.drop_now.store(false, Ordering::SeqCst);
    }

    fn set_immediate(&self, value: bool) {
        self.shared.immediate.store(value, Ordering::SeqCst);
    }
}

impl Drop for FaultProxy {
    fn drop(&mut self) {
        self.shared.stop.store(true, Ordering::SeqCst);
        if let Some(join) = self.join.take() {
            let _ = join.join();
        }
    }
}

fn handle_connection(client: TcpStream, target: SocketAddr, shared: Arc<ProxyShared>) {
    let _ = client.set_nodelay(true);
    if shared.immediate.load(Ordering::SeqCst) {
        let _ = client.shutdown(std::net::Shutdown::Both);
        return;
    }
    let Ok(upstream) = TcpStream::connect(target) else {
        return;
    };
    let _ = upstream.set_nodelay(true);
    let (Ok(mut client_read), Ok(mut upstream_write)) = (client.try_clone(), upstream.try_clone())
    else {
        return;
    };
    let mut client_write = client;
    let mut upstream_read = upstream;
    let b_to_a = thread::spawn(move || {
        let mut buf = [0u8; 16 * 1024];
        while let Ok(n) = std::io::Read::read(&mut client_read, &mut buf) {
            if n == 0 || std::io::Write::write_all(&mut upstream_write, &buf[..n]).is_err() {
                break;
            }
        }
    });
    let mut buf = [0u8; 16 * 1024];
    while let Ok(n) = std::io::Read::read(&mut upstream_read, &mut buf) {
        if n == 0 {
            break;
        }
        if shared.armed.load(Ordering::SeqCst) {
            thread::sleep(Duration::from_millis(100));
            if shared.drop_now.load(Ordering::SeqCst) {
                let _ = std::io::Write::flush(&mut client_write);
                let _ = shutdown_pair(&upstream_read, &client_write);
                break;
            }
        }
        if std::io::Write::write_all(&mut client_write, &buf[..n]).is_err() {
            break;
        }
    }
    let _ = std::io::Write::flush(&mut client_write);
    let _ = shutdown_pair(&upstream_read, &client_write);
    let _ = b_to_a.join();
}

#[cfg(unix)]
fn shutdown_pair(upstream: &TcpStream, client: &TcpStream) -> std::io::Result<()> {
    upstream.shutdown(std::net::Shutdown::Both)?;
    client.shutdown(std::net::Shutdown::Both)
}

fn watch_db(db_path: PathBuf, sql: &'static str, proxy: &FaultProxy) -> thread::JoinHandle<()> {
    let shared = Arc::clone(&proxy.shared);
    thread::spawn(move || {
        let connection = Connection::open(db_path).expect("open monitor db");
        let deadline = std::time::Instant::now() + Duration::from_secs(8);
        loop {
            let count: i64 = connection
                .query_row(sql, [], |row| row.get(0))
                .expect("monitor query");
            if count > 0 {
                shared.drop_now.store(true, Ordering::SeqCst);
                break;
            }
            if std::time::Instant::now() >= deadline {
                break;
            }
            thread::sleep(Duration::from_millis(2));
        }
    })
}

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
    _identity: Identity,
    manager: NodeManager,
    service: EnrollmentService,
    listen: SocketAddr,
    db: PathBuf,
    home: PathBuf,
}

fn start_issuer(home: PathBuf, listen: SocketAddr) -> Issuer {
    let identity = make_identity(&home);
    let db = home.join("data").join("nexcab.sqlite");
    let store = open_store(&db);
    let manager = NodeManager::new(store, &identity).expect("manager");
    let service = EnrollmentService::spawn(listen, &manager, &identity, Duration::from_secs(5))
        .expect("spawn enrollment service");
    let listen = service.local_addr();
    Issuer {
        _identity: identity,
        manager,
        service,
        listen,
        db,
        home,
    }
}

fn restart_issuer(issuer: Issuer) -> Issuer {
    let home = issuer.home;
    let listen = issuer.listen;
    issuer.service.stop_and_join().expect("stop issuer");
    drop(issuer.manager);
    start_issuer(home, listen)
}

fn applicant_manager(home: &Path) -> (Identity, NodeManager, PathBuf) {
    let identity = make_identity(home);
    let db = home.join("data").join("nexcab.sqlite");
    let store = open_store(&db);
    let manager = NodeManager::new(store, &identity).expect("applicant manager");
    (identity, manager, db)
}

#[test]
fn r2_issue1_lost_prepared_response_resumes_same_operation_after_restart() {
    let temp = tempfile::tempdir().expect("tempdir");
    let a_home = temp.path().join("a");
    let b_home = temp.path().join("b");
    let issuer = start_issuer(a_home, "127.0.0.1:0".parse().expect("addr"));
    let proxy = FaultProxy::spawn(issuer.listen);
    let pin = public_key_fingerprint(issuer._identity.keypair().public_key());
    let invite = issuer.manager.invite("mutual", 600).expect("invite");
    let (_b_identity, b_manager, b_db) = applicant_manager(&b_home);
    let address = proxy.addr.to_string();

    proxy.arm();
    let monitor = watch_db(
        issuer.db.clone(),
        "SELECT COUNT(*) FROM enrollment_operations WHERE state = 'pending' AND grants != ''",
        &proxy,
    );
    let first = b_manager.link(&address, &invite.token, &pin);
    monitor.join().expect("monitor join");
    proxy.disarm();
    assert!(
        first.is_err(),
        "prepared response must be lost through fault proxy: {first:?}"
    );

    let pending = {
        let mut store = EnrollmentStore::open(&b_db).expect("reopen b");
        store.pending_applicant_operations().expect("pending list")
    };
    assert_eq!(
        pending.len(),
        1,
        "Issue1: prepared-response loss must leave a durable resumable operation before send"
    );
    let original_operation_id = pending[0].operation_id.clone();

    // Restart both sides: reopen applicant store/manager and restart issuer
    // service on the same listen address.
    drop(b_manager);
    let (b_identity, b_manager, _) = applicant_manager(&b_home);
    let issuer = restart_issuer(issuer);
    let pin = public_key_fingerprint(issuer._identity.keypair().public_key());

    let resumed = b_manager
        .link(&address, &invite.token, &pin)
        .expect("same-invite retry within validity must resume");
    assert_eq!(
        resumed.operation_id, original_operation_id,
        "Issue1: retry must reuse the persisted operation id"
    );
    assert_eq!(resumed.state, "committed");
    assert_eq!(resumed.mode, "mutual");
    assert_eq!(resumed.grants.len(), 2);
    let a_conn = Connection::open(&issuer.db).expect("a db");
    let ops: i64 = a_conn
        .query_row(
            "SELECT COUNT(*) FROM enrollment_operations WHERE state != 'pending'",
            [],
            |row| row.get(0),
        )
        .expect("ops count");
    assert_eq!(ops, 1, "no duplicate authorization operation");
    let relations: i64 = a_conn
        .query_row(
            "SELECT COUNT(*) FROM relations WHERE state = 'active'",
            [],
            |row| row.get(0),
        )
        .expect("relations");
    assert_eq!(relations, 2);
    let _ = b_identity;
    issuer.service.stop_and_join().expect("stop issuer");
}

#[test]
fn r2_issue2_new_invite_does_not_return_old_committed_operation() {
    let temp = tempfile::tempdir().expect("tempdir");
    let a_home = temp.path().join("a");
    let b_home = temp.path().join("b");
    let issuer = start_issuer(a_home, "127.0.0.1:0".parse().expect("addr"));
    let proxy = FaultProxy::spawn(issuer.listen);
    let pin = public_key_fingerprint(issuer._identity.keypair().public_key());
    let invite = issuer.manager.invite("mutual", 600).expect("invite");
    let (b_identity, b_manager, b_db) = applicant_manager(&b_home);
    let address = proxy.addr.to_string();

    // Drop the committed response so issuer has committed while applicant
    // keeps only its prepared pending operation.
    proxy.arm();
    let monitor = watch_db(
        issuer.db.clone(),
        "SELECT COUNT(*) FROM enrollment_operations WHERE state = 'committed'",
        &proxy,
    );
    let first = b_manager.link(&address, &invite.token, &pin);
    monitor.join().expect("monitor join");
    proxy.disarm();
    assert!(first.is_err(), "committed response must be lost: {first:?}");
    let old_pending = {
        let mut store = EnrollmentStore::open(&b_db).expect("b store");
        store.pending_applicant_operations().expect("pending")
    };
    assert_eq!(old_pending.len(), 1);
    let old_operation_id = old_pending[0].operation_id.clone();
    let old_mode = old_pending[0].mode;
    let old_grants = old_pending[0].grants.clone();

    // Restart both sides, then use a brand-new outbound invitation from the
    // same issuer/address/pin.
    drop(b_manager);
    let (_b_identity, b_manager, _) = applicant_manager(&b_home);
    let issuer = restart_issuer(issuer);
    let pin = public_key_fingerprint(issuer._identity.keypair().public_key());
    let new_invite = issuer.manager.invite("outbound", 600).expect("new invite");

    let linked = b_manager
        .link(&address, &new_invite.token, &pin)
        .expect("new invitation link");
    assert_ne!(
        linked.operation_id, old_operation_id,
        "Issue2: new invitation must not return the old operation result"
    );
    assert_eq!(
        linked.mode, "outbound",
        "new outbound invitation must report outbound mode, not old {old_mode:?}"
    );
    assert_eq!(linked.grants.len(), 1);
    assert_eq!(linked.grants[0].caller, b_identity.node_id());
    assert_eq!(linked.grants[0].owner, issuer._identity.node_id());
    assert_eq!(linked.state, "committed");

    let a_conn = Connection::open(&issuer.db).expect("a db");
    let consumed: i64 = a_conn
        .query_row(
            "SELECT COUNT(*) FROM invites WHERE state = 'consumed'",
            [],
            |row| row.get(0),
        )
        .expect("consumed invites");
    assert_eq!(consumed, 2, "new invitation must be consumed");

    // Same invitation recovery after the new invite: old operation returns its
    // own truthful result (one superseded + one reverse committed), never the
    // new edge, and its old result cannot overwrite the new/reverse edges.
    let old_recovered = b_manager
        .link(&address, &invite.token, &pin)
        .expect("same-invite recovery");
    assert_eq!(old_recovered.operation_id, old_operation_id);
    assert_eq!(old_recovered.mode, "mutual");
    assert_eq!(old_recovered.grants.len(), 2);
    let mut superseded = 0;
    let mut committed = 0;
    let mut old_superseded_id: Option<String> = None;
    let mut old_committed_id: Option<String> = None;
    for grant in &old_recovered.grants {
        assert!(old_grants.iter().any(|old| old.grant_id == grant.grant_id
            && old.caller == grant.caller
            && old.owner == grant.owner));
        match grant.state.as_str() {
            "superseded" => {
                superseded += 1;
                old_superseded_id = Some(grant.grant_id.clone());
            }
            "committed" => {
                committed += 1;
                old_committed_id = Some(grant.grant_id.clone());
            }
            other => panic!("unexpected old grant state {other}"),
        }
    }
    assert_eq!((superseded, committed), (1, 1));
    {
        let mut store_b = EnrollmentStore::open(&b_db).expect("b store");
        let relations = store_b
            .relations_for(issuer._identity.node_id())
            .expect("relations");
        let outbound = relations
            .iter()
            .find(|r| r.direction.as_str() == "outbound")
            .expect("outbound relation");
        let inbound = relations
            .iter()
            .find(|r| r.direction.as_str() == "inbound")
            .expect("inbound relation");
        assert_eq!(outbound.state, "active");
        assert_eq!(outbound.grant_id, linked.grants[0].grant_id);
        assert_eq!(inbound.state, "active");
        assert!(old_grants.iter().any(|g| g.grant_id == inbound.grant_id));
        assert!(old_grants.iter().all(|g| g.grant_id != outbound.grant_id));
        let old_view = store_b.operation_view(&old_operation_id).expect("old view");
        assert_eq!(
            old_view.state,
            nexcab_daemon::enrollment::GrantState::Committed
        );
    }
    // Replaying the old token after its operation is terminal is a conflict.
    let replay = b_manager.link(&address, &invite.token, &pin);
    assert!(
        matches!(replay, Err(NodeError::Conflict(_))),
        "terminal invitation replay must conflict: {replay:?}"
    );

    // Restart both sides: new edge/reverse edge remain, old grant never active,
    // both invitations consumed, operation ids unchanged.
    drop(b_manager);
    let (_b_identity, b_manager, _) = applicant_manager(&b_home);
    let issuer = restart_issuer(issuer);
    let _pin = public_key_fingerprint(issuer._identity.keypair().public_key());
    let superseded_id = old_superseded_id.expect("old superseded grant");
    let committed_id = old_committed_id.expect("old committed grant");
    {
        let mut store_b = EnrollmentStore::open(&b_db).expect("b store");
        let relations = store_b
            .relations_for(issuer._identity.node_id())
            .expect("relations");
        assert_eq!(relations.len(), 2);
        assert!(relations.iter().all(|r| r.state == "active"));
        let outbound = relations
            .iter()
            .find(|r| r.direction.as_str() == "outbound")
            .unwrap();
        assert_eq!(outbound.grant_id, linked.grants[0].grant_id);
        assert!(relations.iter().all(|r| r.grant_id != superseded_id));
        assert!(
            relations
                .iter()
                .any(|r| r.direction.as_str() == "inbound" && r.grant_id == committed_id)
        );
        let new_view = store_b
            .operation_view(&linked.operation_id)
            .expect("new view");
        assert_eq!(
            new_view.state,
            nexcab_daemon::enrollment::GrantState::Committed
        );
        let old_view = store_b.operation_view(&old_operation_id).expect("old view");
        assert_eq!(
            old_view.state,
            nexcab_daemon::enrollment::GrantState::Committed
        );
    }
    let a_conn = Connection::open(&issuer.db).expect("a db");
    let a_ops: i64 = a_conn
        .query_row("SELECT COUNT(*) FROM enrollment_operations", [], |row| {
            row.get(0)
        })
        .expect("ops");
    assert_eq!(a_ops, 2);
    let consumed: i64 = a_conn
        .query_row(
            "SELECT COUNT(*) FROM invites WHERE state = 'consumed'",
            [],
            |row| row.get(0),
        )
        .expect("consumed");
    assert_eq!(consumed, 2);
    let _ = b_manager;
    issuer.service.stop_and_join().expect("stop issuer");
}

#[test]
fn r2_issue2_same_mode_and_cross_mode_opposite_invites() {
    for (old_mode, new_mode) in [("outbound", "outbound"), ("outbound", "mutual")] {
        let temp = tempfile::tempdir().expect("tempdir");
        let a_home = temp.path().join("a");
        let b_home = temp.path().join("b");
        let issuer = start_issuer(a_home, "127.0.0.1:0".parse().expect("addr"));
        let proxy = FaultProxy::spawn(issuer.listen);
        let pin = public_key_fingerprint(issuer._identity.keypair().public_key());
        let old_invite = issuer.manager.invite(old_mode, 600).expect("old invite");
        let (b_identity, b_manager, b_db) = applicant_manager(&b_home);
        let address = proxy.addr.to_string();
        proxy.arm();
        let monitor = watch_db(
            issuer.db.clone(),
            "SELECT COUNT(*) FROM enrollment_operations WHERE state = 'committed'",
            &proxy,
        );
        let first = b_manager.link(&address, &old_invite.token, &pin);
        monitor.join().expect("monitor join");
        proxy.disarm();
        assert!(first.is_err(), "committed response must be lost");
        let old_pending = {
            let mut store = EnrollmentStore::open(&b_db).expect("b store");
            store.pending_applicant_operations().expect("pending")
        };
        assert_eq!(old_pending.len(), 1);
        let old_op_id = old_pending[0].operation_id.clone();
        let old_grants = old_pending[0].grants.clone();
        assert_eq!(old_pending[0].mode.as_str(), old_mode);

        drop(b_manager);
        let (_b_identity, b_manager, _) = applicant_manager(&b_home);
        let issuer = restart_issuer(issuer);
        let pin = public_key_fingerprint(issuer._identity.keypair().public_key());
        let new_invite = issuer.manager.invite(new_mode, 600).expect("new invite");
        let linked = b_manager
            .link(&address, &new_invite.token, &pin)
            .expect("new invite link");
        assert_ne!(linked.operation_id, old_op_id);
        assert_eq!(linked.mode, new_mode);
        let expected = if new_mode == "outbound" { 1 } else { 2 };
        assert_eq!(linked.grants.len(), expected);
        assert!(linked.grants.iter().all(|g| g.state == "committed"));
        for grant in &linked.grants {
            assert!(old_grants.iter().all(|old| old.grant_id != grant.grant_id));
        }
        // Direction check on issuer A and applicant B.
        let require_outbound_from_b = linked
            .grants
            .iter()
            .any(|g| g.caller == b_identity.node_id() && g.owner == issuer._identity.node_id());
        assert!(require_outbound_from_b);
        if new_mode == "mutual" {
            assert!(linked.grants.iter().any(|g| {
                g.caller == issuer._identity.node_id() && g.owner == b_identity.node_id()
            }));
        }
        // Old token recovery must report terminal superseded conflict and must
        // not touch the new edge.
        let old_retry = b_manager.link(&address, &old_invite.token, &pin);
        assert!(
            matches!(old_retry, Err(NodeError::Conflict(_))),
            "old operation must be superseded not revived ({old_mode}->{new_mode}): {old_retry:?}"
        );
        {
            let mut store_b = EnrollmentStore::open(&b_db).expect("b store");
            let old_view = store_b.operation_view(&old_op_id).expect("old view");
            assert_eq!(
                old_view.state,
                nexcab_daemon::enrollment::GrantState::Superseded
            );
            assert!(
                old_view
                    .grants
                    .iter()
                    .all(|g| g.state == nexcab_daemon::enrollment::GrantState::Superseded)
            );
            let relations = store_b
                .relations_for(issuer._identity.node_id())
                .expect("relations");
            assert_eq!(relations.len(), expected);
            assert!(relations.iter().all(|r| r.state == "active"));
            assert!(
                old_grants
                    .iter()
                    .all(|old| relations.iter().all(|r| r.grant_id != old.grant_id))
            );
            let new_ids: Vec<&str> = linked.grants.iter().map(|g| g.grant_id.as_str()).collect();
            for relation in &relations {
                assert!(new_ids.contains(&relation.grant_id.as_str()));
            }
        }
        // Restart both and verify persisted direction/consumption/conflict outcome.
        drop(b_manager);
        let (_b_identity, b_manager, _) = applicant_manager(&b_home);
        let issuer = restart_issuer(issuer);
        let pin = public_key_fingerprint(issuer._identity.keypair().public_key());
        let a_conn = Connection::open(&issuer.db).expect("a db");
        let ops: i64 = a_conn
            .query_row("SELECT COUNT(*) FROM enrollment_operations", [], |row| {
                row.get(0)
            })
            .expect("ops");
        assert_eq!(ops, 2);
        let consumed: i64 = a_conn
            .query_row(
                "SELECT COUNT(*) FROM invites WHERE state = 'consumed'",
                [],
                |row| row.get(0),
            )
            .expect("consumed");
        assert_eq!(consumed, 2);
        let active: i64 = a_conn
            .query_row(
                "SELECT COUNT(*) FROM relations WHERE state = 'active'",
                [],
                |row| row.get(0),
            )
            .expect("active");
        assert_eq!(active, expected as i64);
        let _ = (b_manager, pin);
        issuer.service.stop_and_join().expect("stop issuer");
    }
}

#[test]
fn r2_issue1_bound_and_unbound_operations_expire_without_activation() {
    // Bound pending operation (issuer prepared, response lost) then token
    // expires: recovery returns expired and neither side activates an edge.
    {
        let temp = tempfile::tempdir().expect("tempdir");
        let a_home = temp.path().join("a");
        let b_home = temp.path().join("b");
        let issuer = start_issuer(a_home, "127.0.0.1:0".parse().expect("addr"));
        let proxy = FaultProxy::spawn(issuer.listen);
        let pin = public_key_fingerprint(issuer._identity.keypair().public_key());
        let invite = issuer.manager.invite("mutual", 2).expect("invite");
        let (_b_identity, b_manager, b_db) = applicant_manager(&b_home);
        let address = proxy.addr.to_string();
        proxy.arm();
        let monitor = watch_db(
            issuer.db.clone(),
            "SELECT COUNT(*) FROM enrollment_operations WHERE state = 'pending' AND grants != ''",
            &proxy,
        );
        let first = b_manager.link(&address, &invite.token, &pin);
        monitor.join().expect("monitor join");
        proxy.disarm();
        assert!(first.is_err());
        let pending = {
            let mut store = EnrollmentStore::open(&b_db).expect("b store");
            store.pending_applicant_operations().expect("pending")
        };
        assert_eq!(pending.len(), 1);
        let op_id = pending[0].operation_id.clone();
        drop(b_manager);
        thread::sleep(Duration::from_millis(2400));
        let (_b_identity, b_manager, _) = applicant_manager(&b_home);
        let issuer = restart_issuer(issuer);
        let pin = public_key_fingerprint(issuer._identity.keypair().public_key());
        let retry = b_manager.link(&address, &invite.token, &pin);
        assert!(
            matches!(retry, Err(NodeError::Expired)),
            "bound operation expired query must return expired: {retry:?}"
        );
        {
            let mut store = EnrollmentStore::open(&b_db).expect("b store");
            let view = store.operation_view(&op_id).expect("local op");
            assert_eq!(view.state, nexcab_daemon::enrollment::GrantState::Expired);
            let relations = store
                .relations_for(issuer._identity.node_id())
                .expect("relations");
            assert!(relations.iter().all(|r| r.state != "active"));
        }
        let a_conn = Connection::open(&issuer.db).expect("a db");
        let state: String = a_conn
            .query_row(
                "SELECT state FROM enrollment_operations WHERE id = ?1",
                rusqlite::params![op_id],
                |row| row.get(0),
            )
            .expect("issuer op state");
        assert_eq!(state, "expired");
        let active: i64 = a_conn
            .query_row(
                "SELECT COUNT(*) FROM relations WHERE state = 'active'",
                [],
                |row| row.get(0),
            )
            .expect("active");
        assert_eq!(active, 0);
        issuer.service.stop_and_join().expect("stop issuer");
    }

    // Unbound local operation (connection dropped before any token/auth): on
    // expiry the issuer refuses recovery and the local operation terminates
    // expired with no active relation.
    {
        let temp = tempfile::tempdir().expect("tempdir");
        let a_home = temp.path().join("a");
        let b_home = temp.path().join("b");
        let issuer = start_issuer(a_home, "127.0.0.1:0".parse().expect("addr"));
        let proxy = FaultProxy::spawn(issuer.listen);
        let pin = public_key_fingerprint(issuer._identity.keypair().public_key());
        let invite = issuer.manager.invite("mutual", 2).expect("invite");
        let (_b_identity, b_manager, b_db) = applicant_manager(&b_home);
        let address = proxy.addr.to_string();
        proxy.set_immediate(true);
        let first = b_manager.link(&address, &invite.token, &pin);
        assert!(first.is_err(), "immediate drop must fail first link");
        let pending = {
            let mut store = EnrollmentStore::open(&b_db).expect("b store");
            store.pending_applicant_operations().expect("pending")
        };
        // A1 (connection dropped before any challenge/pin verification):
        // the applicant must not have written any local operation yet.
        assert!(pending.is_empty(), "A1 failure must not persist unbound");
        proxy.set_immediate(false);
        // Seed the A2 state directly: the applicant verified the challenge
        // prefix and persisted its unbound operation, then the auth response
        // never reached an issuer that could bind it.
        let op_id = "op-unbound-expired".to_owned();
        let token_digest = nexcab_transport::sha256_hex(invite.token.as_bytes());
        {
            let mut store = EnrollmentStore::open(&b_db).expect("b store");
            store
                .applicant_create_unbound(
                    &op_id,
                    _b_identity.node_id(),
                    &nexcab_transport::public_key_openssh(_b_identity.keypair().public_key())
                        .expect("b key"),
                    issuer._identity.node_id(),
                    &address,
                    &pin,
                    &token_digest,
                    nexcab_daemon::enrollment::InviteMode::Mutual,
                    None,
                    std::time::SystemTime::now()
                        .duration_since(std::time::UNIX_EPOCH)
                        .expect("clock")
                        .as_secs(),
                )
                .expect("seed A2 unbound");
        }
        drop(b_manager);
        thread::sleep(Duration::from_millis(2400));
        let (_b_identity, b_manager, _) = applicant_manager(&b_home);
        let retry = b_manager.link(&address, &invite.token, &pin);
        // The issuer never bound the operation, so recovery returns the
        // uniform identity_mismatch and the local record stays pending with
        // the durable expired-unsettled marker instead of a guessed terminal.
        assert!(
            matches!(retry, Err(NodeError::IdentityMismatch(_))),
            "unbound recovery must stay retryable: {retry:?}"
        );
        let mut store = EnrollmentStore::open(&b_db).expect("b store");
        let view = store.operation_view(&op_id).expect("local op");
        assert_eq!(
            view.state,
            nexcab_daemon::enrollment::GrantState::Pending,
            "unsettled pending state must not become a local terminal"
        );
        let pending = store.pending_applicant_operations().expect("pending");
        assert_eq!(pending.len(), 1);
        assert_eq!(pending[0].phase, "unbound");
        assert!(pending[0].expired_unsettled);
        let op_result: String = Connection::open(&b_db)
            .expect("b db")
            .query_row(
                "SELECT result FROM enrollment_operations WHERE id = ?1",
                rusqlite::params![op_id],
                |row| row.get(0),
            )
            .expect("local result metadata");
        assert!(op_result.contains("phase=unbound"), "{op_result}");
        assert!(
            op_result.contains("settlement=expired-unsettled"),
            "{op_result}"
        );
        assert!(
            !op_result.contains("phase=expired-unsettled"),
            "{op_result}"
        );
        let relations = store
            .relations_for(issuer._identity.node_id())
            .expect("relations");
        assert!(relations.iter().all(|r| r.state != "active"));
        let a_conn = Connection::open(&issuer.db).expect("a db");
        let a_ops: i64 = a_conn
            .query_row("SELECT COUNT(*) FROM enrollment_operations", [], |row| {
                row.get(0)
            })
            .expect("a ops");
        assert_eq!(a_ops, 0, "issuer never bound the unbound operation");
        issuer.service.stop_and_join().expect("stop issuer");
    }
}

#[test]
fn r2_stage_b_expired_empty_status_terminates_without_relations_or_tombstones() {
    let temp = tempfile::tempdir().expect("tempdir");
    let a_home = temp.path().join("a");
    let b_home = temp.path().join("b");
    let issuer = start_issuer(a_home, "127.0.0.1:0".parse().expect("addr"));
    let pin = public_key_fingerprint(issuer._identity.keypair().public_key());
    let invite = issuer.manager.invite("mutual", 2).expect("invite");
    let (b_identity, b_manager, b_db) = applicant_manager(&b_home);
    let address = issuer.listen.to_string();
    let b_key =
        nexcab_transport::public_key_openssh(b_identity.keypair().public_key()).expect("b key");
    let claims = nexcab_transport::parse_invite_token_claims(&invite.token).expect("claims");
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("clock")
        .as_secs();
    let op_id = "op-stage-b-expired";
    {
        let mut store = EnrollmentStore::open(&issuer.db).expect("a store");
        store
            .bind_invite(&claims, &b_key, op_id, now)
            .expect("bind without prepare");
    }
    let token_digest = nexcab_transport::sha256_hex(invite.token.as_bytes());
    {
        let mut store = EnrollmentStore::open(&b_db).expect("b store");
        store
            .applicant_create_unbound(
                op_id,
                b_identity.node_id(),
                &b_key,
                issuer._identity.node_id(),
                &address,
                &pin,
                &token_digest,
                nexcab_daemon::enrollment::InviteMode::Mutual,
                None,
                now,
            )
            .expect("seed local unbound");
    }
    drop(b_manager);
    thread::sleep(Duration::from_millis(2500));
    let (_b_identity, b_manager, _) = applicant_manager(&b_home);
    let result = b_manager.link(&address, &invite.token, &pin);
    assert!(
        matches!(result, Err(NodeError::Expired)),
        "stage B expired must map to expired: {result:?}"
    );
    let mut store = EnrollmentStore::open(&b_db).expect("b store");
    let view = store.operation_view(op_id).expect("local op");
    assert_eq!(view.state, nexcab_daemon::enrollment::GrantState::Expired);
    let b_conn = Connection::open(&b_db).expect("b db");
    let result_text: String = b_conn
        .query_row(
            "SELECT result FROM enrollment_operations WHERE id = ?1",
            rusqlite::params![op_id],
            |row| row.get(0),
        )
        .expect("result metadata");
    assert!(!result_text.contains("settlement="), "{result_text}");
    let tombstones: i64 = b_conn
        .query_row("SELECT COUNT(*) FROM grant_tombstones", [], |row| {
            row.get(0)
        })
        .expect("tombstones");
    assert_eq!(tombstones, 0, "stage B expired must not write tombstones");
    let relations = store
        .relations_for(issuer._identity.node_id())
        .expect("relations");
    assert!(
        relations.is_empty(),
        "stage B expired must not create relations"
    );
    let a_conn = Connection::open(&issuer.db).expect("a db");
    let state: String = a_conn
        .query_row(
            "SELECT state FROM enrollment_operations WHERE id = ?1",
            rusqlite::params![op_id],
            |row| row.get(0),
        )
        .expect("issuer state");
    assert_eq!(state, "expired");
    issuer.service.stop_and_join().expect("stop issuer");
}

#[test]
fn malformed_settlement_phase_blocks_link_entry_before_recovery_or_confirmation() {
    let temp = tempfile::tempdir().expect("tempdir");
    let a_home = temp.path().join("a");
    let b_home = temp.path().join("b");
    let issuer = start_issuer(a_home, "127.0.0.1:0".parse().expect("addr"));
    let pin = public_key_fingerprint(issuer._identity.keypair().public_key());
    let invite = issuer.manager.invite("outbound", 600).expect("invite");
    let (_b_identity, b_manager, b_db) = applicant_manager(&b_home);
    let address = issuer.listen.to_string();
    let token_digest = nexcab_transport::sha256_hex(invite.token.as_bytes());
    let local = b_manager.node_id().to_owned();
    {
        let mut store = EnrollmentStore::open(&b_db).expect("b store");
        store
            .applicant_create_unbound(
                "op-malformed",
                &local,
                "key",
                issuer._identity.node_id(),
                &address,
                &pin,
                &token_digest,
                nexcab_daemon::enrollment::InviteMode::Outbound,
                None,
                1,
            )
            .expect("seed unbound");
    }
    let original: String = Connection::open(&b_db)
        .expect("b db")
        .query_row(
            "SELECT result FROM enrollment_operations WHERE id = 'op-malformed'",
            [],
            |row| row.get(0),
        )
        .expect("original metadata");
    let malformed = original
        .lines()
        .filter(|line| !line.starts_with("phase="))
        .chain(["settlement=expired-unsettled"])
        .collect::<Vec<_>>()
        .join("\n");
    Connection::open(&b_db)
        .expect("b db")
        .execute(
            "UPDATE enrollment_operations SET result = ?1 WHERE id = 'op-malformed'",
            rusqlite::params![malformed],
        )
        .expect("seed malformed metadata");
    let before_relations: i64 = Connection::open(&b_db)
        .expect("b db")
        .query_row("SELECT COUNT(*) FROM relations", [], |row| row.get(0))
        .expect("relations");
    let before_tombstones: i64 = Connection::open(&b_db)
        .expect("b db")
        .query_row("SELECT COUNT(*) FROM grant_tombstones", [], |row| {
            row.get(0)
        })
        .expect("tombstones");

    let outcome = b_manager.link(&address, &invite.token, &pin);
    assert!(
        matches!(
            outcome,
            Err(NodeError::Conflict(_) | NodeError::Internal(_))
        ),
        "malformed marked metadata must fail closed before network recovery: {outcome:?}"
    );
    let stored: String = Connection::open(&b_db)
        .expect("b db")
        .query_row(
            "SELECT result FROM enrollment_operations WHERE id = 'op-malformed'",
            [],
            |row| row.get(0),
        )
        .expect("stored metadata");
    assert_eq!(stored, malformed);
    let after_relations: i64 = Connection::open(&b_db)
        .expect("b db")
        .query_row("SELECT COUNT(*) FROM relations", [], |row| row.get(0))
        .expect("relations");
    let after_tombstones: i64 = Connection::open(&b_db)
        .expect("b db")
        .query_row("SELECT COUNT(*) FROM grant_tombstones", [], |row| {
            row.get(0)
        })
        .expect("tombstones");
    assert_eq!(after_relations, before_relations);
    assert_eq!(after_tombstones, before_tombstones);
    let issuer_ops: i64 = Connection::open(&issuer.db)
        .expect("a db")
        .query_row("SELECT COUNT(*) FROM enrollment_operations", [], |row| {
            row.get(0)
        })
        .expect("issuer ops");
    assert_eq!(
        issuer_ops, 0,
        "issuer must not be contacted or bind anything"
    );
    issuer.service.stop_and_join().expect("stop issuer");
}

#[test]
fn recovery_after_expiry_applies_issuer_only_revoked_edge_and_never_activates() {
    use nexcab_daemon::enrollment::{Direction, GrantRef, GrantState, InviteMode};
    use nexcab_transport::public_key_openssh;

    let temp = tempfile::tempdir().expect("tempdir");
    let a_home = temp.path().join("a");
    let b_home = temp.path().join("b");
    let issuer = start_issuer(a_home, "127.0.0.1:0".parse().expect("addr"));
    let pin = public_key_fingerprint(issuer._identity.keypair().public_key());
    let invite = issuer.manager.invite("mutual", 2).expect("short invite");
    let (b_identity, b_manager, b_db) = applicant_manager(&b_home);
    let b_node = b_identity.node_id().to_owned();
    let a_node = issuer._identity.node_id().to_owned();
    let b_key = public_key_openssh(b_identity.keypair().public_key()).expect("b key");
    let a_key = public_key_openssh(issuer._identity.keypair().public_key()).expect("a key");
    let address = issuer.listen.to_string();
    let token_digest = nexcab_transport::sha256_hex(invite.token.as_bytes());
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("clock")
        .as_secs();
    let offered = GrantRef {
        caller: a_node.clone(),
        owner: b_node.clone(),
        grant_id: "ab".repeat(32),
    };
    let refs = {
        let mut store = EnrollmentStore::open(&issuer.db).expect("issuer store");
        store
            .bind_token_for_test(&issuer._identity, &invite.token, &b_key, "op-cross", now)
            .expect("bind");
        let prepared = store
            .prepare_operation(
                &b_node,
                &a_node,
                "op-cross",
                InviteMode::Mutual,
                std::slice::from_ref(&offered),
                now,
            )
            .expect("prepare");
        let refs: Vec<GrantRef> = prepared.grants.iter().map(|g| g.grant.clone()).collect();
        // Only the issuer knows this edge was revoked before expiry.
        store
            .unlink(&b_node, Some(Direction::Outbound), now + 1)
            .expect("issuer-only revoke");
        refs
    };
    {
        let mut store = EnrollmentStore::open(&b_db).expect("b store");
        store
            .applicant_create_unbound(
                "op-cross",
                &b_node,
                &b_key,
                &a_node,
                &address,
                &pin,
                &token_digest,
                InviteMode::Mutual,
                Some(&offered),
                now,
            )
            .expect("create unbound");
        store
            .applicant_prepare_pending_associated(
                "op-cross",
                &b_node,
                &b_key,
                &a_node,
                &a_key,
                &address,
                &pin,
                &token_digest,
                InviteMode::Mutual,
                &refs,
                now + 1,
            )
            .expect("prepare local");
    }
    std::thread::sleep(Duration::from_millis(2400));
    let outcome = b_manager.link(&address, &invite.token, &pin);
    assert!(
        matches!(outcome, Err(NodeError::Conflict(_))),
        "mixed revoked+expired recovery must map to node_conflict: {outcome:?}"
    );
    let offered_id = offered.grant_id.clone();
    let assert_side = |db: &Path, local: bool| {
        let mut store = EnrollmentStore::open(db).expect("store");
        let view = store.operation_view("op-cross").expect("view");
        assert_eq!(view.state, GrantState::Revoked);
        assert!(
            view.grants
                .iter()
                .find(|g| g.grant.grant_id == offered_id)
                .expect("offered edge")
                .state
                == GrantState::Revoked
        );
        assert!(view.grants.iter().any(|g| g.state == GrantState::Expired));
        let mut relation_state = |direction: Direction| {
            store
                .relations_for(if local { &b_node } else { &a_node })
                .expect("relations")
                .into_iter()
                .find(|r| r.direction == direction)
                .map(|r| r.state)
                .unwrap_or_default()
        };
        if local {
            assert_eq!(relation_state(Direction::Outbound), "revoked");
            assert_eq!(relation_state(Direction::Inbound), "expired");
        } else {
            assert_eq!(relation_state(Direction::Inbound), "revoked");
            assert_eq!(relation_state(Direction::Outbound), "expired");
        }
        let connection = Connection::open(db).expect("read");
        let tombstone: String = connection
            .query_row(
                "SELECT state FROM grant_tombstones WHERE grant_id = ?1",
                rusqlite::params![offered_id],
                |row| row.get(0),
            )
            .expect("tombstone");
        assert_eq!(tombstone, "revoked");
    };
    assert_side(&issuer.db, true);
    assert_side(&b_db, false);
    drop(b_manager);
    let (_b_identity, b_manager, _) = applicant_manager(&b_home);
    let retry = b_manager.link(&address, &invite.token, &pin);
    assert!(
        matches!(retry, Err(NodeError::Conflict(_))),
        "same-invite retry after restart must stay revoked conflict: {retry:?}"
    );
    assert_side(&b_db, false);
    issuer.service.stop_and_join().expect("stop issuer");
}

#[test]
fn recovery_after_expiry_applies_issuer_only_superseded_edge_and_preserves_expired() {
    use nexcab_daemon::enrollment::{GrantRef, GrantState, InviteMode};
    use nexcab_transport::public_key_openssh;

    let temp = tempfile::tempdir().expect("tempdir");
    let a_home = temp.path().join("a");
    let b_home = temp.path().join("b");
    let issuer = start_issuer(a_home, "127.0.0.1:0".parse().expect("addr"));
    let pin = public_key_fingerprint(issuer._identity.keypair().public_key());
    let invite = issuer
        .manager
        .invite("mutual", 2)
        .expect("short mutual invite");
    let (b_identity, b_manager, b_db) = applicant_manager(&b_home);
    let b_node = b_identity.node_id().to_owned();
    let a_node = issuer._identity.node_id().to_owned();
    let b_key = public_key_openssh(b_identity.keypair().public_key()).expect("b key");
    let a_key = public_key_openssh(issuer._identity.keypair().public_key()).expect("a key");
    let address = issuer.listen.to_string();
    let token_digest = nexcab_transport::sha256_hex(invite.token.as_bytes());
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("clock")
        .as_secs();
    let offered = GrantRef {
        caller: a_node.clone(),
        owner: b_node.clone(),
        grant_id: "ac".repeat(32),
    };
    let (refs, superseded_grant) = {
        let mut store = EnrollmentStore::open(&issuer.db).expect("issuer store");
        store
            .bind_token_for_test(&issuer._identity, &invite.token, &b_key, "op-mutual", now)
            .expect("bind mutual");
        let prepared = store
            .prepare_operation(
                &b_node,
                &a_node,
                "op-mutual",
                InviteMode::Mutual,
                std::slice::from_ref(&offered),
                now,
            )
            .expect("prepare mutual");
        let refs: Vec<GrantRef> = prepared.grants.iter().map(|g| g.grant.clone()).collect();
        let superseded_grant = prepared
            .grants
            .iter()
            .find(|g| g.grant.caller == b_node && g.grant.owner == a_node)
            .expect("issuer-owned old edge")
            .grant
            .grant_id
            .clone();
        // Confirm a new outbound operation on the issuer only, replacing one
        // old mutual direction and writing a superseded tombstone for it.
        let invite2 = issuer
            .manager
            .invite("outbound", 2)
            .expect("outbound invite");
        store
            .bind_token_for_test(&issuer._identity, &invite2.token, &b_key, "op-new", now + 1)
            .expect("bind new");
        let prepared2 = store
            .prepare_operation(
                &b_node,
                &a_node,
                "op-new",
                InviteMode::Outbound,
                &[],
                now + 1,
            )
            .expect("prepare new");
        let refs2: Vec<GrantRef> = prepared2.grants.iter().map(|g| g.grant.clone()).collect();
        store
            .confirm_operation(&b_node, &a_node, "op-new", &refs2, &address, now + 1)
            .expect("confirm replacement");
        (refs, superseded_grant)
    };
    {
        let mut store = EnrollmentStore::open(&b_db).expect("b store");
        store
            .applicant_create_unbound(
                "op-mutual",
                &b_node,
                &b_key,
                &a_node,
                &address,
                &pin,
                &token_digest,
                InviteMode::Mutual,
                Some(&offered),
                now,
            )
            .expect("create unbound");
        store
            .applicant_prepare_pending_associated(
                "op-mutual",
                &b_node,
                &b_key,
                &a_node,
                &a_key,
                &address,
                &pin,
                &token_digest,
                InviteMode::Mutual,
                &refs,
                now + 1,
            )
            .expect("prepare local");
    }
    std::thread::sleep(Duration::from_millis(2400));
    let outcome = b_manager.link(&address, &invite.token, &pin);
    assert!(
        matches!(outcome, Err(NodeError::Expired)),
        "superseded+expired recovery must map to node_expired: {outcome:?}"
    );
    let offered_id = offered.grant_id.clone();
    let assert_side = |db: &Path, issuer_side: bool| {
        let mut store = EnrollmentStore::open(db).expect("store");
        let view = store.operation_view("op-mutual").expect("view");
        assert_eq!(view.state, GrantState::Expired);
        assert_eq!(
            view.grants
                .iter()
                .find(|g| g.grant.grant_id == superseded_grant)
                .expect("superseded edge")
                .state,
            GrantState::Superseded
        );
        assert_eq!(
            view.grants
                .iter()
                .find(|g| g.grant.grant_id == offered_id)
                .expect("expired edge")
                .state,
            GrantState::Expired
        );
        let peer = if issuer_side { &b_node } else { &a_node };
        let relations = store.relations_for(peer).expect("relations");
        assert!(
            relations
                .iter()
                .filter(|r| r.operation_id == "op-mutual")
                .all(|r| r.state != "active"),
            "old mutual operation must not activate either side"
        );
        let connection = Connection::open(db).expect("read");
        for (grant_id, expected) in [(&superseded_grant, "superseded"), (&offered_id, "expired")] {
            let state: String = connection
                .query_row(
                    "SELECT state FROM grant_tombstones WHERE grant_id = ?1",
                    rusqlite::params![grant_id],
                    |row| row.get(0),
                )
                .expect("tombstone");
            assert_eq!(state, expected);
        }
    };
    assert_side(&issuer.db, true);
    assert_side(&b_db, false);
    drop(b_manager);
    let (_b_identity, b_manager, _) = applicant_manager(&b_home);
    let retry = b_manager.link(&address, &invite.token, &pin);
    assert!(
        matches!(retry, Err(NodeError::Expired)),
        "same-invite retry after restart must remain node_expired: {retry:?}"
    );
    assert_side(&b_db, false);
    issuer.service.stop_and_join().expect("stop issuer");
}

#[test]
fn revoked_applicant_operation_retains_token_metadata_across_restart_and_expiry_retry() {
    use nexcab_daemon::enrollment::Direction;

    let temp = tempfile::tempdir().expect("tempdir");
    let a_home = temp.path().join("a");
    let b_home = temp.path().join("b");
    let issuer = start_issuer(a_home, "127.0.0.1:0".parse().expect("addr"));
    let pin = public_key_fingerprint(issuer._identity.keypair().public_key());
    let invite = issuer
        .manager
        .invite("outbound", 2)
        .expect("short outbound");
    let (_b_identity, b_manager, b_db) = applicant_manager(&b_home);
    let address = issuer.listen.to_string();
    let linked = b_manager
        .link(&address, &invite.token, &pin)
        .expect("initial outbound link");
    let op_id = linked.operation_id.clone();
    let grant_id = linked.grants[0].grant_id.clone();
    {
        let mut store = EnrollmentStore::open(&b_db).expect("b store");
        let revoked = store
            .unlink(issuer._identity.node_id(), Some(Direction::Outbound), 1)
            .expect("local revoke");
        assert_eq!(revoked.len(), 1);
        assert_eq!(revoked[0].grant_id, grant_id);
    }
    drop(b_manager);
    let (_b_identity, b_manager, _) = applicant_manager(&b_home);
    // Token still valid: same-token entry must match terminal record and
    // return conflict without creating a new local operation.
    let valid_retry = b_manager.link(&address, &invite.token, &pin);
    assert!(
        matches!(valid_retry, Err(NodeError::Conflict(_))),
        "valid-token retry of revoked operation must conflict: {valid_retry:?}"
    );
    std::thread::sleep(Duration::from_millis(2400));
    let expired_retry = b_manager.link(&address, &invite.token, &pin);
    assert!(
        matches!(expired_retry, Err(NodeError::Conflict(_))),
        "expired-token retry of revoked operation must still conflict: {expired_retry:?}"
    );
    let connection = Connection::open(&b_db).expect("read");
    let count: i64 = connection
        .query_row("SELECT COUNT(*) FROM enrollment_operations", [], |row| {
            row.get(0)
        })
        .expect("count");
    assert_eq!(count, 1, "retries must not create new local operations");
    let (state, result): (String, String) = connection
        .query_row(
            "SELECT state, result FROM enrollment_operations WHERE id = ?1",
            rusqlite::params![op_id],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .expect("operation");
    assert_eq!(state, "revoked");
    assert!(
        result.contains(&format!(
            "token_digest={}",
            nexcab_transport::sha256_hex(invite.token.as_bytes())
        )),
        "{result}"
    );
    assert!(!result.contains("settlement="), "{result}");
    issuer.service.stop_and_join().expect("stop issuer");
}
