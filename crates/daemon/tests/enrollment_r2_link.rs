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
        assert_eq!(pending.len(), 1);
        assert_eq!(pending[0].phase, "unbound");
        let op_id = pending[0].operation_id.clone();
        proxy.set_immediate(false);
        drop(b_manager);
        thread::sleep(Duration::from_millis(2400));
        let (_b_identity, b_manager, _) = applicant_manager(&b_home);
        let retry = b_manager.link(&address, &invite.token, &pin);
        assert!(
            matches!(retry, Err(NodeError::Expired)),
            "unbound expired invitation must terminate expired: {retry:?}"
        );
        let mut store = EnrollmentStore::open(&b_db).expect("b store");
        let view = store.operation_view(&op_id).expect("local op");
        assert_eq!(view.state, nexcab_daemon::enrollment::GrantState::Expired);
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
