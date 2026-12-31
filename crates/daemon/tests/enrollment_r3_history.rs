//! R3 real-link-path history consistency tests for applicant-side replacement.

#![cfg(unix)]

use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use nexcab_daemon::enrollment::{Direction, EnrollmentStore};
use nexcab_daemon::identity::Identity;
use nexcab_daemon::node::{EnrollmentService, NodeManager};
use nexcab_transport::public_key_fingerprint;
use rusqlite::Connection;

struct Issuer {
    identity: Identity,
    manager: NodeManager,
    service: EnrollmentService,
    listen: SocketAddr,
    db: PathBuf,
    home: PathBuf,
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

#[path = "common/ports.rs"]
mod ports;
use ports::free_port;

fn start_issuer(home: PathBuf) -> Issuer {
    let identity = make_identity(&home);
    let db = home.join("data").join("nexcab.sqlite");
    let store = open_store(&db);
    let manager = NodeManager::new(store, &identity).expect("manager");
    let service = EnrollmentService::spawn(
        SocketAddr::from(([127, 0, 0, 1], free_port())),
        &manager,
        &identity,
        Duration::from_secs(5),
    )
    .expect("service");
    let listen = service.local_addr();
    Issuer {
        identity,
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
    let identity = make_identity(&home);
    let db = home.join("data").join("nexcab.sqlite");
    let store = open_store(&db);
    let manager = NodeManager::new(store, &identity).expect("manager");
    let service = EnrollmentService::spawn(listen, &manager, &identity, Duration::from_secs(5))
        .expect("service");
    Issuer {
        identity,
        manager,
        service,
        listen,
        db,
        home,
    }
}

fn applicant_manager(home: &Path) -> (Identity, NodeManager, PathBuf) {
    let identity = make_identity(home);
    let db = home.join("data").join("nexcab.sqlite");
    let store = open_store(&db);
    let manager = NodeManager::new(store, &identity).expect("manager");
    (identity, manager, db)
}

fn op_row(conn: &Connection, op_id: &str) -> (String, String) {
    conn.query_row(
        "SELECT state, grants FROM enrollment_operations WHERE id = ?1",
        rusqlite::params![op_id],
        |row| Ok((row.get(0)?, row.get(1)?)),
    )
    .expect("operation row")
}

fn tombstone_state(conn: &Connection, grant_id: &str) -> Option<String> {
    conn.query_row(
        "SELECT state FROM grant_tombstones WHERE grant_id = ?1",
        rusqlite::params![grant_id],
        |row| row.get(0),
    )
    .ok()
}

fn relation_row(
    conn: &Connection,
    peer: &str,
    direction: &str,
) -> Option<(String, String, String, i64)> {
    conn.query_row(
        "SELECT state, grant_id, operation_id, epoch FROM relations WHERE peer = ?1 AND direction = ?2",
        rusqlite::params![peer, direction],
        |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
    )
    .ok()
}

fn grants_contain_state(grants: &str, grant_id: &str, state: &str) -> bool {
    grants.lines().any(|line| {
        let parts: Vec<&str> = line.splitn(4, ',').collect();
        parts.len() == 4 && parts[2] == grant_id && parts[3] == state
    })
}

#[test]
fn r3_two_outbound_invites_supersede_old_history_and_persist_across_restart() {
    let temp = tempfile::tempdir().expect("tempdir");
    let a_home = temp.path().join("a");
    let b_home = temp.path().join("b");
    let issuer = start_issuer(a_home);
    let pin = public_key_fingerprint(issuer.identity.keypair().public_key());
    let (_b_identity, b_manager, b_db) = applicant_manager(&b_home);
    let a_node = issuer.identity.node_id().to_owned();
    let b_node = _b_identity.node_id().to_owned();
    let address = issuer.listen.to_string();

    let invite1 = issuer.manager.invite("outbound", 600).expect("invite1");
    let first = b_manager
        .link(&address, &invite1.token, &pin)
        .expect("first outbound link");
    assert_eq!(first.state, "committed");
    let op1 = first.operation_id.clone();
    let g1 = first.grants[0].grant_id.clone();

    let invite2 = issuer.manager.invite("outbound", 600).expect("invite2");
    let second = b_manager
        .link(&address, &invite2.token, &pin)
        .expect("second outbound link");
    assert_eq!(second.state, "committed");
    let op2 = second.operation_id.clone();
    let g2 = second.grants[0].grant_id.clone();
    assert_ne!(op1, op2);
    assert_ne!(g1, g2);
    assert_ne!(g1, g2);

    // Before restart: both sides must record old op/edge superseded + tombstone.
    let b_conn = Connection::open(&b_db).expect("b conn");
    let (b_op1_state, b_op1_grants) = op_row(&b_conn, &op1);
    let (b_op2_state, _) = op_row(&b_conn, &op2);
    assert_eq!(
        b_op1_state, "superseded",
        "applicant old op1 must be superseded"
    );
    assert!(
        grants_contain_state(&b_op1_grants, &g1, "superseded"),
        "applicant old grant must be superseded in op1: {b_op1_grants}"
    );
    assert_eq!(b_op2_state, "committed");
    assert_eq!(
        tombstone_state(&b_conn, &g1).as_deref(),
        Some("superseded"),
        "applicant must persist superseded tombstone for replaced grant"
    );
    let b_rel = relation_row(&b_conn, &a_node, "outbound").expect("b relation");
    assert_eq!(b_rel.0, "active");
    assert_eq!(b_rel.1, g2);
    assert_eq!(b_rel.2, op2);

    let a_conn = Connection::open(&issuer.db).expect("a conn");
    let (a_op1_state, a_op1_grants) = op_row(&a_conn, &op1);
    assert_eq!(
        a_op1_state, "superseded",
        "issuer old op1 must be superseded"
    );
    assert!(grants_contain_state(&a_op1_grants, &g1, "superseded"));
    assert_eq!(tombstone_state(&a_conn, &g1).as_deref(), Some("superseded"));
    let a_rel = relation_row(&a_conn, &b_node, "inbound").expect("a relation");
    assert_eq!(
        (a_rel.0.as_str(), a_rel.1.as_str(), a_rel.2.as_str()),
        ("active", g2.as_str(), op2.as_str())
    );

    // Restart both sides: history and relation target persist.
    drop(b_conn);
    drop(b_manager);
    let (_b_identity, b_manager, _) = applicant_manager(&b_home);
    let issuer = restart_issuer(issuer);
    let b_conn = Connection::open(&b_db).expect("b conn reopen");
    let (b_op1_state_after, b_op1_grants_after) = op_row(&b_conn, &op1);
    assert_eq!(b_op1_state_after, "superseded");
    assert!(grants_contain_state(&b_op1_grants_after, &g1, "superseded"));
    assert_eq!(tombstone_state(&b_conn, &g1).as_deref(), Some("superseded"));
    let b_rel_after = relation_row(&b_conn, issuer.identity.node_id(), "outbound").expect("b rel");
    assert_eq!(b_rel_after.1, g2);
    assert_eq!(b_rel_after.2, op2);
    let _ = b_manager;
    issuer.service.stop_and_join().expect("stop issuer");
}

#[test]
fn r3_mutual_to_outbound_only_overlapping_edge_superseded_and_reverse_preserved() {
    let temp = tempfile::tempdir().expect("tempdir");
    let a_home = temp.path().join("a");
    let b_home = temp.path().join("b");
    let issuer = start_issuer(a_home);
    let pin = public_key_fingerprint(issuer.identity.keypair().public_key());
    let (b_identity, b_manager, b_db) = applicant_manager(&b_home);
    let a_node = issuer.identity.node_id().to_owned();
    let b_node = b_identity.node_id().to_owned();
    let address = issuer.listen.to_string();

    let invite1 = issuer.manager.invite("mutual", 600).expect("mutual invite");
    let mutual = b_manager
        .link(&address, &invite1.token, &pin)
        .expect("mutual link");
    assert_eq!(mutual.state, "committed");
    assert_eq!(mutual.mode, "mutual");
    let op1 = mutual.operation_id.clone();
    let g_ba = mutual
        .grants
        .iter()
        .find(|g| g.caller == b_node && g.owner == a_node)
        .expect("B->A grant")
        .grant_id
        .clone();
    let g_ab = mutual
        .grants
        .iter()
        .find(|g| g.caller == a_node && g.owner == b_node)
        .expect("A->B grant")
        .grant_id
        .clone();

    let b_conn = Connection::open(&b_db).expect("b conn");
    let b_reverse_before = relation_row(&b_conn, &a_node, "inbound").expect("b reverse");
    assert_eq!(b_reverse_before.1, g_ab);
    assert_eq!(b_reverse_before.2, op1);
    let a_conn = Connection::open(&issuer.db).expect("a conn");
    let a_reverse_before = relation_row(&a_conn, &b_node, "outbound").expect("a reverse");
    assert_eq!(a_reverse_before.1, g_ab);
    assert_eq!(a_reverse_before.2, op1);

    let invite2 = issuer
        .manager
        .invite("outbound", 600)
        .expect("outbound invite");
    let replaced = b_manager
        .link(&address, &invite2.token, &pin)
        .expect("outbound link");
    assert_eq!(replaced.state, "committed");
    assert_eq!(replaced.mode, "outbound");
    let op2 = replaced.operation_id.clone();
    let g2 = replaced.grants[0].grant_id.clone();
    assert_ne!(op2, op1);
    assert_ne!(g2, g_ba);

    // Applicant: old op keeps reverse committed, overlapping edge superseded,
    // tombstone is superseded for overlapping grant.
    let (b_op1_state, b_op1_grants) = op_row(&b_conn, &op1);
    assert_eq!(b_op1_state, "committed");
    assert!(
        grants_contain_state(&b_op1_grants, &g_ba, "superseded"),
        "applicant overlapping old grant must be superseded: {b_op1_grants}"
    );
    assert!(
        grants_contain_state(&b_op1_grants, &g_ab, "committed"),
        "applicant reverse old grant must stay committed: {b_op1_grants}"
    );
    assert_eq!(
        tombstone_state(&b_conn, &g_ba).as_deref(),
        Some("superseded")
    );
    assert_eq!(tombstone_state(&b_conn, &g_ab), None);
    let b_new = relation_row(&b_conn, &a_node, "outbound").expect("b outbound");
    assert_eq!(
        (b_new.0.as_str(), b_new.1.as_str(), b_new.2.as_str()),
        ("active", g2.as_str(), op2.as_str())
    );
    let b_reverse_after = relation_row(&b_conn, &a_node, "inbound").expect("b reverse");
    assert_eq!(
        b_reverse_after, b_reverse_before,
        "applicant reverse edge must be unchanged"
    );

    // Issuer side mirrors the same per-edge history and preserves reverse.
    let (a_op1_state, a_op1_grants) = op_row(&a_conn, &op1);
    assert_eq!(a_op1_state, "committed");
    assert!(grants_contain_state(&a_op1_grants, &g_ba, "superseded"));
    assert!(grants_contain_state(&a_op1_grants, &g_ab, "committed"));
    assert_eq!(
        tombstone_state(&a_conn, &g_ba).as_deref(),
        Some("superseded")
    );
    let a_reverse_after = relation_row(&a_conn, &b_node, "outbound").expect("a reverse");
    assert_eq!(
        a_reverse_after, a_reverse_before,
        "issuer reverse edge must be unchanged"
    );
    let a_new = relation_row(&a_conn, &b_node, "inbound").expect("a inbound");
    assert_eq!(
        (a_new.0.as_str(), a_new.1.as_str(), a_new.2.as_str()),
        ("active", g2.as_str(), op2.as_str())
    );

    // Restart both sides: superseded history, tombstone and unchanged reverse persist.
    drop(b_conn);
    drop(a_conn);
    drop(b_manager);
    let (_b_identity, b_manager, _) = applicant_manager(&b_home);
    let issuer = restart_issuer(issuer);
    let b_conn = Connection::open(&b_db).expect("b conn reopen");
    let (b_op1_state_after, b_op1_grants_after) = op_row(&b_conn, &op1);
    assert_eq!(b_op1_state_after, "committed");
    assert!(grants_contain_state(
        &b_op1_grants_after,
        &g_ba,
        "superseded"
    ));
    assert!(grants_contain_state(
        &b_op1_grants_after,
        &g_ab,
        "committed"
    ));
    assert_eq!(
        tombstone_state(&b_conn, &g_ba).as_deref(),
        Some("superseded")
    );
    let b_reverse_restart =
        relation_row(&b_conn, issuer.identity.node_id(), "inbound").expect("b reverse");
    assert_eq!(b_reverse_restart, b_reverse_before);
    let b_new_restart =
        relation_row(&b_conn, issuer.identity.node_id(), "outbound").expect("b new");
    assert_eq!(b_new_restart.1, g2);
    assert_eq!(b_new_restart.2, op2);
    let _ = (b_manager, b_identity);
    issuer.service.stop_and_join().expect("stop issuer");
}

#[test]
fn r3_replacement_preserves_existing_revoked_tombstone() {
    let temp = tempfile::tempdir().expect("tempdir");
    let a_home = temp.path().join("a");
    let b_home = temp.path().join("b");
    let issuer = start_issuer(a_home);
    let pin = public_key_fingerprint(issuer.identity.keypair().public_key());
    let (b_identity, b_manager, b_db) = applicant_manager(&b_home);
    let a_node = issuer.identity.node_id().to_owned();
    let address = issuer.listen.to_string();

    let invite1 = issuer.manager.invite("outbound", 600).expect("invite1");
    let first = b_manager
        .link(&address, &invite1.token, &pin)
        .expect("first link");
    let op1 = first.operation_id.clone();
    let g1 = first.grants[0].grant_id.clone();

    // Revoke the first edge locally on the applicant: op1 revoked + revoked tombstone.
    {
        let mut store = EnrollmentStore::open(&b_db).expect("b store");
        let revoked = store
            .unlink(&a_node, Some(Direction::Outbound), 1_000)
            .expect("unlink outbound");
        assert_eq!(revoked.len(), 1);
    }
    {
        let conn = Connection::open(&b_db).expect("b conn");
        let (state, grants) = op_row(&conn, &op1);
        assert_eq!(state, "revoked");
        assert!(grants_contain_state(&grants, &g1, "revoked"));
        assert_eq!(tombstone_state(&conn, &g1).as_deref(), Some("revoked"));
    }

    // New outbound invitation replaces the edge; revoked history/tombstone stay.
    let invite2 = issuer.manager.invite("outbound", 600).expect("invite2");
    let second = b_manager
        .link(&address, &invite2.token, &pin)
        .expect("second link");
    let op2 = second.operation_id.clone();
    let g2 = second.grants[0].grant_id.clone();
    assert_ne!(op1, op2);
    let conn = Connection::open(&b_db).expect("b conn");
    let (op1_state_after, op1_grants_after) = op_row(&conn, &op1);
    assert_eq!(
        op1_state_after, "revoked",
        "old op must not move out of revoked"
    );
    assert!(grants_contain_state(&op1_grants_after, &g1, "revoked"));
    assert_eq!(
        tombstone_state(&conn, &g1).as_deref(),
        Some("revoked"),
        "existing revoked tombstone must be preserved, not rewritten as superseded"
    );
    let rel = relation_row(&conn, &a_node, "outbound").expect("relation");
    assert_eq!(rel.1, g2);
    assert_eq!(rel.2, op2);
    assert_eq!(rel.0, "active");
    let _ = b_identity;
    issuer.service.stop_and_join().expect("stop issuer");
}

#[test]
fn r3_replacement_history_and_relation_update_rollback_atomically() {
    let temp = tempfile::tempdir().expect("tempdir");
    let a_home = temp.path().join("a");
    let b_home = temp.path().join("b");
    let issuer = start_issuer(a_home);
    let pin = public_key_fingerprint(issuer.identity.keypair().public_key());
    let (b_identity, b_manager, b_db) = applicant_manager(&b_home);
    let a_node = issuer.identity.node_id().to_owned();
    let address = issuer.listen.to_string();

    let invite1 = issuer.manager.invite("outbound", 600).expect("invite1");
    let first = b_manager
        .link(&address, &invite1.token, &pin)
        .expect("first link");
    let op1 = first.operation_id.clone();
    let g1 = first.grants[0].grant_id.clone();

    // Inject a failure on the relation replacement statement so the whole
    // applicant history/relation transaction must roll back.
    {
        let conn = Connection::open(&b_db).expect("b conn trigger");
        conn.execute_batch(
            "CREATE TRIGGER r3_fail_relation_replace \
             BEFORE UPDATE ON relations \
             WHEN NEW.grant_id <> OLD.grant_id \
             BEGIN SELECT RAISE(ABORT, 'r3 injected failure'); END;",
        )
        .expect("create trigger");
    }
    let invite2 = issuer.manager.invite("outbound", 600).expect("invite2");
    let second = b_manager.link(&address, &invite2.token, &pin);
    assert!(
        second.is_err(),
        "injected relation update failure must fail link"
    );

    {
        let conn = Connection::open(&b_db).expect("b conn check");
        let (op1_state, op1_grants) = op_row(&conn, &op1);
        assert_eq!(op1_state, "committed", "old op must roll back to committed");
        assert!(grants_contain_state(&op1_grants, &g1, "committed"));
        assert_eq!(
            tombstone_state(&conn, &g1),
            None,
            "superseded tombstone write must roll back with transaction"
        );
        let rel = relation_row(&conn, &a_node, "outbound").expect("relation");
        assert_eq!(rel.0, "active");
        assert_eq!(
            rel.1, g1,
            "relation must still point to old grant after rollback"
        );
        assert_eq!(rel.2, op1);
        let pending_ops: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM enrollment_operations WHERE state = 'pending'",
                [],
                |row| row.get(0),
            )
            .expect("pending ops");
        assert_eq!(
            pending_ops, 1,
            "failed application leaves new op pending only"
        );
    }

    // Remove the injected failure and retry the same invitation: recovery
    // applies the committed status and records replacement history atomically.
    {
        let conn = Connection::open(&b_db).expect("b conn drop trigger");
        conn.execute_batch("DROP TRIGGER r3_fail_relation_replace;")
            .expect("drop trigger");
    }
    let repaired = b_manager
        .link(&address, &invite2.token, &pin)
        .expect("retry after rollback");
    assert_eq!(repaired.state, "committed");
    let op2 = repaired.operation_id.clone();
    let g2 = repaired.grants[0].grant_id.clone();
    let conn = Connection::open(&b_db).expect("b conn final");
    let (op1_state, op1_grants) = op_row(&conn, &op1);
    assert_eq!(op1_state, "superseded");
    assert!(grants_contain_state(&op1_grants, &g1, "superseded"));
    assert_eq!(tombstone_state(&conn, &g1).as_deref(), Some("superseded"));
    let rel = relation_row(&conn, &a_node, "outbound").expect("relation final");
    assert_eq!(rel.0, "active");
    assert_eq!(rel.1, g2);
    assert_eq!(rel.2, op2);
    let (op2_state, _) = op_row(&conn, &op2);
    assert_eq!(op2_state, "committed");
    let _ = b_identity;
    issuer.service.stop_and_join().expect("stop issuer");
}
