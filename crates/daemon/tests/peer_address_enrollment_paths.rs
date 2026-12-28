//! Dial address override cleanup across every enrollment path that can
//! invalidate the last active relation edge: partial vs last-edge revocation,
//! recovery status application, pending rejection, invite expiry, stale
//! results, restart, re-enrollment defaults and cleanup-failure rollback.

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use nexcab_daemon::enrollment::{
    Direction, EnrollmentError, EnrollmentStore, GrantRef, GrantResult, GrantState, InviteMode,
};
use nexcab_daemon::identity::Identity;
use nexcab_daemon::node::NodeManager;
use nexcab_protocol::admin::NodeAddressSource;
use nexcab_transport::{invite_nonce_hash, public_key_openssh, sign_invite_token};
use rusqlite::Connection;

const OVERRIDE_ADDRESS: &str = "127.0.0.1:7777";
const INITIAL_APPLICANT_ADDRESS: &str = "127.0.0.1:5023";
const REENROLLED_ADDRESS: &str = "127.0.0.1:5024";

fn hex_id(prefix: &str) -> String {
    let mut value = String::from(prefix);
    while value.len() < 64 {
        value.push('a');
    }
    value.truncate(64);
    value
}

fn make_identity(dir: &Path, name: &str) -> Identity {
    Identity::load_or_create(&dir.join(name)).expect("identity")
}

struct MutualFixture {
    _dir: tempfile::TempDir,
    a_path: PathBuf,
    b_path: PathBuf,
    issuer: Identity,
    applicant: Identity,
    a_node: String,
    b_node: String,
    grants: Vec<GrantRef>,
    store_a: EnrollmentStore,
    store_b: EnrollmentStore,
}

/// Creates one committed mutual enrollment between issuer A and applicant B
/// with both directed edges active and both stores persisted on disk.
fn committed_mutual() -> MutualFixture {
    let dir = tempfile::tempdir().expect("tempdir");
    let a_path = dir.path().join("issuer.db");
    let b_path = dir.path().join("applicant.db");
    let issuer = make_identity(dir.path(), "issuer");
    let applicant = make_identity(dir.path(), "applicant");
    let a_node = issuer.node_id().to_owned();
    let b_node = applicant.node_id().to_owned();
    let a_key = public_key_openssh(issuer.keypair().public_key()).expect("a key");
    let b_key = public_key_openssh(applicant.keypair().public_key()).expect("b key");

    let now = 10_000u64;
    let expires = now + 600;
    nexcab_daemon::storage::create_database(&a_path, &a_node).expect("create issuer database");
    nexcab_daemon::storage::create_database(&b_path, &b_node).expect("create applicant database");
    let mut store_a = EnrollmentStore::open(&a_path).expect("store a");
    let mut store_b = EnrollmentStore::open(&b_path).expect("store b");
    let nonce = "a".repeat(32);
    let token = sign_invite_token(issuer.keypair(), &nonce, "mutual", expires).expect("token");
    store_a
        .insert_invite(&invite_nonce_hash(&nonce), InviteMode::Mutual, expires, now)
        .expect("invite");
    store_a
        .bind_token_for_test(&issuer, &token, &b_key, "op-1", now)
        .expect("bind");
    let offered = GrantRef {
        caller: a_node.clone(),
        owner: b_node.clone(),
        grant_id: hex_id("c1"),
    };
    let prepared = store_a
        .prepare_operation(
            &b_node,
            &a_node,
            "op-1",
            InviteMode::Mutual,
            std::slice::from_ref(&offered),
            now,
        )
        .expect("prepare");
    let grants: Vec<GrantRef> = prepared.grants.iter().map(|g| g.grant.clone()).collect();
    assert_eq!(grants.len(), 2);
    let committed = store_a
        .confirm_operation(&b_node, &a_node, "op-1", &grants, "192.168.1.20:5022", now)
        .expect("confirm");
    store_b
        .applicant_prepare_pending(
            "op-1",
            &b_node,
            &b_key,
            &a_node,
            &a_key,
            INITIAL_APPLICANT_ADDRESS,
            InviteMode::Mutual,
            &grants,
            now,
        )
        .expect("b pending");
    store_b
        .applicant_apply_status("op-1", &b_node, &a_node, &committed.grants, now)
        .expect("b apply");
    assert_eq!(store_b.relations_for(&a_node).expect("b rel").len(), 2);
    assert!(
        store_b
            .relations_for(&a_node)
            .expect("b rel")
            .iter()
            .all(|record| record.state == "active")
    );

    MutualFixture {
        _dir: dir,
        a_path,
        b_path,
        issuer,
        applicant,
        a_node,
        b_node,
        grants,
        store_a,
        store_b,
    }
}

fn seed(store: &mut EnrollmentStore, peer: &str, now: u64) {
    store
        .set_peer_address_override(peer, &[OVERRIDE_ADDRESS.to_owned()], now)
        .expect("seed override");
}

fn override_row_count(db: &Path, peer: &str) -> i64 {
    let connection = Connection::open(db).expect("open raw connection");
    connection
        .busy_timeout(Duration::from_secs(5))
        .expect("busy timeout");
    connection
        .query_row(
            "SELECT COUNT(*) FROM peer_dial_addresses WHERE peer = ?1",
            rusqlite::params![peer],
            |row| row.get(0),
        )
        .expect("override row count")
}

#[test]
fn partial_revoke_keeps_override_and_recovery_path_cleans_after_last_edge() {
    let mut fixture = committed_mutual();
    let now = 11_000u64;
    seed(&mut fixture.store_b, &fixture.a_node, now);
    assert_eq!(
        fixture
            .store_b
            .peer_address_override(&fixture.a_node)
            .expect("override"),
        Some(vec![OVERRIDE_ADDRESS.to_owned()])
    );

    // Partial revocation on A: one directed edge is revoked, the reverse edge
    // stays active, so B keeps its local override.
    let revoked = fixture
        .store_a
        .unlink(&fixture.b_node, Some(Direction::Inbound), now + 1)
        .expect("partial unlink");
    assert_eq!(revoked.len(), 1);
    let partial_view = fixture
        .store_a
        .recover_operation(&fixture.b_node, "op-1", now + 2)
        .expect("partial recovery view");
    fixture
        .store_b
        .applicant_apply_recovered_status(
            "op-1",
            &fixture.b_node,
            &fixture.a_node,
            &partial_view.grants,
            now + 2,
        )
        .expect("apply partial recovery");
    let b_relations = fixture
        .store_b
        .relations_for(&fixture.a_node)
        .expect("b rel");
    assert!(b_relations.iter().any(|record| record.state == "active"));
    assert_eq!(
        fixture
            .store_b
            .peer_address_override(&fixture.a_node)
            .expect("override after partial"),
        Some(vec![OVERRIDE_ADDRESS.to_owned()]),
        "partial revocation must keep the local override"
    );

    // Revoke the remaining active edge on A and apply the recovered status on
    // B through the recovery path (recovery.rs): the last active edge is gone,
    // so the override must be removed in the same transaction.
    assert_eq!(
        fixture
            .store_a
            .unlink(&fixture.b_node, None, now + 3)
            .expect("last unlink")
            .len(),
        1
    );
    let revoked_view = fixture
        .store_a
        .recover_operation(&fixture.b_node, "op-1", now + 4)
        .expect("recovery view after last revoke");
    let applied = fixture
        .store_b
        .applicant_apply_recovered_status(
            "op-1",
            &fixture.b_node,
            &fixture.a_node,
            &revoked_view.grants,
            now + 5,
        )
        .expect("apply final recovery");
    assert_eq!(applied.state, GrantState::Revoked);
    let b_relations = fixture
        .store_b
        .relations_for(&fixture.a_node)
        .expect("b rel");
    assert!(b_relations.iter().all(|record| record.state != "active"));
    assert_eq!(
        fixture
            .store_b
            .peer_address_override(&fixture.a_node)
            .expect("override after last edge"),
        None,
        "recovery status path must remove the override when no active edge remains"
    );

    // A late stale committed result must be rejected and must not resurrect
    // the relation or the override.
    let stale_committed: Vec<_> = fixture
        .grants
        .iter()
        .map(|grant| GrantResult {
            grant: grant.clone(),
            state: GrantState::Committed,
        })
        .collect();
    let before_relations = fixture.store_b.relations_for(&fixture.a_node).expect("rel");
    let stale = fixture.store_b.applicant_apply_recovered_status(
        "op-1",
        &fixture.b_node,
        &fixture.a_node,
        &stale_committed,
        now + 6,
    );
    assert!(matches!(stale, Err(EnrollmentError::Conflict(_))));
    assert_eq!(
        fixture.store_b.relations_for(&fixture.a_node).expect("rel"),
        before_relations
    );
    assert_eq!(
        fixture
            .store_b
            .peer_address_override(&fixture.a_node)
            .expect("override after stale"),
        None
    );

    // Restart: cleanup and revoked state persist, no override row remains.
    drop(fixture.store_a);
    drop(fixture.store_b);
    let mut store_b = EnrollmentStore::open(&fixture.b_path).expect("reopen b");
    assert_eq!(
        store_b
            .peer_address_override(&fixture.a_node)
            .expect("override"),
        None
    );
    assert_eq!(override_row_count(&fixture.b_path, &fixture.a_node), 0);
    assert!(
        store_b
            .relations_for(&fixture.a_node)
            .expect("rel")
            .iter()
            .all(|record| record.state == "revoked")
    );

    // Re-enrollment after cleanup starts from the default recorded addresses,
    // never from the removed override.
    let a_key = public_key_openssh(fixture.issuer.keypair().public_key()).expect("a key");
    let b_key = public_key_openssh(fixture.applicant.keypair().public_key()).expect("b key");
    let nonce2 = "b".repeat(32);
    let expires2 = now + 600;
    let token2 =
        sign_invite_token(fixture.issuer.keypair(), &nonce2, "outbound", expires2).expect("token2");
    let mut store_a = EnrollmentStore::open(&fixture.a_path).expect("reopen a");
    store_a
        .insert_invite(
            &invite_nonce_hash(&nonce2),
            InviteMode::Outbound,
            expires2,
            now + 10,
        )
        .expect("invite2");
    store_a
        .bind_token_for_test(&fixture.issuer, &token2, &b_key, "op-2", now + 10)
        .expect("bind2");
    let prepared2 = store_a
        .prepare_operation(
            &fixture.b_node,
            &fixture.a_node,
            "op-2",
            InviteMode::Outbound,
            &[],
            now + 10,
        )
        .expect("prepare2");
    let grants2: Vec<GrantRef> = prepared2
        .grants
        .iter()
        .map(|item| item.grant.clone())
        .collect();
    let committed2 = store_a
        .confirm_operation(
            &fixture.b_node,
            &fixture.a_node,
            "op-2",
            &grants2,
            "192.168.1.10:5022",
            now + 11,
        )
        .expect("confirm2");
    store_b
        .applicant_prepare_pending(
            "op-2",
            &fixture.b_node,
            &b_key,
            &fixture.a_node,
            &a_key,
            REENROLLED_ADDRESS,
            InviteMode::Outbound,
            &grants2,
            now + 11,
        )
        .expect("b pending2");
    store_b
        .applicant_apply_status(
            "op-2",
            &fixture.b_node,
            &fixture.a_node,
            &committed2.grants,
            now + 12,
        )
        .expect("b apply2");
    assert!(
        !store_b
            .relations_for(&fixture.a_node)
            .expect("rel")
            .is_empty()
    );
    let nodes =
        NodeManager::new(Arc::new(Mutex::new(store_b)), &fixture.applicant).expect("node manager");
    let view = nodes
        .node_address_list(&fixture.a_node)
        .expect("address list after re-enrollment");
    assert_eq!(view.source, NodeAddressSource::Default);
    assert!(
        view.addresses.contains(&REENROLLED_ADDRESS.to_owned()),
        "re-enrollment must expose its recorded address: {:?}",
        view.addresses
    );
    assert!(
        !view.addresses.contains(&OVERRIDE_ADDRESS.to_owned()),
        "the removed override must not reappear after re-enrollment: {:?}",
        view.addresses
    );
}

#[test]
fn applicant_apply_status_terminal_clears_override_when_last_edge_is_gone() {
    let mut fixture = committed_mutual();
    let now = 11_000u64;
    seed(&mut fixture.store_b, &fixture.a_node, now);
    let terminal: Vec<_> = fixture
        .grants
        .iter()
        .map(|grant| GrantResult {
            grant: grant.clone(),
            state: GrantState::Revoked,
        })
        .collect();
    let view = fixture
        .store_b
        .applicant_apply_status("op-1", &fixture.b_node, &fixture.a_node, &terminal, now + 1)
        .expect("apply terminal status");
    assert_eq!(view.state, GrantState::Revoked);
    assert!(
        fixture
            .store_b
            .relations_for(&fixture.a_node)
            .expect("rel")
            .iter()
            .all(|record| record.state == "revoked")
    );
    assert_eq!(
        fixture
            .store_b
            .peer_address_override(&fixture.a_node)
            .expect("override"),
        None,
        "applicant_apply_status terminal path must clear the override"
    );
    assert_eq!(override_row_count(&fixture.b_path, &fixture.a_node), 0);
}

#[test]
fn applicant_reject_pending_and_invite_expiry_clear_override_for_last_active_edge() {
    let now = 20_000u64;

    // applicant_reject_pending: the pending operation owns the peer's only
    // active edge, which transitions to expired.
    let dir = tempfile::tempdir().expect("tempdir");
    let local = make_identity(dir.path(), "local");
    let peer_identity = make_identity(dir.path(), "peer");
    let local_node = local.node_id().to_owned();
    let peer = peer_identity.node_id().to_owned();
    let path = dir.path().join("applicant.db");
    nexcab_daemon::storage::create_database(&path, &local_node)
        .expect("create complete v1 database");
    let mut store = EnrollmentStore::open(&path).expect("store");
    store
        .applicant_create_unbound(
            "op-pending",
            &local_node,
            "key",
            &peer,
            INITIAL_APPLICANT_ADDRESS,
            "SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
            "digest",
            InviteMode::Outbound,
            None,
            now,
        )
        .expect("create pending operation");
    {
        let connection = Connection::open(&path).expect("seed connection");
        connection
            .busy_timeout(Duration::from_secs(5))
            .expect("busy timeout");
        connection
            .execute(
                "INSERT INTO relations (peer, direction, state, epoch, grant_id, operation_id) \
                 VALUES (?1, 'outbound', 'active', 3, ?2, 'op-pending')",
                rusqlite::params![peer, hex_id("g1")],
            )
            .expect("seed active relation");
    }
    seed(&mut store, &peer, now);
    store
        .applicant_reject_pending("op-pending", &local_node, GrantState::Expired, now + 1)
        .expect("reject pending");
    let relations = store.relations_for(&peer).expect("relations");
    assert_eq!(relations[0].state, "expired");
    assert_eq!(
        store.peer_address_override(&peer).expect("override"),
        None,
        "applicant_reject_pending must clear the override when no active edge remains"
    );

    // Invite expiry through prepare_operation after the invite deadline:
    // expire_pending moves the operation's active relation to expired.
    let dir = tempfile::tempdir().expect("tempdir");
    let issuer = make_identity(dir.path(), "issuer-exp");
    let applicant = make_identity(dir.path(), "applicant-exp");
    let issuer_node = issuer.node_id().to_owned();
    let applicant_node = applicant.node_id().to_owned();
    let applicant_key = public_key_openssh(applicant.keypair().public_key()).expect("key");
    let expires_at = now + 30;
    let path = dir.path().join("issuer-exp.db");
    nexcab_daemon::storage::create_database(&path, &issuer_node)
        .expect("create complete v1 database");
    let mut store = EnrollmentStore::open(&path).expect("store");
    let nonce = "c".repeat(32);
    let token = sign_invite_token(issuer.keypair(), &nonce, "outbound", expires_at)
        .expect("sign expired invite");
    store
        .insert_invite(
            &invite_nonce_hash(&nonce),
            InviteMode::Outbound,
            expires_at,
            now,
        )
        .expect("invite");
    store
        .bind_token_for_test(&issuer, &token, &applicant_key, "op-exp", now)
        .expect("bind");
    store
        .prepare_operation(
            &applicant_node,
            &issuer_node,
            "op-exp",
            InviteMode::Outbound,
            &[],
            now,
        )
        .expect("prepare expired operation");
    {
        let connection = Connection::open(&path).expect("raw connection");
        connection
            .busy_timeout(Duration::from_secs(5))
            .expect("busy timeout");
        connection
            .execute(
                "UPDATE relations SET state = 'active', epoch = 1 WHERE operation_id = 'op-exp'",
                [],
            )
            .expect("activate relation for expiry test");
    }
    seed(&mut store, &applicant_node, now);
    let expired = store.prepare_operation(
        &applicant_node,
        &issuer_node,
        "op-exp",
        InviteMode::Outbound,
        &[],
        expires_at + 5,
    );
    assert!(matches!(expired, Err(EnrollmentError::Expired)));
    let relations = store.relations_for(&applicant_node).expect("relations");
    assert!(relations.iter().all(|record| record.state == "expired"));
    assert_eq!(
        store
            .peer_address_override(&applicant_node)
            .expect("override"),
        None,
        "invite expiry must clear the override when no active edge remains"
    );
    drop(store);
    let mut reopened = EnrollmentStore::open(&path).expect("reopen");
    assert_eq!(
        reopened
            .peer_address_override(&applicant_node)
            .expect("override after reopen"),
        None
    );
}

#[test]
fn cleanup_delete_failure_rolls_back_relation_and_override_together() {
    let now = 11_000u64;

    // Local unlink path: a failing override DELETE aborts the whole revoke
    // transaction, leaving relations, operation state and override unchanged.
    let mut fixture = committed_mutual();
    seed(&mut fixture.store_b, &fixture.a_node, now);
    {
        let fault = Connection::open(&fixture.b_path).expect("fault connection");
        fault
            .busy_timeout(Duration::from_secs(5))
            .expect("busy timeout");
        fault
            .execute_batch(
                "CREATE TRIGGER fail_override_cleanup BEFORE DELETE ON peer_dial_addresses \
                 BEGIN SELECT RAISE(ABORT, 'override cleanup failure marker'); END;",
            )
            .expect("install fault trigger");
    }
    let failed = fixture.store_b.unlink(&fixture.a_node, None, now + 1);
    assert!(
        failed.is_err(),
        "cleanup failure must fail the unlink: {failed:?}"
    );
    let relations = fixture.store_b.relations_for(&fixture.a_node).expect("rel");
    assert!(
        relations.iter().all(|record| record.state == "active"),
        "relation revocation must roll back with the failed cleanup: {relations:?}"
    );
    assert_eq!(
        fixture
            .store_b
            .operation_view("op-1")
            .expect("operation")
            .state,
        GrantState::Committed
    );
    assert_eq!(
        fixture
            .store_b
            .peer_address_override(&fixture.a_node)
            .expect("override"),
        Some(vec![OVERRIDE_ADDRESS.to_owned()]),
        "override row must remain after the rolled-back transaction"
    );
    assert_eq!(override_row_count(&fixture.b_path, &fixture.a_node), 1);
    {
        let connection = Connection::open(&fixture.b_path).expect("repair connection");
        connection
            .busy_timeout(Duration::from_secs(5))
            .expect("busy timeout");
        connection
            .execute("DROP TRIGGER fail_override_cleanup", [])
            .expect("drop fault trigger");
    }
    assert_eq!(
        fixture
            .store_b
            .unlink(&fixture.a_node, None, now + 2)
            .expect("unlink after repair")
            .len(),
        2
    );
    assert!(
        fixture
            .store_b
            .relations_for(&fixture.a_node)
            .expect("rel after repair")
            .iter()
            .all(|record| record.state == "revoked")
    );
    assert_eq!(
        fixture
            .store_b
            .peer_address_override(&fixture.a_node)
            .expect("override after repair"),
        None
    );

    // Recovery status path: the same failing cleanup rolls back relation,
    // operation and grant-tombstone writes of the recovery transaction.
    let mut fixture = committed_mutual();
    seed(&mut fixture.store_b, &fixture.a_node, now);
    fixture
        .store_a
        .unlink(&fixture.b_node, None, now + 1)
        .expect("revoke both on a");
    let revoked_view = fixture
        .store_a
        .recover_operation(&fixture.b_node, "op-1", now + 2)
        .expect("revoked view");
    {
        let fault = Connection::open(&fixture.b_path).expect("fault connection");
        fault
            .busy_timeout(Duration::from_secs(5))
            .expect("busy timeout");
        fault
            .execute_batch(
                "CREATE TRIGGER fail_override_cleanup BEFORE DELETE ON peer_dial_addresses \
                 BEGIN SELECT RAISE(ABORT, 'override cleanup failure marker'); END;",
            )
            .expect("install fault trigger 2");
    }
    let failed = fixture.store_b.applicant_apply_recovered_status(
        "op-1",
        &fixture.b_node,
        &fixture.a_node,
        &revoked_view.grants,
        now + 3,
    );
    assert!(
        failed.is_err(),
        "cleanup failure must fail the recovery status apply: {failed:?}"
    );
    let relations = fixture.store_b.relations_for(&fixture.a_node).expect("rel");
    assert!(
        relations.iter().all(|record| record.state == "active"),
        "recovery relation updates must roll back with the failed cleanup: {relations:?}"
    );
    assert_eq!(
        fixture
            .store_b
            .operation_view("op-1")
            .expect("operation")
            .state,
        GrantState::Committed
    );
    {
        let connection = Connection::open(&fixture.b_path).expect("tombstone check");
        let count: i64 = connection
            .query_row(
                "SELECT COUNT(*) FROM grant_tombstones WHERE operation_id = 'op-1'",
                [],
                |row| row.get(0),
            )
            .expect("tombstones");
        assert_eq!(count, 0, "recovery tombstones must roll back with cleanup");
    }
    assert_eq!(
        fixture
            .store_b
            .peer_address_override(&fixture.a_node)
            .expect("override"),
        Some(vec![OVERRIDE_ADDRESS.to_owned()])
    );
    {
        let connection = Connection::open(&fixture.b_path).expect("repair connection");
        connection
            .busy_timeout(Duration::from_secs(5))
            .expect("busy timeout");
        connection
            .execute("DROP TRIGGER fail_override_cleanup", [])
            .expect("drop fault trigger 2");
    }
    fixture
        .store_b
        .applicant_apply_recovered_status(
            "op-1",
            &fixture.b_node,
            &fixture.a_node,
            &revoked_view.grants,
            now + 4,
        )
        .expect("recovery apply after repair");
    assert!(
        fixture
            .store_b
            .relations_for(&fixture.a_node)
            .expect("rel after repair")
            .iter()
            .all(|record| record.state == "revoked")
    );
    assert_eq!(
        fixture
            .store_b
            .peer_address_override(&fixture.a_node)
            .expect("override after repair"),
        None
    );
    assert_eq!(override_row_count(&fixture.b_path, &fixture.a_node), 0);
}

#[test]
fn prepare_preserves_existing_relations_and_override_until_commit() {
    let now = 12_000u64;

    // applicant_prepare_pending: prepared pending relations are inserted only
    // for missing edges; existing active edges stay active with their original
    // grant/operation and the override remains until an authoritative commit.
    let mut fixture = committed_mutual();
    seed(&mut fixture.store_b, &fixture.a_node, now);
    let a_key = public_key_openssh(fixture.issuer.keypair().public_key()).expect("a key");
    let b_key = public_key_openssh(fixture.applicant.keypair().public_key()).expect("b key");
    let before_relations = fixture
        .store_b
        .relations_for(&fixture.a_node)
        .expect("relations before");
    let before_override = fixture
        .store_b
        .peer_address_override(&fixture.a_node)
        .expect("override before");
    let new_grants = vec![
        GrantRef {
            caller: fixture.a_node.clone(),
            owner: fixture.b_node.clone(),
            grant_id: hex_id("d1"),
        },
        GrantRef {
            caller: fixture.b_node.clone(),
            owner: fixture.a_node.clone(),
            grant_id: hex_id("d2"),
        },
    ];
    fixture
        .store_b
        .applicant_prepare_pending(
            "op-reenroll",
            &fixture.b_node,
            &b_key,
            &fixture.a_node,
            &a_key,
            REENROLLED_ADDRESS,
            InviteMode::Mutual,
            &new_grants,
            now + 1,
        )
        .expect("prepare re-enrollment");
    let relations = fixture.store_b.relations_for(&fixture.a_node).expect("rel");
    assert_eq!(relations, before_relations);
    assert!(relations.iter().all(|record| record.state == "active"));
    assert_eq!(
        fixture
            .store_b
            .peer_address_override(&fixture.a_node)
            .expect("override after prepare"),
        before_override,
        "prepare must not downgrade existing active edges or clear the override"
    );

    // applicant_record_response: same insert-only behavior via the recorded
    // response path.
    let dir = tempfile::tempdir().expect("tempdir");
    let local = make_identity(dir.path(), "local");
    let peer_identity = make_identity(dir.path(), "peer");
    let local_node = local.node_id().to_owned();
    let peer = peer_identity.node_id().to_owned();
    let path = dir.path().join("record.db");
    nexcab_daemon::storage::create_database(&path, &local_node)
        .expect("create complete v1 database");
    {
        let connection = Connection::open(&path).expect("seed connection");
        connection
            .busy_timeout(Duration::from_secs(5))
            .expect("busy timeout");
        connection
            .execute(
                "INSERT INTO relations (peer, direction, state, epoch, grant_id, operation_id) \
                 VALUES (?1, 'outbound', 'active', 4, ?2, 'op-old')",
                rusqlite::params![peer, hex_id("e1")],
            )
            .expect("seed active outbound relation");
    }
    let mut store = EnrollmentStore::open(&path).expect("store");
    seed(&mut store, &peer, now);
    let before_override = store.peer_address_override(&peer).expect("override");
    store
        .applicant_begin(
            "op-response",
            &local_node,
            "local-key",
            &peer,
            "peer-key",
            INITIAL_APPLICANT_ADDRESS,
            InviteMode::Outbound,
            &[],
            now + 1,
        )
        .expect("applicant begin");
    let response_grants = vec![GrantRef {
        caller: local_node.clone(),
        owner: peer.clone(),
        grant_id: hex_id("e2"),
    }];
    store
        .applicant_record_response("op-response", &local_node, &peer, &response_grants, now + 2)
        .expect("record response");
    let relations = store.relations_for(&peer).expect("relations");
    assert_eq!(relations.len(), 1);
    assert_eq!(relations[0].state, "active");
    assert_eq!(relations[0].epoch, 4);
    assert_eq!(relations[0].grant_id, hex_id("e1"));
    assert_eq!(relations[0].operation_id, "op-old");
    assert_eq!(
        store.peer_address_override(&peer).expect("override"),
        before_override,
        "prepare/record response must not overwrite existing relations or clear override"
    );
}
