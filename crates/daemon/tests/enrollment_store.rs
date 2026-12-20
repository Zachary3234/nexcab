//! CAB-009 enrollment persistence, concurrency and recovery tests.

use std::path::Path;
use std::sync::{Arc, Barrier};
use std::thread;

use nexcab_daemon::enrollment::{
    EnrollmentError, EnrollmentStore, GrantRef, GrantResult, GrantState, InviteMode,
};
use nexcab_daemon::identity::Identity;
use nexcab_daemon::storage::{
    MIGRATIONS, Migration, MigrationContract, StorageError, migrate, open_database, schema_version,
};
use nexcab_transport::{invite_nonce_hash, public_key_openssh, sign_invite_token};
use rusqlite::Connection;

fn hex_id(prefix: &str) -> String {
    let mut value = String::from(prefix);
    while value.len() < 64 {
        value.push('a');
    }
    value.truncate(64);
    value
}

fn make_identity(dir: &Path, name: &str) -> Identity {
    let path = dir.join(name);
    Identity::load_or_create(&path).expect("identity")
}

#[test]
fn v1_database_migrates_to_v2_and_keeps_directory_rows() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("nexcab.db");
    {
        let connection = Connection::open(&path).expect("open");
        connection
            .execute_batch(
                "PRAGMA foreign_keys = ON;\
                 CREATE TABLE directory_snapshots (\
                   node_id TEXT PRIMARY KEY NOT NULL,\
                   node_name TEXT NOT NULL,\
                   version INTEGER NOT NULL,\
                   snapshot BLOB NOT NULL\
                 );\
                 INSERT INTO directory_snapshots VALUES ('a','A',1,X'00');\
                 PRAGMA user_version = 1;",
            )
            .expect("v1 fixture");
    }
    let store = EnrollmentStore::open(&path).expect("open/migrate v2");
    drop(store);
    let connection = Connection::open(&path).expect("reopen");
    assert_eq!(schema_version(&connection).expect("version"), 5);
    let (name, version): (String, i64) = connection
        .query_row(
            "SELECT node_name, version FROM directory_snapshots WHERE node_id = 'a'",
            [],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .expect("v1 row preserved");
    assert_eq!((name.as_str(), version), ("A", 1));
    let tables: i64 = connection
        .query_row(
            "SELECT COUNT(*) FROM main.sqlite_schema WHERE type='table' AND name IN \
             ('peers','relations','invites','enrollment_operations','grant_tombstones')",
            [],
            |row| row.get(0),
        )
        .expect("v2 tables");
    assert_eq!(tables, 5);
}

#[test]
fn v2_contract_failure_rolls_back_migration_without_partial_tables() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("nexcab.db");
    let mut connection = Connection::open(&path).expect("open");
    connection
        .execute_batch("PRAGMA foreign_keys = ON;")
        .expect("fk");
    let applied = migrate(&mut connection, &MIGRATIONS[..1]).expect("v1");
    assert_eq!(applied, 1);
    let broken = Migration {
        version: 2,
        name: "broken_v2",
        sql: "CREATE TABLE peers (node_id TEXT PRIMARY KEY NOT NULL);",
        contract: MigrationContract::EnrollmentV2,
    };
    let error = migrate(&mut connection, &[MIGRATIONS[0], broken]).expect_err("must fail");
    assert!(matches!(error, StorageError::IncompatibleSchema { .. }));
    assert_eq!(schema_version(&connection).expect("version"), 1);
    let peers: i64 = connection
        .query_row(
            "SELECT COUNT(*) FROM main.sqlite_schema WHERE name = 'peers'",
            [],
            |row| row.get(0),
        )
        .expect("catalog");
    assert_eq!(
        peers, 0,
        "failed v2 migration must roll back table creation"
    );
    let store = EnrollmentStore::open(&path).expect("real migration after rollback");
    drop(store);
    let _ = open_database(&path).expect("reopen v2");
}

#[test]
fn concurrent_bind_same_nonce_has_single_winner() {
    let dir = tempfile::tempdir().expect("tempdir");
    let db_path = dir.path().join("nexcab.db");
    let issuer_dir = dir.path().join("issuer");
    let issuer = make_identity(dir.path(), "issuer");
    let applicant_a = make_identity(dir.path(), "applicant-a");
    let applicant_b = make_identity(dir.path(), "applicant-b");
    let now = 1_000u64;
    let expires_at = now + 600;
    let nonce = "11111111111111111111111111111111";
    let token =
        sign_invite_token(issuer.keypair(), nonce, "outbound", expires_at).expect("sign token");
    {
        let mut store = EnrollmentStore::open(&db_path).expect("open");
        store
            .insert_invite(
                &invite_nonce_hash(nonce),
                InviteMode::Outbound,
                expires_at,
                now,
            )
            .expect("insert invite");
    }
    let key_a = public_key_openssh(applicant_a.keypair().public_key()).expect("key a");
    let key_b = public_key_openssh(applicant_b.keypair().public_key()).expect("key b");

    let barrier = Arc::new(Barrier::new(2));
    let handles: Vec<_> = [
        (db_path.clone(), key_a, "op-a"),
        (db_path.clone(), key_b, "op-b"),
    ]
    .into_iter()
    .map(|(path, key, op)| {
        let token = token.clone();
        let issuer_dir = issuer_dir.clone();
        let barrier = barrier.clone();
        thread::spawn(move || {
            let issuer = Identity::load_or_create(&issuer_dir).expect("issuer identity");
            let mut store = EnrollmentStore::open(&path).expect("open");
            barrier.wait();
            let result = store.bind_token_for_test(&issuer, &token, &key, op, now);
            (op, result)
        })
    })
    .collect();

    let mut winners = Vec::new();
    let mut losers = Vec::new();
    for handle in handles {
        let (op, result) = handle.join().expect("thread");
        match result {
            Ok(()) => winners.push(op),
            Err(error) => losers.push((op, error)),
        }
    }
    assert_eq!(winners.len(), 1, "exactly one concurrent bind wins");
    assert_eq!(losers.len(), 1, "the other bind is rejected");
    assert!(matches!(
        losers[0].1,
        EnrollmentError::Conflict(_) | EnrollmentError::Expired
    ));
    let mut store = EnrollmentStore::open(&db_path).expect("open");
    assert!(store.operation_view(winners[0]).is_ok());
    let loser_op = if winners[0] == "op-a" { "op-b" } else { "op-a" };
    assert!(matches!(
        store.operation_view(loser_op),
        Err(EnrollmentError::NotFound)
    ));
    assert_eq!(
        store
            .invite_state(&invite_nonce_hash(nonce))
            .expect("invite state")
            .as_deref(),
        Some("consumed")
    );
}

#[test]
fn lost_response_restart_recovery_keeps_per_edge_state_and_activates_local_edge() {
    let dir = tempfile::tempdir().expect("tempdir");
    let issuer_store_path = dir.path().join("issuer.db");
    let applicant_store_path = dir.path().join("applicant.db");
    let issuer = make_identity(dir.path(), "issuer");
    let applicant = make_identity(dir.path(), "applicant");
    let issuer_node = issuer.node_id().to_owned();
    let applicant_node = applicant.node_id().to_owned();
    let applicant_key =
        public_key_openssh(applicant.keypair().public_key()).expect("applicant key");
    let issuer_key = public_key_openssh(issuer.keypair().public_key()).expect("issuer key");

    let now = 2_000u64;
    let expires_at = now + 30;
    let after_expiry = expires_at + 5;
    let nonce = "22222222222222222222222222222222";
    let token = sign_invite_token(issuer.keypair(), nonce, "mutual", expires_at).expect("token");

    {
        let mut issuer_store = EnrollmentStore::open(&issuer_store_path).expect("issuer store");
        issuer_store
            .insert_invite(
                &invite_nonce_hash(nonce),
                InviteMode::Mutual,
                expires_at,
                now,
            )
            .expect("invite");
    }
    // Applicant generates its own edge (caller=issuer, owner=applicant).
    let applicant_grant = GrantRef {
        caller: issuer_node.clone(),
        owner: applicant_node.clone(),
        grant_id: hex_id("b1"),
    };
    {
        let mut applicant_store =
            EnrollmentStore::open(&applicant_store_path).expect("applicant store");
        applicant_store
            .applicant_begin(
                "op-1",
                &applicant_node,
                &applicant_key,
                &issuer_node,
                &issuer_key,
                "127.0.0.1:5022",
                InviteMode::Mutual,
                std::slice::from_ref(&applicant_grant),
                now,
            )
            .expect("applicant begin");
        applicant_store
            .bind_token_for_test(&issuer, &token, &applicant_key, "op-1", now)
            .expect_err("applicant store has no invite");
    }
    {
        let mut issuer_store = EnrollmentStore::open(&issuer_store_path).expect("issuer store");
        issuer_store
            .bind_token_for_test(&issuer, &token, &applicant_key, "op-1", now)
            .expect("bind");
        let prepared = issuer_store
            .prepare_operation(
                &applicant_node,
                &issuer_node,
                "op-1",
                InviteMode::Mutual,
                std::slice::from_ref(&applicant_grant),
                now,
            )
            .expect("prepare");
        assert_eq!(prepared.state, GrantState::Pending);
        let refs: Vec<GrantRef> = prepared.grants.iter().map(|g| g.grant.clone()).collect();
        assert_eq!(refs.len(), 2);
        // Applicant receives response and records pending local relations.
        let applicant_store_path = applicant_store_path.clone();
        let applicant_node2 = applicant_node.clone();
        let issuer_node2 = issuer_node.clone();
        let refs2 = refs.clone();
        thread::spawn(move || {
            let mut applicant_store =
                EnrollmentStore::open(&applicant_store_path).expect("applicant store");
            applicant_store
                .applicant_record_response("op-1", &applicant_node2, &issuer_node2, &refs2, now)
                .expect("record response");
        })
        .join()
        .expect("join");
        // Issuer commits, but the response is "lost": applicant never applies
        // the committed status and then both sides restart.
        let committed = issuer_store
            .confirm_operation(
                &applicant_node,
                &issuer_node,
                "op-1",
                &refs,
                "192.168.1.10:5022",
                now + 1,
            )
            .expect("confirm commit");
        assert_eq!(committed.state, GrantState::Committed);
        assert_eq!(
            issuer_store
                .relations_for(&applicant_node)
                .expect("relations")
                .len(),
            2
        );
        for relation in issuer_store
            .relations_for(&applicant_node)
            .expect("relations")
        {
            assert_eq!(relation.state, "active");
        }
    }

    // Restart both stores after token expiry. Applicant's local relations are
    // still pending (no active authorization from disk alone).
    let mut applicant_store =
        EnrollmentStore::open(&applicant_store_path).expect("reopen applicant");
    let pending_relations = applicant_store
        .relations_for(&issuer_node)
        .expect("applicant relations");
    assert!(
        pending_relations.iter().all(|r| r.state == "pending"),
        "local pending relations must not become active on restart"
    );
    let mut issuer_store = EnrollmentStore::open(&issuer_store_path).expect("reopen issuer");
    // Committed issuer operation stays recoverable after token expiry.
    let recovered = issuer_store
        .recover_operation(&applicant_node, "op-1", after_expiry)
        .expect("issuer recovery");
    assert_eq!(recovered.state, GrantState::Committed);
    for item in &recovered.grants {
        assert_eq!(item.state, GrantState::Committed);
    }
    // Unbound operation/id is rejected.
    assert!(matches!(
        issuer_store.recover_operation(&applicant_node, "missing", after_expiry),
        Err(EnrollmentError::NotFound)
    ));
    assert!(matches!(
        issuer_store.recover_operation(
            "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
            "op-1",
            after_expiry
        ),
        Err(EnrollmentError::IdentityMismatch)
    ));
    // Applicant applies the recovered committed status and only then activates
    // its local relations.
    let applied = applicant_store
        .applicant_apply_status(
            "op-1",
            &applicant_node,
            &issuer_node,
            &recovered.grants,
            after_expiry,
        )
        .expect("apply recovered status");
    assert_eq!(applied.state, GrantState::Committed);
    let active = applicant_store
        .relations_for(&issuer_node)
        .expect("applicant relations");
    assert_eq!(active.len(), 2);
    assert!(active.iter().all(|r| r.state == "active"));
    assert!(active.iter().any(|r| r.direction.as_str() == "outbound"));
    assert!(active.iter().any(|r| r.direction.as_str() == "inbound"));
    assert_eq!(
        issuer_store
            .peer_key(&applicant_node)
            .expect("peer key")
            .as_deref(),
        Some(applicant_key.as_str())
    );
    // Grant IDs are shared across both sides and differ per direction.
    assert_ne!(active[0].grant_id, active[1].grant_id);
    let issuer_relations = issuer_store
        .relations_for(&applicant_node)
        .expect("issuer relations");
    for relation in &issuer_relations {
        let matching = active
            .iter()
            .find(|local| local.grant_id == relation.grant_id)
            .expect("shared grant id across sides");
        assert_ne!(matching.direction.as_str(), relation.direction.as_str());
    }
}

#[test]
fn expired_uncommitted_operation_terminates_expired_without_active_edges() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("issuer.db");
    let issuer = make_identity(dir.path(), "issuer");
    let applicant = make_identity(dir.path(), "applicant");
    let issuer_node = issuer.node_id().to_owned();
    let applicant_node = applicant.node_id().to_owned();
    let applicant_key = public_key_openssh(applicant.keypair().public_key()).expect("key");
    let now = 3_000u64;
    let expires_at = now + 10;
    let nonce = "33333333333333333333333333333333";
    let token = sign_invite_token(issuer.keypair(), nonce, "outbound", expires_at).expect("token");
    let mut store = EnrollmentStore::open(&path).expect("store");
    store
        .insert_invite(
            &invite_nonce_hash(nonce),
            InviteMode::Outbound,
            expires_at,
            now,
        )
        .expect("invite");
    store
        .bind_token_for_test(&issuer, &token, &applicant_key, "op-exp", now)
        .expect("bind");
    let prepared = store
        .prepare_operation(
            &applicant_node,
            &issuer_node,
            "op-exp",
            InviteMode::Outbound,
            &[],
            now,
        )
        .expect("prepare");
    let refs: Vec<GrantRef> = prepared.grants.iter().map(|g| g.grant.clone()).collect();
    drop(store);
    let mut store = EnrollmentStore::open(&path).expect("reopen");
    let error = store
        .confirm_operation(
            &applicant_node,
            &issuer_node,
            "op-exp",
            &refs,
            "",
            expires_at + 1,
        )
        .expect_err("expired confirm");
    assert!(matches!(error, EnrollmentError::Expired));
    let view = store.operation_view("op-exp").expect("view");
    assert_eq!(view.state, GrantState::Expired);
    assert!(view.grants.iter().all(|g| g.state == GrantState::Expired));
    let relations = store.relations_for(&applicant_node).expect("relations");
    assert!(relations.iter().all(|r| r.state == "expired"));
    // Recovery after expiry reports expired and never grants committed edges.
    let recovered = store
        .recover_operation(&applicant_node, "op-exp", expires_at + 5)
        .expect("recover expired");
    assert_eq!(recovered.state, GrantState::Expired);
    assert!(
        recovered
            .grants
            .iter()
            .all(|g| g.state == GrantState::Expired)
    );
    // Unbound invite with expired token is rejected at bind.
    let nonce2 = "44444444444444444444444444444444";
    let token2 = sign_invite_token(issuer.keypair(), nonce2, "outbound", expires_at).expect("t2");
    store
        .insert_invite(
            &invite_nonce_hash(nonce2),
            InviteMode::Outbound,
            expires_at,
            now,
        )
        .expect("invite2");
    assert!(matches!(
        store.bind_token_for_test(
            &issuer,
            &token2,
            &applicant_key,
            "op-unbound",
            expires_at + 1
        ),
        Err(EnrollmentError::InvalidToken(_))
    ));
}

fn state_of(view: &nexcab_daemon::enrollment::OperationView, grant_id: &str) -> Option<GrantState> {
    view.grants
        .iter()
        .find(|g| g.grant.grant_id == grant_id)
        .map(|g| g.state)
}

#[test]
fn r2_single_edge_revoke_recovery_rebuild_stale_result_and_restart() {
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
    let expires = now + 30;
    let after_expiry = expires + 5;
    let mut store_a = EnrollmentStore::open(&a_path).expect("store a");
    let mut store_b = EnrollmentStore::open(&b_path).expect("store b");

    // Mutual operation op-1: applicant B offers edge A->B; issuer A generates B->A.
    let nonce1 = "5".repeat(32);
    let token1 = sign_invite_token(issuer.keypair(), &nonce1, "mutual", expires).expect("token1");
    store_a
        .insert_invite(
            &invite_nonce_hash(&nonce1),
            InviteMode::Mutual,
            expires,
            now,
        )
        .expect("invite1");
    store_a
        .bind_token_for_test(&issuer, &token1, &b_key, "op-1", now)
        .expect("bind1");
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
        .expect("prepare1");
    let grants1: Vec<GrantRef> = prepared.grants.iter().map(|g| g.grant.clone()).collect();
    let grants1_refs = grants1.clone();
    assert_eq!(grants1.len(), 2);
    let g_ba = grants1
        .iter()
        .find(|g| g.caller == b_node && g.owner == a_node)
        .expect("B->A grant")
        .clone();
    let g_ab = grants1
        .iter()
        .find(|g| g.caller == a_node && g.owner == b_node)
        .expect("A->B grant")
        .clone();
    assert_ne!(g_ba.grant_id, g_ab.grant_id);
    let committed1 = store_a
        .confirm_operation(&b_node, &a_node, "op-1", &grants1, "192.168.1.20:5022", now)
        .expect("confirm1");
    assert_eq!(committed1.state, GrantState::Committed);
    store_b
        .applicant_prepare_pending(
            "op-1",
            &b_node,
            &b_key,
            &a_node,
            &a_key,
            "127.0.0.1:5023",
            InviteMode::Mutual,
            &grants1,
            now,
        )
        .expect("b pending1");
    let initial_status: Vec<_> = committed1.grants.clone();
    let b_view = store_b
        .applicant_apply_status("op-1", &b_node, &a_node, &initial_status, now)
        .expect("b apply1");
    assert_eq!(b_view.state, GrantState::Committed);
    let initial_a = store_a.relations_for(&b_node).expect("initial a");
    let initial_b = store_b.relations_for(&a_node).expect("initial b");
    assert_eq!(initial_a.len(), 2);
    assert_eq!(initial_b.len(), 2);
    println!(
        "R2_STEP initial: A={} B={}",
        initial_a
            .iter()
            .map(|r| format!("{}:{}:{}", r.direction.as_str(), r.state, &r.grant_id[..8]))
            .collect::<Vec<_>>()
            .join(","),
        initial_b
            .iter()
            .map(|r| format!("{}:{}:{}", r.direction.as_str(), r.state, &r.grant_id[..8]))
            .collect::<Vec<_>>()
            .join(",")
    );

    // 1. Revoke one edge of the mutual relation on the owner/issuer side:
    //    B->A edge (A inbound) is revoked; reverse A->B stays active.
    let revoked = store_a
        .unlink(
            &b_node,
            Some(nexcab_daemon::enrollment::Direction::Inbound),
            now + 1,
        )
        .expect("unlink inbound");
    assert_eq!(revoked.len(), 1);
    assert_eq!(revoked[0].grant_id, g_ba.grant_id);
    let a_relations = store_a.relations_for(&b_node).expect("a rel");
    assert_eq!(
        a_relations
            .iter()
            .find(|r| r.direction.as_str() == "inbound")
            .unwrap()
            .state,
        "revoked"
    );
    assert_eq!(
        a_relations
            .iter()
            .find(|r| r.direction.as_str() == "outbound")
            .unwrap()
            .state,
        "active"
    );
    let old_view_a = store_a
        .recover_operation(&b_node, "op-1", after_expiry)
        .expect("recover after revoke");
    assert_eq!(
        state_of(&old_view_a, &g_ba.grant_id),
        Some(GrantState::Revoked)
    );
    assert_eq!(
        state_of(&old_view_a, &g_ab.grant_id),
        Some(GrantState::Committed)
    );
    assert_eq!(old_view_a.state, GrantState::Committed);
    println!(
        "R2_STEP revoked_one_edge: B->A={:?} A->B={:?} reverse_active=true",
        state_of(&old_view_a, &g_ba.grant_id),
        state_of(&old_view_a, &g_ab.grant_id)
    );

    // 2. Recovery applies per-edge current state to applicant B: revoked edge
    //    stays revoked, reverse edge stays active.
    let b_after_revoke = store_b
        .applicant_apply_status("op-1", &b_node, &a_node, &old_view_a.grants, now + 2)
        .expect("b apply recovered revoke");
    assert_eq!(
        state_of(&b_after_revoke, &g_ba.grant_id),
        Some(GrantState::Revoked)
    );
    assert_eq!(
        state_of(&b_after_revoke, &g_ab.grant_id),
        Some(GrantState::Committed)
    );
    let b_rel = store_b.relations_for(&a_node).expect("b rel");
    assert_eq!(
        b_rel
            .iter()
            .find(|r| r.direction.as_str() == "outbound")
            .unwrap()
            .state,
        "revoked"
    );
    assert_eq!(
        b_rel
            .iter()
            .find(|r| r.direction.as_str() == "inbound")
            .unwrap()
            .state,
        "active"
    );

    // 3. A stale pre-revoke committed result must not revive the revoked edge.
    let stale_committed: Vec<_> = grants1
        .iter()
        .map(|g| GrantResult {
            grant: g.clone(),
            state: GrantState::Committed,
        })
        .collect();
    let before_stale = (
        store_b.relations_for(&a_node).unwrap(),
        store_b.operation_view("op-1").unwrap(),
    );
    let stale_pre =
        store_b.applicant_apply_status("op-1", &b_node, &a_node, &stale_committed, now + 3);
    assert!(
        matches!(stale_pre, Err(EnrollmentError::Conflict(_))),
        "stale committed result must be rejected without reviving revoked authorization: {stale_pre:?}"
    );
    assert_eq!(
        (
            store_b.relations_for(&a_node).unwrap(),
            store_b.operation_view("op-1").unwrap()
        ),
        before_stale,
        "rejected stale result must not change state"
    );

    // 4. Restart both stores and verify revoked/reverse edge state persists.
    drop(store_a);
    drop(store_b);
    let mut store_a = EnrollmentStore::open(&a_path).expect("reopen a");
    let mut store_b = EnrollmentStore::open(&b_path).expect("reopen b");
    let recovered_restart = store_a
        .recover_operation(&b_node, "op-1", after_expiry)
        .expect("recover after restart");
    assert_eq!(
        state_of(&recovered_restart, &g_ba.grant_id),
        Some(GrantState::Revoked)
    );
    assert_eq!(
        state_of(&recovered_restart, &g_ab.grant_id),
        Some(GrantState::Committed)
    );
    let b_restart = store_b
        .applicant_apply_status("op-1", &b_node, &a_node, &recovered_restart.grants, now + 4)
        .expect("apply after restart");
    assert_eq!(
        state_of(&b_restart, &g_ba.grant_id),
        Some(GrantState::Revoked)
    );
    assert_eq!(
        state_of(&b_restart, &g_ab.grant_id),
        Some(GrantState::Committed)
    );
    println!(
        "R2_STEP restart_after_revoke: old_revoked_edge_still_revoked=true reverse_active=true"
    );

    // 5. Rebuild the revoked B->A edge with a new outbound operation op-2/new grant.
    let nonce2 = "6".repeat(32);
    let token2 = sign_invite_token(issuer.keypair(), &nonce2, "outbound", expires).expect("token2");
    store_a
        .insert_invite(
            &invite_nonce_hash(&nonce2),
            InviteMode::Outbound,
            expires,
            now + 5,
        )
        .expect("invite2");
    store_a
        .bind_token_for_test(&issuer, &token2, &b_key, "op-2", now + 5)
        .expect("bind2");
    let prepared2 = store_a
        .prepare_operation(&b_node, &a_node, "op-2", InviteMode::Outbound, &[], now + 5)
        .expect("prepare2");
    let grants2: Vec<GrantRef> = prepared2.grants.iter().map(|g| g.grant.clone()).collect();
    assert_eq!(grants2.len(), 1);
    let g_ba2 = grants2[0].clone();
    assert_ne!(g_ba2.grant_id, g_ba.grant_id);
    let committed2 = store_a
        .confirm_operation(
            &b_node,
            &a_node,
            "op-2",
            &grants2,
            "192.168.1.20:5022",
            now + 6,
        )
        .expect("confirm2");
    assert_eq!(committed2.state, GrantState::Committed);
    let a_rel_after_rebuild = store_a.relations_for(&b_node).expect("a rel rebuild");
    let inbound_new = a_rel_after_rebuild
        .iter()
        .find(|r| r.direction.as_str() == "inbound")
        .expect("a inbound");
    let outbound_reverse = a_rel_after_rebuild
        .iter()
        .find(|r| r.direction.as_str() == "outbound")
        .expect("a outbound");
    assert_eq!(inbound_new.state, "active");
    assert_eq!(inbound_new.grant_id, g_ba2.grant_id);
    assert_eq!(outbound_reverse.state, "active");
    assert_eq!(outbound_reverse.grant_id, g_ab.grant_id);
    assert_eq!(outbound_reverse.operation_id, "op-1");
    assert!(inbound_new.epoch > outbound_reverse.epoch);

    // Applicant B records/activates rebuilt edge; reverse edge untouched.
    store_b
        .applicant_prepare_pending(
            "op-2",
            &b_node,
            &b_key,
            &a_node,
            &a_key,
            "127.0.0.1:5023",
            InviteMode::Outbound,
            &grants2,
            now + 6,
        )
        .expect("b pending2");
    let rebuilt_view = store_b
        .applicant_apply_status("op-2", &b_node, &a_node, &committed2.grants, now + 6)
        .expect("b apply2");
    assert_eq!(rebuilt_view.state, GrantState::Committed);
    let b_rel_rebuilt = store_b.relations_for(&a_node).expect("b rel rebuild");
    let b_out_new = b_rel_rebuilt
        .iter()
        .find(|r| r.direction.as_str() == "outbound")
        .expect("b outbound");
    let b_in_reverse = b_rel_rebuilt
        .iter()
        .find(|r| r.direction.as_str() == "inbound")
        .expect("b inbound");
    assert_eq!(b_out_new.state, "active");
    assert_eq!(b_out_new.grant_id, g_ba2.grant_id);
    assert_eq!(b_in_reverse.state, "active");
    assert_eq!(b_in_reverse.grant_id, g_ab.grant_id);
    assert_eq!(b_in_reverse.operation_id, "op-1");
    println!(
        "R2_STEP rebuilt_edge: new_grant={} old_grant_revoked={} reverse_grant_active={}",
        &g_ba2.grant_id[..8],
        state_of(&old_view_a, &g_ba.grant_id)
            .map(|s| s.as_str())
            .unwrap_or("?"),
        &g_ab.grant_id[..8]
    );

    // 6. Apply the old operation op-1 result AFTER rebuilding:
    //    (a) truthful current old result does not disturb the new/reverse edges;
    //    (b) stale committed old result is rejected and cannot revive old grant.
    let after_truthful_old = store_b
        .applicant_apply_status("op-1", &b_node, &a_node, &old_view_a.grants, now + 7)
        .expect("apply old truthful after rebuild");
    assert_eq!(
        state_of(&after_truthful_old, &g_ba.grant_id),
        Some(GrantState::Revoked)
    );
    assert_eq!(
        state_of(&after_truthful_old, &g_ab.grant_id),
        Some(GrantState::Committed)
    );
    let b_rel_after_old = store_b.relations_for(&a_node).expect("b rel old");
    assert_eq!(
        b_rel_after_old
            .iter()
            .find(|r| r.direction.as_str() == "outbound")
            .unwrap()
            .grant_id,
        g_ba2.grant_id
    );
    assert_eq!(
        b_rel_after_old
            .iter()
            .find(|r| r.direction.as_str() == "inbound")
            .unwrap()
            .grant_id,
        g_ab.grant_id
    );
    let before_stale_after_rebuild = (
        store_b.relations_for(&a_node).unwrap(),
        store_b.operation_view("op-1").unwrap(),
        store_b.operation_view("op-2").unwrap(),
    );
    let stale_after =
        store_b.applicant_apply_status("op-1", &b_node, &a_node, &stale_committed, now + 8);
    assert!(
        matches!(stale_after, Err(EnrollmentError::Conflict(_))),
        "stale old result after rebuild must be rejected: {stale_after:?}"
    );
    assert_eq!(
        (
            store_b.relations_for(&a_node).unwrap(),
            store_b.operation_view("op-1").unwrap(),
            store_b.operation_view("op-2").unwrap()
        ),
        before_stale_after_rebuild,
        "stale old result after rebuild must not change new/reverse edges or old operation"
    );
    // Reconfirming old op-1 on issuer must not touch rebuilt/reverse relations.
    let a_before_old = store_a.relations_for(&b_node).expect("a rel");
    let old_reconfirm = store_a
        .confirm_operation(&b_node, &a_node, "op-1", &grants1_refs, "", now + 8)
        .expect("old idempotent confirm");
    assert_eq!(
        state_of(&old_reconfirm, &g_ba.grant_id),
        Some(GrantState::Revoked)
    );
    assert_eq!(
        state_of(&old_reconfirm, &g_ab.grant_id),
        Some(GrantState::Committed)
    );
    assert_eq!(store_a.relations_for(&b_node).unwrap(), a_before_old);

    // 7. Final restart: old grant never active, new grant and reverse edge persist.
    drop(store_a);
    drop(store_b);
    let mut store_a = EnrollmentStore::open(&a_path).expect("final reopen a");
    let mut store_b = EnrollmentStore::open(&b_path).expect("final reopen b");
    let final_a = store_a.relations_for(&b_node).expect("final a");
    let final_b = store_b.relations_for(&a_node).expect("final b");
    assert!(final_a.iter().all(|r| r.state == "active"));
    assert!(final_b.iter().all(|r| r.state == "active"));
    assert_eq!(
        final_a
            .iter()
            .find(|r| r.direction.as_str() == "inbound")
            .unwrap()
            .grant_id,
        g_ba2.grant_id
    );
    assert_eq!(
        final_b
            .iter()
            .find(|r| r.direction.as_str() == "outbound")
            .unwrap()
            .grant_id,
        g_ba2.grant_id
    );
    for rel in final_a.iter().chain(final_b.iter()) {
        assert_ne!(
            rel.grant_id, g_ba.grant_id,
            "revoked old B->A grant must never become active again"
        );
    }
    assert_eq!(
        final_a
            .iter()
            .find(|r| r.direction.as_str() == "outbound")
            .unwrap()
            .grant_id,
        g_ab.grant_id
    );
    assert_eq!(
        final_b
            .iter()
            .find(|r| r.direction.as_str() == "inbound")
            .unwrap()
            .grant_id,
        g_ab.grant_id
    );
    let old_final_view = store_a
        .recover_operation(&b_node, "op-1", after_expiry)
        .expect("old final recover");
    assert_eq!(
        state_of(&old_final_view, &g_ba.grant_id),
        Some(GrantState::Revoked)
    );
    assert_eq!(
        state_of(&old_final_view, &g_ab.grant_id),
        Some(GrantState::Committed)
    );
    let new_final_view = store_a
        .recover_operation(&b_node, "op-2", after_expiry)
        .expect("new final recover");
    assert_eq!(
        state_of(&new_final_view, &g_ba2.grant_id),
        Some(GrantState::Committed)
    );
    println!(
        "R2_STEP final_restart: A.inbound_new={} A.outbound_reverse={} B.outbound_new={} B.inbound_reverse={} old_grant_active=false",
        &final_a
            .iter()
            .find(|r| r.direction.as_str() == "inbound")
            .unwrap()
            .grant_id[..8],
        &final_a
            .iter()
            .find(|r| r.direction.as_str() == "outbound")
            .unwrap()
            .grant_id[..8],
        &final_b
            .iter()
            .find(|r| r.direction.as_str() == "outbound")
            .unwrap()
            .grant_id[..8],
        &final_b
            .iter()
            .find(|r| r.direction.as_str() == "inbound")
            .unwrap()
            .grant_id[..8]
    );
}

#[test]
fn applicant_single_edge_revoke_preserves_reverse_dial_metadata_after_restart() {
    let dir = tempfile::tempdir().unwrap();
    let issuer = make_identity(dir.path(), "issuer");
    let applicant = make_identity(dir.path(), "applicant");
    let issuer_node = issuer.node_id();
    let applicant_node = applicant.node_id();
    let issuer_key = public_key_openssh(issuer.keypair().public_key()).unwrap();
    let applicant_key = public_key_openssh(applicant.keypair().public_key()).unwrap();
    let grants = vec![
        GrantRef {
            caller: applicant_node.into(),
            owner: issuer_node.into(),
            grant_id: hex_id("a1"),
        },
        GrantRef {
            caller: issuer_node.into(),
            owner: applicant_node.into(),
            grant_id: hex_id("b1"),
        },
    ];
    let path = dir.path().join("applicant.sqlite");
    let mut store = EnrollmentStore::open(&path).unwrap();
    store
        .applicant_prepare_pending(
            "metadata-op",
            applicant_node,
            &applicant_key,
            issuer_node,
            &issuer_key,
            "127.0.0.1:5023",
            InviteMode::Mutual,
            &grants,
            100,
        )
        .unwrap();
    let committed: Vec<_> = grants
        .into_iter()
        .map(|grant| GrantResult {
            grant,
            state: GrantState::Committed,
        })
        .collect();
    store
        .applicant_apply_status("metadata-op", applicant_node, issuer_node, &committed, 100)
        .unwrap();
    let before = store.peer_dial_hints(applicant_node, issuer_node).unwrap();
    assert_eq!(before.addresses, ["127.0.0.1:5023"]);
    let connection = Connection::open(&path).unwrap();
    // The store treats encoded projection bytes as opaque during deletion.
    connection
        .execute(
            "INSERT INTO remote_directory_projections VALUES (?1, 'Issuer', 1, ?2, X'00')",
            rusqlite::params![issuer_node, hex_id("a1")],
        )
        .unwrap();
    connection.execute_batch("CREATE TRIGGER fail_projection_cleanup BEFORE DELETE ON remote_directory_projections BEGIN SELECT RAISE(ABORT, 'injected cleanup failure'); END;").unwrap();
    assert!(
        store
            .unlink(
                issuer_node,
                Some(nexcab_daemon::enrollment::Direction::Outbound),
                101
            )
            .is_err()
    );
    assert!(
        store
            .relations_for(issuer_node)
            .unwrap()
            .iter()
            .all(|relation| relation.state == "active")
    );
    connection
        .execute_batch("DROP TRIGGER fail_projection_cleanup")
        .unwrap();
    store
        .unlink(
            issuer_node,
            Some(nexcab_daemon::enrollment::Direction::Outbound),
            101,
        )
        .unwrap();
    let projections: i64 = connection
        .query_row(
            "SELECT count(*) FROM remote_directory_projections",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(projections, 0);
    drop(connection);
    drop(store);
    let mut reopened = EnrollmentStore::open(&path).unwrap();
    let after = reopened
        .peer_dial_hints(applicant_node, issuer_node)
        .unwrap();
    assert_eq!(after.addresses, before.addresses);
    assert_eq!(after.public_key_openssh, before.public_key_openssh);
    assert_eq!(after.fingerprint_pin, before.fingerprint_pin);
    assert!(
        reopened
            .relations_for(issuer_node)
            .unwrap()
            .iter()
            .any(
                |relation| relation.direction == nexcab_daemon::enrollment::Direction::Inbound
                    && relation.state == "active"
            )
    );
}
