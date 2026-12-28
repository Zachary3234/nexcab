//! CAB-009 enrollment persistence, concurrency and recovery tests.

use std::path::Path;
use std::sync::{Arc, Barrier};
use std::thread;

use nexcab_daemon::enrollment::{
    EnrollmentError, EnrollmentStore, GrantRef, GrantResult, GrantState, InviteMode,
};
use nexcab_daemon::identity::Identity;
use nexcab_daemon::storage::{
    Migration, MigrationContract, StorageError, create_database, migrate, open_database,
    schema_version,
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
fn enrollment_store_requires_complete_v1_database() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("nexcab.db");
    assert!(matches!(
        EnrollmentStore::open(&path),
        Err(EnrollmentError::Storage(_))
    ));
    assert!(!path.exists(), "opening must not create the database");

    let node_id = hex_id("b");
    create_database(&path, &node_id).expect("create complete v1");
    let store = EnrollmentStore::open(&path).expect("open complete v1");
    drop(store);
    let connection = Connection::open(&path).expect("reopen");
    assert_eq!(schema_version(&connection).expect("version"), 1);
    let tables: i64 = connection
        .query_row(
            "SELECT COUNT(*) FROM main.sqlite_schema WHERE type='table' AND name IN \
             ('peers','relations','invites','enrollment_operations','grant_tombstones', \
              'local_identity')",
            [],
            |row| row.get(0),
        )
        .expect("v1 tables");
    assert_eq!(tables, 6);
    drop(connection);
    let reopened = open_database(&path).expect("reopen v1");
    assert_eq!(reopened.1, 1);
}

#[test]
fn successor_migration_failure_rolls_back_without_partial_tables() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("nexcab.db");
    create_database(&path, &hex_id("b")).expect("create complete v1");
    let mut connection = open_database(&path).expect("open").0;
    let broken = Migration {
        version: 2,
        name: "broken_v2",
        sql: "CREATE TABLE successors (id TEXT PRIMARY KEY NOT NULL); CREATE TABLE invalid (",
        contract: MigrationContract::None,
    };
    // The migration list must be contiguous starting at version 1; the
    // database is already at version 1, so the version-1 entry only keeps the
    // sequence valid and its SQL never runs.
    let complete_v1 = Migration {
        version: 1,
        name: "complete_v1",
        sql: "SELECT 1;",
        contract: MigrationContract::None,
    };
    let error = migrate(&mut connection, &[complete_v1, broken]).expect_err("must fail");
    assert!(matches!(
        error,
        StorageError::MigrationFailed { version: 2, .. }
    ));
    assert_eq!(schema_version(&connection).expect("version"), 1);
    let successors: i64 = connection
        .query_row(
            "SELECT COUNT(*) FROM main.sqlite_schema WHERE name = 'successors'",
            [],
            |row| row.get(0),
        )
        .expect("catalog");
    assert_eq!(
        successors, 0,
        "failed successor migration must roll back table creation"
    );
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
    create_database(&db_path, &hex_id("c")).expect("create complete v1");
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

    create_database(&issuer_store_path, &issuer_node).expect("create issuer database");
    create_database(&applicant_store_path, &applicant_node).expect("create applicant database");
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
    create_database(&path, &issuer_node).expect("create complete v1");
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
    create_database(&a_path, &a_node).expect("create issuer database");
    create_database(&b_path, &b_node).expect("create applicant database");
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
    create_database(&path, applicant_node).expect("create applicant database");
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

#[test]
fn applicant_settlement_marker_lifecycle_preserves_phase_and_clears_on_terminal() {
    use nexcab_daemon::enrollment::{GrantRef, GrantResult, GrantState, InviteMode};

    let temp = tempfile::tempdir().expect("tempdir");
    let path = temp.path().join("settlement.sqlite");
    let local = "a".repeat(64);
    let issuer = "b".repeat(64);
    let grant = GrantRef {
        caller: local.clone(),
        owner: issuer.clone(),
        grant_id: "1".repeat(64),
    };
    create_database(&path, &local).expect("create complete v1");
    let mut store = EnrollmentStore::open(&path).expect("open store");
    store
        .applicant_create_unbound(
            "op-settle",
            &local,
            "key",
            &issuer,
            "127.0.0.1:5022",
            "SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
            "digest",
            InviteMode::Outbound,
            None,
            1,
        )
        .expect("create unbound");
    store
        .applicant_mark_expired_unsettled("op-settle", &local)
        .expect("mark settlement");
    let metadata = || -> String {
        // Read through a fresh connection since the store connection is private.
        Connection::open(&path)
            .expect("read connection")
            .query_row(
                "SELECT result FROM enrollment_operations WHERE id = 'op-settle'",
                [],
                |row| row.get(0),
            )
            .expect("result metadata")
    };
    let marked = metadata();
    assert!(marked.contains("phase=unbound"), "{marked}");
    assert!(marked.contains("settlement=expired-unsettled"), "{marked}");
    assert!(!marked.contains("phase=expired-unsettled"), "{marked}");

    store
        .applicant_prepare_pending_associated(
            "op-settle",
            &local,
            "key",
            &issuer,
            "issuer-key",
            "127.0.0.1:5022",
            "SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
            "digest",
            InviteMode::Outbound,
            std::slice::from_ref(&grant),
            2,
        )
        .expect("prepare preserves settlement");
    let prepared = metadata();
    assert!(prepared.contains("phase=prepared"), "{prepared}");
    assert!(
        prepared.contains("settlement=expired-unsettled"),
        "{prepared}"
    );
    assert!(prepared.contains("issuer_key=issuer-key"), "{prepared}");

    store
        .applicant_apply_recovered_status(
            "op-settle",
            &local,
            &issuer,
            &[GrantResult {
                grant,
                state: GrantState::Committed,
            }],
            3,
        )
        .expect("apply committed");
    let terminal = metadata();
    assert!(!terminal.contains("settlement="), "{terminal}");
    assert!(terminal.contains("phase=prepared"), "{terminal}");
    assert!(terminal.contains("token_digest=digest"), "{terminal}");
    assert_eq!(
        store.operation_view("op-settle").expect("view").state,
        GrantState::Committed
    );
}

#[test]
fn prepare_inserts_only_missing_relations_and_commit_replaces_authoritatively() {
    use nexcab_daemon::enrollment::{GrantRef, GrantResult, GrantState, InviteMode};

    for existing_state in [None, Some("pending"), Some("offline"), Some("active")] {
        let temp = tempfile::tempdir().expect("tempdir");
        let path = temp.path().join("prepare.sqlite");
        let local = "a".repeat(64);
        let issuer = "b".repeat(64);
        create_database(&path, &local).expect("create complete v1");
        let mut store = EnrollmentStore::open(&path).expect("open store");
        store
            .applicant_create_unbound(
                "op-new",
                &local,
                "key",
                &issuer,
                "127.0.0.1:5022",
                "SHA256:BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB",
                "digest-new",
                InviteMode::Outbound,
                None,
                1,
            )
            .expect("create unbound");
        let grant = GrantRef {
            caller: local.clone(),
            owner: issuer.clone(),
            grant_id: "2".repeat(64),
        };
        let old_grant = "1".repeat(64);
        if let Some(state) = existing_state {
            Connection::open(&path)
                .expect("seed connection")
                .execute(
                    "INSERT INTO relations (peer, direction, state, epoch, grant_id, operation_id) \
                     VALUES (?1, 'outbound', ?2, 7, ?3, 'op-old')",
                    rusqlite::params![issuer, state, old_grant],
                )
                .expect("seed relation");
        }
        let before: Option<(String, String, i64, String, String)> = Connection::open(&path)
            .expect("read connection")
            .query_row(
                "SELECT peer, direction, epoch, grant_id, operation_id FROM relations \
                     WHERE peer = ?1 AND direction = 'outbound'",
                rusqlite::params![issuer],
                |row| {
                    Ok((
                        row.get(0)?,
                        row.get(1)?,
                        row.get(2)?,
                        row.get(3)?,
                        row.get(4)?,
                    ))
                },
            )
            .ok();
        store
            .applicant_prepare_pending_associated(
                "op-new",
                &local,
                "key",
                &issuer,
                "issuer-key",
                "127.0.0.1:5022",
                "SHA256:BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB",
                "digest-new",
                InviteMode::Outbound,
                std::slice::from_ref(&grant),
                2,
            )
            .expect("prepare");
        let after: Option<(String, String, i64, String, String)> = Connection::open(&path)
            .expect("read connection")
            .query_row(
                "SELECT peer, direction, epoch, grant_id, operation_id FROM relations \
                     WHERE peer = ?1 AND direction = 'outbound'",
                rusqlite::params![issuer],
                |row| {
                    Ok((
                        row.get(0)?,
                        row.get(1)?,
                        row.get(2)?,
                        row.get(3)?,
                        row.get(4)?,
                    ))
                },
            )
            .ok();
        match existing_state {
            Some(state) => {
                assert_eq!(
                    after, before,
                    "prepare must not overwrite existing {state} relation"
                );
                assert_eq!(after.as_ref().expect("existing relation").3, old_grant);
            }
            None => {
                let relation = after.expect("missing relation inserted");
                assert_eq!(relation.0, issuer);
                assert_eq!(relation.1, "outbound");
                assert_eq!(relation.3, grant.grant_id);
                assert_eq!(relation.4, "op-new");
                let relation_state: String = Connection::open(&path)
                    .expect("read state")
                    .query_row(
                        "SELECT state FROM relations WHERE peer = ?1 AND direction = 'outbound'",
                        rusqlite::params![issuer],
                        |row| row.get(0),
                    )
                    .expect("state");
                assert_eq!(relation_state, "pending");
            }
        }
        let prepared_metadata: String = Connection::open(&path)
            .expect("metadata connection")
            .query_row(
                "SELECT result FROM enrollment_operations WHERE id = 'op-new'",
                [],
                |row| row.get(0),
            )
            .expect("metadata");
        assert!(
            prepared_metadata.contains("phase=prepared"),
            "{prepared_metadata}"
        );

        store
            .applicant_apply_recovered_status(
                "op-new",
                &local,
                &issuer,
                &[GrantResult {
                    grant: grant.clone(),
                    state: GrantState::Committed,
                }],
                3,
            )
            .expect("authoritative commit replaces relation");
        let after_commit: (String, i64, String, String) = Connection::open(&path)
            .expect("commit connection")
            .query_row(
                "SELECT state, epoch, grant_id, operation_id FROM relations \
                 WHERE peer = ?1 AND direction = 'outbound'",
                rusqlite::params![issuer],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
            )
            .expect("committed relation");
        assert_eq!(after_commit.0, "active");
        assert_eq!(after_commit.2, grant.grant_id);
        assert_eq!(after_commit.3, "op-new");
        if existing_state.is_some() {
            let tombstoned: i64 = Connection::open(&path)
                .expect("tombstone connection")
                .query_row(
                    "SELECT COUNT(*) FROM grant_tombstones WHERE grant_id = ?1 AND state = 'superseded'",
                    rusqlite::params![old_grant],
                    |row| row.get(0),
                )
                .expect("tombstone count");
            assert_eq!(
                tombstoned, 1,
                "authoritative replacement supersedes the replaced grant"
            );
        }
    }
}

#[test]
fn malformed_settlement_phase_metadata_is_rejected_without_mutation() {
    use nexcab_daemon::enrollment::InviteMode;

    for (label, replacement) in [
        ("missing", "settlement=expired-unsettled"),
        ("invalid", "phase=bogus\nsettlement=expired-unsettled"),
        (
            "duplicate",
            "phase=unbound\nphase=prepared\nsettlement=expired-unsettled",
        ),
        (
            "duplicate-token-digest",
            "phase=unbound\nsupplement=1\ntoken_digest=digest-bad\ntoken_digest=other",
        ),
        (
            "duplicate-issuer",
            "phase=unbound\nissuer=cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc",
        ),
        ("unknown-key", "phase=unbound\nunexpected=1"),
    ] {
        let temp = tempfile::tempdir().expect("tempdir");
        let path = temp.path().join("malformed.sqlite");
        let local = "a".repeat(64);
        let issuer = "b".repeat(64);
        create_database(&path, &local).expect("create complete v1");
        let mut store = EnrollmentStore::open(&path).expect("open store");
        store
            .applicant_create_unbound(
                "op-bad",
                &local,
                "key",
                &issuer,
                "127.0.0.1:5022",
                "SHA256:CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC",
                "digest-bad",
                InviteMode::Outbound,
                None,
                1,
            )
            .expect("create unbound");
        let original: String = Connection::open(&path)
            .expect("read")
            .query_row(
                "SELECT result FROM enrollment_operations WHERE id = 'op-bad'",
                [],
                |row| row.get(0),
            )
            .expect("original metadata");
        let mutated = original
            .lines()
            .filter(|line| !line.starts_with("phase="))
            .chain(replacement.split('\n'))
            .collect::<Vec<_>>()
            .join("\n");
        Connection::open(&path)
            .expect("write")
            .execute(
                "UPDATE enrollment_operations SET result = ?1 WHERE id = 'op-bad'",
                rusqlite::params![mutated],
            )
            .expect("mutate metadata");

        let same_entry = store.applicant_operation_by_token_digest(&local, "digest-bad");
        assert!(
            same_entry.is_err(),
            "{label} phase accepted by same entry: {same_entry:?}"
        );
        let scanned = store.pending_applicant_operations();
        assert!(
            scanned.is_err(),
            "{label} phase accepted by pending scan: {scanned:?}"
        );
        let stored: String = Connection::open(&path)
            .expect("read")
            .query_row(
                "SELECT result FROM enrollment_operations WHERE id = 'op-bad'",
                [],
                |row| row.get(0),
            )
            .expect("stored metadata");
        assert_eq!(stored, mutated, "{label} malformed metadata was rewritten");
        let state: String = Connection::open(&path)
            .expect("read state")
            .query_row(
                "SELECT state FROM enrollment_operations WHERE id = 'op-bad'",
                [],
                |row| row.get(0),
            )
            .expect("state");
        assert_eq!(state, "pending");
        let relations: i64 = Connection::open(&path)
            .expect("read relations")
            .query_row("SELECT COUNT(*) FROM relations", [], |row| row.get(0))
            .expect("relations");
        let tombstones: i64 = Connection::open(&path)
            .expect("read tombstones")
            .query_row("SELECT COUNT(*) FROM grant_tombstones", [], |row| {
                row.get(0)
            })
            .expect("tombstones");
        assert_eq!(relations, 0, "{label} malformed record created a relation");
        assert_eq!(
            tombstones, 0,
            "{label} malformed record created a tombstone"
        );
    }

    // Explicit legal unbound and prepared records remain valid.
    for (label, phase, prepare) in [
        ("unbound", "unbound", false),
        ("prepared", "prepared", true),
    ] {
        let temp = tempfile::tempdir().expect("tempdir");
        let path = temp.path().join("legal.sqlite");
        let local = "a".repeat(64);
        let issuer = "b".repeat(64);
        create_database(&path, &local).expect("create complete v1");
        let mut store = EnrollmentStore::open(&path).expect("open store");
        store
            .applicant_create_unbound(
                "op-good",
                &local,
                "key",
                &issuer,
                "127.0.0.1:5022",
                "SHA256:DDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDD",
                "digest-good",
                InviteMode::Outbound,
                None,
                1,
            )
            .expect("create unbound");
        if prepare {
            store
                .applicant_prepare_pending_associated(
                    "op-good",
                    &local,
                    "key",
                    &issuer,
                    "issuer-key",
                    "127.0.0.1:5022",
                    "SHA256:DDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDD",
                    "digest-good",
                    InviteMode::Outbound,
                    &[GrantRef {
                        caller: local.clone(),
                        owner: issuer.clone(),
                        grant_id: "3".repeat(64),
                    }],
                    2,
                )
                .expect("prepare");
        }
        store
            .applicant_mark_expired_unsettled("op-good", &local)
            .expect("mark settlement");
        let record = store
            .applicant_operation_by_token_digest(&local, "digest-good")
            .expect("same entry")
            .expect("record");
        assert_eq!(record.phase, phase, "{label}");
        assert!(record.expired_unsettled, "{label}");
        let pending = store.pending_applicant_operations().expect("scan");
        assert_eq!(pending.len(), 1, "{label}");
        assert_eq!(pending[0].phase, phase, "{label}");
        assert!(pending[0].expired_unsettled, "{label}");
    }
}

#[test]
fn recovered_status_rejects_pending_without_clearing_settlement() {
    use nexcab_daemon::enrollment::{GrantRef, GrantResult, GrantState, InviteMode};

    let temp = tempfile::tempdir().expect("tempdir");
    let path = temp.path().join("reject-pending.sqlite");
    let local = "a".repeat(64);
    let issuer = "b".repeat(64);
    create_database(&path, &local).expect("create complete v1");
    let mut store = EnrollmentStore::open(&path).expect("open store");
    let grant = GrantRef {
        caller: local.clone(),
        owner: issuer.clone(),
        grant_id: "4".repeat(64),
    };
    store
        .applicant_create_unbound(
            "op-pending",
            &local,
            "key",
            &issuer,
            "127.0.0.1:5022",
            "SHA256:EEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEE",
            "digest-pending",
            InviteMode::Outbound,
            None,
            1,
        )
        .expect("create unbound");
    store
        .applicant_prepare_pending_associated(
            "op-pending",
            &local,
            "key",
            &issuer,
            "issuer-key",
            "127.0.0.1:5022",
            "SHA256:EEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEE",
            "digest-pending",
            InviteMode::Outbound,
            std::slice::from_ref(&grant),
            2,
        )
        .expect("prepare");
    store
        .applicant_mark_expired_unsettled("op-pending", &local)
        .expect("mark settlement");
    let before: (String, String) = Connection::open(&path)
        .expect("read")
        .query_row(
            "SELECT state, result FROM enrollment_operations WHERE id = 'op-pending'",
            [],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .expect("before");
    let result = store.applicant_apply_recovered_status(
        "op-pending",
        &local,
        &issuer,
        &[GrantResult {
            grant,
            state: GrantState::Pending,
        }],
        3,
    );
    assert!(result.is_err(), "pending recovered status must be rejected");
    let after: (String, String) = Connection::open(&path)
        .expect("read")
        .query_row(
            "SELECT state, result FROM enrollment_operations WHERE id = 'op-pending'",
            [],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .expect("after");
    assert_eq!(
        after, before,
        "rejected pending status must have no side effect"
    );
    assert!(
        after.1.contains("settlement=expired-unsettled"),
        "{}",
        after.1
    );
    assert!(after.1.contains("phase=prepared"), "{}", after.1);
}

#[test]
fn expired_empty_status_rejects_prepared_local_scene_without_mutation() {
    use nexcab_daemon::enrollment::{GrantRef, InviteMode};

    let temp = tempfile::tempdir().expect("tempdir");
    let path = temp.path().join("expired-empty-prepared.sqlite");
    let local = "a".repeat(64);
    let issuer = "b".repeat(64);
    create_database(&path, &local).expect("create complete v1");
    let mut store = EnrollmentStore::open(&path).expect("open store");
    let grant = GrantRef {
        caller: local.clone(),
        owner: issuer.clone(),
        grant_id: "5".repeat(64),
    };
    store
        .applicant_create_unbound(
            "op-prepared",
            &local,
            "key",
            &issuer,
            "127.0.0.1:5022",
            "SHA256:FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF",
            "digest-prepared",
            InviteMode::Outbound,
            None,
            1,
        )
        .expect("create unbound");
    store
        .applicant_prepare_pending_associated(
            "op-prepared",
            &local,
            "key",
            &issuer,
            "issuer-key",
            "127.0.0.1:5022",
            "SHA256:FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF",
            "digest-prepared",
            InviteMode::Outbound,
            std::slice::from_ref(&grant),
            2,
        )
        .expect("prepare");
    store
        .applicant_mark_expired_unsettled("op-prepared", &local)
        .expect("mark settlement");
    let operation_before: (String, String, String) = Connection::open(&path)
        .expect("read")
        .query_row(
            "SELECT state, grants, result FROM enrollment_operations WHERE id = 'op-prepared'",
            [],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        )
        .expect("operation before");
    let relations_before: Vec<(String, String, String, i64, String)> = {
        let connection = Connection::open(&path).expect("read");
        let mut statement = connection
            .prepare("SELECT peer, direction, state, epoch, grant_id FROM relations ORDER BY peer, direction")
            .expect("prepare");
        statement
            .query_map([], |row| {
                Ok((
                    row.get(0)?,
                    row.get(1)?,
                    row.get(2)?,
                    row.get(3)?,
                    row.get(4)?,
                ))
            })
            .expect("query")
            .collect::<Result<Vec<_>, _>>()
            .expect("relations")
    };
    let rejected = store.applicant_apply_expired_unprepared("op-prepared", &local, 3);
    assert!(
        matches!(rejected, Err(EnrollmentError::InvalidGrants(_))),
        "expired empty status must reject prepared scene: {rejected:?}"
    );
    let operation_after: (String, String, String) = Connection::open(&path)
        .expect("read")
        .query_row(
            "SELECT state, grants, result FROM enrollment_operations WHERE id = 'op-prepared'",
            [],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        )
        .expect("operation after");
    assert_eq!(operation_after, operation_before);
    assert!(
        operation_after.2.contains("phase=prepared"),
        "{}",
        operation_after.2
    );
    assert!(
        operation_after.2.contains("settlement=expired-unsettled"),
        "{}",
        operation_after.2
    );
    let relations_after: Vec<(String, String, String, i64, String)> = {
        let connection = Connection::open(&path).expect("read");
        let mut statement = connection
            .prepare("SELECT peer, direction, state, epoch, grant_id FROM relations ORDER BY peer, direction")
            .expect("prepare");
        statement
            .query_map([], |row| {
                Ok((
                    row.get(0)?,
                    row.get(1)?,
                    row.get(2)?,
                    row.get(3)?,
                    row.get(4)?,
                ))
            })
            .expect("query")
            .collect::<Result<Vec<_>, _>>()
            .expect("relations")
    };
    assert_eq!(relations_after, relations_before);
    assert!(
        relations_after.iter().any(|row| row.2 == "pending"),
        "prepared pending relation must remain pending"
    );
    let tombstones: i64 = Connection::open(&path)
        .expect("read")
        .query_row("SELECT COUNT(*) FROM grant_tombstones", [], |row| {
            row.get(0)
        })
        .expect("tombstones");
    assert_eq!(
        tombstones, 0,
        "rejected empty status must not write tombstones"
    );
}

#[test]
fn direct_write_helpers_reject_malformed_metadata_without_side_effects() {
    use nexcab_daemon::enrollment::{GrantRef, InviteMode};

    let malformed_suffixes = [
        (
            "duplicate-issuer",
            "issuer=cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc",
        ),
        ("duplicate-token-digest", "token_digest=digest"),
        ("unknown-key", "unknown_field=value"),
        ("malformed-line", "not-a-key-value-line"),
    ];
    for (label, suffix) in malformed_suffixes {
        let temp = tempfile::tempdir().expect("tempdir");
        let path = temp.path().join("direct-malformed.sqlite");
        let local = "a".repeat(64);
        let issuer = "b".repeat(64);
        create_database(&path, &local).expect("create complete v1");
        let mut store = EnrollmentStore::open(&path).expect("open store");
        let grant = GrantRef {
            caller: local.clone(),
            owner: issuer.clone(),
            grant_id: "6".repeat(64),
        };
        store
            .applicant_create_unbound(
                "op-write",
                &local,
                "key",
                &issuer,
                "127.0.0.1:5022",
                "SHA256:GGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGG",
                "digest",
                InviteMode::Outbound,
                None,
                1,
            )
            .expect("create unbound");
        let original: String = Connection::open(&path)
            .expect("read")
            .query_row(
                "SELECT result FROM enrollment_operations WHERE id = 'op-write'",
                [],
                |row| row.get(0),
            )
            .expect("original metadata");
        let malformed = format!("{original}\n{suffix}");
        Connection::open(&path)
            .expect("write")
            .execute(
                "UPDATE enrollment_operations SET result = ?1 WHERE id = 'op-write'",
                rusqlite::params![malformed],
            )
            .expect("mutate metadata");
        let snapshot = || -> (Vec<(String, String, String)>, i64, i64) {
            let connection = Connection::open(&path).expect("snapshot read");
            let op: Vec<(String, String, String)> = connection
                .prepare("SELECT state, grants, result FROM enrollment_operations ORDER BY id")
                .expect("prepare op")
                .query_map([], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)))
                .expect("query op")
                .collect::<Result<Vec<_>, _>>()
                .expect("ops");
            let relations: i64 = connection
                .query_row("SELECT COUNT(*) FROM relations", [], |row| row.get(0))
                .expect("relations");
            let tombstones: i64 = connection
                .query_row("SELECT COUNT(*) FROM grant_tombstones", [], |row| {
                    row.get(0)
                })
                .expect("tombstones");
            (op, relations, tombstones)
        };
        let before = snapshot();

        let prepare_associated = store.applicant_prepare_pending_associated(
            "op-write",
            &local,
            "key",
            &issuer,
            "issuer-key",
            "127.0.0.1:5022",
            "SHA256:GGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGG",
            "digest",
            InviteMode::Outbound,
            std::slice::from_ref(&grant),
            2,
        );
        assert!(
            prepare_associated.is_err(),
            "{label}: prepare_associated accepted malformed metadata"
        );
        assert_eq!(
            snapshot(),
            before,
            "{label}: prepare_associated mutated state"
        );

        let mark = store.applicant_mark_expired_unsettled("op-write", &local);
        assert!(
            mark.is_err(),
            "{label}: mark_expired accepted malformed metadata"
        );
        assert_eq!(snapshot(), before, "{label}: mark_expired mutated state");

        let legacy_prepare = store.applicant_prepare_pending(
            "op-write",
            &local,
            "key",
            &issuer,
            "issuer-key",
            "127.0.0.1:5022",
            InviteMode::Outbound,
            std::slice::from_ref(&grant),
            3,
        );
        assert!(
            legacy_prepare.is_err(),
            "{label}: legacy prepare accepted malformed metadata"
        );
        assert_eq!(snapshot(), before, "{label}: legacy prepare mutated state");

        let apply = store.applicant_apply_status(
            "op-write",
            &local,
            &issuer,
            &[nexcab_daemon::enrollment::GrantResult {
                grant: grant.clone(),
                state: nexcab_daemon::enrollment::GrantState::Committed,
            }],
            4,
        );
        assert!(
            apply.is_err(),
            "{label}: apply_status accepted malformed metadata"
        );
        assert_eq!(snapshot(), before, "{label}: apply_status mutated state");

        let reject = store.applicant_reject_pending(
            "op-write",
            &local,
            nexcab_daemon::enrollment::GrantState::Expired,
            5,
        );
        assert!(
            reject.is_err(),
            "{label}: reject_pending accepted malformed metadata"
        );
        assert_eq!(snapshot(), before, "{label}: reject_pending mutated state");

        let record_response = store.applicant_record_response(
            "op-write",
            &local,
            &issuer,
            std::slice::from_ref(&grant),
            6,
        );
        assert!(
            record_response.is_err(),
            "{label}: record_response accepted malformed metadata"
        );
        assert_eq!(snapshot(), before, "{label}: record_response mutated state");
    }

    // Normal continuation still works after strict validation.
    let temp = tempfile::tempdir().expect("tempdir");
    let path = temp.path().join("direct-normal.sqlite");
    let local = "a".repeat(64);
    let issuer = "b".repeat(64);
    create_database(&path, &local).expect("create complete v1");
    let mut store = EnrollmentStore::open(&path).expect("open store");
    store
        .applicant_create_unbound(
            "op-normal",
            &local,
            "key",
            &issuer,
            "127.0.0.1:5022",
            "SHA256:HHHHHHHHHHHHHHHHHHHHHHHHHHHHHHHHHHHHHHHHHHH",
            "digest-normal",
            InviteMode::Outbound,
            None,
            1,
        )
        .expect("create unbound");
    store
        .applicant_mark_expired_unsettled("op-normal", &local)
        .expect("mark settlement");
    store
        .applicant_prepare_pending_associated(
            "op-normal",
            &local,
            "key",
            &issuer,
            "issuer-key",
            "127.0.0.1:5022",
            "SHA256:HHHHHHHHHHHHHHHHHHHHHHHHHHHHHHHHHHHHHHHHHHH",
            "digest-normal",
            InviteMode::Outbound,
            &[GrantRef {
                caller: local.clone(),
                owner: issuer.clone(),
                grant_id: "7".repeat(64),
            }],
            2,
        )
        .expect("normal prepare preserves settlement");
    let result: String = Connection::open(&path)
        .expect("read")
        .query_row(
            "SELECT result FROM enrollment_operations WHERE id = 'op-normal'",
            [],
            |row| row.get(0),
        )
        .expect("result");
    assert!(result.contains("phase=prepared"), "{result}");
    assert!(result.contains("settlement=expired-unsettled"), "{result}");
}

#[test]
fn prepare_and_record_response_preserve_all_recovery_metadata_fields() {
    use nexcab_daemon::enrollment::{GrantRef, InviteMode};

    let temp = tempfile::tempdir().expect("tempdir");
    let path = temp.path().join("metadata-preserve.sqlite");
    let local = "a".repeat(64);
    let issuer = "b".repeat(64);
    create_database(&path, &local).expect("create complete v1");
    let offered = GrantRef {
        caller: issuer.clone(),
        owner: local.clone(),
        grant_id: "8".repeat(64),
    };
    let reverse = GrantRef {
        caller: local.clone(),
        owner: issuer.clone(),
        grant_id: "9".repeat(64),
    };
    let mut store = EnrollmentStore::open(&path).expect("open store");
    store
        .applicant_create_unbound(
            "op-mutual",
            &local,
            "key",
            &issuer,
            "127.0.0.1:5022",
            "SHA256:IIIIIIIIIIIIIIIIIIIIIIIIIIIIIIIIIIIIIIIIIII",
            "digest-mutual",
            InviteMode::Mutual,
            Some(&offered),
            1,
        )
        .expect("create mutual unbound");
    store
        .applicant_mark_expired_unsettled("op-mutual", &local)
        .expect("mark settlement");
    store
        .applicant_prepare_pending_associated(
            "op-mutual",
            &local,
            "key",
            &issuer,
            "issuer-key",
            "127.0.0.1:5022",
            "SHA256:IIIIIIIIIIIIIIIIIIIIIIIIIIIIIIIIIIIIIIIIIII",
            "digest-mutual",
            InviteMode::Mutual,
            &[offered.clone(), reverse.clone()],
            2,
        )
        .expect("prepare associated preserves all metadata");
    let result: String = Connection::open(&path)
        .expect("read")
        .query_row(
            "SELECT result FROM enrollment_operations WHERE id = 'op-mutual'",
            [],
            |row| row.get(0),
        )
        .expect("result");
    for needle in [
        "issuer=",
        "issuer_key=issuer-key",
        "address=127.0.0.1:5022",
        "pin=SHA256:IIIIIIIIIIIIIIIIIIIIIIIIIIIIIIIIIIIIIIIIIII",
        "mode=mutual",
        "token_digest=digest-mutual",
        "phase=prepared",
        "settlement=expired-unsettled",
        "offered_grant_id=8888888888888888888888888888888888888888888888888888888888888888",
    ] {
        assert!(result.contains(needle), "missing {needle}: {result}");
    }
    drop(store);
    let mut reopened = EnrollmentStore::open(&path).expect("reopen");
    let record = reopened
        .applicant_operation_by_token_digest(&local, "digest-mutual")
        .expect("same-token lookup")
        .expect("same operation found");
    assert_eq!(record.operation_id, "op-mutual");
    assert_eq!(record.phase, "prepared");
    assert!(record.expired_unsettled);
    assert_eq!(
        record.offered_grant_id.as_deref(),
        Some(offered.grant_id.as_str())
    );
    assert_eq!(record.token_digest, "digest-mutual");
    assert_eq!(record.grants.len(), 2);
    let again = reopened
        .applicant_operation_by_token_digest(&local, "digest-mutual")
        .expect("repeat lookup")
        .expect("operation retained");
    assert_eq!(again.operation_id, "op-mutual");
    let ops: i64 = Connection::open(&path)
        .expect("read")
        .query_row("SELECT COUNT(*) FROM enrollment_operations", [], |row| {
            row.get(0)
        })
        .expect("ops");
    assert_eq!(ops, 1);

    let temp2 = tempfile::tempdir().expect("tempdir");
    let path2 = temp2.path().join("record-preserve.sqlite");
    create_database(&path2, &local).expect("create complete v1");
    let mut store2 = EnrollmentStore::open(&path2).expect("open store");
    store2
        .applicant_create_unbound(
            "op-record",
            &local,
            "key",
            &issuer,
            "127.0.0.1:5022",
            "SHA256:JJJJJJJJJJJJJJJJJJJJJJJJJJJJJJJJJJJJJJJJJJJ",
            "digest-record",
            InviteMode::Mutual,
            Some(&offered),
            1,
        )
        .expect("create unbound");
    store2
        .applicant_record_response(
            "op-record",
            &local,
            &issuer,
            &[offered.clone(), reverse.clone()],
            2,
        )
        .expect("record response");
    let recorded: String = Connection::open(&path2)
        .expect("read")
        .query_row(
            "SELECT result FROM enrollment_operations WHERE id = 'op-record'",
            [],
            |row| row.get(0),
        )
        .expect("result");
    for needle in [
        "token_digest=digest-record",
        "phase=prepared",
        "offered_grant_id=8888888888888888888888888888888888888888888888888888888888888888",
        "pin=SHA256:JJJJJJJJJJJJJJJJJJJJJJJJJJJJJJJJJJJJJJJJJJJ",
        "mode=mutual",
    ] {
        assert!(recorded.contains(needle), "missing {needle}: {recorded}");
    }
    assert!(recorded.contains("issuer="), "{recorded}");
    assert!(!recorded.trim().eq("pending"), "{recorded}");
}

#[test]
fn enrollment_writes_reject_unexpected_temp_objects_without_mutation() {
    let temp = tempfile::tempdir().expect("tempdir");
    let path = temp.path().join("temp-fence.sqlite");
    let local = "a".repeat(64);
    let issuer = "b".repeat(64);
    create_database(&path, &local).expect("create complete v1");
    let connection = Connection::open(&path).expect("raw connection");
    connection
        .execute_batch("PRAGMA foreign_keys = ON; CREATE TEMP TABLE unexpected_temp (id INTEGER);")
        .expect("inject temp object");
    let mut store = EnrollmentStore::from_connection(connection);
    let result = store.applicant_begin(
        "op-blocked",
        &local,
        "key",
        &issuer,
        "issuer-key",
        "127.0.0.1:5022",
        InviteMode::Outbound,
        &[],
        1,
    );
    assert!(
        matches!(result, Err(EnrollmentError::Storage(_))),
        "enrollment write must reject unexpected TEMP objects: {result:?}"
    );
    let operations: i64 = Connection::open(&path)
        .expect("read")
        .query_row("SELECT COUNT(*) FROM enrollment_operations", [], |row| {
            row.get(0)
        })
        .expect("count");
    assert_eq!(operations, 0, "rejected write must not persist anything");
}

#[test]
fn recursive_recovery_status_requires_prepared_grant_membership() {
    let temp = tempfile::tempdir().expect("tempdir");
    let path = temp.path().join("membership.sqlite");
    let local = "a".repeat(64);
    let issuer = "b".repeat(64);
    create_database(&path, &local).expect("create complete v1");
    let mut store = EnrollmentStore::open(&path).expect("open store");
    let prepared = GrantRef {
        caller: local.clone(),
        owner: issuer.clone(),
        grant_id: "a".repeat(64),
    };
    let foreign = GrantRef {
        caller: local.clone(),
        owner: issuer.clone(),
        grant_id: "b".repeat(64),
    };
    store
        .applicant_create_unbound(
            "op-membership",
            &local,
            "key",
            &issuer,
            "127.0.0.1:5022",
            "SHA256:KKKKKKKKKKKKKKKKKKKKKKKKKKKKKKKKKKKKKKKKKKK",
            "digest-membership",
            InviteMode::Outbound,
            None,
            1,
        )
        .expect("create unbound");
    store
        .applicant_prepare_pending_associated(
            "op-membership",
            &local,
            "key",
            &issuer,
            "issuer-key",
            "127.0.0.1:5022",
            "SHA256:KKKKKKKKKKKKKKKKKKKKKKKKKKKKKKKKKKKKKKKKKKK",
            "digest-membership",
            InviteMode::Outbound,
            std::slice::from_ref(&prepared),
            2,
        )
        .expect("prepare");
    let before = |db: &Path| -> (String, String, i64, i64) {
        let conn = Connection::open(db).expect("read");
        let (state, grants): (String, String) = conn
            .query_row(
                "SELECT state, grants FROM enrollment_operations WHERE id = 'op-membership'",
                [],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .expect("op");
        let relations: i64 = conn
            .query_row("SELECT COUNT(*) FROM relations", [], |row| row.get(0))
            .expect("relations");
        let tombstones: i64 = conn
            .query_row("SELECT COUNT(*) FROM grant_tombstones", [], |row| {
                row.get(0)
            })
            .expect("tombstones");
        (state, grants, relations, tombstones)
    };
    let snapshot = before(&path);
    let result = store.applicant_apply_recovered_status(
        "op-membership",
        &local,
        &issuer,
        &[GrantResult {
            grant: foreign,
            state: GrantState::Committed,
        }],
        3,
    );
    assert!(
        matches!(result, Err(EnrollmentError::InvalidGrants(_))),
        "recovered committed grant outside prepared list must be rejected: {result:?}"
    );
    assert_eq!(
        before(&path),
        snapshot,
        "rejected recovery must have no side effects"
    );
}

#[test]
fn issuer_revoke_and_supersede_persist_fixed_priority_aggregate() {
    let dir = tempfile::tempdir().expect("tempdir");
    let issuer = make_identity(dir.path(), "issuer");
    let applicant = make_identity(dir.path(), "applicant");
    let issuer_node = issuer.node_id().to_owned();
    let applicant_node = applicant.node_id().to_owned();
    let applicant_key =
        public_key_openssh(applicant.keypair().public_key()).expect("applicant key");
    let db = dir.path().join("issuer.db");
    create_database(&db, &issuer_node).expect("create db");
    let mut store = EnrollmentStore::open(&db).expect("open");
    let now = 1_000u64;
    let expires = now + 600;
    let nonce1 = "44444444444444444444444444444444";
    let token1 = sign_invite_token(issuer.keypair(), nonce1, "mutual", expires).expect("token1");
    store
        .insert_invite(&invite_nonce_hash(nonce1), InviteMode::Mutual, expires, now)
        .expect("invite1");
    store
        .bind_token_for_test(&issuer, &token1, &applicant_key, "op1", now)
        .expect("bind op1");
    let offered = GrantRef {
        caller: issuer_node.clone(),
        owner: applicant_node.clone(),
        grant_id: hex_id("c1"),
    };
    let prepared = store
        .prepare_operation(
            &applicant_node,
            &issuer_node,
            "op1",
            InviteMode::Mutual,
            std::slice::from_ref(&offered),
            now,
        )
        .expect("prepare mutual");
    let refs1: Vec<GrantRef> = prepared.grants.iter().map(|g| g.grant.clone()).collect();
    store
        .confirm_operation(
            &applicant_node,
            &issuer_node,
            "op1",
            &refs1,
            "192.168.1.20:5022",
            now + 1,
        )
        .expect("confirm op1");
    // Partial revoke of a committed operation keeps overall committed.
    store
        .unlink(
            &applicant_node,
            Some(nexcab_daemon::enrollment::Direction::Outbound),
            now + 2,
        )
        .expect("revoke outbound");
    let partial = store.operation_view("op1").expect("op1 view");
    assert_eq!(partial.state, GrantState::Committed);
    assert!(
        partial
            .grants
            .iter()
            .any(|g| g.state == GrantState::Revoked)
    );
    assert!(
        partial
            .grants
            .iter()
            .any(|g| g.state == GrantState::Committed)
    );

    // Re-enrollment replaces the remaining committed edge; old operation
    // grants become [revoked, superseded] and overall must be revoked.
    let nonce2 = "55555555555555555555555555555555";
    let token2 = sign_invite_token(issuer.keypair(), nonce2, "outbound", expires).expect("token2");
    store
        .insert_invite(
            &invite_nonce_hash(nonce2),
            InviteMode::Outbound,
            expires,
            now,
        )
        .expect("invite2");
    store
        .bind_token_for_test(&issuer, &token2, &applicant_key, "op2", now + 3)
        .expect("bind op2");
    let prepared2 = store
        .prepare_operation(
            &applicant_node,
            &issuer_node,
            "op2",
            InviteMode::Outbound,
            &[],
            now + 3,
        )
        .expect("prepare op2");
    let refs2: Vec<GrantRef> = prepared2.grants.iter().map(|g| g.grant.clone()).collect();
    store
        .confirm_operation(
            &applicant_node,
            &issuer_node,
            "op2",
            &refs2,
            "192.168.1.20:5022",
            now + 4,
        )
        .expect("confirm op2");
    let old = store.operation_view("op1").expect("old view");
    assert_eq!(old.state, GrantState::Revoked);
    assert!(old.grants.iter().any(|g| g.state == GrantState::Revoked));
    assert!(old.grants.iter().any(|g| g.state == GrantState::Superseded));
    let connection = Connection::open(&db).expect("read");
    let tombstone_states: Vec<String> = connection
        .prepare("SELECT state FROM grant_tombstones WHERE operation_id = 'op1' ORDER BY grant_id")
        .expect("prepare")
        .query_map([], |row| row.get(0))
        .expect("query")
        .collect::<Result<Vec<_>, _>>()
        .expect("tombstones");
    assert!(tombstone_states.iter().any(|state| state == "revoked"));
    assert!(tombstone_states.iter().any(|state| state == "superseded"));
}

#[test]
fn confirm_respects_revoked_pending_edge_and_never_activates_it() {
    let dir = tempfile::tempdir().expect("tempdir");
    let issuer = make_identity(dir.path(), "issuer");
    let applicant = make_identity(dir.path(), "applicant");
    let issuer_node = issuer.node_id().to_owned();
    let applicant_node = applicant.node_id().to_owned();
    let applicant_key =
        public_key_openssh(applicant.keypair().public_key()).expect("applicant key");
    let db = dir.path().join("issuer.db");
    create_database(&db, &issuer_node).expect("create db");
    let mut store = EnrollmentStore::open(&db).expect("open");
    let now = 2_000u64;
    let expires = now + 600;
    let nonce = "66666666666666666666666666666666";
    let token = sign_invite_token(issuer.keypair(), nonce, "mutual", expires).expect("token");
    store
        .insert_invite(&invite_nonce_hash(nonce), InviteMode::Mutual, expires, now)
        .expect("invite");
    store
        .bind_token_for_test(&issuer, &token, &applicant_key, "op-partial", now)
        .expect("bind");
    let offered = GrantRef {
        caller: issuer_node.clone(),
        owner: applicant_node.clone(),
        grant_id: hex_id("d1"),
    };
    let prepared = store
        .prepare_operation(
            &applicant_node,
            &issuer_node,
            "op-partial",
            InviteMode::Mutual,
            std::slice::from_ref(&offered),
            now,
        )
        .expect("prepare");
    let refs: Vec<GrantRef> = prepared.grants.iter().map(|g| g.grant.clone()).collect();
    let revoked_relation = store
        .unlink(
            &applicant_node,
            Some(nexcab_daemon::enrollment::Direction::Outbound),
            now + 1,
        )
        .expect("revoke pending outbound relation");
    assert_eq!(revoked_relation.len(), 1);
    let revoked_grant = revoked_relation[0].grant_id.clone();
    let committed = store
        .confirm_operation(
            &applicant_node,
            &issuer_node,
            "op-partial",
            &refs,
            "192.168.1.20:5022",
            now + 2,
        )
        .expect("partial confirm");
    assert_eq!(committed.state, GrantState::Committed);
    let revoked_edge = committed
        .grants
        .iter()
        .find(|g| g.grant.grant_id == revoked_grant)
        .expect("revoked edge");
    assert_eq!(revoked_edge.state, GrantState::Revoked);
    assert!(
        committed
            .grants
            .iter()
            .any(|g| g.state == GrantState::Committed)
    );
    let relations = store.relations_for(&applicant_node).expect("relations");
    assert_eq!(
        relations
            .iter()
            .find(|r| r.direction.as_str() == "outbound")
            .expect("outbound relation")
            .state,
        "revoked"
    );
    assert_eq!(
        relations
            .iter()
            .find(|r| r.direction.as_str() == "inbound")
            .expect("inbound relation")
            .state,
        "active"
    );
    let connection = Connection::open(&db).expect("read");
    let tombstone: String = connection
        .query_row(
            "SELECT state FROM grant_tombstones WHERE grant_id = ?1",
            rusqlite::params![revoked_grant],
            |row| row.get(0),
        )
        .expect("tombstone");
    assert_eq!(tombstone, "revoked");
}

#[test]
fn confirm_outbound_revoked_pending_edge_terminates_revoked_without_activation() {
    let dir = tempfile::tempdir().expect("tempdir");
    let issuer = make_identity(dir.path(), "issuer");
    let applicant = make_identity(dir.path(), "applicant");
    let issuer_node = issuer.node_id().to_owned();
    let applicant_node = applicant.node_id().to_owned();
    let applicant_key =
        public_key_openssh(applicant.keypair().public_key()).expect("applicant key");
    let db = dir.path().join("issuer.db");
    create_database(&db, &issuer_node).expect("create db");
    let mut store = EnrollmentStore::open(&db).expect("open");
    let now = 3_000u64;
    let expires = now + 600;
    let nonce = "78888888888888888888888888888888";
    let token = sign_invite_token(issuer.keypair(), nonce, "outbound", expires).expect("token");
    store
        .insert_invite(
            &invite_nonce_hash(nonce),
            InviteMode::Outbound,
            expires,
            now,
        )
        .expect("invite");
    store
        .bind_token_for_test(&issuer, &token, &applicant_key, "op-outbound", now)
        .expect("bind outbound");
    let prepared = store
        .prepare_operation(
            &applicant_node,
            &issuer_node,
            "op-outbound",
            InviteMode::Outbound,
            &[],
            now,
        )
        .expect("prepare outbound");
    let refs: Vec<GrantRef> = prepared.grants.iter().map(|g| g.grant.clone()).collect();
    store
        .unlink(
            &applicant_node,
            Some(nexcab_daemon::enrollment::Direction::Inbound),
            now + 1,
        )
        .expect("revoke pending inbound");
    let rejected = store.confirm_operation(
        &applicant_node,
        &issuer_node,
        "op-outbound",
        &refs,
        "192.168.1.20:5022",
        now + 2,
    );
    assert!(
        matches!(
            rejected,
            Err(EnrollmentError::TerminalState(GrantState::Revoked))
        ),
        "all-revoked operation confirm must fail as revoked: {rejected:?}"
    );
    let view = store.operation_view("op-outbound").expect("view");
    assert_eq!(view.state, GrantState::Revoked);
    assert!(view.grants.iter().all(|g| g.state == GrantState::Revoked));
    let relations = store.relations_for(&applicant_node).expect("relations");
    assert_eq!(relations.len(), 1);
    assert_eq!(relations[0].state, "revoked");
    let connection = Connection::open(&db).expect("read");
    let tombstone: String = connection
        .query_row(
            "SELECT state FROM grant_tombstones WHERE operation_id = 'op-outbound'",
            [],
            |row| row.get(0),
        )
        .expect("tombstone");
    assert_eq!(tombstone, "revoked");
}

#[test]
fn expiry_convergence_preserves_existing_revoked_tombstone_and_aggregate() {
    let temp = tempfile::tempdir().expect("tempdir");
    let path = temp.path().join("expiry-preserve.sqlite");
    let local = "a".repeat(64);
    let issuer = "b".repeat(64);
    create_database(&path, &local).expect("create complete v1");
    let offered = GrantRef {
        caller: issuer.clone(),
        owner: local.clone(),
        grant_id: "c".repeat(64),
    };
    let reverse = GrantRef {
        caller: local.clone(),
        owner: issuer.clone(),
        grant_id: "d".repeat(64),
    };
    let mut store = EnrollmentStore::open(&path).expect("open");
    store
        .applicant_create_unbound(
            "op-expiry",
            &local,
            "key",
            &issuer,
            "127.0.0.1:5022",
            "SHA256:LLLLLLLLLLLLLLLLLLLLLLLLLLLLLLLLLLLLLLLLLLL",
            "digest-expiry",
            InviteMode::Mutual,
            Some(&offered),
            1,
        )
        .expect("create unbound");
    store
        .applicant_prepare_pending_associated(
            "op-expiry",
            &local,
            "key",
            &issuer,
            "issuer-key",
            "127.0.0.1:5022",
            "SHA256:LLLLLLLLLLLLLLLLLLLLLLLLLLLLLLLLLLLLLLLLLLL",
            "digest-expiry",
            InviteMode::Mutual,
            &[offered.clone(), reverse.clone()],
            2,
        )
        .expect("prepare");
    store
        .unlink(
            &issuer,
            Some(nexcab_daemon::enrollment::Direction::Inbound),
            3,
        )
        .expect("revoke pending inbound edge");
    let view = store
        .applicant_converge_expired_pending("op-expiry", &local, &issuer, 4)
        .expect("converge expiry");
    assert_eq!(view.state, GrantState::Revoked);
    assert_eq!(
        view.grants
            .iter()
            .find(|g| g.grant.grant_id == offered.grant_id)
            .expect("revoked edge")
            .state,
        GrantState::Revoked
    );
    assert_eq!(
        view.grants
            .iter()
            .find(|g| g.grant.grant_id == reverse.grant_id)
            .expect("expired edge")
            .state,
        GrantState::Expired
    );
    let connection = Connection::open(&path).expect("read");
    let revoked_tombstone: String = connection
        .query_row(
            "SELECT state FROM grant_tombstones WHERE grant_id = ?1",
            rusqlite::params![offered.grant_id],
            |row| row.get(0),
        )
        .expect("revoked tombstone");
    assert_eq!(revoked_tombstone, "revoked");
    let expired_tombstone: String = connection
        .query_row(
            "SELECT state FROM grant_tombstones WHERE grant_id = ?1",
            rusqlite::params![reverse.grant_id],
            |row| row.get(0),
        )
        .expect("expired tombstone");
    assert_eq!(expired_tombstone, "expired");
    let relations = store.relations_for(&issuer).expect("relations");
    assert_eq!(
        relations
            .iter()
            .find(|r| r.direction.as_str() == "inbound")
            .expect("inbound")
            .state,
        "revoked"
    );
    assert_eq!(
        relations
            .iter()
            .find(|r| r.direction.as_str() == "outbound")
            .expect("outbound")
            .state,
        "expired"
    );
}

#[test]
fn issuer_expiry_preserves_existing_revoked_tombstone() {
    let dir = tempfile::tempdir().expect("tempdir");
    let issuer = make_identity(dir.path(), "issuer");
    let applicant = make_identity(dir.path(), "applicant");
    let issuer_node = issuer.node_id().to_owned();
    let applicant_node = applicant.node_id().to_owned();
    let applicant_key =
        public_key_openssh(applicant.keypair().public_key()).expect("applicant key");
    let db = dir.path().join("issuer-expiry.db");
    create_database(&db, &issuer_node).expect("create db");
    let mut store = EnrollmentStore::open(&db).expect("open");
    let now = 4_000u64;
    let expires = now + 10;
    let nonce = "89999999999999999999999999999999";
    let token = sign_invite_token(issuer.keypair(), nonce, "mutual", expires).expect("token");
    store
        .insert_invite(&invite_nonce_hash(nonce), InviteMode::Mutual, expires, now)
        .expect("invite");
    store
        .bind_token_for_test(&issuer, &token, &applicant_key, "op-exp", now)
        .expect("bind");
    let offered = GrantRef {
        caller: issuer_node.clone(),
        owner: applicant_node.clone(),
        grant_id: hex_id("e1"),
    };
    let prepared = store
        .prepare_operation(
            &applicant_node,
            &issuer_node,
            "op-exp",
            InviteMode::Mutual,
            std::slice::from_ref(&offered),
            now,
        )
        .expect("prepare");
    store
        .unlink(
            &applicant_node,
            Some(nexcab_daemon::enrollment::Direction::Outbound),
            now + 1,
        )
        .expect("revoke pending outbound");
    let refs: Vec<GrantRef> = prepared.grants.iter().map(|g| g.grant.clone()).collect();
    let view = store
        .confirm_operation(
            &applicant_node,
            &issuer_node,
            "op-exp",
            &refs,
            "192.168.1.20:5022",
            expires + 1,
        )
        .expect("mixed expiry confirm returns authoritative terminal view");
    assert_eq!(view.state, GrantState::Revoked);
    assert!(view.grants.iter().any(|g| g.state == GrantState::Revoked));
    assert!(view.grants.iter().any(|g| g.state == GrantState::Expired));
    assert_eq!(
        view.grants
            .iter()
            .find(|g| g.grant.grant_id == offered.grant_id)
            .expect("revoked grant")
            .state,
        GrantState::Revoked
    );
    assert_eq!(prepared.grants.len(), 2);
    let recovered = store
        .recover_operation(&applicant_node, "op-exp", expires + 5)
        .expect("recover after mixed expiry");
    assert_eq!(recovered, view);
    drop(store);
    let mut reopened = EnrollmentStore::open(&db).expect("reopen issuer store");
    assert_eq!(
        reopened
            .recover_operation(&applicant_node, "op-exp", expires + 6)
            .expect("recover after restart"),
        view
    );
    let connection = Connection::open(&db).expect("read");
    let revoked_tombstone: String = connection
        .query_row(
            "SELECT state FROM grant_tombstones WHERE grant_id = ?1",
            rusqlite::params![offered.grant_id],
            |row| row.get(0),
        )
        .expect("tombstone");
    assert_eq!(revoked_tombstone, "revoked");
    let relations = reopened.relations_for(&applicant_node).expect("relations");
    assert!(
        relations
            .iter()
            .find(|r| r.direction.as_str() == "outbound")
            .expect("outbound")
            .state
            == "revoked"
    );
    assert!(
        relations
            .iter()
            .find(|r| r.direction.as_str() == "inbound")
            .expect("inbound")
            .state
            == "expired"
    );
}

#[test]
fn prepared_reprepare_requires_identical_grant_list_without_mutation() {
    let temp = tempfile::tempdir().expect("tempdir");
    let path = temp.path().join("prepared-membership.sqlite");
    let local = "a".repeat(64);
    let issuer = "b".repeat(64);
    create_database(&path, &local).expect("create complete v1");
    let mut store = EnrollmentStore::open(&path).expect("open store");
    let prepared_grant = GrantRef {
        caller: local.clone(),
        owner: issuer.clone(),
        grant_id: "e".repeat(64),
    };
    let other_grant = GrantRef {
        caller: local.clone(),
        owner: issuer.clone(),
        grant_id: "f".repeat(64),
    };
    store
        .applicant_create_unbound(
            "op-again",
            &local,
            "key",
            &issuer,
            "127.0.0.1:5022",
            "SHA256:MMMMMMMMMMMMMMMMMMMMMMMMMMMMMMMMMMMMMMMMMMM",
            "digest-again",
            InviteMode::Outbound,
            None,
            1,
        )
        .expect("create unbound");
    store
        .applicant_mark_expired_unsettled("op-again", &local)
        .expect("mark settlement");
    store
        .applicant_prepare_pending_associated(
            "op-again",
            &local,
            "key",
            &issuer,
            "issuer-key",
            "127.0.0.1:5022",
            "SHA256:MMMMMMMMMMMMMMMMMMMMMMMMMMMMMMMMMMMMMMMMMMM",
            "digest-again",
            InviteMode::Outbound,
            std::slice::from_ref(&prepared_grant),
            2,
        )
        .expect("prepare");
    let snapshot = || -> (String, String, String, i64, i64) {
        let connection = Connection::open(&path).expect("read");
        let (state, grants, result): (String, String, String) = connection
            .query_row(
                "SELECT state, grants, result FROM enrollment_operations WHERE id = 'op-again'",
                [],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
            )
            .expect("operation");
        let relations: i64 = connection
            .query_row("SELECT COUNT(*) FROM relations", [], |row| row.get(0))
            .expect("relations");
        let tombstones: i64 = connection
            .query_row("SELECT COUNT(*) FROM grant_tombstones", [], |row| {
                row.get(0)
            })
            .expect("tombstones");
        (state, grants, result, relations, tombstones)
    };
    let before = snapshot();
    let mismatch = store.applicant_prepare_pending_associated(
        "op-again",
        &local,
        "key",
        &issuer,
        "issuer-key",
        "127.0.0.1:5022",
        "SHA256:MMMMMMMMMMMMMMMMMMMMMMMMMMMMMMMMMMMMMMMMMMM",
        "digest-again",
        InviteMode::Outbound,
        std::slice::from_ref(&other_grant),
        3,
    );
    assert!(
        matches!(mismatch, Err(EnrollmentError::InvalidGrants(_))),
        "prepared recovery list mismatch must fail: {mismatch:?}"
    );
    assert_eq!(
        snapshot(),
        before,
        "rejected re-prepare must have no side effects"
    );
    // Identical prepared list remains legal.
    store
        .applicant_prepare_pending_associated(
            "op-again",
            &local,
            "key",
            &issuer,
            "issuer-key",
            "127.0.0.1:5022",
            "SHA256:MMMMMMMMMMMMMMMMMMMMMMMMMMMMMMMMMMMMMMMMMMM",
            "digest-again",
            InviteMode::Outbound,
            std::slice::from_ref(&prepared_grant),
            4,
        )
        .expect("identical re-prepare");
}

#[test]
fn applicant_applies_issuer_only_revoked_and_expired_terminal_status_without_activation() {
    let temp = tempfile::tempdir().expect("tempdir");
    let path = temp.path().join("issuer-only-revoked.sqlite");
    let local = "a".repeat(64);
    let issuer = "b".repeat(64);
    create_database(&path, &local).expect("create complete v1");
    let offered = GrantRef {
        caller: issuer.clone(),
        owner: local.clone(),
        grant_id: "1a".repeat(32),
    };
    let reverse = GrantRef {
        caller: local.clone(),
        owner: issuer.clone(),
        grant_id: "2b".repeat(32),
    };
    let mut store = EnrollmentStore::open(&path).expect("open store");
    store
        .applicant_create_unbound(
            "op-issuer-only",
            &local,
            "key",
            &issuer,
            "127.0.0.1:5022",
            "SHA256:NNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNN",
            "digest-issuer-only",
            InviteMode::Mutual,
            Some(&offered),
            1,
        )
        .expect("create unbound");
    store
        .applicant_prepare_pending_associated(
            "op-issuer-only",
            &local,
            "key",
            &issuer,
            "issuer-key",
            "127.0.0.1:5022",
            "SHA256:NNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNN",
            "digest-issuer-only",
            InviteMode::Mutual,
            &[offered.clone(), reverse.clone()],
            2,
        )
        .expect("prepare");
    let view = store
        .applicant_apply_recovered_status(
            "op-issuer-only",
            &local,
            &issuer,
            &[
                GrantResult {
                    grant: offered.clone(),
                    state: GrantState::Revoked,
                },
                GrantResult {
                    grant: reverse.clone(),
                    state: GrantState::Expired,
                },
            ],
            3,
        )
        .expect("apply authoritative mixed terminal status");
    assert_eq!(view.state, GrantState::Revoked);
    assert_eq!(
        view.grants
            .iter()
            .find(|g| g.grant.grant_id == offered.grant_id)
            .expect("revoked edge")
            .state,
        GrantState::Revoked
    );
    assert_eq!(
        view.grants
            .iter()
            .find(|g| g.grant.grant_id == reverse.grant_id)
            .expect("expired edge")
            .state,
        GrantState::Expired
    );
    let relations = store.relations_for(&issuer).expect("relations");
    assert_eq!(
        relations
            .iter()
            .find(|r| r.direction.as_str() == "inbound")
            .expect("inbound")
            .state,
        "revoked"
    );
    assert_eq!(
        relations
            .iter()
            .find(|r| r.direction.as_str() == "outbound")
            .expect("outbound")
            .state,
        "expired"
    );
    let connection = Connection::open(&path).expect("read");
    let revoked: String = connection
        .query_row(
            "SELECT state FROM grant_tombstones WHERE grant_id = ?1",
            rusqlite::params![offered.grant_id],
            |row| row.get(0),
        )
        .expect("revoked tombstone");
    assert_eq!(revoked, "revoked");
    let expired: String = connection
        .query_row(
            "SELECT state FROM grant_tombstones WHERE grant_id = ?1",
            rusqlite::params![reverse.grant_id],
            |row| row.get(0),
        )
        .expect("expired tombstone");
    assert_eq!(expired, "expired");
    drop(connection);
    drop(store);
    let mut reopened = EnrollmentStore::open(&path).expect("reopen applicant store");
    let retried = reopened
        .applicant_apply_recovered_status(
            "op-issuer-only",
            &local,
            &issuer,
            &[
                GrantResult {
                    grant: offered.clone(),
                    state: GrantState::Revoked,
                },
                GrantResult {
                    grant: reverse.clone(),
                    state: GrantState::Expired,
                },
            ],
            4,
        )
        .expect("idempotent retry after restart");
    assert_eq!(retried.state, GrantState::Revoked);
    let relations = reopened
        .relations_for(&issuer)
        .expect("relations after restart");
    assert!(relations.iter().all(|r| r.state != "active"));
}

#[test]
fn issuer_confirm_mixed_superseded_and_expired_returns_authoritative_view() {
    let dir = tempfile::tempdir().expect("tempdir");
    let issuer = make_identity(dir.path(), "issuer");
    let applicant = make_identity(dir.path(), "applicant");
    let issuer_node = issuer.node_id().to_owned();
    let applicant_node = applicant.node_id().to_owned();
    let applicant_key =
        public_key_openssh(applicant.keypair().public_key()).expect("applicant key");
    let db = dir.path().join("issuer-superseded-expiry.db");
    create_database(&db, &issuer_node).expect("create db");
    let mut store = EnrollmentStore::open(&db).expect("open");
    let now = 5_000u64;
    let expires = now + 10;
    let nonce1 = "9a".repeat(16);
    let token1 = sign_invite_token(issuer.keypair(), &nonce1, "mutual", expires).expect("token1");
    store
        .insert_invite(
            &invite_nonce_hash(&nonce1),
            InviteMode::Mutual,
            expires,
            now,
        )
        .expect("invite1");
    store
        .bind_token_for_test(&issuer, &token1, &applicant_key, "op-mutual", now)
        .expect("bind op1");
    let offered = GrantRef {
        caller: issuer_node.clone(),
        owner: applicant_node.clone(),
        grant_id: "9b".repeat(32),
    };
    let prepared = store
        .prepare_operation(
            &applicant_node,
            &issuer_node,
            "op-mutual",
            InviteMode::Mutual,
            std::slice::from_ref(&offered),
            now,
        )
        .expect("prepare mutual");
    // A new outbound confirmation replaces one direction of the pending mutual
    // operation, leaving a superseded tombstone known only to the issuer.
    let nonce2 = "9c".repeat(16);
    let token2 = sign_invite_token(issuer.keypair(), &nonce2, "outbound", expires).expect("token2");
    store
        .insert_invite(
            &invite_nonce_hash(&nonce2),
            InviteMode::Outbound,
            expires,
            now,
        )
        .expect("invite2");
    store
        .bind_token_for_test(&issuer, &token2, &applicant_key, "op-new", now + 1)
        .expect("bind op2");
    let prepared2 = store
        .prepare_operation(
            &applicant_node,
            &issuer_node,
            "op-new",
            InviteMode::Outbound,
            &[],
            now + 1,
        )
        .expect("prepare outbound");
    let refs2: Vec<GrantRef> = prepared2.grants.iter().map(|g| g.grant.clone()).collect();
    // Find which old mutual grant is caller=applicant, owner=issuer (the
    // direction an outbound issuer edge replaces).
    let replaced_old_grant = prepared
        .grants
        .iter()
        .find(|g| g.grant.caller == applicant_node && g.grant.owner == issuer_node)
        .expect("old issuer-owned edge")
        .grant
        .grant_id
        .clone();
    store
        .confirm_operation(
            &applicant_node,
            &issuer_node,
            "op-new",
            &refs2,
            "192.168.1.20:5022",
            now + 2,
        )
        .expect("confirm replacement");
    let tombstone: String = Connection::open(&db)
        .expect("read")
        .query_row(
            "SELECT state FROM grant_tombstones WHERE grant_id = ?1",
            rusqlite::params![replaced_old_grant],
            |row| row.get(0),
        )
        .expect("superseded tombstone");
    assert_eq!(tombstone, "superseded");
    let refs1: Vec<GrantRef> = prepared.grants.iter().map(|g| g.grant.clone()).collect();
    let view = store
        .confirm_operation(
            &applicant_node,
            &issuer_node,
            "op-mutual",
            &refs1,
            "192.168.1.20:5022",
            expires + 1,
        )
        .expect("mixed superseded+expired confirm returns authoritative view");
    assert_eq!(view.state, GrantState::Expired);
    assert_eq!(
        view.grants
            .iter()
            .find(|g| g.grant.grant_id == replaced_old_grant)
            .expect("superseded edge")
            .state,
        GrantState::Superseded
    );
    assert!(view.grants.iter().any(|g| g.state == GrantState::Expired));
    let connection = Connection::open(&db).expect("read");
    let superseded_tombstone: String = connection
        .query_row(
            "SELECT state FROM grant_tombstones WHERE grant_id = ?1",
            rusqlite::params![replaced_old_grant],
            |row| row.get(0),
        )
        .expect("superseded tombstone");
    assert_eq!(superseded_tombstone, "superseded");
    let relations = store.relations_for(&applicant_node).expect("relations");
    assert!(
        relations
            .iter()
            .filter(|r| r.operation_id == "op-mutual")
            .all(|r| r.state != "active"),
        "old mutual operation must not keep an active relation"
    );
    // All-expired pure expiry still returns the plain Expired error.
    let nonce3 = "9d".repeat(16);
    let token3 = sign_invite_token(issuer.keypair(), &nonce3, "outbound", expires).expect("token3");
    store
        .insert_invite(
            &invite_nonce_hash(&nonce3),
            InviteMode::Outbound,
            expires,
            now,
        )
        .expect("invite3");
    store
        .bind_token_for_test(&issuer, &token3, &applicant_key, "op-pure-exp", now + 3)
        .expect("bind pure exp");
    let prepared3 = store
        .prepare_operation(
            &applicant_node,
            &issuer_node,
            "op-pure-exp",
            InviteMode::Outbound,
            &[],
            now + 3,
        )
        .expect("prepare pure exp");
    let refs3: Vec<GrantRef> = prepared3.grants.iter().map(|g| g.grant.clone()).collect();
    let pure_error = store
        .confirm_operation(
            &applicant_node,
            &issuer_node,
            "op-pure-exp",
            &refs3,
            "192.168.1.20:5022",
            expires + 2,
        )
        .expect_err("pure expiry must remain plain Expired");
    assert!(matches!(pure_error, EnrollmentError::Expired));
    let pure_view = store.operation_view("op-pure-exp").expect("pure view");
    assert_eq!(pure_view.state, GrantState::Expired);
    assert!(
        pure_view
            .grants
            .iter()
            .all(|g| g.state == GrantState::Expired)
    );
}

#[test]
fn applicant_applies_issuer_only_superseded_and_expired_status_without_activation() {
    let temp = tempfile::tempdir().expect("tempdir");
    let path = temp.path().join("issuer-only-superseded.sqlite");
    let local = "a".repeat(64);
    let issuer = "b".repeat(64);
    create_database(&path, &local).expect("create complete v1");
    let offered = GrantRef {
        caller: issuer.clone(),
        owner: local.clone(),
        grant_id: "3c".repeat(32),
    };
    let reverse = GrantRef {
        caller: local.clone(),
        owner: issuer.clone(),
        grant_id: "4d".repeat(32),
    };
    let mut store = EnrollmentStore::open(&path).expect("open store");
    store
        .applicant_create_unbound(
            "op-sup-exp",
            &local,
            "key",
            &issuer,
            "127.0.0.1:5022",
            "SHA256:OOOOOOOOOOOOOOOOOOOOOOOOOOOOOOOOOOOOOOOOOOO",
            "digest-sup-exp",
            InviteMode::Mutual,
            Some(&offered),
            1,
        )
        .expect("create unbound");
    store
        .applicant_prepare_pending_associated(
            "op-sup-exp",
            &local,
            "key",
            &issuer,
            "issuer-key",
            "127.0.0.1:5022",
            "SHA256:OOOOOOOOOOOOOOOOOOOOOOOOOOOOOOOOOOOOOOOOOOO",
            "digest-sup-exp",
            InviteMode::Mutual,
            &[offered.clone(), reverse.clone()],
            2,
        )
        .expect("prepare");
    let view = store
        .applicant_apply_recovered_status(
            "op-sup-exp",
            &local,
            &issuer,
            &[
                GrantResult {
                    grant: reverse.clone(),
                    state: GrantState::Superseded,
                },
                GrantResult {
                    grant: offered.clone(),
                    state: GrantState::Expired,
                },
            ],
            3,
        )
        .expect("apply authoritative superseded+expired status");
    assert_eq!(view.state, GrantState::Expired);
    let relations = store.relations_for(&issuer).expect("relations");
    assert!(relations.iter().all(|r| r.state != "active"));
    let connection = Connection::open(&path).expect("read");
    for (grant_id, expected) in [
        (&reverse.grant_id, "superseded"),
        (&offered.grant_id, "expired"),
    ] {
        let state: String = connection
            .query_row(
                "SELECT state FROM grant_tombstones WHERE grant_id = ?1",
                rusqlite::params![grant_id],
                |row| row.get(0),
            )
            .expect("tombstone");
        assert_eq!(state, expected);
    }
}

#[test]
fn confirm_after_recovery_pre_settled_mixed_terminal_preserves_per_edge_state() {
    let temp = tempfile::tempdir().expect("tempdir");
    let issuer = make_identity(temp.path(), "issuer");
    let applicant = make_identity(temp.path(), "applicant");
    let issuer_node = issuer.node_id().to_owned();
    let applicant_node = applicant.node_id().to_owned();
    let applicant_key =
        public_key_openssh(applicant.keypair().public_key()).expect("applicant key");
    let issuer_key = public_key_openssh(issuer.keypair().public_key()).expect("issuer key");
    let issuer_db = temp.path().join("issuer-pre-settled.db");
    let applicant_db = temp.path().join("applicant-pre-settled.db");
    create_database(&issuer_db, &issuer_node).expect("create issuer db");
    create_database(&applicant_db, &applicant_node).expect("create applicant db");
    let mut issuer_store = EnrollmentStore::open(&issuer_db).expect("open issuer");
    let mut applicant_store = EnrollmentStore::open(&applicant_db).expect("open applicant");
    let now = 6_000u64;
    let expires = now + 10;
    let nonce = "ab".repeat(16);
    let token = sign_invite_token(issuer.keypair(), &nonce, "mutual", expires).expect("token");
    issuer_store
        .insert_invite(&invite_nonce_hash(&nonce), InviteMode::Mutual, expires, now)
        .expect("insert invite");
    issuer_store
        .bind_token_for_test(&issuer, &token, &applicant_key, "op-pre", now)
        .expect("bind op-pre");
    let offered = GrantRef {
        caller: issuer_node.clone(),
        owner: applicant_node.clone(),
        grant_id: "ba".repeat(32),
    };
    let prepared = issuer_store
        .prepare_operation(
            &applicant_node,
            &issuer_node,
            "op-pre",
            InviteMode::Mutual,
            std::slice::from_ref(&offered),
            now,
        )
        .expect("prepare mutual");
    let refs: Vec<GrantRef> = prepared.grants.iter().map(|g| g.grant.clone()).collect();
    let superseded_grant = prepared
        .grants
        .iter()
        .find(|g| g.grant.caller == applicant_node && g.grant.owner == issuer_node)
        .expect("issuer-owned edge")
        .grant
        .grant_id
        .clone();
    // New outbound confirm supersedes one mutual edge on the issuer only.
    let nonce2 = "bb".repeat(16);
    let token2 = sign_invite_token(issuer.keypair(), &nonce2, "outbound", expires).expect("token2");
    issuer_store
        .insert_invite(
            &invite_nonce_hash(&nonce2),
            InviteMode::Outbound,
            expires,
            now,
        )
        .expect("invite2");
    issuer_store
        .bind_token_for_test(&issuer, &token2, &applicant_key, "op-new", now + 1)
        .expect("bind new");
    let prepared2 = issuer_store
        .prepare_operation(
            &applicant_node,
            &issuer_node,
            "op-new",
            InviteMode::Outbound,
            &[],
            now + 1,
        )
        .expect("prepare new");
    let refs2: Vec<GrantRef> = prepared2.grants.iter().map(|g| g.grant.clone()).collect();
    issuer_store
        .confirm_operation(
            &applicant_node,
            &issuer_node,
            "op-new",
            &refs2,
            "192.168.1.20:5022",
            now + 2,
        )
        .expect("confirm new");

    // Applicant has the matching prepared list and previously observed a
    // pending status (as a real recovery flow would).
    applicant_store
        .applicant_create_unbound(
            "op-pre",
            &applicant_node,
            &applicant_key,
            &issuer_node,
            "127.0.0.1:5022",
            "SHA256:PPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPP",
            "digest-pre",
            InviteMode::Mutual,
            Some(&offered),
            now,
        )
        .expect("create applicant unbound");
    applicant_store
        .applicant_prepare_pending_associated(
            "op-pre",
            &applicant_node,
            &applicant_key,
            &issuer_node,
            &issuer_key,
            "127.0.0.1:5022",
            "SHA256:PPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPP",
            "digest-pre",
            InviteMode::Mutual,
            &refs,
            now + 1,
        )
        .expect("prepare applicant");
    let pending_before = issuer_store
        .recover_operation(&applicant_node, "op-pre", now + 2)
        .expect("pending status before expiry");
    assert_eq!(pending_before.state, GrantState::Pending);

    // Another authorized recovery settles the issuer operation first.
    let settled = issuer_store
        .recover_operation(&applicant_node, "op-pre", expires + 1)
        .expect("recovery settles expiry first");
    assert_eq!(settled.state, GrantState::Expired);
    assert_eq!(
        settled
            .grants
            .iter()
            .find(|g| g.grant.grant_id == superseded_grant)
            .expect("superseded edge")
            .state,
        GrantState::Superseded
    );
    // Confirm arrives after that settlement: matching list gets the same
    // authoritative per-edge view instead of a scalar expiry error.
    let confirm_view = issuer_store
        .confirm_operation(
            &applicant_node,
            &issuer_node,
            "op-pre",
            &refs,
            "192.168.1.20:5022",
            expires + 2,
        )
        .expect("confirm after pre-settlement returns authoritative view");
    assert_eq!(confirm_view, settled);
    // A different grant list must not obtain the bound operation's view.
    let other = GrantRef {
        caller: applicant_node.clone(),
        owner: issuer_node.clone(),
        grant_id: "cc".repeat(32),
    };
    let mut wrong_refs = refs.clone();
    if let Some(first) = wrong_refs.first_mut() {
        *first = other;
    }
    let wrong = issuer_store.confirm_operation(
        &applicant_node,
        &issuer_node,
        "op-pre",
        &wrong_refs,
        "192.168.1.20:5022",
        expires + 3,
    );
    assert!(matches!(wrong, Err(EnrollmentError::InvalidGrants(_))));

    // Applicant applies the authoritative result and both sides agree.
    let applied = applicant_store
        .applicant_apply_recovered_status(
            "op-pre",
            &applicant_node,
            &issuer_node,
            &confirm_view.grants,
            expires + 4,
        )
        .expect("apply authoritative pre-settled view");
    assert_eq!(applied.state, GrantState::Expired);
    assert_eq!(
        applied
            .grants
            .iter()
            .find(|g| g.grant.grant_id == superseded_grant)
            .expect("superseded edge")
            .state,
        GrantState::Superseded
    );
    for (db, issuer_side) in [(&issuer_db, true), (&applicant_db, false)] {
        let mut store = EnrollmentStore::open(db).expect("reopen");
        let view = store.operation_view("op-pre").expect("view after reopen");
        assert_eq!(view, settled);
        let peer = if issuer_side {
            &applicant_node
        } else {
            &issuer_node
        };
        assert!(
            store
                .relations_for(peer)
                .expect("relations")
                .iter()
                .filter(|r| r.operation_id == "op-pre")
                .all(|r| r.state != "active")
        );
        let connection = Connection::open(db).expect("read");
        for (grant_id, expected) in [
            (&superseded_grant, "superseded"),
            (&offered.grant_id, "expired"),
        ] {
            let state: String = connection
                .query_row(
                    "SELECT state FROM grant_tombstones WHERE grant_id = ?1",
                    rusqlite::params![grant_id],
                    |row| row.get(0),
                )
                .expect("tombstone");
            assert_eq!(state, expected);
        }
    }
}

#[test]
fn outbound_direction_validation_rejects_reverse_grants_at_store_entries() {
    let temp = tempfile::tempdir().expect("tempdir");
    let path = temp.path().join("outbound-direction.sqlite");
    let local = "a".repeat(64);
    let issuer = "b".repeat(64);
    create_database(&path, &local).expect("create complete v1");
    let mut store = EnrollmentStore::open(&path).expect("open store");
    let forward = GrantRef {
        caller: local.clone(),
        owner: issuer.clone(),
        grant_id: "1e".repeat(32),
    };
    let reverse = GrantRef {
        caller: issuer.clone(),
        owner: local.clone(),
        grant_id: "2f".repeat(32),
    };
    store
        .applicant_create_unbound(
            "op-dir",
            &local,
            "key",
            &issuer,
            "127.0.0.1:5022",
            "SHA256:QQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQ",
            "digest-dir",
            InviteMode::Outbound,
            None,
            1,
        )
        .expect("create unbound");
    let snapshot = || -> (String, String, String, i64, i64) {
        let connection = Connection::open(&path).expect("read");
        let (state, grants, result): (String, String, String) = connection
            .query_row(
                "SELECT state, grants, result FROM enrollment_operations WHERE id = 'op-dir'",
                [],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
            )
            .expect("operation");
        let relations: i64 = connection
            .query_row("SELECT COUNT(*) FROM relations", [], |row| row.get(0))
            .expect("relations");
        let tombstones: i64 = connection
            .query_row("SELECT COUNT(*) FROM grant_tombstones", [], |row| {
                row.get(0)
            })
            .expect("tombstones");
        (state, grants, result, relations, tombstones)
    };
    let before = snapshot();
    let rejected_prepare = store.applicant_prepare_pending_associated(
        "op-dir",
        &local,
        "key",
        &issuer,
        "issuer-key",
        "127.0.0.1:5022",
        "SHA256:QQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQ",
        "digest-dir",
        InviteMode::Outbound,
        std::slice::from_ref(&reverse),
        2,
    );
    assert!(matches!(
        rejected_prepare,
        Err(EnrollmentError::InvalidGrants(_))
    ));
    assert_eq!(snapshot(), before);
    store
        .applicant_prepare_pending_associated(
            "op-dir",
            &local,
            "key",
            &issuer,
            "issuer-key",
            "127.0.0.1:5022",
            "SHA256:QQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQ",
            "digest-dir",
            InviteMode::Outbound,
            std::slice::from_ref(&forward),
            2,
        )
        .expect("prepare correct direction");
    let prepared_snapshot = snapshot();
    let rejected_apply = store.applicant_apply_recovered_status(
        "op-dir",
        &local,
        &issuer,
        &[GrantResult {
            grant: reverse,
            state: GrantState::Committed,
        }],
        3,
    );
    assert!(matches!(
        rejected_apply,
        Err(EnrollmentError::InvalidGrants(_))
    ));
    assert_eq!(snapshot(), prepared_snapshot);
}

#[test]
fn applicant_revoke_preserves_terminal_metadata_and_same_token_relookup() {
    let temp = tempfile::tempdir().expect("tempdir");
    let path = temp.path().join("revoke-metadata.sqlite");
    let local = "a".repeat(64);
    let issuer = "b".repeat(64);
    create_database(&path, &local).expect("create complete v1");
    let mut store = EnrollmentStore::open(&path).expect("open store");
    let grant = GrantRef {
        caller: local.clone(),
        owner: issuer.clone(),
        grant_id: "3a".repeat(32),
    };
    store
        .applicant_create_unbound(
            "op-revoked",
            &local,
            "key",
            &issuer,
            "127.0.0.1:5022",
            "SHA256:RRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRR",
            "digest-revoked",
            InviteMode::Outbound,
            None,
            1,
        )
        .expect("create unbound");
    store
        .applicant_mark_expired_unsettled("op-revoked", &local)
        .expect("mark settlement");
    store
        .applicant_prepare_pending_associated(
            "op-revoked",
            &local,
            "key",
            &issuer,
            "issuer-key",
            "127.0.0.1:5022",
            "SHA256:RRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRR",
            "digest-revoked",
            InviteMode::Outbound,
            std::slice::from_ref(&grant),
            2,
        )
        .expect("prepare");
    store
        .applicant_apply_recovered_status(
            "op-revoked",
            &local,
            &issuer,
            &[GrantResult {
                grant: grant.clone(),
                state: GrantState::Committed,
            }],
            3,
        )
        .expect("commit");
    store
        .unlink(
            &issuer,
            Some(nexcab_daemon::enrollment::Direction::Outbound),
            4,
        )
        .expect("revoke committed edge");
    let result_text = |db: &Path, operation_id: &str| -> String {
        Connection::open(db)
            .expect("read")
            .query_row(
                "SELECT result FROM enrollment_operations WHERE id = ?1",
                rusqlite::params![operation_id],
                |row| row.get(0),
            )
            .expect("result")
    };
    let result = result_text(&path, "op-revoked");
    assert!(result.contains("token_digest=digest-revoked"), "{result}");
    assert!(result.contains("issuer="), "{result}");
    assert!(result.contains("pin="), "{result}");
    assert!(result.contains("phase=prepared"), "{result}");
    assert!(!result.contains("settlement="), "{result}");
    drop(store);
    let mut reopened = EnrollmentStore::open(&path).expect("reopen");
    let record = reopened
        .applicant_operation_by_token_digest(&local, "digest-revoked")
        .expect("lookup")
        .expect("terminal operation retained");
    assert_eq!(record.operation_id, "op-revoked");
    assert_eq!(record.state, GrantState::Revoked);
    let ops: i64 = Connection::open(&path)
        .expect("read")
        .query_row("SELECT COUNT(*) FROM enrollment_operations", [], |row| {
            row.get(0)
        })
        .expect("ops");
    assert_eq!(ops, 1);

    // Remote relation.revoke goes through the same metadata-preserving path.
    let temp2 = tempfile::tempdir().expect("tempdir2");
    let path2 = temp2.path().join("remote-revoke-metadata.sqlite");
    create_database(&path2, &local).expect("create complete v1");
    let mut store2 = EnrollmentStore::open(&path2).expect("open store");
    let grant2 = GrantRef {
        caller: local.clone(),
        owner: issuer.clone(),
        grant_id: "4b".repeat(32),
    };
    store2
        .applicant_create_unbound(
            "op-remote",
            &local,
            "key",
            &issuer,
            "127.0.0.1:5022",
            "SHA256:SSSSSSSSSSSSSSSSSSSSSSSSSSSSSSSSSSSSSSSSSSS",
            "digest-remote",
            InviteMode::Outbound,
            None,
            1,
        )
        .expect("create unbound");
    store2
        .applicant_prepare_pending_associated(
            "op-remote",
            &local,
            "key",
            &issuer,
            "issuer-key",
            "127.0.0.1:5022",
            "SHA256:SSSSSSSSSSSSSSSSSSSSSSSSSSSSSSSSSSSSSSSSSSS",
            "digest-remote",
            InviteMode::Outbound,
            std::slice::from_ref(&grant2),
            2,
        )
        .expect("prepare");
    store2
        .applicant_apply_recovered_status(
            "op-remote",
            &local,
            &issuer,
            &[GrantResult {
                grant: grant2.clone(),
                state: GrantState::Committed,
            }],
            3,
        )
        .expect("commit");
    store2
        .revoke_grants_from_remote(
            &local,
            &issuer,
            &[(local.clone(), issuer.clone(), grant2.grant_id.clone())],
            4,
        )
        .expect("remote revoke");
    drop(store2);
    let mut reopened2 = EnrollmentStore::open(&path2).expect("reopen2");
    let record2 = reopened2
        .applicant_operation_by_token_digest(&local, "digest-remote")
        .expect("lookup2")
        .expect("terminal operation retained2");
    assert_eq!(record2.state, GrantState::Revoked);
    let result2 = result_text(&path2, "op-remote");
    assert!(result2.contains("token_digest=digest-remote"), "{result2}");
    assert!(!result2.contains("settlement="), "{result2}");
}
