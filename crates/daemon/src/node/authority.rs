//! Enrollment authority implementation backed by the local enrollment store.

use std::sync::{Arc, Mutex, TryLockError};
use std::time::Duration;
use tokio::sync::watch;
use tokio::time::Instant;

use nexcab_protocol::enrollment::{
    EnrollmentErrorCode, GrantRef as ProtocolGrantRef, InviteMode as ProtocolMode,
};
use nexcab_transport::enrollment::{BindFuture, EnrollmentAuthority, EnrollmentView};
use nexcab_transport::{InviteTokenClaims, node_id_for_public_key, parse_public_key};

use crate::enrollment::{
    BindAttempt, EnrollmentError, EnrollmentStore, GrantRef, GrantState, OperationView,
};
use crate::identity::Identity;
use crate::peer::PeerManager;

use super::types::{daemon_grant_ref, daemon_mode, now_secs, protocol_mode, protocol_state};

/// Authority implementation backed by the daemon enrollment store.
pub struct DaemonAuthority {
    store: Arc<Mutex<EnrollmentStore>>,
    local_node: String,
    shutdown: Option<watch::Receiver<bool>>,
    peer_manager: Arc<Mutex<Option<PeerManager>>>,
}

impl DaemonAuthority {
    /// Creates an authority for the local node identity.
    pub fn new(
        store: Arc<Mutex<EnrollmentStore>>,
        identity: &Identity,
        peer_manager: Arc<Mutex<Option<PeerManager>>>,
    ) -> Result<Self, EnrollmentError> {
        Ok(Self {
            store,
            local_node: identity.node_id().to_owned(),
            shutdown: None,
            peer_manager,
        })
    }

    fn map_error(error: EnrollmentError) -> EnrollmentErrorCode {
        match error {
            EnrollmentError::InvalidToken(_) => EnrollmentErrorCode::InvalidToken,
            EnrollmentError::Expired => EnrollmentErrorCode::TokenExpired,
            EnrollmentError::Conflict(_) => EnrollmentErrorCode::NonceConflict,
            EnrollmentError::InvalidGrants(_) => EnrollmentErrorCode::InvalidGrants,
            EnrollmentError::IdentityMismatch | EnrollmentError::NotFound => {
                EnrollmentErrorCode::IdentityMismatch
            }
            EnrollmentError::TerminalState(GrantState::Expired) => {
                EnrollmentErrorCode::OperationExpired
            }
            EnrollmentError::TerminalState(_) => EnrollmentErrorCode::IdentityMismatch,
            _ => EnrollmentErrorCode::Internal,
        }
    }

    fn convert_view(view: &OperationView) -> EnrollmentView {
        EnrollmentView {
            mode: protocol_mode(view.mode),
            state: protocol_state(view.state),
            grants: view
                .grants
                .iter()
                .map(|item| nexcab_protocol::enrollment::GrantResult {
                    caller: item.grant.caller.clone(),
                    owner: item.grant.owner.clone(),
                    grant_id: item.grant.grant_id.clone(),
                    state: protocol_state(item.state),
                })
                .collect(),
        }
    }
}

impl EnrollmentAuthority for DaemonAuthority {
    fn bind(
        &self,
        claims: &InviteTokenClaims,
        applicant_key_openssh: &str,
        operation_id: &str,
        now: u64,
    ) -> Result<String, EnrollmentErrorCode> {
        let applicant = parse_public_key(applicant_key_openssh)
            .map_err(|_| EnrollmentErrorCode::InvalidToken)?;
        let mut store = self.store.lock().expect("enrollment store");
        store
            .bind_invite(claims, applicant_key_openssh, operation_id, now)
            .map_err(Self::map_error)?;
        Ok(node_id_for_public_key(&applicant))
    }

    fn bind_async<'a>(
        &'a self,
        claims: &'a InviteTokenClaims,
        applicant_key_openssh: &'a str,
        operation_id: &'a str,
        now: u64,
    ) -> BindFuture<'a> {
        Box::pin(async move {
            let applicant = parse_public_key(applicant_key_openssh)
                .map_err(|_| EnrollmentErrorCode::InvalidToken)?;
            let mut attempt = self
                .store
                .lock()
                .expect("enrollment store")
                .try_bind_invite(claims, applicant_key_openssh, operation_id, || Ok(now))
                .map_err(Self::map_error)?;
            let deadline = Instant::now() + Duration::from_millis(50);
            let stopped = || {
                self.shutdown
                    .as_ref()
                    .is_some_and(|rx| *rx.borrow() || rx.has_changed().is_err())
            };
            while let BindAttempt::Contended(error) = attempt {
                // Only a failed BEGIN reaches this loop. Never yield with a
                // store guard, and never block to reacquire it after a wait.
                let mut store = loop {
                    if stopped() || Instant::now() >= deadline {
                        return Err(Self::map_error(error));
                    }
                    if now_secs() >= claims.expires_at {
                        return Err(EnrollmentErrorCode::TokenExpired);
                    }
                    let wake = (Instant::now() + Duration::from_millis(5)).min(deadline);
                    tokio::time::sleep_until(wake).await;
                    if stopped() || Instant::now() >= deadline {
                        return Err(Self::map_error(error));
                    }
                    match self.store.try_lock() {
                        Err(TryLockError::WouldBlock) => continue,
                        result => break result.expect("enrollment store"),
                    }
                };
                attempt = store
                    .try_bind_invite(claims, applicant_key_openssh, operation_id, || {
                        let current = now.max(now_secs());
                        if current >= claims.expires_at {
                            return Err(EnrollmentError::Expired);
                        }
                        if stopped() || Instant::now() >= deadline {
                            return Err(error);
                        }
                        Ok(current)
                    })
                    .map_err(Self::map_error)?;
            }
            Ok(node_id_for_public_key(&applicant))
        })
    }

    fn prepare(
        &self,
        applicant_node: &str,
        operation_id: &str,
        mode: ProtocolMode,
        offered: &[ProtocolGrantRef],
        now: u64,
    ) -> Result<EnrollmentView, EnrollmentErrorCode> {
        let offered_daemon: Vec<GrantRef> = offered.iter().map(daemon_grant_ref).collect();
        let mut store = self.store.lock().expect("enrollment store");
        let view = store
            .prepare_operation(
                applicant_node,
                &self.local_node,
                operation_id,
                daemon_mode(mode),
                &offered_daemon,
                now,
            )
            .map_err(Self::map_error)?;
        Ok(Self::convert_view(&view))
    }

    fn confirm(
        &self,
        applicant_node: &str,
        operation_id: &str,
        grants: &[ProtocolGrantRef],
        applicant_addresses: &str,
        now: u64,
    ) -> Result<EnrollmentView, EnrollmentErrorCode> {
        let grants_daemon: Vec<GrantRef> = grants.iter().map(daemon_grant_ref).collect();
        let result = {
            let mut store = self.store.lock().expect("enrollment store");
            store
                .confirm_operation(
                    applicant_node,
                    &self.local_node,
                    operation_id,
                    &grants_daemon,
                    applicant_addresses,
                    now,
                )
                .map_err(Self::map_error)
                .map(|view| Self::convert_view(&view))
        };
        if result.is_ok() {
            // A newly committed relation can make an active node dial the
            // applicant immediately; re-evaluate that peer's connection.
            if let Some(manager) = self.peer_manager.lock().expect("peer manager").clone() {
                manager.refresh_peer(applicant_node);
            }
        }
        result
    }

    fn recover(
        &self,
        applicant_node: &str,
        operation_id: &str,
        now: u64,
    ) -> Result<EnrollmentView, EnrollmentErrorCode> {
        let mut store = self.store.lock().expect("enrollment store");
        let view = store
            .recover_operation(applicant_node, operation_id, now)
            .map_err(Self::map_error)?;
        Ok(Self::convert_view(&view))
    }

    fn bound_applicant(&self, applicant_key_openssh: &str) -> Option<String> {
        let mut store = self.store.lock().expect("enrollment store");
        match store.bound_applicant(applicant_key_openssh) {
            Ok(Some(node)) if node != self.local_node => Some(node),
            _ => None,
        }
    }

    fn ready_key_authorized(&self, key_openssh: &str) -> bool {
        let Ok(key) = parse_public_key(key_openssh) else {
            return false;
        };
        let node_id = node_id_for_public_key(&key);
        let mut store = self.store.lock().expect("enrollment store");
        match store.relations_for(&node_id) {
            Ok(relations) => relations.iter().any(|r| r.state == "active"),
            Err(_) => false,
        }
    }
}

impl DaemonAuthority {
    pub(super) fn into_trait(
        mut self,
        shutdown: watch::Receiver<bool>,
    ) -> Arc<dyn EnrollmentAuthority> {
        self.shutdown = Some(shutdown);
        Arc::new(self)
    }
}

#[cfg(test)]
mod tests {
    use std::task::{Context, Waker};

    use nexcab_transport::{NodeKeypair, invite_nonce_hash, public_key_openssh};
    use rusqlite::Connection;

    use super::*;
    use crate::node::types::now_secs;

    struct Fixture {
        authority: DaemonAuthority,
        other: Connection,
        claims: InviteTokenClaims,
        key: String,
        _dir: tempfile::TempDir,
    }

    impl Fixture {
        fn new() -> Self {
            let dir = tempfile::tempdir().unwrap();
            let identity = Identity::load_or_create(&dir.path().join("identity")).unwrap();
            let path = dir.path().join("store.sqlite");
            crate::storage::create_database(&path, identity.node_id()).unwrap();
            let mut store = EnrollmentStore::open(&path).unwrap();
            store.use_nonblocking_busy_policy().unwrap();
            let now = now_secs();
            let claims = InviteTokenClaims {
                issuer: identity.node_id().to_owned(),
                nonce: nexcab_transport::random_hex(16),
                mode: "mutual".to_owned(),
                expires_at: now + 60,
            };
            store
                .insert_invite(
                    &invite_nonce_hash(&claims.nonce),
                    crate::enrollment::InviteMode::Mutual,
                    claims.expires_at,
                    now,
                )
                .unwrap();
            let authority = DaemonAuthority::new(
                Arc::new(Mutex::new(store)),
                &identity,
                Arc::new(Mutex::new(None)),
            )
            .unwrap();
            Self {
                authority,
                other: Connection::open(path).unwrap(),
                claims,
                key: public_key_openssh(NodeKeypair::generate().unwrap().public_key()).unwrap(),
                _dir: dir,
            }
        }

        fn check(&self, expected: &str, operations: u32) {
            let state: String = self
                .other
                .query_row("SELECT state FROM invites", [], |row| row.get(0))
                .unwrap();
            assert_eq!(state, expected);
            let counts: (u32, u32) = self
                .other
                .query_row(
                    "SELECT (SELECT count(*) FROM enrollment_operations), (SELECT count(*) FROM relations)",
                    [],
                    |row| Ok((row.get(0)?, row.get(1)?)),
                )
                .unwrap();
            assert_eq!(counts, (operations, 0));
        }
    }

    #[tokio::test]
    async fn receiver_binding_yields_without_the_store_and_commits_once() {
        let fixture = Fixture::new();
        fixture.other.execute_batch("BEGIN IMMEDIATE").unwrap();
        let mut bind =
            fixture
                .authority
                .bind_async(&fixture.claims, &fixture.key, "op", now_secs());
        assert!(
            bind.as_mut()
                .poll(&mut Context::from_waker(Waker::noop()))
                .is_pending()
        );
        assert!(fixture.authority.store.try_lock().is_ok());
        fixture.check("pending", 0);
        fixture.other.execute_batch("ROLLBACK").unwrap();
        let result = bind.await.unwrap();
        assert_eq!(
            result,
            node_id_for_public_key(&parse_public_key(&fixture.key).unwrap())
        );
        fixture.check("consumed", 1);
    }

    #[tokio::test]
    async fn receiver_binding_does_not_redo_a_busy_commit() {
        let fixture = Fixture::new();
        // A rollback-journal reader permits the writer to begin, but not to commit.
        fixture
            .other
            .execute_batch("BEGIN; SELECT state FROM invites")
            .unwrap();
        let mut bind =
            fixture
                .authority
                .bind_async(&fixture.claims, &fixture.key, "op", now_secs());
        assert_eq!(
            bind.as_mut().poll(&mut Context::from_waker(Waker::noop())),
            std::task::Poll::Ready(Err(EnrollmentErrorCode::Internal)),
        );
        fixture.other.execute_batch("ROLLBACK").unwrap();
        fixture.check("pending", 0);
    }

    #[tokio::test]
    async fn receiver_binding_does_not_wait_for_unrelated_errors() {
        let fixture = Fixture::new();
        fixture.other.execute_batch("CREATE TRIGGER refuse BEFORE UPDATE ON invites BEGIN SELECT RAISE(ABORT, 'refused'); END;").unwrap();
        let mut bind =
            fixture
                .authority
                .bind_async(&fixture.claims, &fixture.key, "op", now_secs());
        assert_eq!(
            bind.as_mut().poll(&mut Context::from_waker(Waker::noop())),
            std::task::Poll::Ready(Err(EnrollmentErrorCode::Internal)),
        );
        fixture.check("pending", 0);
    }

    #[tokio::test]
    async fn receiver_binding_stops_without_a_late_write() {
        let mut fixture = Fixture::new();
        let (stop, shutdown) = watch::channel(false);
        fixture.authority.shutdown = Some(shutdown);
        fixture.other.execute_batch("BEGIN IMMEDIATE").unwrap();
        let mut bind =
            fixture
                .authority
                .bind_async(&fixture.claims, &fixture.key, "op", now_secs());
        assert!(
            bind.as_mut()
                .poll(&mut Context::from_waker(Waker::noop()))
                .is_pending()
        );
        stop.send(true).unwrap();
        fixture.other.execute_batch("ROLLBACK").unwrap();
        assert_eq!(bind.await, Err(EnrollmentErrorCode::Internal));
        fixture.check("pending", 0);
    }

    #[tokio::test]
    async fn receiver_binding_cancel_drops_the_only_waiter() {
        let fixture = Fixture::new();
        fixture.other.execute_batch("BEGIN IMMEDIATE").unwrap();
        let mut bind =
            fixture
                .authority
                .bind_async(&fixture.claims, &fixture.key, "op", now_secs());
        assert!(
            bind.as_mut()
                .poll(&mut Context::from_waker(Waker::noop()))
                .is_pending()
        );
        drop(bind);
        fixture.other.execute_batch("ROLLBACK").unwrap();
        tokio::time::sleep(Duration::from_millis(10)).await;
        fixture.check("pending", 0);
    }

    #[tokio::test]
    async fn receiver_binding_does_not_restart_after_its_budget() {
        let fixture = Fixture::new();
        fixture.other.execute_batch("BEGIN IMMEDIATE").unwrap();
        let mut bind =
            fixture
                .authority
                .bind_async(&fixture.claims, &fixture.key, "op", now_secs());
        assert!(
            bind.as_mut()
                .poll(&mut Context::from_waker(Waker::noop()))
                .is_pending()
        );
        // No further polling until the writer is free AND the deadline has passed.
        tokio::time::sleep(Duration::from_millis(55)).await;
        fixture.other.execute_batch("ROLLBACK").unwrap();
        assert_eq!(bind.await, Err(EnrollmentErrorCode::Internal));
        fixture.check("pending", 0);
    }

    #[tokio::test]
    async fn receiver_binding_preserves_the_first_attempt_timestamp() {
        let fixture = Fixture::new();
        let verified_at = now_secs() - 2;
        let mut bind =
            fixture
                .authority
                .bind_async(&fixture.claims, &fixture.key, "op", verified_at);
        let result = bind.as_mut().poll(&mut Context::from_waker(Waker::noop()));
        assert!(matches!(result, std::task::Poll::Ready(Ok(_))));
        let recorded: (i64, i64) = fixture
            .other
            .query_row(
                "SELECT created_at, updated_at FROM enrollment_operations",
                [],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .unwrap();
        assert_eq!(recorded, (verified_at as i64, verified_at as i64));
        fixture.check("consumed", 1);
    }

    #[tokio::test]
    async fn receiver_binding_discards_expired_retry() {
        let mut fixture = Fixture::new();
        let expires = now_secs();
        fixture.claims.expires_at = expires;
        fixture
            .other
            .execute("UPDATE invites SET expires_at=?1", [expires as i64])
            .unwrap();
        fixture.other.execute_batch("BEGIN IMMEDIATE").unwrap();
        let result = fixture
            .authority
            .bind_async(&fixture.claims, &fixture.key, "op", expires - 1)
            .await;
        assert_eq!(result, Err(EnrollmentErrorCode::TokenExpired));
        fixture.other.execute_batch("ROLLBACK").unwrap();
        fixture.check("pending", 0);
    }
}
