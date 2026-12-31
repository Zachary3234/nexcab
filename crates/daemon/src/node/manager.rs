//! Daemon-side enrollment manager: construction, invitations and revocation.

use std::sync::{Arc, Mutex};
use std::time::Instant;

use nexcab_gateway::SignalCheck;
use nexcab_protocol::admin::{NodeInviteResult, NodeRelationView};
use nexcab_protocol::cidr::InviteSourceCidrs;
use nexcab_protocol::enrollment::GrantRef as ProtocolGrantRef;
use nexcab_protocol::message::RelationRevoke;
use nexcab_transport::{
    NodeKeypair, invite_nonce_hash, public_key_openssh, random_hex, sign_invite_token,
    sign_restricted_invite_token,
};

use crate::enrollment::{
    Direction, EnrollmentError, EnrollmentReader, EnrollmentStore, InviteMode,
};
use crate::identity::Identity;
use crate::invoke::InvocationCoordinator;
use crate::peer::PeerManager;
use crate::storage::scheduler::retry::{self, Limit};

use super::types::{NodeError, now_secs, relation_view};

/// One monotonic contention deadline per management operation. The daemon
/// installs the stop check at startup, before serving any requests.
pub(super) struct WriteRetry {
    deadline: Instant,
    stop: Option<SignalCheck>,
}

impl WriteRetry {
    pub(super) fn new(stop: Option<SignalCheck>) -> Self {
        Self {
            deadline: Instant::now() + retry::DEFAULT_WAIT,
            stop,
        }
    }

    #[cfg(test)]
    pub(super) fn expire_for_test(&mut self) {
        self.deadline = Instant::now();
    }

    pub(super) fn run<T>(
        &self,
        keep_first: bool,
        attempt: impl FnMut(bool) -> Result<T, EnrollmentError>,
    ) -> Result<T, EnrollmentError> {
        let limit = if keep_first {
            Limit::First(self.deadline)
        } else {
            Limit::Until(self.deadline)
        };
        retry::blocking(
            limit,
            || self.stop.as_ref().is_some_and(|check| check()),
            |_| {},
            attempt,
        )
    }
}

/// Daemon-side enrollment manager shared by admin requests and the viewer.
pub struct NodeManager {
    pub(super) store: Arc<Mutex<EnrollmentStore>>,
    pub(super) reads: EnrollmentReader,
    pub(super) host_key: NodeKeypair,
    pub(super) node_id: String,
    pub(super) local_key_openssh: String,
    pub(super) peer_manager: Arc<Mutex<Option<PeerManager>>>,
    tcp: Mutex<Option<std::sync::Weak<crate::tcp::forward::TcpCoordinator>>>,
    pub(super) transitions: Mutex<std::sync::Weak<super::RemoteRevocationApplier>>,
    pub(super) invoke: Arc<Mutex<Option<Arc<InvocationCoordinator>>>>,
    /// Single-flight gate for applicant join attempts. Duplicate concurrent
    /// joins for one invitation must observe the first attempt's persisted
    /// operation instead of creating a second unbound operation.
    pub(super) link_gate: Mutex<()>,
    /// Shutdown observation consulted by local enrollment operations while waiting for a writer.
    /// Attached once during daemon startup; when unset the retry honors only
    /// its deadline.
    write_stop: Mutex<Option<SignalCheck>>,
}

impl std::fmt::Debug for NodeManager {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NodeManager")
            .field("node_id", &self.node_id)
            .finish_non_exhaustive()
    }
}

impl NodeManager {
    /// Creates a node manager from the opened enrollment store and identity.
    pub fn new(
        store: Arc<Mutex<EnrollmentStore>>,
        identity: &Identity,
    ) -> Result<Self, EnrollmentError> {
        let host_key = identity.keypair().clone();
        let local_key_openssh = public_key_openssh(host_key.public_key())
            .map_err(|error| EnrollmentError::InvalidToken(error.to_string()))?;
        Ok(Self {
            reads: EnrollmentReader::new(&store),
            store,
            host_key,
            node_id: identity.node_id().to_owned(),
            local_key_openssh,
            peer_manager: Arc::new(Mutex::new(None)),
            invoke: Arc::new(Mutex::new(None)),
            tcp: Mutex::new(None),
            transitions: Mutex::new(std::sync::Weak::new()),
            link_gate: Mutex::new(()),
            write_stop: Mutex::new(None),
        })
    }

    /// Attaches the shutdown observation used by the local enrollment
    /// contention retries. The administration loop serves requests
    /// synchronously on the daemon thread, so a persistent enrollment-store
    /// write lock would otherwise hold that thread inside the retry for its
    /// whole deadline after a stop request. The retry consults the predicate
    /// before every bounded wait and returns the last contention error when
    /// stop is observed, without changing any authorization state.
    pub fn attach_unlink_stop_check(&self, check: SignalCheck) {
        *self.write_stop.lock().expect("enrollment stop check") = Some(check);
    }

    pub(super) fn write_retry(&self) -> WriteRetry {
        WriteRetry::new(
            self.write_stop
                .lock()
                .expect("enrollment stop check")
                .clone(),
        )
    }

    /// Attaches the cross-node invocation coordinator so `unlink` serializes
    /// revocation against admission and enforces the in-flight grace period.
    pub fn attach_invoke(&self, coordinator: Arc<InvocationCoordinator>) {
        *self.invoke.lock().expect("node invoke coordinator") = Some(coordinator);
    }

    pub(crate) fn attach_tcp(
        &self,
        coordinator: &Arc<crate::tcp::forward::TcpCoordinator>,
    ) -> Result<(), EnrollmentError> {
        self.store
            .lock()
            .expect("enrollment store")
            .use_nonblocking_busy_policy()?;
        *self.tcp.lock().expect("node tcp coordinator") = Some(Arc::downgrade(coordinator));
        Ok(())
    }

    pub(crate) fn tcp_coordinator(&self) -> Option<Arc<crate::tcp::forward::TcpCoordinator>> {
        self.tcp
            .lock()
            .expect("node tcp coordinator")
            .as_ref()
            .and_then(std::sync::Weak::upgrade)
    }

    fn invoke_coordinator(&self) -> Option<Arc<InvocationCoordinator>> {
        self.invoke.lock().expect("node invoke coordinator").clone()
    }

    /// Returns the shared peer manager slot.
    pub fn peer_manager_slot(&self) -> Arc<Mutex<Option<PeerManager>>> {
        Arc::clone(&self.peer_manager)
    }

    /// Attaches the peer manager used to refresh peer connections after link
    /// and unlink operations.
    pub fn attach_peer_manager(&self, manager: PeerManager) {
        *self.peer_manager.lock().expect("peer manager") = Some(manager);
    }

    /// Returns the attached peer manager handle, if the node service started.
    pub fn peer_manager(&self) -> Option<PeerManager> {
        self.peer_manager.lock().expect("peer manager").clone()
    }

    pub(super) fn refresh_peer(&self, peer: &str) {
        if let Some(manager) = self.peer_manager() {
            manager.refresh_peer(peer);
        }
    }

    /// Returns the shared enrollment store.
    pub fn store(&self) -> Arc<Mutex<EnrollmentStore>> {
        Arc::clone(&self.store)
    }

    /// Releases the enrollment database file handle during runtime shutdown.
    pub fn close_store(&self) -> Result<(), EnrollmentError> {
        let mut store = self.store.lock().expect("enrollment store");
        store.close()
    }

    /// Returns the host key pair for the enrollment listener.
    pub fn host_key(&self) -> &NodeKeypair {
        &self.host_key
    }

    /// Returns the local node id.
    pub fn node_id(&self) -> &str {
        &self.node_id
    }

    /// Creates a signed invitation token and persists its nonce hash.
    pub fn invite(&self, mode_text: &str, ttl_secs: u64) -> Result<NodeInviteResult, NodeError> {
        self.invite_with_clock(mode_text, ttl_secs, None, now_secs)
    }

    /// Creates a signed v2 invitation restricted to canonical source CIDRs.
    pub fn invite_restricted(
        &self,
        mode_text: &str,
        ttl_secs: u64,
        allowed_source_cidrs: &[String],
    ) -> Result<(NodeInviteResult, Vec<String>), NodeError> {
        let cidrs = InviteSourceCidrs::parse(allowed_source_cidrs.iter().map(String::as_str))
            .map_err(|error| NodeError::InvalidRequest(error.to_owned()))?;
        let invite = self.invite_with_clock(mode_text, ttl_secs, Some(&cidrs), now_secs)?;
        Ok((invite, cidrs.to_strings()))
    }

    fn invite_with_clock(
        &self,
        mode_text: &str,
        ttl_secs: u64,
        cidrs: Option<&InviteSourceCidrs>,
        now_secs: impl Fn() -> u64,
    ) -> Result<NodeInviteResult, NodeError> {
        let mode = InviteMode::parse(mode_text).ok_or_else(|| {
            NodeError::InvalidRequest("mode must be outbound or mutual".to_owned())
        })?;
        if ttl_secs == 0 || ttl_secs > 3600 {
            return Err(NodeError::InvalidRequest(
                "ttl_secs must be within 1..=3600".to_owned(),
            ));
        }
        let retry = self.write_retry();
        let nonce = random_hex(16);
        let nonce_hash = invite_nonce_hash(&nonce);
        let mut signed = None;
        retry.run(false, |repeated| {
            // Keep one nonce, and recompute a short TTL after every wait.
            let now = now_secs();
            let expires_at = now.saturating_add(ttl_secs);
            if !matches!(signed, Some((until, _)) if until == expires_at) {
                let result = match cidrs {
                    Some(cidrs) => sign_restricted_invite_token(
                        &self.host_key,
                        &nonce,
                        mode.as_str(),
                        expires_at,
                        cidrs,
                    ),
                    None => sign_invite_token(&self.host_key, &nonce, mode.as_str(), expires_at),
                };
                let token = match result {
                    Ok(token) => token,
                    Err(error) => return Ok(Err(NodeError::Internal(error.to_string()))),
                };
                signed = Some((expires_at, token));
            }
            retry::lock(&self.store, repeated)?.insert_invite(
                &nonce_hash,
                mode,
                expires_at,
                now,
            )?;
            Ok(Ok(NodeInviteResult {
                token: signed.take().expect("signed invitation").1,
                mode: mode.as_str().to_owned(),
                expires_at,
                issuer: self.node_id.clone(),
            }))
        })?
    }

    pub(super) fn runtime() -> Result<tokio::runtime::Runtime, NodeError> {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .map_err(|error| NodeError::Internal(format!("tokio runtime: {error}")))
    }

    /// Revokes one or both directions for a peer locally.
    ///
    /// Each attempt owns all revocation guards. A deferred admission or
    /// failed BEGIN releases them before waiting. An error after BEGIN
    /// never replays the transaction or publishes a revocation.
    pub fn unlink(
        &self,
        peer: &str,
        direction: Option<&str>,
    ) -> Result<Vec<NodeRelationView>, NodeError> {
        if !nexcab_core::is_node_id(peer) {
            return Err(NodeError::InvalidRequest(
                "peer must be 64 lowercase hex characters".to_owned(),
            ));
        }
        let direction = match direction {
            None => None,
            Some("outbound") => Some(Direction::Outbound),
            Some("inbound") => Some(Direction::Inbound),
            Some(_) => {
                return Err(NodeError::InvalidRequest(
                    "direction must be outbound or inbound".to_owned(),
                ));
            }
        };
        let views = self.write_retry().run(false, |repeated| {
            let manager = self.peer_manager();
            let local_revocation_signal = manager
                .as_ref()
                .and_then(|manager| manager.local_revocation_signal(peer));
            let mut local_revocation = local_revocation_signal
                .as_ref()
                .map(|signal| signal.lock_local_revocation());
            let tcp = self.tcp_coordinator();
            let tcp_guard = tcp.as_ref().map(|tcp| tcp.lock_admission());
            let coordinator = self.invoke_coordinator();
            let outbound_grace_period = coordinator
                .as_ref()
                .map(|coordinator| coordinator.grace_period());
            let unlink = || retry::lock(&self.store, repeated)?.unlink(peer, direction, now_secs());
            let (stored, outcome) = match coordinator {
                Some(coordinator) => coordinator.commit_revocation(peer, || {
                    let result = unlink();
                    let pairs = match &result {
                        Ok(removed) => removed
                            .iter()
                            .filter(|record| record.direction == Direction::Inbound)
                            .map(|record| (record.grant_id.clone(), record.epoch))
                            .collect(),
                        Err(_) => Vec::new(),
                    };
                    (result, pairs)
                }),
                None => (unlink(), None),
            };
            let removed = stored?;
            if removed.is_empty() {
                return Ok(Vec::new());
            }
            // Outbound HTTP calls hold their lease at the remote owner.
            let committed_at = std::time::Instant::now();
            let outbound_deadline = removed
                .iter()
                .any(|record| record.direction == Direction::Outbound)
                .then_some(outbound_grace_period)
                .flatten()
                .map(|grace| committed_at + grace);
            let tcp_deadline = tcp.as_ref().and_then(|tcp| {
                let t0 = outcome
                    .as_ref()
                    .map(|outcome| tokio::time::Instant::from_std(outcome.t0))
                    .unwrap_or_else(tokio::time::Instant::now);
                let ids: Vec<_> = removed
                    .iter()
                    .flat_map(|record| {
                        if record.direction == Direction::Outbound {
                            return tcp.publish_outbound_revocation_locked(
                                peer,
                                &record.grant_id,
                                t0,
                            );
                        }
                        tcp.publish_inbound_revocation_locked(
                            peer,
                            &record.grant_id,
                            record.epoch,
                            t0,
                        )
                    })
                    .collect();
                tcp.schedule_captured(&ids, t0)
            });
            drop(tcp_guard);
            // Even an idle Ready session needs time to send relation.revoke.
            // Publish the grace deadline before the worker can retire this
            // generation on loss of the last grant. Admission is already closed.
            let defer_until = outcome
                .map(|outcome| outcome.t0 + outcome.grace)
                .into_iter()
                .chain(tcp_deadline)
                .chain(outbound_deadline)
                .max();
            if let Some(deadline) = defer_until
                && let Some(state) = local_revocation.as_mut()
            {
                state.publish(deadline);
            }
            drop(local_revocation);
            let grant_refs: Vec<ProtocolGrantRef> = removed
                .iter()
                .map(|record| match record.direction {
                    Direction::Outbound => ProtocolGrantRef {
                        caller: self.node_id.clone(),
                        owner: record.peer.clone(),
                        grant_id: record.grant_id.clone(),
                    },
                    Direction::Inbound => ProtocolGrantRef {
                        caller: record.peer.clone(),
                        owner: self.node_id.clone(),
                        grant_id: record.grant_id.clone(),
                    },
                })
                .collect();
            let notification = if grant_refs.is_empty() {
                None
            } else {
                Some(RelationRevoke {
                    node_id: self.node_id.clone(),
                    grants: grant_refs,
                })
            };
            match (defer_until, manager, notification) {
                (Some(deadline), Some(manager), notification) => {
                    if let Some(notification) = notification {
                        manager.notify_relation_revoke(peer, notification);
                    }
                    manager.defer_refresh(peer, deadline);
                }
                (None, Some(manager), notification) => {
                    if let Some(notification) = notification {
                        manager.notify_relation_revoke(peer, notification);
                    }
                    manager.refresh_peer(peer);
                }
                (_, None, _) => {}
            }
            Ok(removed.iter().map(relation_view).collect())
        })?;
        if views.is_empty() {
            return Err(NodeError::NotFound(
                "no active or pending relation for peer".to_owned(),
            ));
        }
        Ok(views)
    }
}

#[cfg(test)]
pub(super) mod tests {
    use std::sync::atomic::{AtomicBool, Ordering};

    use rusqlite::Connection;

    use super::*;

    pub(in crate::node) fn contended_connection(
        path: &std::path::Path,
        node_id: &str,
    ) -> (Connection, Arc<AtomicBool>) {
        crate::storage::create_database(path, node_id).expect("create fixture database");
        let mut connection = Connection::open(path).expect("open enrollment connection");
        connection
            .pragma_update(None, "foreign_keys", true)
            .expect("configure enrollment connection");
        let writer = Connection::open(path).expect("open competing connection");
        writer
            .execute_batch("BEGIN IMMEDIATE")
            .expect("start competing write");
        let mut writer = Some(writer);
        let contended = Arc::new(AtomicBool::new(false));
        let observed = Arc::clone(&contended);
        connection
            .busy_handler(Some(move |_| {
                // Release the independent writer on the first real collision.
                // Returning false preserves the production fail-fast policy
                // for the current SQLite operation.
                if let Some(writer) = writer.take() {
                    writer.execute_batch("ROLLBACK").expect("release writer");
                    observed.store(true, Ordering::Relaxed);
                }
                false
            }))
            .expect("observe the start of write contention");

        (connection, contended)
    }

    fn contended_manager(temp: &tempfile::TempDir) -> (NodeManager, Arc<AtomicBool>) {
        let identity = Identity::load_or_create(&temp.path().join("identity"))
            .expect("generate a disposable test identity");
        let path = temp.path().join("enrollment.sqlite");
        let (connection, contended) = contended_connection(&path, identity.node_id());
        let store = Arc::new(Mutex::new(EnrollmentStore::from_connection(connection)));
        let manager = NodeManager::new(store, &identity).expect("create node manager");
        (manager, contended)
    }

    fn reader(temp: &tempfile::TempDir) -> Connection {
        Connection::open(temp.path().join("enrollment.sqlite")).expect("verification connection")
    }

    #[test]
    fn invite_recovers_from_transient_sqlite_write_contention() {
        let temp = tempfile::tempdir().expect("isolated test directory");
        let (manager, contended) = contended_manager(&temp);
        let result = manager.invite("outbound", 600);

        assert!(
            contended.load(Ordering::Relaxed),
            "writer lock was never observed"
        );
        let invite = result.expect("invitation should succeed after the writer releases its lock");
        assert_eq!(invite.mode, "outbound");
        assert_eq!(invite.issuer, manager.node_id());

        let persisted: (i64, String, String, i64) = reader(&temp)
            .query_row(
                "SELECT COUNT(*) OVER (), mode, state, expires_at FROM invites",
                [],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
            )
            .expect("read committed invitation");
        assert_eq!(
            persisted,
            (
                1,
                invite.mode,
                "pending".to_owned(),
                invite.expires_at as i64
            )
        );
    }

    #[test]
    fn invite_recomputes_short_ttl_after_contention() {
        let temp = tempfile::tempdir().expect("isolated test directory");
        let (manager, contended) = contended_manager(&temp);
        let invite = manager
            .invite_with_clock("mutual", 1, None, || {
                if contended.load(Ordering::Relaxed) {
                    102
                } else {
                    100
                }
            })
            .expect("issue after the first expiry");
        let claims = nexcab_transport::verify_invite_token(manager.host_key(), &invite.token, 102)
            .expect("signed expiry reflects the successful attempt");
        assert_eq!(claims.expires_at, 103);
        assert_eq!(invite.expires_at, claims.expires_at);
        let expiry: i64 = reader(&temp)
            .query_row(
                "SELECT expires_at FROM invites WHERE nonce_hash = ?1",
                [invite_nonce_hash(&claims.nonce)],
                |row| row.get(0),
            )
            .expect("read stored expiry for this invitation");
        assert_eq!(expiry, claims.expires_at as i64);
    }

    #[test]
    fn invite_stops_without_committing_or_holding_the_store() {
        check_invite_stop(false);
        check_invite_stop(true);
    }

    fn check_invite_stop(after_wait: bool) {
        let temp = tempfile::tempdir().expect("isolated test directory");
        let (manager, contended) = contended_manager(&temp);
        let store = manager.store();
        let stop = AtomicBool::new(!after_wait);
        manager.attach_unlink_stop_check(Arc::new(move || {
            assert!(store.try_lock().is_ok(), "retry held the store mutex");
            stop.swap(true, Ordering::Relaxed)
        }));
        assert!(matches!(
            manager.invite("mutual", 600),
            Err(NodeError::Internal(_))
        ));
        assert!(contended.load(Ordering::Relaxed));
        let count: i64 = reader(&temp)
            .query_row("SELECT COUNT(*) FROM invites", [], |row| row.get(0))
            .expect("read after stop");
        assert_eq!(count, 0);
    }

    #[test]
    fn invite_does_not_retry_a_non_contention_error() {
        let temp = tempfile::tempdir().expect("isolated test directory");
        let (manager, _) = contended_manager(&temp);
        manager
            .close_store()
            .expect("replace store with an empty database");
        manager.attach_unlink_stop_check(Arc::new(|| panic!("unexpected contention retry")));
        assert!(matches!(
            manager.invite("mutual", 600),
            Err(NodeError::Internal(_))
        ));
    }

    #[test]
    fn failed_commit_does_not_reissue_invite() {
        let temp = tempfile::tempdir().unwrap();
        let identity = Identity::load_or_create(&temp.path().join("identity")).unwrap();
        let path = temp.path().join("enrollment.sqlite");
        crate::storage::create_database(&path, identity.node_id()).unwrap();
        let mut connection = reader(&temp);
        connection
            .pragma_update(None, "foreign_keys", true)
            .unwrap();
        // A WAL reader cannot block COMMIT. Reject exactly the first commit.
        let observed = Arc::new(AtomicBool::new(false));
        connection
            .commit_hook(Some({
                let observed = Arc::clone(&observed);
                move || !observed.swap(true, Ordering::Relaxed)
            }))
            .unwrap();
        let store = Arc::new(Mutex::new(EnrollmentStore::from_connection(connection)));
        let manager = NodeManager::new(store, &identity).unwrap();
        let invite_count = || -> i64 {
            reader(&temp)
                .query_row("SELECT COUNT(*) FROM invites", [], |row| row.get(0))
                .unwrap()
        };

        let result = manager.invite("outbound", 600);
        assert!(
            observed.load(Ordering::Relaxed),
            "the commit hook was never invoked"
        );
        let failed = matches!(result, Err(NodeError::Internal(_)));
        let rows = invite_count();
        assert!(
            failed && rows == 0,
            "a failed COMMIT must return internal and leave no invite, got internal={failed} and {rows} rows"
        );

        manager.invite("outbound", 600).unwrap();
        assert_eq!(invite_count(), 1);
    }
}
