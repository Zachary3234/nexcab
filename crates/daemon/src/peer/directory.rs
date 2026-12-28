//! Peer eligibility, dial addresses, and credential resolution.

use nexcab_protocol::message::RelationRevoke;
use std::collections::{BTreeMap, BTreeSet};
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};

use crate::config::NodeMode;
use crate::enrollment::{EnrollmentError, EnrollmentStore, PeerDialHints};
#[cfg(test)]
use crate::storage::scheduler::Refusal;
use crate::storage::scheduler::retry::{self, Limit};

/// Dial credential bound to an existing peer relation.
#[derive(Clone)]
pub enum DialCredential {
    /// Full peer host public key pinned out of band or during enrollment.
    PublicKey(nexcab_transport::PublicKey),
    /// OpenSSH SHA-256 fingerprint pin (`SHA256:...`).
    Fingerprint(String),
}

impl std::fmt::Debug for DialCredential {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::PublicKey(key) => formatter
                .debug_tuple("DialCredential::PublicKey")
                .field(&nexcab_transport::public_key_fingerprint(key))
                .finish(),
            Self::Fingerprint(pin) => formatter
                .debug_tuple("DialCredential::Fingerprint")
                .field(pin)
                .finish(),
        }
    }
}

/// Environment of one peer re-read from configuration and relations.
#[derive(Debug, Clone)]
pub struct PeerEnvironment {
    /// Local node connection mode.
    pub mode: NodeMode,
    /// Whether at least one active relation exists for this peer.
    pub has_active_grant: bool,
    /// Effective dial addresses in preference order: an explicit local
    /// override list replaces recorded addresses; otherwise legacy configured
    /// addresses come first followed by enrollment-derived addresses. Empty
    /// while the committed override state cannot be read, which pauses dialing.
    pub addresses: Vec<SocketAddr>,
    /// Bound dial credential; `None` means dialing is refused.
    pub credential: Option<DialCredential>,
}

pub(super) type AddressPolicy = Option<Vec<SocketAddr>>;
pub(super) type PolicyEnvironment = (PeerEnvironment, AddressPolicy);

/// Source of peer eligibility, addresses and credentials.
pub trait PeerDirectory: Send + Sync {
    /// Known peers (configured peers plus peers with relations).
    fn peers(&self) -> Vec<String>;
    /// Re-reads the current environment for `peer`.
    fn environment(&self, peer: &str) -> PeerEnvironment;
    /// Reads peer discovery without conflating unavailable storage with an empty set.
    fn checked_peers(&self) -> Result<Vec<String>, EnrollmentError> {
        Ok(self.peers())
    }
    /// Reads an authoritative environment, preserving transient storage errors.
    fn checked_environment(&self, peer: &str) -> Result<PeerEnvironment, EnrollmentError> {
        Ok(self.environment(peer))
    }
    /// Reads the dial environment and its explicit address policy together.
    /// Custom directories treat their complete list as explicit by default.
    fn checked_address_policy(&self, peer: &str) -> Result<PolicyEnvironment, EnrollmentError> {
        let env = self.checked_environment(peer)?;
        let policy = Some(env.addresses.clone());
        Ok((env, policy))
    }
}

/// Applies a received protocol 1.1 `relation.revoke` notification to local
/// durable state.
///
/// Returns `Some(deadline)` when local or peer-owned in-flight calls require
/// their SSH session to survive until the monotonic grace deadline, or
/// `None` when the connection may be re-evaluated immediately.
pub trait RemoteRevocationHandler: Send + Sync {
    /// Applies one authenticated notification from `sender`, returning commit failures.
    fn apply_remote_revoke(
        &self,
        sender: &str,
        revoke: &RelationRevoke,
    ) -> Result<Option<std::time::Instant>, EnrollmentError>;
}

/// Directory backed by the daemon configuration and enrollment store.
pub struct StorePeerDirectory {
    store: Arc<Mutex<EnrollmentStore>>,
    local_node_id: String,
    mode: NodeMode,
    configured: BTreeMap<String, Vec<SocketAddr>>,
}

impl StorePeerDirectory {
    /// Creates a store-backed directory for the local node.
    pub fn new(
        store: Arc<Mutex<EnrollmentStore>>,
        local_node_id: String,
        mode: NodeMode,
        configured: BTreeMap<String, Vec<SocketAddr>>,
    ) -> Self {
        Self {
            store,
            local_node_id,
            mode,
            configured,
        }
    }
}

impl PeerDirectory for StorePeerDirectory {
    fn checked_peers(&self) -> Result<Vec<String>, EnrollmentError> {
        let mut peers: BTreeSet<String> = self.configured.keys().cloned().collect();
        let mut store = self
            .store
            .lock()
            .map_err(|_| EnrollmentError::Conflict("enrollment store unavailable".into()))?;
        peers.extend(store.active_relation_peers()?);
        Ok(peers.into_iter().collect())
    }

    fn checked_environment(&self, peer: &str) -> Result<PeerEnvironment, EnrollmentError> {
        self.checked_address_policy(peer).map(|(env, _)| env)
    }

    fn checked_address_policy(&self, peer: &str) -> Result<PolicyEnvironment, EnrollmentError> {
        let mut store = self
            .store
            .lock()
            .map_err(|_| EnrollmentError::Conflict("enrollment store unavailable".into()))?;
        let relations = store.relations_for(peer)?;
        let hints = store.peer_dial_hints(&self.local_node_id, peer)?;
        let overrides = store.peer_address_override(peer)?;
        let configured = self.configured.get(peer).map(Vec::as_slice).unwrap_or(&[]);
        let env = PeerEnvironment {
            mode: self.mode,
            has_active_grant: relations.iter().any(|record| record.state == "active"),
            addresses: effective_dial_addresses(configured, &hints.addresses, overrides.as_deref()),
            credential: resolve_credential(&hints),
        };
        // Configured addresses are immutable for the lifetime of this directory.
        let policy = overrides.map(|_| env.addresses.clone());
        Ok((env, policy))
    }

    fn peers(&self) -> Vec<String> {
        let mut peers: BTreeSet<String> = self.configured.keys().cloned().collect();
        if let Ok(mut store) = self.store.lock()
            && let Ok(active) = store.active_relation_peers()
        {
            peers.extend(active);
        }
        peers.into_iter().collect()
    }

    fn environment(&self, peer: &str) -> PeerEnvironment {
        let (has_active_grant, hints, override_addresses) = {
            let mut store = match self.store.lock() {
                Ok(store) => store,
                Err(_) => {
                    return PeerEnvironment {
                        mode: self.mode,
                        has_active_grant: false,
                        addresses: Vec::new(),
                        credential: None,
                    };
                }
            };
            let grant = store
                .relations_for(peer)
                .map(|relations| relations.iter().any(|record| record.state == "active"))
                .unwrap_or(false);
            let hints = store
                .peer_dial_hints(&self.local_node_id, peer)
                .unwrap_or_default();
            let override_addresses = match store.peer_address_override(peer) {
                Ok(value) => value,
                Err(_) => {
                    // The committed override state cannot be read. Pause
                    // dialing instead of treating the error as "no override"
                    // and falling back to recorded or configured addresses.
                    return PeerEnvironment {
                        mode: self.mode,
                        has_active_grant: grant,
                        addresses: Vec::new(),
                        credential: resolve_credential(&hints),
                    };
                }
            };
            (grant, hints, override_addresses)
        };
        let configured = self.configured.get(peer).map(Vec::as_slice).unwrap_or(&[]);
        let addresses =
            effective_dial_addresses(configured, &hints.addresses, override_addresses.as_deref());
        let credential = resolve_credential(&hints);
        PeerEnvironment {
            mode: self.mode,
            has_active_grant,
            addresses,
            credential,
        }
    }
}

/// Resolves the effective dial address list for one peer.
///
/// A committed local override replaces both legacy configured addresses and
/// enrollment-derived addresses, so an edited address is the only target the
/// worker dials. Without an override the configured addresses come first and
/// enrollment-derived addresses are appended without duplicates; an unreadable
/// override table pauses dialing (empty list) instead of falling back to the
/// default addresses. Unparsable recorded entries are ignored; the credential
/// that authenticates the peer is resolved independently and is never affected
/// by address edits.
pub fn effective_dial_addresses(
    configured: &[SocketAddr],
    hint_addresses: &[String],
    override_addresses: Option<&[String]>,
) -> Vec<SocketAddr> {
    if let Some(override_addresses) = override_addresses {
        return override_addresses
            .iter()
            .filter_map(|text| text.parse::<SocketAddr>().ok())
            .collect();
    }
    let mut addresses = configured.to_vec();
    for text in hint_addresses {
        if let Ok(address) = text.parse::<SocketAddr>()
            && !addresses.contains(&address)
        {
            addresses.push(address);
        }
    }
    addresses
}

fn resolve_credential(hints: &PeerDialHints) -> Option<DialCredential> {
    if let Some(key) = hints.public_key_openssh.as_deref() {
        let key = key.trim();
        if !key.is_empty()
            && let Ok(parsed) = nexcab_transport::parse_public_key(key)
        {
            return Some(DialCredential::PublicKey(parsed));
        }
    }
    if let Some(pin) = hints.fingerprint_pin.as_deref()
        && pin.starts_with("SHA256:")
    {
        return Some(DialCredential::Fingerprint(pin.to_owned()));
    }
    None
}

/// Retries a received revoke only while SQLite is busy, within the message budget.
pub(super) async fn apply_remote_revoke_until(
    handler: &dyn RemoteRevocationHandler,
    sender: &str,
    revoke: &RelationRevoke,
    deadline: tokio::time::Instant,
) -> Result<Option<std::time::Instant>, EnrollmentError> {
    retry::asynchronous(
        Limit::Until(deadline.into_std()),
        || false,
        |_| std::future::ready(handler.apply_remote_revoke(sender, revoke)),
    )
    .await
}

#[cfg(test)]
mod sql_revocation_tests {
    use super::*;
    use crate::node::RemoteRevocationApplier;
    use nexcab_protocol::enrollment::GrantRef;
    use std::time::Duration;
    use tokio::time::Instant;

    fn setup() -> (
        tempfile::TempDir,
        Arc<RemoteRevocationApplier>,
        rusqlite::Connection,
        RelationRevoke,
    ) {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("revoke.sqlite");
        crate::storage::create_database(&path, &"a".repeat(64)).expect("create database");
        let store = EnrollmentStore::open(&path).unwrap();
        store.use_nonblocking_busy_policy().unwrap();
        let connection = rusqlite::Connection::open(path).unwrap();
        connection.execute("INSERT INTO relations (peer, direction, state, epoch, grant_id, operation_id) VALUES ('sender', 'inbound', 'active', 1, 'grant', 'op')", []).unwrap();
        let handler = Arc::new(RemoteRevocationApplier::new(
            "local".into(),
            Arc::new(Mutex::new(store)),
            None,
            None,
            None,
        ));
        let revoke = RelationRevoke {
            node_id: "sender".into(),
            grants: vec![GrantRef {
                caller: "sender".into(),
                owner: "local".into(),
                grant_id: "grant".into(),
            }],
        };
        connection.execute_batch("BEGIN IMMEDIATE").unwrap();
        (temp, handler, connection, revoke)
    }

    #[tokio::test(flavor = "current_thread")]
    async fn sql_remote_revoke_busy_yields_then_commits_once() {
        let (_temp, handler, connection, revoke) = setup();
        let task = {
            let handler = Arc::clone(&handler);
            let revoke = revoke.clone();
            tokio::spawn(async move {
                apply_remote_revoke_until(
                    handler.as_ref(),
                    "sender",
                    &revoke,
                    Instant::now() + Duration::from_secs(1),
                )
                .await
            })
        };
        tokio::time::sleep(Duration::from_millis(20)).await;
        assert!(!task.is_finished());
        let state: String = connection
            .query_row("SELECT state FROM relations", [], |row| row.get(0))
            .unwrap();
        assert_eq!(state, "active");
        connection.execute_batch("ROLLBACK").unwrap();
        assert!(task.await.unwrap().unwrap().is_none());
        handler.apply_remote_revoke("sender", &revoke).unwrap();
        let result: (String, i64) = connection
            .query_row("SELECT state, epoch FROM relations", [], |row| {
                Ok((row.get(0)?, row.get(1)?))
            })
            .unwrap();
        assert_eq!(result, ("revoked".into(), 2));
    }

    #[tokio::test(flavor = "current_thread")]
    async fn sql_remote_revoke_busy_is_abortable_and_deadline_bounded() {
        let (_temp, handler, connection, revoke) = setup();
        let mut tasks = tokio::task::JoinSet::new();
        let owned_handler = Arc::clone(&handler);
        let owned_revoke = revoke.clone();
        tasks.spawn(async move {
            apply_remote_revoke_until(
                owned_handler.as_ref(),
                "sender",
                &owned_revoke,
                Instant::now() + Duration::from_secs(10),
            )
            .await
        });
        tokio::time::sleep(Duration::from_millis(20)).await;
        tasks.abort_all();
        assert!(
            tokio::time::timeout(Duration::from_millis(100), tasks.join_next())
                .await
                .unwrap()
                .unwrap()
                .unwrap_err()
                .is_cancelled()
        );
        let start = Instant::now();
        let error = apply_remote_revoke_until(
            handler.as_ref(),
            "sender",
            &revoke,
            start + Duration::from_millis(20),
        )
        .await
        .unwrap_err();
        assert!(
            matches!(error, EnrollmentError::Sqlite(ref error) if error.sqlite_error_code() == Some(rusqlite::ErrorCode::DatabaseBusy))
        );
        assert!(start.elapsed() < Duration::from_millis(200));
        connection.execute_batch("ROLLBACK").unwrap();
        let state: String = connection
            .query_row("SELECT state FROM relations", [], |row| row.get(0))
            .unwrap();
        assert_eq!(state, "active");
    }

    #[tokio::test(flavor = "current_thread")]
    async fn sql_remote_revoke_cannot_write_after_waiting_past_deadline() {
        struct DelayedHandler {
            inner: Arc<RemoteRevocationApplier>,
            deadline: Instant,
        }
        impl RemoteRevocationHandler for DelayedHandler {
            fn apply_remote_revoke(
                &self,
                sender: &str,
                revoke: &RelationRevoke,
            ) -> Result<Option<std::time::Instant>, EnrollmentError> {
                let now = Instant::now();
                assert!(now < self.deadline, "entered handler before the deadline");
                // The real handler can wait on business locks before SQLite.
                std::thread::sleep(self.deadline.duration_since(now));
                assert!(Instant::now() >= self.deadline);
                self.inner.apply_remote_revoke(sender, revoke)
            }
        }
        let (_temp, inner, connection, revoke) = setup();
        connection.execute_batch("ROLLBACK").unwrap();
        let deadline = Instant::now() + Duration::from_secs(1);
        let handler = DelayedHandler { inner, deadline };
        let result = apply_remote_revoke_until(&handler, "sender", &revoke, deadline).await;
        let state = || {
            connection
                .query_row("SELECT state, epoch FROM relations", [], |row| {
                    Ok((row.get::<_, String>(0)?, row.get::<_, i64>(1)?))
                })
                .unwrap()
        };
        assert_eq!(state(), ("active".into(), 1), "result: {result:?}");
        assert!(matches!(result, Err(EnrollmentError::Storage(error))
            if crate::storage::scheduler::refusal(&error) == Some(Refusal::Expired)));
        handler
            .inner
            .apply_remote_revoke("sender", &revoke)
            .unwrap();
        assert_eq!(state(), ("revoked".into(), 2));
    }

    #[tokio::test(flavor = "current_thread")]
    async fn sql_remote_revoke_preserves_other_errors() {
        struct FailedHandler;
        impl RemoteRevocationHandler for FailedHandler {
            fn apply_remote_revoke(
                &self,
                _: &str,
                _: &RelationRevoke,
            ) -> Result<Option<std::time::Instant>, EnrollmentError> {
                Err(EnrollmentError::Sqlite(rusqlite::Error::InvalidQuery))
            }
        }
        let revoke = RelationRevoke {
            node_id: "sender".into(),
            grants: vec![],
        };
        assert!(matches!(
            apply_remote_revoke_until(
                &FailedHandler,
                "sender",
                &revoke,
                Instant::now() + Duration::from_secs(1)
            )
            .await,
            Err(EnrollmentError::Sqlite(rusqlite::Error::InvalidQuery))
        ));
    }
}
