//! Node enrollment manager: admin-facing invite/link/unlink service, the
//! restricted SSH listener authority, and listener lifecycle.

pub mod session;

use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use nexcab_protocol::admin::{
    NodeGrantView, NodeInviteResult, NodeOperationView, NodeRelationView,
};
use nexcab_protocol::enrollment::{
    EnrollmentErrorCode, EnrollmentState as ProtocolState, GrantRef as ProtocolGrantRef,
    InviteMode as ProtocolMode,
};
use nexcab_protocol::node_message::RelationRevoke;
use nexcab_transport::enrollment::{
    EnrollmentAuthority, EnrollmentClientConfig, EnrollmentClientError, EnrollmentClientRecorder,
    EnrollmentServer, EnrollmentServerConfig, EnrollmentView, enroll_link, enroll_recover,
    enroll_recover_confirm,
};
use nexcab_transport::{
    InviteTokenClaims, NodeKeypair, invite_nonce_hash, node_id_for_public_key,
    parse_invite_token_claims, parse_public_key, public_key_fingerprint, public_key_openssh,
    random_hex, sha256_hex, sign_invite_token,
};
use tokio::sync::{mpsc, watch};

use crate::config::DaemonConfig;
use crate::directory_sync::DirectorySyncCoordinator;
use crate::enrollment::{
    ApplicantOperationRecord, Direction, EnrollmentError, EnrollmentStore, GrantRef, GrantResult,
    GrantState, InviteMode, OperationView,
};
use crate::health::HealthCoordinator;
use crate::identity::Identity;
use crate::invoke::InvocationCoordinator;
use crate::logging::Logger;
use crate::peer::{
    PeerDirectory, PeerLogSink, PeerManager, PeerRuntimeConfig, RemoteRevocationHandler,
    StorePeerDirectory,
};
use crate::session::{HandshakeConfig, SessionDispatcher};

/// Daemon node-operation error mapped to stable admin error codes.
#[derive(Debug)]
pub enum NodeError {
    /// Invalid request parameters or token format.
    InvalidRequest(String),
    /// Invite/operation conflict.
    Conflict(String),
    /// Invite or uncommitted operation expired.
    Expired,
    /// Token signature/format invalid.
    TokenInvalid(String),
    /// Identity mismatch or pin mismatch.
    IdentityMismatch(String),
    /// Operation/relation not found.
    NotFound(String),
    /// Network/dial failure.
    Network(String),
    /// Persistence/internal failure.
    Internal(String),
}

impl std::fmt::Display for NodeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InvalidRequest(m)
            | Self::Conflict(m)
            | Self::TokenInvalid(m)
            | Self::IdentityMismatch(m)
            | Self::NotFound(m)
            | Self::Network(m)
            | Self::Internal(m) => f.write_str(m),
            Self::Expired => f.write_str("invitation or operation expired"),
        }
    }
}

impl std::error::Error for NodeError {}

impl From<EnrollmentError> for NodeError {
    fn from(error: EnrollmentError) -> Self {
        match error {
            EnrollmentError::InvalidToken(m) => Self::TokenInvalid(m),
            EnrollmentError::Expired => Self::Expired,
            EnrollmentError::Conflict(m) => Self::Conflict(m),
            EnrollmentError::InvalidGrants(m) => Self::InvalidRequest(m),
            EnrollmentError::IdentityMismatch => {
                Self::IdentityMismatch("identity mismatch".to_owned())
            }
            EnrollmentError::NotFound => Self::NotFound("operation not found".to_owned()),
            EnrollmentError::TerminalState(state) => Self::Expired.format_terminal(state),
            other => Self::Internal(other.to_string()),
        }
    }
}

impl NodeError {
    fn format_terminal(self, state: GrantState) -> Self {
        match state {
            GrantState::Expired => Self::Expired,
            GrantState::Revoked => Self::Conflict("operation was revoked".to_owned()),
            GrantState::Superseded => Self::Conflict("operation was superseded".to_owned()),
            _ => self,
        }
    }
}

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

fn protocol_mode(mode: InviteMode) -> ProtocolMode {
    match mode {
        InviteMode::Outbound => ProtocolMode::Outbound,
        InviteMode::Mutual => ProtocolMode::Mutual,
    }
}

fn daemon_mode(mode: ProtocolMode) -> InviteMode {
    match mode {
        ProtocolMode::Outbound => InviteMode::Outbound,
        ProtocolMode::Mutual => InviteMode::Mutual,
    }
}

fn daemon_grant_ref(grant: &ProtocolGrantRef) -> GrantRef {
    GrantRef {
        caller: grant.caller.clone(),
        owner: grant.owner.clone(),
        grant_id: grant.grant_id.clone(),
    }
}

fn protocol_state(state: GrantState) -> ProtocolState {
    match state {
        GrantState::Pending => ProtocolState::Pending,
        GrantState::Committed => ProtocolState::Committed,
        GrantState::Revoked => ProtocolState::Revoked,
        GrantState::Expired => ProtocolState::Expired,
        GrantState::Superseded => ProtocolState::Superseded,
    }
}

fn daemon_state(state: ProtocolState) -> GrantState {
    match state {
        ProtocolState::Pending => GrantState::Pending,
        ProtocolState::Committed => GrantState::Committed,
        ProtocolState::Revoked => GrantState::Revoked,
        ProtocolState::Expired => GrantState::Expired,
        ProtocolState::Superseded => GrantState::Superseded,
    }
}

fn operation_admin_view(view: &OperationView) -> NodeOperationView {
    NodeOperationView {
        operation_id: view.operation_id.clone(),
        mode: view.mode.as_str().to_owned(),
        state: view.state.as_str().to_owned(),
        grants: view
            .grants
            .iter()
            .map(|item| NodeGrantView {
                caller: item.grant.caller.clone(),
                owner: item.grant.owner.clone(),
                grant_id: item.grant.grant_id.clone(),
                state: item.state.as_str().to_owned(),
            })
            .collect(),
    }
}

fn relation_view(record: &crate::enrollment::RelationRecord) -> NodeRelationView {
    NodeRelationView {
        peer: record.peer.clone(),
        direction: record.direction.as_str().to_owned(),
        state: "revoked".to_owned(),
        epoch: record.epoch,
        grant_id: record.grant_id.clone(),
        operation_id: record.operation_id.clone(),
    }
}

/// Daemon-side enrollment manager shared by admin requests and the viewer.
pub struct NodeManager {
    store: Arc<Mutex<EnrollmentStore>>,
    host_key: NodeKeypair,
    node_id: String,
    local_key_openssh: String,
    peer_manager: Arc<Mutex<Option<PeerManager>>>,
    invoke: Arc<Mutex<Option<Arc<InvocationCoordinator>>>>,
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
            store,
            host_key,
            node_id: identity.node_id().to_owned(),
            local_key_openssh,
            peer_manager: Arc::new(Mutex::new(None)),
            invoke: Arc::new(Mutex::new(None)),
        })
    }

    /// Attaches the cross-node invocation coordinator so `unlink` serializes
    /// revocation against admission and enforces the in-flight grace period.
    pub fn attach_invoke(&self, coordinator: Arc<InvocationCoordinator>) {
        *self.invoke.lock().expect("node invoke coordinator") = Some(coordinator);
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

    fn refresh_peer(&self, peer: &str) {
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
        let mode = InviteMode::parse(mode_text).ok_or_else(|| {
            NodeError::InvalidRequest("mode must be outbound or mutual".to_owned())
        })?;
        if ttl_secs == 0 || ttl_secs > 3600 {
            return Err(NodeError::InvalidRequest(
                "ttl_secs must be within 1..=3600".to_owned(),
            ));
        }
        let now = now_secs();
        let expires_at = now.saturating_add(ttl_secs);
        let nonce = random_hex(16);
        let token = sign_invite_token(&self.host_key, &nonce, mode.as_str(), expires_at)
            .map_err(|error| NodeError::Internal(error.to_string()))?;
        let mut store = self.store.lock().expect("enrollment store");
        store.insert_invite(&invite_nonce_hash(&nonce), mode, expires_at, now)?;
        Ok(NodeInviteResult {
            token,
            mode: mode.as_str().to_owned(),
            expires_at,
            issuer: self.node_id.clone(),
        })
    }

    fn runtime() -> Result<tokio::runtime::Runtime, NodeError> {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .map_err(|error| NodeError::Internal(format!("tokio runtime: {error}")))
    }

    /// Consumes an invite and commits local directed relations. Operations
    /// are associated with the non-replayable invitation digest; an unbound
    /// operation is persisted before the first request so a lost prepare
    /// response can be resumed with the same operation id, and old operation
    /// results are never returned for a different invitation.
    pub fn link(
        &self,
        address: &str,
        token: &str,
        pin: &str,
    ) -> Result<NodeOperationView, NodeError> {
        let issuer = parse_invite_token_claims(token).map(|claims| claims.issuer);
        let result = self.link_inner(address, token, pin);
        if result.is_ok() {
            if let Ok(issuer) = issuer {
                self.refresh_peer(&issuer);
            }
        }
        result
    }

    fn link_inner(
        &self,
        address: &str,
        token: &str,
        pin: &str,
    ) -> Result<NodeOperationView, NodeError> {
        let addr: SocketAddr = address.parse().map_err(|_| {
            NodeError::InvalidRequest("address must be a numeric IP:port".to_owned())
        })?;
        if !pin.starts_with("SHA256:") || pin.len() > 256 {
            return Err(NodeError::InvalidRequest(
                "pin must be an SSH SHA-256 fingerprint (SHA256:...)".to_owned(),
            ));
        }
        let token_claims = parse_invite_token_claims(token)
            .map_err(|error| NodeError::TokenInvalid(error.to_string()))?;
        let mode = InviteMode::parse(&token_claims.mode)
            .ok_or_else(|| NodeError::TokenInvalid("bad invite mode".to_owned()))?;
        let now = now_secs();
        let token_digest = sha256_hex(token.as_bytes());
        let config = EnrollmentClientConfig::new_pinned(self.host_key.clone(), pin);

        let existing: Option<ApplicantOperationRecord> = {
            let mut store = self.store.lock().expect("enrollment store");
            store.applicant_operation_by_token_digest(&self.node_id, &token_digest)?
        };
        let record = match existing {
            Some(rec) => {
                if rec.state != GrantState::Pending {
                    return Err(NodeError::Conflict(format!(
                        "invitation already {}",
                        rec.state.as_str()
                    )));
                }
                if rec.applicant_node != self.node_id {
                    return Err(NodeError::IdentityMismatch(
                        "local operation owner mismatch".to_owned(),
                    ));
                }
                if rec.address != address
                    || rec.pin != pin
                    || rec.mode != mode
                    || (!rec.issuer_node.is_empty() && rec.issuer_node != token_claims.issuer)
                {
                    return Err(NodeError::Conflict(
                        "invitation is already associated with a different endpoint, pin or mode"
                            .to_owned(),
                    ));
                }
                rec
            }
            None => {
                if now >= token_claims.expires_at {
                    return Err(NodeError::Expired);
                }
                let operation_id = random_hex(16);
                let offered_grant_id = match mode {
                    InviteMode::Mutual => Some(random_hex(32)),
                    InviteMode::Outbound => None,
                };
                let offered = offered_grant_id.as_ref().map(|grant_id| GrantRef {
                    caller: token_claims.issuer.clone(),
                    owner: self.node_id.clone(),
                    grant_id: grant_id.clone(),
                });
                {
                    let mut store = self.store.lock().expect("enrollment store");
                    store.applicant_create_unbound(
                        &operation_id,
                        &self.node_id,
                        &self.local_key_openssh,
                        &token_claims.issuer,
                        address,
                        pin,
                        &token_digest,
                        mode,
                        offered.as_ref(),
                        now,
                    )?;
                }
                ApplicantOperationRecord {
                    operation_id,
                    state: GrantState::Pending,
                    mode,
                    applicant_node: self.node_id.clone(),
                    applicant_key: self.local_key_openssh.clone(),
                    issuer_node: token_claims.issuer.clone(),
                    issuer_key: String::new(),
                    address: address.to_owned(),
                    pin: pin.to_owned(),
                    token_digest: token_digest.clone(),
                    phase: "unbound".to_owned(),
                    offered_grant_id,
                    grants: offered.into_iter().collect(),
                }
            }
        };
        let runtime = Self::runtime()?;

        if record.phase == "unbound" && now < token_claims.expires_at {
            let offered_grant_id = record.offered_grant_id.clone().or_else(|| {
                if mode == InviteMode::Mutual {
                    record
                        .grants
                        .iter()
                        .find(|grant| {
                            grant.caller == record.issuer_node && grant.owner == self.node_id
                        })
                        .map(|grant| grant.grant_id.clone())
                } else {
                    None
                }
            });
            if mode == InviteMode::Mutual && offered_grant_id.is_none() {
                return Err(NodeError::Internal(
                    "missing offered grant id for mutual operation".to_owned(),
                ));
            }
            let recorder = ApplicantRecorder {
                store: Arc::clone(&self.store),
                local_node: self.node_id.clone(),
                local_key: self.local_key_openssh.clone(),
                address: address.to_owned(),
                pin: pin.to_owned(),
                token_digest: token_digest.clone(),
                now: now_secs(),
            };
            let result = runtime.block_on(enroll_link(
                addr,
                &config,
                token,
                &record.operation_id,
                protocol_mode(mode),
                offered_grant_id.as_deref(),
                Some(&recorder),
            ));
            return match result {
                Ok(nexcab_protocol::enrollment::EnrollmentMessage::Committed(committed)) => {
                    let daemon_grants = convert_protocol_grants(&committed.grants);
                    let mut store = self.store.lock().expect("enrollment store");
                    let view = store.applicant_apply_recovered_status(
                        &record.operation_id,
                        &self.node_id,
                        &record.issuer_node,
                        &daemon_grants,
                        now_secs(),
                    )?;
                    committed_operation_result(view)
                }
                Ok(_) => Err(NodeError::Network(
                    "unexpected enrollment response".to_owned(),
                )),
                Err(EnrollmentClientError::PinMismatch) => {
                    // Pin mismatch aborts before any token is sent; discard
                    // the never-sent unbound operation so a corrected retry can
                    // proceed with the same invitation.
                    let mut store = self.store.lock().expect("enrollment store");
                    let _ = store.applicant_delete_unbound(&record.operation_id, &self.node_id);
                    Err(NodeError::IdentityMismatch(
                        "issuer key pin mismatch".to_owned(),
                    ))
                }
                Err(error) => Err(map_client_error(error)),
            };
        }

        // Token expired or operation already prepared: use restricted recovery
        // with the bound applicant key and the persisted operation id.
        match runtime.block_on(enroll_recover(addr, &config, &record.operation_id)) {
            Ok(nexcab_protocol::enrollment::EnrollmentMessage::Status(status)) => {
                let mut daemon_grants = convert_protocol_grants(&status.grants);
                if status.state == ProtocolState::Pending {
                    let refs: Vec<ProtocolGrantRef> = status
                        .grants
                        .iter()
                        .map(|item| ProtocolGrantRef {
                            caller: item.caller.clone(),
                            owner: item.owner.clone(),
                            grant_id: item.grant_id.clone(),
                        })
                        .collect();
                    match runtime.block_on(enroll_recover_confirm(
                        addr,
                        &config,
                        &record.operation_id,
                        &refs,
                    )) {
                        Ok(nexcab_protocol::enrollment::EnrollmentMessage::Committed(
                            committed,
                        )) => {
                            daemon_grants = convert_protocol_grants(&committed.grants);
                        }
                        Ok(_) => {
                            return Err(NodeError::Network(
                                "unexpected recovery confirmation response".to_owned(),
                            ));
                        }
                        Err(error) => return Err(map_client_error(error)),
                    }
                }
                let mut store = self.store.lock().expect("enrollment store");
                let view = store.applicant_apply_recovered_status(
                    &record.operation_id,
                    &self.node_id,
                    &record.issuer_node,
                    &daemon_grants,
                    now_secs(),
                )?;
                committed_operation_result(view)
            }
            Ok(_) => Err(NodeError::Network(
                "unexpected recovery response".to_owned(),
            )),
            Err(EnrollmentClientError::Rejected(EnrollmentErrorCode::IdentityMismatch)) => {
                // The issuer never bound this operation and the invitation is
                // expired: terminate it locally as expired without creating
                // any active relation.
                let mut store = self.store.lock().expect("enrollment store");
                store.applicant_reject_pending(
                    &record.operation_id,
                    &self.node_id,
                    GrantState::Expired,
                    now_secs(),
                )?;
                Err(NodeError::Expired)
            }
            Err(error) => Err(map_client_error(error)),
        }
    }

    /// Revokes one or both directions for a peer locally.
    pub fn unlink(
        &self,
        peer: &str,
        direction: Option<&str>,
    ) -> Result<Vec<NodeRelationView>, NodeError> {
        if peer.len() != 64
            || !peer
                .bytes()
                .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
        {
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
        let coordinator = self.invoke_coordinator();
        let (stored, outcome) = match coordinator {
            Some(coordinator) => coordinator.commit_revocation(peer, || {
                let mut store = self.store.lock().expect("enrollment store");
                let result = store.unlink(peer, direction, now_secs());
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
            None => {
                let mut store = self.store.lock().expect("enrollment store");
                (store.unlink(peer, direction, now_secs()), None)
            }
        };
        let removed = match stored {
            Ok(removed) => removed,
            Err(error) => {
                // Failed commit: no rejection state, capture or timer was
                // published and the admission gate is already released.
                return Err(error.into());
            }
        };
        if removed.is_empty() {
            return Err(NodeError::NotFound(
                "no active or pending relation for peer".to_owned(),
            ));
        }
        let defer_until = outcome
            .filter(|outcome| outcome.captured_leases > 0)
            .map(|outcome| outcome.t0 + outcome.grace);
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
        let manager = self.peer_manager();
        match (defer_until, manager, notification) {
            (Some(deadline), Some(manager), notification) => {
                let peer_owned = peer.to_owned();
                let remaining = deadline.saturating_duration_since(std::time::Instant::now());
                let _ = std::thread::Builder::new()
                    .name("nexcab-revoke-refresh".to_owned())
                    .spawn(move || {
                        if !remaining.is_zero() {
                            std::thread::sleep(remaining);
                        }
                        if let Some(notification) = notification {
                            manager.notify_relation_revoke(&peer_owned, notification);
                        }
                        manager.refresh_peer(&peer_owned);
                    });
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
    }
}

/// Applies received protocol 1.1 `relation.revoke` notifications to the
/// enrollment store and coordinates the in-flight grace period.
pub struct RemoteRevocationApplier {
    local_node_id: String,
    store: Arc<Mutex<EnrollmentStore>>,
    // Weak to avoid an InvocationCoordinator -> PeerManager -> applier cycle.
    invoke: Option<std::sync::Weak<InvocationCoordinator>>,
    directory_sync: Option<Arc<DirectorySyncCoordinator>>,
    health: Option<Arc<HealthCoordinator>>,
}

impl RemoteRevocationApplier {
    /// Creates an applier for the local node.
    pub fn new(
        local_node_id: String,
        store: Arc<Mutex<EnrollmentStore>>,
        invoke: Option<Arc<InvocationCoordinator>>,
        directory_sync: Option<Arc<DirectorySyncCoordinator>>,
        health: Option<Arc<HealthCoordinator>>,
    ) -> Self {
        Self {
            local_node_id,
            store,
            invoke: invoke.map(|coordinator| Arc::downgrade(&coordinator)),
            directory_sync,
            health,
        }
    }
}

impl RemoteRevocationHandler for RemoteRevocationApplier {
    fn apply_remote_revoke(&self, sender: &str, revoke: &RelationRevoke) -> Option<Instant> {
        if revoke.node_id != sender || sender == self.local_node_id {
            return None;
        }
        let grants: Vec<(String, String, String)> = revoke
            .grants
            .iter()
            .map(|grant| {
                (
                    grant.caller.clone(),
                    grant.owner.clone(),
                    grant.grant_id.clone(),
                )
            })
            .collect();
        let coordinator = self.invoke.as_ref().and_then(std::sync::Weak::upgrade);
        let (stored, outcome) = match coordinator {
            Some(coordinator) => coordinator.commit_revocation(sender, || {
                let mut store = self.store.lock().expect("enrollment store");
                let result = store.revoke_grants_from_remote(
                    &self.local_node_id,
                    sender,
                    &grants,
                    now_secs(),
                );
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
            None => {
                let mut store = self.store.lock().expect("enrollment store");
                (
                    store.revoke_grants_from_remote(
                        &self.local_node_id,
                        sender,
                        &grants,
                        now_secs(),
                    ),
                    None,
                )
            }
        };
        let removed = match stored {
            Ok(removed) => removed,
            Err(_) => return None,
        };
        if removed.is_empty() {
            return None;
        }
        let deadline = outcome
            .filter(|outcome| outcome.captured_leases > 0)
            .map(|outcome| outcome.t0 + outcome.grace);
        if removed
            .iter()
            .any(|record| record.direction == Direction::Outbound)
        {
            if let Some(coordinator) = &self.directory_sync {
                let _ = coordinator.revoke_outbound(sender);
            }
            if let Some(health) = &self.health {
                health.revoke_outbound(sender);
            }
        }
        deadline
    }
}

struct ApplicantRecorder {
    store: Arc<Mutex<EnrollmentStore>>,
    local_node: String,
    local_key: String,
    address: String,
    pin: String,
    token_digest: String,
    now: u64,
}

impl EnrollmentClientRecorder for ApplicantRecorder {
    fn on_prepared(
        &self,
        operation_id: &str,
        issuer_node: &str,
        issuer_key_openssh: &str,
        mode: ProtocolMode,
        grants: &[ProtocolGrantRef],
    ) -> Result<(), EnrollmentErrorCode> {
        let daemon_grants: Vec<GrantRef> = grants.iter().map(daemon_grant_ref).collect();
        let mut store = self.store.lock().expect("enrollment store");
        store
            .applicant_prepare_pending_associated(
                operation_id,
                &self.local_node,
                &self.local_key,
                issuer_node,
                issuer_key_openssh,
                &self.address,
                &self.pin,
                &self.token_digest,
                daemon_mode(mode),
                &daemon_grants,
                self.now,
            )
            .map_err(|error| match error {
                EnrollmentError::Conflict(_) => EnrollmentErrorCode::NonceConflict,
                EnrollmentError::InvalidGrants(_) => EnrollmentErrorCode::InvalidGrants,
                EnrollmentError::IdentityMismatch => EnrollmentErrorCode::IdentityMismatch,
                _ => EnrollmentErrorCode::Internal,
            })
    }
}

fn convert_protocol_grants(items: &[nexcab_protocol::enrollment::GrantResult]) -> Vec<GrantResult> {
    items
        .iter()
        .map(|item| GrantResult {
            grant: GrantRef {
                caller: item.caller.clone(),
                owner: item.owner.clone(),
                grant_id: item.grant_id.clone(),
            },
            state: daemon_state(item.state),
        })
        .collect()
}

fn committed_operation_result(view: OperationView) -> Result<NodeOperationView, NodeError> {
    if view.state == GrantState::Committed {
        return Ok(operation_admin_view(&view));
    }
    Err(match view.state {
        GrantState::Expired => NodeError::Expired,
        GrantState::Revoked => NodeError::Conflict("operation was revoked".to_owned()),
        GrantState::Superseded => NodeError::Conflict("operation was superseded".to_owned()),
        other => NodeError::Conflict(format!("recovered operation state is {}", other.as_str())),
    })
}

fn map_client_error(error: EnrollmentClientError) -> NodeError {
    match error {
        EnrollmentClientError::Rejected(code) => match code {
            EnrollmentErrorCode::InvalidToken => {
                NodeError::TokenInvalid("token rejected".to_owned())
            }
            EnrollmentErrorCode::TokenExpired => NodeError::Expired,
            EnrollmentErrorCode::NonceConflict => {
                NodeError::Conflict("invite already consumed".to_owned())
            }
            EnrollmentErrorCode::InvalidGrants => {
                NodeError::InvalidRequest("invalid grant list".to_owned())
            }
            EnrollmentErrorCode::IdentityMismatch => {
                NodeError::IdentityMismatch("issuer rejected identity".to_owned())
            }
            EnrollmentErrorCode::OperationNotFound => {
                NodeError::NotFound("operation not found".to_owned())
            }
            EnrollmentErrorCode::OperationExpired => NodeError::Expired,
            EnrollmentErrorCode::VersionUnsupported => {
                NodeError::InvalidRequest("enrollment version unsupported".to_owned())
            }
            EnrollmentErrorCode::Internal => {
                NodeError::Internal("issuer internal error".to_owned())
            }
        },
        EnrollmentClientError::PinMismatch => {
            NodeError::IdentityMismatch("issuer key pin mismatch".to_owned())
        }
        EnrollmentClientError::Transport(error) => NodeError::Network(error.to_string()),
        EnrollmentClientError::UnexpectedResponse(message) => NodeError::Network(message),
    }
}

/// Authority implementation backed by the daemon enrollment store.
pub struct DaemonAuthority {
    store: Arc<Mutex<EnrollmentStore>>,
    local_node: String,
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
    fn into_trait(self) -> Arc<dyn EnrollmentAuthority> {
        Arc::new(self)
    }
}

/// Spawns the restricted SSH enrollment listener on a dedicated runtime thread.
pub struct EnrollmentService {
    join: Option<std::thread::JoinHandle<Result<(), String>>>,
    shutdown_tx: watch::Sender<bool>,
    addr: SocketAddr,
    node_id: String,
    peers: PeerManager,
}

impl EnrollmentService {
    /// Binds and starts a passive listener with default peer configuration.
    pub fn spawn(
        listen: SocketAddr,
        manager: &NodeManager,
        identity: &Identity,
        startup_timeout: Duration,
    ) -> Result<Self, String> {
        let config = DaemonConfig {
            node_listen: listen,
            ..DaemonConfig::default()
        };
        Self::spawn_with_config(&config, manager, identity, startup_timeout, None)
    }

    /// Binds and starts the listener and peer manager, returning the service.
    ///
    /// The peer manager runs on the listener runtime; shutdown joins the
    /// listener, stops the peer manager and only then drops the runtime. When
    /// `log_path` is set, peer transitions are appended to that daemon log.
    pub fn spawn_with_config(
        config: &DaemonConfig,
        manager: &NodeManager,
        identity: &Identity,
        startup_timeout: Duration,
        log_path: Option<PathBuf>,
    ) -> Result<Self, String> {
        Self::spawn_with_directory_sync(config, manager, identity, startup_timeout, log_path, None)
    }

    /// Spawns the listener and peer manager with directory synchronisation
    /// attached to the peer manager when `directory_sync` is present.
    pub fn spawn_with_directory_sync(
        config: &DaemonConfig,
        manager: &NodeManager,
        identity: &Identity,
        startup_timeout: Duration,
        log_path: Option<PathBuf>,
        directory_sync: Option<Arc<DirectorySyncCoordinator>>,
    ) -> Result<Self, String> {
        Self::spawn_with_coordinators(
            config,
            manager,
            identity,
            startup_timeout,
            log_path,
            directory_sync,
            None,
            None,
        )
    }

    /// Spawns the listener and peer manager with directory synchronisation and
    /// display-only health reporting attached when present.
    #[allow(clippy::too_many_arguments)]
    pub fn spawn_with_coordinators(
        config: &DaemonConfig,
        manager: &NodeManager,
        identity: &Identity,
        startup_timeout: Duration,
        log_path: Option<PathBuf>,
        directory_sync: Option<Arc<DirectorySyncCoordinator>>,
        health: Option<Arc<crate::health::HealthCoordinator>>,
        invoke: Option<Arc<InvocationCoordinator>>,
    ) -> Result<Self, String> {
        let store = manager.store();
        let peers_slot = manager.peer_manager_slot();
        let authority = DaemonAuthority::new(Arc::clone(&store), identity, Arc::clone(&peers_slot))
            .map_err(|error| format!("node authority initialization failed: {error}"))?
            .into_trait();
        let host_key = manager.host_key().clone();
        let node_id = manager.node_id().to_owned();
        let thread_node_id = node_id.clone();
        let listen = config.node_listen;
        let mode = config.node_mode;
        let invoke_coordinator = invoke.clone();
        let configured_peers = config.node_peers.clone();
        let (ready_tx, ready_rx) = std::sync::mpsc::sync_channel(1);
        let (peer_tx, peer_rx) = std::sync::mpsc::sync_channel(1);
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let join = std::thread::Builder::new()
            .name("nexcab-node-enroll".to_owned())
            .spawn(move || -> Result<(), String> {
                let runtime = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                    .map_err(|error| format!("node listener runtime: {error}"))?;
                let dispatcher = Arc::new(SessionDispatcher::new(HandshakeConfig::new(
                    thread_node_id.clone(),
                )));
                let directory: Arc<dyn PeerDirectory> = Arc::new(StorePeerDirectory::new(
                    Arc::clone(&store),
                    thread_node_id.clone(),
                    mode,
                    configured_peers,
                ));
                let log_sink: Option<PeerLogSink> = log_path.and_then(|path| {
                    let logger = Logger::open(&path).ok()?;
                    let logger = Arc::new(Mutex::new(logger));
                    let sink: PeerLogSink = Arc::new(move |line: &str| {
                        if let Ok(mut guard) = logger.lock() {
                            let _ = guard.info(line);
                            let _ = guard.flush();
                        }
                    });
                    Some(sink)
                });
                let peer_directory_sync = directory_sync.clone();
                let peer_health = health.clone();
                let peer_manager = {
                    let _entered = runtime.enter();
                    PeerManager::new_with_coordinators(
                        thread_node_id.clone(),
                        host_key.clone(),
                        Arc::clone(&dispatcher),
                        directory,
                        PeerRuntimeConfig::default(),
                        log_sink,
                        directory_sync,
                        health,
                    )
                };
                if let Some(coordinator) = &invoke_coordinator {
                    peer_manager.attach_invocation(Arc::clone(coordinator));
                    coordinator.attach_peer_manager(&peer_manager);
                }
                peer_manager.attach_revocation_handler(Arc::new(RemoteRevocationApplier::new(
                    thread_node_id.clone(),
                    Arc::clone(&store),
                    invoke_coordinator.clone(),
                    peer_directory_sync,
                    peer_health,
                )));
                *peers_slot.lock().expect("peer manager") = Some(peer_manager.clone());
                let (session_tx, mut session_rx) = mpsc::channel(16);
                let server = runtime.block_on(async move {
                    EnrollmentServer::bind(
                        listen,
                        EnrollmentServerConfig::new(host_key, authority)
                            .with_ready_sessions(session_tx),
                    )
                    .await
                });
                let server = match server {
                    Ok(server) => server,
                    Err(error) => {
                        let _ = ready_tx.send(Err(format!("node listener bind failed: {error}")));
                        return Err(format!("node listener bind failed: {error}"));
                    }
                };
                let addr = match server.local_addr() {
                    Ok(addr) => addr,
                    Err(error) => {
                        let message = format!("node listener address: {error}");
                        let _ = ready_tx.send(Err(message.clone()));
                        return Err(message);
                    }
                };
                peer_manager.start();
                if ready_tx.send(Ok(addr)).is_err() {
                    return Ok(());
                }
                if peer_tx.send(peer_manager.clone()).is_err() {
                    return Ok(());
                }
                let forward_manager = peer_manager.clone();
                let mut forward_shutdown = shutdown_rx.clone();
                runtime.spawn(async move {
                    loop {
                        if *forward_shutdown.borrow() {
                            break;
                        }
                        tokio::select! {
                            changed = forward_shutdown.changed() => {
                                if changed.is_err() || *forward_shutdown.borrow() {
                                    break;
                                }
                            }
                            session = session_rx.recv() => {
                                match session {
                                    Some(session) => {
                                        let manager = forward_manager.clone();
                                        tokio::spawn(async move {
                                            manager.offer_accepted(session).await;
                                        });
                                    }
                                    None => break,
                                }
                            }
                        }
                    }
                });
                runtime.block_on(server.serve_until(shutdown_rx));
                // Stop all peer workers before the listener runtime is dropped
                // and before the caller closes the enrollment store.
                runtime.block_on(peer_manager.shutdown());
                Ok(())
            })
            .map_err(|error| format!("node listener thread spawn failed: {error}"))?;
        match ready_rx.recv_timeout(startup_timeout) {
            Ok(Ok(addr)) => {
                let peers = peer_rx
                    .recv_timeout(startup_timeout)
                    .map_err(|_| "peer manager did not start in time".to_owned())?;
                manager.attach_peer_manager(peers.clone());
                Ok(Self {
                    join: Some(join),
                    shutdown_tx,
                    addr,
                    node_id,
                    peers,
                })
            }
            Ok(Err(error)) => {
                let _ = join.join();
                Err(error)
            }
            Err(_) => {
                let _ = shutdown_tx.send(true);
                let _ = join.join();
                Err("node listener did not become ready in time".to_owned())
            }
        }
    }

    /// Returns the bound address.
    pub fn local_addr(&self) -> SocketAddr {
        self.addr
    }

    /// Returns the local node id served by this listener.
    pub fn node_id(&self) -> &str {
        &self.node_id
    }

    /// Returns the peer connection manager running on the listener runtime.
    pub fn peers(&self) -> PeerManager {
        self.peers.clone()
    }

    /// Delivers the listener shutdown signal without waiting for the thread.
    pub fn request_stop(&self) {
        let _ = self.shutdown_tx.send(true);
    }

    /// Signals shutdown and joins the listener thread until `deadline`.
    ///
    /// Returns `(result, unjoined)`; when the deadline expires the join handle
    /// is dropped and the unjoined listener thread is reported so callers can
    /// include it in bounded shutdown diagnostics.
    pub fn join_before(mut self, deadline: Instant) -> (Result<(), String>, bool) {
        self.request_stop();
        let Some(join) = self.join.take() else {
            return (Ok(()), false);
        };
        while !join.is_finished() {
            if Instant::now() >= deadline {
                drop(join);
                return (
                    Err("node listener thread did not stop within budget".to_owned()),
                    true,
                );
            }
            std::thread::sleep(Duration::from_millis(1));
        }
        match join.join() {
            Ok(result) => (result, false),
            Err(_) => (Err("node listener thread panicked".to_owned()), false),
        }
    }

    /// Signals shutdown and joins the listener thread.
    pub fn stop_and_join(mut self) -> Result<(), String> {
        self.request_stop();
        if let Some(join) = self.join.take() {
            match join.join() {
                Ok(result) => result,
                Err(_) => Err("node listener thread panicked".to_owned()),
            }
        } else {
            Ok(())
        }
    }
}

impl std::fmt::Debug for EnrollmentService {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EnrollmentService")
            .field("addr", &self.addr)
            .field("node_id", &self.node_id)
            .finish_non_exhaustive()
    }
}

impl Drop for EnrollmentService {
    fn drop(&mut self) {
        let _ = self.shutdown_tx.send(true);
        if let Some(join) = self.join.take() {
            let _ = join.join();
        }
    }
}

/// Exposes the local public key fingerprint for tests/diagnostics.
pub fn local_fingerprint(identity: &Identity) -> String {
    public_key_fingerprint(identity.keypair().public_key())
}
