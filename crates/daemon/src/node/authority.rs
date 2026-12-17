//! Enrollment authority implementation backed by the local enrollment store.

use std::sync::{Arc, Mutex};

use nexcab_protocol::enrollment::{
    EnrollmentErrorCode, GrantRef as ProtocolGrantRef, InviteMode as ProtocolMode,
};
use nexcab_transport::enrollment::{EnrollmentAuthority, EnrollmentView};
use nexcab_transport::{InviteTokenClaims, node_id_for_public_key, parse_public_key};

use crate::enrollment::{EnrollmentError, EnrollmentStore, GrantRef, GrantState, OperationView};
use crate::identity::Identity;
use crate::peer::PeerManager;

use super::types::{daemon_grant_ref, daemon_mode, protocol_mode, protocol_state};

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
    pub(super) fn into_trait(self) -> Arc<dyn EnrollmentAuthority> {
        Arc::new(self)
    }
}
