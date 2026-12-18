//! Applicant-side invitation link flow and recovery.

use std::net::SocketAddr;
use std::sync::{Arc, Mutex};

use nexcab_protocol::admin::NodeOperationView;
use nexcab_protocol::enrollment::{
    EnrollmentErrorCode, EnrollmentState as ProtocolState, GrantRef as ProtocolGrantRef,
    InviteMode as ProtocolMode,
};
use nexcab_transport::enrollment::{
    EnrollmentClientConfig, EnrollmentClientError, EnrollmentClientRecorder, enroll_link,
    enroll_recover, enroll_recover_confirm,
};
use nexcab_transport::{parse_invite_token_claims, random_hex, sha256_hex};

use crate::enrollment::{
    ApplicantOperationRecord, EnrollmentError, EnrollmentStore, GrantRef, GrantResult, GrantState,
    InviteMode, OperationView,
};

use super::manager::NodeManager;
use super::types::{
    NodeError, daemon_grant_ref, daemon_mode, daemon_state, now_secs, operation_admin_view,
    protocol_mode,
};

impl NodeManager {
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
        // One join attempt at a time: the lookup of an existing operation
        // for the invitation digest, its creation and the issuer round trip
        // form a single critical section, so two concurrent requests for the
        // same invitation cannot both persist an unbound operation (which
        // would offer two grant ids and leave a stale pending row shadowing
        // the committed one). The second request observes the first result.
        let result = {
            // Recover a poisoned gate so one failed attempt (for example a
            // panic while another invitation was in flight) cannot block
            // every later join on this node.
            let _gate = self
                .link_gate
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            self.link_inner(address, token, pin)
        };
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
