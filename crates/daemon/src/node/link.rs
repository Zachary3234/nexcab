//! Applicant-side invitation link flow and recovery.

use std::net::SocketAddr;
use std::sync::{Arc, Mutex};

use nexcab_protocol::admin::NodeOperationView;
use nexcab_protocol::enrollment::{
    EnrollCommitted, EnrollStatus, EnrollmentErrorCode, EnrollmentState as ProtocolState,
    GrantRef as ProtocolGrantRef, GrantResult as ProtocolGrantResult, InviteMode as ProtocolMode,
    aggregate_enrollment_state,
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

use super::manager::{NodeManager, WriteRetry};
use super::types::{
    NodeError, daemon_grant_ref, daemon_mode, daemon_state, now_secs, operation_admin_view,
    protocol_mode,
};
use crate::storage::scheduler::retry;

impl NodeManager {
    /// Consumes an invite and commits local directed relations. Operations
    /// are associated with the non-replayable invitation digest; an unbound
    /// operation is persisted only after the issuer challenge prefix is
    /// verified and before the authentication response is sent, so a lost
    /// prepare response can be resumed with the same operation id and old
    /// operation results are never returned for a different invitation.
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
        if result.is_ok()
            && let Ok(issuer) = issuer
        {
            self.refresh_peer(&issuer);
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
        let token_digest = sha256_hex(token.as_bytes());
        let config = EnrollmentClientConfig::new_pinned(self.host_key.clone(), pin);

        let retry = self.write_retry();
        let existing = retry_applicant_store(&self.store, &retry, |store| {
            store.applicant_operation_by_token_digest(&self.node_id, &token_digest)
        })?;
        let now = now_secs();
        let mut new_operation = false;
        let record = match existing {
            Some(rec) => {
                if rec.state != GrantState::Pending {
                    // A non-pending operation never triggers recovery or
                    // revival, even if an anomalous settlement marker remains.
                    return Err(match rec.state {
                        GrantState::Expired => NodeError::Expired,
                        GrantState::Revoked => {
                            NodeError::Conflict("invitation was revoked".to_owned())
                        }
                        GrantState::Superseded => {
                            NodeError::Conflict("invitation was superseded".to_owned())
                        }
                        other => {
                            NodeError::Conflict(format!("invitation already {}", other.as_str()))
                        }
                    });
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
                if rec.phase != "unbound" && rec.phase != "prepared" {
                    return Err(NodeError::Internal(format!(
                        "invalid local operation phase {:?}",
                        rec.phase
                    )));
                }
                rec
            }
            None => {
                if now >= token_claims.expires_at {
                    return Err(NodeError::Expired);
                }
                new_operation = true;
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
                    expired_unsettled: false,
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
                retry,
                store: Arc::clone(&self.store),
                local_node: self.node_id.clone(),
                local_key: self.local_key_openssh.clone(),
                address: address.to_owned(),
                pin: pin.to_owned(),
                token_digest: token_digest.clone(),
                persist_unbound: new_operation,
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
                    validate_committed_binding(&committed, &record)?;
                    validate_committed_response(&committed)?;
                    let daemon_grants = convert_protocol_grants(&committed.grants);
                    let view = recorder.persist(|store| {
                        store.applicant_apply_recovered_status(
                            &record.operation_id,
                            &self.node_id,
                            &record.issuer_node,
                            &daemon_grants,
                            now_secs(),
                        )
                    })?;
                    committed_operation_result(view)
                }
                Ok(_) => Err(NodeError::Network(
                    "unexpected enrollment response".to_owned(),
                )),
                Err(EnrollmentClientError::PinMismatch) => {
                    // A pin mismatch aborts before any authentication response
                    // or local persistence. An existing pending record from an
                    // earlier attempt is left untouched.
                    Err(NodeError::IdentityMismatch(
                        "issuer key pin mismatch".to_owned(),
                    ))
                }
                Err(EnrollmentClientError::Rejected(
                    EnrollmentErrorCode::OperationExpired | EnrollmentErrorCode::TokenExpired,
                )) => {
                    let current: Option<ApplicantOperationRecord> = {
                        let mut store = self.store.lock().expect("enrollment store");
                        store.applicant_operation_by_token_digest(&self.node_id, &token_digest)?
                    };
                    if let Some(current) = current
                        && current.phase == "prepared"
                    {
                        let mut store = self.store.lock().expect("enrollment store");
                        let view = store.applicant_converge_expired_pending(
                            &record.operation_id,
                            &self.node_id,
                            &record.issuer_node,
                            now_secs(),
                        )?;
                        return committed_operation_result(view);
                    }
                    if now >= token_claims.expires_at {
                        let mut store = self.store.lock().expect("enrollment store");
                        store.applicant_mark_expired_unsettled(
                            &record.operation_id,
                            &self.node_id,
                        )?;
                    }
                    Err(NodeError::Expired)
                }
                Err(error) => Err(map_client_error(error)),
            };
        }

        // Token expired or operation already prepared: first persist the
        // `expired-unsettled` marker when the token is expired (state stays
        // `pending` and the original `phase` is preserved), then use the
        // restricted publickey recovery path with the persisted operation id.
        if now >= token_claims.expires_at {
            let mut store = self.store.lock().expect("enrollment store");
            store.applicant_mark_expired_unsettled(&record.operation_id, &self.node_id)?;
        }
        self.recover_operation(&runtime, addr, &config, &record)
    }

    fn recover_operation(
        &self,
        runtime: &tokio::runtime::Runtime,
        addr: SocketAddr,
        config: &EnrollmentClientConfig,
        record: &ApplicantOperationRecord,
    ) -> Result<NodeOperationView, NodeError> {
        match runtime.block_on(enroll_recover(addr, config, &record.operation_id)) {
            Ok(nexcab_protocol::enrollment::EnrollmentMessage::Status(status)) => {
                self.apply_recovery_status(runtime, addr, config, record, status)
            }
            Ok(_) => Err(NodeError::Network(
                "unexpected recovery response".to_owned(),
            )),
            Err(error) => {
                // Unreachable, rate-limited and uniform identity_mismatch
                // responses keep the pending/settlement state retryable and
                // never infer a remote terminal state.
                Err(map_client_error(error))
            }
        }
    }

    fn apply_recovery_status(
        &self,
        runtime: &tokio::runtime::Runtime,
        addr: SocketAddr,
        config: &EnrollmentClientConfig,
        record: &ApplicantOperationRecord,
        status: EnrollStatus,
    ) -> Result<NodeOperationView, NodeError> {
        validate_status_binding(&status, record)?;
        let overall = validate_status_response(&status)?;
        match overall {
            None => {
                if status.state == ProtocolState::Pending {
                    // Stage B: bound but not prepared. Do not confirm or
                    // persist an empty prepared list.
                    return Err(NodeError::Conflict(
                        "bound enrollment operation is not prepared".to_owned(),
                    ));
                }
                if record.phase != "unbound" {
                    return Err(NodeError::Internal(
                        "inconsistent enrollment state: expired empty result for prepared operation"
                            .to_owned(),
                    ));
                }
                // Stage B: authoritative expired with an empty grant list.
                let mut store = self.store.lock().expect("enrollment store");
                let view = store
                    .applicant_apply_expired_unprepared(
                        &record.operation_id,
                        &self.node_id,
                        now_secs(),
                    )
                    .map_err(|error| match error {
                        EnrollmentError::InvalidGrants(message)
                        | EnrollmentError::Conflict(message) => {
                            NodeError::Internal(format!("inconsistent enrollment state: {message}"))
                        }
                        other => other.into(),
                    })?;
                committed_operation_result(view)
            }
            Some(aggregate) => {
                let refs: Vec<ProtocolGrantRef> = status
                    .grants
                    .iter()
                    .map(|item| ProtocolGrantRef {
                        caller: item.caller.clone(),
                        owner: item.owner.clone(),
                        grant_id: item.grant_id.clone(),
                    })
                    .collect();
                validate_grant_pair(&refs, &self.node_id, &record.issuer_node, status.mode)?;
                match aggregate {
                    ProtocolState::Pending => {
                        // Recovery returned non-empty pending grants. If this
                        // local record is already prepared, bind the response
                        // to the persisted prepared list before any write or
                        // confirm; the store repeats this check inside its
                        // transaction.
                        let prepared_grants: Vec<GrantRef> =
                            refs.iter().map(daemon_grant_ref).collect();
                        if record.phase == "prepared" {
                            let mut expected = record.grants.clone();
                            expected.sort();
                            let mut provided = prepared_grants.clone();
                            provided.sort();
                            if provided != expected {
                                return Err(NodeError::Internal(
                                    "inconsistent enrollment state: pending recovery grants differ from the persisted prepared list"
                                        .to_owned(),
                                ));
                            }
                        }
                        {
                            let mut store = self.store.lock().expect("enrollment store");
                            store.applicant_prepare_pending_associated(
                                &record.operation_id,
                                &self.node_id,
                                &self.local_key_openssh,
                                &record.issuer_node,
                                &record.issuer_key,
                                &record.address,
                                &record.pin,
                                &record.token_digest,
                                record.mode,
                                &prepared_grants,
                                now_secs(),
                            )?;
                        }
                        match runtime.block_on(enroll_recover_confirm(
                            addr,
                            config,
                            &record.operation_id,
                            &refs,
                        )) {
                            Ok(nexcab_protocol::enrollment::EnrollmentMessage::Committed(
                                committed,
                            )) => {
                                validate_committed_binding(&committed, record)?;
                                validate_committed_response(&committed)?;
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
                                "unexpected recovery confirmation response".to_owned(),
                            )),
                            Err(EnrollmentClientError::Rejected(
                                EnrollmentErrorCode::OperationExpired
                                | EnrollmentErrorCode::TokenExpired,
                            )) => {
                                // The confirm crossed token expiry on the
                                // issuer: converge the locally prepared
                                // operation to terminal expired without
                                // activation.
                                let mut store = self.store.lock().expect("enrollment store");
                                let view = store.applicant_converge_expired_pending(
                                    &record.operation_id,
                                    &self.node_id,
                                    &record.issuer_node,
                                    now_secs(),
                                )?;
                                committed_operation_result(view)
                            }
                            Err(error) => Err(map_client_error(error)),
                        }
                    }
                    ProtocolState::Committed => {
                        if record.phase != "prepared" {
                            // Never activate a committed result for an
                            // unsettled unbound local operation.
                            return Err(NodeError::Internal(format!(
                                "inconsistent enrollment state: committed result for unbound operation {}",
                                record.operation_id
                            )));
                        }
                        let daemon_grants = convert_protocol_grants(&status.grants);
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
                    ProtocolState::Revoked | ProtocolState::Expired | ProtocolState::Superseded => {
                        let daemon_grants = convert_protocol_grants(&status.grants);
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
                }
            }
        }
    }
}

// The first lookup and all three normal applicant writes share one deadline.
// Each operation gets its first attempt. After SQL contention, don't block
// on the store mutex or call the stop check while holding it.
fn retry_applicant_store<T>(
    store: &Mutex<EnrollmentStore>,
    retry: &WriteRetry,
    mut attempt: impl FnMut(&mut EnrollmentStore) -> Result<T, EnrollmentError>,
) -> Result<T, EnrollmentError> {
    retry.run(true, |repeated| {
        let mut guard = retry::lock(store, repeated)?;
        attempt(&mut guard)
    })
}

struct ApplicantRecorder {
    retry: WriteRetry,
    store: Arc<Mutex<EnrollmentStore>>,
    local_node: String,
    local_key: String,
    address: String,
    pin: String,
    token_digest: String,
    persist_unbound: bool,
    now: u64,
}

impl ApplicantRecorder {
    // Keep the operation ID while waiting to start the local transaction.
    fn persist<T>(
        &self,
        write: impl FnMut(&mut EnrollmentStore) -> Result<T, EnrollmentError>,
    ) -> Result<T, EnrollmentError> {
        retry_applicant_store(&self.store, &self.retry, write)
    }
}

impl EnrollmentClientRecorder for ApplicantRecorder {
    fn on_unbound(
        &self,
        operation_id: &str,
        issuer_node: &str,
        issuer_key_openssh: &str,
        mode: ProtocolMode,
        offered: &[ProtocolGrantRef],
    ) -> Result<(), EnrollmentErrorCode> {
        if !self.persist_unbound {
            return Ok(());
        }
        let offered = offered.first().map(daemon_grant_ref);
        self.persist(|store| {
            store.applicant_create_unbound_with_key(
                operation_id,
                &self.local_node,
                &self.local_key,
                issuer_node,
                issuer_key_openssh,
                &self.address,
                &self.pin,
                &self.token_digest,
                daemon_mode(mode),
                offered.as_ref(),
                self.now,
            )
        })
        .map_err(|error| match error {
            EnrollmentError::Conflict(_) => EnrollmentErrorCode::NonceConflict,
            EnrollmentError::InvalidGrants(_) => EnrollmentErrorCode::InvalidGrants,
            EnrollmentError::IdentityMismatch => EnrollmentErrorCode::IdentityMismatch,
            _ => EnrollmentErrorCode::Internal,
        })
    }

    fn on_prepared(
        &self,
        operation_id: &str,
        issuer_node: &str,
        issuer_key_openssh: &str,
        mode: ProtocolMode,
        grants: &[ProtocolGrantRef],
    ) -> Result<(), EnrollmentErrorCode> {
        validate_grant_pair(grants, &self.local_node, issuer_node, mode)
            .map_err(|_| EnrollmentErrorCode::InvalidGrants)?;
        let daemon_grants: Vec<GrantRef> = grants.iter().map(daemon_grant_ref).collect();
        self.persist(|store| {
            store.applicant_prepare_pending_associated(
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
        })
        .map_err(|error| match error {
            EnrollmentError::Conflict(_) => EnrollmentErrorCode::NonceConflict,
            EnrollmentError::InvalidGrants(_) => EnrollmentErrorCode::InvalidGrants,
            EnrollmentError::IdentityMismatch => EnrollmentErrorCode::IdentityMismatch,
            _ => EnrollmentErrorCode::Internal,
        })
    }
}

/// Validates one server status response independently before any persistence,
/// confirm, or authorization decision.
///
/// Returns `None` for an empty grant list (only stage B pending or expired is
/// legal) and `Some(aggregate)` for a non-empty list whose overall state field
/// matches the fixed-priority per-edge aggregate.
fn validate_status_binding(
    status: &EnrollStatus,
    record: &ApplicantOperationRecord,
) -> Result<(), NodeError> {
    if status.operation_id != record.operation_id || status.mode.as_str() != record.mode.as_str() {
        return Err(NodeError::Internal(
            "inconsistent enrollment response: operation id or mode does not match local record"
                .to_owned(),
        ));
    }
    Ok(())
}

fn validate_committed_binding(
    committed: &EnrollCommitted,
    record: &ApplicantOperationRecord,
) -> Result<(), NodeError> {
    if committed.operation_id != record.operation_id
        || committed.mode.as_str() != record.mode.as_str()
    {
        return Err(NodeError::Internal(
            "inconsistent enrollment response: operation id or mode does not match local record"
                .to_owned(),
        ));
    }
    Ok(())
}

fn validate_status_response(status: &EnrollStatus) -> Result<Option<ProtocolState>, NodeError> {
    checked_response_state(status.state, &status.grants, "enroll.status")
}

/// Validates one committed response independently before applying it.
fn validate_committed_response(committed: &EnrollCommitted) -> Result<ProtocolState, NodeError> {
    match checked_response_state(committed.state, &committed.grants, "enroll.committed")? {
        Some(ProtocolState::Pending) => Err(NodeError::Internal(
            "inconsistent enroll.committed: pending state is not terminal".to_owned(),
        )),
        Some(state) => Ok(state),
        None => Err(NodeError::Internal(
            "inconsistent enroll.committed: empty grant list".to_owned(),
        )),
    }
}

fn checked_response_state(
    state: ProtocolState,
    grants: &[ProtocolGrantResult],
    label: &str,
) -> Result<Option<ProtocolState>, NodeError> {
    if grants.is_empty() {
        return match state {
            ProtocolState::Pending | ProtocolState::Expired => Ok(None),
            other => Err(NodeError::Internal(format!(
                "inconsistent {label}: empty grant list with overall state {}",
                other.as_str()
            ))),
        };
    }
    let aggregate = aggregate_enrollment_state(grants)
        .map_err(|error| NodeError::Internal(format!("inconsistent {label}: {error}")))?;
    if aggregate != state {
        return Err(NodeError::Internal(format!(
            "inconsistent {label}: overall state {} does not match per-edge aggregate {}",
            state.as_str(),
            aggregate.as_str()
        )));
    }
    Ok(Some(aggregate))
}

fn validate_grant_pair(
    grants: &[ProtocolGrantRef],
    local_node: &str,
    issuer_node: &str,
    mode: ProtocolMode,
) -> Result<(), NodeError> {
    let expected = match mode {
        ProtocolMode::Outbound => 1,
        ProtocolMode::Mutual => 2,
    };
    if grants.len() != expected {
        return Err(NodeError::Internal(format!(
            "inconsistent enrollment grants: expected {expected} edges for {} mode",
            mode.as_str()
        )));
    }
    let mut local_to_issuer = 0usize;
    let mut issuer_to_local = 0usize;
    for grant in grants {
        if grant.caller == local_node && grant.owner == issuer_node {
            local_to_issuer += 1;
        } else if grant.caller == issuer_node && grant.owner == local_node {
            issuer_to_local += 1;
        } else {
            return Err(NodeError::Internal(
                "inconsistent enrollment grants: edge does not match local/issuer pair".to_owned(),
            ));
        }
    }
    let direction_ok = match mode {
        ProtocolMode::Outbound => local_to_issuer == 1 && issuer_to_local == 0,
        ProtocolMode::Mutual => local_to_issuer == 1 && issuer_to_local == 1,
    };
    if !direction_ok {
        return Err(NodeError::Internal(format!(
            "inconsistent enrollment grants: {} mode requires the expected edge directions",
            mode.as_str()
        )));
    }
    Ok(())
}

fn convert_protocol_grants(items: &[ProtocolGrantResult]) -> Vec<GrantResult> {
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

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Arc, Mutex};

    use super::{
        ApplicantRecorder, EnrollmentClientRecorder, validate_committed_binding,
        validate_committed_response, validate_status_binding, validate_status_response,
    };
    use crate::enrollment::{ApplicantOperationRecord, EnrollmentStore, GrantState};
    use nexcab_protocol::enrollment::{
        EnrollCommitted, EnrollStatus, EnrollmentState, GrantResult, InviteMode,
    };
    use rusqlite::Connection;

    const LOCAL: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const ISSUER: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

    #[test]
    fn link_retries_first_applicant_lookup_after_sqlite_contention() {
        let temp = tempfile::tempdir().expect("isolated test directory");
        let path = temp.path().join("enrollment.sqlite");
        let identity = crate::identity::Identity::load_or_create(&temp.path().join("identity"))
            .expect("create test identity");
        crate::storage::create_database(&path, identity.node_id()).expect("create database");
        let store = EnrollmentStore::open(&path).expect("open enrollment store");
        store
            .use_nonblocking_busy_policy()
            .expect("configure fail-fast busy handling");
        let manager = Arc::new(
            super::NodeManager::new(Arc::new(Mutex::new(store)), &identity)
                .expect("create node manager"),
        );
        let writer = Connection::open(&path).expect("open competing connection");
        writer
            .execute_batch("BEGIN EXCLUSIVE")
            .expect("block applicant reads");
        let writer = Mutex::new(writer);
        let applicant = Arc::downgrade(&manager);
        manager.attach_unlink_stop_check(Arc::new(move || {
            let applicant = applicant.upgrade().expect("live applicant");
            assert!(
                applicant.store.try_lock().is_ok(),
                "store held while waiting"
            );
            assert!(
                matches!(
                    applicant.link_gate.try_lock(),
                    Err(std::sync::TryLockError::WouldBlock)
                ),
                "single-flight gate released while waiting"
            );
            let writer = writer.lock().expect("competing connection");
            if !writer.is_autocommit() {
                writer.execute_batch("ROLLBACK").expect("release writer");
            }
            false
        }));

        // An expired invitation with no saved operation stops before any dial.
        let token = format!("v1:{ISSUER}:{}:outbound:0:unused", "0".repeat(32));
        let result = manager.link("127.0.0.1:0", &token, "SHA256:fixture");
        assert!(
            matches!(result, Err(super::NodeError::Expired)),
            "{result:?}"
        );
        let count: i64 = Connection::open(&path)
            .expect("verification connection")
            .query_row("SELECT COUNT(*) FROM enrollment_operations", [], |row| {
                row.get(0)
            })
            .expect("count applicant operations");
        assert_eq!(count, 0);
    }

    fn contended_applicant(path: &std::path::Path) -> (ApplicantRecorder, Arc<AtomicBool>) {
        let (connection, released) = crate::node::manager::tests::contended_connection(path, LOCAL);
        let recorder = ApplicantRecorder {
            retry: super::WriteRetry::new(None),
            store: Arc::new(Mutex::new(EnrollmentStore::from_connection(connection))),
            local_node: LOCAL.to_owned(),
            local_key: String::new(),
            address: "fixture-address".to_owned(),
            pin: String::new(),
            token_digest: "fixture-digest".to_owned(),
            persist_unbound: true,
            now: 1,
        };

        (recorder, released)
    }

    #[test]
    fn first_applicant_write_recovers_from_transient_sqlite_contention() {
        let temp = tempfile::tempdir().expect("isolated test directory");
        let path = temp.path().join("enrollment.sqlite");
        let (recorder, released) = contended_applicant(&path);
        recorder
            .on_unbound("fixture-operation", ISSUER, "", InviteMode::Outbound, &[])
            .expect("initial applicant write should succeed after the lock is released");
        assert!(released.load(Ordering::Relaxed));
        let reader = Connection::open(&path).expect("verification connection");
        let (count, metadata, relations): (i64, String, i64) = reader
            .query_row(
                "SELECT (SELECT COUNT(*) FROM enrollment_operations), result, \
                 (SELECT COUNT(*) FROM relations) FROM enrollment_operations \
                 WHERE id = 'fixture-operation' AND applicant = ?1 AND state = 'pending'",
                [LOCAL],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
            )
            .expect("committed applicant record");
        assert_eq!(count, 1);
        assert!(metadata.lines().any(|line| line == "phase=unbound"));
        assert_eq!(relations, 0);
    }

    #[test]
    fn sqlite_applicant_expired_budget_keeps_only_the_first_attempt_per_step() {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("enrollment.sqlite");
        let (mut recorder, released) = contended_applicant(&path);
        recorder.retry.expire_for_test();
        let read = || {
            super::retry_applicant_store(&recorder.store, &recorder.retry, |store| {
                store.applicant_operation_by_token_digest(LOCAL, &recorder.token_digest)
            })
            .unwrap()
        };
        assert!(read().is_none());

        let write = || recorder.on_unbound("operation", ISSUER, "", InviteMode::Outbound, &[]);
        assert_eq!(write(), Err(super::EnrollmentErrorCode::Internal));
        assert!(
            released.load(Ordering::Relaxed),
            "the first write reached SQLite"
        );
        assert!(
            read().is_none(),
            "the released writer did not trigger a retry"
        );

        write().unwrap();
        assert_eq!(read().unwrap().operation_id, "operation");
    }

    #[test]
    fn sqlite_applicant_closed_retry_returns_the_actual_contention() {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("enrollment.sqlite");
        crate::storage::create_database(&path, LOCAL).unwrap();
        let file_identity = crate::storage::preflight_database(&path)
            .unwrap()
            .file_identity();
        let scheduler = Arc::default();
        let store = EnrollmentStore::open_attached(&path, &file_identity, &scheduler).unwrap();
        store.use_nonblocking_busy_policy().unwrap();
        let store = Mutex::new(store);
        let writer = Connection::open(&path).unwrap();
        writer.execute_batch("BEGIN IMMEDIATE").unwrap();
        let retry = super::WriteRetry::new(Some(Arc::new(move || {
            scheduler.close();
            false
        })));
        let mut attempts = 0;
        let error = super::retry_applicant_store(&store, &retry, |store| {
            attempts += 1;
            assert!(attempts <= 2, "closed scheduling must end the retry");
            store.insert_invite("nonce", crate::enrollment::InviteMode::Outbound, 2, 1)
        })
        .unwrap_err();
        assert!(error.is_sqlite_contention());
        assert_eq!(attempts, 2);
        writer.execute_batch("ROLLBACK").unwrap();
        let invites: i64 = writer
            .query_row("SELECT count(*) FROM invites", [], |row| row.get(0))
            .unwrap();
        assert_eq!(invites, 0);
    }

    #[test]
    fn applicant_preparation_retries_only_its_local_transaction() {
        let temp = tempfile::tempdir().expect("isolated test directory");
        let path = temp.path().join("enrollment.sqlite");
        let (recorder, released) = contended_applicant(&path);
        let grant = super::ProtocolGrantRef {
            caller: LOCAL.to_owned(),
            owner: ISSUER.to_owned(),
            grant_id: "1".repeat(64),
        };
        recorder
            .on_prepared(
                "fixture-operation",
                ISSUER,
                "",
                InviteMode::Outbound,
                &[grant],
            )
            .expect("record pending operation");
        assert!(released.load(Ordering::Relaxed));
        let reader = Connection::open(&path).expect("verification connection");
        let rows: i64 = reader
            .query_row(
                "SELECT COUNT(*) FROM relations r JOIN enrollment_operations o ON o.id = r.operation_id \
                 WHERE o.id = 'fixture-operation' AND o.state = 'pending' AND r.state = 'pending'",
                [],
                |row| row.get(0),
            )
            .expect("one pending operation and relation");
        assert_eq!(rows, 1);
    }

    #[test]
    fn applicant_stop_observed_outside_the_store_prevents_a_second_write() {
        let temp = tempfile::tempdir().expect("isolated test directory");
        let path = temp.path().join("enrollment.sqlite");
        let (mut recorder, released) = contended_applicant(&path);
        let store = Arc::clone(&recorder.store);
        recorder.retry = super::WriteRetry::new(Some(Arc::new(move || {
            assert!(store.try_lock().is_ok(), "applicant kept the store locked");
            true
        })));
        let result =
            recorder.on_unbound("fixture-operation", ISSUER, "", InviteMode::Outbound, &[]);
        assert!(matches!(result, Err(super::EnrollmentErrorCode::Internal)));
        assert!(released.load(Ordering::Relaxed));
        let count: i64 = Connection::open(&path)
            .expect("verification connection")
            .query_row("SELECT COUNT(*) FROM enrollment_operations", [], |row| {
                row.get(0)
            })
            .expect("read after stop");
        assert_eq!(count, 0);
    }

    fn edge(index: u8, state: EnrollmentState) -> GrantResult {
        let (caller, owner) = if index == 0 {
            (LOCAL, ISSUER)
        } else {
            (ISSUER, LOCAL)
        };
        GrantResult {
            caller: caller.to_owned(),
            owner: owner.to_owned(),
            grant_id: format!("{:064x}", index + 1),
            state,
        }
    }

    fn status(state: EnrollmentState, grants: Vec<GrantResult>) -> EnrollStatus {
        EnrollStatus {
            protocol: nexcab_protocol::enrollment::ENROLLMENT_PROTOCOL_VERSION,
            operation_id: "op".to_owned(),
            mode: InviteMode::Mutual,
            state,
            grants,
        }
    }

    #[test]
    fn status_gate_rejects_overall_state_mismatch_and_mixed_pending_terminal() {
        let mismatched = status(
            EnrollmentState::Pending,
            vec![
                edge(0, EnrollmentState::Committed),
                edge(1, EnrollmentState::Committed),
            ],
        );
        assert!(matches!(
            validate_status_response(&mismatched),
            Err(super::NodeError::Internal(_))
        ));
        let mixed = status(
            EnrollmentState::Pending,
            vec![
                edge(0, EnrollmentState::Pending),
                edge(1, EnrollmentState::Revoked),
            ],
        );
        assert!(matches!(
            validate_status_response(&mixed),
            Err(super::NodeError::Internal(_))
        ));
    }

    #[test]
    fn status_gate_accepts_fixed_priority_aggregates_and_stage_b_empty() {
        assert_eq!(
            validate_status_response(&status(
                EnrollmentState::Committed,
                vec![
                    edge(0, EnrollmentState::Expired),
                    edge(1, EnrollmentState::Committed),
                ]
            ))
            .expect("expired+committed"),
            Some(EnrollmentState::Committed)
        );
        assert_eq!(
            validate_status_response(&status(
                EnrollmentState::Revoked,
                vec![
                    edge(0, EnrollmentState::Revoked),
                    edge(1, EnrollmentState::Superseded),
                ]
            ))
            .expect("revoked+superseded"),
            Some(EnrollmentState::Revoked)
        );
        assert_eq!(
            validate_status_response(&status(
                EnrollmentState::Expired,
                vec![
                    edge(0, EnrollmentState::Expired),
                    edge(1, EnrollmentState::Superseded),
                ]
            ))
            .expect("expired+superseded"),
            Some(EnrollmentState::Expired)
        );
        assert_eq!(
            validate_status_response(&status(
                EnrollmentState::Superseded,
                vec![
                    edge(0, EnrollmentState::Superseded),
                    edge(1, EnrollmentState::Superseded),
                ]
            ))
            .expect("all superseded"),
            Some(EnrollmentState::Superseded)
        );
        assert_eq!(
            validate_status_response(&status(EnrollmentState::Pending, vec![]))
                .expect("stage B pending empty"),
            None
        );
        assert_eq!(
            validate_status_response(&status(EnrollmentState::Expired, vec![]))
                .expect("stage B expired empty"),
            None
        );
        assert!(matches!(
            validate_status_response(&status(EnrollmentState::Committed, vec![])),
            Err(super::NodeError::Internal(_))
        ));
    }

    #[test]
    fn committed_gate_rejects_mismatch_empty_and_pending() {
        let build = |state, grants| EnrollCommitted {
            protocol: nexcab_protocol::enrollment::ENROLLMENT_PROTOCOL_VERSION,
            operation_id: "op".to_owned(),
            mode: InviteMode::Mutual,
            state,
            grants,
        };
        assert!(matches!(
            validate_committed_response(&build(EnrollmentState::Committed, vec![])),
            Err(super::NodeError::Internal(_))
        ));
        assert!(matches!(
            validate_committed_response(&build(
                EnrollmentState::Revoked,
                vec![
                    edge(0, EnrollmentState::Committed),
                    edge(1, EnrollmentState::Committed),
                ]
            )),
            Err(super::NodeError::Internal(_))
        ));
        assert!(matches!(
            validate_committed_response(&build(
                EnrollmentState::Pending,
                vec![
                    edge(0, EnrollmentState::Pending),
                    edge(1, EnrollmentState::Pending),
                ]
            )),
            Err(super::NodeError::Internal(_))
        ));
        assert_eq!(
            validate_committed_response(&build(
                EnrollmentState::Committed,
                vec![
                    edge(0, EnrollmentState::Committed),
                    edge(1, EnrollmentState::Revoked),
                ]
            ))
            .expect("mixed terminal with committed aggregate"),
            EnrollmentState::Committed
        );
    }

    fn local_record(phase: &str) -> ApplicantOperationRecord {
        ApplicantOperationRecord {
            operation_id: "op-local".to_owned(),
            state: GrantState::Pending,
            mode: crate::enrollment::InviteMode::Mutual,
            applicant_node: LOCAL.to_owned(),
            applicant_key: "key".to_owned(),
            issuer_node: ISSUER.to_owned(),
            issuer_key: "issuer-key".to_owned(),
            address: "127.0.0.1:5022".to_owned(),
            pin: "SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA".to_owned(),
            token_digest: "digest".to_owned(),
            phase: phase.to_owned(),
            expired_unsettled: true,
            offered_grant_id: None,
            grants: Vec::new(),
        }
    }

    #[test]
    fn grant_pair_validator_enforces_outbound_direction() {
        let reverse = nexcab_protocol::enrollment::GrantRef {
            caller: ISSUER.to_owned(),
            owner: LOCAL.to_owned(),
            grant_id: "1".repeat(64),
        };
        assert!(matches!(
            super::validate_grant_pair(
                std::slice::from_ref(&reverse),
                LOCAL,
                ISSUER,
                InviteMode::Outbound
            ),
            Err(super::NodeError::Internal(_))
        ));
        let forward = nexcab_protocol::enrollment::GrantRef {
            caller: LOCAL.to_owned(),
            owner: ISSUER.to_owned(),
            grant_id: "2".repeat(64),
        };
        assert!(
            super::validate_grant_pair(
                std::slice::from_ref(&forward),
                LOCAL,
                ISSUER,
                InviteMode::Outbound
            )
            .is_ok()
        );
    }

    #[test]
    fn recovery_binding_rejects_other_operation_or_incompatible_mode() {
        let record = local_record("unbound");
        let wrong_operation = EnrollStatus {
            protocol: nexcab_protocol::enrollment::ENROLLMENT_PROTOCOL_VERSION,
            operation_id: "op-other".to_owned(),
            mode: InviteMode::Mutual,
            state: EnrollmentState::Expired,
            grants: Vec::new(),
        };
        assert!(matches!(
            validate_status_binding(&wrong_operation, &record),
            Err(super::NodeError::Internal(_))
        ));
        let wrong_mode = EnrollStatus {
            protocol: nexcab_protocol::enrollment::ENROLLMENT_PROTOCOL_VERSION,
            operation_id: "op-local".to_owned(),
            mode: InviteMode::Outbound,
            state: EnrollmentState::Expired,
            grants: Vec::new(),
        };
        assert!(matches!(
            validate_status_binding(&wrong_mode, &record),
            Err(super::NodeError::Internal(_))
        ));
        let matching = EnrollStatus {
            protocol: nexcab_protocol::enrollment::ENROLLMENT_PROTOCOL_VERSION,
            operation_id: "op-local".to_owned(),
            mode: InviteMode::Mutual,
            state: EnrollmentState::Expired,
            grants: Vec::new(),
        };
        assert!(validate_status_binding(&matching, &record).is_ok());

        let committed = EnrollCommitted {
            protocol: nexcab_protocol::enrollment::ENROLLMENT_PROTOCOL_VERSION,
            operation_id: "op-other".to_owned(),
            mode: InviteMode::Mutual,
            state: EnrollmentState::Committed,
            grants: vec![
                edge(0, EnrollmentState::Committed),
                edge(1, EnrollmentState::Committed),
            ],
        };
        assert!(matches!(
            validate_committed_binding(&committed, &record),
            Err(super::NodeError::Internal(_))
        ));
        let committed_mode = EnrollCommitted {
            protocol: nexcab_protocol::enrollment::ENROLLMENT_PROTOCOL_VERSION,
            operation_id: "op-local".to_owned(),
            mode: InviteMode::Outbound,
            state: EnrollmentState::Committed,
            grants: vec![edge(0, EnrollmentState::Committed)],
        };
        assert!(matches!(
            validate_committed_binding(&committed_mode, &record),
            Err(super::NodeError::Internal(_))
        ));
        let matching_committed = EnrollCommitted {
            protocol: nexcab_protocol::enrollment::ENROLLMENT_PROTOCOL_VERSION,
            operation_id: "op-local".to_owned(),
            mode: InviteMode::Mutual,
            state: EnrollmentState::Committed,
            grants: vec![
                edge(0, EnrollmentState::Committed),
                edge(1, EnrollmentState::Committed),
            ],
        };
        assert!(validate_committed_binding(&matching_committed, &record).is_ok());
    }
}
