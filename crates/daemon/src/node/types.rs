//! Node error type, protocol/daemon conversions and admin view helpers.

use std::time::{SystemTime, UNIX_EPOCH};

use nexcab_protocol::admin::{NodeGrantView, NodeOperationView, NodeRelationView};
use nexcab_protocol::enrollment::{
    EnrollmentState as ProtocolState, GrantRef as ProtocolGrantRef, InviteMode as ProtocolMode,
};

use crate::enrollment::{EnrollmentError, GrantRef, GrantState, InviteMode, OperationView};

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
    /// A response would exceed the bounded management frame.
    ResponseTooLarge,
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
            Self::ResponseTooLarge => f.write_str("response exceeds management frame limit"),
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

pub(super) fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

pub(super) fn protocol_mode(mode: InviteMode) -> ProtocolMode {
    match mode {
        InviteMode::Outbound => ProtocolMode::Outbound,
        InviteMode::Mutual => ProtocolMode::Mutual,
    }
}

pub(super) fn daemon_mode(mode: ProtocolMode) -> InviteMode {
    match mode {
        ProtocolMode::Outbound => InviteMode::Outbound,
        ProtocolMode::Mutual => InviteMode::Mutual,
    }
}

pub(super) fn daemon_grant_ref(grant: &ProtocolGrantRef) -> GrantRef {
    GrantRef {
        caller: grant.caller.clone(),
        owner: grant.owner.clone(),
        grant_id: grant.grant_id.clone(),
    }
}

pub(super) fn protocol_state(state: GrantState) -> ProtocolState {
    match state {
        GrantState::Pending => ProtocolState::Pending,
        GrantState::Committed => ProtocolState::Committed,
        GrantState::Revoked => ProtocolState::Revoked,
        GrantState::Expired => ProtocolState::Expired,
        GrantState::Superseded => ProtocolState::Superseded,
    }
}

pub(super) fn daemon_state(state: ProtocolState) -> GrantState {
    match state {
        ProtocolState::Pending => GrantState::Pending,
        ProtocolState::Committed => GrantState::Committed,
        ProtocolState::Revoked => GrantState::Revoked,
        ProtocolState::Expired => GrantState::Expired,
        ProtocolState::Superseded => GrantState::Superseded,
    }
}

pub(super) fn operation_admin_view(view: &OperationView) -> NodeOperationView {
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

pub(super) fn relation_view(record: &crate::enrollment::RelationRecord) -> NodeRelationView {
    NodeRelationView {
        peer: record.peer.clone(),
        direction: record.direction.as_str().to_owned(),
        state: "revoked".to_owned(),
        epoch: record.epoch,
        grant_id: record.grant_id.clone(),
        operation_id: record.operation_id.clone(),
    }
}
