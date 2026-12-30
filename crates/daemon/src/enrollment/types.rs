//! Public enrollment value types and errors.

use std::fmt;

use crate::storage::{
    StorageError,
    scheduler::{Refusal, refusal, retry},
};

/// Invite mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InviteMode {
    /// Applicant may call the issuer only (B.outbound(A), A.inbound(B)).
    Outbound,
    /// Both directions are granted.
    Mutual,
}

impl InviteMode {
    /// Returns the canonical wire/database name.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Outbound => "outbound",
            Self::Mutual => "mutual",
        }
    }

    /// Parses the canonical name.
    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "outbound" => Some(Self::Outbound),
            "mutual" => Some(Self::Mutual),
            _ => None,
        }
    }
}

/// Directed relation direction relative to the local node.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Direction {
    /// Local node can call the peer.
    Outbound,
    /// Peer can call the local node.
    Inbound,
}

impl Direction {
    /// Returns the canonical wire/database name.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Outbound => "outbound",
            Self::Inbound => "inbound",
        }
    }

    /// Parses the canonical name.
    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "outbound" => Some(Self::Outbound),
            "inbound" => Some(Self::Inbound),
            _ => None,
        }
    }
}

/// Operation or grant lifecycle state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GrantState {
    /// Prepared but not committed.
    Pending,
    /// Committed and active.
    Committed,
    /// Revoked by unlink.
    Revoked,
    /// Invite expired before commit.
    Expired,
    /// Replaced by a newer enrollment.
    Superseded,
}

impl GrantState {
    /// Returns the canonical name.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Committed => "committed",
            Self::Revoked => "revoked",
            Self::Expired => "expired",
            Self::Superseded => "superseded",
        }
    }

    /// Parses the canonical name.
    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "pending" => Some(Self::Pending),
            "committed" => Some(Self::Committed),
            "revoked" => Some(Self::Revoked),
            "expired" => Some(Self::Expired),
            "superseded" => Some(Self::Superseded),
            _ => None,
        }
    }
}

/// One directed grant identity `(caller, owner, grant_id)`.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct GrantRef {
    /// Calling node id.
    pub caller: String,
    /// Service-owning node id.
    pub owner: String,
    /// 256-bit grant id as 64 lowercase hex characters.
    pub grant_id: String,
}

/// Grant identity together with its persisted state.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GrantResult {
    /// Grant identity.
    pub grant: GrantRef,
    /// Current grant state.
    pub state: GrantState,
}

/// Persisted enrollment operation view returned to authorized callers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OperationView {
    /// Operation id.
    pub operation_id: String,
    /// Invite mode.
    pub mode: InviteMode,
    /// Overall operation state.
    pub state: GrantState,
    /// Per-edge grants and their states.
    pub grants: Vec<GrantResult>,
}

/// Active relation record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RelationRecord {
    /// Peer node id.
    pub peer: String,
    /// Direction relative to the local node.
    pub direction: Direction,
    /// Relation state.
    pub state: String,
    /// Local persistent epoch.
    pub epoch: u64,
    /// Grant id bound to this edge.
    pub grant_id: String,
    /// Operation that created this relation.
    pub operation_id: String,
}

/// Failures from enrollment persistence and authorization transitions.
#[derive(Debug)]
pub enum EnrollmentError {
    /// SQLite failure.
    Sqlite(rusqlite::Error),
    /// Storage open/migration failure.
    Storage(StorageError),
    /// Token or invitation invalid.
    InvalidToken(String),
    /// Invitation/operation expired.
    Expired,
    /// Concurrent or duplicate binding conflict.
    Conflict(String),
    /// Grant list shape or values are invalid.
    InvalidGrants(String),
    /// Caller identity does not own the operation.
    IdentityMismatch,
    /// Operation not found.
    NotFound,
    /// Operation is in a terminal state that cannot be confirmed.
    TerminalState(GrantState),
}

impl EnrollmentError {
    pub(crate) fn is_sqlite_contention(&self) -> bool {
        matches!(
            self,
            Self::Sqlite(error) | Self::Storage(StorageError::Sqlite(error)) if retry::busy(error)
        )
    }
}

impl retry::Failure for EnrollmentError {
    fn contended(&self) -> bool {
        self.is_sqlite_contention()
    }

    fn refusal(&self) -> Option<Refusal> {
        match self {
            Self::Storage(error) => refusal(error),
            _ => None,
        }
    }
}

impl fmt::Display for EnrollmentError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Sqlite(e) => write!(f, "enrollment SQLite error: {e}"),
            Self::Storage(e) => write!(f, "enrollment storage error: {e}"),
            Self::InvalidToken(m) => write!(f, "invalid invite token: {m}"),
            Self::Expired => write!(f, "invitation or operation expired"),
            Self::Conflict(m) => write!(f, "enrollment conflict: {m}"),
            Self::InvalidGrants(m) => write!(f, "invalid grant list: {m}"),
            Self::IdentityMismatch => write!(f, "operation belongs to another applicant"),
            Self::NotFound => write!(f, "operation not found"),
            Self::TerminalState(s) => write!(f, "operation is {}", s.as_str()),
        }
    }
}

impl std::error::Error for EnrollmentError {}

impl From<rusqlite::Error> for EnrollmentError {
    fn from(error: rusqlite::Error) -> Self {
        Self::Sqlite(error)
    }
}

impl From<StorageError> for EnrollmentError {
    fn from(error: StorageError) -> Self {
        Self::Storage(error)
    }
}

/// Pending applicant-side operation metadata used for recovery.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PendingApplicantOperation {
    /// Operation id.
    pub operation_id: String,
    /// Local applicant node id.
    pub applicant_node: String,
    /// Local applicant public key.
    pub applicant_key: String,
    /// Issuer node id.
    pub issuer_node: String,
    /// Issuer public key (empty while unbound).
    pub issuer_key: String,
    /// Issuer address used for the original link.
    pub address: String,
    /// Pinned issuer fingerprint used for the original link.
    pub pin: String,
    /// SHA-256 digest of the non-replayable invitation token.
    pub token_digest: String,
    /// Local phase (`unbound` or `prepared`).
    pub phase: String,
    /// Whether the local pending operation carries the durable
    /// `settlement=expired-unsettled` marker (not a local terminal state).
    pub expired_unsettled: bool,
    /// Offered applicant-owned grant id for mutual invitations.
    pub offered_grant_id: Option<String>,
    /// Invite mode.
    pub mode: InviteMode,
    /// Prepared grant list (empty/offered-only while unbound).
    pub grants: Vec<GrantRef>,
}

/// Applicant-side operation lookup record keyed by invitation digest.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApplicantOperationRecord {
    /// Operation id.
    pub operation_id: String,
    /// Stored lifecycle state.
    pub state: GrantState,
    /// Invite mode.
    pub mode: InviteMode,
    /// Local applicant node id.
    pub applicant_node: String,
    /// Local applicant public key.
    pub applicant_key: String,
    /// Issuer node id (from token claims/metadata).
    pub issuer_node: String,
    /// Issuer public key (empty while unbound).
    pub issuer_key: String,
    /// Issuer address used for the original link.
    pub address: String,
    /// Pinned issuer fingerprint used for the original link.
    pub pin: String,
    /// SHA-256 digest of the non-replayable invitation token.
    pub token_digest: String,
    /// Local phase (`unbound` or `prepared`).
    pub phase: String,
    /// Whether the local pending operation carries the durable
    /// `settlement=expired-unsettled` marker.
    pub expired_unsettled: bool,
    /// Offered applicant-owned grant id for mutual invitations.
    pub offered_grant_id: Option<String>,
    /// Stored grants.
    pub grants: Vec<GrantRef>,
}

/// Dial hints persisted by enrollment for one peer.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PeerDialHints {
    /// Addresses recorded during enrollment (numeric IP:port strings).
    pub addresses: Vec<String>,
    /// Public key line recorded for the peer, if any.
    pub public_key_openssh: Option<String>,
    /// OpenSSH SHA-256 fingerprint pin recorded for the peer, if any.
    pub fingerprint_pin: Option<String>,
}
