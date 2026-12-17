//! Enrollment, directed relation persistence, and authorization recovery.
//!
//! All mutations use SQLite `BEGIN IMMEDIATE` transactions so concurrent bind
//! attempts and confirm/revoke races serialize in the database. Pending
//! operations never produce active relations; token expiry only terminates
//! uncommitted operations, while committed operations remain recoverable with
//! the original applicant key.

use std::fmt;
use std::path::Path;
use std::time::Duration;

use nexcab_transport::{
    InviteTokenClaims, invite_nonce_hash, parse_public_key, public_key_openssh, random_hex,
    verify_invite_token,
};
use rusqlite::{Connection, OptionalExtension, TransactionBehavior, params};

use crate::identity::Identity;
use crate::storage::{StorageError, open_database};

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

const INVITE_COLUMNS: &str = "nonce_hash, mode, expires_at, state, applicant, operation_id";
const OP_COLUMNS: &str = "id, applicant, applicant_key, state, mode, grants, result";

/// SQLite-backed enrollment authority store.
pub struct EnrollmentStore {
    connection: Connection,
}

impl EnrollmentStore {
    /// Opens and migrates the dedicated database at `path`.
    pub fn open(path: &Path) -> Result<Self, EnrollmentError> {
        let (connection, _) = open_database(path)?;
        connection.busy_timeout(Duration::from_secs(5))?;
        Ok(Self { connection })
    }

    /// Creates a store over an existing migrated connection (tests).
    pub fn from_connection(connection: Connection) -> Self {
        Self { connection }
    }

    /// Releases the underlying database file handle.
    ///
    /// The connection is replaced by an empty in-memory database so the file
    /// is no longer locked (important on Windows where deleting an open file is
    /// rejected). Calls after shutdown are not expected by daemon lifecycle.
    pub fn close(&mut self) -> Result<(), EnrollmentError> {
        let replacement = Connection::open_in_memory()?;
        let old = std::mem::replace(&mut self.connection, replacement);
        drop(old);
        Ok(())
    }

    /// Creates and persists a new invite for `nonce_hash`.
    pub fn insert_invite(
        &mut self,
        nonce_hash: &str,
        mode: InviteMode,
        expires_at: u64,
        now: u64,
    ) -> Result<(), EnrollmentError> {
        let tx = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        // Reconcile stale unbound invites first so a re-issued nonce is not
        // blocked by an expired record (nonce collision is still rejected for
        // pending/consumed records).
        tx.execute(
            "UPDATE invites SET state = 'expired' WHERE state = 'pending' AND expires_at <= ?1",
            params![now as i64],
        )?;
        let existing: Option<String> = tx
            .query_row(
                "SELECT state FROM invites WHERE nonce_hash = ?1",
                params![nonce_hash],
                |row| row.get(0),
            )
            .optional()?;
        if let Some(state) = existing {
            if state != "expired" {
                return Err(EnrollmentError::Conflict(
                    "invite nonce already exists".to_owned(),
                ));
            }
            tx.execute(
                "DELETE FROM invites WHERE nonce_hash = ?1 AND state = 'expired'",
                params![nonce_hash],
            )?;
        }
        tx.execute(
            "INSERT INTO invites (nonce_hash, mode, expires_at, state, applicant, operation_id) \
             VALUES (?1, ?2, ?3, 'pending', NULL, NULL)",
            params![nonce_hash, mode.as_str(), expires_at as i64],
        )?;
        tx.commit()?;
        Ok(())
    }

    /// Reads an invite state for tests/diagnostics.
    pub fn invite_state(&mut self, nonce_hash: &str) -> Result<Option<String>, EnrollmentError> {
        Ok(self
            .connection
            .query_row(
                "SELECT state FROM invites WHERE nonce_hash = ?1",
                params![nonce_hash],
                |row| row.get(0),
            )
            .optional()?)
    }

    /// Binds a verified invite token to the applicant key and operation id.
    ///
    /// Called by the SSH enrollment authentication callback after token and
    /// public-key possession proof are both verified.
    pub fn bind_invite(
        &mut self,
        claims: &InviteTokenClaims,
        applicant_key: &str,
        operation_id: &str,
        now: u64,
    ) -> Result<(), EnrollmentError> {
        let applicant = parse_public_key(applicant_key)
            .map_err(|e| EnrollmentError::InvalidToken(e.to_string()))?;
        let applicant_node = nexcab_transport::node_id_for_public_key(&applicant);
        if operation_id.is_empty() || operation_id.len() > 128 {
            return Err(EnrollmentError::InvalidGrants(
                "operation id must be 1..=128 bytes".to_owned(),
            ));
        }
        let nonce_hash = invite_nonce_hash(&claims.nonce);
        let tx = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)?;

        let invite = tx
            .query_row(
                &format!("SELECT {INVITE_COLUMNS} FROM invites WHERE nonce_hash = ?1"),
                params![nonce_hash],
                |row| {
                    Ok((
                        row.get::<_, String>(1)?,
                        row.get::<_, i64>(2)?,
                        row.get::<_, String>(3)?,
                        row.get::<_, Option<String>>(4)?,
                        row.get::<_, Option<String>>(5)?,
                    ))
                },
            )
            .optional()?;
        let Some((mode, expires_at, state, bound_applicant, bound_op)) = invite else {
            return Err(EnrollmentError::InvalidToken("unknown invite".to_owned()));
        };
        if expires_at <= now as i64 {
            tx.execute(
                "UPDATE invites SET state = 'expired' WHERE nonce_hash = ?1 AND state = 'pending'",
                params![nonce_hash],
            )?;
            tx.commit()?;
            return Err(EnrollmentError::Expired);
        }
        if mode != claims.mode {
            return Err(EnrollmentError::InvalidToken(
                "token mode does not match invite".to_owned(),
            ));
        }
        if state != "pending" {
            // Idempotent re-authentication for the same bound applicant and
            // operation is allowed (for example after a lost response).
            if state == "consumed"
                && bound_applicant.as_deref() == Some(applicant_node.as_str())
                && bound_op.as_deref() == Some(operation_id)
            {
                tx.commit()?;
                return Ok(());
            }
            return Err(EnrollmentError::Conflict(format!(
                "invite is already {state}"
            )));
        }
        // Operation id must not already exist for another applicant.
        let existing_op: Option<(String, String)> = tx
            .query_row(
                "SELECT applicant, applicant_key FROM enrollment_operations WHERE id = ?1",
                params![operation_id],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()?;
        if let Some((existing_applicant, existing_key)) = existing_op {
            if existing_applicant != applicant_node || existing_key != applicant_key {
                return Err(EnrollmentError::Conflict(
                    "operation id already belongs to another applicant".to_owned(),
                ));
            }
            tx.commit()?;
            return Ok(());
        }
        let changed = tx.execute(
            "UPDATE invites SET state = 'consumed', applicant = ?1, operation_id = ?2 \
             WHERE nonce_hash = ?3 AND state = 'pending'",
            params![applicant_node, operation_id, nonce_hash],
        )?;
        if changed != 1 {
            return Err(EnrollmentError::Conflict(
                "invite changed concurrently".to_owned(),
            ));
        }
        tx.execute(
            "INSERT INTO enrollment_operations \
             (id, applicant, applicant_key, state, mode, grants, result, created_at, updated_at) \
             VALUES (?1, ?2, ?3, 'pending', ?4, '', '', ?5, ?5)",
            params![
                operation_id,
                applicant_node,
                applicant_key,
                mode,
                now as i64
            ],
        )?;
        tx.commit()?;
        Ok(())
    }

    fn load_op(
        tx: &rusqlite::Transaction<'_>,
        operation_id: &str,
    ) -> Result<Option<StoredOp>, EnrollmentError> {
        tx.query_row(
            &format!("SELECT {OP_COLUMNS} FROM enrollment_operations WHERE id = ?1"),
            params![operation_id],
            |row| {
                Ok(StoredOp {
                    id: row.get(0)?,
                    applicant: row.get(1)?,
                    applicant_key: row.get(2)?,
                    state: parse_state(&row.get::<_, String>(3)?)?,
                    mode: row.get::<_, String>(4)?,
                    grants: decode_grants(&row.get::<_, String>(5)?)?,
                    result: row.get(6)?,
                })
            },
        )
        .optional()
        .map_err(EnrollmentError::from)
    }

    fn invite_for_op(
        tx: &rusqlite::Transaction<'_>,
        operation_id: &str,
    ) -> Result<Option<(String, i64, String, String)>, EnrollmentError> {
        Ok(tx
            .query_row(
                "SELECT nonce_hash, expires_at, state, mode FROM invites WHERE operation_id = ?1",
                params![operation_id],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
            )
            .optional()?)
    }

    fn reconcile_expiry(
        tx: &rusqlite::Transaction<'_>,
        op: &mut StoredOp,
        invite: Option<&(String, i64, String, String)>,
        now: u64,
    ) -> Result<(), EnrollmentError> {
        if op.state == GrantState::Pending {
            if let Some((nonce_hash, expires_at, _state, _)) = invite {
                if *expires_at > now as i64 {
                    return Ok(());
                }
                return Self::expire_pending(tx, op, nonce_hash, now);
            }
            return Ok(());
        }
        Ok(())
    }

    fn expire_pending(
        tx: &rusqlite::Transaction<'_>,
        op: &mut StoredOp,
        nonce_hash: &str,
        now: u64,
    ) -> Result<(), EnrollmentError> {
        {
            tx.execute(
                "UPDATE invites SET state = 'expired' WHERE nonce_hash = ?1 AND state = 'pending'",
                params![nonce_hash],
            )?;
            let grants: Vec<GrantResult> = op
                .grants
                .iter()
                .map(|grant| GrantResult {
                    grant: grant.grant.clone(),
                    state: GrantState::Expired,
                })
                .collect();
            tx.execute(
                "UPDATE enrollment_operations SET state = 'expired', grants = ?1, result = 'expired', updated_at = ?2 WHERE id = ?3",
                params![encode_grants(&grants), now as i64, op.id],
            )?;
            tx.execute(
                "UPDATE relations SET state = 'expired' WHERE operation_id = ?1 AND state IN ('pending', 'active')",
                params![op.id],
            )?;
            for grant in &op.grants {
                tx.execute(
                    "INSERT OR REPLACE INTO grant_tombstones (grant_id, caller, owner, operation_id, state) \
                     VALUES (?1, ?2, ?3, ?4, 'expired')",
                    params![grant.grant.grant_id, grant.grant.caller, grant.grant.owner, op.id],
                )?;
            }
            op.state = GrantState::Expired;
            op.grants = grants;
            op.result = "expired".to_owned();
            Ok(())
        }
    }

    /// Prepares grants for a bound pending operation.
    ///
    /// For each edge owned by the issuer node, a fresh 256-bit grant id is
    /// generated. A mutual invitation requires the applicant to offer exactly
    /// one valid applicant-owned edge in `offered`.
    #[allow(clippy::too_many_arguments)]
    pub fn prepare_operation(
        &mut self,
        applicant_node: &str,
        issuer_node: &str,
        operation_id: &str,
        expected_mode: InviteMode,
        offered: &[GrantRef],
        now: u64,
    ) -> Result<OperationView, EnrollmentError> {
        let tx = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let Some(mut op) = Self::load_op(&tx, operation_id)? else {
            return Err(EnrollmentError::NotFound);
        };
        if op.applicant != applicant_node {
            return Err(EnrollmentError::IdentityMismatch);
        }
        let mode = InviteMode::parse(&op.mode)
            .ok_or_else(|| EnrollmentError::Conflict("invalid stored mode".to_owned()))?;
        if mode != expected_mode {
            return Err(EnrollmentError::InvalidGrants(
                "request mode does not match invite mode".to_owned(),
            ));
        }
        let invite = Self::invite_for_op(&tx, operation_id)?;
        Self::reconcile_expiry(&tx, &mut op, invite.as_ref(), now)?;
        match op.state {
            GrantState::Committed | GrantState::Revoked | GrantState::Superseded => {
                // Idempotent prepare returns current view.
                tx.commit()?;
                return Ok(view_for(&op));
            }
            GrantState::Expired => {
                tx.commit()?;
                return Err(EnrollmentError::Expired);
            }
            GrantState::Pending => {}
        }
        if !op.grants.is_empty() {
            // Re-prepare after a lost response: return stored grants unchanged.
            tx.commit()?;
            return Ok(view_for(&op));
        }
        let applicant_node = op.applicant.clone();
        let mut grants = Vec::new();
        match mode {
            InviteMode::Outbound => {
                if !offered.is_empty() {
                    return Err(EnrollmentError::InvalidGrants(
                        "outbound invite must not offer grants".to_owned(),
                    ));
                }
            }
            InviteMode::Mutual => {
                if offered.len() != 1 {
                    return Err(EnrollmentError::InvalidGrants(
                        "mutual invite requires exactly one offered grant".to_owned(),
                    ));
                }
                let offered_grant = &offered[0];
                validate_grant_ref(offered_grant)?;
                if offered_grant.caller != issuer_node || offered_grant.owner != applicant_node {
                    return Err(EnrollmentError::InvalidGrants(
                        "offered grant must be caller=issuer, owner=applicant".to_owned(),
                    ));
                }
                let exists: i64 = tx.query_row(
                    "SELECT COUNT(*) FROM grant_tombstones WHERE grant_id = ?1",
                    params![offered_grant.grant_id],
                    |row| row.get(0),
                )?;
                if exists != 0 {
                    return Err(EnrollmentError::InvalidGrants(
                        "offered grant id is already tombstoned".to_owned(),
                    ));
                }
                grants.push(GrantResult {
                    grant: offered_grant.clone(),
                    state: GrantState::Pending,
                });
            }
        }
        // Issuer-owned edge: caller=applicant, owner=issuer.
        let mut issuer_grant = None;
        for _ in 0..4 {
            let candidate = GrantRef {
                caller: applicant_node.clone(),
                owner: issuer_node.to_owned(),
                grant_id: random_hex(32),
            };
            let exists: i64 = tx.query_row(
                "SELECT COUNT(*) FROM grant_tombstones WHERE grant_id = ?1",
                params![candidate.grant_id],
                |row| row.get(0),
            )?;
            if exists == 0 {
                issuer_grant = Some(candidate);
                break;
            }
        }
        let Some(issuer_grant) = issuer_grant else {
            return Err(EnrollmentError::Conflict(
                "could not allocate unique grant id".to_owned(),
            ));
        };
        grants.push(GrantResult {
            grant: issuer_grant,
            state: GrantState::Pending,
        });
        grants.sort_by(|a, b| a.grant.cmp(&b.grant));
        op.grants = grants;

        // Insert pending relations only where no active relation exists yet;
        // existing active edges remain active until confirm atomically replaces
        // them (so an abandoned enrollment cannot drop a live edge).
        for edge in &op.grants {
            let direction = edge_direction_local(issuer_node, &edge.grant)?;
            let existing: Option<String> = tx
                .query_row(
                    "SELECT operation_id FROM relations WHERE peer = ?1 AND direction = ?2",
                    params![applicant_node, direction.as_str()],
                    |row| row.get(0),
                )
                .optional()?;
            if existing.is_none() {
                tx.execute(
                    "INSERT INTO relations (peer, direction, state, epoch, grant_id, operation_id) \
                     VALUES (?1, ?2, 'pending', 1, ?3, ?4)",
                    params![
                        applicant_node,
                        direction.as_str(),
                        edge.grant.grant_id,
                        operation_id
                    ],
                )?;
            }
        }
        tx.execute(
            "UPDATE enrollment_operations SET grants = ?1, result = 'pending', updated_at = ?2 WHERE id = ?3",
            params![encode_grants(&op.grants), now as i64, operation_id],
        )?;
        tx.execute(
            "UPDATE invites SET state = 'consumed' WHERE operation_id = ?1",
            params![operation_id],
        )?;
        tx.commit()?;
        Ok(view_for(&op))
    }

    /// Confirms the exact prepared grant list and atomically commits active
    /// relations for the issuer side. Idempotent for committed operations.
    pub fn confirm_operation(
        &mut self,
        applicant_node: &str,
        issuer_node: &str,
        operation_id: &str,
        confirmed: &[GrantRef],
        applicant_addresses: &str,
        now: u64,
    ) -> Result<OperationView, EnrollmentError> {
        let tx = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let Some(mut op) = Self::load_op(&tx, operation_id)? else {
            return Err(EnrollmentError::NotFound);
        };
        if op.applicant != applicant_node {
            return Err(EnrollmentError::IdentityMismatch);
        }
        let invite = Self::invite_for_op(&tx, operation_id)?;
        let before_expiry = op.state == GrantState::Pending;
        Self::reconcile_expiry(&tx, &mut op, invite.as_ref(), now)?;
        if before_expiry && op.state == GrantState::Expired {
            tx.commit()?;
            return Err(EnrollmentError::Expired);
        }
        let mut normalized = confirmed.to_vec();
        for grant in &normalized {
            validate_grant_ref(grant)?;
        }
        normalized.sort();
        normalized.dedup();
        if normalized.len() != confirmed.len() {
            return Err(EnrollmentError::InvalidGrants(
                "duplicate grants in confirmation".to_owned(),
            ));
        }
        let stored: Vec<GrantRef> = op.grants.iter().map(|g| g.grant.clone()).collect();
        let mut stored_sorted = stored.clone();
        stored_sorted.sort();
        if op.state == GrantState::Pending && normalized != stored_sorted {
            return Err(EnrollmentError::InvalidGrants(
                "confirmed grants differ from prepared grants".to_owned(),
            ));
        }
        match op.state {
            GrantState::Committed => {
                if normalized != stored_sorted {
                    return Err(EnrollmentError::InvalidGrants(
                        "committed operation grants differ".to_owned(),
                    ));
                }
                tx.commit()?;
                return Ok(view_for(&op));
            }
            GrantState::Revoked | GrantState::Expired | GrantState::Superseded => {
                tx.commit()?;
                return Err(EnrollmentError::TerminalState(op.state));
            }
            GrantState::Pending => {}
        }
        let mode = InviteMode::parse(&op.mode)
            .ok_or_else(|| EnrollmentError::Conflict("invalid stored mode".to_owned()))?;
        match mode {
            InviteMode::Outbound => {
                if normalized.len() != 1 {
                    return Err(EnrollmentError::InvalidGrants(
                        "outbound operation must have one edge".to_owned(),
                    ));
                }
            }
            InviteMode::Mutual => {
                if normalized.len() != 2 {
                    return Err(EnrollmentError::InvalidGrants(
                        "mutual operation must have two edges".to_owned(),
                    ));
                }
            }
        }

        // Mark previously active operations for the same peer and directions as
        // superseded, and tombstone their grants.
        for edge in &op.grants {
            let direction = edge_direction_local(issuer_node, &edge.grant)?;
            let previous: Option<(String, String, String)> = tx
                .query_row(
                    "SELECT operation_id, grant_id, state FROM relations WHERE peer = ?1 AND direction = ?2",
                    params![applicant_node, direction.as_str()],
                    |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
                )
                .optional()?;
            if let Some((old_op, old_grant, old_state)) = previous {
                if old_op != operation_id && old_state != "revoked" && old_state != "superseded" {
                    tx.execute(
                    "INSERT OR REPLACE INTO grant_tombstones (grant_id, caller, owner, operation_id, state) \
                     VALUES (?1, ?2, ?3, ?4, 'superseded')",
                    params![old_grant, edge.grant.caller, edge.grant.owner, old_op],
                )?;
                    // Replace per-edge state in the old operation.
                    if let Some(mut old) = Self::load_op(&tx, &old_op)? {
                        for item in &mut old.grants {
                            if item.grant.grant_id == old_grant {
                                item.state = GrantState::Superseded;
                            }
                        }
                        let all_superseded = old
                            .grants
                            .iter()
                            .all(|item| item.state == GrantState::Superseded);
                        let new_state = if all_superseded {
                            GrantState::Superseded
                        } else {
                            old.state
                        };
                        tx.execute(
                        "UPDATE enrollment_operations SET state = ?1, grants = ?2, result = ?3, updated_at = ?4 WHERE id = ?5",
                        params![
                            new_state.as_str(),
                            encode_grants(&old.grants),
                            new_state.as_str(),
                            now as i64,
                            old_op
                        ],
                    )?;
                    }
                }
            }
        }

        // Upsert peer record.
        let peer_epoch_base: i64 = tx
            .query_row(
                "SELECT COALESCE(MAX(epoch), 0) FROM relations WHERE peer = ?1",
                params![applicant_node],
                |row| row.get(0),
            )
            .unwrap_or(0);
        let epoch = (peer_epoch_base as u64)
            .saturating_add(1)
            .min(i64::MAX as u64);
        tx.execute(
            "INSERT INTO peers (node_id, key, name, addresses) VALUES (?1, ?2, ?3, ?4) \
             ON CONFLICT(node_id) DO UPDATE SET key = excluded.key, addresses = excluded.addresses",
            params![
                applicant_node,
                op.applicant_key,
                applicant_node.chars().take(12).collect::<String>(),
                applicant_addresses
            ],
        )?;
        for edge in &mut op.grants {
            edge.state = GrantState::Committed;
        }
        for edge in &op.grants {
            let direction = edge_direction_local(issuer_node, &edge.grant)?;
            tx.execute(
                "INSERT INTO relations (peer, direction, state, epoch, grant_id, operation_id) \
                 VALUES (?1, ?2, 'active', ?3, ?4, ?5) \
                 ON CONFLICT(peer, direction) DO UPDATE SET \
                   state = 'active', epoch = excluded.epoch, grant_id = excluded.grant_id, operation_id = excluded.operation_id",
                params![
                    applicant_node,
                    direction.as_str(),
                    epoch as i64,
                    edge.grant.grant_id,
                    operation_id
                ],
            )?;
        }
        op.state = GrantState::Committed;
        op.result = "committed".to_owned();
        tx.execute(
            "UPDATE enrollment_operations SET state = 'committed', grants = ?1, result = 'committed', updated_at = ?2 WHERE id = ?3",
            params![encode_grants(&op.grants), now as i64, operation_id],
        )?;
        tx.execute(
            "UPDATE invites SET state = 'consumed' WHERE operation_id = ?1",
            params![operation_id],
        )?;
        tx.commit()?;
        Ok(view_for(&op))
    }

    /// Restricted recovery query for a bound operation. Expired uncommitted
    /// operations are terminated as expired; committed operations return their
    /// current per-edge states without re-granting anything.
    pub fn recover_operation(
        &mut self,
        applicant_node: &str,
        operation_id: &str,
        now: u64,
    ) -> Result<OperationView, EnrollmentError> {
        let tx = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let Some(mut op) = Self::load_op(&tx, operation_id)? else {
            return Err(EnrollmentError::NotFound);
        };
        if op.applicant != applicant_node {
            return Err(EnrollmentError::IdentityMismatch);
        }
        let invite = Self::invite_for_op(&tx, operation_id)?;
        Self::reconcile_expiry(&tx, &mut op, invite.as_ref(), now)?;
        tx.commit()?;
        Ok(view_for(&op))
    }

    /// Revokes one or both directions for `peer` and records tombstones.
    pub fn unlink(
        &mut self,
        peer: &str,
        direction: Option<Direction>,
        now: u64,
    ) -> Result<Vec<RelationRecord>, EnrollmentError> {
        let tx = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let mut removed = Vec::new();
        let rows: Vec<(String, String, String, i64, String, String)> = {
            let mut statement = tx.prepare(
                "SELECT peer, direction, state, epoch, grant_id, operation_id FROM relations \
                 WHERE peer = ?1 AND state IN ('active', 'pending', 'offline')",
            )?;
            let iter = statement.query_map(params![peer], |row| {
                Ok((
                    row.get(0)?,
                    row.get(1)?,
                    row.get(2)?,
                    row.get(3)?,
                    row.get(4)?,
                    row.get(5)?,
                ))
            })?;
            let mut collected = Vec::new();
            for row in iter {
                collected.push(row?);
            }
            collected
        };
        for (peer_id, dir_name, state, epoch, grant_id, operation_id) in rows {
            let Some(dir) = Direction::parse(&dir_name) else {
                continue;
            };
            if let Some(filter) = direction {
                if filter != dir {
                    continue;
                }
            }
            Self::revoke_relation_edge(&tx, &peer_id, &dir_name, &grant_id, &operation_id, now)?;
            removed.push(RelationRecord {
                peer: peer_id,
                direction: dir,
                state: state.to_owned(),
                epoch: epoch as u64,
                grant_id,
                operation_id,
            });
        }
        tx.commit()?;
        Ok(removed)
    }

    fn revoke_relation_edge(
        tx: &rusqlite::Transaction<'_>,
        peer: &str,
        direction: &str,
        grant_id: &str,
        operation_id: &str,
        now: u64,
    ) -> Result<(), EnrollmentError> {
        tx.execute(
            "UPDATE relations SET state = 'revoked', epoch = epoch + 1 \
             WHERE peer = ?1 AND direction = ?2 AND grant_id = ?3",
            params![peer, direction, grant_id],
        )?;
        if let Some(mut op) = Self::load_op(tx, operation_id)? {
            for edge in &mut op.grants {
                if edge.grant.grant_id == grant_id {
                    edge.state = GrantState::Revoked;
                    tx.execute(
                        "INSERT OR REPLACE INTO grant_tombstones (grant_id, caller, owner, operation_id, state) \
                         VALUES (?1, ?2, ?3, ?4, 'revoked')",
                        params![
                            edge.grant.grant_id,
                            edge.grant.caller,
                            edge.grant.owner,
                            operation_id
                        ],
                    )?;
                }
            }
            let all_revoked = op
                .grants
                .iter()
                .all(|item| item.state == GrantState::Revoked);
            op.state = if all_revoked {
                GrantState::Revoked
            } else {
                op.state
            };
            tx.execute(
                "UPDATE enrollment_operations SET state = ?1, grants = ?2, result = ?3, updated_at = ?4 WHERE id = ?5",
                params![
                    op.state.as_str(),
                    encode_grants(&op.grants),
                    op.state.as_str(),
                    now as i64,
                    operation_id
                ],
            )?;
        }
        Ok(())
    }

    /// Applies a peer-requested `relation.revoke` notification.
    ///
    /// Only listed edges that contain both the authenticated sender and the
    /// local node are considered; the local direction is derived from the
    /// `caller`/`owner` pair. Each edge revokes only when its durable current
    /// `grant_id` equals the listed id; stale, mismatched, unknown and
    /// duplicate entries are ignored in one transaction. Returns the edges that
    /// actually transitioned from a live state to revoked (with their
    /// pre-revocation epoch).
    pub fn revoke_grants_from_remote(
        &mut self,
        local_node: &str,
        sender: &str,
        grants: &[(String, String, String)],
        now: u64,
    ) -> Result<Vec<RelationRecord>, EnrollmentError> {
        let tx = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let mut removed = Vec::new();
        for (caller, owner, grant_id) in grants {
            let dir = if owner == local_node && caller == sender {
                Direction::Inbound
            } else if caller == local_node && owner == sender {
                Direction::Outbound
            } else {
                continue;
            };
            let dir_name = dir.as_str();
            let row: Option<(String, i64, String, String)> = tx
                .query_row(
                    "SELECT state, epoch, grant_id, operation_id FROM relations \
                     WHERE peer = ?1 AND direction = ?2",
                    params![sender, dir_name],
                    |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
                )
                .optional()?;
            let Some((state, epoch, current_grant, operation_id)) = row else {
                continue;
            };
            if current_grant != *grant_id {
                continue;
            }
            if !matches!(state.as_str(), "active" | "pending" | "offline") {
                // Duplicate or already terminal (revoked/expired/superseded):
                // never double-increment the epoch.
                continue;
            }
            Self::revoke_relation_edge(&tx, sender, dir_name, &current_grant, &operation_id, now)?;
            removed.push(RelationRecord {
                peer: sender.to_owned(),
                direction: dir,
                state,
                epoch: epoch as u64,
                grant_id: current_grant,
                operation_id,
            });
        }
        tx.commit()?;
        Ok(removed)
    }

    /// Returns relations for one peer.
    pub fn relations_for(&mut self, peer: &str) -> Result<Vec<RelationRecord>, EnrollmentError> {
        let mut statement = self.connection.prepare(
            "SELECT peer, direction, state, epoch, grant_id, operation_id FROM relations \
             WHERE peer = ?1 ORDER BY direction",
        )?;
        let rows = statement
            .query_map(params![peer], |row| {
                Ok(RelationRecord {
                    peer: row.get(0)?,
                    direction: Direction::parse(&row.get::<_, String>(1)?)
                        .unwrap_or(Direction::Outbound),
                    state: row.get(2)?,
                    epoch: row.get::<_, i64>(3)? as u64,
                    grant_id: row.get(4)?,
                    operation_id: row.get(5)?,
                })
            })?
            .collect::<Result<Vec<_>, _>>()?;
        Ok(rows)
    }

    /// Returns the operation view stored under `operation_id` (issuer or
    /// applicant side) for diagnostics and restart tests.
    pub fn operation_view(&mut self, operation_id: &str) -> Result<OperationView, EnrollmentError> {
        let tx = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Deferred)?;
        let op = Self::load_op(&tx, operation_id)?.ok_or(EnrollmentError::NotFound)?;
        tx.commit()?;
        Ok(view_for(&op))
    }

    /// Applicant-side: records a new pending local operation and its offered
    /// grants before contacting the issuer.
    #[allow(clippy::too_many_arguments)]
    pub fn applicant_begin(
        &mut self,
        operation_id: &str,
        local_node: &str,
        local_key: &str,
        issuer_node: &str,
        issuer_key: &str,
        issuer_address: &str,
        mode: InviteMode,
        offered: &[GrantRef],
        now: u64,
    ) -> Result<(), EnrollmentError> {
        for grant in offered {
            validate_grant_ref(grant)?;
        }
        let tx = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let existing: Option<String> = tx
            .query_row(
                "SELECT state FROM enrollment_operations WHERE id = ?1",
                params![operation_id],
                |row| row.get(0),
            )
            .optional()?;
        if let Some(state) = existing {
            if state == "pending" {
                tx.commit()?;
                return Ok(());
            }
            return Err(EnrollmentError::Conflict(
                "local operation already exists".to_owned(),
            ));
        }
        let grants: Vec<GrantResult> = offered
            .iter()
            .map(|g| GrantResult {
                grant: g.clone(),
                state: GrantState::Pending,
            })
            .collect();
        let result = format!(
            "issuer={issuer_node}\nissuer_key={issuer_key}\naddress={issuer_address}\nmode={}",
            mode.as_str()
        );
        tx.execute(
            "INSERT INTO enrollment_operations \
             (id, applicant, applicant_key, state, mode, grants, result, created_at, updated_at) \
             VALUES (?1, ?2, ?3, 'pending', ?4, ?5, ?6, ?7, ?7)",
            params![
                operation_id,
                local_node,
                local_key,
                mode.as_str(),
                encode_grants(&grants),
                result,
                now as i64
            ],
        )?;
        tx.commit()?;
        Ok(())
    }

    /// Applicant-side: records the full grant list returned by the issuer and
    /// creates pending local relations. No relation becomes active here.
    pub fn applicant_record_response(
        &mut self,
        operation_id: &str,
        local_node: &str,
        issuer_node: &str,
        response_grants: &[GrantRef],
        now: u64,
    ) -> Result<(), EnrollmentError> {
        let tx = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let Some(op) = Self::load_op(&tx, operation_id)? else {
            return Err(EnrollmentError::NotFound);
        };
        if op.applicant != local_node {
            return Err(EnrollmentError::IdentityMismatch);
        }
        let grants: Vec<GrantResult> = response_grants
            .iter()
            .map(|g| GrantResult {
                grant: g.clone(),
                state: GrantState::Pending,
            })
            .collect();
        for item in &grants {
            validate_grant_ref(&item.grant)?;
            let dir = edge_direction_local(local_node, &item.grant)?;
            let peer = issuer_node;
            tx.execute(
                "INSERT INTO relations (peer, direction, state, epoch, grant_id, operation_id) \
                 VALUES (?1, ?2, 'pending', 1, ?3, ?4) \
                 ON CONFLICT(peer, direction) DO UPDATE SET state = 'pending', grant_id = excluded.grant_id, operation_id = excluded.operation_id",
                params![peer, dir.as_str(), item.grant.grant_id, operation_id],
            )?;
        }
        tx.execute(
            "UPDATE enrollment_operations SET grants = ?1, result = 'pending', updated_at = ?2 WHERE id = ?3",
            params![encode_grants(&grants), now as i64, operation_id],
        )?;
        tx.commit()?;
        Ok(())
    }

    /// Applicant-side: applies a committed/terminal status returned by the
    /// issuer during link or restricted recovery. Only matching grants become
    /// active; revoked/expired/superseded edges are never enabled.
    pub fn applicant_apply_status(
        &mut self,
        operation_id: &str,
        local_node: &str,
        issuer_node: &str,
        status_grants: &[GrantResult],
        now: u64,
    ) -> Result<OperationView, EnrollmentError> {
        let tx = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let Some(mut op) = Self::load_op(&tx, operation_id)? else {
            return Err(EnrollmentError::NotFound);
        };
        if op.applicant != local_node {
            return Err(EnrollmentError::IdentityMismatch);
        }
        let mut status = status_grants.to_vec();
        status.sort_by(|a, b| a.grant.cmp(&b.grant));
        // Every returned grant must belong to the prepared list.
        let prepared: Vec<GrantRef> = op.grants.iter().map(|g| g.grant.clone()).collect();
        for item in &status {
            if !prepared.contains(&item.grant) {
                return Err(EnrollmentError::InvalidGrants(
                    "status contains grants outside prepared list".to_owned(),
                ));
            }
        }
        // Never revive revoked/expired/superseded grants or terminal
        // operations with a stale committed result. Check every grant before
        // mutating any relation or operation row so rejection is atomic.
        for item in &status {
            if item.state == GrantState::Committed {
                let tombstoned: i64 = tx.query_row(
                    "SELECT COUNT(*) FROM grant_tombstones WHERE grant_id = ?1",
                    params![item.grant.grant_id],
                    |row| row.get(0),
                )?;
                if tombstoned != 0 {
                    return Err(EnrollmentError::Conflict(
                        "stale status attempts to activate a tombstoned grant".to_owned(),
                    ));
                }
            }
        }
        if matches!(
            op.state,
            GrantState::Revoked | GrantState::Expired | GrantState::Superseded
        ) && status
            .iter()
            .any(|item| item.state == GrantState::Committed)
        {
            return Err(EnrollmentError::Conflict(
                "terminal operation cannot return to committed".to_owned(),
            ));
        }
        let all_committed = !status.is_empty()
            && status
                .iter()
                .all(|item| item.state == GrantState::Committed);
        let overall = if all_committed {
            GrantState::Committed
        } else if status.iter().all(|g| g.state == GrantState::Revoked) && !status.is_empty() {
            GrantState::Revoked
        } else if status.iter().any(|g| g.state == GrantState::Expired) {
            GrantState::Expired
        } else if status.iter().all(|g| g.state == GrantState::Superseded) && !status.is_empty() {
            GrantState::Superseded
        } else {
            op.state
        };
        for item in &status {
            validate_grant_ref(&item.grant)?;
            if item.grant.owner != local_node && item.grant.caller != local_node {
                return Err(EnrollmentError::InvalidGrants(
                    "grant does not reference local node".to_owned(),
                ));
            }
            let dir = edge_direction_local(local_node, &item.grant)?;
            if item.state == GrantState::Committed {
                let existing: Option<(String, String, String)> = tx
                    .query_row(
                        "SELECT state, grant_id, operation_id FROM relations WHERE peer = ?1 AND direction = ?2",
                        params![issuer_node, dir.as_str()],
                        |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
                    )
                    .optional()?;
                match existing {
                    Some((_state, existing_grant, _operation))
                        if existing_grant == item.grant.grant_id =>
                    {
                        tx.execute(
                            "UPDATE relations SET state = 'active' WHERE peer = ?1 AND direction = ?2 AND grant_id = ?3",
                            params![issuer_node, dir.as_str(), item.grant.grant_id],
                        )?;
                    }
                    Some((existing_state, existing_grant, existing_operation)) => {
                        Self::supersede_replaced_applicant_relation(
                            &tx,
                            &existing_state,
                            &existing_grant,
                            &existing_operation,
                            &item.grant.caller,
                            &item.grant.owner,
                            now,
                        )?;
                        let epoch_base: i64 = tx.query_row(
                            "SELECT COALESCE(MAX(epoch), 0) FROM relations WHERE peer = ?1",
                            params![issuer_node],
                            |row| row.get(0),
                        )?;
                        let epoch = epoch_base.saturating_add(1);
                        tx.execute(
                            "UPDATE relations SET state = 'active', epoch = ?1, grant_id = ?2, operation_id = ?3 WHERE peer = ?4 AND direction = ?5",
                            params![
                                epoch,
                                item.grant.grant_id,
                                operation_id,
                                issuer_node,
                                dir.as_str()
                            ],
                        )?;
                    }
                    None => {
                        tx.execute(
                            "UPDATE relations SET state = 'active' WHERE peer = ?1 AND direction = ?2 AND grant_id = ?3",
                            params![issuer_node, dir.as_str(), item.grant.grant_id],
                        )?;
                    }
                }
            } else {
                tx.execute(
                    "UPDATE relations SET state = ?1 WHERE peer = ?2 AND direction = ?3 AND grant_id = ?4",
                    params![
                        item.state.as_str(),
                        issuer_node,
                        dir.as_str(),
                        item.grant.grant_id
                    ],
                )?;
                tx.execute(
                    "INSERT OR REPLACE INTO grant_tombstones (grant_id, caller, owner, operation_id, state) \
                     VALUES (?1, ?2, ?3, ?4, ?5)",
                    params![
                        item.grant.grant_id,
                        item.grant.caller,
                        item.grant.owner,
                        operation_id,
                        item.state.as_str()
                    ],
                )?;
            }
        }
        op.state = overall;
        op.grants = status;
        tx.execute(
            "UPDATE enrollment_operations SET state = ?1, grants = ?2, updated_at = ?3 WHERE id = ?4",
            params![
                overall.as_str(),
                encode_grants(&op.grants),
                now as i64,
                operation_id
            ],
        )?;
        tx.commit()?;
        Ok(view_for(&op))
    }

    /// Applicant-side: terminal rejection of a pending local operation.
    pub fn applicant_reject_pending(
        &mut self,
        operation_id: &str,
        local_node: &str,
        state: GrantState,
        now: u64,
    ) -> Result<(), EnrollmentError> {
        let tx = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let Some(mut op) = Self::load_op(&tx, operation_id)? else {
            return Err(EnrollmentError::NotFound);
        };
        if op.applicant != local_node {
            return Err(EnrollmentError::IdentityMismatch);
        }
        if op.state != GrantState::Pending {
            return Ok(());
        }
        for edge in &mut op.grants {
            edge.state = state;
            tx.execute(
                "INSERT OR REPLACE INTO grant_tombstones (grant_id, caller, owner, operation_id, state) \
                 VALUES (?1, ?2, ?3, ?4, ?5)",
                params![
                    edge.grant.grant_id,
                    edge.grant.caller,
                    edge.grant.owner,
                    operation_id,
                    state.as_str()
                ],
            )?;
        }
        op.state = state;
        tx.execute(
            "UPDATE relations SET state = ?1 WHERE operation_id = ?2 AND state IN ('pending', 'active')",
            params![state.as_str(), operation_id],
        )?;
        tx.execute(
            "UPDATE enrollment_operations SET state = ?1, grants = ?2, updated_at = ?3 WHERE id = ?4",
            params![
                state.as_str(),
                encode_grants(&op.grants),
                now as i64,
                operation_id
            ],
        )?;
        tx.commit()?;
        Ok(())
    }

    /// Verifies an encoded token against a live store (helper for tests).
    pub fn bind_token_for_test(
        &mut self,
        issuer: &Identity,
        token: &str,
        applicant_key: &str,
        operation_id: &str,
        now: u64,
    ) -> Result<(), EnrollmentError> {
        let claims = verify_invite_token(issuer.keypair(), token, now)
            .map_err(|e| EnrollmentError::InvalidToken(e.to_string()))?;
        self.bind_invite(&claims, applicant_key, operation_id, now)
    }

    /// Enrollment-derived dial hints for `peer`.
    ///
    /// Reads the issuer-side `peers` row (key and any stored addresses) and
    /// the applicant-side committed operation metadata (issuer key, issuer
    /// address and fingerprint pin). Hints never grant trust: callers must
    /// still verify an active relation before dialing.
    pub fn peer_dial_hints(
        &mut self,
        local_node: &str,
        peer: &str,
    ) -> Result<PeerDialHints, EnrollmentError> {
        let mut hints = PeerDialHints::default();
        let peer_row: Option<(String, String)> = self
            .connection
            .query_row(
                "SELECT key, addresses FROM peers WHERE node_id = ?1",
                params![peer],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()?;
        if let Some((key, addresses)) = peer_row {
            if !key.trim().is_empty() {
                hints.public_key_openssh = Some(key);
            }
            push_address_hints(&mut hints.addresses, &addresses);
        }
        let results: Vec<String> = {
            let mut statement = self.connection.prepare(
                "SELECT result FROM enrollment_operations WHERE applicant = ?1 AND state = 'committed' ORDER BY updated_at DESC",
            )?;
            let rows = statement.query_map(params![local_node], |row| row.get::<_, String>(0))?;
            rows.collect::<Result<Vec<_>, _>>()?
        };
        for result in results {
            let metadata = parse_metadata(&result);
            if metadata.get("issuer").map(String::as_str) != Some(peer) {
                continue;
            }
            if let Some(address) = metadata.get("address") {
                push_address_hints(&mut hints.addresses, address);
            }
            if hints.public_key_openssh.is_none() {
                if let Some(key) = metadata.get("issuer_key") {
                    if !key.trim().is_empty() {
                        hints.public_key_openssh = Some(key.clone());
                    }
                }
            }
            if hints.fingerprint_pin.is_none() {
                if let Some(pin) = metadata.get("pin") {
                    if !pin.is_empty() {
                        hints.fingerprint_pin = Some(pin.clone());
                    }
                }
            }
        }
        Ok(hints)
    }

    /// Returns peers that currently have at least one active relation.
    pub fn active_relation_peers(&mut self) -> Result<Vec<String>, EnrollmentError> {
        let mut statement = self
            .connection
            .prepare("SELECT DISTINCT peer FROM relations WHERE state = 'active' ORDER BY peer")?;
        let rows = statement.query_map([], |row| row.get::<_, String>(0))?;
        let mut peers = Vec::new();
        for row in rows {
            peers.push(row?);
        }
        Ok(peers)
    }

    /// Returns the stored peer public key for `node_id`, if any.
    pub fn peer_key(&mut self, node_id: &str) -> Result<Option<String>, EnrollmentError> {
        Ok(self
            .connection
            .query_row(
                "SELECT key FROM peers WHERE node_id = ?1",
                params![node_id],
                |row| row.get(0),
            )
            .optional()?)
    }

    /// Returns the bound applicant node id for a bound applicant key.
    pub fn bound_applicant(
        &mut self,
        applicant_key_openssh: &str,
    ) -> Result<Option<String>, EnrollmentError> {
        Ok(self
            .connection
            .query_row(
                "SELECT applicant FROM enrollment_operations WHERE applicant_key = ?1 ORDER BY updated_at DESC LIMIT 1",
                params![applicant_key_openssh],
                |row| row.get(0),
            )
            .optional()?)
    }

    /// Applicant-side: persists a prepared pending local operation and its
    /// full grant list before confirmation is sent to the issuer.
    #[allow(clippy::too_many_arguments)]
    pub fn applicant_prepare_pending(
        &mut self,
        operation_id: &str,
        local_node: &str,
        local_key: &str,
        issuer_node: &str,
        issuer_key: &str,
        issuer_address: &str,
        mode: InviteMode,
        grants: &[GrantRef],
        now: u64,
    ) -> Result<(), EnrollmentError> {
        for grant in grants {
            validate_grant_ref(grant)?;
        }
        let tx = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let result_metadata = format!(
            "issuer={issuer_node}\nissuer_key={issuer_key}\naddress={issuer_address}\nmode={}",
            mode.as_str()
        );
        let grant_results: Vec<GrantResult> = grants
            .iter()
            .map(|g| GrantResult {
                grant: g.clone(),
                state: GrantState::Pending,
            })
            .collect();
        let existing: Option<(String, String)> = tx
            .query_row(
                "SELECT state, result FROM enrollment_operations WHERE id = ?1",
                params![operation_id],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()?;
        if let Some((state, _result)) = existing {
            if state == "pending" {
                tx.execute(
                    "UPDATE enrollment_operations SET grants = ?1, result = ?2, updated_at = ?3 WHERE id = ?4",
                    params![
                        encode_grants(&grant_results),
                        result_metadata,
                        now as i64,
                        operation_id
                    ],
                )?;
            } else {
                return Err(EnrollmentError::Conflict(
                    "local operation already terminal".to_owned(),
                ));
            }
        } else {
            tx.execute(
                "INSERT INTO enrollment_operations \
                 (id, applicant, applicant_key, state, mode, grants, result, created_at, updated_at) \
                 VALUES (?1, ?2, ?3, 'pending', ?4, ?5, ?6, ?7, ?7)",
                params![
                    operation_id,
                    local_node,
                    local_key,
                    mode.as_str(),
                    encode_grants(&grant_results),
                    result_metadata,
                    now as i64
                ],
            )?;
        }
        for item in &grant_results {
            let dir = edge_direction_local(local_node, &item.grant)?;
            tx.execute(
                "INSERT INTO relations (peer, direction, state, epoch, grant_id, operation_id) \
                 VALUES (?1, ?2, 'pending', 1, ?3, ?4) \
                 ON CONFLICT(peer, direction) DO UPDATE SET state = 'pending', grant_id = excluded.grant_id, operation_id = excluded.operation_id",
                params![issuer_node, dir.as_str(), item.grant.grant_id, operation_id],
            )?;
        }
        tx.commit()?;
        Ok(())
    }

    /// Returns local pending applicant operations for recovery matching.
    pub fn pending_applicant_operations(
        &mut self,
    ) -> Result<Vec<PendingApplicantOperation>, EnrollmentError> {
        let mut statement = self.connection.prepare(
            "SELECT id, applicant, applicant_key, mode, grants, result FROM enrollment_operations WHERE state = 'pending' AND result LIKE 'issuer=%' ORDER BY updated_at ASC",
        )?;
        let rows = statement
            .query_map([], |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, String>(2)?,
                    row.get::<_, String>(3)?,
                    row.get::<_, String>(4)?,
                    row.get::<_, String>(5)?,
                ))
            })?
            .collect::<Result<Vec<_>, _>>()?;
        let mut out = Vec::new();
        for (id, applicant, applicant_key, mode, grants_text, result) in rows {
            let metadata = parse_metadata(&result);
            let Some(address) = metadata.get("address").cloned() else {
                continue;
            };
            let issuer_key = metadata.get("issuer_key").cloned().unwrap_or_default();
            let Some(issuer_node) = metadata.get("issuer").cloned() else {
                continue;
            };
            let Some(mode) = InviteMode::parse(&mode) else {
                continue;
            };
            let grants = decode_grants(&grants_text)?
                .into_iter()
                .map(|item| item.grant)
                .collect();
            out.push(PendingApplicantOperation {
                operation_id: id,
                applicant_node: applicant,
                applicant_key,
                issuer_node,
                issuer_key,
                address,
                pin: metadata.get("pin").cloned().unwrap_or_default(),
                token_digest: metadata.get("token_digest").cloned().unwrap_or_default(),
                phase: metadata
                    .get("phase")
                    .cloned()
                    .unwrap_or_else(|| "prepared".to_owned()),
                offered_grant_id: metadata
                    .get("offered_grant_id")
                    .filter(|value| !value.is_empty())
                    .cloned(),
                mode,
                grants,
            });
        }
        Ok(out)
    }

    /// Records replacement history when a newer committed edge replaces an
    /// existing active/pending relation for the same peer+direction on the
    /// applicant side. Runs inside the caller's SQLite transaction so relation
    /// replacement, old-operation supersession and tombstone writes are atomic.
    fn supersede_replaced_applicant_relation(
        tx: &rusqlite::Transaction<'_>,
        existing_state: &str,
        existing_grant: &str,
        existing_operation: &str,
        caller: &str,
        owner: &str,
        now: u64,
    ) -> Result<(), EnrollmentError> {
        if matches!(existing_state, "revoked" | "expired" | "superseded") {
            return Ok(());
        }
        let existing_tombstone: Option<String> = tx
            .query_row(
                "SELECT state FROM grant_tombstones WHERE grant_id = ?1",
                params![existing_grant],
                |row| row.get(0),
            )
            .optional()?;
        if matches!(existing_tombstone.as_deref(), Some("revoked" | "expired")) {
            return Ok(());
        }
        tx.execute(
            "INSERT INTO grant_tombstones (grant_id, caller, owner, operation_id, state) \
             VALUES (?1, ?2, ?3, ?4, 'superseded') \
             ON CONFLICT(grant_id) DO UPDATE SET state = 'superseded' \
             WHERE grant_tombstones.state = 'superseded'",
            params![existing_grant, caller, owner, existing_operation],
        )?;
        if let Some(mut old) = Self::load_op(tx, existing_operation)? {
            let mut changed = false;
            for item in &mut old.grants {
                if item.grant.grant_id == existing_grant
                    && !matches!(
                        item.state,
                        GrantState::Revoked | GrantState::Expired | GrantState::Superseded
                    )
                {
                    item.state = GrantState::Superseded;
                    changed = true;
                }
            }
            if changed {
                let all_superseded = old
                    .grants
                    .iter()
                    .all(|item| item.state == GrantState::Superseded);
                let new_state = if all_superseded {
                    GrantState::Superseded
                } else {
                    old.state
                };
                tx.execute(
                    "UPDATE enrollment_operations SET state = ?1, grants = ?2, updated_at = ?3 WHERE id = ?4",
                    params![
                        new_state.as_str(),
                        encode_grants(&old.grants),
                        now as i64,
                        old.id
                    ],
                )?;
            }
        }
        Ok(())
    }

    /// Applicant-side: persists a durable unbound operation before the first
    /// invitation request is sent. The operation id, invitation digest, mode,
    /// offered grant id, address and pin survive crashes so the same
    /// operation can be resumed after a lost prepare response.
    #[allow(clippy::too_many_arguments)]
    pub fn applicant_create_unbound(
        &mut self,
        operation_id: &str,
        local_node: &str,
        local_key: &str,
        issuer_node: &str,
        issuer_address: &str,
        pin: &str,
        token_digest: &str,
        mode: InviteMode,
        offered: Option<&GrantRef>,
        now: u64,
    ) -> Result<(), EnrollmentError> {
        if let Some(grant) = offered {
            validate_grant_ref(grant)?;
            if grant.caller != issuer_node || grant.owner != local_node {
                return Err(EnrollmentError::InvalidGrants(
                    "offered grant must be caller=issuer, owner=applicant".to_owned(),
                ));
            }
        }
        let offered_id = offered.map(|g| g.grant_id.as_str()).unwrap_or("");
        let metadata = format!(
            "issuer={issuer_node}\nissuer_key=\naddress={issuer_address}\npin={pin}\nmode={}\ntoken_digest={token_digest}\nphase=unbound\noffered_grant_id={offered_id}",
            mode.as_str()
        );
        let grant_results: Vec<GrantResult> = offered
            .map(|grant| GrantResult {
                grant: grant.clone(),
                state: GrantState::Pending,
            })
            .into_iter()
            .collect();
        let tx = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let existing: Option<String> = tx
            .query_row(
                "SELECT state FROM enrollment_operations WHERE id = ?1",
                params![operation_id],
                |row| row.get(0),
            )
            .optional()?;
        if existing.is_some() {
            return Err(EnrollmentError::Conflict(
                "operation id already exists".to_owned(),
            ));
        }
        tx.execute(
            "INSERT INTO enrollment_operations \
             (id, applicant, applicant_key, state, mode, grants, result, created_at, updated_at) \
             VALUES (?1, ?2, ?3, 'pending', ?4, ?5, ?6, ?7, ?7)",
            params![
                operation_id,
                local_node,
                local_key,
                mode.as_str(),
                encode_grants(&grant_results),
                metadata,
                now as i64
            ],
        )?;
        tx.commit()?;
        Ok(())
    }

    /// Applicant-side: records prepared full grants and associates the invite
    /// digest/pin with a previously persisted unbound operation (or inserts a
    /// new prepared operation for legacy callers).
    #[allow(clippy::too_many_arguments)]
    pub fn applicant_prepare_pending_associated(
        &mut self,
        operation_id: &str,
        local_node: &str,
        local_key: &str,
        issuer_node: &str,
        issuer_key: &str,
        issuer_address: &str,
        pin: &str,
        token_digest: &str,
        mode: InviteMode,
        grants: &[GrantRef],
        now: u64,
    ) -> Result<(), EnrollmentError> {
        for grant in grants {
            validate_grant_ref(grant)?;
        }
        let metadata = format!(
            "issuer={issuer_node}\nissuer_key={issuer_key}\naddress={issuer_address}\npin={pin}\nmode={}\ntoken_digest={token_digest}\nphase=prepared",
            mode.as_str()
        );
        let grant_results: Vec<GrantResult> = grants
            .iter()
            .map(|grant| GrantResult {
                grant: grant.clone(),
                state: GrantState::Pending,
            })
            .collect();
        let tx = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let existing: Option<String> = tx
            .query_row(
                "SELECT state FROM enrollment_operations WHERE id = ?1",
                params![operation_id],
                |row| row.get(0),
            )
            .optional()?;
        if let Some(state) = existing {
            if state != "pending" {
                return Err(EnrollmentError::Conflict(
                    "local operation already terminal".to_owned(),
                ));
            }
            tx.execute(
                "UPDATE enrollment_operations SET grants = ?1, result = ?2, updated_at = ?3 WHERE id = ?4",
                params![
                    encode_grants(&grant_results),
                    metadata,
                    now as i64,
                    operation_id
                ],
            )?;
        } else {
            tx.execute(
                "INSERT INTO enrollment_operations \
                 (id, applicant, applicant_key, state, mode, grants, result, created_at, updated_at) \
                 VALUES (?1, ?2, ?3, 'pending', ?4, ?5, ?6, ?7, ?7)",
                params![
                    operation_id,
                    local_node,
                    local_key,
                    mode.as_str(),
                    encode_grants(&grant_results),
                    metadata,
                    now as i64
                ],
            )?;
        }
        for item in &grant_results {
            let dir = edge_direction_local(local_node, &item.grant)?;
            tx.execute(
                "INSERT INTO relations (peer, direction, state, epoch, grant_id, operation_id) \
                 VALUES (?1, ?2, 'pending', 1, ?3, ?4) \
                 ON CONFLICT(peer, direction) DO UPDATE SET \
                   state = 'pending', grant_id = excluded.grant_id, operation_id = excluded.operation_id \
                 WHERE relations.operation_id = excluded.operation_id OR relations.state != 'active'",
                params![issuer_node, dir.as_str(), item.grant.grant_id, operation_id],
            )?;
        }
        tx.commit()?;
        Ok(())
    }

    /// Discards a never-sent unbound operation (for example after a pin
    /// mismatch aborted before the token was sent). Only pending unbound rows
    /// with no relations are removed; prepared/terminal operations are kept.
    pub fn applicant_delete_unbound(
        &mut self,
        operation_id: &str,
        local_node: &str,
    ) -> Result<bool, EnrollmentError> {
        let tx = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let existing: Option<(String, String, String)> = tx
            .query_row(
                "SELECT applicant, state, result FROM enrollment_operations WHERE id = ?1",
                params![operation_id],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
            )
            .optional()?;
        let Some((applicant, state, result)) = existing else {
            tx.commit()?;
            return Ok(false);
        };
        let metadata = parse_metadata(&result);
        let phase = metadata.get("phase").cloned().unwrap_or_default();
        if applicant != local_node || state != "pending" || phase != "unbound" {
            tx.commit()?;
            return Ok(false);
        }
        let relations: i64 = tx.query_row(
            "SELECT COUNT(*) FROM relations WHERE operation_id = ?1",
            params![operation_id],
            |row| row.get(0),
        )?;
        if relations != 0 {
            tx.commit()?;
            return Ok(false);
        }
        tx.execute(
            "DELETE FROM enrollment_operations WHERE id = ?1 AND applicant = ?2",
            params![operation_id, local_node],
        )?;
        tx.commit()?;
        Ok(true)
    }

    /// Finds a local applicant operation associated with the non-replayable
    /// invitation digest, including terminal operations (for replay conflict
    /// detection).
    pub fn applicant_operation_by_token_digest(
        &mut self,
        local_node: &str,
        token_digest: &str,
    ) -> Result<Option<ApplicantOperationRecord>, EnrollmentError> {
        let mut statement = self.connection.prepare(
            "SELECT id, applicant, applicant_key, state, mode, grants, result \
             FROM enrollment_operations WHERE applicant = ?1 AND result LIKE '%token_digest=%' \
             ORDER BY updated_at DESC",
        )?;
        let rows = statement
            .query_map(params![local_node], |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, String>(2)?,
                    row.get::<_, String>(3)?,
                    row.get::<_, String>(4)?,
                    row.get::<_, String>(5)?,
                    row.get::<_, String>(6)?,
                ))
            })?
            .collect::<Result<Vec<_>, _>>()?;
        for (id, applicant, applicant_key, state, mode, grants_text, result) in rows {
            let metadata = parse_metadata(&result);
            if metadata.get("token_digest").map(String::as_str) != Some(token_digest) {
                continue;
            }
            let Some(state) = GrantState::parse(&state) else {
                continue;
            };
            let Some(mode) = InviteMode::parse(&mode) else {
                continue;
            };
            let Some(address) = metadata.get("address").cloned() else {
                continue;
            };
            let Some(issuer_node) = metadata.get("issuer").cloned() else {
                continue;
            };
            let grants = decode_grants(&grants_text)?
                .into_iter()
                .map(|item| item.grant)
                .collect();
            return Ok(Some(ApplicantOperationRecord {
                operation_id: id,
                state,
                mode,
                applicant_node: applicant,
                applicant_key,
                issuer_node,
                issuer_key: metadata.get("issuer_key").cloned().unwrap_or_default(),
                address,
                pin: metadata.get("pin").cloned().unwrap_or_default(),
                token_digest: token_digest.to_owned(),
                phase: metadata
                    .get("phase")
                    .cloned()
                    .unwrap_or_else(|| "prepared".to_owned()),
                offered_grant_id: metadata
                    .get("offered_grant_id")
                    .filter(|value| !value.is_empty())
                    .cloned(),
                grants,
            }));
        }
        Ok(None)
    }

    /// Applicant-side: applies an authoritative recovery/committed status for
    /// an operation (including an unbound operation persisted before the
    /// prepare response was received). Rejects stale committed status for
    /// tombstoned grants and terminal-operation revival atomically; preserves
    /// operation metadata for future invitation-digest lookup.
    pub fn applicant_apply_recovered_status(
        &mut self,
        operation_id: &str,
        local_node: &str,
        issuer_node: &str,
        status_grants: &[GrantResult],
        now: u64,
    ) -> Result<OperationView, EnrollmentError> {
        let tx = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let Some(mut op) = Self::load_op(&tx, operation_id)? else {
            return Err(EnrollmentError::NotFound);
        };
        if op.applicant != local_node {
            return Err(EnrollmentError::IdentityMismatch);
        }
        let Some(mode) = InviteMode::parse(&op.mode) else {
            return Err(EnrollmentError::Conflict("invalid stored mode".to_owned()));
        };
        let mut status = status_grants.to_vec();
        status.sort_by(|a, b| a.grant.cmp(&b.grant));
        if status.is_empty() {
            return Err(EnrollmentError::InvalidGrants(
                "status grant list must not be empty".to_owned(),
            ));
        }
        let expected = match mode {
            InviteMode::Outbound => 1,
            InviteMode::Mutual => 2,
        };
        if status.len() != expected {
            return Err(EnrollmentError::InvalidGrants(format!(
                "recovered grant count must be {expected} for {} mode",
                mode.as_str()
            )));
        }
        for (index, item) in status.iter().enumerate() {
            validate_grant_ref(&item.grant)?;
            let local_pair = (item.grant.caller == local_node && item.grant.owner == issuer_node)
                || (item.grant.caller == issuer_node && item.grant.owner == local_node);
            if !local_pair {
                return Err(EnrollmentError::InvalidGrants(
                    "recovered grant does not match local/issuer pair".to_owned(),
                ));
            }
            for other in &status[index + 1..] {
                if other.grant == item.grant || other.grant.grant_id == item.grant.grant_id {
                    return Err(EnrollmentError::InvalidGrants(
                        "duplicate recovered grant".to_owned(),
                    ));
                }
            }
        }
        for item in &status {
            if item.state == GrantState::Committed {
                let tombstoned: i64 = tx.query_row(
                    "SELECT COUNT(*) FROM grant_tombstones WHERE grant_id = ?1",
                    params![item.grant.grant_id],
                    |row| row.get(0),
                )?;
                if tombstoned != 0 {
                    return Err(EnrollmentError::Conflict(
                        "stale status attempts to activate a tombstoned grant".to_owned(),
                    ));
                }
            }
        }
        if matches!(
            op.state,
            GrantState::Revoked | GrantState::Expired | GrantState::Superseded
        ) && status
            .iter()
            .any(|item| item.state == GrantState::Committed)
        {
            return Err(EnrollmentError::Conflict(
                "terminal operation cannot return to committed".to_owned(),
            ));
        }
        let overall = if status.iter().all(|item| item.state == GrantState::Revoked) {
            GrantState::Revoked
        } else if status.iter().any(|item| item.state == GrantState::Expired) {
            GrantState::Expired
        } else if status
            .iter()
            .all(|item| item.state == GrantState::Superseded)
        {
            GrantState::Superseded
        } else if status
            .iter()
            .any(|item| item.state == GrantState::Committed)
        {
            GrantState::Committed
        } else if status.iter().all(|item| item.state == GrantState::Pending) {
            GrantState::Pending
        } else {
            op.state
        };
        for item in &status {
            let dir = edge_direction_local(local_node, &item.grant)?;
            match item.state {
                GrantState::Committed => {
                    let existing: Option<(String, String, String)> = tx
                        .query_row(
                            "SELECT state, grant_id, operation_id FROM relations WHERE peer = ?1 AND direction = ?2",
                            params![issuer_node, dir.as_str()],
                            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
                        )
                        .optional()?;
                    match existing {
                        Some((_state, existing_grant, _operation))
                            if existing_grant == item.grant.grant_id =>
                        {
                            tx.execute(
                                "UPDATE relations SET state = 'active' WHERE peer = ?1 AND direction = ?2 AND grant_id = ?3",
                                params![issuer_node, dir.as_str(), item.grant.grant_id],
                            )?;
                        }
                        Some((existing_state, existing_grant, existing_operation)) => {
                            Self::supersede_replaced_applicant_relation(
                                &tx,
                                &existing_state,
                                &existing_grant,
                                &existing_operation,
                                &item.grant.caller,
                                &item.grant.owner,
                                now,
                            )?;
                            let epoch_base: i64 = tx.query_row(
                                "SELECT COALESCE(MAX(epoch), 0) FROM relations WHERE peer = ?1",
                                params![issuer_node],
                                |row| row.get(0),
                            )?;
                            let epoch = epoch_base.saturating_add(1);
                            tx.execute(
                                "UPDATE relations SET state = 'active', epoch = ?1, grant_id = ?2, operation_id = ?3 WHERE peer = ?4 AND direction = ?5",
                                params![
                                    epoch,
                                    item.grant.grant_id,
                                    operation_id,
                                    issuer_node,
                                    dir.as_str()
                                ],
                            )?;
                        }
                        None => {
                            let epoch_base: i64 = tx.query_row(
                                "SELECT COALESCE(MAX(epoch), 0) FROM relations WHERE peer = ?1",
                                params![issuer_node],
                                |row| row.get(0),
                            )?;
                            let epoch = epoch_base.saturating_add(1);
                            tx.execute(
                                "INSERT INTO relations (peer, direction, state, epoch, grant_id, operation_id) \
                                 VALUES (?1, ?2, 'active', ?3, ?4, ?5)",
                                params![
                                    issuer_node,
                                    dir.as_str(),
                                    epoch,
                                    item.grant.grant_id,
                                    operation_id
                                ],
                            )?;
                        }
                    }
                }
                other => {
                    let relation_state = match other {
                        GrantState::Pending => "pending",
                        GrantState::Revoked => "revoked",
                        GrantState::Expired => "expired",
                        GrantState::Superseded => "superseded",
                        GrantState::Committed => "active",
                    };
                    tx.execute(
                        "UPDATE relations SET state = ?1 WHERE peer = ?2 AND direction = ?3 AND grant_id = ?4",
                        params![
                            relation_state,
                            issuer_node,
                            dir.as_str(),
                            item.grant.grant_id
                        ],
                    )?;
                    tx.execute(
                        "INSERT OR REPLACE INTO grant_tombstones (grant_id, caller, owner, operation_id, state) \
                         VALUES (?1, ?2, ?3, ?4, ?5)",
                        params![
                            item.grant.grant_id,
                            item.grant.caller,
                            item.grant.owner,
                            operation_id,
                            item.state.as_str()
                        ],
                    )?;
                }
            }
        }
        op.state = overall;
        op.grants = status;
        // Preserve op.result metadata (address/pin/token digest/phase).
        tx.execute(
            "UPDATE enrollment_operations SET state = ?1, grants = ?2, updated_at = ?3 WHERE id = ?4",
            params![
                overall.as_str(),
                encode_grants(&op.grants),
                now as i64,
                operation_id
            ],
        )?;
        tx.commit()?;
        Ok(view_for(&op))
    }

    /// Validates a public key line and returns its node id.
    pub fn node_id_for_key(openssh: &str) -> Result<String, EnrollmentError> {
        let key =
            parse_public_key(openssh).map_err(|e| EnrollmentError::InvalidToken(e.to_string()))?;
        let _ = public_key_openssh(&key);
        Ok(nexcab_transport::node_id_for_public_key(&key))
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

fn push_address_hints(target: &mut Vec<String>, text: &str) {
    for part in text.split(|c: char| c == ',' || c.is_whitespace()) {
        let part = part.trim();
        if !part.is_empty() && !target.iter().any(|existing| existing == part) {
            target.push(part.to_owned());
        }
    }
}

fn parse_metadata(text: &str) -> std::collections::HashMap<String, String> {
    let mut map = std::collections::HashMap::new();
    for line in text.lines() {
        if let Some((key, value)) = line.split_once('=') {
            map.insert(key.to_owned(), value.to_owned());
        }
    }
    map
}

struct StoredOp {
    id: String,
    applicant: String,
    applicant_key: String,
    state: GrantState,
    mode: String,
    grants: Vec<GrantResult>,
    result: String,
}

fn parse_state(value: &str) -> rusqlite::Result<GrantState> {
    GrantState::parse(value).ok_or_else(|| {
        rusqlite::Error::InvalidColumnType(0, value.to_owned(), rusqlite::types::Type::Text)
    })
}

fn view_for(op: &StoredOp) -> OperationView {
    OperationView {
        operation_id: op.id.clone(),
        mode: InviteMode::parse(&op.mode).unwrap_or(InviteMode::Outbound),
        state: op.state,
        grants: op.grants.clone(),
    }
}

fn validate_grant_ref(grant: &GrantRef) -> Result<(), EnrollmentError> {
    for node in [&grant.caller, &grant.owner] {
        if node.len() != 64
            || !node
                .bytes()
                .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
        {
            return Err(EnrollmentError::InvalidGrants(
                "caller/owner must be 64 lowercase hex".to_owned(),
            ));
        }
    }
    if grant.grant_id.len() != 64
        || !grant
            .grant_id
            .bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
    {
        return Err(EnrollmentError::InvalidGrants(
            "grant_id must be 64 lowercase hex".to_owned(),
        ));
    }
    if grant.caller == grant.owner {
        return Err(EnrollmentError::InvalidGrants(
            "caller and owner must differ".to_owned(),
        ));
    }
    Ok(())
}

fn edge_direction_local(local_node: &str, grant: &GrantRef) -> Result<Direction, EnrollmentError> {
    if grant.owner == local_node && grant.caller != local_node {
        Ok(Direction::Inbound)
    } else if grant.caller == local_node && grant.owner != local_node {
        Ok(Direction::Outbound)
    } else {
        Err(EnrollmentError::InvalidGrants(
            "grant must reference exactly one local endpoint".to_owned(),
        ))
    }
}

fn encode_grants(grants: &[GrantResult]) -> String {
    let mut out = String::new();
    for item in grants {
        use std::fmt::Write as _;
        let _ = writeln!(
            &mut out,
            "{},{},{},{}",
            item.grant.caller,
            item.grant.owner,
            item.grant.grant_id,
            item.state.as_str()
        );
    }
    out
}

fn decode_grants(text: &str) -> Result<Vec<GrantResult>, rusqlite::Error> {
    let mut out = Vec::new();
    for line in text.lines() {
        if line.is_empty() {
            continue;
        }
        let parts: Vec<&str> = line.splitn(4, ',').collect();
        if parts.len() != 4 {
            return Err(rusqlite::Error::InvalidColumnType(
                0,
                line.to_owned(),
                rusqlite::types::Type::Text,
            ));
        }
        let Some(state) = GrantState::parse(parts[3]) else {
            return Err(rusqlite::Error::InvalidColumnType(
                0,
                line.to_owned(),
                rusqlite::types::Type::Text,
            ));
        };
        out.push(GrantResult {
            grant: GrantRef {
                caller: parts[0].to_owned(),
                owner: parts[1].to_owned(),
                grant_id: parts[2].to_owned(),
            },
            state,
        });
    }
    Ok(out)
}
