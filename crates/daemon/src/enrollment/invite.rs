//! Invite persistence, token binding, and expiry reconciliation.

use std::time::{SystemTime, UNIX_EPOCH};

use nexcab_transport::{
    InviteTokenClaims, invite_nonce_hash, parse_public_key, public_key_openssh, verify_invite_token,
};
use rusqlite::{OptionalExtension, params};

use super::codec::{INVITE_COLUMNS, StoredOp, aggregate_grant_states, encode_grants};
use super::types::{EnrollmentError, GrantResult, GrantState, InviteMode};
use super::{BindRetry, EnrollmentStore};
use crate::identity::Identity;
use crate::storage::{StorageError, scheduler::Refusal};

impl EnrollmentStore {
    /// Creates and persists a new invite for `nonce_hash`.
    pub fn insert_invite(
        &mut self,
        nonce_hash: &str,
        mode: InviteMode,
        expires_at: u64,
        now: u64,
    ) -> Result<(), EnrollmentError> {
        let mut connection = self.checked_writer()?;
        let tx = Self::begin_write(&mut connection)?;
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
            .database
            .read()?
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
        self.try_bind_invite(claims, applicant_key, operation_id, now, None)
    }

    /// Admit a retry only after preflight, immediately before BEGIN.
    /// Neither a failed preflight nor a failed commit is retryable.
    pub(crate) fn try_bind_invite(
        &mut self,
        claims: &InviteTokenClaims,
        applicant_key: &str,
        operation_id: &str,
        verified_at: u64,
        retry: Option<&BindRetry<'_>>,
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
        let mut connection = self.checked_writer()?;
        let now = if let Some(retry) = retry {
            let wall_time = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs();
            let current = verified_at.max(wall_time);
            if current >= claims.expires_at {
                return Err(EnrollmentError::Expired);
            }
            if retry.stopped() {
                return Err(StorageError::from(Refusal::Closed).into());
            }
            current
        } else {
            verified_at
        };
        let tx = Self::begin_write(&mut connection)?;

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

    pub(super) fn reconcile_expiry(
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
            let mut grants = Vec::new();
            for grant in &op.grants {
                let state = if grant.state != GrantState::Pending {
                    grant.state
                } else {
                    let existing_tombstone: Option<String> = tx
                        .query_row(
                            "SELECT state FROM grant_tombstones WHERE grant_id = ?1",
                            params![grant.grant.grant_id],
                            |row| row.get(0),
                        )
                        .optional()?;
                    if let Some(tombstone) = existing_tombstone {
                        match tombstone.as_str() {
                            "revoked" => GrantState::Revoked,
                            "expired" => GrantState::Expired,
                            _ => GrantState::Superseded,
                        }
                    } else {
                        tx.execute(
                            "INSERT OR IGNORE INTO grant_tombstones (grant_id, caller, owner, operation_id, state) \
                             VALUES (?1, ?2, ?3, ?4, 'expired')",
                            params![
                                grant.grant.grant_id,
                                grant.grant.caller,
                                grant.grant.owner,
                                op.id
                            ],
                        )?;
                        GrantState::Expired
                    }
                };
                if state != GrantState::Pending {
                    tx.execute(
                        "UPDATE relations SET state = ?1 WHERE operation_id = ?2 AND grant_id = ?3 AND state IN ('pending', 'active', 'offline')",
                        params![state.as_str(), op.id, grant.grant.grant_id],
                    )?;
                }
                grants.push(GrantResult {
                    grant: grant.grant.clone(),
                    state,
                });
            }
            let new_state = if grants.is_empty() {
                GrantState::Expired
            } else {
                aggregate_grant_states(&grants)?
            };
            tx.execute(
                "UPDATE enrollment_operations SET state = ?1, grants = ?2, result = ?3, updated_at = ?4 WHERE id = ?5",
                params![
                    new_state.as_str(),
                    encode_grants(&grants),
                    new_state.as_str(),
                    now as i64,
                    op.id
                ],
            )?;
            let peers = Self::operation_relation_peers(tx, &op.id)?;
            for peer in &peers {
                Self::clear_override_if_no_active_relation(tx, peer)?;
            }
            op.state = new_state;
            op.grants = grants;
            op.result = new_state.as_str().to_owned();
            Ok(())
        }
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

    /// Validates a public key line and returns its node id.
    pub fn node_id_for_key(openssh: &str) -> Result<String, EnrollmentError> {
        let key =
            parse_public_key(openssh).map_err(|e| EnrollmentError::InvalidToken(e.to_string()))?;
        let _ = public_key_openssh(&key);
        Ok(nexcab_transport::node_id_for_public_key(&key))
    }
}
