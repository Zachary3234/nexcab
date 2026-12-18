//! Applicant-side request preparation, responses, and status application.

use rusqlite::{OptionalExtension, TransactionBehavior, params};

use super::EnrollmentStore;
use super::codec::{edge_direction_local, encode_grants, validate_grant_ref, view_for};
use super::types::{EnrollmentError, GrantRef, GrantResult, GrantState, InviteMode, OperationView};

impl EnrollmentStore {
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
        Self::clear_override_if_no_active_relation(&tx, issuer_node)?;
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
        Self::clear_override_if_no_active_relation(&tx, issuer_node)?;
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
        let peers = Self::operation_relation_peers(&tx, operation_id)?;
        tx.execute(
            "UPDATE relations SET state = ?1 WHERE operation_id = ?2 AND state IN ('pending', 'active')",
            params![state.as_str(), operation_id],
        )?;
        for peer in &peers {
            Self::clear_override_if_no_active_relation(&tx, peer)?;
        }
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
        Self::clear_override_if_no_active_relation(&tx, issuer_node)?;
        tx.commit()?;
        Ok(())
    }

    /// Records replacement history when a newer committed edge replaces an
    /// existing active/pending relation for the same peer+direction on the
    /// applicant side. Runs inside the caller's SQLite transaction so relation
    /// replacement, old-operation supersession and tombstone writes are atomic.
    pub(super) fn supersede_replaced_applicant_relation(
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
}
