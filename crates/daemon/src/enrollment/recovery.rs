//! Unbound applicant operations and restart recovery paths.

use rusqlite::{OptionalExtension, TransactionBehavior, params};

use super::EnrollmentStore;
use super::codec::{
    decode_grants, edge_direction_local, encode_grants, parse_metadata, validate_grant_ref,
    view_for,
};
use super::types::{
    ApplicantOperationRecord, EnrollmentError, GrantRef, GrantResult, GrantState, InviteMode,
    OperationView, PendingApplicantOperation,
};

impl EnrollmentStore {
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
        Self::clear_override_if_no_active_relation(&tx, issuer_node)?;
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
        Self::clear_override_if_no_active_relation(&tx, issuer_node)?;
        tx.commit()?;
        Ok(view_for(&op))
    }
}
