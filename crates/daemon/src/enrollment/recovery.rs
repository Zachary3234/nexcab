//! Unbound applicant operations and restart recovery paths.

use rusqlite::{OptionalExtension, params};

use crate::storage::scheduler::{Database, retry};

use super::codec::{
    aggregate_grant_states, decode_grants, edge_direction_local, encode_grants,
    encode_operation_metadata, parse_operation_metadata, validate_direction_for_mode,
    validate_grant_ref, view_for, with_metadata, without_metadata,
};
use super::types::{
    ApplicantOperationRecord, EnrollmentError, GrantRef, GrantResult, GrantState, InviteMode,
    OperationView, PendingApplicantOperation,
};
use super::{EnrollmentReader, EnrollmentStore, ReadSource};

impl EnrollmentReader {
    pub(crate) fn applicant_operation_by_token_digest(
        &self,
        local_node: &str,
        token_digest: &str,
        repeated: bool,
    ) -> Result<Option<ApplicantOperationRecord>, EnrollmentError> {
        match &self.0 {
            ReadSource::Attached(database) => {
                EnrollmentStore::applicant_operation_by_token_digest_in(
                    database,
                    local_node,
                    token_digest,
                )
            }
            ReadSource::Locked(store) => retry::lock(store, repeated)?
                .applicant_operation_by_token_digest(local_node, token_digest),
        }
    }
}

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
        let mut connection = self.checked_writer()?;
        let tx = Self::begin_write(&mut connection)?;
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
        let connection = self.database.read()?;
        let mut statement = connection.prepare(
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
        drop(statement);
        drop(connection);
        let mut out = Vec::new();
        for (id, applicant, applicant_key, mode, grants_text, result) in rows {
            let (metadata, phase, expired_unsettled) = parse_operation_metadata(&result)?;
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
                phase,
                expired_unsettled,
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
        self.applicant_create_unbound_with_key(
            operation_id,
            local_node,
            local_key,
            issuer_node,
            "",
            issuer_address,
            pin,
            token_digest,
            mode,
            offered,
            now,
        )
    }

    /// Creates a pending unbound applicant operation with the verified issuer
    /// public key recorded in its metadata.
    #[allow(clippy::too_many_arguments)]
    pub fn applicant_create_unbound_with_key(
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
            "issuer={issuer_node}\nissuer_key={issuer_key}\naddress={issuer_address}\npin={pin}\nmode={}\ntoken_digest={token_digest}\nphase=unbound\noffered_grant_id={offered_id}",
            mode.as_str()
        );
        let grant_results: Vec<GrantResult> = offered
            .map(|grant| GrantResult {
                grant: grant.clone(),
                state: GrantState::Pending,
            })
            .into_iter()
            .collect();
        let mut connection = self.checked_writer()?;
        let tx = Self::begin_write(&mut connection)?;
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
        validate_direction_for_mode(grants, local_node, issuer_node, mode)?;
        let mut metadata = format!(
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
        let mut connection = self.checked_writer()?;
        let tx = Self::begin_write(&mut connection)?;
        let existing: Option<(String, String)> = tx
            .query_row(
                "SELECT state, result FROM enrollment_operations WHERE id = ?1",
                params![operation_id],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()?;
        if let Some((state, old_result)) = existing {
            if state != "pending" {
                return Err(EnrollmentError::Conflict(
                    "local operation already terminal".to_owned(),
                ));
            }
            // Preparing keeps every existing contract field, updates the
            // prepared identity fields, and retains an unsettled marker so a
            // restart after expiry still recognises this pending operation
            // until an authoritative terminal result clears it.
            let (mut old_metadata, old_phase, _) = parse_operation_metadata(&old_result)?;
            if old_phase == "prepared" {
                let old_grants_text: String = tx.query_row(
                    "SELECT grants FROM enrollment_operations WHERE id = ?1",
                    params![operation_id],
                    |row| row.get(0),
                )?;
                let old_grants: Vec<GrantRef> = decode_grants(&old_grants_text)?
                    .into_iter()
                    .map(|item| item.grant)
                    .collect();
                let mut expected = old_grants.clone();
                expected.sort();
                let mut provided = grants.to_vec();
                provided.sort();
                if provided != expected {
                    return Err(EnrollmentError::InvalidGrants(
                        "prepared recovery grants differ from the persisted prepared list"
                            .to_owned(),
                    ));
                }
            }
            if old_metadata.is_empty() {
                return Err(EnrollmentError::Conflict(
                    "cannot rebuild legacy operation metadata safely".to_owned(),
                ));
            }
            old_metadata.insert("issuer".to_owned(), issuer_node.to_owned());
            if !issuer_key.is_empty() || !old_metadata.contains_key("issuer_key") {
                old_metadata.insert("issuer_key".to_owned(), issuer_key.to_owned());
            }
            old_metadata.insert("address".to_owned(), issuer_address.to_owned());
            old_metadata.insert("pin".to_owned(), pin.to_owned());
            old_metadata.insert("mode".to_owned(), mode.as_str().to_owned());
            if !old_metadata
                .get("token_digest")
                .map(|value| !value.is_empty())
                .unwrap_or(false)
            {
                old_metadata.insert("token_digest".to_owned(), token_digest.to_owned());
            }
            if !old_metadata.contains_key("phase") {
                old_metadata.insert("phase".to_owned(), old_phase);
            }
            old_metadata.insert("phase".to_owned(), "prepared".to_owned());
            metadata = encode_operation_metadata(&old_metadata)?;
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
                 ON CONFLICT(peer, direction) DO NOTHING",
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
        let mut connection = self.checked_writer()?;
        let tx = Self::begin_write(&mut connection)?;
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
        let (_, phase, marked) = parse_operation_metadata(&result)?;
        if applicant != local_node || state != "pending" || phase != "unbound" || marked {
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
        Self::applicant_operation_by_token_digest_in(&self.database, local_node, token_digest)
    }

    fn applicant_operation_by_token_digest_in(
        database: &Database,
        local_node: &str,
        token_digest: &str,
    ) -> Result<Option<ApplicantOperationRecord>, EnrollmentError> {
        let connection = database.read()?;
        let mut statement = connection.prepare(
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
        drop(statement);
        drop(connection);
        for (id, applicant, applicant_key, state, mode, grants_text, result) in rows {
            let (metadata, phase, expired_unsettled) = parse_operation_metadata(&result)?;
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
                phase,
                expired_unsettled,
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
        self.applicant_apply_recovered_status_tracked(
            operation_id,
            local_node,
            issuer_node,
            status_grants,
            now,
            &mut Vec::new(),
        )
    }

    pub(crate) fn applicant_apply_recovered_status_tracked(
        &mut self,
        operation_id: &str,
        local_node: &str,
        issuer_node: &str,
        status_grants: &[GrantResult],
        now: u64,
        retired: &mut Vec<super::RelationRecord>,
    ) -> Result<OperationView, EnrollmentError> {
        let mut connection = self.checked_writer()?;
        let tx = Self::begin_write(&mut connection)?;
        let previous = Self::relations_at(&tx, issuer_node)?;
        let Some(mut op) = Self::load_op(&tx, operation_id)? else {
            return Err(EnrollmentError::NotFound);
        };
        if op.applicant != local_node {
            return Err(EnrollmentError::IdentityMismatch);
        }
        let (_, local_phase, _) = parse_operation_metadata(&op.result)?;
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
        let status_refs: Vec<GrantRef> = status.iter().map(|item| item.grant.clone()).collect();
        validate_direction_for_mode(&status_refs, local_node, issuer_node, mode)?;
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
            if (item.state == GrantState::Committed || local_phase == "prepared")
                && !op.grants.iter().any(|stored| stored.grant == item.grant)
            {
                return Err(EnrollmentError::InvalidGrants(
                    "recovered status contains a grant outside the local prepared list".to_owned(),
                ));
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
        let overall = aggregate_grant_states(&status)?;
        if overall == GrantState::Pending {
            return Err(EnrollmentError::InvalidGrants(
                "recovered status must be terminal or committed, not pending".to_owned(),
            ));
        }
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
                GrantState::Pending => {
                    tx.execute(
                        "UPDATE relations SET state = 'pending' WHERE peer = ?1 AND direction = ?2 AND grant_id = ?3",
                        params![issuer_node, dir.as_str(), item.grant.grant_id],
                    )?;
                }
                other => {
                    let relation_state = match other {
                        GrantState::Revoked => "revoked",
                        GrantState::Expired => "expired",
                        GrantState::Superseded => "superseded",
                        GrantState::Pending | GrantState::Committed => unreachable!(),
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
        // Preserve operation metadata (address/pin/token digest/phase) while
        // clearing the unsettled marker once an authoritative terminal or
        // committed result is persisted in the same transaction.
        op.result = without_metadata(&op.result, "settlement")?;
        tx.execute(
            "UPDATE enrollment_operations SET state = ?1, grants = ?2, result = ?3, updated_at = ?4 WHERE id = ?5",
            params![
                overall.as_str(),
                encode_grants(&op.grants),
                op.result,
                now as i64,
                operation_id
            ],
        )?;
        Self::clear_override_if_no_active_relation(&tx, issuer_node)?;
        *retired = Self::commit_relations(tx, issuer_node, previous)?;
        Ok(view_for(&op))
    }

    /// Marks a local pending applicant operation as expired but unsettled.
    pub fn applicant_mark_expired_unsettled(
        &mut self,
        operation_id: &str,
        local_node: &str,
    ) -> Result<(), EnrollmentError> {
        let mut connection = self.checked_writer()?;
        let tx = Self::begin_write(&mut connection)?;
        let Some(mut op) = Self::load_op(&tx, operation_id)? else {
            return Err(EnrollmentError::NotFound);
        };
        if op.applicant != local_node {
            return Err(EnrollmentError::IdentityMismatch);
        }
        if op.state != GrantState::Pending {
            tx.commit()?;
            return Ok(());
        }
        let (metadata, phase, _) = parse_operation_metadata(&op.result)?;
        let mut result = op.result.clone();
        if !metadata.contains_key("phase") {
            result = with_metadata(&result, "phase", &phase)?;
        }
        let result = with_metadata(&result, "settlement", "expired-unsettled")?;
        if result != op.result {
            tx.execute(
                "UPDATE enrollment_operations SET result = ?1 WHERE id = ?2",
                params![result, operation_id],
            )?;
        }
        op.result = result;
        tx.commit()?;
        Ok(())
    }

    /// Applies an authoritative `expired` status with an empty grant list
    /// (stage B: bound but never prepared). The operation becomes terminal
    /// expired without creating relations or tombstones; any outstanding
    /// settlement marker is cleared in the same transaction.
    pub fn applicant_apply_expired_unprepared(
        &mut self,
        operation_id: &str,
        local_node: &str,
        now: u64,
    ) -> Result<OperationView, EnrollmentError> {
        let mut connection = self.checked_writer()?;
        let tx = Self::begin_write(&mut connection)?;
        let Some(mut op) = Self::load_op(&tx, operation_id)? else {
            return Err(EnrollmentError::NotFound);
        };
        if op.applicant != local_node {
            return Err(EnrollmentError::IdentityMismatch);
        }
        let (_, phase, _) = parse_operation_metadata(&op.result)?;
        if op.state != GrantState::Pending || phase != "unbound" {
            return Err(EnrollmentError::InvalidGrants(
                "expired empty status is only valid for an unprepared stage B operation".to_owned(),
            ));
        }
        if op
            .grants
            .iter()
            .any(|edge| edge.state != GrantState::Pending)
        {
            return Err(EnrollmentError::InvalidGrants(
                "expired empty status cannot terminalize prepared grants".to_owned(),
            ));
        }
        let operation_relations: i64 = tx.query_row(
            "SELECT COUNT(*) FROM relations WHERE operation_id = ?1",
            params![operation_id],
            |row| row.get(0),
        )?;
        if operation_relations != 0 {
            return Err(EnrollmentError::InvalidGrants(
                "expired empty status is inconsistent with existing operation relations".to_owned(),
            ));
        }
        let operation_tombstones: i64 = tx.query_row(
            "SELECT COUNT(*) FROM grant_tombstones WHERE operation_id = ?1",
            params![operation_id],
            |row| row.get(0),
        )?;
        if operation_tombstones != 0 {
            return Err(EnrollmentError::InvalidGrants(
                "expired empty status is inconsistent with existing operation tombstones"
                    .to_owned(),
            ));
        }
        for edge in &mut op.grants {
            if edge.state == GrantState::Pending {
                edge.state = GrantState::Expired;
            }
        }
        op.state = GrantState::Expired;
        op.result = without_metadata(&op.result, "settlement")?;
        tx.execute(
            "UPDATE enrollment_operations SET state = 'expired', grants = ?1, result = ?2, updated_at = ?3 WHERE id = ?4",
            params![
                encode_grants(&op.grants),
                op.result,
                now as i64,
                operation_id
            ],
        )?;
        let peers = Self::operation_relation_peers(&tx, operation_id)?;
        for peer in &peers {
            Self::clear_override_if_no_active_relation(&tx, peer)?;
        }
        tx.commit()?;
        Ok(view_for(&op))
    }

    /// Converges a locally prepared pending operation to terminal expired when
    /// a confirm reaches an expired issuer (`operation_expired`/
    /// `token_expired`). Only pending edges become expired and receive
    /// tombstones; pending relations become expired, active relations are not
    /// touched, and the settlement marker is cleared in the same transaction.
    pub fn applicant_converge_expired_pending(
        &mut self,
        operation_id: &str,
        local_node: &str,
        issuer_node: &str,
        now: u64,
    ) -> Result<OperationView, EnrollmentError> {
        let mut connection = self.checked_writer()?;
        let tx = Self::begin_write(&mut connection)?;
        let Some(mut op) = Self::load_op(&tx, operation_id)? else {
            return Err(EnrollmentError::NotFound);
        };
        if op.applicant != local_node {
            return Err(EnrollmentError::IdentityMismatch);
        }
        if op.state != GrantState::Pending {
            tx.commit()?;
            return Ok(view_for(&op));
        }
        for edge in &mut op.grants {
            if edge.state != GrantState::Pending {
                continue;
            }
            let existing_tombstone: Option<String> = tx
                .query_row(
                    "SELECT state FROM grant_tombstones WHERE grant_id = ?1",
                    params![edge.grant.grant_id],
                    |row| row.get(0),
                )
                .optional()?;
            if let Some(tombstone) = existing_tombstone {
                edge.state = match tombstone.as_str() {
                    "revoked" => GrantState::Revoked,
                    "expired" => GrantState::Expired,
                    _ => GrantState::Superseded,
                };
                tx.execute(
                    "UPDATE relations SET state = ?1 WHERE operation_id = ?2 AND grant_id = ?3 AND state IN ('pending', 'active', 'offline')",
                    params![
                        edge.state.as_str(),
                        operation_id,
                        edge.grant.grant_id
                    ],
                )?;
            } else {
                edge.state = GrantState::Expired;
                tx.execute(
                    "INSERT OR IGNORE INTO grant_tombstones (grant_id, caller, owner, operation_id, state) \
                     VALUES (?1, ?2, ?3, ?4, 'expired')",
                    params![
                        edge.grant.grant_id,
                        edge.grant.caller,
                        edge.grant.owner,
                        operation_id
                    ],
                )?;
                tx.execute(
                    "UPDATE relations SET state = 'expired' WHERE operation_id = ?1 AND grant_id = ?2 AND state IN ('pending', 'active', 'offline')",
                    params![operation_id, edge.grant.grant_id],
                )?;
            }
        }
        let new_state = if op.grants.is_empty() {
            GrantState::Expired
        } else {
            aggregate_grant_states(&op.grants)?
        };
        op.state = new_state;
        op.result = without_metadata(&op.result, "settlement")?;
        tx.execute(
            "UPDATE enrollment_operations SET state = ?1, grants = ?2, result = ?3, updated_at = ?4 WHERE id = ?5",
            params![
                new_state.as_str(),
                encode_grants(&op.grants),
                op.result,
                now as i64,
                operation_id
            ],
        )?;
        Self::clear_override_if_no_active_relation(&tx, issuer_node)?;
        tx.commit()?;
        Ok(view_for(&op))
    }
}
