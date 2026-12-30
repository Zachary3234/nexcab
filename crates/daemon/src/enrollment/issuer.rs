//! Issuer-side preparation, confirmation, and operation views.

use nexcab_transport::random_hex;
use rusqlite::{OptionalExtension, params};

use super::EnrollmentStore;
use super::codec::{
    aggregate_grant_states, edge_direction_local, encode_grants, settle_operation_result,
    validate_grant_ref, view_for,
};
use super::types::{EnrollmentError, GrantRef, GrantResult, GrantState, InviteMode, OperationView};

impl EnrollmentStore {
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
        let mut connection = self.checked_writer()?;
        let tx = Self::begin_write(&mut connection)?;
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
        self.confirm_operation_tracked(
            applicant_node,
            issuer_node,
            operation_id,
            confirmed,
            applicant_addresses,
            now,
            &mut Vec::new(),
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn confirm_operation_tracked(
        &mut self,
        applicant_node: &str,
        issuer_node: &str,
        operation_id: &str,
        confirmed: &[GrantRef],
        applicant_addresses: &str,
        now: u64,
        retired: &mut Vec<super::RelationRecord>,
    ) -> Result<OperationView, EnrollmentError> {
        let mut connection = self.checked_writer()?;
        let tx = Self::begin_write(&mut connection)?;
        let previous = Self::relations_at(&tx, applicant_node)?;
        let Some(mut op) = Self::load_op(&tx, operation_id)? else {
            return Err(EnrollmentError::NotFound);
        };
        if op.applicant != applicant_node {
            return Err(EnrollmentError::IdentityMismatch);
        }
        let invite = Self::invite_for_op(&tx, operation_id)?;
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
        let before_expiry = op.state == GrantState::Pending;
        if before_expiry && normalized != stored_sorted {
            return Err(EnrollmentError::InvalidGrants(
                "confirmed grants differ from prepared grants".to_owned(),
            ));
        }
        Self::reconcile_expiry(&tx, &mut op, invite.as_ref(), now)?;
        if before_expiry && op.state != GrantState::Pending {
            let pure_expiry = op.state == GrantState::Expired
                && op
                    .grants
                    .iter()
                    .all(|edge| edge.state == GrantState::Expired);
            if pure_expiry {
                tx.commit()?;
                return Err(EnrollmentError::Expired);
            }
            // Expiry triggered during this call produced a mixed per-edge
            // result (for example revoked+expired or superseded+expired, whose
            // aggregate may still be Expired). Return the authoritative
            // per-edge terminal view so the applicant can converge without
            // collapsing already-terminal edges into plain expiry.
            tx.commit()?;
            return Ok(view_for(&op));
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
                if normalized != stored_sorted {
                    return Err(EnrollmentError::InvalidGrants(
                        "terminal operation grants differ".to_owned(),
                    ));
                }
                let pure_expiry = op.state == GrantState::Expired
                    && op
                        .grants
                        .iter()
                        .all(|edge| edge.state == GrantState::Expired);
                tx.commit()?;
                if pure_expiry {
                    return Err(EnrollmentError::TerminalState(GrantState::Expired));
                }
                // A terminal operation settled by another request (for example
                // recovery) can carry mixed per-edge results such as
                // [superseded, expired]. Return the authoritative view for a
                // matching prepared list instead of collapsing it to expiry.
                return Ok(view_for(&op));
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

        // Resolve each edge against persisted terminal states, tombstones and
        // current pending state before any activation or replacement.
        for edge in &mut op.grants {
            if edge.state == GrantState::Pending {
                let tombstone: Option<String> = tx
                    .query_row(
                        "SELECT state FROM grant_tombstones WHERE grant_id = ?1",
                        params![edge.grant.grant_id],
                        |row| row.get(0),
                    )
                    .optional()?;
                if let Some(tombstone) = tombstone {
                    let terminal = match tombstone.as_str() {
                        "revoked" => GrantState::Revoked,
                        "expired" => GrantState::Expired,
                        _ => GrantState::Superseded,
                    };
                    edge.state = terminal;
                    let direction = edge_direction_local(issuer_node, &edge.grant)?;
                    tx.execute(
                        "UPDATE relations SET state = ?1 WHERE peer = ?2 AND direction = ?3 AND grant_id = ?4 AND state IN ('pending', 'active', 'offline')",
                        params![
                            terminal.as_str(),
                            applicant_node,
                            direction.as_str(),
                            edge.grant.grant_id
                        ],
                    )?;
                } else {
                    edge.state = GrantState::Committed;
                }
            }
        }
        let overall = aggregate_grant_states(&op.grants)?;

        // Mark previously active operations for the same peer and directions as
        // superseded, and tombstone their grants. Only edges that are actually
        // committed in this confirmation replace previous relations.
        for edge in op
            .grants
            .iter()
            .filter(|edge| edge.state == GrantState::Committed)
        {
            let direction = edge_direction_local(issuer_node, &edge.grant)?;
            let previous: Option<(String, String, String)> = tx
                .query_row(
                    "SELECT operation_id, grant_id, state FROM relations WHERE peer = ?1 AND direction = ?2",
                    params![applicant_node, direction.as_str()],
                    |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
                )
                .optional()?;
            if let Some((old_op, old_grant, old_state)) = previous
                && old_op != operation_id
                && old_state != "revoked"
                && old_state != "superseded"
            {
                tx.execute(
                    "INSERT OR REPLACE INTO grant_tombstones (grant_id, caller, owner, operation_id, state) \
                     VALUES (?1, ?2, ?3, ?4, 'superseded')",
                    params![old_grant, edge.grant.caller, edge.grant.owner, old_op],
                )?;
                // Replace per-edge state in the old operation.
                if let Some(mut old) = Self::load_op(&tx, &old_op)?
                    && old.state != GrantState::Pending
                {
                    for item in &mut old.grants {
                        if item.grant.grant_id == old_grant {
                            item.state = GrantState::Superseded;
                        }
                    }
                    let new_state = aggregate_grant_states(&old.grants)?;
                    let result = settle_operation_result(&old.result, new_state)?;
                    tx.execute(
                        "UPDATE enrollment_operations SET state = ?1, grants = ?2, result = ?3, updated_at = ?4 WHERE id = ?5",
                        params![
                            new_state.as_str(),
                            encode_grants(&old.grants),
                            result,
                            now as i64,
                            old_op
                        ],
                    )?;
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
            params![applicant_node, op.applicant_key, "", applicant_addresses],
        )?;
        for edge in op
            .grants
            .iter()
            .filter(|edge| edge.state == GrantState::Committed)
        {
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
        op.state = overall;
        op.result = overall.as_str().to_owned();
        tx.execute(
            "UPDATE enrollment_operations SET state = ?1, grants = ?2, result = ?3, updated_at = ?4 WHERE id = ?5",
            params![
                overall.as_str(),
                encode_grants(&op.grants),
                overall.as_str(),
                now as i64,
                operation_id
            ],
        )?;
        tx.execute(
            "UPDATE invites SET state = 'consumed' WHERE operation_id = ?1",
            params![operation_id],
        )?;
        *retired = Self::commit_relations(tx, applicant_node, previous)?;
        if overall == GrantState::Committed {
            Ok(view_for(&op))
        } else {
            Err(EnrollmentError::TerminalState(overall))
        }
    }

    /// Returns the operation view stored under `operation_id` (issuer or
    /// applicant side) for diagnostics and restart tests.
    pub fn operation_view(&mut self, operation_id: &str) -> Result<OperationView, EnrollmentError> {
        let connection = self.database.read()?;
        let op = Self::load_op(&connection, operation_id)?.ok_or(EnrollmentError::NotFound)?;
        drop(connection);
        Ok(view_for(&op))
    }
}
