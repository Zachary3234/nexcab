//! Relation queries, revocation, and enrollment-derived dial hints.

use rusqlite::{OptionalExtension, params};

use super::EnrollmentStore;
use super::codec::{
    aggregate_grant_states, encode_grants, parse_operation_metadata, settle_operation_result,
};
use super::types::{Direction, EnrollmentError, GrantState, PeerDialHints, RelationRecord};

impl EnrollmentStore {
    /// Revokes one or both directions for `peer` and records tombstones.
    pub fn unlink(
        &mut self,
        peer: &str,
        direction: Option<Direction>,
        now: u64,
    ) -> Result<Vec<RelationRecord>, EnrollmentError> {
        let mut connection = self.checked_writer()?;
        let tx = Self::begin_write(&mut connection)?;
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
            if let Some(filter) = direction
                && filter != dir
            {
                continue;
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
        if direction == "outbound" {
            // Projection and reservations share the authorizing transaction.
            tx.execute(
                "DELETE FROM remote_directory_projections WHERE source_node_id = ?1",
                params![peer],
            )?;
            tx.execute(
                "DELETE FROM tcp_mappings WHERE source_node_id = ?1",
                params![peer],
            )?;
        }
        // A local dial address override never outlives the last active edge of
        // the peer: removing it in the same transaction keeps revocation and
        // concurrent address updates serialized with no ghost override row.
        Self::clear_override_if_no_active_relation(tx, peer)?;
        if let Some(mut op) = Self::load_op(tx, operation_id)? {
            let matching = op
                .grants
                .iter()
                .find(|item| item.grant.grant_id == grant_id)
                .cloned();
            if let Some(edge) = matching {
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
                if op.state != GrantState::Pending {
                    for item in &mut op.grants {
                        if item.grant.grant_id == grant_id {
                            item.state = GrantState::Revoked;
                        }
                    }
                    // Revocation of a committed/terminal operation updates the
                    // overall state with the same fixed aggregate priority.
                    op.state = aggregate_grant_states(&op.grants)?;
                    op.result = settle_operation_result(&op.result, op.state)?;
                    tx.execute(
                        "UPDATE enrollment_operations SET state = ?1, grants = ?2, result = ?3, updated_at = ?4 WHERE id = ?5",
                        params![
                            op.state.as_str(),
                            encode_grants(&op.grants),
                            op.result,
                            now as i64,
                            operation_id
                        ],
                    )?;
                }
                // A pending operation keeps its all-pending grants/state until
                // confirm: the relation row and tombstone are authoritative,
                // and confirm resolves each edge without creating a mixed
                // pending/terminal stored grant list.
            }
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
        let mut connection = self.checked_writer()?;
        let tx = Self::begin_write(&mut connection)?;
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
        let connection = self.database.read()?;
        let mut statement = connection.prepare(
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
            .database
            .read()?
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
            let connection = self.database.read()?;
            let mut statement = connection.prepare(
                "SELECT result FROM enrollment_operations WHERE applicant = ?1 AND state = 'committed' ORDER BY updated_at DESC",
            )?;
            let rows = statement.query_map(params![local_node], |row| row.get::<_, String>(0))?;
            rows.collect::<Result<Vec<_>, _>>()?
        };
        for result in results {
            let Ok((metadata, _, _)) = parse_operation_metadata(&result) else {
                continue;
            };
            if metadata.get("issuer").map(String::as_str) != Some(peer) {
                continue;
            }
            if let Some(address) = metadata.get("address") {
                push_address_hints(&mut hints.addresses, address);
            }
            if hints.public_key_openssh.is_none()
                && let Some(key) = metadata.get("issuer_key")
                && !key.trim().is_empty()
            {
                hints.public_key_openssh = Some(key.clone());
            }
            if hints.fingerprint_pin.is_none()
                && let Some(pin) = metadata.get("pin")
                && !pin.is_empty()
            {
                hints.fingerprint_pin = Some(pin.clone());
            }
        }
        Ok(hints)
    }

    /// Returns peers that currently have at least one active relation.
    pub fn active_relation_peers(&mut self) -> Result<Vec<String>, EnrollmentError> {
        let connection = self.database.read()?;
        let mut statement = connection
            .prepare("SELECT DISTINCT peer FROM relations WHERE state = 'active' ORDER BY peer")?;
        let rows = statement.query_map([], |row| row.get::<_, String>(0))?;
        let mut peers = Vec::new();
        for row in rows {
            peers.push(row?);
        }
        Ok(peers)
    }

    /// Returns `(node_id, stored_name)` for peers that currently have at least
    /// one active relation, sorted by node id.
    ///
    /// The stored name is empty when the peer has no `peers` row (for example
    /// on the applicant side) or no name was recorded.
    pub fn active_relation_nodes(&mut self) -> Result<Vec<(String, String)>, EnrollmentError> {
        let connection = self.database.read()?;
        let mut statement = connection.prepare(
            "SELECT r.peer, COALESCE(p.name, '') FROM \
             (SELECT DISTINCT peer FROM relations WHERE state = 'active') r \
             LEFT JOIN peers p ON p.node_id = r.peer ORDER BY r.peer",
        )?;
        let rows = statement.query_map([], |row| Ok((row.get(0)?, row.get(1)?)))?;
        let mut nodes = Vec::new();
        for row in rows {
            nodes.push(row?);
        }
        Ok(nodes)
    }

    /// Returns the stored display name for `peer`, if a `peers` row exists.
    pub fn peer_name(&mut self, peer: &str) -> Result<Option<String>, EnrollmentError> {
        let row: Option<(String,)> = self
            .database
            .read()?
            .query_row(
                "SELECT name FROM peers WHERE node_id = ?1",
                params![peer],
                |row| Ok((row.get(0)?,)),
            )
            .optional()?;
        Ok(row
            .map(|(name,)| name.trim().to_owned())
            .filter(|name| !name.is_empty()))
    }

    /// Returns the stored peer public key for `node_id`, if any.
    pub fn peer_key(&mut self, node_id: &str) -> Result<Option<String>, EnrollmentError> {
        Ok(self
            .database
            .read()?
            .query_row(
                "SELECT key FROM peers WHERE node_id = ?1",
                params![node_id],
                |row| row.get(0),
            )
            .optional()?)
    }
}

fn push_address_hints(target: &mut Vec<String>, text: &str) {
    for part in text.split(|c: char| c == ',' || c.is_whitespace()) {
        let part = part.trim();
        if !part.is_empty() && !target.iter().any(|existing| existing == part) {
            target.push(part.to_owned());
        }
    }
}
