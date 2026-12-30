//! Relation queries, revocation, and enrollment-derived dial hints.

use rusqlite::{Connection, OptionalExtension, params};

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
            // Revoke visibility in this transaction. Only the mapping owner
            // may reconcile the derived reservation for the retired grant.
            tx.execute(
                "DELETE FROM remote_directory_projections WHERE source_node_id = ?1",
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
        Self::relations_at(&connection, peer)
    }

    pub(crate) fn relations_at(
        connection: &Connection,
        peer: &str,
    ) -> Result<Vec<RelationRecord>, EnrollmentError> {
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

    /// Keep authorization and visibility atomic. Only return retired grants
    /// after commit, so a failed replacement cannot tear down a live tunnel.
    pub(super) fn commit_relations(
        tx: super::Write<'_>,
        peer: &str,
        mut previous: Vec<RelationRecord>,
    ) -> Result<Vec<RelationRecord>, EnrollmentError> {
        let current = Self::relations_at(&tx, peer)?;
        previous.retain(|old| {
            matches!(old.state.as_str(), "active" | "offline")
                && !current.iter().any(|new| {
                    new.direction == old.direction
                        && new.grant_id == old.grant_id
                        && matches!(new.state.as_str(), "active" | "offline")
                })
        });
        for edge in &previous {
            if edge.direction == Direction::Outbound {
                tx.execute(
                    "DELETE FROM remote_directory_projections
                     WHERE source_node_id = ?1 AND grant_id = ?2",
                    params![peer, edge.grant_id],
                )?;
            }
        }
        tx.commit()?;
        Ok(previous)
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
        let connection = self.database.read()?;
        Self::peer_dial_hints_at(&connection, local_node, peer)
    }

    pub(crate) fn peer_dial_hints_at(
        connection: &Connection,
        local_node: &str,
        peer: &str,
    ) -> Result<PeerDialHints, EnrollmentError> {
        let mut hints = PeerDialHints::default();
        let peer_row: Option<(String, String)> = connection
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
        Self::active_relation_peers_at(&connection)
    }

    pub(crate) fn active_relation_peers_at(
        connection: &Connection,
    ) -> Result<Vec<String>, EnrollmentError> {
        let mut statement = connection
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

#[cfg(test)]
mod tests {
    use rusqlite::{Connection, OptionalExtension, TransactionBehavior, params};

    use super::super::Write;
    use super::{Direction, EnrollmentError, EnrollmentStore, RelationRecord};
    use crate::storage::MIGRATIONS;

    fn fixture(projection_grant: &str) -> Connection {
        let db = Connection::open_in_memory().unwrap();
        db.execute_batch(MIGRATIONS[0].sql).unwrap();
        db.execute_batch(
            "INSERT INTO relations (peer, direction, state, epoch, grant_id, operation_id)
             VALUES ('peer', 'outbound', 'active', 3, 'old-grant', 'old-operation'),
                    ('peer', 'inbound', 'active', 8, 'reverse-grant', 'reverse-operation');
             INSERT INTO remote_directory_watermarks (source_node_id, version, digest)
             VALUES ('peer', 7, 'digest');
             INSERT INTO tcp_mappings
                 (source_node_id, entry_id, grant_id, assigned_port, mode, state, updated_at)
             VALUES ('peer', 'tcp-service', 'old-grant', 50123, 'manual', 'active', 1);",
        )
        .unwrap();
        db.execute(
            "INSERT INTO remote_directory_projections
                 (source_node_id, node_name, version, grant_id, snapshot)
             VALUES ('peer', 'Owner', 7, ?1, x'0102')",
            params![projection_grant],
        )
        .unwrap();
        db
    }

    fn replace_outbound(db: &mut Connection) -> Result<Vec<RelationRecord>, EnrollmentError> {
        let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let previous = EnrollmentStore::relations_at(&tx, "peer")?;
        tx.execute(
            "UPDATE relations SET grant_id = 'new-grant', operation_id = 'new-operation',
                 epoch = epoch + 1
             WHERE peer = 'peer' AND direction = 'outbound'",
            [],
        )?;
        EnrollmentStore::commit_relations(Write::standalone(tx), "peer", previous)
    }

    fn projection(db: &Connection) -> Option<(String, i64, Vec<u8>)> {
        db.query_row(
            "SELECT grant_id, version, snapshot FROM remote_directory_projections
             WHERE source_node_id = 'peer'",
            [],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        )
        .optional()
        .unwrap()
    }

    fn assert_old_mapping(db: &Connection) {
        let mapping: (String, i64, String, String) = db
            .query_row(
                "SELECT grant_id, assigned_port, mode, state FROM tcp_mappings
                 WHERE source_node_id = 'peer' AND entry_id = 'tcp-service'",
                [],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
            )
            .unwrap();
        assert_eq!(
            mapping,
            ("old-grant".into(), 50123, "manual".into(), "active".into())
        );
    }

    #[test]
    fn replacing_outbound_retires_only_that_grant_and_removes_its_projection() {
        let mut db = fixture("old-grant");
        let previous = EnrollmentStore::relations_at(&db, "peer").unwrap();
        let old_outbound = previous
            .iter()
            .find(|edge| edge.direction == Direction::Outbound)
            .unwrap();
        let retired = replace_outbound(&mut db).unwrap();
        assert_eq!(retired.as_slice(), std::slice::from_ref(old_outbound));

        let current = EnrollmentStore::relations_at(&db, "peer").unwrap();
        let mut expected = previous.clone();
        let outbound = expected
            .iter_mut()
            .find(|edge| edge.direction == Direction::Outbound)
            .unwrap();
        outbound.grant_id = "new-grant".into();
        outbound.operation_id = "new-operation".into();
        outbound.epoch += 1;
        assert_eq!(current, expected);

        assert_eq!(projection(&db), None);
        let watermark: (i64, String) = db
            .query_row(
                "SELECT version, digest FROM remote_directory_watermarks
                 WHERE source_node_id = 'peer'",
                [],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .unwrap();
        assert_eq!(watermark, (7, "digest".into()));
        assert_old_mapping(&db);
    }

    #[test]
    fn retiring_an_old_grant_preserves_a_projection_for_the_new_grant() {
        let mut db = fixture("new-grant");
        let existing = projection(&db);

        let retired = replace_outbound(&mut db).unwrap();
        assert_eq!(retired.len(), 1);
        assert_eq!(retired[0].grant_id, "old-grant");
        assert_eq!(projection(&db), existing);
        assert_old_mapping(&db);
    }

    #[test]
    fn projection_cleanup_failure_rolls_back_the_replacement() {
        let mut db = fixture("old-grant");
        let previous = EnrollmentStore::relations_at(&db, "peer").unwrap();
        let existing = projection(&db);
        // FAIL preserves changes made before the trigger error, so the caller
        // must roll back both the relationship update and projection deletion.
        db.execute_batch(
            "CREATE TRIGGER fail_projection_cleanup AFTER DELETE ON remote_directory_projections
             BEGIN
                 SELECT RAISE(FAIL, 'projection cleanup failed');
             END;",
        )
        .unwrap();

        let error = replace_outbound(&mut db).unwrap_err();
        assert!(matches!(
            error,
            EnrollmentError::Sqlite(rusqlite::Error::SqliteFailure(_, Some(message)))
                if message == "projection cleanup failed"
        ));
        assert_eq!(
            EnrollmentStore::relations_at(&db, "peer").unwrap(),
            previous
        );
        assert_eq!(projection(&db), existing);
        assert_old_mapping(&db);
    }

    #[test]
    fn changing_state_within_the_same_grant_keeps_its_projection() {
        let mut db = fixture("old-grant");
        let existing = projection(&db);
        let tx = db
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .unwrap();
        let previous = EnrollmentStore::relations_at(&tx, "peer").unwrap();
        tx.execute(
            "UPDATE relations SET state = 'offline'
             WHERE peer = 'peer' AND direction = 'outbound'",
            [],
        )
        .unwrap();

        let retired =
            EnrollmentStore::commit_relations(Write::standalone(tx), "peer", previous).unwrap();
        assert!(retired.is_empty());
        let current = EnrollmentStore::relations_at(&db, "peer").unwrap();
        let outbound = current
            .iter()
            .find(|edge| edge.direction == Direction::Outbound)
            .unwrap();
        assert_eq!(outbound.state, "offline");
        assert_eq!(outbound.grant_id, "old-grant");
        assert_eq!(projection(&db), existing);
        assert_old_mapping(&db);
    }
}
