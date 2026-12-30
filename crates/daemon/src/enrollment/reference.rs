//! Local node references. Only resolved full identities leave this module.

use nexcab_core::{default_node_name, is_node_id, is_short_node_id, validate_node_reference};
use rusqlite::{Connection, OptionalExtension};

use super::{EnrollmentError, EnrollmentStore};
use crate::storage::{
    DELETE_NODE_ALIAS_SQL, SELECT_ALIAS_NODE_SQL, SELECT_NODE_ALIAS_SQL, UPSERT_NODE_ALIAS_SQL,
};

/// A name, local alias and short id are equally strong candidates.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NodeResolution {
    /// A full identity or one unique match.
    Found(String),
    /// No known candidate matched.
    NotFound,
    /// Multiple distinct identities matched.
    Ambiguous,
}

pub(crate) enum AliasAction<'a> {
    Show,
    Set(&'a str),
    Clear,
}

#[derive(Debug)]
pub(crate) enum ReferenceError {
    Invalid,
    NotFound,
    Ambiguous,
    AliasConflict,
    AliasNotFound,
    Unavailable,
}

impl From<EnrollmentError> for ReferenceError {
    fn from(_: EnrollmentError) -> Self {
        Self::Unavailable
    }
}

impl NodeResolution {
    pub(crate) fn unique(self) -> Result<String, ReferenceError> {
        match self {
            Self::Found(id) => Ok(id),
            Self::NotFound => Err(ReferenceError::NotFound),
            Self::Ambiguous => Err(ReferenceError::Ambiguous),
        }
    }
}

pub(crate) struct ActiveNode {
    pub id: String,
    pub name: String,
    pub alias: Option<String>,
}

// A cached directory from an older grant cannot name the current peer.
// An inbound-only or offline relation remains visible without a projection.
const ACTIVE_NODES: &str = "
    SELECT r.peer, d.node_name, p.name, a.alias
    FROM (SELECT DISTINCT peer FROM relations
          WHERE state = 'active' AND (?1 IS NULL OR peer = ?1)) r
    LEFT JOIN peers p ON p.node_id = r.peer
    LEFT JOIN relations o ON o.peer = r.peer AND o.direction = 'outbound' AND o.state = 'active'
    LEFT JOIN remote_directory_projections d ON d.source_node_id = r.peer AND d.grant_id = o.grant_id
    LEFT JOIN local_aliases a ON a.node_id = r.peer
    ORDER BY r.peer";

fn active_node(row: &rusqlite::Row<'_>) -> rusqlite::Result<ActiveNode> {
    let id: String = row.get(0)?;
    if !is_node_id(&id) {
        return Err(rusqlite::Error::InvalidQuery);
    }
    let name = [row.get::<_, Option<String>>(1)?, row.get(2)?]
        .into_iter()
        .flatten()
        .find(|name| !name.trim().is_empty() && validate_node_reference(name).is_ok())
        .unwrap_or_else(|| default_node_name(&id));
    Ok(ActiveNode {
        id,
        name,
        alias: row.get(3)?,
    })
}

fn alias_owner(connection: &Connection, alias: &str) -> rusqlite::Result<Option<String>> {
    connection
        .query_row(SELECT_ALIAS_NODE_SQL, [alias], |row| row.get(0))
        .optional()
}

// Use the caller's read snapshot or alias write transaction. Aliases can
// outlive relations, but only active peers participate in name/prefix matching.
fn resolve(tx: &rusqlite::Transaction<'_>, reference: &str) -> rusqlite::Result<NodeResolution> {
    if is_node_id(reference) {
        return Ok(NodeResolution::Found(reference.to_owned()));
    }
    let mut candidate = alias_owner(tx, reference)?;
    let prefix = is_short_node_id(reference);
    let mut stmt = tx.prepare(ACTIVE_NODES)?;
    for row in stmt.query_map([rusqlite::types::Null], active_node)? {
        let node = row?;
        if node.name == reference || (prefix && node.id.starts_with(reference)) {
            if candidate.as_ref().is_some_and(|id| *id != node.id) {
                return Ok(NodeResolution::Ambiguous);
            }
            candidate = Some(node.id);
        }
    }
    Ok(candidate.map_or(NodeResolution::NotFound, NodeResolution::Found))
}

pub(crate) fn resolve_snapshot(
    connection: &Connection,
    reference: &str,
) -> rusqlite::Result<NodeResolution> {
    resolve(&connection.unchecked_transaction()?, reference)
}

pub(crate) type AliasResult = Result<(String, Option<String>), ReferenceError>;

impl EnrollmentStore {
    pub(crate) fn active_nodes(
        &self,
        peer: Option<&str>,
    ) -> Result<Vec<ActiveNode>, EnrollmentError> {
        let connection = self.database.read()?;
        let mut stmt = connection.prepare(ACTIVE_NODES)?;
        let rows = stmt.query_map([peer], active_node)?;
        Ok(rows.collect::<Result<_, _>>()?)
    }

    pub(crate) fn resolve_node(&self, reference: &str) -> Result<NodeResolution, EnrollmentError> {
        let connection = self.database.read()?;
        Ok(resolve_snapshot(&connection, reference)?)
    }

    pub(crate) fn alias(
        &mut self,
        reference: &str,
        action: &AliasAction<'_>,
    ) -> Result<AliasResult, EnrollmentError> {
        let mut writer;
        let reader;
        let tx = match action {
            AliasAction::Show => {
                reader = self.database.read()?;
                reader.unchecked_transaction()?
            }
            _ => {
                writer = self.checked_writer()?;
                Self::begin_write(&mut writer)?
            }
        };
        let id = match resolve(&tx, reference)?.unique() {
            Ok(id) => id,
            Err(error) => return Ok(Err(error)),
        };
        let alias = match *action {
            AliasAction::Show => tx
                .query_row(SELECT_NODE_ALIAS_SQL, [&id], |row| row.get(0))
                .optional()?,
            AliasAction::Set(alias) => {
                if alias_owner(&tx, alias)?.is_some_and(|owner| owner != id) {
                    return Ok(Err(ReferenceError::AliasConflict));
                }
                tx.execute(UPSERT_NODE_ALIAS_SQL, [&id, alias])?;
                Some(alias.to_owned())
            }
            AliasAction::Clear => {
                let Some(alias) = tx
                    .query_row(DELETE_NODE_ALIAS_SQL, [&id], |row| row.get(0))
                    .optional()?
                else {
                    return Ok(Err(ReferenceError::AliasNotFound));
                };
                Some(alias)
            }
        };
        tx.commit()?;
        Ok(Ok((id, alias)))
    }
}
