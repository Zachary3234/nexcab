//! Projection and grant lookups backing health report and view validation.

use std::collections::BTreeSet;

use nexcab_protocol::message::{DirectoryUpdate, NodeMessage, decode_inner_message};
use rusqlite::{Connection, OptionalExtension, params};

use super::types::HealthError;

pub(super) fn current_outbound_grant(
    connection: &Connection,
    peer: &str,
) -> Result<Option<String>, HealthError> {
    let grant: Option<String> = connection
        .query_row(
            "SELECT grant_id FROM relations \
             WHERE peer = ?1 AND direction = 'outbound' AND state = 'active'",
            params![peer],
            |row| row.get(0),
        )
        .optional()?;
    Ok(grant)
}

pub(super) fn current_projection_version(
    connection: &Connection,
    source: &str,
) -> Result<Option<u64>, HealthError> {
    let row: Option<(i64, Vec<u8>)> = connection
        .query_row(
            "SELECT version, snapshot FROM remote_directory_projections \
             WHERE source_node_id = ?1",
            params![source],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .optional()?;
    let Some((version, snapshot)) = row else {
        return Ok(None);
    };
    match decode_inner_message(&snapshot)? {
        NodeMessage::DirectoryUpdate(update) if update.node_id == source => {
            let version = u64::try_from(version).map_err(|_| HealthError::ProjectionCorrupt {
                source: source.to_owned(),
            })?;
            if update.version != version {
                return Err(HealthError::ProjectionCorrupt {
                    source: source.to_owned(),
                });
            }
            Ok(Some(version))
        }
        _ => Err(HealthError::ProjectionCorrupt {
            source: source.to_owned(),
        }),
    }
}

pub(super) fn projection_entry_ids(
    connection: &Connection,
    source: &str,
) -> Result<BTreeSet<String>, HealthError> {
    let snapshot: Option<Vec<u8>> = connection
        .query_row(
            "SELECT snapshot FROM remote_directory_projections WHERE source_node_id = ?1",
            params![source],
            |row| row.get(0),
        )
        .optional()?;
    let Some(snapshot) = snapshot else {
        return Ok(BTreeSet::new());
    };
    let update: DirectoryUpdate = match decode_inner_message(&snapshot)? {
        NodeMessage::DirectoryUpdate(update) => update,
        _ => {
            return Err(HealthError::ProjectionCorrupt {
                source: source.to_owned(),
            });
        }
    };
    Ok(update
        .entries
        .into_iter()
        .map(|entry| entry.service.entry_id)
        .collect())
}
