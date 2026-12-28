//! Generation fencing and SQLite persistence helpers for directory snapshots.

use nexcab_protocol::message::{DirectoryUpdate, NodeMessage};

use crate::storage::decode_snapshot;
use rusqlite::params;

use super::types::{CoordinatorState, DirectorySyncError, PublishedDirectory};

pub(super) fn ensure_generation(
    state: &CoordinatorState,
    peer: &str,
    generation: u64,
) -> Result<(), DirectorySyncError> {
    let Some(fence) = state.peers.get(peer) else {
        return Err(DirectorySyncError::NotReady {
            peer: peer.to_owned(),
        });
    };
    if fence.generation != generation {
        return Err(DirectorySyncError::GenerationMismatch {
            peer: peer.to_owned(),
            expected: fence.generation,
            actual: generation,
        });
    }
    Ok(())
}

pub(super) fn store_watermark(
    tx: &rusqlite::Transaction<'_>,
    source: &str,
    version: u64,
    digest: &str,
) -> Result<(), DirectorySyncError> {
    tx.execute(
        "INSERT INTO remote_directory_watermarks (source_node_id, version, digest) \
         VALUES (?1, ?2, ?3) \
         ON CONFLICT(source_node_id) DO UPDATE SET \
             version = excluded.version, digest = excluded.digest",
        params![source, version as i64, digest],
    )?;
    Ok(())
}

pub(super) fn store_projection(
    tx: &rusqlite::Transaction<'_>,
    source: &str,
    version: u64,
    grant_id: &str,
    normalized: &DirectoryUpdate,
    encoded: &[u8],
) -> Result<(), DirectorySyncError> {
    if normalized.entries.is_empty() {
        // An empty snapshot clears the visible projection while the watermark
        // and digest are retained by `store_watermark`.
        tx.execute(
            "DELETE FROM remote_directory_projections WHERE source_node_id = ?1",
            params![source],
        )?;
        return Ok(());
    }
    tx.execute(
        "INSERT INTO remote_directory_projections \
             (source_node_id, node_name, version, grant_id, snapshot) \
         VALUES (?1, ?2, ?3, ?4, ?5) \
         ON CONFLICT(source_node_id) DO UPDATE SET \
             node_name = excluded.node_name, \
             version = excluded.version, \
             grant_id = excluded.grant_id, \
             snapshot = excluded.snapshot",
        params![
            source,
            normalized.node_name,
            version as i64,
            grant_id,
            encoded
        ],
    )?;
    Ok(())
}

pub(super) fn decode_publication(
    node_id: &str,
    version: i64,
    digest: String,
    snapshot: Vec<u8>,
) -> Result<PublishedDirectory, DirectorySyncError> {
    let version = u64::try_from(version).map_err(|_| DirectorySyncError::InvalidVersion {
        version: version as u64,
    })?;
    let message = decode_snapshot(&snapshot)?;
    let NodeMessage::DirectoryUpdate(update) = message else {
        return Err(DirectorySyncError::ProjectionCorrupt {
            source: node_id.to_owned(),
        });
    };
    if update.node_id != node_id || update.version != version {
        return Err(DirectorySyncError::ProjectionCorrupt {
            source: node_id.to_owned(),
        });
    }
    Ok(PublishedDirectory {
        node_id: node_id.to_owned(),
        version,
        digest,
        snapshot: update,
    })
}
