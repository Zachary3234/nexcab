//! Directory snapshot and health report exchange on a Ready session.

use std::sync::Arc;

use nexcab_protocol::node_message::NodeMessage;
use tokio::io::AsyncWriteExt;
use tokio::sync::mpsc;

use crate::directory_sync::{
    ApplyOutcome, DirectorySyncCoordinator, DirectorySyncError, retry_sqlite_until,
};
use crate::health::HealthCoordinator;
use crate::session::{DispatchedSession, read_node_message, write_node_message};

use super::config::DIRECTORY_SYNC_TIMEOUT;
use super::driver::DriverEvent;

/// Spawns an authorised full directory pull for the current Ready generation.
///
/// Used on Ready and when a health report advertises a future directory
/// version; the pull response is applied through the generation-fenced
/// `apply_snapshot` path.
pub(super) async fn spawn_directory_pull(
    dispatched: &DispatchedSession,
    coordinator: &Arc<DirectorySyncCoordinator>,
    peer_id: &str,
    generation: u64,
    events_tx: &mpsc::Sender<DriverEvent>,
    tasks: &mut tokio::task::JoinSet<Result<(), DirectorySyncError>>,
) {
    let deadline = tokio::time::Instant::now() + DIRECTORY_SYNC_TIMEOUT;
    // Open the stream before spawning: the task owns it and can retry even
    // when the first grant lookup encounters a database writer.
    let Ok(Ok(mut stream)) = tokio::time::timeout_at(deadline, dispatched.open_stream()).await
    else {
        return;
    };
    let coord = Arc::clone(coordinator);
    let peer = peer_id.to_owned();
    let events = events_tx.clone();
    tasks.spawn(async move {
        let Some(grant_id) =
            retry_sqlite_until(deadline, || coord.active_outbound_grant(&peer)).await?
        else {
            return Ok(());
        };
        let request = NodeMessage::DirectorySync(nexcab_protocol::node_message::DirectorySync {
            grant_id: Some(grant_id.clone()),
        });
        if !matches!(
            tokio::time::timeout_at(deadline, write_node_message(&mut stream, &request)).await,
            Ok(Ok(()))
        ) {
            return Ok(());
        }
        let response = tokio::time::timeout_at(deadline, read_node_message(&mut stream)).await;
        let _ = tokio::time::timeout_at(deadline, stream.shutdown()).await;
        let Ok(Ok(Some((NodeMessage::DirectoryUpdate(update), _)))) = response else {
            return Ok(());
        };
        if let ApplyOutcome::OwnerRollback {
            local_version,
            received_version,
            ..
        } = coord
            .apply_snapshot_until(&peer, generation, &grant_id, &update, deadline)
            .await?
        {
            let _ = events
                .send(DriverEvent::DirectoryRollback {
                    generation,
                    local_version,
                    received_version,
                })
                .await;
        }
        Ok(())
    });
}

/// Sends one owner health report to an authorised direct consumer.
///
/// The report binds to the current publication version and the active inbound
/// grant for `peer_id`; `report_seq` strictly increases within one generation
/// and directory version and resets when the version changes.
pub(super) async fn send_health_report(
    dispatched: &DispatchedSession,
    directory_sync: &DirectorySyncCoordinator,
    health: &HealthCoordinator,
    peer_id: &str,
    sequence: &mut (u64, u64),
) {
    if !directory_sync.publication_available() {
        return;
    }
    let Ok(Some(grant_id)) = directory_sync.active_inbound_grant(peer_id) else {
        return;
    };
    let Ok(Some(publication)) = directory_sync.local_publication() else {
        return;
    };
    let version = publication.snapshot.version;
    if sequence.0 != version {
        *sequence = (version, 0);
    }
    sequence.1 = sequence.1.saturating_add(1);
    let entry_ids: Vec<String> = publication
        .snapshot
        .entries
        .iter()
        .map(|entry| entry.service.entry_id.clone())
        .collect();
    let report = health.build_report(
        directory_sync.local_node_id(),
        version,
        &grant_id,
        sequence.1,
        &entry_ids,
    );
    if let Ok(mut stream) = dispatched.open_health_report_stream(&report).await {
        let _ = stream.flush().await;
        let _ = stream.shutdown().await;
    }
}

/// Pushes the current local publication to the peer as a full snapshot bound
/// to the active inbound grant.
///
/// Called after a new publication version is persisted; the consumer applies it
/// only on the current generation with a matching outbound grant.
pub(super) async fn push_directory_snapshot(
    dispatched: &DispatchedSession,
    coordinator: &DirectorySyncCoordinator,
    peer_id: &str,
) {
    if !coordinator.publication_available() {
        return;
    }
    let Ok(Some(grant_id)) = coordinator.active_inbound_grant(peer_id) else {
        return;
    };
    let Ok(Some(publication)) = coordinator.local_publication() else {
        return;
    };
    let mut update = publication.snapshot;
    update.grant_id = Some(grant_id);
    let Ok(mut stream) = dispatched.open_directory_update_stream(&update).await else {
        return;
    };
    let _ = stream.flush().await;
    let _ = stream.shutdown().await;
}

/// Sanitized operator diagnostic for an owner directory version rollback.
///
/// Contains only the peer node id and the two versions: no grant ids, tokens,
/// service upstream addresses or private service details.
pub(super) fn directory_rollback_line(
    peer_id: &str,
    local_version: u64,
    received_version: u64,
) -> String {
    format!(
        "peer {peer_id} directory_version_rollback local_watermark={local_version} received={received_version} action=manual_recovery_required cached_projection=offline_unroutable"
    )
}
