//! Pure directory snapshot content helpers: shared entries, normalization and digest.

use nexcab_core::{EndpointType as CoreEndpointType, RouteSnapshot, Visibility};
use nexcab_protocol::node_message::{
    DirectoryEntry, DirectoryUpdate, EndpointType, NodeMessage, ServiceStatus, ServiceSummary,
    encode_message,
};
use sha2::{Digest, Sha256};

/// Maps a route snapshot to the shared directory entries.
///
/// Only enabled groups whose effective visibility is `shared` are included.
/// Upstream addresses are never copied into the directory entry.
pub fn shared_entries(snapshot: &RouteSnapshot) -> Vec<DirectoryEntry> {
    let mut entries = Vec::new();
    for (group, entry) in snapshot.iter_entries() {
        if !group.enabled || entry.effective_visibility(group) != Visibility::Shared {
            continue;
        }
        let endpoint_type = match entry.endpoint_type {
            CoreEndpointType::HttpPath => EndpointType::HttpPath,
            CoreEndpointType::TcpPort => EndpointType::TcpPort,
        };
        let endpoint = match entry.endpoint_type {
            CoreEndpointType::HttpPath => entry.endpoint.clone(),
            CoreEndpointType::TcpPort => None,
        };
        entries.push(DirectoryEntry {
            service: ServiceSummary {
                entry_id: entry.entry_id.clone(),
                name: entry.name.clone(),
                endpoint_type,
                endpoint,
                group_id: group.group_id.clone(),
                group_name: group.name.clone(),
            },
            status: ServiceStatus::Unknown,
            last_updated: 0,
        });
    }
    entries.sort_by(|left, right| left.service.entry_id.cmp(&right.service.entry_id));
    entries
}

/// Returns a normalized copy of `update`: entries sorted by entry id and
/// description fields cleared so equal content always hashes identically.
pub fn normalize_update(update: &DirectoryUpdate) -> DirectoryUpdate {
    let mut normalized = update.clone();
    normalized
        .entries
        .sort_by(|left, right| left.service.entry_id.cmp(&right.service.entry_id));
    normalized
}

/// Canonical digest of one directory snapshot content.
///
/// The version and grant id are excluded: they identify delivery of a content
/// version rather than the content itself.
pub fn content_digest(update: &DirectoryUpdate) -> String {
    let normalized = normalize_update(update);
    let canonical = DirectoryUpdate {
        node_id: normalized.node_id,
        node_name: normalized.node_name,
        version: 0,
        entries: normalized.entries,
        grant_id: None,
    };
    let bytes = encode_message(&NodeMessage::DirectoryUpdate(canonical))
        .expect("canonical directory update is always encodable");
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    let digest = hasher.finalize();
    let mut text = String::with_capacity(64);
    for byte in digest {
        text.push_str(&format!("{byte:02x}"));
    }
    text
}
