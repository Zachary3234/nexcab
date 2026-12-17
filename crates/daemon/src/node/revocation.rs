//! Remote revocation application and local cache invalidation coordination.

use std::sync::{Arc, Mutex};
use std::time::Instant;

use nexcab_protocol::node_message::RelationRevoke;

use crate::directory_sync::DirectorySyncCoordinator;
use crate::enrollment::{Direction, EnrollmentStore};
use crate::health::HealthCoordinator;
use crate::invoke::InvocationCoordinator;
use crate::peer::RemoteRevocationHandler;

use super::types::now_secs;

/// Applies received protocol 1.1 `relation.revoke` notifications to the
/// enrollment store and coordinates the in-flight grace period.
pub struct RemoteRevocationApplier {
    local_node_id: String,
    store: Arc<Mutex<EnrollmentStore>>,
    // Weak to avoid an InvocationCoordinator -> PeerManager -> applier cycle.
    invoke: Option<std::sync::Weak<InvocationCoordinator>>,
    directory_sync: Option<Arc<DirectorySyncCoordinator>>,
    health: Option<Arc<HealthCoordinator>>,
}

impl RemoteRevocationApplier {
    /// Creates an applier for the local node.
    pub fn new(
        local_node_id: String,
        store: Arc<Mutex<EnrollmentStore>>,
        invoke: Option<Arc<InvocationCoordinator>>,
        directory_sync: Option<Arc<DirectorySyncCoordinator>>,
        health: Option<Arc<HealthCoordinator>>,
    ) -> Self {
        Self {
            local_node_id,
            store,
            invoke: invoke.map(|coordinator| Arc::downgrade(&coordinator)),
            directory_sync,
            health,
        }
    }
}

impl RemoteRevocationHandler for RemoteRevocationApplier {
    fn apply_remote_revoke(&self, sender: &str, revoke: &RelationRevoke) -> Option<Instant> {
        if revoke.node_id != sender || sender == self.local_node_id {
            return None;
        }
        let grants: Vec<(String, String, String)> = revoke
            .grants
            .iter()
            .map(|grant| {
                (
                    grant.caller.clone(),
                    grant.owner.clone(),
                    grant.grant_id.clone(),
                )
            })
            .collect();
        let coordinator = self.invoke.as_ref().and_then(std::sync::Weak::upgrade);
        let (stored, outcome) = match coordinator {
            Some(coordinator) => coordinator.commit_revocation(sender, || {
                let mut store = self.store.lock().expect("enrollment store");
                let result = store.revoke_grants_from_remote(
                    &self.local_node_id,
                    sender,
                    &grants,
                    now_secs(),
                );
                let pairs = match &result {
                    Ok(removed) => removed
                        .iter()
                        .filter(|record| record.direction == Direction::Inbound)
                        .map(|record| (record.grant_id.clone(), record.epoch))
                        .collect(),
                    Err(_) => Vec::new(),
                };
                (result, pairs)
            }),
            None => {
                let mut store = self.store.lock().expect("enrollment store");
                (
                    store.revoke_grants_from_remote(
                        &self.local_node_id,
                        sender,
                        &grants,
                        now_secs(),
                    ),
                    None,
                )
            }
        };
        let removed = match stored {
            Ok(removed) => removed,
            Err(_) => return None,
        };
        if removed.is_empty() {
            return None;
        }
        let deadline = outcome
            .filter(|outcome| outcome.captured_leases > 0)
            .map(|outcome| outcome.t0 + outcome.grace);
        if removed
            .iter()
            .any(|record| record.direction == Direction::Outbound)
        {
            if let Some(coordinator) = &self.directory_sync {
                let _ = coordinator.revoke_outbound(sender);
            }
            if let Some(health) = &self.health {
                health.revoke_outbound(sender);
            }
        }
        deadline
    }
}
