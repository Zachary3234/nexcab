//! Remote revocation application and local cache invalidation coordination.

use std::sync::{Arc, Mutex};
use std::time::Instant;

use nexcab_protocol::node_message::RelationRevoke;

use crate::directory_sync::DirectorySyncCoordinator;
use crate::enrollment::{Direction, EnrollmentError, EnrollmentStore};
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
    tcp: Option<std::sync::Weak<crate::tcp::forward::TcpCoordinator>>,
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
            tcp: None,
        }
    }
    pub(crate) fn with_tcp(
        mut self,
        tcp: Option<&Arc<crate::tcp::forward::TcpCoordinator>>,
    ) -> Self {
        self.tcp = tcp.map(Arc::downgrade);
        self
    }
}

impl RemoteRevocationHandler for RemoteRevocationApplier {
    fn apply_remote_revoke(
        &self,
        sender: &str,
        revoke: &RelationRevoke,
    ) -> Result<Option<Instant>, EnrollmentError> {
        if revoke.node_id != sender || sender == self.local_node_id {
            return Ok(None);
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
        let tcp = self.tcp.as_ref().and_then(std::sync::Weak::upgrade);
        let tcp_guard = tcp.as_ref().map(|tcp| tcp.lock_admission());
        let coordinator = self.invoke.as_ref().and_then(std::sync::Weak::upgrade);
        let outbound_grace_period = coordinator
            .as_ref()
            .map(|coordinator| coordinator.grace_period());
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
        let removed = stored?;
        if removed.is_empty() {
            return Ok(None);
        }
        // Outbound HTTP calls hold their lease at the remote owner.
        let committed_at = std::time::Instant::now();
        let outbound_deadline = removed
            .iter()
            .any(|record| record.direction == Direction::Outbound)
            .then_some(outbound_grace_period)
            .flatten()
            .map(|grace| committed_at + grace);
        let tcp_deadline = tcp.as_ref().and_then(|tcp| {
            let t0 = outcome
                .as_ref()
                .map(|outcome| tokio::time::Instant::from_std(outcome.t0))
                .unwrap_or_else(tokio::time::Instant::now);
            let ids: Vec<_> = removed
                .iter()
                .flat_map(|record| {
                    if record.direction == Direction::Outbound {
                        return tcp.publish_outbound_revocation_locked(
                            sender,
                            &record.grant_id,
                            t0,
                        );
                    }
                    tcp.publish_inbound_revocation_locked(
                        sender,
                        &record.grant_id,
                        record.epoch,
                        t0,
                    )
                })
                .collect();
            tcp.schedule_captured(&ids, t0)
        });
        drop(tcp_guard);
        let deadline = outcome
            .filter(|outcome| outcome.captured_leases > 0)
            .map(|outcome| outcome.t0 + outcome.grace)
            .into_iter()
            .chain(tcp_deadline)
            .chain(outbound_deadline)
            .max();
        if removed
            .iter()
            .any(|record| record.direction == Direction::Outbound)
        {
            if let Some(coordinator) = &self.directory_sync {
                coordinator.observe_outbound_revocation(sender);
            }
            if let Some(health) = &self.health {
                health.revoke_outbound(sender);
            }
        }
        Ok(deadline)
    }
}
