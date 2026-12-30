//! Remote revocation application and local cache invalidation coordination.

use std::sync::{Arc, Mutex};
use std::time::Instant;

use nexcab_protocol::message::RelationRevoke;

use crate::directory_sync::DirectorySyncCoordinator;
use crate::enrollment::{Direction, EnrollmentError, EnrollmentStore, RelationRecord};
use crate::health::HealthCoordinator;
use crate::invoke::InvocationCoordinator;
use crate::peer::RemoteRevocationHandler;
use crate::storage::scheduler::retry;

use super::types::now_secs;

/// Applies received protocol 1.0 `relation.revoke` notifications to the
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
        self.transition(sender, false, |store, removed| {
            *removed = store.revoke_grants_from_remote(
                &self.local_node_id,
                sender,
                &grants,
                now_secs(),
            )?;
            Ok(())
        })
        .map(|(_, deadline)| deadline)
    }
}

impl RemoteRevocationApplier {
    /// Use the same lock order and retirement boundary for replacement
    /// during enrollment as for an explicit remote revocation.
    pub(super) fn transition<T>(
        &self,
        sender: &str,
        repeated: bool,
        apply: impl FnOnce(&mut EnrollmentStore, &mut Vec<RelationRecord>) -> Result<T, EnrollmentError>,
    ) -> Result<(T, Option<Instant>), EnrollmentError> {
        let tcp = self.tcp.as_ref().and_then(std::sync::Weak::upgrade);
        let tcp_guard = tcp.as_ref().map(|tcp| tcp.lock_admission());
        let coordinator = self.invoke.as_ref().and_then(std::sync::Weak::upgrade);
        let outbound_grace_period = coordinator
            .as_ref()
            .map(|coordinator| coordinator.grace_period());
        let commit = || {
            let mut removed = Vec::new();
            let result = match retry::lock(&self.store, repeated) {
                Ok(mut store) => apply(&mut store, &mut removed),
                Err(error) => Err(error.into()),
            };
            let pairs = removed
                .iter()
                .filter(|record| record.direction == Direction::Inbound)
                .map(|record| (record.grant_id.clone(), record.epoch))
                .collect();
            ((result, removed), pairs)
        };
        let ((stored, removed), outcome) = match coordinator {
            Some(coordinator) => coordinator.commit_revocation(sender, commit),
            None => (commit().0, None),
        };
        // The callback only fills removed after a successful COMMIT. Even a
        // terminal operation result can carry a committed edge transition.
        if removed.is_empty() {
            return stored.map(|result| (result, None));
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
        let deadline = outcome
            .filter(|outcome| outcome.captured_leases > 0)
            .map(|outcome| outcome.t0 + outcome.grace)
            .into_iter()
            .chain(tcp_deadline)
            .chain(outbound_deadline)
            .max();
        for record in removed
            .iter()
            .filter(|record| record.direction == Direction::Outbound)
        {
            if let Some(coordinator) = &self.directory_sync {
                coordinator.observe_outbound_revocation(sender, &record.grant_id);
            }
            if let Some(health) = &self.health {
                health.retire_grant(sender, &record.grant_id);
            }
        }
        // Publish the cache invalidation before a new snapshot can enter
        // with a replacement grant for the same Ready generation.
        drop(tcp_guard);
        stored.map(|result| (result, deadline))
    }
}
