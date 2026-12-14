//! Gateway route source bridging the immutable service registry with the HTTP
//! gateway's [`SnapshotProvider`].
//!
//! The source follows the `RouteChangeConsumer` contract: the first read calls
//! `sync_latest`, later reads drain hints with `try_recv`, compare versions,
//! ignore stale versions, and then call `sync_latest` again to recover commits
//! whose hints were dropped by a full queue. If the notification receiver is
//! absent or closed, the source still reads the latest published snapshot
//! directly from the registry. The forwarding path never touches SQLite.

use std::fmt;
use std::sync::{Arc, Mutex, RwLock};

use nexcab_core::RouteSnapshot;
use nexcab_gateway::SnapshotProvider;

use crate::services::{RouteChangeConsumer, ServiceRegistry};

struct ConsumerState {
    consumer: Option<RouteChangeConsumer>,
    initialized: bool,
}

/// Snapshot provider backed by a [`ServiceRegistry`] and an optional route
/// change consumer.
pub struct RegistryRouteSource {
    registry: Arc<ServiceRegistry>,
    state: Mutex<ConsumerState>,
    cached: RwLock<Option<Arc<RouteSnapshot>>>,
}

impl fmt::Debug for RegistryRouteSource {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("RegistryRouteSource")
            .field("snapshot_version", &self.registry.snapshot_version())
            .field("has_consumer", &self.has_consumer())
            .finish_non_exhaustive()
    }
}

impl RegistryRouteSource {
    /// Creates a route source from a registry and an optional notification
    /// consumer.
    ///
    /// Passing `None` models a closed or unavailable notification receiver:
    /// commits still publish snapshots and the source reads them directly.
    pub fn new(registry: Arc<ServiceRegistry>, consumer: Option<RouteChangeConsumer>) -> Self {
        Self {
            registry,
            state: Mutex::new(ConsumerState {
                consumer,
                initialized: false,
            }),
            cached: RwLock::new(None),
        }
    }

    /// Returns the registry used by this source.
    pub fn registry(&self) -> &Arc<ServiceRegistry> {
        &self.registry
    }

    /// Returns whether a notification consumer is still attached.
    pub fn has_consumer(&self) -> bool {
        match self.state.lock() {
            Ok(state) => state.consumer.is_some(),
            Err(poisoned) => poisoned.into_inner().consumer.is_some(),
        }
    }

    /// Returns the most recently observed immutable snapshot.
    pub fn cached_snapshot(&self) -> Option<Arc<RouteSnapshot>> {
        match self.cached.read() {
            Ok(snapshot) => snapshot.clone(),
            Err(poisoned) => poisoned.into_inner().clone(),
        }
    }

    /// Refreshes from the consumer/registry and returns the latest snapshot.
    pub fn refresh(&self) -> Arc<RouteSnapshot> {
        let mut state = match self.state.lock() {
            Ok(state) => state,
            Err(poisoned) => poisoned.into_inner(),
        };
        if state.consumer.is_none() {
            let latest = self.registry.current_snapshot();
            drop(state);
            self.store_cached(&latest);
            return latest;
        }

        let initialized = state.initialized;
        let latest = if !initialized {
            state.initialized = true;
            let consumer = state
                .consumer
                .as_ref()
                .expect("consumer presence was checked");
            consumer.sync_latest(&self.registry)
        } else {
            let mut candidate = self
                .cached_snapshot()
                .unwrap_or_else(|| self.registry.current_snapshot());
            {
                let consumer = state
                    .consumer
                    .as_ref()
                    .expect("consumer presence was checked");
                while let Some(notification) = consumer.try_recv() {
                    if notification.version() > candidate.version() {
                        candidate = notification.snapshot;
                    }
                }
                // Recovery after draining hints: reconcile with the latest
                // published snapshot so dropped `queue_full` hints cannot leave
                // the gateway on an older route table.
                let synced = consumer.sync_latest(&self.registry);
                if synced.version() >= candidate.version() {
                    candidate = synced;
                }
            }
            candidate
        };
        drop(state);
        self.store_cached(&latest);
        latest
    }

    fn store_cached(&self, snapshot: &Arc<RouteSnapshot>) {
        match self.cached.write() {
            Ok(mut slot) => *slot = Some(Arc::clone(snapshot)),
            Err(poisoned) => *poisoned.into_inner() = Some(Arc::clone(snapshot)),
        }
    }
}

impl SnapshotProvider for RegistryRouteSource {
    fn snapshot(&self) -> Arc<RouteSnapshot> {
        self.refresh()
    }
}
