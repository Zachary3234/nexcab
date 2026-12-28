//! Production mapping adapters and owned local connection tasks.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
#[cfg(test)]
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use rusqlite::Connection;
use tokio::sync::Semaphore;
use tokio::task::JoinSet;

use super::forward::TcpCoordinator;
use super::listener::{
    AllocationError, AllocationOutcome, AllocationSource, BoundLoopback, ConnectionGate,
    ConnectionSink, DirectoryListeners, ListenerRegistry, LoopbackBinder, MappingKey,
    RevokeOutcome,
};
use super::management::{TcpMappingCommand, TcpMappingCommandFailure};
use super::mapping::{
    self, AutoAllocation, MappingCommandError, MappingCommandOutcome, MappingDb, RowOutcome,
    TcpMapping, TcpMappingError,
};
use crate::config::TcpPool;
use crate::storage::StorageError;
use crate::storage::scheduler::{self, Database, Refusal, Role, Scheduler};

impl mapping::PortBinder for LoopbackBinder {
    type Handle = BoundLoopback;
    fn bind_loopback(&mut self, port: u16) -> Result<Self::Handle, mapping::PortBindFailure> {
        self.bind(port).map_err(|error| {
            if error.is_port_in_use() {
                mapping::PortBindFailure::InUse
            } else {
                mapping::PortBindFailure::Failed
            }
        })
    }
}

/// Serial owner of the mapping database and binding operations.
pub(crate) struct Allocator {
    database: Database,
    binder: LoopbackBinder,
    pool: TcpPool,
}

fn error(error: impl std::fmt::Display) -> AllocationError {
    AllocationError::new(error.to_string())
}
// The listener adapter exposes a string-only error. Use this marker only
// for a typed scheduler refusal, and verify the scheduler state at the worker.
const SCHEDULING_CLOSED: &str = "TCP database access cancelled during shutdown";

fn allocation_refusal(failure: StorageError) -> AllocationError {
    if scheduler::refusal(&failure) == Some(Refusal::Closed) {
        AllocationError::new(SCHEDULING_CLOSED)
    } else {
        error(failure)
    }
}

fn mapping_refusal(failure: StorageError) -> TcpMappingError {
    TcpMappingError::Preconditions(failure.to_string())
}

fn invalidation_failure(outcome: &RevokeOutcome, incomplete: &str) -> Option<AllocationError> {
    // A real batch failure or incomplete cleanup for another reason keeps
    // priority if shutdown happens during the same refresh.
    if let Some(failure) = outcome
        .errors
        .iter()
        .find(|failure| failure.message != SCHEDULING_CLOSED)
    {
        return Some(failure.clone());
    }
    if outcome.pending_cleanup.is_empty() {
        return outcome.errors.first().cloned();
    }
    let cancelled = outcome.pending_cleanup.iter().all(|key| {
        outcome
            .failed
            .iter()
            .any(|(failed, failure)| failed == key && failure.message == SCHEDULING_CLOSED)
    });
    Some(if cancelled {
        AllocationError::new(SCHEDULING_CLOSED)
    } else {
        error(incomplete)
    })
}

fn now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as i64
}
fn allocation(value: AutoAllocation<BoundLoopback>) -> AllocationOutcome {
    match value {
        AutoAllocation::Bound { handle, .. } => AllocationOutcome::Bound { handle },
        AutoAllocation::Unchanged { .. } => AllocationOutcome::Unchanged,
        AutoAllocation::Unbound { .. } | AutoAllocation::Removed { .. } => {
            AllocationOutcome::Unbound
        }
    }
}
fn rows(values: Vec<RowOutcome<BoundLoopback>>) -> Vec<(MappingKey, AllocationOutcome)> {
    values
        .into_iter()
        .map(|value| match value {
            RowOutcome::Bound { mapping, handle } => (
                MappingKey::new(mapping.source_node_id, mapping.entry_id),
                AllocationOutcome::Bound { handle },
            ),
            RowOutcome::Unbound { mapping } => (
                MappingKey::new(mapping.source_node_id, mapping.entry_id),
                AllocationOutcome::Unbound,
            ),
            RowOutcome::Failed {
                source_node_id,
                entry_id,
                error: failure,
            } => (
                MappingKey::new(source_node_id, entry_id),
                AllocationOutcome::Failed {
                    error: error(failure),
                },
            ),
        })
        .collect()
}
impl Allocator {
    pub(crate) fn scheduler(&self) -> &Arc<Scheduler> {
        self.database.scheduler()
    }

    fn desired(&mut self) -> Result<Vec<MappingKey>, AllocationError> {
        use crate::storage::decode_snapshot;
        use nexcab_protocol::message::{EndpointType as WireEndpointType, NodeMessage};
        let snapshots = {
            let access = self.database.read().map_err(allocation_refusal)?;
            let mut statement = access.prepare("SELECT p.source_node_id, p.snapshot, p.grant_id FROM remote_directory_projections p JOIN relations r ON r.peer = p.source_node_id AND r.direction = 'outbound' AND r.state = 'active' AND r.grant_id = p.grant_id").map_err(error)?;
            let snapshots = statement
                .query_map([], |row| {
                    Ok((
                        row.get::<_, String>(0)?,
                        row.get::<_, Vec<u8>>(1)?,
                        row.get::<_, String>(2)?,
                    ))
                })
                .map_err(error)?;
            snapshots.collect::<Result<Vec<_>, _>>().map_err(error)?
        };
        let mut desired = Vec::new();
        let mut expected_sources = Vec::new();
        for (source, bytes, grant) in snapshots {
            let NodeMessage::DirectoryUpdate(update) = decode_snapshot(&bytes).map_err(error)?
            else {
                return Err(error("invalid directory projection"));
            };
            if update.node_id != source {
                return Err(error("directory source mismatch"));
            }
            expected_sources.push((source.clone(), bytes, grant));
            desired.extend(
                update
                    .entries
                    .into_iter()
                    .filter(|entry| entry.service.endpoint_type == WireEndpointType::TcpPort)
                    .map(|entry| MappingKey::new(source.clone(), entry.service.entry_id)),
            );
        }
        let access = self.database.write().map_err(allocation_refusal)?;
        access.check().map_err(allocation_refusal)?;
        access.execute_batch("DELETE FROM temp.tcp_expected_keys; DELETE FROM temp.tcp_expected_sources; INSERT OR IGNORE INTO temp.tcp_fence_enabled VALUES (1);").map_err(error)?;
        for (source, snapshot, grant) in expected_sources {
            access
                .execute(
                    "INSERT INTO temp.tcp_expected_sources VALUES (?1, ?2, ?3)",
                    rusqlite::params![source, snapshot, grant],
                )
                .map_err(error)?;
        }
        for key in &desired {
            access
                .execute(
                    "INSERT INTO temp.tcp_expected_keys VALUES (?1, ?2)",
                    rusqlite::params![key.source_node_id, key.entry_id],
                )
                .map_err(error)?;
        }
        Ok(desired)
    }
    fn trim(&mut self, desired: &[MappingKey]) -> Result<(), AllocationError> {
        for row in self.all_mappings()? {
            let key = MappingKey::new(row.source_node_id, row.entry_id);
            if !desired.contains(&key) {
                self.remove_mapping(&key)?;
            }
        }
        Ok(())
    }
    pub(crate) fn attached(
        connection: Connection,
        pool: TcpPool,
        scheduler: &Arc<Scheduler>,
    ) -> Self {
        Self {
            database: Database::new(connection, scheduler, Role::Mapping),
            binder: LoopbackBinder,
            pool,
        }
    }

    #[cfg(test)]
    pub(crate) fn open(path: &Path, pool: TcpPool) -> Result<Self, AllocationError> {
        let (connection, _) = crate::storage::open_tcp_mapping_database(path).map_err(error)?;
        Ok(Self::attached(connection, pool, &Arc::default()))
    }

    fn all_mappings(&self) -> Result<Vec<TcpMapping>, AllocationError> {
        let access = self.database.read().map_err(allocation_refusal)?;
        mapping::load_all_mappings(&access).map_err(error)
    }

    fn allocation<T>(
        &mut self,
        operation: impl FnOnce(
            &mut MappingDb<'_>,
            &mut LoopbackBinder,
            TcpPool,
        ) -> Result<T, TcpMappingError>,
    ) -> Result<T, AllocationError> {
        let mut database = MappingDb::scheduled(&mut self.database);
        operation(&mut database, &mut self.binder, self.pool).map_err(|failure| {
            if database.refused_closed() {
                AllocationError::new(SCHEDULING_CLOSED)
            } else {
                error(failure)
            }
        })
    }
}
impl AllocationSource for Allocator {
    fn allocate(&mut self, key: &MappingKey) -> Result<AllocationOutcome, AllocationError> {
        self.allocation(|database, binder, pool| {
            mapping::allocate_auto_with(
                database,
                binder,
                pool,
                &key.source_node_id,
                &key.entry_id,
                now(),
            )
        })
        .map(allocation)
    }

    fn rebind(&mut self, key: &MappingKey) -> Result<AllocationOutcome, AllocationError> {
        self.allocation(|database, binder, pool| {
            mapping::rebind_mapping_with(
                database,
                binder,
                pool,
                &key.source_node_id,
                &key.entry_id,
                now(),
            )
        })
        .map(allocation)
    }

    fn restore_all(&mut self) -> Result<Vec<(MappingKey, AllocationOutcome)>, AllocationError> {
        self.allocation(|database, binder, pool| {
            mapping::restore_all_with(database, binder, pool, now())
        })
        .map(rows)
    }

    fn retry_unallocated(
        &mut self,
    ) -> Result<Vec<(MappingKey, AllocationOutcome)>, AllocationError> {
        self.allocation(|database, binder, pool| {
            mapping::retry_unallocated_with(database, binder, pool, now())
        })
        .map(rows)
    }

    fn retry_keys(
        &mut self,
        keys: &[MappingKey],
    ) -> Result<Vec<(MappingKey, AllocationOutcome)>, AllocationError> {
        let targets: Vec<(String, String)> = keys
            .iter()
            .map(|key| (key.source_node_id.clone(), key.entry_id.clone()))
            .collect();
        self.allocation(|database, binder, pool| {
            mapping::retry_unallocated_keys_with(database, binder, pool, &targets, now())
        })
        .map(rows)
    }

    fn remove_mapping(&mut self, key: &MappingKey) -> Result<bool, AllocationError> {
        self.allocation(|database, _, _| {
            mapping::remove_mapping_with(database, &key.source_node_id, &key.entry_id)
        })
    }

    fn reserved_port(&self, key: &MappingKey) -> Result<Option<u16>, AllocationError> {
        let access = self.database.read().map_err(allocation_refusal)?;
        mapping::load_mapping(&access, &key.source_node_id, &key.entry_id)
            .map(|row| row.and_then(|row| row.assigned_port))
            .map_err(error)
    }
}

impl Allocator {
    /// Read-only full listing; never binds, allocates or retries.
    pub(crate) fn list_mappings(&self) -> Result<Vec<TcpMapping>, TcpMappingError> {
        let access = self.database.read().map_err(mapping_refusal)?;
        mapping::load_all_mappings(&access)
    }
    /// Read-only single-row lookup; never binds, allocates or retries.
    pub(crate) fn lookup_mapping(
        &self,
        source_node_id: &str,
        entry_id: &str,
    ) -> Result<Option<TcpMapping>, TcpMappingError> {
        let access = self.database.read().map_err(mapping_refusal)?;
        mapping::load_mapping(&access, source_node_id, entry_id)
    }
    /// Manual port assignment: binds the port, commits the row, and hands
    /// back the fresh handle for the caller to install.
    pub(crate) fn set_manual_port(
        &mut self,
        source_node_id: &str,
        entry_id: &str,
        port: u16,
        listener_bound: bool,
    ) -> Result<MappingCommandOutcome<BoundLoopback>, MappingCommandError> {
        mapping::set_manual_port_with(
            &mut MappingDb::scheduled(&mut self.database),
            &mut self.binder,
            source_node_id,
            entry_id,
            port,
            now(),
            listener_bound,
        )
    }
    /// Restore automatic allocation: keeps an in-pool bound port or rebinds
    /// from the pool, and hands back the fresh handle for the caller.
    pub(crate) fn restore_auto(
        &mut self,
        source_node_id: &str,
        entry_id: &str,
        listener_bound: bool,
    ) -> Result<MappingCommandOutcome<BoundLoopback>, MappingCommandError> {
        mapping::restore_auto_with(
            &mut MappingDb::scheduled(&mut self.database),
            &mut self.binder,
            self.pool,
            source_node_id,
            entry_id,
            now(),
            listener_bound,
        )
    }
}

struct Connections {
    coordinator: Arc<TcpCoordinator>,
    active: Arc<Mutex<BTreeMap<MappingKey, (u64, u64)>>>,
    stopped: AtomicBool,
    capacity: Arc<Semaphore>,
    tasks: Mutex<JoinSet<()>>,
    runtime: tokio::runtime::Handle,
}
impl ConnectionGate for Connections {
    fn admit(&self, key: &MappingKey) -> bool {
        !self.stopped.load(Ordering::Acquire)
            && self
                .active
                .lock()
                .is_ok_and(|active| active.contains_key(key))
    }
}
impl ConnectionSink for Connections {
    fn accept(&self, key: MappingKey, stream: tokio::net::TcpStream, _peer: std::net::SocketAddr) {
        let Ok(permit) = Arc::clone(&self.capacity).try_acquire_owned() else {
            return;
        };
        let mut tasks = self.tasks.lock().expect("tcp tasks");
        while tasks.try_join_next().is_some() {}
        if self.stopped.load(Ordering::Acquire) {
            return;
        }
        let coordinator = Arc::clone(&self.coordinator);
        let expected = self
            .active
            .lock()
            .expect("tcp active mappings")
            .get(&key)
            .copied();
        let Some(expected) = expected else {
            return;
        };
        tasks.spawn_on(
            async move {
                let _permit = permit;
                coordinator
                    .serve_local_connection_at_revision(
                        key.source_node_id,
                        key.entry_id,
                        expected,
                        stream,
                    )
                    .await;
            },
            &self.runtime,
        );
    }
}

/// Owns listeners, their persistent allocator and every accepted connection.
pub(crate) struct TcpRuntime {
    pub(crate) allocator: Allocator,
    pub(crate) listeners: DirectoryListeners,
    connections: Arc<Connections>,
    diagnostics: VecDeque<(MappingKey, AllocationError)>,
    grace_stop: tokio::sync::watch::Sender<bool>,
    grace_task: Option<tokio::task::JoinHandle<()>>,
    invalidations: BTreeMap<String, u64>,
    entry_invalidations: BTreeMap<MappingKey, u64>,
    stop_task: Option<tokio::task::JoinHandle<()>>,
}
impl TcpRuntime {
    #[cfg(test)]
    pub(crate) async fn start(
        path: &Path,
        pool: TcpPool,
        coordinator: Arc<TcpCoordinator>,
    ) -> Result<Self, AllocationError> {
        Self::start_on(
            Allocator::open(path, pool)?,
            coordinator,
            tokio::runtime::Handle::current(),
            None,
        )
        .await
    }

    #[cfg(test)]
    async fn start_with_allocator(
        allocator: Allocator,
        coordinator: Arc<TcpCoordinator>,
    ) -> Result<Self, AllocationError> {
        Self::start_on(
            allocator,
            coordinator,
            tokio::runtime::Handle::current(),
            None,
        )
        .await
    }

    async fn start_on(
        allocator: Allocator,
        coordinator: Arc<TcpCoordinator>,
        grace_runtime: tokio::runtime::Handle,
        shutdown: Option<tokio::sync::watch::Receiver<bool>>,
    ) -> Result<Self, AllocationError> {
        let capacity = coordinator.limits().global_in_flight;
        let connections = Arc::new(Connections {
            coordinator,
            active: Arc::new(Mutex::new(BTreeMap::new())),
            stopped: AtomicBool::new(false),
            capacity: Arc::new(Semaphore::new(capacity)),
            tasks: Mutex::new(JoinSet::new()),
            runtime: grace_runtime.clone(),
        });
        let registry = ListenerRegistry::with_runtime(connections.clone(), grace_runtime.clone());
        registry.attach_sink(connections.clone());
        let mut service = Self {
            allocator,
            listeners: DirectoryListeners::with_registry(registry),
            connections,
            diagnostics: VecDeque::new(),
            grace_stop: tokio::sync::watch::channel(false).0,
            grace_task: None,
            invalidations: BTreeMap::new(),
            entry_invalidations: BTreeMap::new(),
            stop_task: None,
        };
        if let Some(mut shutdown) = shutdown {
            let registry = service.listeners.registry_handle();
            let connections = Arc::clone(&service.connections);
            let mut internal = service.grace_stop.subscribe();
            service.stop_task = Some(grace_runtime.spawn(async move {
                if !*shutdown.borrow() && !*internal.borrow() {
                    tokio::select! { _ = shutdown.changed() => {}, _ = internal.changed() => {} }
                }
                connections.stopped.store(true, Ordering::Release);
                connections.capacity.close();
                registry.shutdown().await;
                let mut tasks = std::mem::take(&mut *connections.tasks.lock().expect("tcp tasks"));
                tasks.abort_all();
                while tasks.join_next().await.is_some() {}
            }));
        }
        let mut stop = service.grace_stop.subscribe();
        let coordinator = Arc::clone(&service.connections.coordinator);
        let mut changes = coordinator.subscribe_grace();
        service.grace_task = Some(grace_runtime.spawn(async move {
            loop {
                if *stop.borrow() {
                    break;
                }
                coordinator.cancel_expired_grace();
                let next = coordinator.next_grace_deadline();
                tokio::select! {
                    biased;
                    _ = stop.changed() => break,
                    changed = changes.changed() => { if changed.is_err() { break; } }
                    _ = async {
                        match next {
                            Some(deadline) => tokio::time::sleep_until(deadline).await,
                            None => std::future::pending::<()>().await,
                        }
                    } => coordinator.cancel_expired_grace(),
                }
            }
        }));
        let initialized = async {
            let source_revisions = service.connections.coordinator.invalidated_sources();
            let entry_revisions = service.connections.coordinator.invalidated_entries();
            let desired = service.allocator.desired()?;
            service
                .invalidate_sources(&source_revisions, &entry_revisions)
                .await?;
            service.allocator.trim(&desired)?;
            let stamps: BTreeMap<_, _> = desired
                .iter()
                .map(|key| {
                    (
                        key.clone(),
                        (
                            source_revisions
                                .get(&key.source_node_id)
                                .copied()
                                .unwrap_or(0),
                            entry_revisions.get(key).copied().unwrap_or(0),
                        ),
                    )
                })
                .collect();
            let restored = service.listeners.restore(&mut service.allocator).await?;
            for (key, _) in &restored.installed {
                if let Some(stamp) = stamps.get(key) {
                    service
                        .connections
                        .active
                        .lock()
                        .expect("tcp active mappings")
                        .insert(key.clone(), *stamp);
                }
            }
            let attempted = restored
                .installed
                .iter()
                .map(|(key, _)| key.clone())
                .chain(restored.unbound.iter().cloned())
                .chain(restored.failed.iter().map(|(key, _)| key.clone()))
                .collect();
            service.record_failures(restored.failed);
            service.refresh_skipping(attempted).await?;
            Ok::<(), AllocationError>(())
        }
        .await;
        if let Err(error) = initialized {
            service.shutdown().await;
            return Err(error);
        }
        Ok(service)
    }
    fn record_failures(&mut self, failures: Vec<(MappingKey, AllocationError)>) {
        for (key, mut failure) in failures {
            // Keep diagnostic memory bounded independently of directory size.
            failure.message = failure.message.chars().take(256).collect();
            if self.diagnostics.len() == 64 {
                self.diagnostics.pop_front();
            }
            self.diagnostics.push_back((key, failure));
        }
    }
    async fn invalidate_sources(
        &mut self,
        sources: &BTreeMap<String, u64>,
        entries: &BTreeMap<MappingKey, u64>,
    ) -> Result<(), AllocationError> {
        for (source, revision) in sources.clone() {
            if self.invalidations.get(&source) == Some(&revision) {
                continue;
            }
            self.connections
                .active
                .lock()
                .expect("tcp active mappings")
                .retain(|key, _| key.source_node_id != source);
            let outcome = self
                .listeners
                .retire_source(&source, &mut self.allocator)
                .await;
            // Retry rows can lose a concurrent projection fence without
            // invalidating successful cleanup of this source or entry.
            let failure = invalidation_failure(&outcome, "TCP revocation cleanup incomplete");
            self.record_failures(outcome.failed);
            if let Some(failure) = failure {
                return Err(failure);
            }
            // Startup can contain persisted rows not yet known to listeners.
            for row in self.allocator.all_mappings()? {
                if row.source_node_id == source {
                    self.allocator
                        .remove_mapping(&MappingKey::new(row.source_node_id, row.entry_id))?;
                }
            }
            self.invalidations.insert(source, revision);
        }
        for (key, revision) in entries.clone() {
            if self.entry_invalidations.get(&key) == Some(&revision) {
                continue;
            }
            self.connections
                .active
                .lock()
                .expect("tcp active mappings")
                .remove(&key);
            let outcome = self.listeners.retire_entry(&key, &mut self.allocator).await;
            // Retry rows can lose a concurrent projection fence without
            // invalidating successful cleanup of this source or entry.
            let failure = invalidation_failure(&outcome, "TCP entry cleanup incomplete");
            self.record_failures(outcome.failed);
            if let Some(failure) = failure {
                return Err(failure);
            }
            self.allocator.remove_mapping(&key)?;
            self.entry_invalidations.insert(key, revision);
        }
        Ok(())
    }

    pub(crate) async fn refresh(&mut self) -> Result<(), AllocationError> {
        self.refresh_skipping(BTreeSet::new()).await
    }

    async fn refresh_skipping(
        &mut self,
        attempted: BTreeSet<MappingKey>,
    ) -> Result<(), AllocationError> {
        let source_revisions = self.connections.coordinator.invalidated_sources();
        let entry_revisions = self.connections.coordinator.invalidated_entries();
        let desired = self.allocator.desired()?;
        self.invalidate_sources(&source_revisions, &entry_revisions)
            .await?;
        let stamps: BTreeMap<_, _> = desired
            .iter()
            .map(|key| {
                (
                    key.clone(),
                    (
                        source_revisions
                            .get(&key.source_node_id)
                            .copied()
                            .unwrap_or(0),
                        entry_revisions.get(key).copied().unwrap_or(0),
                    ),
                )
            })
            .collect();
        // Remove admission before asynchronous listener cleanup begins.
        self.connections
            .active
            .lock()
            .expect("tcp active mappings")
            .retain(|key, _| desired.contains(key));
        let outcome = self
            .listeners
            .apply_snapshot_skipping(&desired, &mut self.allocator, attempted)
            .await;
        let mut active = self.connections.active.lock().expect("tcp active mappings");
        for row in self
            .listeners
            .known_mappings()
            .into_iter()
            .filter(|row| row.port.is_some())
        {
            if let Some(stamp) = stamps.get(&row.key) {
                active.entry(row.key).or_insert(*stamp);
            }
        }
        drop(active);
        self.record_failures(outcome.failed);
        if let Some(failure) = outcome.errors.into_iter().next() {
            return Err(failure);
        }
        Ok(())
    }
    #[cfg(test)]
    pub(crate) fn grace_task_id(&self) -> Option<tokio::task::Id> {
        self.grace_task.as_ref().map(tokio::task::JoinHandle::id)
    }

    /// Admits the given keys with the current directory revision stamps, the
    /// same stamps a directory refresh would record for them.
    ///
    /// Management commands install listeners without waiting for the next
    /// directory refresh, so the admission gate must learn about freshly
    /// listened keys immediately; otherwise new local connections are
    /// rejected until a later refresh re-populates the gate. Keys that are
    /// no longer desired are not admitted; the next refresh releases them.
    fn admit_listened_keys(&mut self, keys: &[MappingKey]) -> Result<(), AllocationError> {
        if keys.is_empty() {
            return Ok(());
        }
        let source_revisions = self.connections.coordinator.invalidated_sources();
        let entry_revisions = self.connections.coordinator.invalidated_entries();
        let desired = self.allocator.desired()?;
        let mut active = self.connections.active.lock().expect("tcp active mappings");
        for key in keys {
            if !desired.contains(key) {
                continue;
            }
            active.insert(
                key.clone(),
                (
                    source_revisions
                        .get(&key.source_node_id)
                        .copied()
                        .unwrap_or(0),
                    entry_revisions.get(key).copied().unwrap_or(0),
                ),
            );
        }
        Ok(())
    }

    /// Runs the post-command bounded retry pass and immediately admits the
    /// keys whose listeners it installed.
    async fn retry_and_admit_listeners(&mut self) {
        let outcome = self
            .listeners
            .retry_listener_less(&mut self.allocator)
            .await;
        let keys: Vec<MappingKey> = outcome.installed.into_iter().map(|(key, _)| key).collect();
        // A failed admission read leaves the keys un-admitted until the next
        // directory refresh re-populates the gate; the triggering command
        // already succeeded.
        let _ = self.admit_listened_keys(&keys);
    }

    /// Executes one management command sent over the bounded channel and
    /// answers its reply exactly once.
    ///
    /// Query commands are read-only SQLite operations: they never trigger a
    /// refresh, never create or modify listeners and never trigger an
    /// allocation retry. Mutation commands run the bind-before-transaction
    /// mapping operation; after a commit the new listener is installed
    /// first and the old one stopped and awaited, then one bounded retry
    /// pass runs over known `unallocated` rows. `Err` is returned only for
    /// fatal mapping-worker failures (a post-commit listener replacement
    /// failure); all other failures travel through the command reply.
    pub(crate) async fn run_mapping_command(
        &mut self,
        command: TcpMappingCommand,
    ) -> Result<(), String> {
        match command {
            TcpMappingCommand::List { reply } => {
                let result = self
                    .allocator
                    .list_mappings()
                    .map_err(|failure| TcpMappingCommandFailure::Operation(failure.into()));
                let _ = reply.send(result);
                Ok(())
            }
            TcpMappingCommand::Lookup {
                source_node_id,
                entry_id,
                reply,
            } => {
                let result = self
                    .allocator
                    .lookup_mapping(&source_node_id, &entry_id)
                    .map_err(|failure| TcpMappingCommandFailure::Operation(failure.into()));
                let _ = reply.send(result);
                Ok(())
            }
            TcpMappingCommand::SetPort {
                source_node_id,
                entry_id,
                port,
                reply,
            } => {
                self.run_set_port(source_node_id, entry_id, port, reply)
                    .await
            }
            TcpMappingCommand::SetAuto {
                source_node_id,
                entry_id,
                reply,
            } => self.run_set_auto(source_node_id, entry_id, reply).await,
        }
    }

    async fn run_set_port(
        &mut self,
        source_node_id: String,
        entry_id: String,
        port: u16,
        reply: std::sync::mpsc::Sender<Result<TcpMapping, TcpMappingCommandFailure>>,
    ) -> Result<(), String> {
        let key = MappingKey::new(source_node_id.clone(), entry_id.clone());
        let listener_bound = self.listeners.registry().active_port(&key).is_some();
        let outcome =
            self.allocator
                .set_manual_port(&source_node_id, &entry_id, port, listener_bound);
        let mut succeeded = false;
        match outcome {
            Ok(MappingCommandOutcome::Rebound { mapping, handle }) => {
                // The row is committed: install the new listener first, then
                // stop the old one and await its release.
                if let Err(failure) = self.listeners.replace_listener(key.clone(), handle).await {
                    // A post-commit listener failure is fatal for the
                    // mapping worker; report the committed row best effort.
                    let _ = reply.send(Ok(mapping));
                    return Err(failure.message);
                }
                // The admission gate must know the freshly listened key
                // before the reply, so a client that connects immediately
                // after the command is not rejected.
                let _ = self.admit_listened_keys(std::slice::from_ref(&key));
                let _ = reply.send(Ok(mapping));
                succeeded = true;
            }
            Ok(MappingCommandOutcome::KeptListener { mapping })
            | Ok(MappingCommandOutcome::Unchanged { mapping }) => {
                let _ = reply.send(Ok(mapping));
                succeeded = true;
            }
            Err(failure) => {
                let _ = reply.send(Err(TcpMappingCommandFailure::Operation(failure)));
            }
        }
        if succeeded {
            // One bounded retry pass over known `unallocated` rows after
            // every successful manual command.
            self.retry_and_admit_listeners().await;
        }
        Ok(())
    }

    async fn run_set_auto(
        &mut self,
        source_node_id: String,
        entry_id: String,
        reply: std::sync::mpsc::Sender<Result<TcpMapping, TcpMappingCommandFailure>>,
    ) -> Result<(), String> {
        let key = MappingKey::new(source_node_id.clone(), entry_id.clone());
        let listener_bound = self.listeners.registry().active_port(&key).is_some();
        let outcome = self
            .allocator
            .restore_auto(&source_node_id, &entry_id, listener_bound);
        let mut succeeded = false;
        match outcome {
            Ok(MappingCommandOutcome::Rebound { mapping, handle }) => {
                // The row is committed: install the new listener first, then
                // stop the old one and await its release, releasing the old
                // port.
                if let Err(failure) = self.listeners.replace_listener(key.clone(), handle).await {
                    let _ = reply.send(Ok(mapping));
                    return Err(failure.message);
                }
                // The admission gate must know the freshly listened key
                // before the reply, so a client that connects immediately
                // after the command is not rejected.
                let _ = self.admit_listened_keys(std::slice::from_ref(&key));
                let _ = reply.send(Ok(mapping));
                succeeded = true;
            }
            Ok(MappingCommandOutcome::KeptListener { mapping })
            | Ok(MappingCommandOutcome::Unchanged { mapping }) => {
                let _ = reply.send(Ok(mapping));
                succeeded = true;
            }
            Err(failure) => {
                let _ = reply.send(Err(TcpMappingCommandFailure::Operation(failure)));
            }
        }
        if succeeded {
            self.retry_and_admit_listeners().await;
        }
        Ok(())
    }

    pub(crate) async fn shutdown(&mut self) {
        self.grace_stop.send_replace(true);
        if let Some(task) = self.stop_task.take() {
            let _ = task.await;
        }
        self.connections.stopped.store(true, Ordering::Release);
        self.connections.capacity.close();
        self.listeners.shutdown().await;
        // No sink can append a task after this flag and mutex handoff.
        let mut tasks = std::mem::take(&mut *self.connections.tasks.lock().expect("tcp tasks"));
        tasks.abort_all();
        while tasks.join_next().await.is_some() {}
        self.grace_stop.send_replace(true);
        if let Some(task) = self.grace_task.take() {
            let _ = task.await;
        }
    }
}

impl Drop for TcpRuntime {
    fn drop(&mut self) {
        if let Some(task) = self.grace_task.take() {
            task.abort();
        }
        if let Some(task) = self.stop_task.take() {
            task.abort();
        }
    }
}

/// Dedicated owner of synchronous mapping work. The node runtime only sends
/// coalesced notifications and awaits completion; it never executes SQLite or
/// pool scans. A blocked worker stays owned until its actual thread is joined.
pub(crate) struct MappingWorker {
    scheduler: Arc<Scheduler>,
    refresh: tokio::sync::watch::Sender<u64>,
    stop: tokio::sync::watch::Sender<bool>,
    ready: tokio::sync::watch::Receiver<Option<Result<(), String>>>,
    done: tokio::sync::watch::Receiver<Option<Result<(), String>>>,
    join: Option<std::thread::JoinHandle<()>>,
}

enum MappingWorkerFailure {
    Refresh(AllocationError),
    Command(String),
}

fn scheduler_cancelled(scheduler: &Scheduler, failure: &AllocationError) -> bool {
    failure.message == SCHEDULING_CLOSED && scheduler.check() == Err(Refusal::Closed)
}

async fn wait_for_worker_stop(
    commands: &mut tokio::sync::mpsc::Receiver<TcpMappingCommand>,
    stop: &mut tokio::sync::watch::Receiver<bool>,
) {
    commands.close();
    while commands.try_recv().is_ok() {}
    if !*stop.borrow() {
        let _ = stop.changed().await;
    }
}

impl MappingWorker {
    #[cfg(test)]
    pub(crate) fn spawn_with_commands(
        path: std::path::PathBuf,
        pool: TcpPool,
        coordinator: Arc<TcpCoordinator>,
        commands: tokio::sync::mpsc::Receiver<TcpMappingCommand>,
    ) -> Result<Self, String> {
        let allocator = Allocator::open(&path, pool).map_err(|failure| failure.to_string())?;
        Self::spawn(allocator, coordinator, commands)
    }

    /// Spawns the worker with a bounded management command channel receiver.
    ///
    /// The main loop selects in the order stop > command > refresh: a stop
    /// request always wins, management commands are answered before the next
    /// directory refresh, and refresh keeps its existing coalescing and
    /// error semantics. When the worker stops or is dropped, unanswered
    /// commands fail with an error (their reply senders are dropped) without
    /// blocking exit.
    pub(crate) fn spawn(
        allocator: Allocator,
        coordinator: Arc<TcpCoordinator>,
        mut commands: tokio::sync::mpsc::Receiver<TcpMappingCommand>,
    ) -> Result<Self, String> {
        let owner = Arc::clone(allocator.scheduler());
        let scheduler = Arc::clone(&owner);
        let grace_runtime = tokio::runtime::Handle::current();
        let (refresh, mut refresh_rx) = tokio::sync::watch::channel(0_u64);
        let (stop, mut stop_rx) = tokio::sync::watch::channel(false);
        let (ready_tx, ready) = tokio::sync::watch::channel(None);
        let (done_tx, done) = tokio::sync::watch::channel(None);
        let join = std::thread::Builder::new()
            .name("nexcab-tcp-mapping".into())
            .spawn(move || {
                let result = (|| {
                    let runtime = tokio::runtime::Builder::new_current_thread()
                        .enable_all()
                        .build()
                        .map_err(|failure| failure.to_string())?;
                    runtime.block_on(async {
                        let started = TcpRuntime::start_on(
                            allocator,
                            coordinator,
                            grace_runtime,
                            Some(stop_rx.clone()),
                        ).await;
                        let mut service = match started {
                            Ok(service) => service,
                            Err(failure) if scheduler_cancelled(&scheduler, &failure) => {
                                ready_tx.send_replace(Some(Err(failure.to_string())));
                                wait_for_worker_stop(&mut commands, &mut stop_rx).await;
                                return Ok(());
                            }
                            Err(failure) => return Err(failure.to_string()),
                        };
                        if let Err(reason) = scheduler.check() {
                            service.shutdown().await;
                            return Err(reason.to_string());
                        }
                        ready_tx.send_replace(Some(Ok(())));
                        // Once every sender is gone the command branch is
                        // dropped; refreshing must keep working.
                        let mut commands_open = true;
                        let result = loop {
                            if *stop_rx.borrow() {
                                break Ok(());
                            }
                            if scheduler.check() == Err(Refusal::Closed) {
                                wait_for_worker_stop(&mut commands, &mut stop_rx).await;
                                break Ok(());
                            }
                            if commands_open {
                                tokio::select! {
                                    biased;
                                    _ = stop_rx.changed() => break Ok(()),
                                    command = commands.recv() => match command {
                                        Some(command) => {
                                            if let Err(failure) =
                                                service.run_mapping_command(command).await
                                            {
                                                break Err(MappingWorkerFailure::Command(failure));
                                            }
                                            // A continuously ready command queue must not
                                            // starve coalesced directory updates.
                                            if !*stop_rx.borrow() && refresh_rx.has_changed().unwrap_or(false) {
                                                refresh_rx.borrow_and_update();
                                                if let Err(failure) = service.refresh().await {
                                                    break Err(MappingWorkerFailure::Refresh(failure));
                                                }
                                            }
                                        }
                                        None => commands_open = false,
                                    },
                                    changed = refresh_rx.changed() => {
                                        if changed.is_err() { break Ok(()); }
                                        if let Err(failure) = service.refresh().await {
                                            break Err(MappingWorkerFailure::Refresh(failure));
                                        }
                                    }
                                }
                            } else {
                                tokio::select! {
                                    biased;
                                    _ = stop_rx.changed() => break Ok(()),
                                    changed = refresh_rx.changed() => {
                                        if changed.is_err() { break Ok(()); }
                                        if let Err(failure) = service.refresh().await {
                                            break Err(MappingWorkerFailure::Refresh(failure));
                                        }
                                    }
                                }
                            }
                        };
                        let result = match result {
                            Err(MappingWorkerFailure::Refresh(failure)) if scheduler_cancelled(&scheduler, &failure) => {
                                wait_for_worker_stop(&mut commands, &mut stop_rx).await;
                                Ok(())
                            }
                            Err(MappingWorkerFailure::Refresh(failure)) => Err(failure.to_string()),
                            Err(MappingWorkerFailure::Command(failure)) => Err(failure),
                            Ok(()) => Ok(()),
                        };
                        service.shutdown().await;
                        result
                    })
                })();
                if ready_tx.borrow().is_none() {
                    ready_tx.send_replace(Some(result.clone()));
                }
                done_tx.send_replace(Some(result));
            })
            .map_err(|failure| format!("TCP mapping thread spawn: {failure}"))?;
        Ok(Self {
            scheduler: owner,
            refresh,
            stop,
            ready,
            done,
            join: Some(join),
        })
    }

    pub(crate) async fn ready(&mut self) -> Result<(), String> {
        loop {
            if let Some(result) = self.ready.borrow().clone() {
                return result;
            }
            self.ready
                .changed()
                .await
                .map_err(|_| "TCP mapping startup thread ended".to_owned())?;
        }
    }

    pub(crate) fn refresh(&self) {
        self.refresh
            .send_modify(|revision| *revision = revision.wrapping_add(1));
    }

    pub(crate) async fn completion(&mut self) -> Result<(), String> {
        loop {
            if let Some(result) = self.done.borrow().clone() {
                return result;
            }
            self.done
                .changed()
                .await
                .map_err(|_| "TCP mapping thread ended unexpectedly".to_owned())?;
        }
    }

    pub(crate) fn request_stop(&self) {
        if self.ready.borrow().is_none() {
            self.scheduler.close();
        }
        self.stop.send_replace(true);
    }

    pub(crate) async fn shutdown(&mut self) -> Result<(), String> {
        self.request_stop();
        let result = self.completion().await;
        if let Some(join) = self.join.take() {
            // Completion is sent just before thread exit. Never block the node
            // executor in join, including panic unwinding and runtime drop.
            while !join.is_finished() {
                tokio::time::sleep(std::time::Duration::from_millis(1)).await;
            }
            join.join()
                .map_err(|_| "TCP mapping thread panicked".to_owned())?;
        }
        result
    }
}

impl Drop for MappingWorker {
    fn drop(&mut self) {
        self.request_stop();
        // Production always calls shutdown and keeps this owner alive while
        // waiting. Do not turn an accidental abandoned handle into success.
        if !std::thread::panicking() {
            debug_assert!(self.join.is_none(), "TCP mapping thread was not joined");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use nexcab_protocol::message::{
        DirectoryEntry, DirectoryUpdate, EndpointType, ServiceStatus, ServiceSummary,
    };
    use rusqlite::params;
    use tokio::io::AsyncReadExt;

    struct Fixture {
        _temp: tempfile::TempDir,
        path: std::path::PathBuf,
        directory: Arc<crate::directory_sync::DirectorySyncCoordinator>,
        coordinator: Arc<TcpCoordinator>,
    }
    impl Fixture {
        fn new() -> Self {
            let temp = tempfile::tempdir().unwrap();
            let path = temp.path().join("tcp.sqlite");
            let services = temp.path().join("services");
            std::fs::create_dir(&services).unwrap();
            crate::storage::create_database(
                &path,
                "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            )
            .unwrap();
            let (registry, _) = crate::services::ServiceRegistry::open(services, 8).unwrap();
            let directory = Arc::new(
                crate::directory_sync::DirectorySyncCoordinator::open(
                    &path,
                    "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                )
                .unwrap(),
            );
            let coordinator = Arc::new(TcpCoordinator::new(
                "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                directory.clone(),
                Arc::new(registry),
            ));
            Self {
                _temp: temp,
                path,
                directory,
                coordinator,
            }
        }
        fn publish(&self) {
            let connection = Connection::open(&self.path).unwrap();
            connection.execute("INSERT INTO relations (peer,direction,state,epoch,grant_id,operation_id) VALUES ('bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb','outbound','active',1,'cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc','operation')", []).unwrap();
            self.directory.on_session_ready(
                "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
                1,
            );
            self.directory
                .apply_snapshot(
                    "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
                    1,
                    "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc",
                    &DirectoryUpdate {
                        node_id: "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
                            .into(),
                        node_name:
                            "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
                                .into(),
                        version: 1,
                        grant_id: Some(
                            "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"
                                .into(),
                        ),
                        entries: vec![DirectoryEntry {
                            service: ServiceSummary {
                                entry_id: "tcp".into(),
                                name: "TCP".into(),
                                endpoint_type: EndpointType::TcpPort,
                                endpoint: None,
                                group_id: "group".into(),
                                group_name: "Group".into(),
                            },
                            status: ServiceStatus::Unknown,
                            last_updated: 0,
                        }],
                    },
                )
                .unwrap();
        }
        fn pool(&self) -> TcpPool {
            static NEXT: std::sync::atomic::AtomicU16 = std::sync::atomic::AtomicU16::new(35_000);
            for _ in 0..1000 {
                let port = NEXT.fetch_add(32, Ordering::Relaxed);
                if let Ok(bound) = super::super::listener::bind_loopback(port) {
                    bound.release();
                    return TcpPool {
                        start: port,
                        end: port,
                    };
                }
            }
            panic!("no free loopback port");
        }
    }

    struct StartupRestoreFixture {
        _fixture: Fixture,
        outside: Connection,
        allocator: Allocator,
        before: Vec<TcpMapping>,
    }

    impl StartupRestoreFixture {
        fn locked() -> Self {
            let fixture = Fixture::new();
            fixture.publish();
            let source = "b".repeat(64);
            let mut snapshot = fixture.directory.projection(&source).unwrap().unwrap();
            let grant = "c".repeat(64);
            snapshot.grant_id = Some(grant.clone());
            snapshot.version = 2;
            let mut second = snapshot.entries[0].clone();
            second.service.entry_id = "tcp-second".to_owned();
            snapshot.entries.push(second);
            fixture
                .directory
                .apply_snapshot(&source, 1, &grant, &snapshot)
                .unwrap();

            let pool = fixture.pool();
            let other_port = fixture.pool().start;
            let (mut mapping_connection, _) =
                crate::storage::open_tcp_mapping_database(&fixture.path).unwrap();
            let before: Vec<_> = [("tcp", pool.start), ("tcp-second", other_port)]
                .into_iter()
                .map(|(entry, port)| TcpMapping {
                    source_node_id: source.clone(),
                    entry_id: entry.to_owned(),
                    assigned_port: Some(port),
                    mode: mapping::MappingMode::Auto,
                    state: mapping::MappingState::Conflict,
                    last_error: Some(mapping::ERROR_PORT_IN_USE.to_owned()),
                    updated_at: 17,
                })
                .collect();
            for row in &before {
                mapping::upsert_mapping(&mut mapping_connection, row).unwrap();
            }

            // Add the observer after the component preflight checked the production schema.
            let outside = Connection::open(&fixture.path).unwrap();
            outside
                .execute_batch(
                    "CREATE TABLE startup_mapping_writes (entry TEXT NOT NULL);
                 CREATE TRIGGER observe_startup_mapping_writes AFTER UPDATE ON tcp_mappings
                 BEGIN INSERT INTO startup_mapping_writes VALUES (NEW.entry_id); END;
                 BEGIN IMMEDIATE;",
                )
                .unwrap();
            let allocator = Allocator::attached(mapping_connection, pool, &Arc::default());
            Self {
                _fixture: fixture,
                outside,
                allocator,
                before,
            }
        }

        fn spawn(self) -> (MappingWorker, StartupRestoreObserver) {
            let Self {
                _fixture: fixture,
                outside,
                mut allocator,
                before,
            } = self;
            let first_busy = allocator.database.observe_mapping_begin_busy();
            let (_handle, commands) = super::super::management::command_channel();
            let worker =
                MappingWorker::spawn(allocator, fixture.coordinator.clone(), commands).unwrap();
            (
                worker,
                StartupRestoreObserver {
                    _fixture: fixture,
                    outside,
                    before,
                    first_busy,
                },
            )
        }
    }

    struct StartupRestoreObserver {
        _fixture: Fixture,
        outside: Connection,
        before: Vec<TcpMapping>,
        first_busy: tokio::sync::oneshot::Receiver<std::time::Instant>,
    }

    impl StartupRestoreObserver {
        async fn observe_busy_candidate(
            &mut self,
            deadline: std::time::Instant,
        ) -> Result<(), String> {
            let port = self.before[0].assigned_port.unwrap();
            tokio::time::timeout(std::time::Duration::from_millis(500), async {
                let busy_at = (&mut self.first_busy).await.map_err(|failure| {
                    format!("first mapping BEGIN BUSY notification: {failure}")
                })?;
                if busy_at >= deadline {
                    return Err(format!(
                        "first mapping BEGIN BUSY at {busy_at:?}, deadline {deadline:?}"
                    ));
                }

                // The first write tries BEGIN only after the port bind attempt.
                // Check the real candidate once, without probing before it can exist.
                tokio::net::TcpStream::connect(("127.0.0.1", port))
                    .await
                    .map_err(|failure| {
                        format!("first candidate port {port} after BEGIN BUSY: {failure}")
                    })?;
                Ok(())
            })
            .await
            .map_err(|failure| {
                format!("waiting for first mapping BEGIN BUSY and candidate port {port}: {failure}")
            })?
        }

        fn commits(&self) -> rusqlite::Result<Vec<String>> {
            let mut statement = self
                .outside
                .prepare("SELECT entry FROM startup_mapping_writes ORDER BY rowid")?;
            let rows = statement.query_map([], |row| row.get(0))?;
            rows.collect()
        }

        fn unlock(&self) {
            self.outside.execute_batch("ROLLBACK").unwrap();
        }

        fn assert_ports_released(&self) {
            for row in &self.before {
                super::super::listener::bind_loopback(row.assigned_port.unwrap())
                    .expect("startup candidate port released")
                    .release();
            }
        }
    }

    #[tokio::test]
    async fn startup_mapping_restore_stop_cancels_busy_begin_before_unlock() {
        use std::time::{Duration, Instant};

        let fixture = StartupRestoreFixture::locked();
        let scheduler = Arc::clone(fixture.allocator.database.scheduler());
        let deadline = Instant::now() + Duration::from_secs(3);
        let _startup = scheduler.startup(deadline);
        let (mut worker, mut observer) = fixture.spawn();
        let candidate = observer.observe_busy_candidate(deadline).await;
        tokio::time::sleep(Duration::from_millis(25)).await;
        worker.request_stop();
        let stopped = tokio::time::timeout(Duration::from_millis(350), worker.shutdown()).await;

        // Always release the outside writer and join even on a regression so
        // the observed late writes can be checked without leaking a worker.
        observer.unlock();
        if stopped.is_err() {
            let _ = tokio::time::timeout(Duration::from_secs(2), worker.shutdown())
                .await
                .expect("worker joins after holder unlock");
        }
        let commits = observer.commits().unwrap();
        observer.assert_ports_released();
        assert!(
            stopped.is_ok(),
            "stop left BEGIN waiting for the outside writer; commits after unlock: {commits:?}"
        );
        let ready = worker.ready().await;
        assert!(
            candidate.is_ok(),
            "first candidate: {candidate:?}; readiness: {ready:?}"
        );
        assert_eq!(
            ready.as_ref().map_err(String::as_str),
            Err(SCHEDULING_CLOSED)
        );
        assert!(commits.is_empty(), "cancelled startup changed mapping rows");
        assert_eq!(
            mapping::load_all_mappings(&observer.outside).unwrap(),
            observer.before
        );
    }

    #[tokio::test]
    async fn startup_mapping_restore_deadline_applies_to_all_persisted_rows() {
        use std::time::{Duration, Instant};

        let fixture = StartupRestoreFixture::locked();
        let deadline = Instant::now() + Duration::from_millis(700);
        let scheduler = Arc::clone(fixture.allocator.database.scheduler());
        let _startup = scheduler.startup(deadline);
        let (mut worker, mut observer) = fixture.spawn();
        let candidate = observer.observe_busy_candidate(deadline).await;
        let ready = tokio::time::timeout_at(
            (deadline + Duration::from_millis(250)).into(),
            worker.ready(),
        )
        .await;

        // Both persisted rows are present under the same lock. A fresh wait
        // budget for the second row would miss the shared startup deadline.
        observer.unlock();
        let _ = tokio::time::timeout(Duration::from_secs(2), worker.shutdown())
            .await
            .expect("worker joins");
        let commits = observer.commits().unwrap();
        observer.assert_ports_released();
        assert!(
            candidate.is_ok(),
            "first candidate: {candidate:?}; readiness: {ready:?}"
        );
        let expired = allocation_refusal(Refusal::Expired.into()).to_string();
        assert!(
            matches!(ready, Ok(Err(ref reason)) if reason == &expired),
            "startup did not reject readiness at the shared deadline: {ready:?}; commits after unlock: {commits:?}"
        );
        assert!(commits.is_empty(), "expired startup changed mapping rows");
        assert_eq!(
            mapping::load_all_mappings(&observer.outside).unwrap(),
            observer.before
        );
    }

    #[tokio::test]
    async fn startup_mapping_restore_unlock_before_deadline_commits_each_row_once() {
        use std::time::{Duration, Instant};

        let fixture = StartupRestoreFixture::locked();
        let deadline = Instant::now() + Duration::from_secs(2);
        let scheduler = Arc::clone(fixture.allocator.database.scheduler());
        let startup = scheduler.startup(deadline);
        let (mut worker, mut observer) = fixture.spawn();
        let candidate = observer.observe_busy_candidate(deadline).await;
        observer.unlock();
        let ready = tokio::time::timeout_at(deadline.into(), worker.ready()).await;
        let accepted = matches!(ready, Ok(Ok(()))).then(|| startup.accept());
        let commits = observer.commits();
        let rows = mapping::load_all_mappings(&observer.outside);
        let stopped = tokio::time::timeout(Duration::from_secs(1), worker.shutdown()).await;

        assert!(
            candidate.is_ok(),
            "first candidate: {candidate:?}; readiness: {ready:?}"
        );
        ready.unwrap().unwrap();
        accepted.unwrap().unwrap();
        stopped.unwrap().unwrap();
        observer.assert_ports_released();
        assert_eq!(commits.unwrap(), ["tcp", "tcp-second"]);
        let rows = rows.unwrap();
        assert_eq!(rows.len(), observer.before.len());
        for (row, before) in rows.iter().zip(&observer.before) {
            assert_eq!(row.assigned_port, before.assigned_port);
            assert_eq!(row.state, mapping::MappingState::Active);
            assert!(row.last_error.is_none());
        }
    }

    #[tokio::test]
    async fn production_restore_retains_port_and_stop_releases_listener_and_connections() {
        let fixture = Fixture::new();
        fixture.publish();
        let pool = fixture.pool();
        let key = MappingKey::new(
            "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
            "tcp",
        );
        let mut runtime = TcpRuntime::start(&fixture.path, pool, fixture.coordinator.clone())
            .await
            .unwrap();
        assert_eq!(runtime.listeners.known_port(&key), Some(Some(pool.start)));
        let mut client = tokio::net::TcpStream::connect(("127.0.0.1", pool.start))
            .await
            .unwrap();
        // A real listener reaches the sink, but the unnegotiated coordinator
        // refuses the connection before opening a channel or reading payload.
        assert_eq!(
            tokio::time::timeout(std::time::Duration::from_secs(1), client.read(&mut [0]))
                .await
                .unwrap()
                .unwrap(),
            0
        );
        runtime.shutdown().await;
        assert!(runtime.connections.tasks.lock().unwrap().is_empty());
        let rebound = super::super::listener::bind_loopback(pool.start).unwrap();
        rebound.release();
        drop(runtime);
        let mut restored = TcpRuntime::start(&fixture.path, pool, fixture.coordinator.clone())
            .await
            .unwrap();
        assert_eq!(restored.listeners.known_port(&key), Some(Some(pool.start)));
        restored.shutdown().await;
    }

    #[tokio::test]
    async fn production_trim_and_committed_revocation_remove_persistent_mapping() {
        let fixture = Fixture::new();
        let pool = fixture.pool();
        let stale = MappingKey::new("stale", "gone");
        let mut allocator = Allocator::open(&fixture.path, pool).unwrap();
        drop(allocator.allocate(&stale).unwrap());
        drop(allocator);
        let mut runtime = TcpRuntime::start(&fixture.path, pool, fixture.coordinator.clone())
            .await
            .unwrap();
        assert!(runtime.allocator.list_mappings().unwrap().is_empty());
        fixture.publish();
        runtime.refresh().await.unwrap();
        assert_eq!(runtime.listeners.known_mappings().len(), 1);
        let mut events = fixture.directory.subscribe_projection();
        let connection = Connection::open(&fixture.path).unwrap();
        connection
            .execute(
                "UPDATE relations SET state = 'revoked' WHERE peer = ?1",
                params!["bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"],
            )
            .unwrap();
        fixture
            .directory
            .revoke_outbound("bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb")
            .unwrap();
        assert!(events.has_changed().unwrap());
        events.borrow_and_update();
        runtime.refresh().await.unwrap();
        assert!(runtime.listeners.known_mappings().is_empty());
        assert!(runtime.allocator.list_mappings().unwrap().is_empty());
        let rebound = super::super::listener::bind_loopback(pool.start).unwrap();
        rebound.release();
        runtime.shutdown().await;
    }
    #[tokio::test]
    async fn production_startup_attempts_persisted_unallocated_mapping_once() {
        let fixture = Fixture::new();
        fixture.publish();
        let pool = fixture.pool();
        let blocked = super::super::listener::bind_loopback(pool.start).unwrap();
        let source = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
        let mut allocator = Allocator::open(&fixture.path, pool).unwrap();
        assert!(matches!(
            allocator.allocate(&MappingKey::new(source, "tcp")).unwrap(),
            AllocationOutcome::Unbound
        ));
        allocator.database.write().unwrap().execute_batch("CREATE TABLE allocation_attempts (count INTEGER NOT NULL); INSERT INTO allocation_attempts VALUES (0); CREATE TRIGGER count_mapping_attempt AFTER UPDATE ON tcp_mappings BEGIN UPDATE allocation_attempts SET count=count+1; END;").unwrap();
        let mut runtime = TcpRuntime::start_with_allocator(allocator, fixture.coordinator.clone())
            .await
            .unwrap();
        let attempts: i64 = runtime
            .allocator
            .database
            .read()
            .unwrap()
            .query_row("SELECT count FROM allocation_attempts", [], |row| {
                row.get(0)
            })
            .unwrap();
        assert_eq!(
            attempts, 1,
            "startup must not retry the same unallocated row twice"
        );
        runtime.shutdown().await;
        blocked.release();
    }

    #[tokio::test]
    async fn production_invalidation_does_not_consume_a_later_revision() {
        let fixture = Fixture::new();
        fixture
            .directory
            .attach_tcp(&fixture.coordinator)
            .expect("attach TCP");
        fixture.publish();
        let pool = fixture.pool();
        let source = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
        let grant = "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc";
        let mut runtime = TcpRuntime::start(&fixture.path, pool, fixture.coordinator.clone())
            .await
            .unwrap();
        let sources = fixture.coordinator.invalidated_sources();
        let entries = fixture.coordinator.invalidated_entries();
        let mut update = fixture.directory.projection(source).unwrap().unwrap();
        update.grant_id = Some(grant.into());
        let original = update.entries.clone();
        update.version = 2;
        update.entries.clear();
        fixture
            .directory
            .apply_snapshot(source, 1, grant, &update)
            .unwrap();
        update.version = 3;
        update.entries = original;
        fixture
            .directory
            .apply_snapshot(source, 1, grant, &update)
            .unwrap();
        runtime
            .invalidate_sources(&sources, &entries)
            .await
            .unwrap();
        let key = MappingKey::new(source, "tcp");
        assert_ne!(
            runtime.entry_invalidations.get(&key),
            fixture.coordinator.invalidated_entries().get(&key)
        );
        runtime.refresh().await.unwrap();
        let expected = fixture.coordinator.mapping_revision(source, "tcp");
        assert_eq!(
            runtime.connections.active.lock().unwrap().get(&key),
            Some(&expected)
        );
        runtime.shutdown().await;
    }

    #[tokio::test]
    async fn production_entry_removal_retries_waiting_sibling_with_current_fence() {
        let fixture = Fixture::new();
        fixture
            .directory
            .attach_tcp(&fixture.coordinator)
            .expect("attach TCP");
        fixture.publish();
        let source = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
        let grant = "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc";
        let mut update = fixture.directory.projection(source).unwrap().unwrap();
        update.grant_id = Some(grant.into());
        update.version = 2;
        let mut waiting = update.entries[0].clone();
        waiting.service.entry_id = "waiting".into();
        update.entries.push(waiting);
        fixture
            .directory
            .apply_snapshot(source, 1, grant, &update)
            .unwrap();
        let pool = fixture.pool();
        let mut runtime = TcpRuntime::start(&fixture.path, pool, fixture.coordinator.clone())
            .await
            .unwrap();
        let removed = MappingKey::new(source, "tcp");
        let retained = MappingKey::new(source, "waiting");
        assert_eq!(
            runtime.listeners.known_port(&removed),
            Some(Some(pool.start))
        );
        assert_eq!(runtime.listeners.known_port(&retained), Some(None));
        update.version = 3;
        update
            .entries
            .retain(|entry| entry.service.entry_id == "waiting");
        fixture
            .directory
            .apply_snapshot(source, 1, grant, &update)
            .unwrap();
        runtime.refresh().await.unwrap();
        assert_eq!(runtime.listeners.known_port(&removed), None);
        assert_eq!(
            runtime.listeners.known_port(&retained),
            Some(Some(pool.start))
        );
        assert!(runtime.diagnostics.is_empty());
        runtime.shutdown().await;
    }

    #[tokio::test]
    async fn production_batch_failure_keeps_successfully_restored_listener() {
        let fixture = Fixture::new();
        fixture.publish();
        let source = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
        let grant = "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc";
        let mut update = fixture.directory.projection(source).unwrap().unwrap();
        update.grant_id = Some(grant.into());
        update.version = 2;
        let mut bad = update.entries[0].clone();
        bad.service.entry_id = "bad".into();
        update.entries.push(bad);
        fixture
            .directory
            .apply_snapshot(source, 1, grant, &update)
            .unwrap();
        let mut pool = fixture.pool();
        pool.end = pool.start + 16;
        let mut allocator = Allocator::open(&fixture.path, pool).unwrap();
        drop(allocator.allocate(&MappingKey::new(source, "bad")).unwrap());
        drop(allocator.allocate(&MappingKey::new(source, "tcp")).unwrap());
        let good_port = allocator
            .reserved_port(&MappingKey::new(source, "tcp"))
            .unwrap()
            .unwrap();
        allocator.database.write().unwrap().execute_batch("CREATE TRIGGER fail_bad_restore BEFORE UPDATE ON tcp_mappings WHEN NEW.entry_id = 'bad' BEGIN SELECT RAISE(ABORT, 'injected row failure'); END;").unwrap();
        let mut runtime = TcpRuntime::start_with_allocator(allocator, fixture.coordinator.clone())
            .await
            .unwrap();
        assert_eq!(
            runtime
                .listeners
                .known_port(&MappingKey::new(source, "tcp")),
            Some(Some(good_port))
        );
        assert!(
            runtime
                .diagnostics
                .iter()
                .any(|(key, _)| key.entry_id == "bad")
        );
        assert!(runtime.diagnostics.len() <= 64);
        assert!(super::super::listener::bind_loopback(good_port).is_err());
        runtime.shutdown().await;
        super::super::listener::bind_loopback(good_port)
            .unwrap()
            .release();
    }
    #[tokio::test]
    async fn mapping_worker_sql_lock_keeps_node_timers_and_owned_stop_pollable() {
        let fixture = Fixture::new();
        fixture.publish();
        let source = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
        let grant = "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc";
        let mut update = fixture.directory.projection(source).unwrap().unwrap();
        update.grant_id = Some(grant.to_owned());
        update.version = 2;
        let mut other = update.entries[0].clone();
        other.service.entry_id = "other".to_owned();
        update.entries.push(other);
        fixture
            .directory
            .apply_snapshot(source, 1, grant, &update)
            .unwrap();
        let mut pool = fixture.pool();
        pool.end = pool.start + 1;
        let (worker_handle, worker_commands) = super::super::management::command_channel();
        let mut worker = MappingWorker::spawn_with_commands(
            fixture.path.clone(),
            pool,
            fixture.coordinator.clone(),
            worker_commands,
        )
        .unwrap();
        worker.ready().await.unwrap();
        // Keep the management handle alive for the worker's whole lifetime.
        let _worker_handle = worker_handle;
        let connection = Connection::open(&fixture.path).unwrap();
        connection.execute_batch("BEGIN IMMEDIATE").unwrap();
        let other_port = mapping::load_mapping(&connection, source, "other")
            .unwrap()
            .unwrap()
            .assigned_port
            .unwrap();
        let removed_port = mapping::load_mapping(&connection, source, "tcp")
            .unwrap()
            .unwrap()
            .assigned_port
            .unwrap();
        fixture
            .coordinator
            .invalidate_remote_entries_locked(source, &["tcp".to_owned()]);
        worker.refresh();
        // Listener release proves the worker entered invalidation cleanup;
        // its subsequent row DELETE must wait for our writer transaction.
        tokio::time::timeout(std::time::Duration::from_secs(1), async {
            loop {
                if let Ok(bound) = super::super::listener::bind_loopback(removed_port) {
                    bound.release();
                    break;
                }
                tokio::time::sleep(std::time::Duration::from_millis(1)).await;
            }
        })
        .await
        .unwrap();
        // Accept and connection tasks on the node still run while mapping
        // SQL is stuck: an unnegotiated TCP client gets an immediate EOF.
        let mut client = tokio::net::TcpStream::connect(("127.0.0.1", other_port))
            .await
            .unwrap();
        assert_eq!(
            tokio::time::timeout(std::time::Duration::from_millis(100), client.read(&mut [0]))
                .await
                .unwrap()
                .unwrap(),
            0
        );
        assert!(
            tokio::time::timeout(std::time::Duration::from_millis(30), worker.shutdown())
                .await
                .is_err()
        );
        assert!(
            worker.join.is_some(),
            "a timed out wait must retain the thread owner"
        );
        assert!(!worker.join.as_ref().unwrap().is_finished());
        // The independent node stop watcher closes remaining sockets even
        // though the mapping worker cannot yet return from SQLite.
        super::super::listener::bind_loopback(other_port)
            .unwrap()
            .release();
        connection.execute_batch("ROLLBACK").unwrap();
        tokio::time::timeout(std::time::Duration::from_secs(1), worker.shutdown())
            .await
            .unwrap()
            .unwrap();
        super::super::listener::bind_loopback(pool.start)
            .unwrap()
            .release();
    }

    #[tokio::test]
    async fn scheduler_close_after_listener_release_cancels_cleanup_without_a_worker_failure() {
        use std::time::Duration;

        let fixture = Fixture::new();
        fixture.publish();
        let scheduler = Arc::new(Scheduler::default());
        let (connection, _) = crate::storage::open_tcp_mapping_database(&fixture.path).unwrap();
        let allocator = Allocator::attached(connection, fixture.pool(), &scheduler);
        let (handle, commands) = super::super::management::command_channel();
        let mut worker = MappingWorker::spawn(allocator, fixture.coordinator.clone(), commands)
            .expect("spawn worker");
        worker.ready().await.expect("worker ready");

        let outside = Connection::open(&fixture.path).unwrap();
        outside.execute_batch("BEGIN IMMEDIATE").unwrap();
        let source = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
        let port = mapping::load_mapping(&outside, source, "tcp")
            .unwrap()
            .unwrap()
            .assigned_port
            .unwrap();
        fixture
            .coordinator
            .invalidate_remote_entries_locked(source, &["tcp".to_owned()]);
        worker.refresh();
        tokio::time::timeout(Duration::from_secs(1), async {
            loop {
                // The listener has retired; the outside writer keeps the
                // matching DELETE from starting until scheduling is closed.
                if let Ok(bound) = super::super::listener::bind_loopback(port) {
                    bound.release();
                    break;
                }
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
        })
        .await
        .expect("listener released");
        scheduler.close();

        assert!(handle.lookup(source, "tcp").await.is_err());
        assert!(worker.done.borrow().is_none());
        tokio::time::timeout(Duration::from_secs(1), worker.shutdown())
            .await
            .expect("owner stop must not wait for an unstarted DELETE")
            .expect("cancelled cleanup must not be reported as a worker failure");
        outside.execute_batch("ROLLBACK").unwrap();
        assert!(
            mapping::load_mapping(&outside, source, "tcp")
                .unwrap()
                .is_some()
        );
    }

    #[tokio::test]
    async fn revocation_revision_removes_manual_mapping_before_same_key_reauthorization() {
        let fixture = Fixture::new();
        fixture.publish();
        let pool = fixture.pool();
        let source = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
        let key = MappingKey::new(source, "tcp");
        let mut service = TcpRuntime::start(&fixture.path, pool, fixture.coordinator.clone())
            .await
            .unwrap();
        service
            .allocator
            .database
            .write()
            .unwrap()
            .execute("UPDATE tcp_mappings SET mode='manual'", [])
            .unwrap();
        fixture.coordinator.publish_outbound_revocation_locked(
            source,
            "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc",
            tokio::time::Instant::now(),
        );
        // The watch can merge revoke and reauthorization. The desired SQL
        // projection remains identical, but its old manual mapping must die.
        service.refresh().await.unwrap();
        let row = service
            .allocator
            .lookup_mapping(source, "tcp")
            .unwrap()
            .unwrap();
        assert_eq!(row.mode, mapping::MappingMode::Auto);
        assert_eq!(
            service.connections.active.lock().unwrap().get(&key),
            Some(&(1, 0))
        );
        fixture
            .coordinator
            .invalidate_remote_entries_locked(source, &["tcp".to_owned()]);
        service
            .allocator
            .database
            .write()
            .unwrap()
            .execute("UPDATE tcp_mappings SET mode='manual'", [])
            .unwrap();
        service.refresh().await.unwrap();
        let row = service
            .allocator
            .lookup_mapping(source, "tcp")
            .unwrap()
            .unwrap();
        assert_eq!(row.mode, mapping::MappingMode::Auto);
        assert_eq!(
            service.connections.active.lock().unwrap().get(&key),
            Some(&(1, 1))
        );
        service.shutdown().await;
    }

    #[test]
    fn production_allocator_sql_fence_rejects_stale_grant_and_projection() {
        let fixture = Fixture::new();
        fixture.publish();
        let mut allocator = Allocator::open(&fixture.path, fixture.pool()).unwrap();
        let desired = allocator.desired().unwrap();
        let connection = Connection::open(&fixture.path).unwrap();
        connection
            .execute("UPDATE relations SET state='revoked'", [])
            .unwrap();
        assert!(allocator.allocate(&desired[0]).is_err());
        connection
            .execute("UPDATE relations SET state='active'", [])
            .unwrap();
        connection
            .execute("DELETE FROM remote_directory_projections", [])
            .unwrap();
        assert!(allocator.allocate(&desired[0]).is_err());
        assert!(mapping::load_all_mappings(&connection).unwrap().is_empty());
    }

    /// A free loopback port outside the fixture pool range. The pool ports
    /// are congruent to 24 (mod 32) and these manual ports to 8 (mod 32), so
    /// the two ranges can never overlap.
    fn free_manual_port() -> u16 {
        static NEXT: std::sync::atomic::AtomicU16 = std::sync::atomic::AtomicU16::new(41_000);
        for _ in 0..1000 {
            let port = NEXT.fetch_add(32, std::sync::atomic::Ordering::Relaxed);
            if let Ok(bound) = super::super::listener::bind_loopback(port) {
                bound.release();
                return port;
            }
        }
        panic!("no free loopback port for the manual-port test");
    }

    #[tokio::test(flavor = "current_thread")]
    async fn mapping_refresh_survives_saturated_sync_reads() {
        use crate::directory_sync::{DirectorySyncCoordinator, retry_sqlite_until};
        use std::sync::mpsc;
        use std::task::{Context, Waker};
        use tokio::time::{Duration, Instant, timeout};

        let fixture = Fixture::new();
        let pool = fixture.pool();
        let scheduler = Arc::new(Scheduler::default());
        let database = crate::storage::preflight_database(&fixture.path).unwrap();
        let sync = DirectorySyncCoordinator::open_attached(
            &fixture.path,
            fixture.directory.local_node_id(),
            &database.file_identity(),
            &scheduler,
        )
        .unwrap();
        let (connection, _) = crate::storage::open_tcp_mapping_database(&fixture.path).unwrap();
        let allocator = Allocator::attached(connection, pool, &scheduler);
        let (handle, commands) = crate::tcp::management::command_channel();
        let mut worker = MappingWorker::spawn(allocator, fixture.coordinator.clone(), commands)
            .expect("spawn worker");
        worker.ready().await.expect("worker ready");
        fixture.publish();

        let holder = Database::new(
            Connection::open(&fixture.path).unwrap(),
            &scheduler,
            Role::Enrollment,
        );
        let (held, ready) = mpsc::channel();
        let (release, released) = mpsc::channel();
        let holder = std::thread::spawn(move || {
            let _access = holder.read().expect("hold non-mapping turn");
            held.send(()).unwrap();
            let _ = released.recv_timeout(Duration::from_secs(10));
        });
        ready.recv_timeout(Duration::from_secs(2)).unwrap();

        let peer = "b".repeat(64);
        let deadline = Instant::now() + Duration::from_secs(5);
        // Poll each request through admission while the holder is still active.
        let mut reads = Vec::new();
        for _ in 0..4 {
            let mut read = Box::pin(retry_sqlite_until(deadline, || sync.projection(&peer)));
            if read
                .as_mut()
                .poll(&mut Context::from_waker(Waker::noop()))
                .is_pending()
            {
                reads.push(read);
            }
        }

        let waiting = scheduler.waiting();
        worker.refresh();
        let queued = timeout(Duration::from_secs(2), async {
            tokio::select! {
                _ = worker.completion() => false,
                () = async {
                    while scheduler.waiting() <= waiting {
                        tokio::time::sleep(Duration::from_millis(1)).await;
                    }
                } => true,
            }
        })
        .await;

        // Release the turn and join the worker before asserting its outcome.
        release.send(()).unwrap();
        holder.join().unwrap();
        let read_count = reads.len();
        let mut projections = Vec::new();
        for read in reads {
            projections.push(read.await);
        }
        let lookup = timeout(Duration::from_secs(2), handle.lookup(&peer, "tcp")).await;
        worker
            .shutdown()
            .await
            .expect("mapping worker survives saturated directory reads");

        assert_eq!(read_count, 3, "only three general slots remain");
        assert_eq!(waiting, 3);
        assert!(queued.expect("mapping refresh scheduled behind the holder"));
        for projection in projections {
            assert!(projection.unwrap().is_some());
        }
        let row = lookup
            .expect("lookup completed")
            .expect("worker answered after refresh")
            .expect("refresh allocated a mapping");
        assert_eq!(row.state, mapping::MappingState::Active);
        assert_eq!(row.assigned_port, Some(pool.start));
        let reader = read_only_mapping_connection(&fixture.path);
        assert_eq!(
            mapping::load_mapping(&reader, &peer, "tcp").unwrap(),
            Some(row)
        );
    }

    #[tokio::test]
    async fn scheduler_close_releases_unstarted_mapping_commands_before_worker_stop() {
        use std::sync::mpsc;
        use std::time::Duration;

        let fixture = Fixture::new();
        fixture.publish();
        let pool = fixture.pool();
        let scheduler = Arc::new(Scheduler::default());
        let (mapping, _) = crate::storage::open_tcp_mapping_database(&fixture.path).unwrap();
        let allocator = Allocator::attached(mapping, pool, &scheduler);
        let (sender, commands) =
            tokio::sync::mpsc::channel(super::super::management::MAPPING_COMMAND_QUEUE_CAPACITY);
        let mut worker = MappingWorker::spawn(allocator, fixture.coordinator.clone(), commands)
            .expect("spawn worker");
        worker.ready().await.expect("worker ready");

        let peer = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
        let reader = read_only_mapping_connection(&fixture.path);
        let before = mapping::load_mapping(&reader, peer, "tcp")
            .unwrap()
            .unwrap();
        let holding = Database::new(
            Connection::open(&fixture.path).unwrap(),
            &scheduler,
            Role::Sync,
        );
        let (held_tx, held_rx) = mpsc::channel();
        let (release_tx, release_rx) = mpsc::channel();
        let holder = std::thread::spawn(move || {
            let _access = holding.read().unwrap();
            held_tx.send(()).unwrap();
            let _ = release_rx.recv();
        });
        held_rx.recv_timeout(Duration::from_secs(1)).unwrap();

        worker.refresh();
        tokio::time::timeout(Duration::from_secs(1), async {
            while scheduler.waiting() == 0 {
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
        })
        .await
        .expect("refresh queued on scheduler");
        let requested_port = free_manual_port();
        let (reply, pending) = mpsc::channel();
        sender
            .try_send(TcpMappingCommand::SetPort {
                source_node_id: peer.to_owned(),
                entry_id: "tcp".to_owned(),
                port: requested_port,
                reply,
            })
            .expect("queue command while refresh waits");

        scheduler.close();
        assert!(matches!(
            pending.recv_timeout(Duration::from_secs(1)),
            Err(mpsc::RecvTimeoutError::Disconnected)
        ));
        assert!(sender.is_closed(), "worker must stop accepting commands");
        assert!(
            worker.done.borrow().is_none(),
            "worker must await its owner's stop signal"
        );
        assert_eq!(scheduler.waiting(), 0);
        assert_eq!(
            mapping::load_mapping(&reader, peer, "tcp").unwrap(),
            Some(before)
        );
        super::super::listener::bind_loopback(requested_port)
            .unwrap()
            .release();

        tokio::time::timeout(Duration::from_secs(1), worker.shutdown())
            .await
            .expect("worker stops while another role still owns its turn")
            .expect("scheduler closure is an orderly stop");
        release_tx.send(()).unwrap();
        holder.join().unwrap();
    }

    #[tokio::test]
    async fn mapping_command_channel_serves_queries_and_stop_closes_it() {
        let fixture = Fixture::new();
        fixture.publish();
        let pool = fixture.pool();
        let source = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
        let (handle, receiver) = crate::tcp::management::command_channel();
        let mut worker = MappingWorker::spawn_with_commands(
            fixture.path.clone(),
            pool,
            fixture.coordinator.clone(),
            receiver,
        )
        .expect("spawn mapping worker");
        worker.ready().await.expect("worker ready");
        // Read-only queries are answered while the worker runs; the async
        // API (gateway redirect resolution) and the blocking API (management
        // thread) share the same channel.
        let rows = handle.list().await.expect("async list");
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].source_node_id, source);
        assert_eq!(rows[0].entry_id, "tcp");
        let rows = handle.list_blocking().expect("list");
        assert_eq!(rows.len(), 1);
        let row = handle
            .lookup(source, "tcp")
            .await
            .expect("async lookup")
            .expect("row");
        assert_eq!(row.state, mapping::MappingState::Active);
        assert_eq!(row.assigned_port, Some(pool.start));
        let row = handle
            .lookup_blocking(source, "tcp")
            .expect("lookup")
            .expect("row");
        assert_eq!(row.assigned_port, Some(pool.start));
        // After the worker stops, the command channel is closed: every call
        // fails fast with the unavailable failure.
        worker.request_stop();
        worker.shutdown().await.expect("worker shutdown");
        assert!(matches!(
            handle.list_blocking(),
            Err(TcpMappingCommandFailure::Unavailable)
        ));
        assert!(matches!(
            handle.lookup_blocking(source, "tcp"),
            Err(TcpMappingCommandFailure::Unavailable)
        ));
        assert!(matches!(
            handle.set_port_blocking(source, "tcp", 1234),
            Err(TcpMappingCommandFailure::Unavailable)
        ));
        assert!(matches!(
            handle.set_auto_blocking(source, "tcp"),
            Err(TcpMappingCommandFailure::Unavailable)
        ));
        // The mapping listener was released with the worker.
        let bound =
            super::super::listener::bind_loopback(pool.start).expect("mapping port released");
        bound.release();
    }

    /// A read-only view of the mapping database for independent row checks.
    fn read_only_mapping_connection(path: &std::path::Path) -> Connection {
        let connection =
            Connection::open_with_flags(path, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)
                .expect("read-only mapping database");
        connection
            .busy_timeout(std::time::Duration::from_secs(1))
            .expect("busy timeout");
        connection
    }

    fn count_mapping_rows(connection: &Connection, source: &str, entry: &str) -> i64 {
        connection
            .query_row(
                "SELECT count(*) FROM tcp_mappings WHERE source_node_id = ?1 AND entry_id = ?2",
                params![source, entry],
                |row| row.get(0),
            )
            .expect("count mapping rows")
    }

    /// Spawns a thread that keeps submitting one read-only lookup at a time
    /// until `stop` is set, returning the answer/unavailable counters over a
    /// channel. The sequential caller occupies at most one command queue slot.
    fn spawn_continuous_lookup_producer(
        handle: crate::tcp::management::TcpMappingHandle,
        source: &'static str,
        stop: Arc<AtomicBool>,
    ) -> (
        std::sync::mpsc::Receiver<(u64, u64)>,
        std::thread::JoinHandle<()>,
    ) {
        let (counts_tx, counts_rx) = std::sync::mpsc::channel();
        let join = std::thread::spawn(move || {
            let mut answered = 0_u64;
            let mut unavailable = 0_u64;
            while !stop.load(Ordering::Acquire) {
                match handle.lookup_blocking(source, "tcp") {
                    Ok(_) => answered += 1,
                    // A full or closed queue, or a dropped reply, all mean
                    // the query was not answered; the load keeps going.
                    Err(_) => unavailable += 1,
                }
            }
            let _ = counts_tx.send((answered, unavailable));
        });
        (counts_rx, join)
    }

    /// Stops the lookup producer on scope exit, including test-failure
    /// unwinding, so a failed assertion cannot leave the producer spinning.
    struct LookupProducerGuard {
        stop: Arc<AtomicBool>,
        join: Option<std::thread::JoinHandle<()>>,
    }

    impl Drop for LookupProducerGuard {
        fn drop(&mut self) {
            self.stop.store(true, Ordering::Release);
            if let Some(join) = self.join.take() {
                let _ = join.join();
            }
        }
    }

    /// Number of concurrent lookup producers used by the starvation test.
    /// Each producer holds at most one command in flight and re-submits
    /// immediately after its reply, so this many producers keep the bounded
    /// command queue (capacity 16) continuously non-empty: while the worker
    /// processes one command the remaining producers' commands stay queued,
    /// and a reply is re-submitted long before the worker could drain the
    /// rest, so the worker never observes an empty queue between commands.
    const SATURATING_LOOKUP_PRODUCERS: usize = 8;

    /// Spawns `count` threads that keep submitting read-only lookups until
    /// `stop` is set, returning one answer/unavailable counter pair per
    /// producer over a channel. Unlike the sequential producer above, the
    /// group keeps the command queue continuously ready instead of occupying
    /// at most one queue slot with an empty-queue gap between submissions.
    fn spawn_saturating_lookup_producers(
        handle: crate::tcp::management::TcpMappingHandle,
        source: &'static str,
        stop: Arc<AtomicBool>,
        count: usize,
    ) -> (
        std::sync::mpsc::Receiver<(u64, u64)>,
        Vec<std::thread::JoinHandle<()>>,
    ) {
        let (counts_tx, counts_rx) = std::sync::mpsc::channel();
        let joins = (0..count)
            .map(|_| {
                let handle = handle.clone();
                let stop = Arc::clone(&stop);
                let counts_tx = counts_tx.clone();
                std::thread::spawn(move || {
                    let mut answered = 0_u64;
                    let mut unavailable = 0_u64;
                    while !stop.load(Ordering::Acquire) {
                        match handle.lookup_blocking(source, "tcp") {
                            Ok(_) => answered += 1,
                            // A full or closed queue, or a dropped reply, all
                            // mean the query was not answered; the load keeps
                            // going.
                            Err(_) => unavailable += 1,
                        }
                    }
                    let _ = counts_tx.send((answered, unavailable));
                })
            })
            .collect();
        drop(counts_tx);
        (counts_rx, joins)
    }

    /// Stops the producer group on scope exit, including test-failure
    /// unwinding, so a failed assertion cannot leave the producers spinning.
    struct LookupProducerGroupGuard {
        stop: Arc<AtomicBool>,
        joins: Vec<std::thread::JoinHandle<()>>,
    }

    impl Drop for LookupProducerGroupGuard {
        fn drop(&mut self) {
            self.stop.store(true, Ordering::Release);
            for join in self.joins.drain(..) {
                let _ = join.join();
            }
        }
    }

    /// Continuous read-only management queries must not starve the coalesced
    /// directory refresh: entry removal and outbound revocation still delete
    /// the mapping row and release the listener port within one second while
    /// the command queue stays busy, and a stop while queries keep arriving
    /// joins within the small budget and fails new queries with `Unavailable`.
    #[tokio::test]
    async fn mapping_worker_continuous_queries_do_not_starve_directory_updates() {
        let fixture = Fixture::new();
        fixture.publish();
        let pool = fixture.pool();
        let source = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
        let grant = "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc";
        let (handle, receiver) = crate::tcp::management::command_channel();
        let mut worker = MappingWorker::spawn_with_commands(
            fixture.path.clone(),
            pool,
            fixture.coordinator.clone(),
            receiver,
        )
        .expect("spawn mapping worker");
        worker.ready().await.expect("worker ready");
        // Keep the management handle alive for the worker's whole lifetime.
        let _worker_handle = handle.clone();

        // A producer group keeps submitting read-only lookups so the command
        // queue stays continuously non-empty while directory updates arrive:
        // a single sequential producer would leave empty-queue gaps the
        // worker's refresh branch could consume, which would not exercise
        // the starvation path deterministically.
        let producer_stop = Arc::new(AtomicBool::new(false));
        let (counts_rx, producers) = spawn_saturating_lookup_producers(
            handle.clone(),
            source,
            Arc::clone(&producer_stop),
            SATURATING_LOOKUP_PRODUCERS,
        );
        let _producer_guard = LookupProducerGroupGuard {
            stop: Arc::clone(&producer_stop),
            joins: producers,
        };

        // Entry removal: the coalesced refresh must run between commands.
        let mut update = fixture.directory.projection(source).unwrap().unwrap();
        update.grant_id = Some(grant.into());
        update.version = 2;
        update.entries.clear();
        fixture
            .directory
            .apply_snapshot(source, 1, grant, &update)
            .unwrap();
        worker.refresh();
        let reader = read_only_mapping_connection(&fixture.path);
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(1);
        loop {
            // The async variant keeps the test runtime responsive: the
            // worker's listener cleanup awaits accept tasks spawned on this
            // runtime, so a blocking call here would deadlock the refresh.
            let removed = handle
                .lookup(source, "tcp")
                .await
                .expect("queries are still served during the removal")
                .is_none();
            if removed {
                break;
            }
            assert!(
                std::time::Instant::now() < deadline,
                "entry removal starved behind continuous queries"
            );
            tokio::time::sleep(std::time::Duration::from_millis(2)).await;
        }
        assert_eq!(
            count_mapping_rows(&reader, source, "tcp"),
            0,
            "the removal must delete the persistent mapping row"
        );
        let bound = super::super::listener::bind_loopback(pool.start)
            .expect("removed entry released its listener port");
        bound.release();

        // Re-add the entry under the same continuous load: the update path
        // still reallocates the pool port. The empty removal snapshot
        // deleted the projection row (watermark kept), so the update is
        // rebuilt from scratch at the next version.
        let update = DirectoryUpdate {
            node_id: source.into(),
            node_name: source.into(),
            version: 3,
            grant_id: Some(grant.into()),
            entries: vec![DirectoryEntry {
                service: ServiceSummary {
                    entry_id: "tcp".into(),
                    name: "TCP".into(),
                    endpoint_type: EndpointType::TcpPort,
                    endpoint: None,
                    group_id: "group".into(),
                    group_name: "Group".into(),
                },
                status: ServiceStatus::Unknown,
                last_updated: 0,
            }],
        };
        fixture
            .directory
            .apply_snapshot(source, 1, grant, &update)
            .unwrap();
        worker.refresh();
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(1);
        loop {
            if let Some(row) = handle.lookup(source, "tcp").await.expect("query") {
                assert_eq!(
                    row.assigned_port,
                    Some(pool.start),
                    "the re-added entry must regain the pool port"
                );
                break;
            }
            assert!(
                std::time::Instant::now() < deadline,
                "the re-added entry did not regain its mapping under continuous queries"
            );
            tokio::time::sleep(std::time::Duration::from_millis(2)).await;
        }

        // Outbound revocation: the row dies again and the projection clears.
        let connection = Connection::open(&fixture.path).unwrap();
        connection
            .execute(
                "UPDATE relations SET state = 'revoked' WHERE peer = ?1",
                params![source],
            )
            .unwrap();
        fixture.directory.revoke_outbound(source).unwrap();
        worker.refresh();
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(1);
        loop {
            let removed = handle
                .lookup(source, "tcp")
                .await
                .expect("queries are still served during the revocation")
                .is_none();
            if removed {
                break;
            }
            assert!(
                std::time::Instant::now() < deadline,
                "revocation starved behind continuous queries"
            );
            tokio::time::sleep(std::time::Duration::from_millis(2)).await;
        }
        assert_eq!(
            count_mapping_rows(&reader, source, "tcp"),
            0,
            "the revocation must delete the persistent mapping row"
        );
        assert!(
            fixture.directory.projection(source).unwrap().is_none(),
            "the revocation must clear the visible projection"
        );
        let bound = super::super::listener::bind_loopback(pool.start)
            .expect("revoked entry released its listener port");
        bound.release();

        // Stop while the producer keeps submitting: the worker joins within
        // the small budget and the closed channel fails every new query.
        worker.request_stop();
        tokio::time::timeout(std::time::Duration::from_secs(1), worker.shutdown())
            .await
            .expect("mapping worker stop budget exceeded")
            .expect("mapping worker stopped cleanly");
        assert!(matches!(
            handle.lookup_blocking(source, "tcp"),
            Err(TcpMappingCommandFailure::Unavailable)
        ));
        assert!(matches!(
            handle.list_blocking(),
            Err(TcpMappingCommandFailure::Unavailable)
        ));
        producer_stop.store(true, Ordering::Release);
        let mut answered = 0_u64;
        let mut unavailable = 0_u64;
        for _ in 0..SATURATING_LOOKUP_PRODUCERS {
            let (producer_answered, producer_unavailable) = counts_rx
                .recv_timeout(std::time::Duration::from_secs(2))
                .expect("the query producers did not exit after the stop");
            answered += producer_answered;
            unavailable += producer_unavailable;
        }
        assert!(
            answered > 0,
            "continuous queries were never answered under load: \
             answered={answered} unavailable={unavailable}"
        );
        // The revoked port stays released after the worker exit.
        let bound = super::super::listener::bind_loopback(pool.start)
            .expect("port released after the worker stop");
        bound.release();
    }

    /// Queries queued while the mapping worker is blocked on a locked SQLite
    /// write must surface as `Unavailable` at stop instead of hanging: the
    /// loop-top stop check wins over the queued commands, the worker joins
    /// within the small budget, and the continuous producer exits without a
    /// deadlock.
    #[tokio::test]
    async fn mapping_worker_stop_with_queued_queries_reports_unavailable_without_deadlock() {
        let fixture = Fixture::new();
        fixture.publish();
        let pool = fixture.pool();
        let source = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
        let grant = "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc";
        let (handle, receiver) = crate::tcp::management::command_channel();
        let mut worker = MappingWorker::spawn_with_commands(
            fixture.path.clone(),
            pool,
            fixture.coordinator.clone(),
            receiver,
        )
        .expect("spawn mapping worker");
        worker.ready().await.expect("worker ready");
        // Keep the management handle alive for the worker's whole lifetime.
        let _worker_handle = handle.clone();

        // A producer thread keeps queries in flight for the whole scenario.
        let producer_stop = Arc::new(AtomicBool::new(false));
        let (counts_rx, producer) =
            spawn_continuous_lookup_producer(handle.clone(), source, Arc::clone(&producer_stop));
        let _producer_guard = LookupProducerGuard {
            stop: Arc::clone(&producer_stop),
            join: Some(producer),
        };
        // Let the producer answer a few queries before the lock stalls the
        // worker so the answered counter below is meaningful.
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;

        // Add a second entry the one-port pool cannot allocate before
        // taking the lock: the projection now desires a row whose allocation
        // write the worker will attempt under the lock.
        let mut update = fixture.directory.projection(source).unwrap().unwrap();
        update.grant_id = Some(grant.into());
        update.version = 2;
        let mut extra = update.entries[0].clone();
        extra.service.entry_id = "extra".into();
        update.entries.push(extra);
        fixture
            .directory
            .apply_snapshot(source, 1, grant, &update)
            .unwrap();

        // An external writer holds the database write lock; the worker's next
        // refresh stalls inside its allocation write busy wait instead of
        // consuming commands.
        let writer = Connection::open(&fixture.path).unwrap();
        writer.execute_batch("BEGIN IMMEDIATE").unwrap();
        worker.refresh();
        // The worker enters the refresh and blocks on the locked write.
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;

        // Queue management queries while the worker cannot answer them. The
        // sequential producer occupies at most one queue slot, so all of
        // these enqueue and block on their reply.
        let mut pending = Vec::new();
        for _ in 0..8 {
            let handle = handle.clone();
            let (outcome_tx, outcome_rx) = std::sync::mpsc::channel();
            pending.push(outcome_rx);
            std::thread::spawn(move || {
                let outcome = match handle.lookup_blocking(source, "tcp") {
                    Ok(_) => "ok".to_owned(),
                    Err(TcpMappingCommandFailure::Unavailable) => "unavailable".to_owned(),
                    Err(TcpMappingCommandFailure::Operation(_)) => "operation".to_owned(),
                };
                let _ = outcome_tx.send(outcome);
            });
        }

        // Stop first, then release the write lock: the loop-top stop check
        // wins over the queued commands, so none of them is ever answered.
        worker.request_stop();
        writer.execute_batch("ROLLBACK").unwrap();

        // Every queued query reports Unavailable; none hangs. The blocking
        // waits run on the blocking pool so the test runtime stays
        // responsive for the worker's listener cleanup.
        let outcomes = tokio::task::spawn_blocking(move || {
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
            let mut outcomes = Vec::with_capacity(pending.len());
            for outcome_rx in pending {
                let remaining = deadline.saturating_duration_since(std::time::Instant::now());
                let outcome = outcome_rx
                    .recv_timeout(remaining)
                    .unwrap_or_else(|error| panic!("a queued query hung at stop: {error}"));
                outcomes.push(outcome);
            }
            outcomes
        })
        .await
        .expect("outcome collector task");
        for outcome in outcomes {
            assert_eq!(
                outcome, "unavailable",
                "a queued query must report unavailable at stop"
            );
        }

        // The worker itself stops within the small budget.
        tokio::time::timeout(std::time::Duration::from_secs(1), worker.shutdown())
            .await
            .expect("mapping worker stop budget exceeded")
            .expect("mapping worker stopped cleanly");
        assert!(matches!(
            handle.lookup_blocking(source, "tcp"),
            Err(TcpMappingCommandFailure::Unavailable)
        ));
        producer_stop.store(true, Ordering::Release);
        let (answered, _unavailable) = counts_rx
            .recv_timeout(std::time::Duration::from_secs(2))
            .expect("the query producer did not exit after the stop");
        assert!(
            answered > 0,
            "continuous queries were never answered before the stall"
        );
        // The stalled write committed the extra row after the rollback, but
        // the worker exited without keeping any listener; the pool port is
        // free again.
        let bound = super::super::listener::bind_loopback(pool.start)
            .expect("port released after the worker stop");
        bound.release();
    }

    #[tokio::test]
    async fn mapping_query_commands_do_not_allocate_or_retry() {
        let fixture = Fixture::new();
        fixture.publish();
        let source = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
        let grant = "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc";
        // Add a second entry so the one-port pool leaves it unallocated.
        let mut update = fixture.directory.projection(source).unwrap().unwrap();
        update.grant_id = Some(grant.into());
        update.version = 2;
        let mut waiting = update.entries[0].clone();
        waiting.service.entry_id = "waiting".into();
        update.entries.push(waiting);
        fixture
            .directory
            .apply_snapshot(source, 1, grant, &update)
            .unwrap();
        let pool = fixture.pool();
        let (handle, receiver) = crate::tcp::management::command_channel();
        let mut worker = MappingWorker::spawn_with_commands(
            fixture.path.clone(),
            pool,
            fixture.coordinator.clone(),
            receiver,
        )
        .expect("spawn mapping worker");
        worker.ready().await.expect("worker ready");
        let waiting_row = handle
            .lookup_blocking(source, "waiting")
            .expect("lookup")
            .expect("row");
        assert_eq!(waiting_row.state, mapping::MappingState::Unallocated);
        assert_eq!(waiting_row.assigned_port, None);
        assert_eq!(
            waiting_row.last_error.as_deref(),
            Some(mapping::ERROR_POOL_EXHAUSTED)
        );
        // Queries never trigger allocation, refresh or listener changes: the
        // blocked row keeps its unallocated state and diagnostic.
        let rows = handle.list_blocking().expect("list");
        assert_eq!(rows.len(), 2);
        let waiting_again = handle
            .lookup_blocking(source, "waiting")
            .expect("lookup")
            .expect("row");
        assert_eq!(waiting_again.state, mapping::MappingState::Unallocated);
        assert_eq!(
            waiting_again.last_error.as_deref(),
            Some(mapping::ERROR_POOL_EXHAUSTED)
        );
        worker.request_stop();
        worker.shutdown().await.expect("worker shutdown");
        let bound =
            super::super::listener::bind_loopback(pool.start).expect("mapping port released");
        bound.release();
    }

    #[tokio::test]
    async fn mapping_set_port_serializes_and_replaces_the_listener() {
        let fixture = Fixture::new();
        fixture.publish();
        let pool = fixture.pool();
        let source = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
        let manual_port = free_manual_port();
        let (handle, receiver) = crate::tcp::management::command_channel();
        let mut worker = MappingWorker::spawn_with_commands(
            fixture.path.clone(),
            pool,
            fixture.coordinator.clone(),
            receiver,
        )
        .expect("spawn mapping worker");
        worker.ready().await.expect("worker ready");
        // The mutation command runs through the async API: the listener
        // replacement aborts the old accept task on this runtime, so the
        // caller must await inside the runtime instead of blocking the
        // current-thread test executor.
        let row = handle
            .set_port(source, "tcp", manual_port)
            .await
            .expect("set manual port");
        assert_eq!(row.mode, mapping::MappingMode::Manual);
        assert_eq!(row.assigned_port, Some(manual_port));
        assert_eq!(row.state, mapping::MappingState::Active);
        assert_eq!(row.last_error, None);
        // A later command observes the committed state: commands are
        // serialised by the worker loop. The read-only lookup is safe to
        // call through the blocking API as well.
        let looked = handle
            .lookup_blocking(source, "tcp")
            .expect("lookup")
            .expect("row");
        assert_eq!(looked.assigned_port, Some(manual_port));
        assert_eq!(looked.mode, mapping::MappingMode::Manual);
        // The replacement released the old pool port before returning.
        let old = super::super::listener::bind_loopback(pool.start).expect("old port released");
        old.release();
        worker.request_stop();
        worker.shutdown().await.expect("worker shutdown");
        // The manual listener was released with the worker.
        let fresh =
            super::super::listener::bind_loopback(manual_port).expect("manual port released");
        fresh.release();
    }

    #[test]
    fn mapping_command_queue_is_bounded_and_full_reports_unavailable() {
        let (handle, receiver) = crate::tcp::management::command_channel();
        // Without a worker, 16 blocking calls fill the bounded queue; the
        // 17th call reports unavailable immediately instead of blocking or
        // growing an unbounded backlog.
        let fillers: Vec<_> = (0..crate::tcp::management::MAPPING_COMMAND_QUEUE_CAPACITY)
            .map(|_| {
                let handle = handle.clone();
                std::thread::spawn(move || handle.list_blocking())
            })
            .collect();
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        while receiver.capacity() != 0 {
            assert!(std::time::Instant::now() < deadline, "queue did not fill");
            std::thread::yield_now();
        }
        let (result_tx, result_rx) = std::sync::mpsc::channel();
        let probe_handle = handle.clone();
        std::thread::spawn(move || {
            let _ = result_tx.send(probe_handle.list_blocking().is_err());
        });
        assert!(
            matches!(
                result_rx.recv_timeout(std::time::Duration::from_secs(2)),
                Ok(true)
            ),
            "a full command queue must report unavailable immediately"
        );
        // Dropping the receiver fails every pending caller with an error.
        drop(receiver);
        for filler in fillers {
            assert!(filler.join().expect("filler thread").is_err());
        }
    }

    #[test]
    fn mapping_handle_pending_call_fails_when_receiver_dropped() {
        let (handle, receiver) = crate::tcp::management::command_channel();
        let (result_tx, result_rx) = std::sync::mpsc::channel();
        let caller_handle = handle.clone();
        let thread = std::thread::spawn(move || {
            let result = caller_handle.list_blocking();
            let _ = result_tx.send(result.is_err());
        });
        // Dropping the receiver drops queued commands: their reply senders
        // are dropped and the blocked caller observes an error.
        drop(receiver);
        thread.join().expect("caller thread");
        assert!(result_rx.recv().expect("result"));
        // A closed channel also rejects new calls immediately.
        assert!(matches!(
            handle.list_blocking(),
            Err(TcpMappingCommandFailure::Unavailable)
        ));
    }
}
