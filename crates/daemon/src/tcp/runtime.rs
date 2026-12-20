//! Production mapping adapters and owned local connection tasks.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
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
};
use super::mapping::{self, AutoAllocation, RowOutcome};
use crate::config::TcpPool;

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
    connection: Connection,
    binder: LoopbackBinder,
    pool: TcpPool,
}

fn error(error: impl std::fmt::Display) -> AllocationError {
    AllocationError::new(error.to_string())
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
    fn desired(&self) -> Result<Vec<MappingKey>, AllocationError> {
        use nexcab_protocol::node_message::{
            EndpointType as WireEndpointType, NodeMessage, decode_message,
        };
        let mut statement = self.connection.prepare("SELECT p.source_node_id, p.snapshot, p.grant_id FROM remote_directory_projections p JOIN relations r ON r.peer = p.source_node_id AND r.direction = 'outbound' AND r.state = 'active' AND r.grant_id = p.grant_id").map_err(error)?;
        let snapshots = statement
            .query_map([], |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, Vec<u8>>(1)?,
                    row.get::<_, String>(2)?,
                ))
            })
            .map_err(error)?;
        let mut desired = Vec::new();
        let mut expected_sources = Vec::new();
        for snapshot in snapshots {
            let (source, bytes, grant) = snapshot.map_err(error)?;
            let NodeMessage::DirectoryUpdate(update) = decode_message(&bytes).map_err(error)?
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
        drop(statement);
        self.connection.execute_batch("DELETE FROM temp.tcp_expected_keys; DELETE FROM temp.tcp_expected_sources; INSERT OR IGNORE INTO temp.tcp_fence_enabled VALUES (1);").map_err(error)?;
        for (source, snapshot, grant) in expected_sources {
            self.connection
                .execute(
                    "INSERT INTO temp.tcp_expected_sources VALUES (?1, ?2, ?3)",
                    rusqlite::params![source, snapshot, grant],
                )
                .map_err(error)?;
        }
        for key in &desired {
            self.connection
                .execute(
                    "INSERT INTO temp.tcp_expected_keys VALUES (?1, ?2)",
                    rusqlite::params![key.source_node_id, key.entry_id],
                )
                .map_err(error)?;
        }
        Ok(desired)
    }
    fn trim(&mut self, desired: &[MappingKey]) -> Result<(), AllocationError> {
        for row in mapping::load_all_mappings(&self.connection).map_err(error)? {
            let key = MappingKey::new(row.source_node_id, row.entry_id);
            if !desired.contains(&key) {
                self.remove_mapping(&key)?;
            }
        }
        Ok(())
    }
    pub(crate) fn open(path: &Path, pool: TcpPool) -> Result<Self, AllocationError> {
        let (connection, _) = crate::storage::open_database(path).map_err(error)?;
        connection.execute_batch("CREATE TEMP TABLE tcp_fence_enabled (enabled INTEGER PRIMARY KEY);
            CREATE TEMP TABLE tcp_expected_sources (source TEXT PRIMARY KEY, snapshot BLOB NOT NULL, grant_id TEXT NOT NULL);
            CREATE TEMP TABLE tcp_expected_keys (source TEXT NOT NULL, entry TEXT NOT NULL, PRIMARY KEY(source, entry));").map_err(error)?;
        for operation in ["INSERT", "UPDATE"] {
            connection.execute_batch(&format!("CREATE TEMP TRIGGER tcp_fence_{operation} BEFORE {operation} ON main.tcp_mappings
                WHEN EXISTS (SELECT 1 FROM tcp_fence_enabled) AND NOT EXISTS (
                    SELECT 1 FROM tcp_expected_keys k JOIN tcp_expected_sources s ON s.source=k.source
                    JOIN main.remote_directory_projections p ON p.source_node_id=s.source AND p.grant_id=s.grant_id AND p.snapshot=s.snapshot
                    JOIN main.relations r ON r.peer=s.source AND r.direction='outbound' AND r.state='active' AND r.grant_id=s.grant_id
                    WHERE k.source=NEW.source_node_id AND k.entry=NEW.entry_id)
                BEGIN SELECT RAISE(ABORT, 'stale TCP mapping projection'); END;")).map_err(error)?;
        }
        Ok(Self {
            connection,
            binder: LoopbackBinder,
            pool,
        })
    }
}
impl AllocationSource for Allocator {
    fn allocate(&mut self, key: &MappingKey) -> Result<AllocationOutcome, AllocationError> {
        mapping::allocate_auto(
            &mut self.connection,
            &mut self.binder,
            self.pool,
            &key.source_node_id,
            &key.entry_id,
            now(),
        )
        .map(allocation)
        .map_err(error)
    }
    fn rebind(&mut self, key: &MappingKey) -> Result<AllocationOutcome, AllocationError> {
        mapping::rebind_mapping(
            &mut self.connection,
            &mut self.binder,
            self.pool,
            &key.source_node_id,
            &key.entry_id,
            now(),
        )
        .map(allocation)
        .map_err(error)
    }
    fn restore_all(&mut self) -> Result<Vec<(MappingKey, AllocationOutcome)>, AllocationError> {
        mapping::restore_all(&mut self.connection, &mut self.binder, self.pool, now())
            .map_err(error)
            .map(rows)
    }
    fn retry_unallocated(
        &mut self,
    ) -> Result<Vec<(MappingKey, AllocationOutcome)>, AllocationError> {
        mapping::retry_unallocated(&mut self.connection, &mut self.binder, self.pool, now())
            .map_err(error)
            .map(rows)
    }
    fn remove_mapping(&mut self, key: &MappingKey) -> Result<bool, AllocationError> {
        mapping::remove_mapping(&mut self.connection, &key.source_node_id, &key.entry_id)
            .map_err(error)
    }
    fn reserved_port(&self, key: &MappingKey) -> Result<Option<u16>, AllocationError> {
        mapping::load_mapping(&self.connection, &key.source_node_id, &key.entry_id)
            .map(|row| row.and_then(|row| row.assigned_port))
            .map_err(error)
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
            let failure = outcome.errors.first().cloned();
            self.record_failures(outcome.failed);
            if let Some(failure) = failure {
                return Err(failure);
            }
            if !outcome.pending_cleanup.is_empty() {
                return Err(error("TCP revocation cleanup incomplete"));
            }
            // Startup can contain persisted rows not yet known to listeners.
            for row in mapping::load_all_mappings(&self.allocator.connection).map_err(error)? {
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
            let failure = outcome.errors.first().cloned();
            self.record_failures(outcome.failed);
            if let Some(failure) = failure {
                return Err(failure);
            }
            if !outcome.pending_cleanup.is_empty() {
                return Err(error("TCP entry cleanup incomplete"));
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
    refresh: tokio::sync::watch::Sender<u64>,
    stop: tokio::sync::watch::Sender<bool>,
    ready: tokio::sync::watch::Receiver<Option<Result<(), String>>>,
    done: tokio::sync::watch::Receiver<Option<Result<(), String>>>,
    join: Option<std::thread::JoinHandle<()>>,
}

impl MappingWorker {
    pub(crate) fn spawn(
        path: std::path::PathBuf,
        pool: TcpPool,
        coordinator: Arc<TcpCoordinator>,
    ) -> Result<Self, String> {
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
                        let allocator =
                            Allocator::open(&path, pool).map_err(|failure| failure.to_string())?;
                        let mut service = TcpRuntime::start_on(
                            allocator,
                            coordinator,
                            grace_runtime,
                            Some(stop_rx.clone()),
                        )
                        .await
                        .map_err(|failure| failure.to_string())?;
                        ready_tx.send_replace(Some(Ok(())));
                        let result = loop {
                            if *stop_rx.borrow() {
                                break Ok(());
                            }
                            tokio::select! {
                                biased;
                                _ = stop_rx.changed() => break Ok(()),
                                changed = refresh_rx.changed() => {
                                    if changed.is_err() { break Ok(()); }
                                    if let Err(failure) = service.refresh().await {
                                        break Err(failure.to_string());
                                    }
                                }
                            }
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
    use nexcab_protocol::node_message::{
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
        assert!(
            mapping::load_all_mappings(&runtime.allocator.connection)
                .unwrap()
                .is_empty()
        );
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
        assert!(
            mapping::load_all_mappings(&runtime.allocator.connection)
                .unwrap()
                .is_empty()
        );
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
        allocator.connection.execute_batch("CREATE TABLE allocation_attempts (count INTEGER NOT NULL); INSERT INTO allocation_attempts VALUES (0); CREATE TRIGGER count_mapping_attempt AFTER UPDATE ON tcp_mappings BEGIN UPDATE allocation_attempts SET count=count+1; END;").unwrap();
        let mut runtime = TcpRuntime::start_with_allocator(allocator, fixture.coordinator.clone())
            .await
            .unwrap();
        let attempts: i64 = runtime
            .allocator
            .connection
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
        allocator.connection.execute_batch("CREATE TRIGGER fail_bad_restore BEFORE UPDATE ON tcp_mappings WHEN NEW.entry_id = 'bad' BEGIN SELECT RAISE(ABORT, 'injected row failure'); END;").unwrap();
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
        let mut worker =
            MappingWorker::spawn(fixture.path.clone(), pool, fixture.coordinator.clone()).unwrap();
        worker.ready().await.unwrap();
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
            .connection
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
        let row = mapping::load_mapping(&service.allocator.connection, source, "tcp")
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
            .connection
            .execute("UPDATE tcp_mappings SET mode='manual'", [])
            .unwrap();
        service.refresh().await.unwrap();
        let row = mapping::load_mapping(&service.allocator.connection, source, "tcp")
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
}
