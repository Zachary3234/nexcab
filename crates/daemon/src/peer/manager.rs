//! Peer manager handle coordinating per-peer workers and shared state.

use super::RemoteRevocationHandler;
use nexcab_protocol::message::RelationRevoke;
use std::collections::{BTreeMap, VecDeque};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use nexcab_protocol::message::ServiceInvoke;
use nexcab_transport::{NodeKeypair, TransportSession, TransportStream};
use tokio::sync::{mpsc, oneshot};
use tokio::task::JoinHandle;

use crate::config::NodeMode;
use crate::directory_sync::DirectorySyncCoordinator;
use crate::health::HealthCoordinator;
use crate::invoke::InvocationCoordinator;
use crate::session::SessionDispatcher;
use crate::storage::scheduler::retry::{self, Limit};
use crate::tcp::forward::TcpCoordinator;

use super::config::{PeerLogSink, PeerRuntimeConfig};
use super::directory::PeerDirectory;
use super::state::{PeerConnectionState, PeerStatus, PeerTransition};
use super::worker::{
    InvokeOpenRequest, InvokeStreamError, OpenStreamError, OpenStreamRequest, PeerCommand,
    RefreshSignal, Worker, WorkerHandle,
};

#[derive(Default)]
struct ManagerState {
    stopped: bool,
    workers: BTreeMap<String, WorkerHandle>,
    joins: BTreeMap<String, JoinHandle<()>>,
    deferred_refresh: BTreeMap<String, JoinHandle<()>>,
    discovery: Option<JoinHandle<()>>,
}

struct ManagerInner {
    local_node_id: String,
    local_key: NodeKeypair,
    dispatcher: Arc<SessionDispatcher>,
    directory_sync: Option<Arc<DirectorySyncCoordinator>>,
    health: Option<Arc<HealthCoordinator>>,
    invoke: Mutex<Option<std::sync::Weak<InvocationCoordinator>>>,
    tcp: Mutex<Option<std::sync::Weak<TcpCoordinator>>>,
    revocation: Mutex<Option<Arc<dyn RemoteRevocationHandler>>>,
    directory: Arc<dyn PeerDirectory>,
    cfg: PeerRuntimeConfig,
    log_sink: Option<PeerLogSink>,
    handle: tokio::runtime::Handle,
    state: Mutex<ManagerState>,
    /// Shared stop gate: set before workers are cleared and senders dropped.
    stop_gate: Arc<Mutex<bool>>,
    statuses: Arc<Mutex<BTreeMap<String, PeerStatus>>>,
    transitions: Arc<Mutex<VecDeque<PeerTransition>>>,
}

/// Handle to the per-peer connection workers.
#[derive(Clone)]
pub struct PeerManager {
    inner: Arc<ManagerInner>,
}

impl std::fmt::Debug for PeerManager {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("PeerManager")
            .field("local_node_id", &self.inner.local_node_id)
            .field(
                "stopped",
                &self
                    .inner
                    .state
                    .lock()
                    .map(|state| state.stopped)
                    .unwrap_or(true),
            )
            .finish_non_exhaustive()
    }
}

impl PeerManager {
    /// Creates a peer manager bound to the current tokio runtime.
    ///
    /// Must be called from within a tokio runtime context.
    pub fn new(
        local_node_id: String,
        local_key: NodeKeypair,
        dispatcher: Arc<SessionDispatcher>,
        directory: Arc<dyn PeerDirectory>,
        cfg: PeerRuntimeConfig,
        log_sink: Option<PeerLogSink>,
    ) -> Self {
        Self::new_with_directory_sync(
            local_node_id,
            local_key,
            dispatcher,
            directory,
            cfg,
            log_sink,
            None,
        )
    }

    /// Creates a peer manager that also drives directory synchronisation.
    ///
    /// When `directory_sync` is present, every Ready session registers its
    /// generation, pulls a full snapshot for an active outbound grant and
    /// serves authorized inbound `directory.sync` requests.
    #[allow(clippy::too_many_arguments)]
    pub fn new_with_directory_sync(
        local_node_id: String,
        local_key: NodeKeypair,
        dispatcher: Arc<SessionDispatcher>,
        directory: Arc<dyn PeerDirectory>,
        cfg: PeerRuntimeConfig,
        log_sink: Option<PeerLogSink>,
        directory_sync: Option<Arc<DirectorySyncCoordinator>>,
    ) -> Self {
        Self::new_with_coordinators(
            local_node_id,
            local_key,
            dispatcher,
            directory,
            cfg,
            log_sink,
            directory_sync,
            None,
        )
    }

    /// Creates a peer manager with directory synchronisation and display-only
    /// health reporting attached.
    #[allow(clippy::too_many_arguments)]
    pub fn new_with_coordinators(
        local_node_id: String,
        local_key: NodeKeypair,
        dispatcher: Arc<SessionDispatcher>,
        directory: Arc<dyn PeerDirectory>,
        cfg: PeerRuntimeConfig,
        log_sink: Option<PeerLogSink>,
        directory_sync: Option<Arc<DirectorySyncCoordinator>>,
        health: Option<Arc<HealthCoordinator>>,
    ) -> Self {
        let handle = tokio::runtime::Handle::current();
        let inner = Arc::new(ManagerInner {
            local_node_id,
            local_key,
            dispatcher,
            directory_sync: directory_sync.clone(),
            health,
            invoke: Mutex::new(None),
            tcp: Mutex::new(None),
            revocation: Mutex::new(None),
            directory,
            cfg: cfg.normalized(),
            log_sink,
            handle,
            state: Mutex::new(ManagerState::default()),
            stop_gate: Arc::new(Mutex::new(false)),
            statuses: Arc::new(Mutex::new(BTreeMap::new())),
            transitions: Arc::new(Mutex::new(VecDeque::new())),
        });
        if let Some(coordinator) = directory_sync {
            let weak = Arc::downgrade(&inner);
            coordinator.subscribe(Arc::new(move |_published| {
                if let Some(inner) = weak.upgrade()
                    && let Ok(state) = inner.state.lock()
                {
                    for handle in state.workers.values() {
                        let _ = handle.command.try_send(PeerCommand::PushDirectory);
                    }
                }
            }));
        }
        Self { inner }
    }

    /// Spawns workers for all peers currently known to the directory.
    pub fn start(&self) {
        self.start_known_peers(false);
    }

    /// Called once after binding the node listener, before exposing management.
    pub(crate) fn start_at_boot(&self, mode: NodeMode) {
        self.start_known_peers(mode == NodeMode::Startup);
    }

    fn start_known_peers(&self, startup_dial: bool) {
        match self.inner.directory.checked_peers() {
            Ok(peers) => {
                for peer in peers {
                    // Only enumerate the peers here. Each worker reads its own
                    // credentials and addresses at the time of the decision.
                    self.ensure_worker_at_start(&peer, startup_dial);
                }
            }
            // A delayed enumeration can restore ordinary workers, but cannot
            // grant a dial opportunity after the startup snapshot.
            Err(error) if error.is_sqlite_contention() => self.retry_discovery(),
            Err(_) => self.log_discovery_failure(),
        }
    }

    fn log_discovery_failure(&self) {
        if let Some(sink) = &self.inner.log_sink {
            sink("peer discovery_storage_unavailable");
        }
    }

    fn retry_discovery(&self) {
        let mut state = self.inner.state.lock().expect("peer state");
        if state.stopped
            || state
                .discovery
                .as_ref()
                .is_some_and(|task| !task.is_finished())
        {
            return;
        }
        let weak = Arc::downgrade(&self.inner);
        let deadline = tokio::time::Instant::now() + super::config::DIRECTORY_SYNC_TIMEOUT;
        state.discovery = Some(self.inner.handle.spawn(async move {
            let result =
                retry::asynchronous(
                    Limit::Until(deadline.into_std()),
                    || weak.strong_count() == 0,
                    |_| {
                        std::future::ready(weak.upgrade().map_or_else(
                            || Ok(Vec::new()),
                            |inner| inner.directory.checked_peers(),
                        ))
                    },
                )
                .await;
            if let Some(inner) = weak.upgrade() {
                let manager = PeerManager { inner };
                match result {
                    Ok(peers) if tokio::time::Instant::now() < deadline => {
                        for peer in peers {
                            manager.ensure_worker(&peer);
                        }
                    }
                    _ => manager.log_discovery_failure(),
                }
            }
        }));
    }

    fn ensure_worker(&self, peer: &str) -> Option<WorkerHandle> {
        self.ensure_worker_at_start(peer, false)
    }

    fn ensure_worker_at_start(&self, peer: &str, startup_dial: bool) -> Option<WorkerHandle> {
        // The stopped check, worker creation and join registration all happen
        // under the same state lock that shutdown takes, so a worker cannot be
        // created after shutdown has cleared the manager.
        let mut state = self.inner.state.lock().expect("peer state");
        if state.stopped {
            return None;
        }
        if let Some(handle) = state.workers.get(peer) {
            return Some(handle.clone());
        }
        if peer.len() != 64
            || !peer
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
        {
            return None;
        }
        let (cmd_tx, cmd_rx) = mpsc::channel(8);
        let refresh = RefreshSignal::new();
        let join = Worker::spawn(
            &self.inner.handle,
            self.inner.local_node_id.clone(),
            peer.to_owned(),
            self.inner.cfg.clone(),
            Arc::clone(&self.inner.dispatcher),
            self.inner.directory_sync.clone(),
            self.inner.health.clone(),
            self.inner
                .invoke
                .lock()
                .ok()
                .and_then(|slot| slot.as_ref().and_then(|weak| weak.upgrade())),
            self.inner
                .tcp
                .lock()
                .ok()
                .and_then(|slot| slot.as_ref().and_then(|weak| weak.upgrade())),
            self.inner
                .revocation
                .lock()
                .ok()
                .and_then(|slot| slot.clone()),
            self.inner.local_key.clone(),
            Arc::clone(&self.inner.directory),
            Arc::clone(&self.inner.statuses),
            Arc::clone(&self.inner.transitions),
            self.inner.log_sink.clone(),
            Arc::clone(&refresh),
            Arc::clone(&self.inner.stop_gate),
            cmd_rx,
            startup_dial,
        );
        let handle = WorkerHandle {
            command: cmd_tx,
            refresh,
        };
        state.workers.insert(peer.to_owned(), handle.clone());
        state.joins.insert(peer.to_owned(), join);
        Some(handle)
    }

    /// Route one accepted passive Ready session to its peer worker.
    ///
    /// A session for an unknown peer or arriving after shutdown is closed.
    pub async fn offer_accepted(&self, session: TransportSession) {
        let peer = session.peer().node_id().to_owned();
        let Some(handle) = self.ensure_worker(&peer) else {
            let _ = session.disconnect().await;
            return;
        };
        if let Err(error) = handle.command.send(PeerCommand::Accepted(session)).await
            && let PeerCommand::Accepted(session) = error.0
        {
            let _ = session.disconnect().await;
        }
    }

    /// Re-reads relations and configuration for `peer` and re-evaluates its
    /// connection state (for example after link, unlink or config change).
    ///
    /// Explicit refreshes are coalesced through a sticky wake-up signal, so
    /// they remain guaranteed even when the ordinary command queue is full.
    pub fn refresh_peer(&self, peer: &str) {
        if let Some(handle) = self.ensure_worker(peer) {
            handle.refresh.request();
        }
    }

    /// Requests a connection evaluation; concurrent callers share the single
    /// worker and its single retry task.
    ///
    /// Ordinary requests never clear a permanent failure, reset the backoff
    /// attempt counter or dial before the scheduled retry deadline. Use
    /// [`PeerManager::refresh_peer`] only for explicit relation or
    /// configuration changes.
    pub fn ensure_connected(&self, peer: &str) {
        if let Some(handle) = self.ensure_worker(peer) {
            let _ = handle.command.try_send(PeerCommand::EnsureConnected);
        }
    }

    /// Attaches the remote revocation handler applied to received
    /// `relation.revoke` notifications.
    pub fn attach_revocation_handler(&self, handler: Arc<dyn RemoteRevocationHandler>) {
        if let Ok(mut slot) = self.inner.revocation.lock() {
            *slot = Some(handler);
        }
    }

    pub(crate) fn local_revocation_signal(&self, peer: &str) -> Option<Arc<RefreshSignal>> {
        self.inner
            .state
            .lock()
            .expect("peer state")
            .workers
            .get(peer)
            .map(|handle| Arc::clone(&handle.refresh))
    }

    /// Sends one best-effort protocol 1.0 `relation.revoke` notification to
    /// `peer` on its current Ready session control stream.
    pub fn notify_relation_revoke(&self, peer: &str, message: RelationRevoke) {
        let handle = self
            .inner
            .state
            .lock()
            .ok()
            .and_then(|state| state.workers.get(peer).cloned());
        if let Some(handle) = handle {
            let _ = handle
                .command
                .try_send(PeerCommand::NotifyRevoke { message });
        }
    }

    /// Attaches the invocation coordinator used for inbound business streams
    /// and entry-side outbound service channels.
    ///
    /// Must be called before [`PeerManager::start`] so new workers inherit it.
    pub fn attach_invocation(&self, coordinator: Arc<InvocationCoordinator>) {
        if let Ok(mut slot) = self.inner.invoke.lock() {
            *slot = Some(Arc::downgrade(&coordinator));
        }
        for handle in self
            .inner
            .state
            .lock()
            .map(|state| state.workers.values().cloned().collect::<Vec<_>>())
            .unwrap_or_default()
        {
            let _ = handle.command.try_send(PeerCommand::EnsureConnected);
        }
    }

    /// Attaches the TCP forwarding coordinator used for inbound protocol 1.0
    /// TCP channels and entry-side tunnel establishment.
    ///
    /// Must be called before [`PeerManager::start`] so new workers inherit it.
    pub fn attach_tcp(&self, coordinator: Arc<TcpCoordinator>) {
        if let Ok(mut slot) = self.inner.tcp.lock() {
            *slot = Some(Arc::downgrade(&coordinator));
        }
        for handle in self
            .inner
            .state
            .lock()
            .map(|state| state.workers.values().cloned().collect::<Vec<_>>())
            .unwrap_or_default()
        {
            let _ = handle.command.try_send(PeerCommand::EnsureConnected);
        }
    }

    /// Opens one empty business stream on the current Ready session of `peer`
    /// at the expected generation.
    ///
    /// The caller writes the first frame itself; protocol 1.0 TCP forwarding
    /// writes `tcp.open` under its bounded establishment deadline.
    pub async fn open_stream(
        &self,
        peer: &str,
        generation: u64,
    ) -> Result<TransportStream, OpenStreamError> {
        let Some(handle) = self.ensure_worker(peer) else {
            return Err(OpenStreamError::Unavailable);
        };
        let (reply_tx, reply_rx) = oneshot::channel();
        handle
            .command
            .send(PeerCommand::OpenStream {
                generation,
                request: OpenStreamRequest { reply: reply_tx },
            })
            .await
            .map_err(|_| OpenStreamError::Unavailable)?;
        reply_rx.await.map_err(|_| OpenStreamError::Unavailable)?
    }

    /// Returns the current Ready session generation of one peer, if any.
    pub fn current_generation(&self, peer: &str) -> Option<u64> {
        match self.status(peer)?.state {
            PeerConnectionState::Ready { generation, .. } => Some(generation),
            _ => None,
        }
    }

    /// Opens one business stream carrying `service.invoke` on the current
    /// Ready session of `peer` at the expected generation.
    pub async fn open_invoke_stream(
        &self,
        peer: &str,
        generation: u64,
        invoke: ServiceInvoke,
    ) -> Result<TransportStream, InvokeStreamError> {
        let Some(handle) = self.ensure_worker(peer) else {
            return Err(InvokeStreamError::Unavailable);
        };
        let (reply_tx, reply_rx) = oneshot::channel();
        handle
            .command
            .send(PeerCommand::OpenInvoke {
                generation,
                request: InvokeOpenRequest {
                    invoke,
                    reply: reply_tx,
                },
            })
            .await
            .map_err(|_| InvokeStreamError::Unavailable)?;
        reply_rx.await.map_err(|_| InvokeStreamError::Unavailable)?
    }

    /// Returns the observable status of one peer.
    pub fn status(&self, peer: &str) -> Option<PeerStatus> {
        self.inner
            .statuses
            .lock()
            .ok()
            .and_then(|statuses| statuses.get(peer).cloned())
    }

    /// Returns all known peer statuses sorted by peer node id.
    pub fn statuses(&self) -> Vec<PeerStatus> {
        self.inner
            .statuses
            .lock()
            .map(|statuses| statuses.values().cloned().collect())
            .unwrap_or_default()
    }

    /// Returns the recorded peer transitions (bounded ring buffer).
    pub fn transitions(&self) -> Vec<PeerTransition> {
        self.inner
            .transitions
            .lock()
            .map(|records| records.iter().cloned().collect())
            .unwrap_or_default()
    }

    pub(crate) fn defer_refresh(&self, peer: &str, deadline: std::time::Instant) {
        let mut state = self.inner.state.lock().expect("peer state");
        if state.stopped {
            return;
        }
        if state
            .deferred_refresh
            .get(peer)
            .is_some_and(|task| !task.is_finished())
        {
            return;
        }
        let inner = Arc::downgrade(&self.inner);
        let target = peer.to_owned();
        let task = self.inner.handle.spawn(async move {
            tokio::time::sleep_until(tokio::time::Instant::from_std(deadline)).await;
            if let Some(inner) = inner.upgrade() {
                PeerManager { inner }.refresh_peer(&target);
            }
        });
        state.deferred_refresh.insert(peer.to_owned(), task);
    }

    /// Stops all workers, cancels dialing/backoff/handshakes and joins tasks.
    ///
    /// After this returns, no new dial or reconnection is started and any late
    /// accepted session is closed by [`PeerManager::offer_accepted`].
    pub async fn shutdown(&self) {
        // Set the worker stop gate first. Workers hold this gate for each
        // synchronous evaluation, so after this point no pending refresh, due
        // backoff retry or queued command can start a new dial attempt.
        {
            let mut stopped = self.inner.stop_gate.lock().expect("stop gate");
            *stopped = true;
        }
        let (workers, joins, deferred, discovery) = {
            let mut state = self.inner.state.lock().expect("peer state");
            state.stopped = true;
            let workers: Vec<(String, WorkerHandle)> =
                std::mem::take(&mut state.workers).into_iter().collect();
            let joins: Vec<(String, JoinHandle<()>)> =
                std::mem::take(&mut state.joins).into_iter().collect();
            let deferred = std::mem::take(&mut state.deferred_refresh);
            for task in deferred.values() {
                task.abort();
            }
            let discovery = state.discovery.take();
            if let Some(task) = &discovery {
                task.abort();
            }
            (workers, joins, deferred, discovery)
        };
        // Dropping the command senders wakes every worker so it observes the
        // stop gate and exits.
        drop(workers);
        if let Some(task) = discovery {
            let _ = task.await;
        }
        for (_, task) in deferred {
            let _ = task.await;
        }
        let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
        for (_, join) in joins {
            let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
            if remaining.is_zero() || tokio::time::timeout(remaining, join).await.is_err() {
                break;
            }
        }
    }
}

#[cfg(test)]
mod deferred_tests {
    use super::*;
    struct EmptyDirectory;
    impl PeerDirectory for EmptyDirectory {
        fn peers(&self) -> Vec<String> {
            Vec::new()
        }
        fn environment(&self, _: &str) -> super::super::directory::PeerEnvironment {
            unreachable!("deferred refresh must be cancelled before evaluation")
        }
    }
    #[tokio::test]
    async fn production_deferred_refresh_is_coalesced_and_joined_at_shutdown() {
        let key = NodeKeypair::generate().unwrap();
        let node = key.node_id().to_owned();
        let dispatcher = Arc::new(SessionDispatcher::new(
            crate::session::HandshakeConfig::new(node.clone()),
        ));
        let manager = PeerManager::new(
            node,
            key,
            dispatcher,
            Arc::new(EmptyDirectory),
            PeerRuntimeConfig::default(),
            None,
        );
        let deadline = std::time::Instant::now() + Duration::from_secs(60);
        for _ in 0..1000 {
            manager.defer_refresh("peer", deadline);
        }
        let abort = {
            let state = manager.inner.state.lock().unwrap();
            assert_eq!(state.deferred_refresh.len(), 1);
            state.deferred_refresh["peer"].abort_handle()
        };
        tokio::time::timeout(Duration::from_millis(100), manager.shutdown())
            .await
            .unwrap();
        assert!(abort.is_finished());
        assert!(
            manager
                .inner
                .state
                .lock()
                .unwrap()
                .deferred_refresh
                .is_empty()
        );
    }
    #[tokio::test]
    async fn busy_peer_discovery_is_owned_recovers_and_stops() {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("discovery.sqlite");
        crate::storage::create_database(&path, &"a".repeat(64)).expect("create database");
        let store = crate::enrollment::EnrollmentStore::open(&path).unwrap();
        store.use_nonblocking_busy_policy().unwrap();
        let fault = store.read_fault();
        let connection = rusqlite::Connection::open(&path).unwrap();
        let peer = "a".repeat(64);
        connection.execute("INSERT INTO relations (peer, direction, state, epoch, grant_id, operation_id) VALUES (?1, 'inbound', 'active', 1, 'grant', 'op')", [&peer]).unwrap();
        let key = NodeKeypair::generate().unwrap();
        let node = key.node_id().to_owned();
        let directory = Arc::new(crate::peer::StorePeerDirectory::new(
            Arc::new(Mutex::new(store)),
            node.clone(),
            crate::config::NodeMode::Passive,
        ));
        let dispatcher = Arc::new(SessionDispatcher::new(
            crate::session::HandshakeConfig::new(node.clone()),
        ));
        let manager = PeerManager::new(
            node,
            key,
            dispatcher,
            directory,
            PeerRuntimeConfig::default(),
            None,
        );
        fault.store(true, std::sync::atomic::Ordering::Release);
        manager.start();
        assert!(manager.inner.state.lock().unwrap().workers.is_empty());
        assert!(manager.inner.state.lock().unwrap().discovery.is_some());
        fault.store(false, std::sync::atomic::Ordering::Release);
        let deadline = tokio::time::Instant::now() + Duration::from_secs(1);
        while !manager
            .inner
            .state
            .lock()
            .unwrap()
            .workers
            .contains_key(&peer)
        {
            assert!(tokio::time::Instant::now() < deadline);
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        fault.store(true, std::sync::atomic::Ordering::Release);
        manager.start();
        let abort = manager
            .inner
            .state
            .lock()
            .unwrap()
            .discovery
            .as_ref()
            .unwrap()
            .abort_handle();
        tokio::time::timeout(Duration::from_millis(100), manager.shutdown())
            .await
            .unwrap();
        assert!(abort.is_finished());
        fault.store(false, std::sync::atomic::Ordering::Release);
    }
}
