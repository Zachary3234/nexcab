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

use std::net::SocketAddr;
use std::sync::mpsc::{Receiver, RecvTimeoutError, SyncSender, sync_channel};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use nexcab_gateway::{
    CredentialValidator, GatewayListener, GatewayServeOutcome, GatewayServer, RemoteNodeRouter,
    StopCause, StopCoordinator, TcpEntryResolver, TcpRedirectError, TcpRedirectFuture,
    WsEntrySessions,
};

use crate::directory_sync::{DirectorySyncCoordinator, NodeResolution};
use crate::tcp::forward::{EntryDenial, TcpCoordinator};
use crate::tcp::management::TcpMappingHandle;
use crate::tcp::mapping::MappingState;

/// Daemon resolver for `/node:{node_ref}/tcp/{service_id}` redirects.
///
/// Resolution is a point-in-time read-only check: it never refreshes the
/// directory, never triggers allocation, never creates or modifies listeners
/// and never forwards request bytes. The mapping lookup travels through the
/// bounded management command channel and the entry-side gate reuses the
/// listener admission layer.
pub(crate) struct DaemonTcpEntryResolver {
    directory_sync: Arc<DirectorySyncCoordinator>,
    tcp: Arc<TcpCoordinator>,
    mappings: TcpMappingHandle,
    local_node_id: String,
}

impl DaemonTcpEntryResolver {
    /// Creates the resolver from the runtime-owned coordinators and the
    /// bounded mapping management handle.
    pub(crate) fn new(
        directory_sync: Arc<DirectorySyncCoordinator>,
        tcp: Arc<TcpCoordinator>,
        mappings: TcpMappingHandle,
        local_node_id: String,
    ) -> Self {
        Self {
            directory_sync,
            tcp,
            mappings,
            local_node_id,
        }
    }
}

impl fmt::Debug for DaemonTcpEntryResolver {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("DaemonTcpEntryResolver")
            .field("local_node_id", &self.local_node_id)
            .finish_non_exhaustive()
    }
}

impl TcpEntryResolver for DaemonTcpEntryResolver {
    fn resolve_entry<'a>(
        &'a self,
        node_ref: &'a str,
        service_id: &'a str,
    ) -> TcpRedirectFuture<'a> {
        Box::pin(async move {
            let source_node_id = match self.directory_sync.resolve_node_reference(node_ref) {
                Ok(NodeResolution::Found(node_id)) => node_id,
                Ok(NodeResolution::NotFound) => return Err(TcpRedirectError::NodeNotFound),
                Ok(NodeResolution::Ambiguous) => {
                    return Err(TcpRedirectError::AmbiguousNodeReference);
                }
                Err(_) => return Err(TcpRedirectError::Unavailable),
            };
            // Local entries redirect through the local `/tcp/` route, never
            // through a remote mapping.
            if source_node_id == self.local_node_id {
                return Err(TcpRedirectError::NotFound);
            }
            let mapping = match self.mappings.lookup(&source_node_id, service_id).await {
                Ok(Some(mapping)) => mapping,
                // A revoked grant also hides its old mapping row.
                Ok(None) => return Err(TcpRedirectError::NotFound),
                // Overloaded or closed command channel.
                Err(_) => return Err(TcpRedirectError::Unavailable),
            };
            let Some(port) = mapping
                .assigned_port
                .filter(|_| mapping.state == MappingState::Active)
            else {
                return Err(TcpRedirectError::Unavailable);
            };
            // Entry-side gate: protocol capability, Ready session generation,
            // outbound grant, synchronized owner projection and shared
            // `tcp_port` entry, as a point-in-time check.
            match self
                .tcp
                .redirect_gate(&source_node_id, service_id, true, &mapping.grant_id, port)
            {
                Ok(()) => Ok(port),
                Err(EntryDenial::Unauthorized) => Err(TcpRedirectError::Unauthorized),
                Err(EntryDenial::NotFound) => Err(TcpRedirectError::NotFound),
                Err(_) => Err(TcpRedirectError::Unavailable),
            }
        })
    }
}

/// Startup timeout for the dedicated gateway runtime thread handshake.
pub const GATEWAY_STARTUP_TIMEOUT: Duration = Duration::from_secs(10);

#[derive(Clone)]
enum ServiceFault {
    None,
    #[cfg(test)]
    PanicAfterReady {
        trigger: Option<std::path::PathBuf>,
    },
}

/// Structured result returned by the gateway thread and consumed once by the
/// single main-thread join.
pub struct GatewayThreadResult {
    /// Serve outcome if the listener reached the serving phase.
    pub outcome: Option<GatewayServeOutcome>,
    /// Startup error reported before serving (duplicate of ready error).
    pub startup_error: Option<String>,
    /// Whether the controlled service loop unwound and was caught.
    pub panicked: bool,
    /// Time when the runtime was dropped, relative to shared T0.
    pub runtime_dropped_at: Option<Duration>,
}

struct ThreadExitGuard {
    coordinator: Arc<StopCoordinator>,
    handled: bool,
}

impl ThreadExitGuard {
    fn new(coordinator: Arc<StopCoordinator>) -> Self {
        Self {
            coordinator,
            handled: false,
        }
    }

    fn mark_handled(&mut self) {
        self.handled = true;
    }
}

impl Drop for ThreadExitGuard {
    fn drop(&mut self) {
        if !self.handled {
            self.coordinator
                .mark_failure_cause(StopCause::ThreadExitedUnexpected);
        }
        self.coordinator.mark_thread_exited();
    }
}

#[allow(clippy::too_many_arguments)]
fn run_gateway_thread(
    listen_addr: SocketAddr,
    routes: Arc<RegistryRouteSource>,
    router: Option<Arc<dyn RemoteNodeRouter>>,
    tcp_resolver: Option<Arc<dyn TcpEntryResolver>>,
    gateway_auth: Option<Arc<dyn CredentialValidator>>,
    ready_tx: SyncSender<Result<SocketAddr, String>>,
    coordinator: Arc<StopCoordinator>,
    fault: ServiceFault,
    ws_sessions: Arc<WsEntrySessions>,
) -> GatewayThreadResult {
    let mut guard = ThreadExitGuard::new(Arc::clone(&coordinator));
    let result = run_gateway_thread_inner(
        listen_addr,
        routes,
        router,
        tcp_resolver,
        gateway_auth,
        &ready_tx,
        &coordinator,
        fault,
        ws_sessions,
    );
    guard.mark_handled();
    result
}

#[allow(clippy::too_many_arguments)]
fn run_gateway_thread_inner(
    listen_addr: SocketAddr,
    routes: Arc<RegistryRouteSource>,
    router: Option<Arc<dyn RemoteNodeRouter>>,
    tcp_resolver: Option<Arc<dyn TcpEntryResolver>>,
    gateway_auth: Option<Arc<dyn CredentialValidator>>,
    ready_tx: &SyncSender<Result<SocketAddr, String>>,
    coordinator: &Arc<StopCoordinator>,
    fault: ServiceFault,
    ws_sessions: Arc<WsEntrySessions>,
) -> GatewayThreadResult {
    let runtime = match tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    {
        Ok(runtime) => runtime,
        Err(error) => {
            let message = format!("gateway runtime creation failed: {error}");
            coordinator.request_stop(StopCause::StartupFailure);
            let _ = ready_tx.send(Err(message.clone()));
            return GatewayThreadResult {
                outcome: None,
                startup_error: Some(message),
                panicked: false,
                runtime_dropped_at: None,
            };
        }
    };

    let listener_result =
        runtime.block_on(async { tokio::net::TcpListener::bind(listen_addr).await });
    let listener = match listener_result {
        Ok(listener) => listener,
        Err(error) => {
            let message = format!("gateway listen failed: {listen_addr}: {error}");
            coordinator.request_stop(StopCause::StartupFailure);
            let _ = ready_tx.send(Err(message.clone()));
            drop(runtime);
            return GatewayThreadResult {
                outcome: None,
                startup_error: Some(message),
                panicked: false,
                runtime_dropped_at: coordinator
                    .origin()
                    .map(|t0| Instant::now().saturating_duration_since(t0)),
            };
        }
    };
    let local_addr = match listener.local_addr() {
        Ok(address) => address,
        Err(error) => {
            let message = format!("gateway local address query failed: {error}");
            coordinator.request_stop(StopCause::StartupFailure);
            let _ = ready_tx.send(Err(message.clone()));
            drop(listener);
            drop(runtime);
            return GatewayThreadResult {
                outcome: None,
                startup_error: Some(message),
                panicked: false,
                runtime_dropped_at: coordinator
                    .origin()
                    .map(|t0| Instant::now().saturating_duration_since(t0)),
            };
        }
    };

    let mut server = GatewayServer::new(routes).with_ws_entry_sessions(ws_sessions);
    if let Some(router) = router {
        server = server.with_remote_router(router);
    }
    if let Some(resolver) = tcp_resolver {
        server = server.with_tcp_entry_resolver(resolver);
    }
    if let Some(validator) = gateway_auth {
        server = server.with_gateway_auth(validator);
    }
    let server = Arc::new(server);
    let mut gateway_listener = GatewayListener::new(server, listener, Arc::clone(coordinator));

    // cfg(test) seam: blocks inside the ready handshake before the ready
    // message is sent, while the main thread is waiting in wait_ready.
    #[cfg(test)]
    crate::app::test_hooks::barrier("ready_handshake");

    if coordinator.observe_stop(StopCause::StartupFailure) || coordinator.thread_exited() {
        let message = "gateway stopped before ready".to_owned();
        let _ = ready_tx.send(Err(message.clone()));
        let outcome = runtime.block_on(gateway_listener.finish(false));
        drop(runtime);
        let runtime_dropped_at = coordinator
            .origin()
            .map(|t0| Instant::now().saturating_duration_since(t0));
        return GatewayThreadResult {
            outcome: Some(outcome),
            startup_error: Some(message),
            panicked: false,
            runtime_dropped_at,
        };
    }
    if ready_tx.send(Ok(local_addr)).is_err() {
        let message = "gateway ready receiver closed".to_owned();
        coordinator.request_stop(StopCause::ControlLost);
        let outcome = runtime.block_on(gateway_listener.finish(false));
        drop(runtime);
        let runtime_dropped_at = coordinator
            .origin()
            .map(|t0| Instant::now().saturating_duration_since(t0));
        return GatewayThreadResult {
            outcome: Some(outcome),
            startup_error: Some(message),
            panicked: false,
            runtime_dropped_at,
        };
    }

    // Controlled unwind boundary around the serving loop only. The task set and
    // listener live in `gateway_listener` outside this closure so finish can
    // always cancel and collect every task before the runtime is destroyed.
    let run_result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        runtime.block_on(async {
            match fault {
                ServiceFault::None => gateway_listener.run().await,
                #[cfg(test)]
                ServiceFault::PanicAfterReady { trigger } => {
                    if let Some(path) = trigger {
                        tokio::select! {
                            _ = gateway_listener.run() => {}
                            _ = async {
                                while !path.exists() {
                                    tokio::time::sleep(Duration::from_millis(2)).await;
                                }
                                panic!("injected gateway panic after ready");
                            } => {}
                        }
                    } else {
                        panic!("injected gateway panic after ready");
                    }
                }
            }
        })
    }));
    let panicked = run_result.is_err();
    if panicked {
        coordinator.request_stop(StopCause::GatewayPanic);
    }
    let outcome = runtime.block_on(gateway_listener.finish(panicked));
    drop(runtime);
    let runtime_dropped_at = coordinator
        .origin()
        .map(|t0| Instant::now().saturating_duration_since(t0));
    GatewayThreadResult {
        outcome: Some(outcome),
        startup_error: None,
        panicked,
        runtime_dropped_at,
    }
}

/// Handle to the dedicated gateway runtime thread and its startup handshake.
pub struct GatewayService {
    ready_rx: Receiver<Result<SocketAddr, String>>,
    join: Option<JoinHandle<GatewayThreadResult>>,
    coordinator: Arc<StopCoordinator>,
    ws_sessions: Arc<WsEntrySessions>,
}

impl GatewayService {
    /// Spawns the dedicated gateway runtime thread using the shared process
    /// stop coordinator.
    ///
    /// `tcp_resolver` optionally serves the node-prefixed TCP redirect; when
    /// absent those requests answer 501 and every other route is unchanged.
    /// `gateway_auth` optionally attaches the inbound credential validator
    /// shared with the access-control entry decision; when absent the gateway
    /// performs no inbound validation (the trusted-network default).
    ///
    /// `ws_sessions` is the live local WebSocket session table shared with
    /// the service registry: registry commits close the sessions of entries
    /// that were removed, disabled, privatized, or lost their WebSocket
    /// policy (frozen contract 裁决 D). The startup path attaches the same
    /// table to the registry before spawning this service.
    pub fn spawn(
        listen_addr: SocketAddr,
        routes: Arc<RegistryRouteSource>,
        router: Option<Arc<dyn RemoteNodeRouter>>,
        tcp_resolver: Option<Arc<dyn TcpEntryResolver>>,
        gateway_auth: Option<Arc<dyn CredentialValidator>>,
        coordinator: Arc<StopCoordinator>,
        ws_sessions: Arc<WsEntrySessions>,
    ) -> Result<Self, String> {
        Self::spawn_with_fault(
            listen_addr,
            routes,
            router,
            tcp_resolver,
            gateway_auth,
            coordinator,
            ServiceFault::None,
            ws_sessions,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn spawn_with_fault(
        listen_addr: SocketAddr,
        routes: Arc<RegistryRouteSource>,
        router: Option<Arc<dyn RemoteNodeRouter>>,
        tcp_resolver: Option<Arc<dyn TcpEntryResolver>>,
        gateway_auth: Option<Arc<dyn CredentialValidator>>,
        coordinator: Arc<StopCoordinator>,
        fault: ServiceFault,
        ws_sessions: Arc<WsEntrySessions>,
    ) -> Result<Self, String> {
        let (ready_tx, ready_rx) = sync_channel(1);
        let coordinator_clone = Arc::clone(&coordinator);
        let ws_sessions_clone = Arc::clone(&ws_sessions);
        let join = thread::Builder::new()
            .name("nexcab-gateway".to_owned())
            .spawn(move || {
                run_gateway_thread(
                    listen_addr,
                    routes,
                    router,
                    tcp_resolver,
                    gateway_auth,
                    ready_tx,
                    coordinator_clone,
                    fault,
                    ws_sessions_clone,
                )
            })
            .map_err(|error| format!("gateway thread spawn failed: {error}"))?;
        Ok(Self {
            ready_rx,
            join: Some(join),
            coordinator,
            ws_sessions,
        })
    }

    /// Returns the live local WebSocket session table shared with the
    /// service registry (裁决 D close hook).
    pub fn ws_entry_sessions(&self) -> Arc<WsEntrySessions> {
        Arc::clone(&self.ws_sessions)
    }

    #[cfg(test)]
    fn spawn_test_panic(
        listen_addr: SocketAddr,
        routes: Arc<RegistryRouteSource>,
        coordinator: Arc<StopCoordinator>,
    ) -> Result<Self, String> {
        Self::spawn_with_fault(
            listen_addr,
            routes,
            None,
            None,
            None,
            coordinator,
            ServiceFault::PanicAfterReady { trigger: None },
            WsEntrySessions::new(),
        )
    }

    #[cfg(test)]
    pub(crate) fn spawn_test_panic_with_trigger(
        listen_addr: SocketAddr,
        routes: Arc<RegistryRouteSource>,
        router: Option<Arc<dyn RemoteNodeRouter>>,
        coordinator: Arc<StopCoordinator>,
        trigger: std::path::PathBuf,
    ) -> Result<Self, String> {
        Self::spawn_with_fault(
            listen_addr,
            routes,
            router,
            None,
            None,
            coordinator,
            ServiceFault::PanicAfterReady {
                trigger: Some(trigger),
            },
            WsEntrySessions::new(),
        )
    }

    /// Returns the shared stop coordinator.
    pub fn coordinator(&self) -> &Arc<StopCoordinator> {
        &self.coordinator
    }

    /// Whether the gateway thread has already finished.
    pub fn is_finished(&self) -> bool {
        self.join
            .as_ref()
            .map(|handle| handle.is_finished())
            .unwrap_or(true)
    }

    /// Waits for the gateway startup handshake in small slices so a stop
    /// signal is observed promptly while still sharing the startup deadline.
    pub fn wait_ready(&self, timeout: Duration) -> Result<SocketAddr, String> {
        let deadline = Instant::now() + timeout;
        loop {
            if self.coordinator.observe_stop(StopCause::StartupFailure)
                || self.coordinator.thread_exited()
            {
                return Err("gateway stopped during startup".to_owned());
            }
            let now = Instant::now();
            if now >= deadline {
                return Err("gateway startup handshake timed out".to_owned());
            }
            let slice = deadline
                .saturating_duration_since(now)
                .min(Duration::from_millis(10));
            match self.ready_rx.recv_timeout(slice) {
                Ok(result) => return result,
                Err(RecvTimeoutError::Timeout) => continue,
                Err(RecvTimeoutError::Disconnected) => {
                    return Err("gateway thread exited before startup handshake".to_owned());
                }
            }
        }
    }

    /// Joins the gateway thread exactly once and returns its structured result.
    pub fn join_thread(&mut self) -> Result<GatewayThreadResult, String> {
        let Some(handle) = self.join.take() else {
            return Err("gateway thread join was already consumed".to_owned());
        };
        handle
            .join()
            .map_err(|_| "gateway thread panicked".to_owned())
    }
}

impl Drop for GatewayService {
    fn drop(&mut self) {
        if let Some(handle) = self.join.take() {
            if !self.coordinator.is_stopped() {
                self.coordinator.request_stop(StopCause::ControlLost);
            }
            let _ = handle.join();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use nexcab_gateway::{FAILURE_THREAD_EXIT, StopCause, StopCoordinator};

    #[test]
    fn thread_exit_guard_marks_unwind_and_normal_exit() {
        let coordinator = Arc::new(StopCoordinator::new());
        let shared = Arc::clone(&coordinator);
        let joined = std::thread::spawn(move || {
            let _guard = ThreadExitGuard::new(shared);
            panic!("injected thread panic");
        })
        .join();
        assert!(joined.is_err());
        assert!(coordinator.thread_exited());
        assert_eq!(
            coordinator.failures() & FAILURE_THREAD_EXIT,
            FAILURE_THREAD_EXIT
        );

        let coordinator = Arc::new(StopCoordinator::new());
        let shared = Arc::clone(&coordinator);
        std::thread::spawn(move || {
            let mut guard = ThreadExitGuard::new(shared);
            guard.mark_handled();
        })
        .join()
        .expect("handled thread exits normally");
        assert!(coordinator.thread_exited());
        assert!(!coordinator.has_failure());
    }

    #[test]
    fn gateway_thread_panic_after_ready_is_caught_and_cleaned() {
        let temp = tempfile::tempdir().expect("temp dir");
        let services_dir = temp.path().join("services");
        std::fs::create_dir(&services_dir).expect("services dir");
        let (registry, consumer) = ServiceRegistry::open(&services_dir, 8).expect("registry open");
        let routes = Arc::new(RegistryRouteSource::new(Arc::new(registry), Some(consumer)));
        let coordinator = Arc::new(StopCoordinator::new());
        let mut service = GatewayService::spawn_test_panic(
            "127.0.0.1:0".parse().expect("addr"),
            routes,
            Arc::clone(&coordinator),
        )
        .expect("spawn test gateway");
        let address = service
            .wait_ready(Duration::from_secs(2))
            .expect("ready before injected panic");
        assert_ne!(address.port(), 0);
        // Publish of the GatewayPanic cause and the thread exit flag are two
        // separate events; wait on a shared deadline for both before asserting
        // the cause, the join result, and the cleanup state.
        let deadline = Instant::now() + Duration::from_secs(10);
        while !(coordinator.is_stopped() && coordinator.thread_exited())
            && Instant::now() < deadline
        {
            std::thread::sleep(Duration::from_millis(2));
        }
        assert!(
            coordinator.is_stopped() && coordinator.thread_exited(),
            "gateway stop/exit not observed before deadline: stopped={} exited={} first_cause={:?}",
            coordinator.is_stopped(),
            coordinator.thread_exited(),
            coordinator.first_cause()
        );
        assert_eq!(coordinator.first_cause(), Some(StopCause::GatewayPanic));
        let result = service.join_thread().expect("join after panic");
        assert!(result.panicked);
        let outcome = result.outcome.expect("controlled finish outcome");
        assert!(outcome.panicked);
        assert_eq!(outcome.active_tasks_after, 0);
        assert_eq!(coordinator.active_tasks(), 0);
        assert!(coordinator.failures() & nexcab_gateway::FAILURE_PANIC != 0);
        assert!(result.runtime_dropped_at.is_some());
    }
    #[test]
    fn ready_receiver_closed_cleans_up_via_control_lost() {
        let temp = tempfile::tempdir().expect("temp dir");
        let services_dir = temp.path().join("services");
        std::fs::create_dir(&services_dir).expect("services dir");
        let (registry, consumer) = ServiceRegistry::open(&services_dir, 8).expect("registry");
        let routes = Arc::new(RegistryRouteSource::new(Arc::new(registry), Some(consumer)));
        let coordinator = Arc::new(StopCoordinator::new());
        let service = GatewayService::spawn(
            "127.0.0.1:0".parse().expect("addr"),
            routes,
            None,
            None,
            None,
            Arc::clone(&coordinator),
            WsEntrySessions::new(),
        )
        .expect("spawn");
        drop(service);
        assert!(coordinator.is_stopped());
        assert_eq!(coordinator.first_cause(), Some(StopCause::ControlLost));
        assert!(coordinator.thread_exited());
        assert_eq!(coordinator.active_tasks(), 0);
        assert!(coordinator.failures() & nexcab_gateway::FAILURE_CONTROL_LOST != 0);
    }
}

#[cfg(test)]
mod tcp_resolver_tests {
    use std::sync::Arc;

    use nexcab_gateway::TcpEntryResolver;
    use nexcab_protocol::message::{
        DirectoryEntry, DirectoryUpdate, EndpointType, ServiceStatus, ServiceSummary,
    };
    use nexcab_protocol::version::{NegotiatedCapabilities, ProtocolVersion};

    use super::{DaemonTcpEntryResolver, EntryDenial, TcpRedirectError};
    use crate::config::TcpPool;
    use crate::directory_sync::DirectorySyncCoordinator;
    use crate::node::session::NegotiatedSession;
    use crate::services::ServiceRegistry;
    use crate::tcp::forward::TcpCoordinator;
    use crate::tcp::management::{TcpMappingHandle, command_channel};
    use crate::tcp::runtime::MappingWorker;

    const LOCAL_NODE: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const REMOTE_NODE: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
    const GRANT_ID: &str = "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc";
    const DISPLAY_NAME: &str = "owner-node";

    fn negotiated(
        protocol: ProtocolVersion,
        tcp_version: Option<u32>,
        complete: bool,
    ) -> NegotiatedSession {
        let mut capabilities = NegotiatedCapabilities::new();
        if let Some(version) = tcp_version {
            capabilities.insert("tcp".to_owned(), version);
            if complete {
                capabilities.insert("tcp.complete".to_owned(), 1);
            }
        }
        NegotiatedSession {
            protocol,
            capabilities,
        }
    }

    fn ready_tcp() -> NegotiatedSession {
        negotiated(ProtocolVersion::new(1, 0), Some(1), true)
    }

    /// A free loopback port released again so the mapping worker can bind it.
    fn free_pool_port() -> u16 {
        static NEXT: std::sync::atomic::AtomicU16 = std::sync::atomic::AtomicU16::new(43_000);
        for _ in 0..1000 {
            let port = NEXT.fetch_add(32, std::sync::atomic::Ordering::Relaxed);
            if let Ok(bound) = crate::tcp::listener::bind_loopback(port) {
                bound.release();
                return port;
            }
        }
        panic!("no free loopback port for the resolver fixture");
    }

    /// Fixture with a running mapping worker: the remote owner projects two
    /// shared `tcp_port` entries (`echo`, `echo2`) and one `http_path` entry
    /// (`httpp`) under a single-port pool, so `echo` allocates the pool port
    /// and `echo2` stays `unallocated`.
    struct ResolverFixture {
        _temp: tempfile::TempDir,
        path: std::path::PathBuf,
        directory: Arc<DirectorySyncCoordinator>,
        coordinator: Arc<TcpCoordinator>,
        worker: MappingWorker,
        handle: TcpMappingHandle,
        pool_port: u16,
    }

    impl ResolverFixture {
        async fn new() -> Self {
            let temp = tempfile::tempdir().expect("temp dir");
            let path = temp.path().join("tcp.sqlite");
            crate::storage::create_database(&path, LOCAL_NODE).expect("create database");
            let directory = Arc::new(
                DirectorySyncCoordinator::open(&path, LOCAL_NODE).expect("directory sync open"),
            );
            let connection = rusqlite::Connection::open(&path).expect("mapping database");
            connection
                .execute(
                    "INSERT INTO relations (peer,direction,state,epoch,grant_id,operation_id) \
                     VALUES (?1,'outbound','active',1,?2,'operation')",
                    rusqlite::params![REMOTE_NODE, GRANT_ID],
                )
                .expect("outbound relation");
            drop(connection);
            directory.on_session_ready(REMOTE_NODE, 1);
            directory
                .apply_snapshot(
                    REMOTE_NODE,
                    1,
                    GRANT_ID,
                    &DirectoryUpdate {
                        node_id: REMOTE_NODE.to_owned(),
                        node_name: DISPLAY_NAME.to_owned(),
                        version: 1,
                        grant_id: Some(GRANT_ID.to_owned()),
                        entries: vec![tcp_entry("echo"), tcp_entry("echo2"), http_entry("httpp")],
                    },
                )
                .expect("remote projection");
            let services = temp.path().join("services");
            std::fs::create_dir(&services).expect("services dir");
            let (registry, _) = ServiceRegistry::open(services, 8).expect("registry open");
            let coordinator = Arc::new(TcpCoordinator::new(
                LOCAL_NODE,
                directory.clone(),
                Arc::new(registry),
            ));
            let pool_port = free_pool_port();
            let pool = TcpPool {
                start: pool_port,
                end: pool_port,
            };
            let (handle, receiver) = command_channel();
            let mut worker = MappingWorker::spawn_with_commands(
                path.clone(),
                pool,
                Arc::clone(&coordinator),
                receiver,
            )
            .expect("mapping worker spawn");
            worker.ready().await.expect("mapping worker ready");
            Self {
                _temp: temp,
                path,
                directory,
                coordinator,
                worker,
                handle,
                pool_port,
            }
        }

        fn resolver(&self) -> DaemonTcpEntryResolver {
            DaemonTcpEntryResolver::new(
                Arc::clone(&self.directory),
                Arc::clone(&self.coordinator),
                self.handle.clone(),
                LOCAL_NODE.to_owned(),
            )
        }

        fn register_session(&self, session: &NegotiatedSession) {
            self.coordinator.on_session_ready(REMOTE_NODE, 1, session);
        }

        async fn shutdown(mut self) {
            self.worker.request_stop();
            let _ = self.worker.shutdown().await;
        }
    }

    fn tcp_entry(entry_id: &str) -> DirectoryEntry {
        DirectoryEntry {
            service: ServiceSummary {
                entry_id: entry_id.to_owned(),
                name: entry_id.to_owned(),
                endpoint_type: EndpointType::TcpPort,
                endpoint: None,
                group_id: "tcp".to_owned(),
                group_name: "TCP".to_owned(),
            },
            status: ServiceStatus::Unknown,
            last_updated: 0,
        }
    }

    fn http_entry(entry_id: &str) -> DirectoryEntry {
        DirectoryEntry {
            service: ServiceSummary {
                entry_id: entry_id.to_owned(),
                name: entry_id.to_owned(),
                endpoint_type: EndpointType::HttpPath,
                endpoint: Some("/web/".to_owned()),
                group_id: "web".to_owned(),
                group_name: "Web".to_owned(),
            },
            status: ServiceStatus::Unknown,
            last_updated: 0,
        }
    }

    #[tokio::test]
    async fn resolver_returns_assigned_port_for_full_id_prefix_and_display_name() {
        let fixture = ResolverFixture::new().await;
        fixture.register_session(&ready_tcp());
        let resolver = fixture.resolver();
        assert_eq!(
            resolver.resolve_entry(REMOTE_NODE, "echo").await,
            Ok(fixture.pool_port)
        );
        assert_eq!(
            resolver.resolve_entry(&REMOTE_NODE[..5], "echo").await,
            Ok(fixture.pool_port)
        );
        assert_eq!(
            resolver.resolve_entry(DISPLAY_NAME, "echo").await,
            Ok(fixture.pool_port)
        );
        fixture.shutdown().await;
    }

    #[tokio::test]
    async fn resolver_distinguishes_unknown_nodes_from_missing_entries() {
        let fixture = ResolverFixture::new().await;
        let resolver = fixture.resolver();
        // The local node id never resolves through a remote mapping.
        assert_eq!(
            resolver.resolve_entry(LOCAL_NODE, "echo").await,
            Err(TcpRedirectError::NotFound)
        );
        // An unknown node and a missing service have distinct diagnostics.
        assert_eq!(
            resolver.resolve_entry("ghost-node", "echo").await,
            Err(TcpRedirectError::NodeNotFound)
        );
        assert_eq!(
            resolver.resolve_entry(REMOTE_NODE, "missing").await,
            Err(TcpRedirectError::NotFound)
        );
        // The `http_path` projection entry has no mapping row.
        assert_eq!(
            resolver.resolve_entry(REMOTE_NODE, "httpp").await,
            Err(TcpRedirectError::NotFound)
        );
        fixture.shutdown().await;
    }

    #[tokio::test]
    async fn resolver_maps_inactive_mapping_and_dead_channel_to_unavailable() {
        let fixture = ResolverFixture::new().await;
        fixture.register_session(&ready_tcp());
        let resolver = fixture.resolver();
        // The second entry stays `unallocated` under the single-port pool.
        assert_eq!(
            resolver.resolve_entry(REMOTE_NODE, "echo2").await,
            Err(TcpRedirectError::Unavailable)
        );
        // A resolver whose command channel receiver is gone reports the
        // channel as unavailable.
        let (_dead_handle, receiver) = command_channel();
        drop(receiver);
        let dead = DaemonTcpEntryResolver::new(
            Arc::clone(&fixture.directory),
            Arc::clone(&fixture.coordinator),
            _dead_handle,
            LOCAL_NODE.to_owned(),
        );
        assert_eq!(
            dead.resolve_entry(REMOTE_NODE, "echo").await,
            Err(TcpRedirectError::Unavailable)
        );
        fixture.shutdown().await;
    }

    #[tokio::test]
    async fn resolver_gate_maps_protocol_and_session_denials_to_unavailable() {
        let fixture = ResolverFixture::new().await;
        let resolver = fixture.resolver();
        // No Ready session at all.
        assert_eq!(
            resolver.resolve_entry(REMOTE_NODE, "echo").await,
            Err(TcpRedirectError::Unavailable)
        );
        // Negotiated tcp:2 only.
        fixture.register_session(&negotiated(ProtocolVersion::new(1, 0), Some(2), true));
        assert_eq!(
            resolver.resolve_entry(REMOTE_NODE, "echo").await,
            Err(TcpRedirectError::Unavailable)
        );
        // Legacy tcp:3 has no intersection with tcp:1 (fail-closed).
        fixture.register_session(&negotiated(ProtocolVersion::new(1, 0), Some(3), true));
        assert_eq!(
            resolver.resolve_entry(REMOTE_NODE, "echo").await,
            Err(TcpRedirectError::Unavailable)
        );
        // Protocol major mismatch.
        fixture.register_session(&negotiated(ProtocolVersion::new(2, 0), Some(1), true));
        assert_eq!(
            resolver.resolve_entry(REMOTE_NODE, "echo").await,
            Err(TcpRedirectError::Unavailable)
        );
        // tcp:1 without the completion marker.
        fixture.register_session(&negotiated(ProtocolVersion::new(1, 0), Some(1), false));
        assert_eq!(
            resolver.resolve_entry(REMOTE_NODE, "echo").await,
            Err(TcpRedirectError::Unavailable)
        );
        // The full gate passes.
        fixture.register_session(&ready_tcp());
        assert_eq!(
            resolver.resolve_entry(REMOTE_NODE, "echo").await,
            Ok(fixture.pool_port)
        );
        fixture.shutdown().await;
    }

    #[tokio::test]
    async fn resolver_gate_maps_grant_and_projection_denials() {
        let fixture = ResolverFixture::new().await;
        fixture.register_session(&ready_tcp());
        let resolver = fixture.resolver();
        assert_eq!(
            resolver.resolve_entry(REMOTE_NODE, "echo").await,
            Ok(fixture.pool_port)
        );
        // Revoked mappings disappear from lookup, even with a Ready session.
        let connection = rusqlite::Connection::open(&fixture.path).expect("mapping database");
        connection
            .execute(
                "DELETE FROM relations WHERE peer = ?1",
                rusqlite::params![REMOTE_NODE],
            )
            .expect("delete relation");
        for entry in ["echo", "missing"] {
            assert_eq!(
                resolver.resolve_entry(REMOTE_NODE, entry).await,
                Err(TcpRedirectError::NotFound)
            );
        }
        // Revocation between lookup and the final gate still denies an
        // already selected mapping as unauthorized.
        assert!(matches!(
            fixture.coordinator.redirect_gate(
                REMOTE_NODE,
                "echo",
                true,
                GRANT_ID,
                fixture.pool_port
            ),
            Err(EntryDenial::Unauthorized)
        ));
        // Restoring the grant recovers the redirect.
        connection
            .execute(
                "INSERT INTO relations (peer,direction,state,epoch,grant_id,operation_id) \
                 VALUES (?1,'outbound','active',1,?2,'operation')",
                rusqlite::params![REMOTE_NODE, GRANT_ID],
            )
            .expect("restore relation");
        assert_eq!(
            resolver.resolve_entry(REMOTE_NODE, "echo").await,
            Ok(fixture.pool_port)
        );
        // Without the synchronized owner projection the entry is not found.
        connection
            .execute(
                "DELETE FROM remote_directory_projections WHERE source_node_id = ?1",
                rusqlite::params![REMOTE_NODE],
            )
            .expect("delete projection");
        assert_eq!(
            resolver.resolve_entry(REMOTE_NODE, "echo").await,
            Err(TcpRedirectError::NotFound)
        );
        drop(connection);
        fixture.shutdown().await;
    }
}
