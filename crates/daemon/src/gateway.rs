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
    GatewayListener, GatewayServeOutcome, GatewayServer, RemoteNodeRouter, StopCause,
    StopCoordinator,
};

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

fn run_gateway_thread(
    listen_addr: SocketAddr,
    routes: Arc<RegistryRouteSource>,
    router: Option<Arc<dyn RemoteNodeRouter>>,
    ready_tx: SyncSender<Result<SocketAddr, String>>,
    coordinator: Arc<StopCoordinator>,
    fault: ServiceFault,
) -> GatewayThreadResult {
    let mut guard = ThreadExitGuard::new(Arc::clone(&coordinator));
    let result =
        run_gateway_thread_inner(listen_addr, routes, router, &ready_tx, &coordinator, fault);
    guard.mark_handled();
    result
}

fn run_gateway_thread_inner(
    listen_addr: SocketAddr,
    routes: Arc<RegistryRouteSource>,
    router: Option<Arc<dyn RemoteNodeRouter>>,
    ready_tx: &SyncSender<Result<SocketAddr, String>>,
    coordinator: &Arc<StopCoordinator>,
    fault: ServiceFault,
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

    let mut server = GatewayServer::new(routes);
    if let Some(router) = router {
        server = server.with_remote_router(router);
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
}

impl GatewayService {
    /// Spawns the dedicated gateway runtime thread using the shared process
    /// stop coordinator.
    pub fn spawn(
        listen_addr: SocketAddr,
        routes: Arc<RegistryRouteSource>,
        router: Option<Arc<dyn RemoteNodeRouter>>,
        coordinator: Arc<StopCoordinator>,
    ) -> Result<Self, String> {
        Self::spawn_with_fault(listen_addr, routes, router, coordinator, ServiceFault::None)
    }

    fn spawn_with_fault(
        listen_addr: SocketAddr,
        routes: Arc<RegistryRouteSource>,
        router: Option<Arc<dyn RemoteNodeRouter>>,
        coordinator: Arc<StopCoordinator>,
        fault: ServiceFault,
    ) -> Result<Self, String> {
        let (ready_tx, ready_rx) = sync_channel(1);
        let coordinator_clone = Arc::clone(&coordinator);
        let join = thread::Builder::new()
            .name("nexcab-gateway".to_owned())
            .spawn(move || {
                run_gateway_thread(
                    listen_addr,
                    routes,
                    router,
                    ready_tx,
                    coordinator_clone,
                    fault,
                )
            })
            .map_err(|error| format!("gateway thread spawn failed: {error}"))?;
        Ok(Self {
            ready_rx,
            join: Some(join),
            coordinator,
        })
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
            coordinator,
            ServiceFault::PanicAfterReady { trigger: None },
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
            coordinator,
            ServiceFault::PanicAfterReady {
                trigger: Some(trigger),
            },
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
            Arc::clone(&coordinator),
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
