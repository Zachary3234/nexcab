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
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{Receiver, Sender, SyncSender, TryRecvError, channel, sync_channel};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use nexcab_gateway::{GatewayServeOutcome, GatewayServer};
use tokio::sync::watch;

/// Drain budget for daemon gateway shutdown (part of the 200 ms total budget).
pub const DAEMON_GATEWAY_DRAIN_BUDGET: Duration = Duration::from_millis(100);
/// Hard cutoff for aborting/collecting gateway connection tasks.
pub const DAEMON_GATEWAY_HARD_CUTOFF: Duration = Duration::from_millis(120);
/// Target deadline for collecting gateway tasks/thread from stop origin.
pub const DAEMON_GATEWAY_THREAD_TARGET: Duration = Duration::from_millis(160);
/// Linux clean-shutdown acceptance budget from signal to process exit.
pub const DAEMON_SHUTDOWN_BUDGET: Duration = Duration::from_millis(200);
/// Startup timeout for the dedicated gateway runtime thread handshake.
pub const GATEWAY_STARTUP_TIMEOUT: Duration = Duration::from_secs(10);

/// Event reported when the dedicated gateway thread exits.
#[derive(Debug)]
pub enum GatewayThreadExit {
    /// The gateway listener stopped through its controlled shutdown path.
    Stopped(GatewayServeOutcome),
    /// The gateway thread failed before producing a listener outcome.
    Failed(String),
}

/// Handle to the dedicated gateway runtime thread and its startup handshake.
pub struct GatewayService {
    ready_rx: Receiver<Result<SocketAddr, String>>,
    exit_rx: Receiver<GatewayThreadExit>,
    stop_tx: watch::Sender<bool>,
    join: Option<JoinHandle<()>>,
}

fn run_gateway_thread(
    listen_addr: SocketAddr,
    routes: Arc<RegistryRouteSource>,
    stop_rx: watch::Receiver<bool>,
    ready_tx: SyncSender<Result<SocketAddr, String>>,
    exit_tx: Sender<GatewayThreadExit>,
    wake: Arc<AtomicBool>,
) {
    let runtime = match tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    {
        Ok(runtime) => runtime,
        Err(error) => {
            let _ = ready_tx.send(Err(format!("gateway runtime creation failed: {error}")));
            wake.store(true, Ordering::SeqCst);
            let _ = exit_tx.send(GatewayThreadExit::Failed(format!(
                "gateway runtime creation failed: {error}"
            )));
            return;
        }
    };
    let outcome = runtime.block_on(async move {
        let listener = match tokio::net::TcpListener::bind(listen_addr).await {
            Ok(listener) => listener,
            Err(error) => {
                let _ = ready_tx.send(Err(format!(
                    "gateway listen failed: {listen_addr}: {error}"
                )));
                return None;
            }
        };
        let local_addr = match listener.local_addr() {
            Ok(address) => address,
            Err(error) => {
                let _ = ready_tx.send(Err(format!("gateway local address query failed: {error}")));
                return None;
            }
        };
        let server = Arc::new(GatewayServer::new(routes));
        if ready_tx.send(Ok(local_addr)).is_err() {
            return None;
        }
        Some(
            server
                .serve_listener_with_policy(
                    listener,
                    stop_rx,
                    DAEMON_GATEWAY_DRAIN_BUDGET,
                    DAEMON_GATEWAY_HARD_CUTOFF,
                )
                .await,
        )
    });
    let event = match outcome {
        Some(outcome) => GatewayThreadExit::Stopped(outcome),
        None => GatewayThreadExit::Failed("gateway did not start serving".to_owned()),
    };
    wake.store(true, Ordering::SeqCst);
    let _ = exit_tx.send(event);
}

impl GatewayService {
    /// Spawns the dedicated gateway runtime thread and binds the configured
    /// loopback address inside it.
    pub fn spawn(
        listen_addr: SocketAddr,
        routes: Arc<RegistryRouteSource>,
        wake: Arc<AtomicBool>,
    ) -> Result<Self, String> {
        let (ready_tx, ready_rx) = sync_channel(1);
        let (exit_tx, exit_rx) = channel();
        let (stop_tx, stop_rx) = watch::channel(false);
        let join = thread::Builder::new()
            .name("nexcab-gateway".to_owned())
            .spawn(move || {
                run_gateway_thread(listen_addr, routes, stop_rx, ready_tx, exit_tx, wake);
            })
            .map_err(|error| format!("gateway thread spawn failed: {error}"))?;
        Ok(Self {
            ready_rx,
            exit_rx,
            stop_tx,
            join: Some(join),
        })
    }

    /// Waits for the gateway thread's startup handshake (runtime created and
    /// listener bound) and returns the actual local address.
    pub fn wait_ready(&self, timeout: Duration) -> Result<SocketAddr, String> {
        match self.ready_rx.recv_timeout(timeout) {
            Ok(result) => result,
            Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {
                Err("gateway startup handshake timed out".to_owned())
            }
            Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => {
                Err("gateway thread exited before startup handshake".to_owned())
            }
        }
    }

    /// Requests gateway stop; active requests get the configured drain window.
    pub fn stop(&self) {
        let _ = self.stop_tx.send(true);
    }

    /// Consumes an exit event if the gateway thread already finished.
    pub fn try_take_exit(&self) -> Option<GatewayThreadExit> {
        match self.exit_rx.try_recv() {
            Ok(event) => Some(event),
            Err(TryRecvError::Empty) => None,
            Err(TryRecvError::Disconnected) => Some(GatewayThreadExit::Failed(
                "gateway thread ended without reporting status".to_owned(),
            )),
        }
    }

    /// Blocks until the gateway thread has joined without consuming its exit
    /// event (use [`Self::take_exit`] afterwards).
    pub fn join_thread(&mut self) -> Result<(), String> {
        let Some(handle) = self.join.take() else {
            return Ok(());
        };
        handle
            .join()
            .map_err(|_| "gateway thread panicked".to_owned())
    }

    /// Takes the exit event reported by the gateway thread.
    pub fn take_exit(&self) -> Result<GatewayThreadExit, String> {
        match self.exit_rx.try_recv() {
            Ok(event) => Ok(event),
            Err(TryRecvError::Empty) => {
                Err("gateway thread joined without an exit event".to_owned())
            }
            Err(TryRecvError::Disconnected) => {
                Err("gateway thread exit event channel closed".to_owned())
            }
        }
    }
}

impl Drop for GatewayService {
    fn drop(&mut self) {
        self.stop();
        if let Some(handle) = self.join.take() {
            let _ = handle.join();
        }
    }
}
