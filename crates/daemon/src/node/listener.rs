//! Restricted SSH enrollment listener, peer manager startup and lifecycle.

use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use nexcab_transport::enrollment::{EnrollmentServer, EnrollmentServerConfig};
use nexcab_transport::public_key_fingerprint;
use tokio::sync::{mpsc, watch};

use crate::config::{DaemonConfig, NodeListener};
use crate::directory_sync::DirectorySyncCoordinator;
use crate::identity::Identity;
use crate::invoke::InvocationCoordinator;
use crate::logging::Logger;
use crate::peer::{PeerDirectory, PeerLogSink, PeerManager, PeerRuntimeConfig, StorePeerDirectory};
use crate::runtime::wait_for_thread;
use crate::session::{HandshakeConfig, SessionDispatcher};

use super::authority::DaemonAuthority;
use super::manager::NodeManager;
use super::revocation::RemoteRevocationApplier;

/// Spawns the restricted SSH enrollment listener on a dedicated runtime thread.
pub struct EnrollmentService {
    join: Option<std::thread::JoinHandle<Result<(), String>>>,
    shutdown_tx: watch::Sender<bool>,
    addr: SocketAddr,
    addrs: Vec<SocketAddr>,
    node_id: String,
    peers: PeerManager,
    failure: Arc<AtomicBool>,
}

struct NodeFailureGuard {
    failure: Arc<AtomicBool>,
    orderly: bool,
}

impl Drop for NodeFailureGuard {
    fn drop(&mut self) {
        if !self.orderly {
            self.failure.store(true, Ordering::Release);
        }
    }
}

impl EnrollmentService {
    /// Binds and starts a passive listener with default peer configuration.
    pub fn spawn(
        listen: SocketAddr,
        manager: &NodeManager,
        identity: &Identity,
        startup_timeout: Duration,
    ) -> Result<Self, String> {
        let config = DaemonConfig {
            node_listener: NodeListener::Single(listen),
            node_listen: listen,
            ..DaemonConfig::default()
        };
        Self::spawn_with_config(&config, manager, identity, startup_timeout, None)
    }

    /// Binds and starts the listener and peer manager, returning the service.
    ///
    /// The peer manager runs on the listener runtime; shutdown joins the
    /// listener, stops the peer manager and only then drops the runtime. When
    /// `log_path` is set, peer transitions are appended to that daemon log.
    pub fn spawn_with_config(
        config: &DaemonConfig,
        manager: &NodeManager,
        identity: &Identity,
        startup_timeout: Duration,
        log_path: Option<PathBuf>,
    ) -> Result<Self, String> {
        Self::spawn_with_directory_sync(config, manager, identity, startup_timeout, log_path, None)
    }

    /// Spawns the listener and peer manager with directory synchronisation
    /// attached to the peer manager when `directory_sync` is present.
    pub fn spawn_with_directory_sync(
        config: &DaemonConfig,
        manager: &NodeManager,
        identity: &Identity,
        startup_timeout: Duration,
        log_path: Option<PathBuf>,
        directory_sync: Option<Arc<DirectorySyncCoordinator>>,
    ) -> Result<Self, String> {
        Self::spawn_with_coordinators(
            config,
            manager,
            identity,
            startup_timeout,
            log_path,
            directory_sync,
            None,
            None,
            None,
        )
    }

    /// Spawns the listener and peer manager with directory synchronisation and
    /// display-only health reporting attached when present.
    ///
    /// The optional `tcp` tuple carries the TCP coordinator, the validated
    /// mapping allocator and the receiver side of the bounded management command
    /// channel. The channel receiver is owned by the mapping worker thread:
    /// when the worker stops, the receiver drops and pending management and
    /// gateway requests fail immediately instead of blocking.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn spawn_with_coordinators(
        config: &DaemonConfig,
        manager: &NodeManager,
        identity: &Identity,
        startup_timeout: Duration,
        log_path: Option<PathBuf>,
        directory_sync: Option<Arc<DirectorySyncCoordinator>>,
        health: Option<Arc<crate::health::HealthCoordinator>>,
        invoke: Option<Arc<InvocationCoordinator>>,
        tcp: Option<(
            Arc<crate::tcp::forward::TcpCoordinator>,
            crate::tcp::runtime::Allocator,
            mpsc::Receiver<crate::tcp::management::TcpMappingCommand>,
        )>,
    ) -> Result<Self, String> {
        let store = manager.store();
        let peers_slot = manager.peer_manager_slot();
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let authority = DaemonAuthority::new(Arc::clone(&store), identity, Arc::clone(&peers_slot))
            .map_err(|error| format!("node authority initialization failed: {error}"))?
            .into_trait(shutdown_rx.clone());
        let host_key = manager.host_key().clone();
        let node_id = manager.node_id().to_owned();
        let thread_node_id = node_id.clone();
        let node_listener = config.node_listener.clone();
        let bind_plan = node_listener.bind_plan();
        let mode = config.node_mode;
        let invoke_coordinator = invoke.clone();
        let configured_peers = config.node_peers.clone();
        let (ready_tx, ready_rx) = std::sync::mpsc::sync_channel(1);
        let failure = Arc::new(AtomicBool::new(false));
        let thread_failure = Arc::clone(&failure);
        let deadline = Instant::now().checked_add(startup_timeout);
        let startup = tcp.as_ref().and_then(|(_, allocator, _)| {
            allocator.scheduler().observe_node(Arc::clone(&failure));
            deadline.map(|end| allocator.scheduler().startup(end))
        });
        let join = std::thread::Builder::new()
            .name("nexcab-node-enroll".to_owned())
            .spawn(move || -> Result<(), String> {
                let mut exit = NodeFailureGuard { failure: Arc::clone(&thread_failure), orderly: false };
                let runtime = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                    .map_err(|error| format!("node listener runtime: {error}"))?;
                let mut handshake = HandshakeConfig::new(thread_node_id.clone());
                // A node supporting WebSocket declares `websocket:[1]`
                // unconditionally; the per-entry service policy decides
                // admission invocation by invocation, so directory or
                // configuration changes never require a renegotiated
                // handshake. TCP forwarding declares `tcp:[1]` and
                // `tcp.complete:[1]` when the TCP coordinator is present.
                let mut capabilities = nexcab_protocol::version::websocket_capability_map();
                if tcp.is_some() {
                    for (name, versions) in nexcab_protocol::version::tcp_capability_map() {
                        capabilities.insert(name, versions);
                    }
                }
                handshake = handshake.with_capabilities(capabilities);
                let dispatcher = Arc::new(SessionDispatcher::new(handshake));
                let directory: Arc<dyn PeerDirectory> = Arc::new(StorePeerDirectory::new(
                    Arc::clone(&store),
                    thread_node_id.clone(),
                    mode,
                    configured_peers,
                ));
                let log_sink: Option<PeerLogSink> = log_path.and_then(|path| {
                    let logger = Logger::open(&path).ok()?;
                    let logger = Arc::new(Mutex::new(logger));
                    let sink: PeerLogSink = Arc::new(move |line: &str| {
                        if let Ok(mut guard) = logger.lock() {
                            let _ = guard.info(line);
                            let _ = guard.flush();
                        }
                    });
                    Some(sink)
                });
                let peer_directory_sync = directory_sync.clone();
                let peer_health = health.clone();
                let peer_manager = {
                    let _entered = runtime.enter();
                    PeerManager::new_with_coordinators(
                        thread_node_id.clone(),
                        host_key.clone(),
                        Arc::clone(&dispatcher),
                        directory,
                        PeerRuntimeConfig::default(),
                        log_sink,
                        directory_sync.clone(),
                        health,
                    )
                };
                if let Some((coordinator, ..)) = &tcp {
                    peer_manager.attach_tcp(Arc::clone(coordinator));
                    coordinator.attach_peer_manager(&peer_manager);
                }
                if let Some(coordinator) = &invoke_coordinator {
                    peer_manager.attach_invocation(Arc::clone(coordinator));
                    coordinator.attach_peer_manager(&peer_manager);
                }
                peer_manager.attach_revocation_handler(Arc::new(
                    RemoteRevocationApplier::new(
                        thread_node_id.clone(),
                        Arc::clone(&store),
                        invoke_coordinator.clone(),
                        peer_directory_sync,
                        peer_health,
                    )
                    .with_tcp(tcp.as_ref().map(|(tcp, ..)| tcp)),
                ));
                *peers_slot.lock().expect("peer manager") = Some(peer_manager.clone());
                let (session_tx, mut session_rx) = mpsc::channel(16);
                let server = runtime.block_on(async move {
                    let server_config = EnrollmentServerConfig::new(host_key, authority)
                        .with_ready_sessions(session_tx);
                    match node_listener {
                        // Legacy single address keeps the operating system
                        // default bind semantics (no forced IPV6_V6ONLY).
                        NodeListener::Single(address) => {
                            EnrollmentServer::bind(address, server_config).await
                        }
                        // New-style plans bind independent IPv6-only sockets.
                        NodeListener::Port { .. } => {
                            EnrollmentServer::bind_addresses(
                                &bind_plan.addresses,
                                bind_plan.allow_family_fallback,
                                server_config,
                            )
                            .await
                        }
                    }
                });
                let server = match server {
                    Ok(server) => server,
                    Err(error) => {
                        runtime.block_on(peer_manager.shutdown());
                        let _ = ready_tx.send(Err(format!("node listener bind failed: {error}")));
                        return Err(format!("node listener bind failed: {error}"));
                    }
                };
                let addrs = match server.local_addrs() {
                    Ok(addrs) => addrs,
                    Err(error) => {
                        runtime.block_on(peer_manager.shutdown());
                        let message = format!("node listener address: {error}");
                        let _ = ready_tx.send(Err(message.clone()));
                        return Err(message);
                    }
                };
                if addrs.is_empty() {
                    runtime.block_on(peer_manager.shutdown());
                    let message = "node listener bound no addresses".to_owned();
                    let _ = ready_tx.send(Err(message.clone()));
                    return Err(message);
                }
                let mut projection_changes = directory_sync
                    .as_ref()
                    .map(|sync| sync.subscribe_projection());
                let mut tcp_runtime = {
                    let _entered = runtime.enter();
                    match tcp {
                        Some((coordinator, allocator, commands)) => match crate::tcp::runtime::MappingWorker::spawn(
                            allocator,
                            coordinator,
                            commands,
                        ) {
                            Ok(worker) => Some(worker),
                            Err(error) => {
                                runtime.block_on(peer_manager.shutdown());
                                let _ = ready_tx.send(Err(error.clone()));
                                return Err(error);
                            }
                        },
                        None => None,
                    }
                };
                let startup = runtime.block_on(async {
                    if let Some(worker) = tcp_runtime.as_mut() {
                        let mut stop = shutdown_rx.clone();
                        tokio::select! {
                            biased;
                            _ = async {
                                if !*stop.borrow() { let _ = stop.changed().await; }
                            } => Err("node listener startup cancelled".to_owned()),
                            result = worker.ready() => result,
                        }
                    } else { Ok(()) }
                });
                if let Err(error) = startup {
                    let _ = ready_tx.send(Err(error.clone()));
                    runtime.block_on(async {
                        peer_manager.shutdown().await;
                        if let Some(worker) = tcp_runtime.as_mut() { let _ = worker.shutdown().await; }
                    });
                    return Err(error);
                }
                peer_manager.start();
                if ready_tx.send(Ok((addrs, peer_manager.clone()))).is_err() {
                    runtime.block_on(async {
                        peer_manager.shutdown().await;
                        if let Some(worker) = tcp_runtime.as_mut() { let _ = worker.shutdown().await; }
                    });
                    return Err("node listener startup receiver closed".into());
                }
                let forward_manager = peer_manager.clone();
                let mut forward_shutdown = shutdown_rx.clone();
                runtime.spawn(async move {
                    loop {
                        if *forward_shutdown.borrow() {
                            break;
                        }
                        tokio::select! {
                            changed = forward_shutdown.changed() => {
                                if changed.is_err() || *forward_shutdown.borrow() {
                                    break;
                                }
                            }
                            session = session_rx.recv() => {
                                match session {
                                    Some(session) => {
                                        let manager = forward_manager.clone();
                                        tokio::spawn(async move {
                                            manager.offer_accepted(session).await;
                                        });
                                    }
                                    None => break,
                                }
                            }
                        }
                    }
                });
                let serving_result = runtime.block_on(async {
                    let stopped = shutdown_rx.clone();
                    let serving = server.serve_until(shutdown_rx);
                    tokio::pin!(serving);
                    loop {
                        tokio::select! {
                            biased;
                            _ = &mut serving => break if *stopped.borrow() { Ok(()) } else { Err("node SSH listener stopped unexpectedly".to_owned()) },
                            result = async {
                                match tcp_runtime.as_mut() {
                                    Some(worker) => worker.completion().await,
                                    None => std::future::pending().await,
                                }
                            } => break result.and(Err("TCP mapping worker stopped unexpectedly".to_owned())),
                            changed = async {
                                match projection_changes.as_mut() {
                                    Some(changes) => changes.changed().await.is_ok(),
                                    None => std::future::pending::<bool>().await,
                                }
                            } => {
                                if changed {
                                    if let Some(worker) = tcp_runtime.as_ref() { worker.refresh(); }
                                } else { projection_changes = None; }
                            }
                        }
                    }
                });
                // Every serving error follows the same cleanup path. Stop peers
                // even if mapping SQL is blocked; then retain the worker owner
                // until it really joins. The caller's shared deadline reports
                // this node thread as unjoined if external SQL locks outlive it.
                if serving_result.is_err() { thread_failure.store(true, Ordering::Release); }
                let cleanup = runtime.block_on(async {
                    if let Some(worker) = tcp_runtime.as_ref() { worker.request_stop(); }
                    peer_manager.shutdown().await;
                    match tcp_runtime.as_mut() {
                        Some(worker) => worker.shutdown().await,
                        None => Ok(()),
                    }
                });
                let result = serving_result.and(cleanup);
                exit.orderly = result.is_ok();
                result
            })
            .map_err(|error| format!("node listener thread spawn failed: {error}"))?;
        let remaining = deadline.map_or(startup_timeout, |end| {
            end.saturating_duration_since(Instant::now())
        });
        match ready_rx.recv_timeout(remaining) {
            Ok(Ok((addrs, peers))) => {
                let addr = addrs
                    .first()
                    .copied()
                    .ok_or_else(|| "node listener bound no addresses".to_owned())?;
                if let Some(startup) = startup
                    && let Err(reason) = startup.accept()
                {
                    let _ = shutdown_tx.send(true);
                    return Err(format!(
                        "node startup cancelled: {reason}; node thread may be unjoined"
                    ));
                }
                manager.attach_peer_manager(peers.clone());
                Ok(Self {
                    join: Some(join),
                    shutdown_tx,
                    addr,
                    addrs,
                    node_id,
                    peers,
                    failure,
                })
            }
            Ok(Err(error)) => {
                drop(startup);
                let _ = shutdown_tx.send(true);
                if join.is_finished() {
                    let _ = join.join();
                    Err(error)
                } else {
                    Err(format!(
                        "{error}; node cleanup still running (thread unjoined)"
                    ))
                }
            }
            Err(_) => {
                drop(startup);
                let _ = shutdown_tx.send(true);
                if join.is_finished() {
                    let _ = join.join();
                }
                Err(
                    "node listener did not become ready in time; node thread may be unjoined"
                        .to_owned(),
                )
            }
        }
    }

    /// Returns the first bound address.
    pub fn local_addr(&self) -> SocketAddr {
        self.addr
    }

    /// Returns every bound address in bind order.
    pub fn local_addrs(&self) -> &[SocketAddr] {
        &self.addrs
    }

    /// Returns the local node id served by this listener.
    pub fn node_id(&self) -> &str {
        &self.node_id
    }

    pub(crate) fn failure_flag(&self) -> Arc<AtomicBool> {
        Arc::clone(&self.failure)
    }

    /// Returns the peer connection manager running on the listener runtime.
    pub fn peers(&self) -> PeerManager {
        self.peers.clone()
    }

    /// Delivers the listener shutdown signal without waiting for the thread.
    pub fn request_stop(&self) {
        let _ = self.shutdown_tx.send(true);
    }

    /// Signals shutdown and joins the listener thread until `deadline`.
    ///
    /// Returns `(result, unjoined)`. If the thread is still running at the
    /// deadline, the join handle is dropped and the caller can report it
    /// as unjoined in shutdown diagnostics.
    pub fn join_before(mut self, deadline: Instant) -> (Result<(), String>, bool) {
        self.request_stop();
        let Some(join) = self.join.take() else {
            return (Ok(()), false);
        };
        if !wait_for_thread(deadline, || join.is_finished()) {
            drop(join);
            return (
                Err("node listener thread did not stop within budget".to_owned()),
                true,
            );
        }
        match join.join() {
            Ok(result) => (result, false),
            Err(_) => (Err("node listener thread panicked".to_owned()), false),
        }
    }

    /// Signals shutdown and joins the listener thread.
    pub fn stop_and_join(mut self) -> Result<(), String> {
        self.request_stop();
        if let Some(join) = self.join.take() {
            match join.join() {
                Ok(result) => result,
                Err(_) => Err("node listener thread panicked".to_owned()),
            }
        } else {
            Ok(())
        }
    }
}

impl std::fmt::Debug for EnrollmentService {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EnrollmentService")
            .field("addr", &self.addr)
            .field("node_id", &self.node_id)
            .finish_non_exhaustive()
    }
}

impl Drop for EnrollmentService {
    fn drop(&mut self) {
        let _ = self.shutdown_tx.send(true);
        if let Some(join) = self.join.take() {
            let _ = join.join();
        }
    }
}

/// Exposes the local public key fingerprint for tests/diagnostics.
pub fn local_fingerprint(identity: &Identity) -> String {
    public_key_fingerprint(identity.keypair().public_key())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::enrollment::EnrollmentStore;
    use crate::services::ServiceRegistry;
    use crate::tcp::forward::TcpCoordinator;

    #[test]
    fn mapping_refresh_failure_stops_node_and_releases_ssh_listener() {
        let temp = tempfile::tempdir().unwrap();
        let identity = Identity::load_or_create(&temp.path().join("identity")).unwrap();
        let path = temp.path().join("state.sqlite");
        crate::storage::create_database(&path, identity.node_id()).expect("create database");
        let store = Arc::new(Mutex::new(EnrollmentStore::open(&path).unwrap()));
        let manager = NodeManager::new(store, &identity).unwrap();
        let directory =
            Arc::new(DirectorySyncCoordinator::open(&path, identity.node_id()).unwrap());
        let services = temp.path().join("services");
        std::fs::create_dir(&services).unwrap();
        let (registry, _) = ServiceRegistry::open(services, 8).unwrap();
        let tcp = Arc::new(TcpCoordinator::new(
            identity.node_id(),
            directory.clone(),
            Arc::new(registry),
        ));
        let listen = "127.0.0.1:0".parse().unwrap();
        let config = DaemonConfig {
            node_listener: NodeListener::Single(listen),
            node_listen: listen,
            ..DaemonConfig::default()
        };
        let (tcp_handle, tcp_commands) = crate::tcp::management::command_channel();
        let service = EnrollmentService::spawn_with_coordinators(
            &config,
            &manager,
            &identity,
            Duration::from_secs(2),
            None,
            Some(directory.clone()),
            None,
            None,
            Some((
                tcp,
                crate::tcp::runtime::Allocator::open(&path, config.tcp_pool).unwrap(),
                tcp_commands,
            )),
        )
        .unwrap();
        // The management handle stays alive for the test duration; stopping
        // the service drops the worker and closes the command channel.
        let addr = service.local_addr();
        rusqlite::Connection::open(&path)
            .unwrap()
            .execute("DROP TABLE remote_directory_projections", [])
            .unwrap();
        directory.notify_projection_change();
        let deadline = Instant::now() + Duration::from_secs(2);
        while !service.join.as_ref().unwrap().is_finished() && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(1));
        }
        assert!(
            service.join.as_ref().unwrap().is_finished(),
            "refresh error must end node after unified cleanup"
        );
        assert!(service.stop_and_join().is_err());
        drop(tcp_handle);
        drop(std::net::TcpListener::bind(addr).unwrap());
    }
}
