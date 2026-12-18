//! Restricted SSH enrollment listener, peer manager startup and lifecycle.

use std::net::SocketAddr;
use std::path::PathBuf;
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
        )
    }

    /// Spawns the listener and peer manager with directory synchronisation and
    /// display-only health reporting attached when present.
    #[allow(clippy::too_many_arguments)]
    pub fn spawn_with_coordinators(
        config: &DaemonConfig,
        manager: &NodeManager,
        identity: &Identity,
        startup_timeout: Duration,
        log_path: Option<PathBuf>,
        directory_sync: Option<Arc<DirectorySyncCoordinator>>,
        health: Option<Arc<crate::health::HealthCoordinator>>,
        invoke: Option<Arc<InvocationCoordinator>>,
    ) -> Result<Self, String> {
        let store = manager.store();
        let peers_slot = manager.peer_manager_slot();
        let authority = DaemonAuthority::new(Arc::clone(&store), identity, Arc::clone(&peers_slot))
            .map_err(|error| format!("node authority initialization failed: {error}"))?
            .into_trait();
        let host_key = manager.host_key().clone();
        let node_id = manager.node_id().to_owned();
        let thread_node_id = node_id.clone();
        let node_listener = config.node_listener.clone();
        let bind_plan = node_listener.bind_plan();
        let mode = config.node_mode;
        let invoke_coordinator = invoke.clone();
        let configured_peers = config.node_peers.clone();
        let (ready_tx, ready_rx) = std::sync::mpsc::sync_channel(1);
        let (peer_tx, peer_rx) = std::sync::mpsc::sync_channel(1);
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let join = std::thread::Builder::new()
            .name("nexcab-node-enroll".to_owned())
            .spawn(move || -> Result<(), String> {
                let runtime = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                    .map_err(|error| format!("node listener runtime: {error}"))?;
                let dispatcher = Arc::new(SessionDispatcher::new(HandshakeConfig::new(
                    thread_node_id.clone(),
                )));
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
                        directory_sync,
                        health,
                    )
                };
                if let Some(coordinator) = &invoke_coordinator {
                    peer_manager.attach_invocation(Arc::clone(coordinator));
                    coordinator.attach_peer_manager(&peer_manager);
                }
                peer_manager.attach_revocation_handler(Arc::new(RemoteRevocationApplier::new(
                    thread_node_id.clone(),
                    Arc::clone(&store),
                    invoke_coordinator.clone(),
                    peer_directory_sync,
                    peer_health,
                )));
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
                        let _ = ready_tx.send(Err(format!("node listener bind failed: {error}")));
                        return Err(format!("node listener bind failed: {error}"));
                    }
                };
                let addrs = match server.local_addrs() {
                    Ok(addrs) => addrs,
                    Err(error) => {
                        let message = format!("node listener address: {error}");
                        let _ = ready_tx.send(Err(message.clone()));
                        return Err(message);
                    }
                };
                if addrs.is_empty() {
                    let message = "node listener bound no addresses".to_owned();
                    let _ = ready_tx.send(Err(message.clone()));
                    return Err(message);
                }
                peer_manager.start();
                if ready_tx.send(Ok(addrs)).is_err() {
                    return Ok(());
                }
                if peer_tx.send(peer_manager.clone()).is_err() {
                    return Ok(());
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
                runtime.block_on(server.serve_until(shutdown_rx));
                // Stop all peer workers before the listener runtime is dropped
                // and before the caller closes the enrollment store.
                runtime.block_on(peer_manager.shutdown());
                Ok(())
            })
            .map_err(|error| format!("node listener thread spawn failed: {error}"))?;
        match ready_rx.recv_timeout(startup_timeout) {
            Ok(Ok(addrs)) => {
                let addr = addrs
                    .first()
                    .copied()
                    .ok_or_else(|| "node listener bound no addresses".to_owned())?;
                let peers = peer_rx
                    .recv_timeout(startup_timeout)
                    .map_err(|_| "peer manager did not start in time".to_owned())?;
                manager.attach_peer_manager(peers.clone());
                Ok(Self {
                    join: Some(join),
                    shutdown_tx,
                    addr,
                    addrs,
                    node_id,
                    peers,
                })
            }
            Ok(Err(error)) => {
                let _ = join.join();
                Err(error)
            }
            Err(_) => {
                let _ = shutdown_tx.send(true);
                let _ = join.join();
                Err("node listener did not become ready in time".to_owned())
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
    /// Returns `(result, unjoined)`; when the deadline expires the join handle
    /// is dropped and the unjoined listener thread is reported so callers can
    /// include it in bounded shutdown diagnostics.
    pub fn join_before(mut self, deadline: Instant) -> (Result<(), String>, bool) {
        self.request_stop();
        let Some(join) = self.join.take() else {
            return (Ok(()), false);
        };
        while !join.is_finished() {
            if Instant::now() >= deadline {
                drop(join);
                return (
                    Err("node listener thread did not stop within budget".to_owned()),
                    true,
                );
            }
            std::thread::sleep(Duration::from_millis(1));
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
