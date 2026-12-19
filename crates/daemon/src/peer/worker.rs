//! Per-peer worker task, command queue, and state publication.

use super::RemoteRevocationHandler;
use nexcab_protocol::node_message::RelationRevoke;
use std::collections::{BTreeMap, VecDeque};
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use nexcab_protocol::node_message::ServiceInvoke;
use nexcab_transport::{NodeKeypair, TransportSession, TransportStream};
use tokio::sync::{mpsc, oneshot};
use tokio::task::{JoinHandle, JoinSet};
use tokio::time::Instant;

use crate::directory_sync::DirectorySyncCoordinator;
use crate::health::HealthCoordinator;
use crate::invoke::InvocationCoordinator;
use crate::session::SessionDispatcher;
use crate::tcp::forward::TcpCoordinator;

use super::config::{MAX_TRANSITION_RECORDS, PeerLogSink, PeerRuntimeConfig};
use super::directory::{PeerDirectory, PeerEnvironment};
use super::driver::{DriverEvent, run_accept_driver, run_dial_driver};
use super::state::{
    PeerConnectionState, PeerCore, PeerStatus, PeerTransition, ReadyOutcome, peer_transition_line,
};
use super::sync::directory_rollback_line;

pub(super) enum PeerCommand {
    EnsureConnected,
    Accepted(TransportSession),
    /// Push the current local publication to the Ready session, if any.
    PushDirectory,
    /// Open one business stream carrying `service.invoke` on the current
    /// Ready session of the given generation.
    OpenInvoke {
        generation: u64,
        request: InvokeOpenRequest,
    },
    /// Open one empty business stream on the current Ready session of the
    /// given generation (protocol 1.2 TCP forwarding writes its own frame).
    OpenStream {
        generation: u64,
        request: OpenStreamRequest,
    },
    /// Send one best-effort `relation.revoke` notification on the current
    /// Ready session control stream.
    NotifyRevoke {
        message: RelationRevoke,
    },
}

/// One request to open a service business stream on a Ready session.
pub(super) struct InvokeOpenRequest {
    pub(super) invoke: ServiceInvoke,
    pub(super) reply: oneshot::Sender<Result<TransportStream, InvokeStreamError>>,
}

/// Why opening a service business stream failed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum InvokeStreamError {
    /// No current Ready session matches the expected generation.
    Unavailable,
    /// The session ended or stream opening failed.
    Session(String),
}

/// One request to open an empty business stream on a Ready session.
pub(super) struct OpenStreamRequest {
    pub(super) reply: oneshot::Sender<Result<TransportStream, OpenStreamError>>,
}

/// Why opening an empty business stream failed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OpenStreamError {
    /// No current Ready session matches the expected generation.
    Unavailable,
    /// The session ended or stream opening failed.
    Session(String),
}

/// Sticky wake-up for explicit relation or configuration refreshes.
///
/// A flag plus a stored `Notify` permit makes an explicit refresh coalesced
/// and guaranteed: unlike an entry in the bounded ordinary-command queue it
/// can never be dropped when ordinary requests fill the channel. Multiple
/// refresh requests collapse into one pending refresh until the worker runs.
#[derive(Debug, Default)]
pub(super) struct RefreshSignal {
    requested: AtomicBool,
    notify: tokio::sync::Notify,
}

impl RefreshSignal {
    pub(super) fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    pub(super) fn request(&self) {
        self.requested.store(true, Ordering::SeqCst);
        self.notify.notify_one();
    }

    fn take(&self) -> bool {
        self.requested.swap(false, Ordering::SeqCst)
    }
}

#[derive(Clone)]
pub(super) struct WorkerHandle {
    pub(super) command: mpsc::Sender<PeerCommand>,
    pub(super) refresh: Arc<RefreshSignal>,
}

struct DriverSlot {
    close_tx: Option<mpsc::Sender<()>>,
    push_tx: Option<mpsc::Sender<()>>,
    invoke_tx: Option<mpsc::Sender<InvokeOpenRequest>>,
    stream_tx: Option<mpsc::Sender<OpenStreamRequest>>,
    revoke_tx: Option<mpsc::Sender<RelationRevoke>>,
    join: JoinHandle<()>,
    generation: Option<u64>,
    /// Dial target of a locally initiated driver; `None` for accept drivers.
    dial_address: Option<SocketAddr>,
    /// Effective dial address list the dial was started under; `None` for
    /// accept drivers. A session carries the snapshot of its own dial so a
    /// later list change cannot be attributed to an older connection.
    dial_addresses: Option<Vec<SocketAddr>>,
}

pub(super) struct Worker {
    peer_id: String,
    core: PeerCore,
    cfg: PeerRuntimeConfig,
    dispatcher: Arc<SessionDispatcher>,
    directory_sync: Option<Arc<DirectorySyncCoordinator>>,
    health: Option<Arc<HealthCoordinator>>,
    invoke: Option<Arc<InvocationCoordinator>>,
    tcp: Option<Arc<TcpCoordinator>>,
    revocation: Option<Arc<dyn RemoteRevocationHandler>>,
    local_key: NodeKeypair,
    directory: Arc<dyn PeerDirectory>,
    statuses: Arc<Mutex<BTreeMap<String, PeerStatus>>>,
    transitions: Arc<Mutex<VecDeque<PeerTransition>>>,
    log_sink: Option<PeerLogSink>,
    refresh: Arc<RefreshSignal>,
    stop_gate: Arc<Mutex<bool>>,
    events_tx: mpsc::Sender<DriverEvent>,
    events_rx: mpsc::Receiver<DriverEvent>,
    drivers: BTreeMap<u64, DriverSlot>,
    current_io: Option<u64>,
    dial_io: Option<u64>,
    reaping: JoinSet<()>,
    next_io_id: u64,
    last_published: Option<PeerStatus>,
    last_env: Option<PeerEnvironment>,
    last_transition: Option<PeerTransition>,
    last_log_key: Option<PeerLogKey>,
}

type PeerLogKey = (
    PeerConnectionState,
    u64,
    Option<Duration>,
    Option<SocketAddr>,
);

impl Worker {
    #[allow(clippy::too_many_arguments)]
    pub(super) fn spawn(
        handle: &tokio::runtime::Handle,
        local_node_id: String,
        peer_id: String,
        cfg: PeerRuntimeConfig,
        dispatcher: Arc<SessionDispatcher>,
        directory_sync: Option<Arc<DirectorySyncCoordinator>>,
        health: Option<Arc<HealthCoordinator>>,
        invoke: Option<Arc<InvocationCoordinator>>,
        tcp: Option<Arc<TcpCoordinator>>,
        revocation: Option<Arc<dyn RemoteRevocationHandler>>,
        local_key: NodeKeypair,
        directory: Arc<dyn PeerDirectory>,
        statuses: Arc<Mutex<BTreeMap<String, PeerStatus>>>,
        transitions: Arc<Mutex<VecDeque<PeerTransition>>>,
        log_sink: Option<PeerLogSink>,
        refresh: Arc<RefreshSignal>,
        stop_gate: Arc<Mutex<bool>>,
        cmd_rx: mpsc::Receiver<PeerCommand>,
    ) -> JoinHandle<()> {
        let (events_tx, events_rx) = mpsc::channel(64);
        let core = PeerCore::new(local_node_id, peer_id.clone(), cfg.clone());
        let mut worker = Self {
            peer_id,
            core,
            cfg,
            dispatcher,
            directory_sync,
            health,
            invoke,
            tcp,
            revocation,
            local_key,
            directory,
            statuses,
            transitions,
            log_sink,
            refresh,
            stop_gate,
            events_tx,
            events_rx,
            drivers: BTreeMap::new(),
            current_io: None,
            dial_io: None,
            reaping: JoinSet::new(),
            next_io_id: 1,
            last_published: None,
            last_env: None,
            last_transition: None,
            last_log_key: None,
        };
        handle.spawn(async move { worker.run(cmd_rx).await })
    }

    async fn run(&mut self, mut cmd_rx: mpsc::Receiver<PeerCommand>) {
        loop {
            // Stop takes priority over pending refresh, due retry timers and
            // queued commands. The gate is held while this synchronous
            // evaluation runs; `PeerManager::shutdown` sets the gate before
            // clearing workers and dropping senders, so any evaluation that
            // observes the gate open completes before shutdown begins, and no
            // dial attempt can be started once shutdown holds the gate.
            let now = Instant::now();
            let stop_gate = Arc::clone(&self.stop_gate);
            {
                let stopped = stop_gate.lock().expect("stop gate");
                if *stopped {
                    break;
                }
                if self.refresh.take() {
                    self.core.on_refresh(Instant::now());
                }
                let env = self.directory.environment(&self.peer_id);
                let directive = self.core.plan(&env, now);
                self.last_env = Some(env.clone());
                // Retire every in-flight dial/handshake whose target address
                // left the effective dial address list, independently of the
                // core's `connecting` flag. A Ready session accepted from the
                // peer clears `connecting` while our own dial may still be in
                // flight; after an address change that stale driver must be
                // cancelled so the new list is dialed immediately and its late
                // events cannot install a session.
                let stale_dials: Vec<u64> = self
                    .drivers
                    .iter()
                    .filter(|(_, slot)| {
                        slot.generation.is_none()
                            && slot
                                .dial_address
                                .is_some_and(|address| !env.addresses.contains(&address))
                    })
                    .map(|(io_id, _)| *io_id)
                    .collect();
                for io_id in stale_dials {
                    if self.dial_io == Some(io_id) {
                        self.dial_io = None;
                    }
                    self.retire(io_id);
                }
                if directive.cancel_dial {
                    if let Some(io_id) = self.dial_io.take() {
                        self.retire(io_id);
                    }
                }
                if let Some(generation) = directive.close_generation {
                    self.close_generation_driver(generation);
                }
                if directive.dial {
                    self.start_dial(&env);
                }
                if let Some(generation) = self.core.on_ttl_expired(now) {
                    self.close_generation_driver(generation);
                }
                self.publish();
            }

            let wake = self.core.next_wake();
            tokio::select! {
                command = cmd_rx.recv() => {
                    match command {
                        Some(PeerCommand::EnsureConnected) => {
                            // Ordinary connection request: coalesced into the
                            // single worker evaluation. It must not clear a
                            // permanent failure, reset the attempt counter or
                            // pull a scheduled retry forward; only the next
                            // loop evaluation's due check may dial.
                        }
                        Some(PeerCommand::Accepted(session)) => {
                            self.accept_session(session);
                        }
                        Some(PeerCommand::PushDirectory) => {
                            if let Some(io_id) = self.current_io {
                                if let Some(slot) = self.drivers.get(&io_id) {
                                    if let Some(push_tx) = &slot.push_tx {
                                        let _ = push_tx.try_send(());
                                    }
                                }
                            }
                        }
                        Some(PeerCommand::OpenInvoke { generation, request }) => {
                            let target = self
                                .current_io
                                .and_then(|io_id| self.drivers.get(&io_id))
                                .filter(|slot| slot.generation == Some(generation))
                                .and_then(|slot| slot.invoke_tx.clone());
                            match target {
                                Some(tx) => {
                                    if let Err(error) = tx.send(request).await {
                                        let _ = error.0.reply.send(Err(
                                            InvokeStreamError::Unavailable,
                                        ));
                                    }
                                }
                                None => {
                                    let _ = request.reply.send(Err(InvokeStreamError::Unavailable));
                                }
                            }
                        }
                        Some(PeerCommand::OpenStream { generation, request }) => {
                            let target = self
                                .current_io
                                .and_then(|io_id| self.drivers.get(&io_id))
                                .filter(|slot| slot.generation == Some(generation))
                                .and_then(|slot| slot.stream_tx.clone());
                            match target {
                                Some(tx) => {
                                    if let Err(error) = tx.send(request).await {
                                        let _ = error
                                            .0
                                            .reply
                                            .send(Err(OpenStreamError::Unavailable));
                                    }
                                }
                                None => {
                                    let _ = request.reply.send(Err(OpenStreamError::Unavailable));
                                }
                            }
                        }
                        Some(PeerCommand::NotifyRevoke { message }) => {
                            let target = self
                                .current_io
                                .and_then(|io_id| self.drivers.get(&io_id))
                                .and_then(|slot| slot.revoke_tx.clone());
                            if let Some(tx) = target {
                                let _ = tx.try_send(message);
                            }
                        }
                        None => break,
                    }
                }
                _ = self.refresh.notify.notified() => {
                    // The sticky refresh flag is applied at the top of the
                    // next loop iteration.
                }
                event = self.events_rx.recv() => {
                    if let Some(event) = event {
                        self.handle_event(event);
                    }
                }
                joined = self.reaping.join_next(), if !self.reaping.is_empty() => {
                    let _ = joined;
                }
                _ = tokio::time::sleep_until(wake.unwrap_or_else(|| now + Duration::from_secs(3600))), if wake.is_some() => {
                    if let Some(generation) = self.core.on_ttl_expired(Instant::now()) {
                        self.close_generation_driver(generation);
                    }
                }
            }
        }
        self.shutdown().await;
    }

    fn start_dial(&mut self, env: &PeerEnvironment) {
        let Some(credential) = env.credential.clone() else {
            return;
        };
        if env.addresses.is_empty() {
            return;
        }
        let index = (self.core.dial_attempts().saturating_sub(1) as usize) % env.addresses.len();
        let address = env.addresses[index];
        // A new dial attempt supersedes any dial or handshake still in flight
        // (for example an old-address dial that outlived the Ready session
        // invalidated by an address change), so the new target is dialed at
        // once and the superseded driver's late events are ignored.
        if let Some(io_id) = self.dial_io.take() {
            self.retire(io_id);
        }
        self.core.set_dial_address(address);

        let io_id = self.next_io_id;
        self.next_io_id += 1;
        let (close_tx, close_rx) = mpsc::channel(1);
        let (push_tx, push_rx) = mpsc::channel(8);
        let (invoke_tx, invoke_rx) = mpsc::channel(8);
        let (stream_tx, stream_rx) = mpsc::channel(8);
        let (revoke_tx, revoke_rx) = mpsc::channel(8);
        let dispatcher = Arc::clone(&self.dispatcher);
        let directory_sync = self.directory_sync.clone();
        let health = self.health.clone();
        let invoke = self.invoke.clone();
        let tcp = self.tcp.clone();
        let local_key = self.local_key.clone();
        let events_tx = self.events_tx.clone();
        let heartbeat_interval = self.cfg.heartbeat_interval;
        let join = tokio::spawn(async move {
            run_dial_driver(
                io_id,
                address,
                credential,
                local_key,
                dispatcher,
                directory_sync,
                health,
                invoke,
                tcp,
                events_tx,
                close_rx,
                push_rx,
                invoke_rx,
                stream_rx,
                revoke_rx,
                heartbeat_interval,
            )
            .await;
        });
        self.drivers.insert(
            io_id,
            DriverSlot {
                close_tx: Some(close_tx),
                push_tx: Some(push_tx),
                invoke_tx: Some(invoke_tx),
                stream_tx: Some(stream_tx),
                revoke_tx: Some(revoke_tx),
                join,
                generation: None,
                dial_address: Some(address),
                dial_addresses: Some(env.addresses.clone()),
            },
        );
        self.dial_io = Some(io_id);
    }

    fn accept_session(&mut self, session: TransportSession) {
        if self.core.is_stopped() {
            tokio::spawn(async move {
                let _ = session.disconnect().await;
            });
            return;
        }
        let io_id = self.next_io_id;
        self.next_io_id += 1;
        let (close_tx, close_rx) = mpsc::channel(1);
        let (push_tx, push_rx) = mpsc::channel(8);
        let (invoke_tx, invoke_rx) = mpsc::channel(8);
        let (stream_tx, stream_rx) = mpsc::channel(8);
        let (revoke_tx, revoke_rx) = mpsc::channel(8);
        let dispatcher = Arc::clone(&self.dispatcher);
        let directory_sync = self.directory_sync.clone();
        let health = self.health.clone();
        let invoke = self.invoke.clone();
        let tcp = self.tcp.clone();
        let events_tx = self.events_tx.clone();
        let heartbeat_interval = self.cfg.heartbeat_interval;
        let join = tokio::spawn(async move {
            run_accept_driver(
                io_id,
                session,
                dispatcher,
                directory_sync,
                health,
                invoke,
                tcp,
                events_tx,
                close_rx,
                push_rx,
                invoke_rx,
                stream_rx,
                revoke_rx,
                heartbeat_interval,
            )
            .await;
        });
        self.drivers.insert(
            io_id,
            DriverSlot {
                close_tx: Some(close_tx),
                push_tx: Some(push_tx),
                invoke_tx: Some(invoke_tx),
                stream_tx: Some(stream_tx),
                revoke_tx: Some(revoke_tx),
                join,
                generation: None,
                dial_address: None,
                dial_addresses: None,
            },
        );
    }

    fn handle_event(&mut self, event: DriverEvent) {
        let now = Instant::now();
        match event {
            DriverEvent::Ready {
                io_id,
                generation,
                initiated_by_local,
            } => {
                // Events from a driver that was already retired (superseded,
                // duplicate or stopped) must not install a session.
                if !self.drivers.contains_key(&io_id) {
                    return;
                }
                if self.core.is_stopped() {
                    if self.dial_io == Some(io_id) {
                        self.dial_io = None;
                    }
                    self.retire(io_id);
                    self.publish();
                    return;
                }
                let grant_active = self
                    .last_env
                    .as_ref()
                    .map(|env| env.has_active_grant)
                    .unwrap_or(false);
                if !grant_active {
                    if self.dial_io == Some(io_id) {
                        self.dial_io = None;
                    }
                    self.retire(io_id);
                    self.publish();
                    return;
                }
                // A locally dialed session carries the address list its dial
                // was started under, so a later change cannot be recorded on an
                // older connection. An accepted session takes the effective
                // list of the current evaluation. A later change of that list
                // invalidates the session in `PeerCore::plan`.
                let dial_addresses = self
                    .drivers
                    .get(&io_id)
                    .and_then(|slot| slot.dial_addresses.clone())
                    .or_else(|| self.last_env.as_ref().map(|env| env.addresses.clone()))
                    .unwrap_or_default();
                let outcome =
                    self.core
                        .on_ready(generation, initiated_by_local, dial_addresses, now);
                match outcome {
                    ReadyOutcome::Accepted => {
                        if let Some(slot) = self.drivers.get_mut(&io_id) {
                            slot.generation = Some(generation);
                        }
                        self.current_io = Some(io_id);
                        if self.dial_io == Some(io_id) {
                            self.dial_io = None;
                        }
                        // A concurrent in-flight dial is resolved by its own
                        // Ready/failure event so dual-active convergence keeps
                        // the session initiated by the smaller node id.
                    }
                    ReadyOutcome::Replaced { old_generation } => {
                        self.close_generation_driver(old_generation);
                        if let Some(slot) = self.drivers.get_mut(&io_id) {
                            slot.generation = Some(generation);
                        }
                        self.current_io = Some(io_id);
                        if self.dial_io == Some(io_id) {
                            self.dial_io = None;
                        }
                    }
                    ReadyOutcome::DuplicateKept { .. } | ReadyOutcome::Stopped => {
                        if self.dial_io == Some(io_id) {
                            self.dial_io = None;
                        }
                        self.retire(io_id);
                    }
                }
            }
            DriverEvent::Heartbeat {
                io_id,
                generation,
                seq,
            } => {
                if self.current_io == Some(io_id) {
                    self.core.on_heartbeat(generation, seq, now);
                }
            }
            DriverEvent::SessionClosed { io_id, generation } => {
                if self.dial_io == Some(io_id) {
                    self.dial_io = None;
                }
                if self.current_io == Some(io_id) && self.core.on_session_closed(generation, now) {
                    self.current_io = None;
                }
                self.retire(io_id);
            }
            DriverEvent::DialFailed { io_id, failure } => {
                if self.dial_io == Some(io_id) {
                    self.dial_io = None;
                    self.retire(io_id);
                    self.core.on_dial_failed(failure, now);
                } else if self.drivers.contains_key(&io_id) {
                    // A dial driver that was superseded or stopped before its
                    // failure event arrived must not affect the current state.
                    self.retire(io_id);
                }
            }
            DriverEvent::AcceptFailed { io_id } => {
                self.retire(io_id);
            }
            DriverEvent::RelationRevoke {
                generation,
                sender,
                revoke,
            } => {
                if self.core.current_generation() == Some(generation) {
                    let deadline = self
                        .revocation
                        .as_ref()
                        .map(|handler| handler.apply_remote_revoke(&sender, &revoke));
                    match deadline {
                        Some(Some(deadline)) => {
                            let refresh = Arc::clone(&self.refresh);
                            tokio::spawn(async move {
                                let remaining =
                                    deadline.saturating_duration_since(std::time::Instant::now());
                                if !remaining.is_zero() {
                                    tokio::time::sleep(remaining).await;
                                }
                                refresh.request();
                            });
                        }
                        _ => self.refresh.request(),
                    }
                }
            }
            DriverEvent::DirectoryRollback {
                generation,
                local_version,
                received_version,
            } => {
                // Only the current Ready generation may report a rollback.
                let current = self.core.current_generation() == Some(generation);
                if current {
                    if let Some(sink) = &self.log_sink {
                        sink(&directory_rollback_line(
                            &self.peer_id,
                            local_version,
                            received_version,
                        ));
                    }
                }
            }
        }
        self.publish();
    }

    fn close_generation_driver(&mut self, generation: u64) {
        if let Some(io_id) = self.current_io.filter(|io_id| {
            self.drivers
                .get(io_id)
                .is_some_and(|slot| slot.generation == Some(generation))
        }) {
            self.current_io = None;
            self.retire(io_id);
            return;
        }
        if let Some(io_id) = self
            .drivers
            .iter()
            .find(|(_, slot)| slot.generation == Some(generation))
            .map(|(io_id, _)| *io_id)
        {
            if self.current_io == Some(io_id) {
                self.current_io = None;
            }
            self.retire(io_id);
        }
    }

    fn retire(&mut self, io_id: u64) {
        if let Some(mut slot) = self.drivers.remove(&io_id) {
            // Dropping the close sender makes the driver observe a closed
            // channel and close its session or handshake in bounded time.
            slot.close_tx.take();
            let join = slot.join;
            self.reaping.spawn(async move {
                let _ = join.await;
            });
        }
    }

    async fn shutdown(&mut self) {
        if let Some(generation) = self.core.on_stop() {
            self.close_generation_driver(generation);
        }
        if let Some(io_id) = self.dial_io.take() {
            self.retire(io_id);
        }
        // Close all remaining drivers and reject any late Ready offers.
        let remaining: Vec<u64> = self.drivers.keys().copied().collect();
        for io_id in remaining {
            self.retire(io_id);
        }
        let deadline = Instant::now() + Duration::from_secs(2);
        loop {
            if self.reaping.is_empty() {
                break;
            }
            let now = Instant::now();
            if now >= deadline {
                break;
            }
            tokio::select! {
                _ = tokio::time::sleep_until(deadline) => break,
                _ = self.reaping.join_next() => {}
                event = self.events_rx.recv() => {
                    // Late connections arriving after stop are closed, never
                    // installed as Ready sessions.
                    if let Some(DriverEvent::Ready { io_id, .. }) = event {
                        self.retire(io_id);
                    }
                }
            }
        }
        self.reaping.abort_all();
        while self.reaping.join_next().await.is_some() {}
        self.publish();
    }

    fn publish(&mut self) {
        let status = self.core.status();
        if self.last_published.as_ref() != Some(&status) {
            if let Ok(mut statuses) = self.statuses.lock() {
                statuses.insert(self.peer_id.clone(), status.clone());
            }
            let transition = PeerTransition {
                peer_node_id: self.peer_id.clone(),
                state: status.state.clone(),
                attempt: self.core.attempt(),
                retry_delay: status.last_retry_delay,
                address: status.last_dial_address,
            };
            if self.last_transition.as_ref() != Some(&transition) {
                if let Ok(mut records) = self.transitions.lock() {
                    if records.len() >= MAX_TRANSITION_RECORDS {
                        records.pop_front();
                    }
                    records.push_back(transition.clone());
                }
                self.last_transition = Some(transition);
            }
            // Log state changes and retry scheduling (reason, interval and
            // recovery) while ignoring pure heartbeat sequence refreshes.
            let log_key = (
                status.state.clone(),
                status.dial_attempts,
                status.last_retry_delay,
                status.last_dial_address,
            );
            if self.last_log_key.as_ref() != Some(&log_key) {
                if let Some(sink) = &self.log_sink {
                    sink(&peer_transition_line(
                        &self.peer_id,
                        &status,
                        self.core.attempt(),
                    ));
                }
                self.last_log_key = Some(log_key);
            }
            self.last_published = Some(status);
        }
    }
}
