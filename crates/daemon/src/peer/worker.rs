//! Per-peer worker task, command queue, and state publication.

use super::RemoteRevocationHandler;
use nexcab_protocol::message::RelationRevoke;
use std::collections::{BTreeMap, VecDeque};
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use nexcab_protocol::message::ServiceInvoke;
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
use super::directory::{AddressPolicy, PeerDirectory, PeerEnvironment, PolicyEnvironment};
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
    /// given generation (protocol 1.0 TCP forwarding writes its own frame).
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
pub(crate) struct RefreshSignal {
    requested: AtomicBool,
    notify: tokio::sync::Notify,
    local_revocation: Mutex<LocalRevocationState>,
}

/// Serializes local relation commits with worker environment decisions.
#[derive(Debug, Default)]
pub(crate) struct LocalRevocationState {
    generation: Option<u64>,
    grace: Option<(u64, Instant)>,
}

impl LocalRevocationState {
    pub(crate) fn publish(&mut self, deadline: std::time::Instant) {
        if let Some(generation) = self.generation {
            let deadline = Instant::from_std(deadline);
            self.grace = Some((
                generation,
                self.grace
                    .filter(|(g, _)| *g == generation)
                    .map(|(_, previous)| previous.max(deadline))
                    .unwrap_or(deadline),
            ));
        }
    }
    fn set_generation(&mut self, generation: Option<u64>) {
        if self.generation != generation {
            self.grace = None;
        }
        self.generation = generation;
    }
}

impl RefreshSignal {
    pub(crate) fn lock_local_revocation(&self) -> std::sync::MutexGuard<'_, LocalRevocationState> {
        self.local_revocation.lock().expect("local revocation gate")
    }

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
    dial_addresses: Option<(Vec<SocketAddr>, AddressPolicy)>,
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
    startup_dial: bool,
    reaping: JoinSet<()>,
    revocations: JoinSet<RevocationResult>,
    revocation_grace: Option<(u64, Instant)>,
    pending_revocations: BTreeMap<tokio::task::Id, (u64, RelationRevoke)>,
    environment_retry_deadline: Option<Instant>,
    environment_retry_at: Option<Instant>,
    next_io_id: u64,
    last_published: Option<PeerStatus>,
    last_env: Option<PolicyEnvironment>,
    last_transition: Option<PeerTransition>,
    last_log_key: Option<PeerLogKey>,
}

type RevocationResult = (
    u64,
    Result<Option<std::time::Instant>, crate::enrollment::EnrollmentError>,
);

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
        startup_dial: bool,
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
            startup_dial,
            reaping: JoinSet::new(),
            revocations: JoinSet::new(),
            revocation_grace: None,
            pending_revocations: BTreeMap::new(),
            environment_retry_deadline: None,
            environment_retry_at: None,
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
                // Serialize the grant snapshot and the decision using it with
                // local revocation commits. Never hold this guard across await.
                let refresh = Arc::clone(&self.refresh);
                let local_revocation = refresh.lock_local_revocation();
                if self.refresh.take() {
                    self.startup_dial = false;
                    self.core.on_refresh(Instant::now());
                }
                if let Some((env, policy)) = self.read_environment(now) {
                    let directive = self.plan_environment_locked(
                        &env,
                        policy.as_deref(),
                        now,
                        &local_revocation,
                    );
                    self.last_env = Some((env.clone(), policy.clone()));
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
                    if directive.cancel_dial
                        && let Some(io_id) = self.dial_io.take()
                    {
                        self.retire(io_id);
                    }
                    if let Some(generation) = directive.close_generation {
                        self.close_generation_driver(generation);
                    }
                    if directive.dial {
                        self.start_dial(&env, policy);
                    }
                }
                drop(local_revocation);
                if let Some(generation) = self.core.on_ttl_expired(now) {
                    self.close_generation_driver(generation);
                }
                self.publish();
            }

            let wake = self
                .core
                .next_wake()
                .filter(|_| {
                    self.environment_retry_at.is_none() || self.core.current_generation().is_some()
                })
                .into_iter()
                .chain(self.environment_retry_at)
                .chain(
                    self.revocation_grace
                        .map(|(_, deadline)| deadline)
                        .filter(|deadline| *deadline > Instant::now()),
                )
                .chain(
                    self.refresh
                        .lock_local_revocation()
                        .grace
                        .map(|(_, deadline)| deadline)
                        .filter(|deadline| *deadline > Instant::now()),
                )
                .min();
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
                            if let Some(io_id) = self.current_io
                                && let Some(slot) = self.drivers.get(&io_id)
                                    && let Some(push_tx) = &slot.push_tx {
                                        let _ = push_tx.try_send(());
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
                Some(joined) = self.revocations.join_next_with_id(), if !self.revocations.is_empty() => {
                    self.finish_revocation_task(joined);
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

    fn read_environment(&mut self, now: Instant) -> Option<PolicyEnvironment> {
        let result = self.directory.checked_address_policy(&self.peer_id);
        if result.is_err() {
            // A later successful read cannot revive the startup opportunity.
            self.startup_dial = false;
        }
        match result {
            Ok(env) => {
                self.environment_retry_deadline = None;
                self.environment_retry_at = None;
                Some(env)
            }
            Err(error) if error.is_sqlite_contention() => {
                // Preserve the current transport while authority is unknown.
                // No cached grant or address may start a new session.
                self.last_env = None;
                let deadline = *self
                    .environment_retry_deadline
                    .get_or_insert(now + super::config::DIRECTORY_SYNC_TIMEOUT);
                if now >= deadline
                    && let Some(generation) = self.core.current_generation()
                {
                    if let Some(sink) = &self.log_sink {
                        sink(&format!(
                            "peer {} environment_storage_unavailable",
                            self.peer_id
                        ));
                    }
                    self.core.on_session_closed(generation, now);
                    self.close_generation_driver(generation);
                }
                self.environment_retry_at =
                    Some(crate::storage::scheduler::retry::next_wake(now, deadline));
                None
            }
            Err(_) => {
                self.environment_retry_deadline = None;
                self.environment_retry_at = None;
                // Preserve the existing fail-closed behavior for confirmed
                // non-contention failures, including unavailable overrides.
                let env = self.directory.environment(&self.peer_id);
                let policy = Some(env.addresses.clone());
                Some((env, policy))
            }
        }
    }

    fn finish_revocation_task(
        &mut self,
        joined: Result<(tokio::task::Id, RevocationResult), tokio::task::JoinError>,
    ) {
        let id = match &joined {
            Ok((id, _)) => *id,
            Err(error) => error.id(),
        };
        let pending = self.pending_revocations.remove(&id);
        if joined.is_err()
            && pending
                .is_some_and(|(generation, _)| self.core.current_generation() != Some(generation))
        {
            return;
        }
        self.finish_revocation(joined.map(|(_, result)| result));
    }

    fn finish_revocation(&mut self, joined: Result<RevocationResult, tokio::task::JoinError>) {
        if let Ok((generation, _)) = &joined
            && self.core.current_generation() != Some(*generation)
        {
            return;
        }
        match joined {
            Ok((generation, Ok(Some(deadline))))
                if self.core.current_generation() == Some(generation) =>
            {
                let deadline = Instant::from_std(deadline);
                self.revocation_grace = Some((
                    generation,
                    self.revocation_grace
                        .filter(|(g, _)| *g == generation)
                        .map(|(_, previous)| previous.max(deadline))
                        .unwrap_or(deadline),
                ));
            }
            Ok((_, Ok(_))) => self.refresh.request(),
            Ok((generation, Err(_))) => {
                if let Some(sink) = &self.log_sink {
                    sink(&format!(
                        "peer {} remote_revocation_commit_failed",
                        self.peer_id
                    ));
                }
                self.core.on_session_closed(generation, Instant::now());
                self.close_generation_driver(generation);
            }
            Err(_) => {
                if let Some(generation) = self.core.current_generation() {
                    self.core.on_session_closed(generation, Instant::now());
                    self.close_generation_driver(generation);
                }
            }
        }
    }

    #[cfg(test)]
    fn plan_environment(
        &mut self,
        env: &PeerEnvironment,
        now: Instant,
    ) -> super::state::CoreDirective {
        let refresh = Arc::clone(&self.refresh);
        let local = refresh.lock_local_revocation();
        self.plan_environment_locked(env, Some(&env.addresses), now, &local)
    }

    fn plan_environment_locked(
        &mut self,
        env: &PeerEnvironment,
        address_policy: Option<&[SocketAddr]>,
        now: Instant,
        local: &LocalRevocationState,
    ) -> super::state::CoreDirective {
        let startup_dial = std::mem::take(&mut self.startup_dial);
        let generation = self.core.current_generation();
        let in_grace = self
            .revocation_grace
            .into_iter()
            .chain(local.grace)
            .any(|(g, deadline)| generation == Some(g) && now < deadline);
        // Only loss of the final relation is deferred. Address changes, active
        // reverse relations and a replacement generation use ordinary planning.
        let pending = generation.is_some_and(|generation| {
            self.pending_revocations
                .values()
                .any(|(g, _)| *g == generation)
        });
        if !env.has_active_grant && (in_grace || pending) {
            super::state::CoreDirective::default()
        } else {
            if !in_grace {
                self.revocation_grace = None;
            }
            self.core
                .plan_with_address_policy(env, address_policy, startup_dial, now)
        }
    }

    fn start_dial(&mut self, env: &PeerEnvironment, policy: AddressPolicy) {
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
                dial_addresses: Some((env.addresses.clone(), policy)),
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
                    .map(|(env, _)| env.has_active_grant)
                    .unwrap_or(false);
                if !grant_active {
                    if self.dial_io == Some(io_id) {
                        self.dial_io = None;
                        if self.environment_retry_at.is_some() {
                            self.core
                                .on_dial_failed(super::state::DialFailure::Transport, now);
                        }
                    }
                    self.retire(io_id);
                    self.publish();
                    return;
                }
                // Locally dialed sessions inherit their original policy.
                // Accepted sessions inherit the current policy.
                let dial_addresses = self
                    .drivers
                    .get(&io_id)
                    .and_then(|slot| slot.dial_addresses.clone())
                    .or_else(|| {
                        self.last_env
                            .as_ref()
                            .map(|(env, policy)| (env.addresses.clone(), policy.clone()))
                    })
                    .unwrap_or_default();
                let outcome = self.core.on_ready_with_address_policy(
                    generation,
                    initiated_by_local,
                    dial_addresses,
                    now,
                );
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
            DriverEvent::SessionClosed {
                io_id,
                generation,
                cause,
            } => {
                if self.dial_io == Some(io_id) {
                    self.dial_io = None;
                }
                if self.current_io == Some(io_id) && self.core.on_session_closed(generation, now) {
                    self.current_io = None;
                    if let Some(sink) = &self.log_sink {
                        sink(&format!(
                            "peer {} session_end={cause} generation={generation}",
                            self.peer_id
                        ));
                    }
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
                deadline,
            } => {
                if self.core.current_generation() == Some(generation)
                    && let Some(handler) = self.revocation.as_ref().cloned()
                {
                    if self
                        .pending_revocations
                        .values()
                        .any(|(g, frame)| *g == generation && *frame == revoke)
                    {
                        return;
                    }
                    if self.revocations.len() >= 8 {
                        self.core.on_session_closed(generation, Instant::now());
                        self.close_generation_driver(generation);
                        return;
                    }
                    let pending_frame = revoke.clone();
                    let task = self.revocations.spawn(async move {
                        let result = super::directory::apply_remote_revoke_until(
                            handler.as_ref(),
                            &sender,
                            &revoke,
                            deadline,
                        )
                        .await;
                        (generation, result)
                    });
                    self.pending_revocations
                        .insert(task.id(), (generation, pending_frame));
                }
            }
            DriverEvent::DirectoryRollback {
                generation,
                local_version,
                received_version,
            } => {
                // Only the current Ready generation may report a rollback.
                let current = self.core.current_generation() == Some(generation);
                if current && let Some(sink) = &self.log_sink {
                    sink(&directory_rollback_line(
                        &self.peer_id,
                        local_version,
                        received_version,
                    ));
                }
            }
        }
        self.refresh
            .lock_local_revocation()
            .set_generation(self.core.current_generation());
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
        self.revocations.abort_all();
        while self.revocations.join_next().await.is_some() {}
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

#[cfg(test)]
mod revocation_lifecycle_tests {
    use super::*;
    struct NoPeers;
    impl PeerDirectory for NoPeers {
        fn peers(&self) -> Vec<String> {
            vec![]
        }
        fn environment(&self, _: &str) -> PeerEnvironment {
            unreachable!()
        }
    }
    fn worker() -> Worker {
        let local_key = NodeKeypair::generate().unwrap();
        let local = local_key.node_id().to_owned();
        let peer_id = "peer".to_owned();
        let cfg = PeerRuntimeConfig::default();
        let (events_tx, events_rx) = mpsc::channel(64);
        Worker {
            core: PeerCore::new(local.clone(), peer_id.clone(), cfg.clone()),
            peer_id,
            cfg,
            dispatcher: Arc::new(SessionDispatcher::new(
                crate::session::HandshakeConfig::new(local),
            )),
            directory_sync: None,
            health: None,
            invoke: None,
            tcp: None,
            revocation: None,
            local_key,
            directory: Arc::new(NoPeers),
            statuses: Arc::new(Mutex::new(BTreeMap::new())),
            transitions: Arc::new(Mutex::new(VecDeque::new())),
            log_sink: None,
            refresh: Arc::new(RefreshSignal::default()),
            stop_gate: Arc::new(Mutex::new(false)),
            events_tx,
            events_rx,
            drivers: BTreeMap::new(),
            current_io: None,
            dial_io: None,
            startup_dial: false,
            reaping: JoinSet::new(),
            revocations: JoinSet::new(),
            revocation_grace: None,
            pending_revocations: BTreeMap::new(),
            environment_retry_deadline: None,
            environment_retry_at: None,
            next_io_id: 1,
            last_published: None,
            last_env: None,
            last_transition: None,
            last_log_key: None,
        }
    }
    fn revoked_environment() -> PeerEnvironment {
        PeerEnvironment {
            has_active_grant: false,
            addresses: vec![],
            credential: None,
            mode: crate::config::NodeMode::Passive,
        }
    }

    #[tokio::test]
    async fn startup_dial_reads_under_revocation_gate_and_skips_after_regrant() {
        struct RegrantAfterFirstRead {
            refresh: Arc<RefreshSignal>,
            observed: AtomicBool,
        }

        impl PeerDirectory for RegrantAfterFirstRead {
            fn peers(&self) -> Vec<String> {
                vec![]
            }

            fn environment(&self, _: &str) -> PeerEnvironment {
                use super::super::directory::DialCredential;
                use crate::config::NodeMode;

                assert!(matches!(
                    self.refresh.local_revocation.try_lock(),
                    Err(std::sync::TryLockError::WouldBlock)
                ));
                PeerEnvironment {
                    mode: NodeMode::Startup,
                    has_active_grant: self.observed.swap(true, Ordering::SeqCst),
                    addresses: vec!["127.0.0.1:12345".parse().unwrap()],
                    credential: Some(DialCredential::Fingerprint("unused".into())),
                }
            }
        }

        let mut worker = worker();
        worker.startup_dial = true;
        worker.directory = Arc::new(RegrantAfterFirstRead {
            refresh: Arc::clone(&worker.refresh),
            observed: AtomicBool::new(false),
        });
        let (command, commands) = mpsc::channel(1);
        command.try_send(PeerCommand::EnsureConnected).unwrap();
        drop(command);

        worker.run(commands).await;

        assert!(worker.last_env.as_ref().unwrap().0.has_active_grant);
        assert_eq!(worker.core.dial_attempts(), 0);
    }

    #[tokio::test]
    async fn sql_remote_revoke_result_and_original_grace_keep_ready_until_deadline() {
        let mut worker = worker();
        let now = Instant::now();
        worker.core.on_ready(1, true, vec![], now);
        let task = worker.revocations.spawn(async { (1, Ok(None)) });
        worker.pending_revocations.insert(
            task.id(),
            (
                1,
                RelationRevoke {
                    node_id: "peer".into(),
                    grants: vec![],
                },
            ),
        );
        // Even a completed-but-unconsumed result must prevent premature close.
        tokio::task::yield_now().await;
        assert_eq!(
            worker
                .plan_environment(&revoked_environment(), now)
                .close_generation,
            None
        );
        let completed = worker.revocations.join_next_with_id().await.unwrap();
        worker.finish_revocation_task(completed);
        let original_deadline = now + Duration::from_millis(100);
        worker.finish_revocation(Ok((1, Ok(Some(original_deadline.into_std())))));
        worker.finish_revocation(Ok((1, Ok(None))));
        assert_eq!(worker.revocation_grace, Some((1, original_deadline)));
        assert_eq!(
            worker
                .plan_environment(
                    &revoked_environment(),
                    original_deadline - Duration::from_millis(1)
                )
                .close_generation,
            None
        );
        assert_eq!(worker.core.current_generation(), Some(1));
        assert_eq!(
            worker
                .plan_environment(&revoked_environment(), original_deadline)
                .close_generation,
            Some(1)
        );
    }

    #[tokio::test]
    async fn sql_remote_revoke_worker_stop_aborts_and_joins_retry() {
        let mut worker = worker();
        let abort = worker.revocations.spawn(std::future::pending());
        tokio::time::timeout(Duration::from_millis(100), worker.shutdown())
            .await
            .unwrap();
        assert!(abort.is_finished());
        assert!(worker.revocations.is_empty());
    }
    #[tokio::test]
    async fn local_grace_commit_gate_covers_environment_read_until_publication() {
        let mut worker = worker();
        let now = Instant::now();
        worker.core.on_ready(1, true, vec![], now);
        worker
            .refresh
            .lock_local_revocation()
            .set_generation(Some(1));
        let refresh = Arc::clone(&worker.refresh);
        let (locked_tx, locked_rx) = std::sync::mpsc::channel();
        let (release_tx, release_rx) = std::sync::mpsc::channel();
        let deadline = now + Duration::from_secs(5);
        let publisher = std::thread::spawn(move || {
            let mut gate = refresh.lock_local_revocation();
            locked_tx.send(()).unwrap();
            release_rx.recv().unwrap();
            gate.publish(deadline.into_std());
        });
        locked_rx.recv().unwrap();
        let (started_tx, started_rx) = std::sync::mpsc::channel();
        let (done_tx, done_rx) = std::sync::mpsc::channel();
        let planner = std::thread::spawn(move || {
            started_tx.send(()).unwrap();
            let directive = worker.plan_environment(&revoked_environment(), now);
            done_tx.send(()).unwrap();
            (worker, directive)
        });
        started_rx.recv().unwrap();
        assert!(done_rx.try_recv().is_err());
        release_tx.send(()).unwrap();
        publisher.join().unwrap();
        let (mut worker, directive) = planner.join().unwrap();
        assert_eq!(directive.close_generation, None);
        assert_eq!(
            worker
                .plan_environment(&revoked_environment(), deadline)
                .close_generation,
            Some(1)
        );
    }

    #[tokio::test]
    async fn local_grace_does_not_defer_address_changes_replacement_or_ttl() {
        let mut worker = worker();
        let now = Instant::now();
        worker.core.on_ready(1, true, vec![], now);
        {
            let mut gate = worker.refresh.lock_local_revocation();
            gate.set_generation(Some(1));
            gate.publish((now + Duration::from_secs(1000)).into_std());
        }
        let mut changed = revoked_environment();
        changed.has_active_grant = true;
        changed.addresses = vec!["127.0.0.1:12345".parse().unwrap()];
        assert_eq!(
            worker.plan_environment(&changed, now).close_generation,
            Some(1)
        );
        worker.core.on_ready(2, true, vec![], now);
        assert_eq!(
            worker
                .plan_environment(&revoked_environment(), now)
                .close_generation,
            Some(2)
        );
        worker.core.on_ready(1, true, vec![], now);
        assert_eq!(
            worker.core.on_ttl_expired(now + worker.cfg.heartbeat_ttl),
            Some(1)
        );
        worker.shutdown().await;
    }

    #[tokio::test]
    async fn busy_environment_preserves_transport_and_recovers_authoritatively() {
        use crate::enrollment::EnrollmentStore;
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("environment.sqlite");
        crate::storage::create_database(&path, &"a".repeat(64)).expect("create database");
        let store = EnrollmentStore::open(&path).unwrap();
        store.use_nonblocking_busy_policy().unwrap();
        let fault = store.read_fault();
        let blocker = rusqlite::Connection::open(&path).unwrap();
        blocker.execute("INSERT INTO relations (peer, direction, state, epoch, grant_id, operation_id) VALUES ('peer', 'inbound', 'active', 1, 'grant', 'op')", []).unwrap();
        let mut worker = worker();
        worker.directory = Arc::new(super::super::directory::StorePeerDirectory::new(
            Arc::new(Mutex::new(store)),
            "local".into(),
            crate::config::NodeMode::Passive,
        ));
        let now = Instant::now();
        worker.core.on_ready(1, true, vec![], now);
        worker.last_env = worker.read_environment(now);
        fault.store(true, std::sync::atomic::Ordering::Release);
        assert!(worker.read_environment(now).is_none());
        assert_eq!(worker.core.current_generation(), Some(1));
        assert!(worker.last_env.is_none());
        assert!(worker.environment_retry_at.is_some());
        let original_deadline = worker.environment_retry_deadline;
        assert!(
            worker
                .read_environment(now + Duration::from_millis(5))
                .is_none()
        );
        assert_eq!(worker.environment_retry_deadline, original_deadline);
        fault.store(false, std::sync::atomic::Ordering::Release);
        let (env, _) = worker
            .read_environment(now + Duration::from_millis(10))
            .unwrap();
        assert!(env.has_active_grant);
        assert_eq!(worker.plan_environment(&env, now).close_generation, None);
        blocker
            .execute("UPDATE relations SET state = 'revoked'", [])
            .unwrap();
        let (env, _) = worker.read_environment(now).unwrap();
        assert!(!env.has_active_grant);
        assert_eq!(worker.plan_environment(&env, now).close_generation, Some(1));
    }
    #[tokio::test]
    async fn pending_old_revocation_does_not_defer_new_generation_and_is_bounded() {
        struct BusyHandler;
        impl RemoteRevocationHandler for BusyHandler {
            fn apply_remote_revoke(
                &self,
                _: &str,
                _: &RelationRevoke,
            ) -> Result<Option<std::time::Instant>, crate::enrollment::EnrollmentError>
            {
                Err(crate::enrollment::EnrollmentError::Sqlite(
                    rusqlite::Error::SqliteFailure(
                        rusqlite::ffi::Error::new(rusqlite::ffi::SQLITE_BUSY),
                        None,
                    ),
                ))
            }
        }
        let mut worker = worker();
        worker.revocation = Some(Arc::new(BusyHandler));
        let now = Instant::now();
        for generation in 1..=8 {
            if let Some(old) = worker.core.current_generation() {
                worker.core.on_session_closed(old, now);
            }
            worker.core.on_ready(generation, true, vec![], now);
            worker.handle_event(DriverEvent::RelationRevoke {
                generation,
                sender: "peer".into(),
                revoke: RelationRevoke {
                    node_id: "peer".into(),
                    grants: vec![],
                },
                deadline: now + Duration::from_secs(10),
            });
        }
        assert_eq!(worker.revocations.len(), 8);
        worker.core.on_session_closed(8, now);
        worker.core.on_ready(9, true, vec![], now);
        assert_eq!(
            worker
                .plan_environment(&revoked_environment(), now)
                .close_generation,
            Some(9)
        );
        worker.core.on_ready(9, true, vec![], now);
        worker.handle_event(DriverEvent::RelationRevoke {
            generation: 9,
            sender: "peer".into(),
            revoke: RelationRevoke {
                node_id: "peer".into(),
                grants: vec![],
            },
            deadline: now + Duration::from_secs(10),
        });
        assert_eq!(worker.revocations.len(), 8);
        assert_eq!(worker.core.current_generation(), None);
        tokio::time::timeout(Duration::from_millis(100), worker.shutdown())
            .await
            .unwrap();
    }
    #[tokio::test]
    async fn duplicate_pending_revoke_is_coalesced_and_distinct_frames_are_bounded() {
        struct UnusedHandler;
        impl RemoteRevocationHandler for UnusedHandler {
            fn apply_remote_revoke(
                &self,
                _: &str,
                _: &RelationRevoke,
            ) -> Result<Option<std::time::Instant>, crate::enrollment::EnrollmentError>
            {
                Ok(None)
            }
        }
        let mut worker = worker();
        worker.revocation = Some(Arc::new(UnusedHandler));
        let now = Instant::now();
        worker.core.on_ready(1, true, vec![], now);
        let frame = RelationRevoke {
            node_id: "peer".into(),
            grants: vec![],
        };
        for _ in 0..100 {
            worker.handle_event(DriverEvent::RelationRevoke {
                generation: 1,
                sender: "peer".into(),
                revoke: frame.clone(),
                deadline: now + Duration::from_secs(10),
            });
        }
        assert_eq!(worker.revocations.len(), 1);
        assert_eq!(worker.core.current_generation(), Some(1));
        let mut different = frame;
        different
            .grants
            .push(nexcab_protocol::enrollment::GrantRef {
                caller: "caller".into(),
                owner: "owner".into(),
                grant_id: "other".into(),
            });
        worker.handle_event(DriverEvent::RelationRevoke {
            generation: 1,
            sender: "peer".into(),
            revoke: different,
            deadline: now + Duration::from_secs(10),
        });
        assert_eq!(worker.revocations.len(), 2);
        assert_eq!(worker.core.current_generation(), Some(1));
        worker.shutdown().await;
    }

    #[tokio::test]
    async fn busy_ready_rejection_clears_connecting_for_retry() {
        let mut worker = worker();
        let now = Instant::now();
        let env = PeerEnvironment {
            mode: crate::config::NodeMode::Active,
            has_active_grant: true,
            addresses: vec!["127.0.0.1:12345".parse().unwrap()],
            credential: Some(super::super::directory::DialCredential::Fingerprint(
                "pin".into(),
            )),
        };
        assert!(worker.core.plan(&env, now).dial);
        worker.core.set_dial_address(env.addresses[0]);
        worker.dial_io = Some(1);
        worker.drivers.insert(
            1,
            DriverSlot {
                close_tx: None,
                push_tx: None,
                invoke_tx: None,
                stream_tx: None,
                revoke_tx: None,
                join: tokio::spawn(async {}),
                generation: None,
                dial_address: Some(env.addresses[0]),
                dial_addresses: Some((env.addresses.clone(), Some(env.addresses.clone()))),
            },
        );
        worker.last_env = None;
        worker.environment_retry_at = Some(now + Duration::from_millis(5));
        worker.handle_event(DriverEvent::Ready {
            io_id: 1,
            generation: 1,
            initiated_by_local: true,
        });
        assert_eq!(worker.dial_io, None);
        assert!(worker.core.plan(&env, now + Duration::from_secs(2)).dial);
        worker.shutdown().await;
    }
}
