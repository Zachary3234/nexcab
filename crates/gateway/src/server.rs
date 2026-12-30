//! Streaming HTTP/1.1 gateway server.
//!
//! The server reads immutable snapshots through [`SnapshotProvider`], forwards
//! matched requests to plain-HTTP and HTTPS upstreams without buffering
//! complete bodies, streams responses back, and closes upstream connections
//! on client cancellation or framing errors. HTTPS upstreams dial through
//! [`crate::tls`] with operating-system trust roots only.

use std::collections::BTreeSet;
use std::convert::Infallible;
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use bytes::Bytes;
use http_body_util::BodyExt;
use hyper::body::{Body, Frame, Incoming};
use hyper::header::{HeaderMap, HeaderName, HeaderValue};
use hyper::{Method, Request, Response, StatusCode, Uri};
use nexcab_core::RouteSnapshot;
use tokio::net::TcpListener;
use tokio::net::TcpStream;
use tokio::sync::{OwnedSemaphorePermit, Semaphore, watch};
use tokio::task::JoinSet;
use tokio::time::timeout_at;

use crate::auth::{CredentialValidator, EntryContext, GATEWAY_COOKIE_NAME, decide_entry};
use crate::http::{self, BoxBody, PreflightOptions};
use crate::lifecycle::{
    FAILURE_DRAIN_TIMEOUT, FAILURE_TASK_COLLECT_TIMEOUT, FAILURE_TASK_PANIC,
    FAILURE_TASK_UNEXPECTED_CANCEL, FAILURE_TASKS_ABORTED, FAILURE_TASKS_REMAIN, StopCause,
    StopCoordinator, deadline_exceeded, drain_deadline_for, task_collection_deadline_for,
};
use crate::mapping::{GatewayResolution, ServiceRoute, route_request};
use crate::remote::{RemoteNodeRouter, RemoteRouteError, RemoteStream};
use crate::tcp::{TcpEntryResolver, TcpRedirectError};
use crate::tls::{UpstreamStream, connect_https_upstream, connect_plain_upstream};
use crate::trust::{TrustLoader, deadline_exceeded_error};
use crate::ws::{WsLimits, WsServerContext};

/// Maximum bytes accepted for one request line plus request headers.
pub const MAX_REQUEST_HEAD_BYTES: usize = 32 * 1024;
/// Maximum bytes accepted for one header or request line.
pub const MAX_HEADER_LINE_BYTES: usize = 8 * 1024;
/// Maximum number of request or response headers.
pub const MAX_HEADER_COUNT: usize = 128;
/// Maximum bytes accepted for one chunk-size line.
pub const MAX_CHUNK_LINE_BYTES: usize = 1024;
/// Maximum bytes accepted for chunked trailers.
pub const MAX_CHUNK_TRAILER_BYTES: usize = 8 * 1024;
/// Maximum bytes accepted for upstream response head.
pub const MAX_RESPONSE_HEAD_BYTES: usize = 64 * 1024;
/// Timeout for resolving and connecting to an upstream.
pub const UPSTREAM_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
/// Default upstream connect deadline for cross-node owner invocations.
pub const REMOTE_UPSTREAM_CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
/// Default no-progress timeout for cross-node service channels.
pub const REMOTE_NO_PROGRESS_TIMEOUT: Duration = Duration::from_secs(60);
/// Default per-server concurrent connection budget.
pub const DEFAULT_MAX_CONCURRENT_CONNECTIONS: usize = 64;
/// Default maximum buffered bytes held by one connection reader.
pub const DEFAULT_MAX_CONNECTION_BUFFER_BYTES: usize = 16 * 1024;
/// Per-direction streaming copy buffer size.
pub const COPY_BUFFER_BYTES: usize = 16 * 1024;
/// Default graceful drain budget after a stop request.
pub const DEFAULT_GATEWAY_DRAIN_BUDGET: Duration = Duration::from_millis(100);
/// Default hard cutoff for draining/aborting active gateway tasks.
pub const DEFAULT_GATEWAY_HARD_CUTOFF: Duration = Duration::from_millis(120);

/// Resource limits enforced by a [`GatewayServer`].
///
/// All limits are fixed for the lifetime of a server. Connections beyond
/// `max_concurrent_connections` are accepted and closed immediately without
/// parsing or opening an upstream connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GatewayLimits {
    /// Maximum simultaneously served client connections across the server.
    pub max_concurrent_connections: usize,
    /// Maximum bytes buffered by one connection's line/heading reader.
    pub max_connection_buffer_bytes: usize,
}

impl Default for GatewayLimits {
    fn default() -> Self {
        Self {
            max_concurrent_connections: DEFAULT_MAX_CONCURRENT_CONNECTIONS,
            max_connection_buffer_bytes: DEFAULT_MAX_CONNECTION_BUFFER_BYTES,
        }
    }
}

struct ActiveConnection {
    _permit: OwnedSemaphorePermit,
    active: Arc<AtomicUsize>,
}

impl Drop for ActiveConnection {
    fn drop(&mut self) {
        self.active.fetch_sub(1, Ordering::SeqCst);
    }
}

/// Result and diagnostics of one controlled listener shutdown.
#[derive(Debug)]
pub struct GatewayServeOutcome {
    /// Listener accept failure that stopped the server, if any.
    pub listener_error: Option<io::Error>,
    /// Connections that completed during the drain window.
    pub drained_connections: usize,
    /// Connections still active at the drain deadline and aborted.
    pub aborted_connections: usize,
    /// Whether the drain budget expired with active connections.
    pub drain_timed_out: bool,
    /// Whether task collection missed the hard cutoff (safe join continued).
    pub join_timed_out: bool,
    /// Time from observing stop to the end of the drain phase.
    pub drain_elapsed: Duration,
    /// Time spent collecting aborted/drained tasks after the drain phase.
    pub tasks_collected_elapsed: Duration,
    /// Gateway stop observation time relative to the shared stop origin T0.
    pub gateway_observed_at: Option<Duration>,
    /// Listener close time relative to T0.
    pub listener_closed_at: Option<Duration>,
    /// Task collection completion time relative to T0.
    pub tasks_collected_at: Option<Duration>,
    /// Whether the controlled service loop unwound and skipped natural drain.
    pub panicked: bool,
    /// Active task count observed after collection.
    pub active_tasks_after: usize,
}

/// Source of the current immutable route snapshot.
///
/// Implementations must not query SQLite or service files on the forwarding
/// path; the daemon adapter reads only the published in-memory snapshot and
/// follows the `RouteChangeConsumer` recovery contract.
pub trait SnapshotProvider: Send + Sync {
    /// Returns the current published snapshot.
    fn snapshot(&self) -> Arc<RouteSnapshot>;
}

impl<T: SnapshotProvider + ?Sized> SnapshotProvider for Arc<T> {
    fn snapshot(&self) -> Arc<RouteSnapshot> {
        (**self).snapshot()
    }
}

/// Async HTTP gateway server.
pub struct GatewayServer {
    source: Arc<dyn SnapshotProvider>,
    limits: GatewayLimits,
    connection_permits: Arc<Semaphore>,
    active_connections: Arc<AtomicUsize>,
    remote_router: Option<Arc<dyn RemoteNodeRouter>>,
    remote_no_progress_timeout: Duration,
    tcp_resolver: Option<Arc<dyn TcpEntryResolver>>,
    gateway_auth: Option<Arc<dyn CredentialValidator>>,
    trust: Arc<TrustLoader>,
    ws_admission: Arc<crate::ws::WsAdmission>,
    ws_entry_sessions: Arc<crate::ws::WsEntrySessions>,
}

impl GatewayServer {
    /// Creates a gateway server reading snapshots from `source` with default
    /// resource limits.
    pub fn new(source: Arc<dyn SnapshotProvider>) -> Self {
        Self::with_limits(source, GatewayLimits::default())
    }

    /// Creates a gateway server with explicit resource limits.
    pub fn with_limits(source: Arc<dyn SnapshotProvider>, limits: GatewayLimits) -> Self {
        let limits = GatewayLimits {
            max_concurrent_connections: limits.max_concurrent_connections.max(1),
            max_connection_buffer_bytes: limits.max_connection_buffer_bytes.max(1024),
        };
        Self {
            source,
            limits,
            connection_permits: Arc::new(Semaphore::new(limits.max_concurrent_connections)),
            active_connections: Arc::new(AtomicUsize::new(0)),
            remote_router: None,
            remote_no_progress_timeout: REMOTE_NO_PROGRESS_TIMEOUT,
            tcp_resolver: None,
            gateway_auth: None,
            // Each server owns a bounded blocking trust pool; the daemon may
            // share one pool across its business components through
            // `with_trust_loader`.
            trust: Arc::new(TrustLoader::new()),
            ws_admission: crate::ws::WsAdmission::new(WsLimits::default()),
            ws_entry_sessions: crate::ws::WsEntrySessions::new(),
        }
    }

    /// Overrides the WebSocket session admission limits (concurrent-session
    /// bound, handshake/no-progress deadlines, close budget). WebSocket
    /// business flows never enter the upstream connection pool; this
    /// admission is their only concurrency bound.
    pub fn with_ws_limits(mut self, limits: WsLimits) -> Self {
        self.ws_admission = crate::ws::WsAdmission::new(limits);
        self
    }

    /// Injects the live-session table the daemon attaches to the service
    /// registry: a registry commit that removes, disables, privatizes, or
    /// withdraws the WebSocket policy of an entry closes the sessions
    /// routed through it (frozen contract 裁决 D). The daemon shares one
    /// table per node; without injection the server keeps a private table
    /// (registry-driven closes are then not wired, everything else is
    /// unchanged).
    pub fn with_ws_entry_sessions(mut self, sessions: Arc<crate::ws::WsEntrySessions>) -> Self {
        self.ws_entry_sessions = sessions;
        self
    }

    /// Returns the current number of live WebSocket sessions.
    pub fn active_ws_sessions(&self) -> usize {
        self.ws_admission.active_sessions()
    }

    /// Returns the live-session table keyed by route entry.
    pub fn ws_entry_sessions(&self) -> Arc<crate::ws::WsEntrySessions> {
        Arc::clone(&self.ws_entry_sessions)
    }

    /// Attaches the cross-node router used for `/node:{node_ref}/api` routes.
    pub fn with_remote_router(mut self, router: Arc<dyn RemoteNodeRouter>) -> Self {
        self.remote_router = Some(router);
        self
    }

    /// Attaches the resolver used for `/node:{node_ref}/tcp/{service_id}`
    /// redirects. Without a resolver those requests return 501.
    pub fn with_tcp_entry_resolver(mut self, resolver: Arc<dyn TcpEntryResolver>) -> Self {
        self.tcp_resolver = Some(resolver);
        self
    }

    /// Overrides the cross-node channel no-progress timeout (default 60 s).
    pub fn with_remote_no_progress_timeout(mut self, timeout: Duration) -> Self {
        if !timeout.is_zero() {
            self.remote_no_progress_timeout = timeout;
        }
        self
    }

    /// Attaches the injected inbound credential validator shared with the
    /// access-control entry decision.
    ///
    /// Without a validator the gateway performs no inbound validation (the
    /// trusted-network default). With one, every request — including requests
    /// reusing a keep-alive connection — runs the entry decision, and
    /// credential material is kept away from upstreams, the cross-node
    /// channel, logs and error bodies.
    pub fn with_gateway_auth(mut self, validator: Arc<dyn CredentialValidator>) -> Self {
        self.gateway_auth = Some(validator);
        self
    }

    /// Shares an existing bounded trust-loading pool with this server
    /// instead of creating a dedicated one.
    pub fn with_trust_loader(mut self, trust: Arc<TrustLoader>) -> Self {
        self.trust = trust;
        self
    }

    /// Returns the trust-loading pool used by HTTPS dials of this server.
    pub fn trust_loader(&self) -> &Arc<TrustLoader> {
        &self.trust
    }

    /// Returns the snapshot source used by this server.
    pub fn source(&self) -> &Arc<dyn SnapshotProvider> {
        &self.source
    }

    /// Returns the configured resource limits.
    pub fn limits(&self) -> GatewayLimits {
        self.limits
    }

    /// Returns the current number of active client connections.
    pub fn active_connections(&self) -> usize {
        self.active_connections.load(Ordering::SeqCst)
    }

    fn try_acquire_connection(&self) -> Option<ActiveConnection> {
        match Arc::clone(&self.connection_permits).try_acquire_owned() {
            Ok(permit) => {
                self.active_connections.fetch_add(1, Ordering::SeqCst);
                Some(ActiveConnection {
                    _permit: permit,
                    active: Arc::clone(&self.active_connections),
                })
            }
            Err(_) => None,
        }
    }

    /// Accepts connections until `shutdown` changes to `true` (or is closed).
    ///
    /// This wrapper uses the default phased shutdown budget and reports only
    /// listener errors; use [`Self::serve_listener_with_policy`] for the full
    /// shutdown diagnostics.
    pub async fn serve_listener(
        self: Arc<Self>,
        listener: TcpListener,
        shutdown: watch::Receiver<bool>,
    ) -> io::Result<()> {
        let outcome = self
            .serve_listener_with_policy(
                listener,
                shutdown,
                DEFAULT_GATEWAY_DRAIN_BUDGET,
                DEFAULT_GATEWAY_HARD_CUTOFF,
            )
            .await;
        match outcome.listener_error {
            Some(error) => Err(error),
            None => Ok(()),
        }
    }

    /// Accepts connections and shuts down with an explicit drain/cutoff policy.
    ///
    /// Stop immediately closes the listener and signals active connections not
    /// to start new requests. In-flight requests may finish during
    /// `drain_budget`; remaining tasks are aborted at the drain deadline (never
    /// later than `hard_cutoff`) and safely collected. A listener accept error
    /// runs the same task cleanup path before returning.
    pub async fn serve_listener_with_policy(
        self: Arc<Self>,
        listener: TcpListener,
        mut shutdown: watch::Receiver<bool>,
        drain_budget: Duration,
        hard_cutoff: Duration,
    ) -> GatewayServeOutcome {
        let (connection_stop_tx, connection_stop_rx) = watch::channel(false);
        let mut tasks = JoinSet::new();
        let mut listener_error = None;
        let stop_observed;

        loop {
            if *shutdown.borrow() {
                let _ = connection_stop_tx.send(true);
                stop_observed = Instant::now();
                break;
            }
            tokio::select! {
                changed = shutdown.changed() => {
                    if changed.is_err() || *shutdown.borrow() {
                        let _ = connection_stop_tx.send(true);
                        stop_observed = Instant::now();
                        break;
                    }
                }
                accepted = listener.accept() => {
                    match accepted {
                        Ok((stream, _peer)) => {
                            if let Some(guard) = self.try_acquire_connection() {
                                let server = Arc::clone(&self);
                                let stop_rx = connection_stop_rx.clone();
                                tasks.spawn(async move {
                                    server
                                        .serve_connection_guarded(stream, guard, stop_rx)
                                        .await;
                                });
                            } else {
                                // Over the concurrent connection budget:
                                // close immediately without parsing or
                                // opening an upstream connection.
                                drop(stream);
                            }
                        }
                        Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
                        Err(error) => {
                            listener_error = Some(error);
                            let _ = connection_stop_tx.send(true);
                            stop_observed = Instant::now();
                            break;
                        }
                    }
                    while tasks.try_join_next().is_some() {}
                }
            }
        }

        // Stop accepting immediately before draining in-flight connections.
        drop(listener);
        let _ = connection_stop_tx.send(true);

        let initial_remaining = tasks.len();
        let drain_deadline = stop_observed + drain_budget;
        let hard_deadline = stop_observed + hard_cutoff;
        let mut drain_timed_out = false;

        loop {
            while tasks.try_join_next().is_some() {}
            if tasks.is_empty() {
                break;
            }
            let now = Instant::now();
            if now >= drain_deadline {
                drain_timed_out = true;
                break;
            }
            let wait_until = drain_deadline.min(hard_deadline);
            tokio::select! {
                _ = tokio::time::sleep_until(tokio::time::Instant::from_std(wait_until)) => {
                    drain_timed_out = true;
                    break;
                }
                joined = tasks.join_next() => {
                    if joined.is_none() {
                        break;
                    }
                }
            }
        }

        let aborted_connections = if tasks.is_empty() {
            0
        } else {
            let remaining = tasks.len();
            tasks.abort_all();
            remaining
        };
        let drain_elapsed = stop_observed.elapsed();

        let collect_start = Instant::now();
        let mut join_timed_out = false;
        while !tasks.is_empty() {
            let now = Instant::now();
            let remaining = hard_deadline.saturating_duration_since(now);
            if remaining.is_zero() {
                join_timed_out = true;
                // Never abandon tasks that may still touch shared resources;
                // keep collecting safely and record the budget overrun.
                if tasks.join_next().await.is_none() {
                    break;
                }
            } else {
                tokio::select! {
                    _ = tokio::time::sleep(remaining) => {
                        join_timed_out = true;
                    }
                    joined = tasks.join_next() => {
                        if joined.is_none() {
                            break;
                        }
                    }
                }
            }
        }
        let tasks_collected_elapsed = collect_start.elapsed();

        GatewayServeOutcome {
            listener_error,
            drained_connections: initial_remaining.saturating_sub(aborted_connections),
            aborted_connections,
            drain_timed_out,
            join_timed_out,
            drain_elapsed,
            tasks_collected_elapsed,
            gateway_observed_at: None,
            listener_closed_at: None,
            tasks_collected_at: None,
            panicked: false,
            active_tasks_after: self.active_connections(),
        }
    }

    /// Serves one accepted client connection with the server's shared
    /// concurrency permit and active-connection accounting.
    pub async fn serve_connection(&self, stream: TcpStream) {
        let Some(guard) = self.try_acquire_connection() else {
            drop(stream);
            return;
        };
        let (_stop_tx, stop_rx) = watch::channel(false);
        self.serve_connection_guarded(stream, guard, stop_rx).await;
    }

    async fn serve_connection_guarded(
        &self,
        stream: TcpStream,
        _guard: ActiveConnection,
        stop: watch::Receiver<bool>,
    ) {
        let _ = stream.set_nodelay(true);
        let context = ConnectionContext {
            source: Arc::clone(&self.source),
            limits: self.limits,
            router: self.remote_router.clone(),
            remote_no_progress_timeout: self.remote_no_progress_timeout,
            tcp_resolver: self.tcp_resolver.clone(),
            trust: Arc::clone(&self.trust),
            gateway_auth: self.gateway_auth.clone(),
            peer: stream.peer_addr().ok(),
        };
        // The relay of a committed WebSocket session outlives this
        // connection task; it cancels on the connection stop watch. The
        // trust pool is shared with the HTTPS forwarding path so WebSocket
        // upstream dials reuse the https dial semantics (W0 §6).
        let ws_context = WsServerContext::new(
            stop.clone(),
            Arc::clone(&self.ws_admission),
            Arc::clone(&self.ws_entry_sessions),
            Arc::clone(&self.trust),
        );
        let options = preflight_options(context.limits);
        let _ = http::serve_connection(
            stream,
            move |request| {
                let context = context.clone();
                let ws_context = ws_context.clone();
                async move { handle_hyper_request(&context, ws_context, request).await }
            },
            options,
            stop,
        )
        .await;
    }
}

pub(crate) fn preflight_options(limits: GatewayLimits) -> PreflightOptions {
    PreflightOptions {
        http10_chunked: http::Http10ChunkedPolicy::NormalizeToHttp11,
        max_buf_size: Some(40 * 1024),
        max_header_size: MAX_REQUEST_HEAD_BYTES,
        max_headers: MAX_HEADER_COUNT,
        max_line_bytes: MAX_HEADER_LINE_BYTES.min(limits.max_connection_buffer_bytes),
    }
}

struct CoordinatorTaskGuard(Arc<StopCoordinator>);

impl CoordinatorTaskGuard {
    fn new(coordinator: Arc<StopCoordinator>) -> Self {
        coordinator.note_task_started();
        Self(coordinator)
    }
}

impl Drop for CoordinatorTaskGuard {
    fn drop(&mut self) {
        self.0.note_task_finished();
    }
}

/// Supervised gateway listener whose connection task set lives outside the
/// accept loop unwind boundary. Daemon threads can catch unwinds around
/// [`GatewayListener::run`] and still call [`GatewayListener::finish`] to
/// cancel and collect every connection task.
pub struct GatewayListener {
    server: Arc<GatewayServer>,
    coordinator: Arc<StopCoordinator>,
    listener: Option<TcpListener>,
    tasks: JoinSet<()>,
    connection_stop_tx: watch::Sender<bool>,
    connection_stop_rx: watch::Receiver<bool>,
    stop_observed: Option<Instant>,
    listener_error: Option<io::Error>,
    listener_closed_at: Option<Instant>,
}

impl GatewayListener {
    /// Creates a listener supervisor for one bound listener.
    pub fn new(
        server: Arc<GatewayServer>,
        listener: TcpListener,
        coordinator: Arc<StopCoordinator>,
    ) -> Self {
        let (connection_stop_tx, connection_stop_rx) = watch::channel(false);
        Self {
            server,
            coordinator,
            listener: Some(listener),
            tasks: JoinSet::new(),
            connection_stop_tx,
            connection_stop_rx,
            stop_observed: None,
            listener_error: None,
            listener_closed_at: None,
        }
    }

    /// Returns the actual bound address.
    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        self.listener
            .as_ref()
            .ok_or_else(|| io::Error::other("gateway listener is closed"))?
            .local_addr()
    }

    fn observe_gateway_stop(&mut self) {
        if self.stop_observed.is_none() {
            self.stop_observed = Some(Instant::now());
        }
    }

    fn close_listener(&mut self) {
        if self.listener.take().is_some() {
            self.listener_closed_at = Some(Instant::now());
        }
        let _ = self.connection_stop_tx.send(true);
    }

    fn classify_join_result(
        &mut self,
        result: Result<(), tokio::task::JoinError>,
        after_abort: bool,
    ) {
        if let Err(error) = result {
            if after_abort && error.is_cancelled() {
                // Expected cancellation after abort_all.
            } else if error.is_cancelled() {
                self.coordinator
                    .mark_failure(FAILURE_TASK_UNEXPECTED_CANCEL);
            } else {
                self.coordinator.mark_failure(FAILURE_TASK_PANIC);
            }
        }
    }

    fn reap_finished(&mut self, after_abort: bool) -> bool {
        let before = self.coordinator.failures();
        while let Some(result) = self.tasks.try_join_next() {
            self.classify_join_result(result, after_abort);
        }
        self.coordinator.failures() != before
    }

    fn record_listener_error(&mut self, error: io::Error) {
        self.listener_error = Some(error);
        self.coordinator
            .request_stop(StopCause::GatewayListenerError);
        self.observe_gateway_stop();
    }

    /// Runs the accept loop until stop is published, an accept error occurs,
    /// or a connection task panics. It never swallows unpushed panics itself;
    /// daemon threads install the unwind boundary around this future.
    pub async fn run(&mut self) {
        loop {
            if self.coordinator.observe_stop(StopCause::GatewayFailed)
                || self.coordinator.thread_exited()
            {
                self.observe_gateway_stop();
                break;
            }
            let Some(listener) = self.listener.as_ref() else {
                self.observe_gateway_stop();
                break;
            };
            let accepted =
                match tokio::time::timeout(Duration::from_millis(10), listener.accept()).await {
                    Err(_) => continue,
                    Ok(result) => result,
                };
            match accepted {
                Ok((stream, _peer)) => {
                    // Stop branch has priority after accept and before dispatch.
                    if self.coordinator.observe_stop(StopCause::GatewayFailed)
                        || self.coordinator.thread_exited()
                    {
                        drop(stream);
                        self.observe_gateway_stop();
                        break;
                    }
                    if let Some(connection_guard) = self.server.try_acquire_connection() {
                        let coordinator_guard =
                            CoordinatorTaskGuard::new(Arc::clone(&self.coordinator));
                        let server = Arc::clone(&self.server);
                        let stop_rx = self.connection_stop_rx.clone();
                        self.tasks.spawn(async move {
                            let _coordinator_guard = coordinator_guard;
                            server
                                .serve_connection_guarded(stream, connection_guard, stop_rx)
                                .await;
                        });
                    } else {
                        drop(stream);
                    }
                    self.reap_finished(false);
                    if self.coordinator.has_failure() {
                        self.coordinator.request_stop(StopCause::TaskPanic);
                        self.observe_gateway_stop();
                        break;
                    }
                }
                Err(error) if error.kind() == io::ErrorKind::Interrupted => {
                    // Re-check stop at the top of the loop before retrying.
                }
                Err(error) => {
                    self.record_listener_error(error);
                    break;
                }
            }
        }
        self.close_listener();
    }

    /// Cancels/collects all connection tasks using shared absolute deadlines
    /// and returns the shutdown report. Calling with `panicked = true` skips
    /// natural draining and aborts immediately.
    pub async fn finish(mut self, panicked: bool) -> GatewayServeOutcome {
        if panicked {
            self.coordinator.mark_failure_cause(StopCause::GatewayPanic);
            if !self.coordinator.is_stopped() {
                self.coordinator.request_stop(StopCause::GatewayPanic);
            }
        } else if !self.coordinator.is_stopped() {
            self.coordinator.request_stop(StopCause::GatewayFailed);
        }
        self.close_listener();
        self.reap_finished(false);
        let t0 = self
            .coordinator
            .origin()
            .unwrap_or_else(|| self.coordinator.request_stop(StopCause::GatewayFailed));
        let gateway_observed = self
            .stop_observed
            .map(|observed| if observed < t0 { t0 } else { observed })
            .unwrap_or(t0);
        let drain_deadline = drain_deadline_for(t0, gateway_observed);
        let collect_deadline = task_collection_deadline_for(t0);
        let initial_remaining = self.tasks.len();
        let mut drain_timed_out = false;
        let mut join_timed_out = false;
        let drain_started = Instant::now();

        if panicked {
            if !self.tasks.is_empty() {
                self.coordinator.mark_failure(FAILURE_TASKS_ABORTED);
                self.tasks.abort_all();
            }
        } else {
            loop {
                self.reap_finished(false);
                if self.tasks.is_empty() {
                    break;
                }
                let now = Instant::now();
                if now > drain_deadline {
                    drain_timed_out = true;
                    self.coordinator.mark_failure(FAILURE_DRAIN_TIMEOUT);
                    break;
                }
                let remaining = drain_deadline.saturating_duration_since(now);
                let wait = if remaining.is_zero() {
                    Duration::from_millis(1)
                } else {
                    remaining
                };
                tokio::select! {
                    _ = tokio::time::sleep(wait) => {}
                    joined = self.tasks.join_next() => {
                        match joined {
                            Some(result) => self.classify_join_result(result, false),
                            None => break,
                        }
                    }
                }
            }
            if !self.tasks.is_empty() {
                self.coordinator.mark_failure(FAILURE_TASKS_ABORTED);
                self.tasks.abort_all();
            }
        }

        let aborted_connections = if self.tasks.is_empty() {
            0
        } else {
            self.tasks.len()
        };
        let drain_elapsed = drain_started.elapsed();
        let collect_started = Instant::now();
        loop {
            self.reap_finished(true);
            if self.tasks.is_empty() {
                break;
            }
            let now = Instant::now();
            if !join_timed_out && now > collect_deadline {
                join_timed_out = true;
                self.coordinator.mark_failure(FAILURE_TASK_COLLECT_TIMEOUT);
            }
            if join_timed_out {
                match self.tasks.join_next().await {
                    Some(result) => self.classify_join_result(result, true),
                    None => break,
                }
            } else {
                let remaining = collect_deadline.saturating_duration_since(now);
                let wait = if remaining.is_zero() {
                    Duration::from_millis(1)
                } else {
                    remaining
                };
                tokio::select! {
                    _ = tokio::time::sleep(wait) => {}
                    joined = self.tasks.join_next() => {
                        match joined {
                            Some(result) => self.classify_join_result(result, true),
                            None => break,
                        }
                    }
                }
            }
        }
        self.reap_finished(true);
        let collected_instant = Instant::now();
        // Independently evaluate the final completion event against the shared
        // T0+120ms deadline, even if the task set is now empty and even when
        // other failures are already present. Completion exactly at the
        // deadline is not an overrun.
        if deadline_exceeded(collected_instant, collect_deadline) {
            join_timed_out = true;
            self.coordinator.mark_failure(FAILURE_TASK_COLLECT_TIMEOUT);
        }
        let tasks_collected_elapsed = collect_started.elapsed();
        let tasks_collected_at = Some(collected_instant.saturating_duration_since(t0));
        let active_tasks_after = self.coordinator.active_tasks();
        if active_tasks_after != 0 {
            self.coordinator.mark_failure(FAILURE_TASKS_REMAIN);
        }
        GatewayServeOutcome {
            listener_error: self.listener_error.take(),
            drained_connections: if drain_timed_out || panicked {
                initial_remaining.saturating_sub(aborted_connections)
            } else {
                initial_remaining
            },
            aborted_connections,
            drain_timed_out,
            join_timed_out,
            drain_elapsed,
            tasks_collected_elapsed,
            gateway_observed_at: Some(gateway_observed.saturating_duration_since(t0)),
            listener_closed_at: self
                .listener_closed_at
                .map(|closed| closed.saturating_duration_since(t0)),
            tasks_collected_at,
            panicked,
            active_tasks_after,
        }
    }
}

/// Server-level inputs shared by every request handled on one connection.
///
/// Cloned per request; every field is a cheap clone or a copy.
#[derive(Clone)]
struct ConnectionContext {
    source: Arc<dyn SnapshotProvider>,
    limits: GatewayLimits,
    router: Option<Arc<dyn RemoteNodeRouter>>,
    remote_no_progress_timeout: Duration,
    tcp_resolver: Option<Arc<dyn TcpEntryResolver>>,
    trust: Arc<TrustLoader>,
    gateway_auth: Option<Arc<dyn CredentialValidator>>,
    peer: Option<SocketAddr>,
}

async fn handle_hyper_request(
    context: &ConnectionContext,
    ws_context: WsServerContext,
    mut request: Request<Incoming>,
) -> Result<Response<BoxBody>, Infallible> {
    let (method, target) = match request.extensions().get::<http::RequestMeta>() {
        Some(meta) => (meta.method.clone(), meta.target.clone()),
        None => (
            request.method().as_str().to_owned(),
            request.uri().to_string(),
        ),
    };
    let keep_alive = request_keep_alive(&request);

    // Shared entry decision (access control and authentication). Bounded
    // target validation precedes the gate so a malformed target keeps its
    // existing 400 treatment instead of being shadowed by an auth rejection.
    // The gate runs on every request, including requests reusing a
    // keep-alive connection, so credential revocation affects the next
    // request on the same connection.
    let mut route_target = target.clone();
    let mut set_cookie: Option<String> = None;
    let mut gate_ran = false;
    if let Some(validator) = context.gateway_auth.as_ref()
        && crate::mapping::parse_request_target(&target).is_ok()
    {
        let decision = decide_entry(
            &EntryContext {
                peer: context.peer,
                method: &method,
                target: &target,
                headers: request.headers(),
            },
            validator.as_ref(),
        );
        if !decision.allow {
            return Ok(unauthorized_response());
        }
        if let Some(headers) = decision.headers {
            *request.headers_mut() = headers;
        }
        route_target = decision.target;
        set_cookie = decision.set_cookie;
        gate_ran = true;
    }

    let snapshot = context.source.snapshot();
    let mut response = match route_request(&snapshot, &method, &route_target) {
        GatewayResolution::BadRequest(_) => local_error_response(
            400,
            "Bad Request",
            "text/plain; charset=utf-8",
            &[],
            b"invalid request target\n",
        ),
        GatewayResolution::NotFound => local_error_response(
            404,
            "Not Found",
            "text/plain; charset=utf-8",
            &[],
            b"not found\n",
        ),
        GatewayResolution::NodeRoute {
            node_ref,
            service_path,
            query,
        } => match context.router.as_ref() {
            None => local_error_response(
                501,
                "Not Implemented",
                "text/plain; charset=utf-8",
                &[],
                b"cross-node routing is not implemented\n",
            ),
            Some(router) => {
                if crate::ws::is_ws_upgrade_candidate(&request) {
                    // P5 cross-node WebSocket: the router gates on the current
                    // Ready session generation's negotiated `websocket:1`
                    // capability and rejects before any business stream opens
                    // (501, never a plain-invoke downgrade). The session slot is
                    // acquired here so the bound is enforced before the owner
                    // admission consumes any budget.
                    match ws_context.try_acquire_remote_ws_session() {
                        None => local_error_response(
                            503,
                            "Service Unavailable",
                            "text/plain; charset=utf-8",
                            &[],
                            b"overloaded\n",
                        ),
                        Some(guard) => {
                            match router.open_service_ws(&node_ref, &service_path).await {
                                Err(error) => remote_error_response(error),
                                Ok(stream) => {
                                    let mut forwarded_target = service_path;
                                    if let Some(query) = query {
                                        forwarded_target.push('?');
                                        forwarded_target.push_str(&query);
                                    }
                                    ws_context
                                        .handle_remote_upgrade(
                                            request,
                                            stream,
                                            forwarded_target,
                                            guard,
                                        )
                                        .await
                                }
                            }
                        }
                    }
                } else {
                    match router.open_service(&node_ref, &service_path).await {
                        Err(error) => remote_error_response(error),
                        Ok(stream) => {
                            let mut forwarded_target = service_path;
                            if let Some(query) = query {
                                forwarded_target.push('?');
                                forwarded_target.push_str(&query);
                            }
                            proxy_remote_hyper(
                                request,
                                stream,
                                forwarded_target,
                                Some(context.remote_no_progress_timeout),
                            )
                            .await
                        }
                    }
                }
            }
        },
        GatewayResolution::TcpRedirect { location } => {
            if context.peer.is_some_and(|peer| peer.ip().is_loopback()) {
                tcp_redirect_response(&location)
            } else {
                tcp_redirect_nonlocal_response()
            }
        }
        GatewayResolution::TcpRemote { .. }
            if !context.peer.is_some_and(|peer| peer.ip().is_loopback()) =>
        {
            tcp_redirect_nonlocal_response()
        }
        GatewayResolution::TcpRemote {
            node_ref,
            service_id,
        } => match context.tcp_resolver.as_ref() {
            None => local_error_response(
                501,
                "Not Implemented",
                "text/plain; charset=utf-8",
                &[],
                b"tcp entry is not implemented\n",
            ),
            Some(resolver) => match resolver.resolve_entry(&node_ref, &service_id).await {
                Ok(port) => tcp_redirect_response(&format!("http://127.0.0.1:{port}/")),
                Err(TcpRedirectError::NodeNotFound) => node_not_found_response(),
                Err(TcpRedirectError::AmbiguousNodeReference) => ambiguous_node_response(),
                Err(TcpRedirectError::Unauthorized) => local_error_response(
                    403,
                    "Forbidden",
                    "text/plain; charset=utf-8",
                    &[],
                    b"forbidden\n",
                ),
                Err(TcpRedirectError::NotFound) => local_error_response(
                    404,
                    "Not Found",
                    "text/plain; charset=utf-8",
                    &[],
                    b"service not found\n",
                ),
                Err(TcpRedirectError::Unavailable) => local_error_response(
                    503,
                    "Service Unavailable",
                    "text/plain; charset=utf-8",
                    &[],
                    b"unavailable\n",
                ),
            },
        },
        GatewayResolution::DirectoryNotFound => local_error_response(
            404,
            "Not Found",
            "application/json",
            &[],
            b"{\"error\":\"not_found\"}\n",
        ),
        GatewayResolution::MethodNotAllowed => local_error_response(
            405,
            "Method Not Allowed",
            "application/json",
            &[("allow", "GET")],
            b"{\"error\":\"method_not_allowed\"}\n",
        ),
        GatewayResolution::LocalDirectory { json } => directory_response(&json, keep_alive),
        GatewayResolution::Service(route) => {
            if crate::ws::is_ws_upgrade_candidate(&request) {
                ws_context.handle_upgrade(request, route).await
            } else {
                proxy_service_hyper(request, route, context.limits, &context.trust).await
            }
        }
    };
    // A validated first-connection credential seeds the gateway cookie
    // regardless of the routing outcome; rejections never seed it. The
    // cookie-name reservation only applies when the entry gate ran, so the
    // default (auth disabled) behavior is untouched.
    if gate_ran {
        adjust_response_cookies(&mut response, set_cookie.as_deref());
    }
    Ok(response)
}

/// Unified entry rejection for missing, invalid and revoked credentials: one
/// fixed shape, no credential state, `Cache-Control: no-store` and
/// `Connection: close` (from [`local_error_response`]).
fn unauthorized_response() -> Response<BoxBody> {
    local_error_response(
        401,
        "Unauthorized",
        "text/plain; charset=utf-8",
        &[("cache-control", "no-store")],
        b"unauthorized\n",
    )
}

/// Reserves the gateway session cookie name on routed responses: an upstream
/// `Set-Cookie` carrying the gateway cookie name can neither overwrite nor
/// shadow the gateway session cookie, and a validated first-connection
/// credential seeds it.
fn adjust_response_cookies(response: &mut Response<BoxBody>, set_cookie: Option<&str>) {
    let prefix = format!("{GATEWAY_COOKIE_NAME}=");
    let mut kept: Vec<HeaderValue> = Vec::new();
    {
        let headers = response.headers_mut();
        for (name, value) in headers.iter() {
            if *name != hyper::header::SET_COOKIE {
                continue;
            }
            // Drop upstream cookies carrying the reserved gateway name;
            // business Set-Cookie headers pass through untouched.
            if value.to_str().is_ok_and(|text| text.starts_with(&prefix)) {
                continue;
            }
            kept.push(value.clone());
        }
        headers.remove(hyper::header::SET_COOKIE);
    }
    let headers = response.headers_mut();
    for value in kept {
        headers.append(hyper::header::SET_COOKIE, value);
    }
    if let Some(value) = set_cookie
        && let Ok(value) = HeaderValue::from_str(value)
    {
        headers.append(hyper::header::SET_COOKIE, value);
    }
}

fn request_keep_alive(request: &Request<Incoming>) -> bool {
    let mut tokens = BTreeSet::new();
    for value in request.headers().get_all(hyper::header::CONNECTION) {
        if let Ok(text) = value.to_str() {
            for token in text.split(',') {
                tokens.insert(token.trim().to_ascii_lowercase());
            }
        }
    }
    if request.version() == hyper::Version::HTTP_11 {
        !tokens.contains("close")
    } else {
        tokens.contains("keep-alive")
    }
}

fn local_error_response(
    status: u16,
    reason: &'static str,
    content_type: &'static str,
    extra_headers: &[(&'static str, &'static str)],
    body: &'static [u8],
) -> Response<BoxBody> {
    let mut response = Response::new(http::full_body(body));
    *response.status_mut() = StatusCode::from_u16(status).expect("valid status");
    response.headers_mut().insert(
        hyper::header::CONTENT_TYPE,
        HeaderValue::from_static(content_type),
    );
    response
        .headers_mut()
        .insert(hyper::header::CONNECTION, HeaderValue::from_static("close"));
    for (name, value) in extra_headers {
        if let Ok(name) = HeaderName::from_bytes(name.as_bytes())
            && let Ok(value) = HeaderValue::from_str(value)
        {
            response.headers_mut().append(name, value);
        }
    }
    let _ = reason;
    response
}

/// Rejects a `/tcp/` redirect from a non-loopback client without a
/// `Location`: the loopback target would resolve on the client's own machine.
fn tcp_redirect_nonlocal_response() -> Response<BoxBody> {
    let mut response = Response::new(http::full_body(
        b"tcp redirect is only available to local clients\n".to_vec(),
    ));
    *response.status_mut() = StatusCode::FORBIDDEN;
    response.headers_mut().insert(
        hyper::header::CONTENT_TYPE,
        HeaderValue::from_static("text/plain; charset=utf-8"),
    );
    response
        .headers_mut()
        .insert(hyper::header::CONNECTION, HeaderValue::from_static("close"));
    response
}

/// Builds one `/tcp/` redirect response: 302 with the absolute `Location`,
/// an empty body and `Connection: close`. No request bytes are forwarded and
/// no listener or mapping state is touched.
fn tcp_redirect_response(location: &str) -> Response<BoxBody> {
    let mut response = Response::new(http::empty_body());
    *response.status_mut() = StatusCode::FOUND;
    if let Ok(value) = HeaderValue::from_str(location) {
        response
            .headers_mut()
            .insert(hyper::header::LOCATION, value);
    }
    response
        .headers_mut()
        .insert(hyper::header::CONNECTION, HeaderValue::from_static("close"));
    response
}

fn directory_response(json: &str, keep_alive: bool) -> Response<BoxBody> {
    let mut response = Response::new(http::full_body(json.as_bytes().to_vec()));
    *response.status_mut() = StatusCode::OK;
    response.headers_mut().insert(
        hyper::header::CONTENT_TYPE,
        HeaderValue::from_static("application/json"),
    );
    response.headers_mut().insert(
        hyper::header::CONNECTION,
        HeaderValue::from_static(if keep_alive { "keep-alive" } else { "close" }),
    );
    response
}

pub(crate) fn connection_tokens_hyper(headers: &HeaderMap) -> BTreeSet<String> {
    let mut tokens = BTreeSet::new();
    for value in headers.get_all(hyper::header::CONNECTION) {
        if let Ok(text) = value.to_str() {
            for token in text.split(',') {
                let token = token.trim().to_ascii_lowercase();
                if !token.is_empty() {
                    tokens.insert(token);
                }
            }
        }
    }
    tokens
}

pub(crate) fn is_hop_by_hop_lower(name_lower: &str, connection_tokens: &BTreeSet<String>) -> bool {
    matches!(
        name_lower,
        "connection"
            | "keep-alive"
            | "proxy-authenticate"
            | "proxy-authorization"
            | "te"
            | "trailer"
            | "transfer-encoding"
            | "upgrade"
    ) || connection_tokens.contains(name_lower)
}

struct TrackedRequestState {
    finished: AtomicBool,
    read_error: AtomicBool,
}

/// Shared timestamp of the last observed request/response progress.
struct ProgressState {
    last: Mutex<std::time::Instant>,
}

impl ProgressState {
    fn new() -> Self {
        Self {
            last: Mutex::new(std::time::Instant::now()),
        }
    }

    fn touch(&self) {
        let mut last = self
            .last
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        *last = std::time::Instant::now();
    }

    fn idle_for(&self) -> Duration {
        self.last
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .elapsed()
    }
}

struct TrackedBody {
    inner: BoxBody,
    state: Arc<TrackedRequestState>,
    progress: Option<Arc<ProgressState>>,
}

impl Body for TrackedBody {
    type Data = Bytes;
    type Error = io::Error;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        let this = self.get_mut();
        let result = Pin::new(&mut this.inner).poll_frame(cx);
        match &result {
            Poll::Ready(None) => this.state.finished.store(true, Ordering::SeqCst),
            Poll::Ready(Some(Ok(_))) => {
                if let Some(progress) = &this.progress {
                    progress.touch();
                }
            }
            Poll::Ready(Some(Err(_))) => {
                this.state.read_error.store(true, Ordering::SeqCst);
                this.state.finished.store(true, Ordering::SeqCst);
            }
            _ => {}
        }
        result
    }

    fn is_end_stream(&self) -> bool {
        self.inner.is_end_stream()
    }

    fn size_hint(&self) -> hyper::body::SizeHint {
        self.inner.size_hint()
    }
}

struct UpstreamTaskGuard(Option<tokio::task::JoinHandle<Result<(), hyper::Error>>>);

impl Drop for UpstreamTaskGuard {
    fn drop(&mut self) {
        if let Some(task) = self.0.take() {
            task.abort();
        }
    }
}

struct GuardedBody {
    inner: BoxBody,
    _guard: UpstreamTaskGuard,
    delayed_error: Option<io::Error>,
    delayed: bool,
    progress: Option<Arc<ProgressState>>,
    idle_timeout: Option<Duration>,
    idle_timer: Option<Pin<Box<tokio::time::Sleep>>>,
}

impl Body for GuardedBody {
    type Data = Bytes;
    type Error = io::Error;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        let this = self.get_mut();
        if let Some(error) = this.delayed_error.take() {
            return Poll::Ready(Some(Err(error)));
        }
        let result = Pin::new(&mut this.inner).poll_frame(cx);
        match result {
            Poll::Ready(Some(Err(error))) if !this.delayed => {
                // Give Hyper's server dispatcher one turn to flush the
                // response head before surfacing a mid-body framing failure.
                this.delayed = true;
                this.delayed_error = Some(error);
                cx.waker().wake_by_ref();
                return Poll::Pending;
            }
            Poll::Ready(Some(Ok(frame))) => {
                if let Some(progress) = &this.progress {
                    progress.touch();
                }
                this.idle_timer = None;
                return Poll::Ready(Some(Ok(frame)));
            }
            Poll::Ready(other) => return Poll::Ready(other),
            Poll::Pending => {}
        }
        let (Some(progress), Some(timeout)) = (this.progress.as_ref(), this.idle_timeout) else {
            return Poll::Pending;
        };
        let remaining = timeout.saturating_sub(progress.idle_for());
        if remaining.is_zero() {
            return Poll::Ready(Some(Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "upstream response made no progress",
            ))));
        }
        if this.idle_timer.is_none() {
            this.idle_timer = Some(Box::pin(tokio::time::sleep(remaining)));
        }
        let timer = this.idle_timer.as_mut().expect("idle timer initialized");
        match timer.as_mut().poll(cx) {
            Poll::Ready(()) => {
                let remaining = timeout.saturating_sub(progress.idle_for());
                if remaining.is_zero() {
                    Poll::Ready(Some(Err(io::Error::new(
                        io::ErrorKind::TimedOut,
                        "upstream response made no progress",
                    ))))
                } else {
                    timer
                        .as_mut()
                        .reset(tokio::time::Instant::now() + remaining);
                    match timer.as_mut().poll(cx) {
                        Poll::Ready(()) => Poll::Ready(Some(Err(io::Error::new(
                            io::ErrorKind::TimedOut,
                            "upstream response made no progress",
                        )))),
                        Poll::Pending => Poll::Pending,
                    }
                }
            }
            Poll::Pending => Poll::Pending,
        }
    }

    fn is_end_stream(&self) -> bool {
        self.inner.is_end_stream()
    }

    fn size_hint(&self) -> hyper::body::SizeHint {
        self.inner.size_hint()
    }
}

fn remote_error_response(error: RemoteRouteError) -> Response<BoxBody> {
    match error {
        RemoteRouteError::NodeNotFound => node_not_found_response(),
        RemoteRouteError::AmbiguousNodeReference => ambiguous_node_response(),
        RemoteRouteError::Unauthorized => local_error_response(
            403,
            "Forbidden",
            "text/plain; charset=utf-8",
            &[],
            b"forbidden\n",
        ),
        RemoteRouteError::NotFound => local_error_response(
            404,
            "Not Found",
            "text/plain; charset=utf-8",
            &[],
            b"service not found\n",
        ),
        RemoteRouteError::Unavailable => local_error_response(
            503,
            "Service Unavailable",
            "text/plain; charset=utf-8",
            &[],
            b"unavailable\n",
        ),
        RemoteRouteError::Overloaded => local_error_response(
            503,
            "Service Unavailable",
            "text/plain; charset=utf-8",
            &[],
            b"overloaded\n",
        ),
        RemoteRouteError::UpstreamFailure | RemoteRouteError::ProtocolError => {
            local_error_response(
                502,
                "Bad Gateway",
                "text/plain; charset=utf-8",
                &[],
                b"bad gateway\n",
            )
        }
        RemoteRouteError::Deadline => local_error_response(
            504,
            "Gateway Timeout",
            "text/plain; charset=utf-8",
            &[],
            b"gateway timeout\n",
        ),
        RemoteRouteError::NotImplemented => local_error_response(
            501,
            "Not Implemented",
            "text/plain; charset=utf-8",
            &[],
            b"websocket is not available for this service\n",
        ),
    }
}

fn node_not_found_response() -> Response<BoxBody> {
    local_error_response(
        404,
        "Not Found",
        "text/plain; charset=utf-8",
        &[],
        b"node not found\n",
    )
}

fn ambiguous_node_response() -> Response<BoxBody> {
    local_error_response(
        409,
        "Conflict",
        "text/plain; charset=utf-8",
        &[],
        b"ambiguous node reference\n",
    )
}

async fn proxy_service_hyper(
    request: Request<Incoming>,
    route: ServiceRoute,
    _limits: GatewayLimits,
    trust: &TrustLoader,
) -> Response<BoxBody> {
    proxy_service_with_timeouts(request, route, UPSTREAM_CONNECT_TIMEOUT, false, None, trust).await
}

/// Proxies one already-routed owner request to its local upstream with the
/// cross-node connect deadline and no-progress timeout.
pub async fn proxy_service_direct_with_timeouts(
    request: Request<Incoming>,
    route: ServiceRoute,
    connect_timeout: Duration,
    no_progress_timeout: Duration,
    trust: &TrustLoader,
) -> Response<BoxBody> {
    proxy_service_with_timeouts(
        request,
        route,
        connect_timeout,
        true,
        Some(no_progress_timeout),
        trust,
    )
    .await
}

async fn proxy_service_with_timeouts(
    request: Request<Incoming>,
    route: ServiceRoute,
    connect_timeout: Duration,
    timeout_as_504: bool,
    idle_timeout: Option<Duration>,
    trust: &TrustLoader,
) -> Response<BoxBody> {
    let raw_trailers = request
        .extensions()
        .get::<http::RequestMeta>()
        .map(|meta| Arc::clone(&meta.raw_trailers));
    let upstream = match connect_upstream_with_timeout(
        &route.host,
        route.port,
        route.tls,
        connect_timeout,
        trust,
    )
    .await
    {
        Ok(stream) => stream,
        Err(error) => return connect_failure_response(&error, timeout_as_504),
    };
    match &upstream {
        UpstreamStream::Plain(stream) => {
            let _ = stream.set_nodelay(true);
        }
        UpstreamStream::Tls(stream) => {
            let _ = stream.get_ref().0.set_nodelay(true);
        }
    }
    let client = match http::http_client_validated(upstream, raw_trailers).await {
        Ok(client) => client,
        Err(_) => {
            return local_error_response(
                502,
                "Bad Gateway",
                "text/plain; charset=utf-8",
                &[],
                b"bad upstream response\n",
            );
        }
    };
    forward_with_client(
        request,
        client,
        &route.target,
        Some(&route.authority),
        idle_timeout,
    )
    .await
}

/// Proxies one already-routed request to its local upstream using the shared
/// gateway forwarding pipeline with default local gateway limits.
pub async fn proxy_service_direct(
    request: Request<Incoming>,
    route: ServiceRoute,
    trust: &TrustLoader,
) -> Response<BoxBody> {
    proxy_service_hyper(request, route, GatewayLimits::default(), trust).await
}

async fn proxy_remote_hyper(
    request: Request<Incoming>,
    stream: Box<dyn RemoteStream>,
    target: String,
    idle_timeout: Option<Duration>,
) -> Response<BoxBody> {
    let raw_trailers = request
        .extensions()
        .get::<http::RequestMeta>()
        .map(|meta| Arc::clone(&meta.raw_trailers));
    let client = match http::http_client_validated(stream, raw_trailers).await {
        Ok(client) => client,
        Err(_) => {
            return local_error_response(
                502,
                "Bad Gateway",
                "text/plain; charset=utf-8",
                &[],
                b"bad upstream response\n",
            );
        }
    };
    forward_with_client(request, client, &target, None, idle_timeout).await
}

async fn forward_with_client(
    request: Request<Incoming>,
    client: http::ValidatedHttpClient,
    target: &str,
    authority: Option<&str>,
    idle_timeout: Option<Duration>,
) -> Response<BoxBody> {
    let http::ValidatedHttpClient {
        mut sender,
        task,
        response_trailers,
    } = client;
    let guard = UpstreamTaskGuard(Some(task));

    let method = match request.extensions().get::<http::RequestMeta>() {
        Some(meta) => {
            Method::from_bytes(meta.method.as_bytes()).unwrap_or_else(|_| request.method().clone())
        }
        None => request.method().clone(),
    };
    let keep_alive = request_keep_alive(&request);
    let is_head = method == Method::HEAD;
    let request_tokens = connection_tokens_hyper(request.headers());
    let has_body = request
        .headers()
        .contains_key(hyper::header::CONTENT_LENGTH)
        || request
            .headers()
            .contains_key(hyper::header::TRANSFER_ENCODING);
    let body_state = Arc::new(TrackedRequestState {
        finished: AtomicBool::new(!has_body),
        read_error: AtomicBool::new(false),
    });
    let upstream_uri = match target.parse::<Uri>() {
        Ok(uri) => uri,
        Err(_) => {
            return local_error_response(
                502,
                "Bad Gateway",
                "text/plain; charset=utf-8",
                &[],
                b"bad gateway\n",
            );
        }
    };
    let mut upstream_headers = HeaderMap::new();
    for (name, value) in request.headers() {
        let lower = name.as_str();
        if lower == "host"
            || lower == "content-length"
            || lower == "expect"
            || lower == "trailer"
            || is_hop_by_hop_lower(lower, &request_tokens)
        {
            continue;
        }
        upstream_headers.append(name.clone(), value.clone());
    }
    if let Some(authority) = authority {
        if let Ok(value) = HeaderValue::from_str(authority) {
            upstream_headers.insert(hyper::header::HOST, value);
        }
    } else if let Some(value) = request.headers().get(hyper::header::HOST) {
        upstream_headers.insert(hyper::header::HOST, value.clone());
    }
    if let Some(value) = request.headers().get(hyper::header::CONTENT_LENGTH) {
        upstream_headers.insert(hyper::header::CONTENT_LENGTH, value.clone());
    }
    upstream_headers.insert(hyper::header::CONNECTION, HeaderValue::from_static("close"));
    let progress = idle_timeout.map(|_| Arc::new(ProgressState::new()));
    let upstream_body = TrackedBody {
        inner: http::incoming_body(request.into_body()),
        state: Arc::clone(&body_state),
        progress: progress.clone(),
    }
    .boxed_unsync();
    let mut upstream_request = Request::builder()
        .method(method.clone())
        .uri(upstream_uri)
        .body(upstream_body)
        .expect("valid upstream request");
    *upstream_request.headers_mut() = upstream_headers;

    let response_result = match (&progress, idle_timeout) {
        (Some(progress), Some(timeout)) => {
            let response_future = sender.send_request(upstream_request);
            let idle_future = wait_for_idle(Arc::clone(progress), timeout);
            tokio::pin!(response_future);
            tokio::pin!(idle_future);
            tokio::select! {
                result = &mut response_future => Some(result),
                _ = &mut idle_future => None,
            }
        }
        _ => Some(sender.send_request(upstream_request).await),
    };
    let Some(upstream_response) = (match response_result {
        Some(Ok(response)) => Some(response),
        None => {
            return local_error_response(
                504,
                "Gateway Timeout",
                "text/plain; charset=utf-8",
                &[],
                b"gateway timeout\n",
            );
        }
        Some(Err(_)) => {
            if body_state.read_error.load(Ordering::SeqCst) {
                return local_error_response(
                    400,
                    "Bad Request",
                    "text/plain; charset=utf-8",
                    &[],
                    b"invalid request body\n",
                );
            }
            return local_error_response(
                502,
                "Bad Gateway",
                "text/plain; charset=utf-8",
                &[],
                b"bad upstream response\n",
            );
        }
    }) else {
        unreachable!("response result always maps to a value or early return");
    };

    let status = upstream_response.status();
    let frame = upstream_response_frame(&upstream_response);
    let upstream_tokens = connection_tokens_hyper(upstream_response.headers());
    let raw_response_trailers = response_trailers
        .lock()
        .expect("response trailer slot lock")
        .clone()
        .unwrap_or_else(|| Arc::new(Mutex::new(Vec::new())));
    let status_code = status.as_u16();
    let bodyless =
        is_head || status_code == 204 || status_code == 304 || (100..200).contains(&status_code);
    let header_frame = if status_code == 204 {
        None
    } else if bodyless {
        match frame {
            UpstreamFrame::ContentLength(length) => Some(UpstreamFrame::ContentLength(length)),
            _ => None,
        }
    } else {
        Some(frame)
    };
    let response_keep_alive = keep_alive && !matches!(header_frame, Some(UpstreamFrame::UntilEof));
    let until_eof_response = !bodyless && matches!(frame, UpstreamFrame::UntilEof);
    let mut builder = Response::builder().status(status);
    if until_eof_response {
        // Hyper's HTTP/1.1 server encoder only emits close-delimited bodies
        // for HTTP/1.0 responses. An upstream without length markers must
        // stay close-delimited on the client wire rather than gaining a
        // synthesized chunked encoding.
        builder = builder.version(hyper::Version::HTTP_10);
    }
    for (name, value) in upstream_response.headers() {
        let lower = name.as_str();
        if lower == "content-length"
            || lower == "transfer-encoding"
            || lower == "connection"
            || is_hop_by_hop_lower(lower, &upstream_tokens)
        {
            continue;
        }
        builder = builder.header(name, value);
    }
    if let Some(headers) = builder.headers_mut() {
        headers
            .entry(hyper::header::SERVER)
            .or_insert(HeaderValue::from_static("nexcab-gateway"));
    }
    match header_frame {
        Some(UpstreamFrame::ContentLength(length)) => {
            builder = builder.header("content-length", length.to_string());
        }
        Some(UpstreamFrame::Chunked) => {
            builder = builder.header("transfer-encoding", "chunked");
        }
        Some(UpstreamFrame::UntilEof) | None => {}
    }
    builder = builder.header(
        "connection",
        if response_keep_alive {
            "keep-alive"
        } else {
            "close"
        },
    );
    let response_body = if bodyless {
        drop(upstream_response);
        http::empty_body()
    } else {
        GuardedBody {
            inner: http::incoming_body(upstream_response.into_body()),
            _guard: guard,
            delayed_error: None,
            delayed: false,
            progress: progress.clone(),
            idle_timeout,
            idle_timer: None,
        }
        .boxed_unsync()
    };
    let mut response = builder.body(response_body).unwrap_or_else(|_| {
        local_error_response(
            502,
            "Bad Gateway",
            "text/plain; charset=utf-8",
            &[],
            b"bad upstream response\n",
        )
    });
    response
        .extensions_mut()
        .insert(http::ResponseTrailerCapture(raw_response_trailers));
    response
}

#[derive(Clone, Copy)]
enum UpstreamFrame {
    ContentLength(u64),
    Chunked,
    UntilEof,
}

fn upstream_response_frame(response: &Response<Incoming>) -> UpstreamFrame {
    if let Some(value) = response.headers().get(hyper::header::TRANSFER_ENCODING)
        && let Ok(text) = value.to_str()
        && text
            .split(',')
            .any(|token| token.trim().eq_ignore_ascii_case("chunked"))
    {
        return UpstreamFrame::Chunked;
    }
    if let Some(value) = response.headers().get(hyper::header::CONTENT_LENGTH)
        && let Ok(text) = value.to_str()
        && let Ok(length) = text.trim().parse::<u64>()
    {
        return UpstreamFrame::ContentLength(length);
    }
    UpstreamFrame::UntilEof
}

async fn wait_for_idle(progress: Arc<ProgressState>, timeout: Duration) {
    loop {
        let remaining = timeout.saturating_sub(progress.idle_for());
        if remaining.is_zero() {
            return;
        }
        tokio::time::sleep(remaining).await;
    }
}

fn connect_failure_response(error: &io::Error, timeout_as_504: bool) -> Response<BoxBody> {
    if timeout_as_504 && error.kind() == io::ErrorKind::TimedOut {
        local_error_response(
            504,
            "Gateway Timeout",
            "text/plain; charset=utf-8",
            &[],
            b"gateway timeout\n",
        )
    } else {
        local_error_response(
            502,
            "Bad Gateway",
            "text/plain; charset=utf-8",
            &[],
            b"bad gateway\n",
        )
    }
}

#[cfg(test)]
async fn connect_with_deadline<T, F>(connect: F, connect_timeout: Duration) -> io::Result<T>
where
    F: std::future::Future<Output = io::Result<T>>,
{
    match tokio::time::timeout(connect_timeout, connect).await {
        Ok(result) => result,
        Err(_) => Err(io::Error::new(
            io::ErrorKind::TimedOut,
            "upstream connection timed out",
        )),
    }
}

/// Connects one upstream within one shared absolute connect deadline.
///
/// The deadline is created once here and covers queue waiting, trust-root
/// loading, DNS resolution, TCP connect and (for `https://` routes) the TLS
/// handshake; it is never reset. The local gateway path keeps the 10 s
/// default and the cross-node owner path the 5 s default. A TLS handshake,
/// certificate, ALPN or trust failure surfaces as a non-timeout connect
/// error and is never retried as plaintext. Plain paths never enter the
/// trust loader.
async fn connect_upstream_with_timeout(
    host: &str,
    port: u16,
    tls: bool,
    connect_timeout: Duration,
    trust: &TrustLoader,
) -> io::Result<UpstreamStream> {
    let deadline = Instant::now() + connect_timeout;
    if tls {
        connect_https_upstream(host, port, trust, deadline)
            .await
            .map(UpstreamStream::Tls)
    } else {
        match timeout_at(
            tokio::time::Instant::from_std(deadline),
            connect_plain_upstream(host, port),
        )
        .await
        {
            Ok(Ok(stream)) => Ok(stream),
            Ok(Err(error)) => Err(error),
            Err(_) => Err(deadline_exceeded_error("upstream connection timed out")),
        }
    }
}

#[cfg(test)]
mod lifecycle_tests {
    use super::*;
    use crate::lifecycle::{
        FAILURE_DRAIN_TIMEOUT, FAILURE_LISTENER, FAILURE_PANIC, FAILURE_TASK_COLLECT_TIMEOUT,
        FAILURE_TASK_PANIC, FAILURE_TASK_UNEXPECTED_CANCEL, FAILURE_TASKS_ABORTED,
    };

    struct EmptySource;

    impl SnapshotProvider for EmptySource {
        fn snapshot(&self) -> Arc<RouteSnapshot> {
            Arc::new(RouteSnapshot::build(1, Vec::new()).expect("empty snapshot"))
        }
    }

    #[tokio::test]
    async fn listener_error_path_closes_listener_and_reaps_tasks() {
        let server = Arc::new(GatewayServer::new(Arc::new(EmptySource)));
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("addr");
        let coordinator = Arc::new(StopCoordinator::new());
        let mut supervised =
            GatewayListener::new(Arc::clone(&server), listener, Arc::clone(&coordinator));
        let task_guard = CoordinatorTaskGuard::new(Arc::clone(&coordinator));
        supervised.tasks.spawn(async move {
            let _task_guard = task_guard;
            tokio::time::sleep(Duration::from_secs(5)).await;
        });
        assert_eq!(coordinator.active_tasks(), 1);
        supervised.record_listener_error(io::Error::other("injected accept error"));
        assert_eq!(
            coordinator.first_cause(),
            Some(StopCause::GatewayListenerError)
        );
        let outcome = supervised.finish(false).await;
        assert!(
            outcome
                .listener_error
                .as_ref()
                .is_some_and(|error| error.to_string().contains("injected accept error"))
        );
        assert!(outcome.drain_timed_out);
        assert_eq!(outcome.aborted_connections, 1);
        assert_eq!(outcome.active_tasks_after, 0);
        assert_eq!(coordinator.active_tasks(), 0);
        assert!(outcome.listener_closed_at.is_some());
        assert!(coordinator.failures() & FAILURE_LISTENER != 0);
        assert!(coordinator.failures() & FAILURE_DRAIN_TIMEOUT != 0);
        assert!(coordinator.failures() & FAILURE_TASKS_ABORTED != 0);
        // The old listener address is immediately bindable again.
        let rebound = TcpListener::bind(addr)
            .await
            .expect("rebind old gateway port");
        drop(rebound);
    }

    #[tokio::test]
    async fn panic_finish_skips_drain_and_collects_tasks() {
        let server = Arc::new(GatewayServer::new(Arc::new(EmptySource)));
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let coordinator = Arc::new(StopCoordinator::new());
        let mut supervised =
            GatewayListener::new(Arc::clone(&server), listener, Arc::clone(&coordinator));
        let task_guard = CoordinatorTaskGuard::new(Arc::clone(&coordinator));
        supervised.tasks.spawn(async move {
            let _task_guard = task_guard;
            tokio::time::sleep(Duration::from_secs(5)).await;
        });
        coordinator.request_stop(StopCause::GatewayPanic);
        let outcome = supervised.finish(true).await;
        assert!(outcome.panicked);
        assert!(!outcome.drain_timed_out);
        assert_eq!(outcome.aborted_connections, 1);
        assert_eq!(outcome.active_tasks_after, 0);
        assert!(coordinator.failures() & FAILURE_PANIC != 0);
        assert!(coordinator.failures() & FAILURE_TASKS_ABORTED != 0);
        assert_eq!(coordinator.failures() & FAILURE_TASK_UNEXPECTED_CANCEL, 0);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn async_join_panic_is_classified_and_marks_task_panic() {
        let server = Arc::new(GatewayServer::new(Arc::new(EmptySource)));
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let coordinator = Arc::new(StopCoordinator::new());
        let mut supervised =
            GatewayListener::new(Arc::clone(&server), listener, Arc::clone(&coordinator));
        let task_guard = CoordinatorTaskGuard::new(Arc::clone(&coordinator));
        supervised.tasks.spawn(async move {
            let _task_guard = task_guard;
            tokio::time::sleep(Duration::from_millis(10)).await;
            panic!("injected connection task panic");
        });
        coordinator.request_stop(StopCause::Signal);
        let outcome = supervised.finish(false).await;
        assert_eq!(outcome.active_tasks_after, 0);
        assert!(coordinator.failures() & FAILURE_TASK_PANIC != 0);
        assert_eq!(coordinator.failures() & FAILURE_TASK_UNEXPECTED_CANCEL, 0);
        assert!(!outcome.panicked);
    }

    #[tokio::test]
    async fn unexpected_cancelled_task_is_classified_separately_from_expected_abort() {
        let server = Arc::new(GatewayServer::new(Arc::new(EmptySource)));
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let coordinator = Arc::new(StopCoordinator::new());
        let mut supervised =
            GatewayListener::new(Arc::clone(&server), listener, Arc::clone(&coordinator));
        let task_guard = CoordinatorTaskGuard::new(Arc::clone(&coordinator));
        let abort_handle = supervised.tasks.spawn(async move {
            let _task_guard = task_guard;
            tokio::time::sleep(Duration::from_secs(5)).await;
        });
        abort_handle.abort();
        coordinator.request_stop(StopCause::Signal);
        let _ = supervised.finish(false).await;
        assert!(coordinator.failures() & FAILURE_TASK_UNEXPECTED_CANCEL != 0);
        assert_eq!(coordinator.failures() & FAILURE_TASK_PANIC, 0);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn final_collection_after_deadline_is_diagnosed_even_when_set_is_empty() {
        let server = Arc::new(GatewayServer::new(Arc::new(EmptySource)));
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let coordinator = Arc::new(StopCoordinator::new());
        let mut supervised =
            GatewayListener::new(Arc::clone(&server), listener, Arc::clone(&coordinator));
        let task_guard = CoordinatorTaskGuard::new(Arc::clone(&coordinator));
        supervised.tasks.spawn(async move {
            let _task_guard = task_guard;
            tokio::time::sleep(Duration::from_millis(125)).await;
        });
        let t0 = coordinator.request_stop(StopCause::Signal);
        // Wait explicitly for the task to complete naturally and leave the
        // set; do not infer completion from a fixed wall-clock sleep.
        let joined = supervised
            .tasks
            .join_next()
            .await
            .expect("spawned task remains in the set");
        joined.expect("task completes naturally without panic");
        assert_eq!(coordinator.active_tasks(), 0);
        assert!(
            t0.elapsed() > Duration::from_millis(120),
            "natural completion must happen after the original collection deadline"
        );
        let outcome = supervised.finish(false).await;
        assert_eq!(outcome.active_tasks_after, 0);
        assert_eq!(outcome.aborted_connections, 0);
        assert!(!outcome.drain_timed_out);
        assert!(outcome.join_timed_out);
        assert!(coordinator.failures() & FAILURE_TASK_COLLECT_TIMEOUT != 0);
        assert!(outcome.tasks_collected_at.expect("collected time") > Duration::from_millis(120));
    }

    #[tokio::test]
    async fn controllable_connect_deadline_times_out_pending_connect() {
        let started = std::time::Instant::now();
        let error = connect_with_deadline(
            std::future::pending::<io::Result<TcpStream>>(),
            Duration::from_millis(60),
        )
        .await
        .expect_err("pending connect must time out");
        assert_eq!(error.kind(), io::ErrorKind::TimedOut);
        assert!(started.elapsed() >= Duration::from_millis(50));
        assert!(started.elapsed() < Duration::from_secs(1));

        // A connection error that is not a timeout still surfaces unchanged.
        let refused = connect_with_deadline(
            async {
                Err::<TcpStream, io::Error>(io::Error::from(io::ErrorKind::ConnectionRefused))
            },
            Duration::from_millis(60),
        )
        .await
        .expect_err("refused connect surfaces error");
        assert_eq!(refused.kind(), io::ErrorKind::ConnectionRefused);
    }

    #[test]
    fn connect_failure_maps_timeout_to_504_only_on_owner_path() {
        let timed_out = io::Error::new(io::ErrorKind::TimedOut, "upstream connection timed out");
        let refused = io::Error::from(io::ErrorKind::ConnectionRefused);
        assert_eq!(
            connect_failure_response(&timed_out, true).status().as_u16(),
            504
        );
        assert_eq!(
            connect_failure_response(&refused, true).status().as_u16(),
            502
        );
        // Local CAB-008 path keeps mapping every connect failure to 502.
        assert_eq!(
            connect_failure_response(&timed_out, false)
                .status()
                .as_u16(),
            502
        );
    }
}

#[cfg(test)]
mod https_connect_tests {
    use super::*;

    /// A stalled TLS upstream must be bounded by the shared connect
    /// deadline: the TCP connect succeeds, the handshake never completes,
    /// and the deadline is not reset by the successful connect.
    #[tokio::test]
    async fn https_handshake_stall_is_bounded_by_shared_deadline() {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind stall listener");
        let addr = listener.local_addr().expect("stall addr");
        let held = Arc::new(Mutex::new(Vec::<TcpStream>::new()));
        let held_slot = Arc::clone(&held);
        let acceptor = tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = listener.accept().await else {
                    return;
                };
                // Hold the connection open without sending any TLS byte.
                held_slot.lock().expect("held streams").push(stream);
            }
        });
        let trust = TrustLoader::new();
        let started = Instant::now();
        let error = connect_upstream_with_timeout(
            "127.0.0.1",
            addr.port(),
            true,
            Duration::from_millis(300),
            &trust,
        )
        .await
        .expect_err("stalled TLS handshake must time out");
        assert_eq!(error.kind(), io::ErrorKind::TimedOut);
        assert!(
            started.elapsed() >= Duration::from_millis(250),
            "deadline must be honoured, elapsed {:?}",
            started.elapsed()
        );
        assert!(
            started.elapsed() < Duration::from_secs(2),
            "deadline must not extend, elapsed {:?}",
            started.elapsed()
        );
        acceptor.abort();
    }

    /// TLS handshake deadline and certificate failures map per path: the
    /// owner path keeps 504 for connect deadlines and 502 for certificate
    /// or handshake failures; the local path keeps 502 for both.
    #[test]
    fn tls_handshake_failures_map_per_path() {
        let timed_out = io::Error::new(io::ErrorKind::TimedOut, "upstream connection timed out");
        let cert_failure = io::Error::new(io::ErrorKind::InvalidData, "certificate rejected");
        assert_eq!(
            connect_failure_response(&timed_out, true).status().as_u16(),
            504
        );
        assert_eq!(
            connect_failure_response(&cert_failure, true)
                .status()
                .as_u16(),
            502
        );
        assert_eq!(
            connect_failure_response(&timed_out, false)
                .status()
                .as_u16(),
            502
        );
        assert_eq!(
            connect_failure_response(&cert_failure, false)
                .status()
                .as_u16(),
            502
        );
    }
}
