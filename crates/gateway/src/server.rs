//! Streaming HTTP/1.1 gateway server.
//!
//! The server reads immutable snapshots through [`SnapshotProvider`], forwards
//! matched requests to plain-HTTP upstreams without buffering complete
//! bodies, streams responses back, and closes upstream connections on client
//! cancellation or framing errors.

use std::collections::BTreeSet;
use std::convert::Infallible;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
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
use tokio::time::timeout;

use crate::lifecycle::{
    FAILURE_DRAIN_TIMEOUT, FAILURE_TASK_COLLECT_TIMEOUT, FAILURE_TASK_PANIC,
    FAILURE_TASK_UNEXPECTED_CANCEL, FAILURE_TASKS_ABORTED, FAILURE_TASKS_REMAIN, StopCause,
    StopCoordinator, deadline_exceeded, drain_deadline_for, task_collection_deadline_for,
};
use crate::mapping::{GatewayResolution, ServiceRoute, route_request};
use crate::protocol::{self, BoxBody, PreflightOptions};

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
        }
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
        let source = Arc::clone(&self.source);
        let limits = self.limits;
        let options = preflight_options(limits);
        let _ = protocol::serve_connection(
            stream,
            move |request| {
                let source = Arc::clone(&source);
                async move { handle_hyper_request(source, limits, request).await }
            },
            options,
            stop,
        )
        .await;
    }
}

fn preflight_options(limits: GatewayLimits) -> PreflightOptions {
    PreflightOptions {
        http10_chunked: protocol::Http10ChunkedPolicy::NormalizeToHttp11,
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

async fn handle_hyper_request(
    source: Arc<dyn SnapshotProvider>,
    limits: GatewayLimits,
    request: Request<Incoming>,
) -> Result<Response<BoxBody>, Infallible> {
    let (method, target) = match request.extensions().get::<protocol::RequestMeta>() {
        Some(meta) => (meta.method.clone(), meta.target.clone()),
        None => (
            request.method().as_str().to_owned(),
            request.uri().to_string(),
        ),
    };
    let keep_alive = request_keep_alive(&request);
    let snapshot = source.snapshot();
    match route_request(&snapshot, &method, &target) {
        GatewayResolution::BadRequest(_) => Ok(local_error_response(
            400,
            "Bad Request",
            "text/plain; charset=utf-8",
            &[],
            b"invalid request target\n",
        )),
        GatewayResolution::NotFound => Ok(local_error_response(
            404,
            "Not Found",
            "text/plain; charset=utf-8",
            &[],
            b"not found\n",
        )),
        GatewayResolution::NodeReserved => Ok(local_error_response(
            501,
            "Not Implemented",
            "text/plain; charset=utf-8",
            &[],
            b"cross-node routing is not implemented\n",
        )),
        GatewayResolution::DirectoryNotFound => Ok(local_error_response(
            404,
            "Not Found",
            "application/json",
            &[],
            b"{\"error\":\"not_found\"}\n",
        )),
        GatewayResolution::MethodNotAllowed => Ok(local_error_response(
            405,
            "Method Not Allowed",
            "application/json",
            &[("allow", "GET")],
            b"{\"error\":\"method_not_allowed\"}\n",
        )),
        GatewayResolution::LocalDirectory { json } => Ok(directory_response(&json, keep_alive)),
        GatewayResolution::Service(route) => Ok(proxy_service_hyper(request, route, limits).await),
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
    let mut response = Response::new(protocol::full_body(body));
    *response.status_mut() = StatusCode::from_u16(status).expect("valid status");
    response.headers_mut().insert(
        hyper::header::CONTENT_TYPE,
        HeaderValue::from_static(content_type),
    );
    response
        .headers_mut()
        .insert(hyper::header::CONNECTION, HeaderValue::from_static("close"));
    for (name, value) in extra_headers {
        if let Ok(name) = HeaderName::from_bytes(name.as_bytes()) {
            if let Ok(value) = HeaderValue::from_str(value) {
                response.headers_mut().append(name, value);
            }
        }
    }
    let _ = reason;
    response
}

fn directory_response(json: &str, keep_alive: bool) -> Response<BoxBody> {
    let mut response = Response::new(protocol::full_body(json.as_bytes().to_vec()));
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

fn connection_tokens_hyper(headers: &HeaderMap) -> BTreeSet<String> {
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

fn is_hop_by_hop_lower(name_lower: &str, connection_tokens: &BTreeSet<String>) -> bool {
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

struct BufferedTrailerBody {
    data: Option<Bytes>,
    trailers: Option<HeaderMap>,
}

impl Body for BufferedTrailerBody {
    type Data = Bytes;
    type Error = io::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        if let Some(data) = self.data.take() {
            return Poll::Ready(Some(Ok(Frame::data(data))));
        }
        if let Some(trailers) = self.trailers.take() {
            return Poll::Ready(Some(Ok(Frame::trailers(trailers))));
        }
        Poll::Ready(None)
    }
}

async fn collect_request_trailers(mut body: TrackedBody) -> Result<(Bytes, Option<HeaderMap>), ()> {
    let mut data = Vec::new();
    let mut trailers = None;
    loop {
        let frame = std::future::poll_fn(|cx| Pin::new(&mut body).poll_frame(cx)).await;
        match frame {
            None => break,
            Some(Ok(frame)) => match frame.into_data() {
                Ok(chunk) => data.extend_from_slice(&chunk),
                Err(frame) => {
                    if let Ok(trailer_map) = frame.into_trailers() {
                        trailers = Some(trailer_map);
                    }
                }
            },
            Some(Err(_)) => return Err(()),
        }
    }
    Ok((Bytes::from(data), trailers))
}

struct TrackedBody {
    inner: BoxBody,
    state: Arc<TrackedRequestState>,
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
        match Pin::new(&mut this.inner).poll_frame(cx) {
            Poll::Ready(Some(Err(error))) if !this.delayed => {
                // Give Hyper's server dispatcher one turn to flush the
                // response head before surfacing a mid-body framing failure.
                this.delayed = true;
                this.delayed_error = Some(error);
                cx.waker().wake_by_ref();
                Poll::Pending
            }
            other => other,
        }
    }

    fn is_end_stream(&self) -> bool {
        self.inner.is_end_stream()
    }

    fn size_hint(&self) -> hyper::body::SizeHint {
        self.inner.size_hint()
    }
}

async fn proxy_service_hyper(
    request: Request<Incoming>,
    route: ServiceRoute,
    _limits: GatewayLimits,
) -> Response<BoxBody> {
    let upstream = match connect_upstream(&route.host, route.port).await {
        Ok(stream) => stream,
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
    let _ = upstream.set_nodelay(true);
    let client = match protocol::http_client_validated(upstream).await {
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
    let protocol::ValidatedHttpClient { mut sender, task } = client;
    let guard = UpstreamTaskGuard(Some(task));

    let method = match request.extensions().get::<protocol::RequestMeta>() {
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
    let upstream_uri = match route.target.parse::<Uri>() {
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
            || is_hop_by_hop_lower(lower, &request_tokens)
        {
            continue;
        }
        upstream_headers.append(name.clone(), value.clone());
    }
    if let Ok(value) = HeaderValue::from_str(&route.authority) {
        upstream_headers.insert(hyper::header::HOST, value);
    }
    if let Some(value) = request.headers().get(hyper::header::CONTENT_LENGTH) {
        upstream_headers.insert(hyper::header::CONTENT_LENGTH, value.clone());
    }
    let mut request_trailer_names = Vec::new();
    for value in request.headers().get_all(hyper::header::TRAILER) {
        if let Ok(text) = value.to_str() {
            for name in text.split(',') {
                let name = name.trim();
                if !name.is_empty() {
                    request_trailer_names.push(name.to_ascii_lowercase());
                }
            }
        }
    }
    let has_request_trailer = request.headers().contains_key(hyper::header::TRAILER);
    upstream_headers.insert(hyper::header::CONNECTION, HeaderValue::from_static("close"));
    let tracked = TrackedBody {
        inner: protocol::incoming_body(request.into_body()),
        state: Arc::clone(&body_state),
    };
    let upstream_body = if has_request_trailer {
        // Hyper's client encoder only emits trailer fields listed in the
        // request's `Trailer` header. Buffer a trailer-bearing request so
        // undeclared trailer names observed on the body can be declared to the
        // encoder; ordinary streaming requests remain untouched.
        let (data, trailers) = match collect_request_trailers(tracked).await {
            Ok(collected) => collected,
            Err(()) => {
                return local_error_response(
                    400,
                    "Bad Request",
                    "text/plain; charset=utf-8",
                    &[],
                    b"invalid request body\n",
                );
            }
        };
        if let Some(ref trailers) = trailers {
            for name in trailers.keys() {
                let name = name.as_str().to_ascii_lowercase();
                if !request_trailer_names.contains(&name) {
                    request_trailer_names.push(name);
                }
            }
        }
        BufferedTrailerBody {
            data: Some(data),
            trailers,
        }
        .boxed_unsync()
    } else {
        tracked.boxed_unsync()
    };
    if !request_trailer_names.is_empty() {
        if let Ok(value) = HeaderValue::from_str(&request_trailer_names.join(", ")) {
            upstream_headers.insert(hyper::header::TRAILER, value);
        }
    }
    let mut upstream_request = Request::builder()
        .method(method.clone())
        .uri(upstream_uri)
        .body(upstream_body)
        .expect("valid upstream request");
    *upstream_request.headers_mut() = upstream_headers;

    let upstream_response = match sender.send_request(upstream_request).await {
        Ok(response) => response,
        Err(_) => {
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
    };

    let status = upstream_response.status();
    let frame = upstream_response_frame(&upstream_response);
    let upstream_tokens = connection_tokens_hyper(upstream_response.headers());
    let mut trailer_names: Vec<String> = Vec::new();
    for value in upstream_response.headers().get_all(hyper::header::TRAILER) {
        if let Ok(text) = value.to_str() {
            for name in text.split(',') {
                let name = name.trim();
                if HeaderName::from_bytes(name.as_bytes()).is_ok() {
                    trailer_names.push(name.to_ascii_lowercase());
                }
            }
        }
    }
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
    builder = builder.header("server", "nexcab-gateway");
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
    match header_frame {
        Some(UpstreamFrame::ContentLength(length)) => {
            builder = builder.header("content-length", length.to_string());
        }
        Some(UpstreamFrame::Chunked) => {
            builder = builder.header("transfer-encoding", "chunked");
            if !trailer_names.is_empty() {
                builder = builder.header("trailer", trailer_names.join(", "));
            }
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
        protocol::empty_body()
    } else {
        GuardedBody {
            inner: protocol::incoming_body(upstream_response.into_body()),
            _guard: guard,
            delayed_error: None,
            delayed: false,
        }
        .boxed_unsync()
    };
    builder.body(response_body).unwrap_or_else(|_| {
        local_error_response(
            502,
            "Bad Gateway",
            "text/plain; charset=utf-8",
            &[],
            b"bad upstream response\n",
        )
    })
}

#[derive(Clone, Copy)]
enum UpstreamFrame {
    ContentLength(u64),
    Chunked,
    UntilEof,
}

fn upstream_response_frame(response: &Response<Incoming>) -> UpstreamFrame {
    if let Some(value) = response.headers().get(hyper::header::TRANSFER_ENCODING) {
        if let Ok(text) = value.to_str() {
            if text
                .split(',')
                .any(|token| token.trim().eq_ignore_ascii_case("chunked"))
            {
                return UpstreamFrame::Chunked;
            }
        }
    }
    if let Some(value) = response.headers().get(hyper::header::CONTENT_LENGTH) {
        if let Ok(text) = value.to_str() {
            if let Ok(length) = text.trim().parse::<u64>() {
                return UpstreamFrame::ContentLength(length);
            }
        }
    }
    UpstreamFrame::UntilEof
}

async fn connect_upstream(host: &str, port: u16) -> io::Result<TcpStream> {
    let connect = async {
        if let Ok(address) = host.parse::<IpAddr>() {
            return TcpStream::connect(SocketAddr::new(address, port)).await;
        }
        let mut addresses = tokio::net::lookup_host((host, port)).await?;
        let mut last_error = None;
        let mut attempted = false;
        for address in addresses.by_ref() {
            attempted = true;
            match TcpStream::connect(address).await {
                Ok(stream) => return Ok(stream),
                Err(error) => last_error = Some(error),
            }
        }
        if !attempted {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                "upstream host resolved to no addresses",
            ));
        }
        Err(last_error.unwrap_or_else(|| io::Error::other("upstream connection failed")))
    };
    match timeout(UPSTREAM_CONNECT_TIMEOUT, connect).await {
        Ok(result) => result,
        Err(_) => Err(io::Error::new(
            io::ErrorKind::TimedOut,
            "upstream connection timed out",
        )),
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
}
