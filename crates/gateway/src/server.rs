//! Streaming HTTP/1.1 gateway server.
//!
//! The server reads immutable snapshots through [`SnapshotProvider`], forwards
//! matched requests to plain-HTTP upstreams without buffering complete
//! bodies, streams responses back, and closes upstream connections on client
//! cancellation or framing errors.

use std::collections::BTreeSet;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use nexcab_core::RouteSnapshot;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::tcp::{OwnedReadHalf, OwnedWriteHalf};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{OwnedSemaphorePermit, Semaphore, watch};
use tokio::task::JoinSet;
use tokio::time::timeout;

use crate::lifecycle::{
    FAILURE_DRAIN_TIMEOUT, FAILURE_TASK_COLLECT_TIMEOUT, FAILURE_TASK_PANIC,
    FAILURE_TASK_UNEXPECTED_CANCEL, FAILURE_TASKS_ABORTED, FAILURE_TASKS_REMAIN, StopCause,
    StopCoordinator, deadline_exceeded, drain_deadline_for, task_collection_deadline_for,
};
use crate::mapping::{GatewayResolution, ServiceRoute, route_request};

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
        mut stop: watch::Receiver<bool>,
    ) {
        let _ = stream.set_nodelay(true);
        let (read_half, mut write_half) = stream.into_split();
        let mut reader =
            ConnReader::with_buffer_limit(read_half, self.limits.max_connection_buffer_bytes);
        loop {
            let head = match read_request_head_controlled(&mut reader, &mut stop).await {
                ControlledHead::Head(head) => head,
                ControlledHead::CleanEof | ControlledHead::Stopped => break,
                ControlledHead::Error(error) => {
                    let (status, reason) = match error {
                        HeadError::TooLarge => (431, "Request Header Fields Too Large"),
                        HeadError::UnsupportedVersion => (505, "HTTP Version Not Supported"),
                        HeadError::Invalid => (400, "Bad Request"),
                        HeadError::Io(error) => {
                            let _ = error.kind();
                            break;
                        }
                    };
                    let _ = write_simple_response(
                        &mut write_half,
                        status,
                        reason,
                        "text/plain; charset=utf-8",
                        &[],
                        b"bad request\n",
                    )
                    .await;
                    break;
                }
            };
            let outcome = self
                .handle_request(&mut reader, &mut write_half, head)
                .await;
            match outcome {
                RequestOutcome::KeepAlive if !*stop.borrow() => {}
                _ => break,
            }
        }
        let _ = write_half.shutdown().await;
    }

    async fn handle_request(
        &self,
        reader: &mut ConnReader,
        writer: &mut OwnedWriteHalf,
        head: RequestHead,
    ) -> RequestOutcome {
        let snapshot = self.source.snapshot();
        match route_request(&snapshot, &head.method, &head.target) {
            GatewayResolution::BadRequest(_) => {
                let _ = write_simple_response(
                    writer,
                    400,
                    "Bad Request",
                    "text/plain; charset=utf-8",
                    &[],
                    b"invalid request target\n",
                )
                .await;
                RequestOutcome::Close
            }
            GatewayResolution::NotFound => {
                let _ = write_simple_response(
                    writer,
                    404,
                    "Not Found",
                    "text/plain; charset=utf-8",
                    &[],
                    b"not found\n",
                )
                .await;
                RequestOutcome::Close
            }
            GatewayResolution::NodeReserved => {
                let _ = write_simple_response(
                    writer,
                    501,
                    "Not Implemented",
                    "text/plain; charset=utf-8",
                    &[],
                    b"cross-node routing is not implemented\n",
                )
                .await;
                RequestOutcome::Close
            }
            GatewayResolution::DirectoryNotFound => {
                let _ = write_simple_response(
                    writer,
                    404,
                    "Not Found",
                    "application/json",
                    &[],
                    b"{\"error\":\"not_found\"}\n",
                )
                .await;
                RequestOutcome::Close
            }
            GatewayResolution::MethodNotAllowed => {
                let _ = write_simple_response(
                    writer,
                    405,
                    "Method Not Allowed",
                    "application/json",
                    &[("Allow", "GET")],
                    b"{\"error\":\"method_not_allowed\"}\n",
                )
                .await;
                RequestOutcome::Close
            }
            GatewayResolution::LocalDirectory { json } => {
                match write_json_response(writer, 200, "OK", json.as_bytes(), head.keep_alive, &[])
                    .await
                {
                    Ok(()) if head.keep_alive => RequestOutcome::KeepAlive,
                    _ => RequestOutcome::Close,
                }
            }
            GatewayResolution::Service(route) => {
                self.proxy_service(reader, writer, &head, &route).await
            }
        }
    }

    async fn proxy_service(
        &self,
        client_reader: &mut ConnReader,
        client_writer: &mut OwnedWriteHalf,
        head: &RequestHead,
        route: &ServiceRoute,
    ) -> RequestOutcome {
        let upstream = match connect_upstream(&route.host, route.port).await {
            Ok(stream) => stream,
            Err(_) => {
                let _ = write_simple_response(
                    client_writer,
                    502,
                    "Bad Gateway",
                    "text/plain; charset=utf-8",
                    &[],
                    b"bad gateway\n",
                )
                .await;
                return RequestOutcome::Close;
            }
        };
        let _ = upstream.set_nodelay(true);
        let (upstream_read, mut upstream_write) = upstream.into_split();

        if write_upstream_request(&mut upstream_write, head, route)
            .await
            .is_err()
        {
            let _ = write_simple_response(
                client_writer,
                502,
                "Bad Gateway",
                "text/plain; charset=utf-8",
                &[],
                b"bad gateway\n",
            )
            .await;
            return RequestOutcome::Close;
        }

        if head.expect_continue
            && (client_writer
                .write_all(b"HTTP/1.1 100 Continue\r\n\r\n")
                .await
                .is_err()
                || client_writer.flush().await.is_err())
        {
            return RequestOutcome::Close;
        }

        let mut upstream_reader =
            ConnReader::with_buffer_limit(upstream_read, self.limits.max_connection_buffer_bytes);
        let response_started = AtomicBool::new(false);
        let outcome = run_upload_and_response(
            client_reader,
            client_writer,
            &mut upstream_reader,
            &mut upstream_write,
            head,
            &response_started,
        )
        .await;
        match outcome {
            DuplexOutcome::Response(outcome) => outcome,
            DuplexOutcome::ClientClosed => RequestOutcome::Close,
            DuplexOutcome::UploadFailed(error, started) => {
                if !started && !response_started.swap(true, Ordering::SeqCst) {
                    match error {
                        CopyError::Read => {
                            let _ = write_simple_response(
                                client_writer,
                                400,
                                "Bad Request",
                                "text/plain; charset=utf-8",
                                &[],
                                b"invalid request body\n",
                            )
                            .await;
                        }
                        CopyError::Write => {
                            let _ = write_simple_response(
                                client_writer,
                                502,
                                "Bad Gateway",
                                "text/plain; charset=utf-8",
                                &[],
                                b"bad gateway\n",
                            )
                            .await;
                        }
                    }
                }
                RequestOutcome::Close
            }
        }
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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RequestOutcome {
    KeepAlive,
    Close,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum BodyFraming {
    None,
    ContentLength(u64),
    Chunked,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ResponseFrame {
    None,
    ContentLength(u64),
    Chunked,
    UntilEof,
}

struct RequestHead {
    method: String,
    target: String,
    headers: Vec<(String, String)>,
    framing: BodyFraming,
    keep_alive: bool,
    expect_continue: bool,
}

struct ResponseHead {
    code: u16,
    reason: String,
    headers: Vec<(String, String)>,
    frame: ResponseFrame,
}

enum HeadError {
    Invalid,
    TooLarge,
    UnsupportedVersion,
    Io(io::Error),
}

enum StreamError {
    Io(io::Error),
    Truncated,
    LineTooLong,
    InvalidFormat,
}

impl From<io::Error> for StreamError {
    fn from(error: io::Error) -> Self {
        Self::Io(error)
    }
}

enum CopyError {
    Read,
    Write,
}

impl From<StreamError> for CopyError {
    fn from(_error: StreamError) -> Self {
        Self::Read
    }
}

/// Buffered reader that preserves leftover bytes across sequential requests.
struct ConnReader {
    stream: OwnedReadHalf,
    buffer: Vec<u8>,
    pos: usize,
    max_buffer_bytes: usize,
}

impl ConnReader {
    fn with_buffer_limit(stream: OwnedReadHalf, max_buffer_bytes: usize) -> Self {
        Self {
            stream,
            buffer: Vec::with_capacity(8192.min(max_buffer_bytes)),
            pos: 0,
            max_buffer_bytes,
        }
    }

    fn available_len(&self) -> usize {
        self.buffer.len() - self.pos
    }

    fn consume(&mut self, count: usize) {
        self.pos += count;
        if self.pos == self.buffer.len() {
            self.buffer.clear();
            self.pos = 0;
        } else if self.pos > 4096 {
            self.buffer.drain(..self.pos);
            self.pos = 0;
        }
    }

    async fn fill(&mut self) -> Result<usize, StreamError> {
        if self.pos == self.buffer.len() {
            self.buffer.clear();
            self.pos = 0;
        } else if self.pos > 0 {
            self.buffer.drain(..self.pos);
            self.pos = 0;
        }
        if self.buffer.len() >= self.max_buffer_bytes {
            return Err(StreamError::LineTooLong);
        }
        let capacity = (self.max_buffer_bytes - self.buffer.len()).min(8192);
        let mut chunk = [0u8; 8192];
        let read = self
            .stream
            .read(&mut chunk[..capacity])
            .await
            .map_err(StreamError::Io)?;
        self.buffer.extend_from_slice(&chunk[..read]);
        Ok(read)
    }

    async fn read_line(&mut self, limit: usize) -> Result<Option<Vec<u8>>, StreamError> {
        loop {
            let available_len = self.available_len();
            let newline = {
                let slice = &self.buffer[self.pos..];
                slice.iter().position(|byte| *byte == b'\n')
            };
            if let Some(index) = newline {
                let total = index + 1;
                if total > limit {
                    return Err(StreamError::LineTooLong);
                }
                let slice = &self.buffer[self.pos..self.pos + total];
                if index == 0 || slice[index - 1] != b'\r' {
                    return Err(StreamError::InvalidFormat);
                }
                let line = slice[..index - 1].to_vec();
                self.consume(total);
                return Ok(Some(line));
            }
            if available_len >= limit {
                return Err(StreamError::LineTooLong);
            }
            match self.fill().await {
                Ok(0) => {
                    if self.available_len() == 0 {
                        return Ok(None);
                    }
                    return Err(StreamError::Truncated);
                }
                Ok(_) => {}
                Err(error) => return Err(error),
            }
        }
    }

    async fn read_exact_bytes(&mut self, count: usize) -> Result<Vec<u8>, StreamError> {
        let mut output = vec![0u8; count];
        let mut filled = 0usize;
        while filled < count {
            let available_len = self.available_len();
            if available_len == 0 {
                match self.fill().await {
                    Ok(0) => return Err(StreamError::Truncated),
                    Ok(_) => continue,
                    Err(error) => return Err(error),
                }
            }
            let take = (count - filled).min(available_len);
            output[filled..filled + take].copy_from_slice(&self.buffer[self.pos..self.pos + take]);
            self.consume(take);
            filled += take;
        }
        Ok(output)
    }
}

enum DuplexOutcome {
    Response(RequestOutcome),
    ClientClosed,
    UploadFailed(CopyError, bool),
}

async fn run_upload_and_response(
    client_reader: &mut ConnReader,
    client_writer: &mut OwnedWriteHalf,
    upstream_reader: &mut ConnReader,
    upstream_write: &mut OwnedWriteHalf,
    head: &RequestHead,
    response_started: &AtomicBool,
) -> DuplexOutcome {
    let mut response_future = Some(Box::pin(proxy_upstream_response(
        upstream_reader,
        client_writer,
        head,
        response_started,
    )));
    let mut upload_error: Option<CopyError> = None;

    if head.framing != BodyFraming::None {
        let mut upload_future = Box::pin(stream_request_body(
            client_reader,
            upstream_write,
            head.framing,
        ));
        let response_ref = response_future.as_mut().expect("response future active");
        let upload_result = tokio::select! {
            result = upload_future.as_mut() => result,
            result = response_ref.as_mut() => {
                let _ = result;
                return DuplexOutcome::Response(RequestOutcome::Close);
            }
        };
        if let Err(error) = upload_result {
            upload_error = Some(error);
        }
    }

    if let Some(error) = upload_error {
        let started = response_started.load(Ordering::SeqCst);
        return DuplexOutcome::UploadFailed(error, started);
    }

    let response_ref = response_future.as_mut().expect("response future active");
    let phase = {
        tokio::select! {
            result = response_ref.as_mut() => ResponsePhase::Response(result),
            _ = wait_for_client_close(client_reader) => ResponsePhase::ClientClosed,
        }
    };
    match phase {
        ResponsePhase::Response(outcome) => DuplexOutcome::Response(outcome),
        ResponsePhase::ClientClosed => DuplexOutcome::ClientClosed,
    }
}

enum ResponsePhase {
    Response(RequestOutcome),
    ClientClosed,
}

async fn proxy_upstream_response(
    upstream_reader: &mut ConnReader,
    client_writer: &mut OwnedWriteHalf,
    head: &RequestHead,
    response_started: &AtomicBool,
) -> RequestOutcome {
    let response = match read_response_head(upstream_reader).await {
        Ok(response) => response,
        Err(_) => {
            if !response_started.swap(true, Ordering::SeqCst) {
                let _ = write_simple_response(
                    client_writer,
                    502,
                    "Bad Gateway",
                    "text/plain; charset=utf-8",
                    &[],
                    b"bad upstream response\n",
                )
                .await;
            }
            return RequestOutcome::Close;
        }
    };
    let bodyless = head.method == "HEAD"
        || response.code == 204
        || response.code == 304
        || (100..200).contains(&response.code);
    let header_frame = if response.code == 204 {
        ResponseFrame::None
    } else if bodyless {
        match response.frame {
            ResponseFrame::ContentLength(length) => ResponseFrame::ContentLength(length),
            _ => ResponseFrame::None,
        }
    } else {
        response.frame
    };
    let keep_alive = head.keep_alive && !matches!(header_frame, ResponseFrame::UntilEof);
    response_started.store(true, Ordering::SeqCst);
    if write_client_response_head(client_writer, &response, header_frame, keep_alive)
        .await
        .is_err()
    {
        return RequestOutcome::Close;
    }

    if !bodyless {
        match response.frame {
            ResponseFrame::None => {}
            ResponseFrame::ContentLength(length) => {
                if copy_exact_to(upstream_reader, client_writer, length, true)
                    .await
                    .is_err()
                {
                    return RequestOutcome::Close;
                }
            }
            ResponseFrame::Chunked => {
                if relay_chunked(upstream_reader, client_writer).await.is_err() {
                    return RequestOutcome::Close;
                }
            }
            ResponseFrame::UntilEof => {
                let _ = relay_until_eof(upstream_reader, client_writer).await;
                let _ = client_writer.flush().await;
                return RequestOutcome::Close;
            }
        }
    }
    if keep_alive {
        RequestOutcome::KeepAlive
    } else {
        RequestOutcome::Close
    }
}

async fn stream_request_body(
    reader: &mut ConnReader,
    writer: &mut OwnedWriteHalf,
    framing: BodyFraming,
) -> Result<(), CopyError> {
    match framing {
        BodyFraming::None => {}
        BodyFraming::ContentLength(length) => copy_exact_to(reader, writer, length, true).await?,
        BodyFraming::Chunked => relay_chunked(reader, writer).await?,
    }
    writer.flush().await.map_err(|_| CopyError::Write)
}

async fn wait_for_client_close(reader: &mut ConnReader) {
    // Buffer any bytes the client sends early so sequential/pipelined
    // requests are not lost, and stop when the peer closes or exceeds the
    // bounded connection buffer budget.
    loop {
        match reader.fill().await {
            Ok(0) => return,
            Ok(_) => {}
            Err(_) => return,
        }
    }
}

enum ControlledHead {
    Head(RequestHead),
    CleanEof,
    Stopped,
    Error(HeadError),
}

async fn read_request_head_controlled(
    reader: &mut ConnReader,
    stop: &mut watch::Receiver<bool>,
) -> ControlledHead {
    loop {
        if *stop.borrow() {
            return ControlledHead::Stopped;
        }
        tokio::select! {
            biased;
            changed = stop.changed() => {
                if changed.is_err() || *stop.borrow() {
                    return ControlledHead::Stopped;
                }
            }
            result = read_request_head(reader) => {
                return match result {
                    Ok(Some(head)) => ControlledHead::Head(head),
                    Ok(None) => ControlledHead::CleanEof,
                    Err(error) => ControlledHead::Error(error),
                };
            }
        }
    }
}

async fn read_request_head(reader: &mut ConnReader) -> Result<Option<RequestHead>, HeadError> {
    let first = match reader.read_line(MAX_HEADER_LINE_BYTES).await {
        Ok(Some(line)) => line,
        Ok(None) => return Ok(None),
        Err(StreamError::LineTooLong) => return Err(HeadError::TooLarge),
        Err(StreamError::Io(error)) => return Err(HeadError::Io(error)),
        Err(_) => return Err(HeadError::Invalid),
    };
    let mut total = first.len() + 2;
    if total > MAX_REQUEST_HEAD_BYTES {
        return Err(HeadError::TooLarge);
    }
    let request_line = std::str::from_utf8(&first).map_err(|_| HeadError::Invalid)?;
    let mut parts = request_line.split(' ');
    let method = parts.next().unwrap_or("");
    let target = parts.next().unwrap_or("");
    let version = parts.next().unwrap_or("");
    if parts.next().is_some()
        || method.is_empty()
        || target.is_empty()
        || !method.bytes().all(is_token_byte)
    {
        return Err(HeadError::Invalid);
    }
    let http_1_1 = match version {
        "HTTP/1.1" => true,
        "HTTP/1.0" => false,
        _ => return Err(HeadError::UnsupportedVersion),
    };
    let mut headers = Vec::new();
    loop {
        let line = match reader.read_line(MAX_HEADER_LINE_BYTES).await {
            Ok(Some(line)) => line,
            Ok(None) => return Err(HeadError::Invalid),
            Err(StreamError::LineTooLong) => return Err(HeadError::TooLarge),
            Err(StreamError::Io(error)) => return Err(HeadError::Io(error)),
            Err(_) => return Err(HeadError::Invalid),
        };
        total += line.len() + 2;
        if total > MAX_REQUEST_HEAD_BYTES {
            return Err(HeadError::TooLarge);
        }
        if line.is_empty() {
            break;
        }
        if headers.len() >= MAX_HEADER_COUNT {
            return Err(HeadError::TooLarge);
        }
        headers.push(parse_header_line(&line).map_err(|_| HeadError::Invalid)?);
    }
    let analysis = analyze_request_headers(&headers, http_1_1).map_err(|_| HeadError::Invalid)?;
    Ok(Some(RequestHead {
        method: method.to_owned(),
        target: target.to_owned(),
        headers,
        framing: analysis.framing,
        keep_alive: analysis.keep_alive,
        expect_continue: analysis.expect_continue,
    }))
}

struct RequestHeaderAnalysis {
    framing: BodyFraming,
    keep_alive: bool,
    expect_continue: bool,
}

fn analyze_request_headers(
    headers: &[(String, String)],
    http_1_1: bool,
) -> Result<RequestHeaderAnalysis, ()> {
    let connection_tokens = connection_tokens(headers);
    let mut content_length: Option<u64> = None;
    let mut transfer_chunked = false;
    let mut transfer_seen = false;
    let mut expect_continue = false;
    for (name, value) in headers {
        let lower = name.to_ascii_lowercase();
        match lower.as_str() {
            "content-length" => {
                if content_length.is_some() {
                    return Err(());
                }
                content_length = Some(parse_content_length(value).ok_or(())?);
            }
            "transfer-encoding" => {
                if transfer_seen {
                    return Err(());
                }
                transfer_seen = true;
                if !value.eq_ignore_ascii_case("chunked") {
                    return Err(());
                }
                transfer_chunked = true;
            }
            "expect" if value.eq_ignore_ascii_case("100-continue") => {
                expect_continue = true;
            }
            _ => {}
        }
    }
    let framing = if transfer_chunked {
        if content_length.is_some() {
            return Err(());
        }
        BodyFraming::Chunked
    } else if let Some(length) = content_length {
        BodyFraming::ContentLength(length)
    } else {
        BodyFraming::None
    };
    let keep_alive = if http_1_1 {
        !connection_tokens.contains("close")
    } else {
        connection_tokens.contains("keep-alive")
    };
    Ok(RequestHeaderAnalysis {
        framing,
        keep_alive,
        expect_continue,
    })
}

fn analyze_response_headers(headers: &[(String, String)]) -> Result<ResponseFrame, ()> {
    let mut content_length: Option<u64> = None;
    let mut transfer_seen = false;
    let mut transfer_chunked = false;
    for (name, value) in headers {
        let lower = name.to_ascii_lowercase();
        match lower.as_str() {
            "content-length" => {
                if content_length.is_some() {
                    return Err(());
                }
                content_length = Some(parse_content_length(value).ok_or(())?);
            }
            "transfer-encoding" => {
                if transfer_seen {
                    return Err(());
                }
                transfer_seen = true;
                if !value.eq_ignore_ascii_case("chunked") {
                    return Err(());
                }
                transfer_chunked = true;
            }
            _ => {}
        }
    }
    if transfer_chunked {
        if content_length.is_some() {
            return Err(());
        }
        Ok(ResponseFrame::Chunked)
    } else if let Some(length) = content_length {
        Ok(ResponseFrame::ContentLength(length))
    } else {
        Ok(ResponseFrame::UntilEof)
    }
}

fn parse_content_length(value: &str) -> Option<u64> {
    if value.is_empty() || !value.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    value.parse::<u64>().ok()
}

fn parse_header_line(line: &[u8]) -> Result<(String, String), ()> {
    let text = std::str::from_utf8(line).map_err(|_| ())?;
    if text.starts_with(' ') || text.starts_with('\t') {
        return Err(());
    }
    let (name, value) = text.split_once(':').ok_or(())?;
    if name.is_empty() || !name.bytes().all(is_token_byte) {
        return Err(());
    }
    let value = value.trim_matches([' ', '\t']);
    if value
        .chars()
        .any(|character| character.is_control() && character != '\t')
    {
        return Err(());
    }
    Ok((name.to_owned(), value.to_owned()))
}

fn is_token_byte(byte: u8) -> bool {
    matches!(
        byte,
        b'!' | b'#'
            | b'$'
            | b'%'
            | b'&'
            | b'\''
            | b'*'
            | b'+'
            | b'-'
            | b'.'
            | b'^'
            | b'_'
            | b'`'
            | b'|'
            | b'~'
            | b'0'..=b'9'
            | b'A'..=b'Z'
            | b'a'..=b'z'
    )
}

fn connection_tokens(headers: &[(String, String)]) -> BTreeSet<String> {
    let mut tokens = BTreeSet::new();
    for (name, value) in headers {
        if name.eq_ignore_ascii_case("connection") {
            for token in value.split(',') {
                let token = token.trim().to_ascii_lowercase();
                if !token.is_empty() {
                    tokens.insert(token);
                }
            }
        }
    }
    tokens
}

fn is_hop_by_hop(name_lower: &str, connection_tokens: &BTreeSet<String>) -> bool {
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

async fn write_upstream_request(
    writer: &mut OwnedWriteHalf,
    head: &RequestHead,
    route: &ServiceRoute,
) -> io::Result<()> {
    let connection_tokens = connection_tokens(&head.headers);
    let mut output = format!("{} {} HTTP/1.1\r\n", head.method, route.target);
    output.push_str(&format!("Host: {}\r\n", route.authority));
    for (name, value) in &head.headers {
        let lower = name.to_ascii_lowercase();
        if lower == "host"
            || lower == "content-length"
            || lower == "expect"
            || is_hop_by_hop(&lower, &connection_tokens)
        {
            continue;
        }
        output.push_str(name);
        output.push_str(": ");
        output.push_str(value);
        output.push_str("\r\n");
    }
    match head.framing {
        BodyFraming::None => {}
        BodyFraming::ContentLength(length) => {
            output.push_str(&format!("Content-Length: {length}\r\n"));
        }
        BodyFraming::Chunked => output.push_str("Transfer-Encoding: chunked\r\n"),
    }
    output.push_str("Connection: close\r\n\r\n");
    writer.write_all(output.as_bytes()).await?;
    writer.flush().await
}

async fn read_response_head(reader: &mut ConnReader) -> Result<ResponseHead, StreamError> {
    for _ in 0..4 {
        let line = reader
            .read_line(MAX_HEADER_LINE_BYTES)
            .await?
            .ok_or(StreamError::Truncated)?;
        let text = std::str::from_utf8(&line).map_err(|_| StreamError::InvalidFormat)?;
        let (version, rest) = text.split_once(' ').ok_or(StreamError::InvalidFormat)?;
        if version != "HTTP/1.1" && version != "HTTP/1.0" {
            return Err(StreamError::InvalidFormat);
        }
        let (code_text, reason) = match rest.split_once(' ') {
            Some((code, reason)) => (code, reason),
            None => (rest, ""),
        };
        if code_text.len() != 3 || !code_text.bytes().all(|byte| byte.is_ascii_digit()) {
            return Err(StreamError::InvalidFormat);
        }
        let code: u16 = code_text.parse().map_err(|_| StreamError::InvalidFormat)?;
        if !(100..=599).contains(&code) {
            return Err(StreamError::InvalidFormat);
        }
        if reason.chars().any(char::is_control) {
            return Err(StreamError::InvalidFormat);
        }
        let mut total = line.len() + 2;
        let mut headers = Vec::new();
        loop {
            let header_line = reader
                .read_line(MAX_HEADER_LINE_BYTES)
                .await?
                .ok_or(StreamError::Truncated)?;
            total += header_line.len() + 2;
            if total > MAX_RESPONSE_HEAD_BYTES {
                return Err(StreamError::LineTooLong);
            }
            if header_line.is_empty() {
                break;
            }
            if headers.len() >= MAX_HEADER_COUNT {
                return Err(StreamError::LineTooLong);
            }
            headers.push(parse_header_line(&header_line).map_err(|_| StreamError::InvalidFormat)?);
        }
        if code == 101 {
            return Err(StreamError::InvalidFormat);
        }
        if (100..200).contains(&code) {
            continue;
        }
        let frame = analyze_response_headers(&headers).map_err(|_| StreamError::InvalidFormat)?;
        return Ok(ResponseHead {
            code,
            reason: reason.to_owned(),
            headers,
            frame,
        });
    }
    Err(StreamError::InvalidFormat)
}

async fn write_client_response_head(
    writer: &mut OwnedWriteHalf,
    response: &ResponseHead,
    frame: ResponseFrame,
    keep_alive: bool,
) -> io::Result<()> {
    let connection_tokens = connection_tokens(&response.headers);
    let mut output = format!("HTTP/1.1 {} {}\r\n", response.code, response.reason);
    output.push_str("Server: nexcab-gateway\r\n");
    for (name, value) in &response.headers {
        let lower = name.to_ascii_lowercase();
        if lower == "content-length"
            || lower == "transfer-encoding"
            || lower == "connection"
            || is_hop_by_hop(&lower, &connection_tokens)
        {
            continue;
        }
        output.push_str(name);
        output.push_str(": ");
        output.push_str(value);
        output.push_str("\r\n");
    }
    match frame {
        ResponseFrame::None | ResponseFrame::UntilEof => {}
        ResponseFrame::ContentLength(length) => {
            output.push_str(&format!("Content-Length: {length}\r\n"));
        }
        ResponseFrame::Chunked => output.push_str("Transfer-Encoding: chunked\r\n"),
    }
    if keep_alive {
        output.push_str("Connection: keep-alive\r\n");
    } else {
        output.push_str("Connection: close\r\n");
    }
    output.push_str("\r\n");
    writer.write_all(output.as_bytes()).await?;
    writer.flush().await
}

async fn write_simple_response(
    writer: &mut OwnedWriteHalf,
    status: u16,
    reason: &str,
    content_type: &str,
    extra_headers: &[(&str, &str)],
    body: &[u8],
) -> io::Result<()> {
    let mut output = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n",
        body.len()
    );
    for (name, value) in extra_headers {
        output.push_str(name);
        output.push_str(": ");
        output.push_str(value);
        output.push_str("\r\n");
    }
    output.push_str("\r\n");
    writer.write_all(output.as_bytes()).await?;
    if !body.is_empty() {
        writer.write_all(body).await?;
    }
    writer.flush().await
}

async fn write_json_response(
    writer: &mut OwnedWriteHalf,
    status: u16,
    reason: &str,
    body: &[u8],
    keep_alive: bool,
    extra_headers: &[(&str, &str)],
) -> io::Result<()> {
    let connection = if keep_alive { "keep-alive" } else { "close" };
    let mut output = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: {connection}\r\n",
        body.len()
    );
    for (name, value) in extra_headers {
        output.push_str(name);
        output.push_str(": ");
        output.push_str(value);
        output.push_str("\r\n");
    }
    output.push_str("\r\n");
    writer.write_all(output.as_bytes()).await?;
    if !body.is_empty() {
        writer.write_all(body).await?;
    }
    writer.flush().await
}

async fn copy_exact_to<W: AsyncWriteExt + Unpin>(
    reader: &mut ConnReader,
    writer: &mut W,
    mut remaining: u64,
    flush_each: bool,
) -> Result<(), CopyError> {
    let mut temp = [0u8; COPY_BUFFER_BYTES];
    while remaining > 0 {
        let available_len = reader.available_len();
        if available_len > 0 {
            let take = usize::try_from(remaining.min(available_len as u64)).unwrap_or(usize::MAX);
            let start = reader.pos;
            let end = start + take;
            writer
                .write_all(&reader.buffer[start..end])
                .await
                .map_err(|_error| CopyError::Write)?;
            reader.consume(take);
            remaining -= take as u64;
            if flush_each {
                writer.flush().await.map_err(|_error| CopyError::Write)?;
            }
            continue;
        }
        let take = usize::try_from(remaining.min(temp.len() as u64)).unwrap_or(temp.len());
        let read = reader
            .stream
            .read(&mut temp[..take])
            .await
            .map_err(|_error| CopyError::Read)?;
        if read == 0 {
            return Err(CopyError::Read);
        }
        writer
            .write_all(&temp[..read])
            .await
            .map_err(|_error| CopyError::Write)?;
        remaining -= read as u64;
        if flush_each {
            writer.flush().await.map_err(|_error| CopyError::Write)?;
        }
    }
    Ok(())
}

async fn relay_chunked<W: AsyncWriteExt + Unpin>(
    reader: &mut ConnReader,
    writer: &mut W,
) -> Result<(), CopyError> {
    loop {
        let line = reader
            .read_line(MAX_CHUNK_LINE_BYTES)
            .await?
            .ok_or(StreamError::Truncated)?;
        if line.iter().any(|byte| *byte < 0x20 || *byte == 0x7f) {
            return Err(CopyError::Read);
        }
        let text = std::str::from_utf8(&line).map_err(|_| CopyError::Read)?;
        let size_text = text.split(';').next().unwrap_or("");
        if size_text.is_empty() || !size_text.bytes().all(|byte| byte.is_ascii_hexdigit()) {
            return Err(CopyError::Read);
        }
        let size = u64::from_str_radix(size_text, 16).map_err(|_| CopyError::Read)?;
        writer
            .write_all(&line)
            .await
            .map_err(|_error| CopyError::Write)?;
        writer
            .write_all(b"\r\n")
            .await
            .map_err(|_error| CopyError::Write)?;
        if size == 0 {
            let mut trailer_budget = MAX_CHUNK_TRAILER_BYTES;
            loop {
                let trailer = reader
                    .read_line(MAX_HEADER_LINE_BYTES)
                    .await?
                    .ok_or(StreamError::Truncated)?;
                trailer_budget = trailer_budget
                    .checked_sub(trailer.len() + 2)
                    .ok_or(StreamError::LineTooLong)?;
                if trailer.is_empty() {
                    writer
                        .write_all(b"\r\n")
                        .await
                        .map_err(|_error| CopyError::Write)?;
                    break;
                }
                parse_header_line(&trailer).map_err(|_| CopyError::Read)?;
                writer
                    .write_all(&trailer)
                    .await
                    .map_err(|_error| CopyError::Write)?;
                writer
                    .write_all(b"\r\n")
                    .await
                    .map_err(|_error| CopyError::Write)?;
            }
            writer.flush().await.map_err(|_error| CopyError::Write)?;
            return Ok(());
        }
        copy_exact_to(reader, writer, size, true).await?;
        let crlf = reader.read_exact_bytes(2).await?;
        if crlf != b"\r\n" {
            return Err(CopyError::Read);
        }
        writer
            .write_all(b"\r\n")
            .await
            .map_err(|_error| CopyError::Write)?;
        writer.flush().await.map_err(|_error| CopyError::Write)?;
    }
}

async fn relay_until_eof<W: AsyncWriteExt + Unpin>(
    reader: &mut ConnReader,
    writer: &mut W,
) -> Result<(), CopyError> {
    loop {
        if reader.available_len() > 0 {
            let start = reader.pos;
            let end = reader.buffer.len();
            writer
                .write_all(&reader.buffer[start..end])
                .await
                .map_err(|_error| CopyError::Write)?;
            let count = end - start;
            reader.consume(count);
            writer.flush().await.map_err(|_error| CopyError::Write)?;
            continue;
        }
        let mut temp = [0u8; COPY_BUFFER_BYTES];
        let read = reader
            .stream
            .read(&mut temp)
            .await
            .map_err(|_error| CopyError::Read)?;
        if read == 0 {
            return Ok(());
        }
        writer
            .write_all(&temp[..read])
            .await
            .map_err(|_error| CopyError::Write)?;
        writer.flush().await.map_err(|_error| CopyError::Write)?;
    }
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
