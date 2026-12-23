//! Active health probes, probe tracking and the background probe service.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::{Duration, Instant};

use bytes::Bytes;
use http_body_util::{BodyExt, Empty};
use hyper::Request;
use hyper_util::rt::TokioIo;
use nexcab_core::{HealthCheck, RouteSnapshot, Visibility};
use nexcab_gateway::TrustLoader;
use nexcab_protocol::node_message::{HealthReport, ServiceStatus};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::task::JoinSet;

use crate::services::ServiceRegistry;

use super::types::{
    HEALTH_PROBE_CONCURRENCY, HEALTH_PROBE_FAILURE_THRESHOLD, HEALTH_PROBE_MAX_BODY_BYTES,
    HEALTH_PROBE_STOP_BUDGET, HealthCoordinator, wall_clock_ms,
};

/// Outcome of active probes for one local entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProbeStatus {
    /// No probe outcome recorded yet.
    Unknown,
    /// Last probe succeeded.
    Healthy,
    /// At least `HEALTH_PROBE_FAILURE_THRESHOLD` consecutive probes failed.
    Unhealthy,
    /// Fewer than the threshold of consecutive failures so far.
    Degraded,
}

/// Per-entry active probe bookkeeping.
#[derive(Debug, Clone)]
pub struct ProbeState {
    consecutive_failures: u32,
    last_success: bool,
    last_observed_ms: i64,
    status: ProbeStatus,
}

impl Default for ProbeState {
    fn default() -> Self {
        Self {
            consecutive_failures: 0,
            last_success: false,
            last_observed_ms: 0,
            status: ProbeStatus::Unknown,
        }
    }
}

impl ProbeState {
    /// Records one probe outcome at `now_ms`.
    pub fn record(&mut self, success: bool, now_ms: i64) {
        self.last_observed_ms = now_ms;
        self.last_success = success;
        if success {
            self.consecutive_failures = 0;
            self.status = ProbeStatus::Healthy;
        } else {
            self.consecutive_failures = self.consecutive_failures.saturating_add(1);
            self.status = if self.consecutive_failures >= HEALTH_PROBE_FAILURE_THRESHOLD {
                ProbeStatus::Unhealthy
            } else {
                ProbeStatus::Degraded
            };
        }
    }

    /// Current probe status.
    pub fn status(&self) -> ProbeStatus {
        self.status
    }

    /// Consecutive failures recorded so far.
    pub fn consecutive_failures(&self) -> u32 {
        self.consecutive_failures
    }

    /// Whether the last probe succeeded.
    pub fn last_success(&self) -> bool {
        self.last_success
    }

    /// Wall-clock time of the last probe outcome in ms.
    pub fn last_observed_ms(&self) -> i64 {
        self.last_observed_ms
    }

    /// Maps the probe status to a directory health status.
    pub fn service_status(&self) -> ServiceStatus {
        match self.status {
            ProbeStatus::Healthy => ServiceStatus::Healthy,
            ProbeStatus::Unhealthy => ServiceStatus::Unhealthy,
            ProbeStatus::Unknown | ProbeStatus::Degraded => ServiceStatus::Unknown,
        }
    }
}

/// Tracks active probe state for all configured local entries.
#[derive(Debug, Default)]
pub struct ProbeTracker {
    entries: BTreeMap<String, ProbeState>,
}

impl ProbeTracker {
    /// Records a probe result for `entry_id`.
    pub fn record(&mut self, entry_id: &str, success: bool, now_ms: i64) {
        self.entries
            .entry(entry_id.to_owned())
            .or_default()
            .record(success, now_ms);
    }

    /// Returns the probe state for one entry.
    pub fn get(&self, entry_id: &str) -> Option<&ProbeState> {
        self.entries.get(entry_id)
    }

    /// Builds the display report for the configured entries at one directory
    /// version and sequence number.
    pub fn report(
        &self,
        node_id: &str,
        directory_version: u64,
        grant_id: Option<String>,
        report_seq: u64,
    ) -> HealthReport {
        HealthReport {
            node_id: node_id.to_owned(),
            directory_version,
            report_seq: Some(report_seq),
            grant_id,
            services: self
                .entries
                .iter()
                .map(
                    |(entry_id, state)| nexcab_protocol::node_message::ServiceHealth {
                        entry_id: entry_id.clone(),
                        status: state.service_status(),
                    },
                )
                .collect(),
        }
    }
}

/// Runs one active probe round for every enabled shared entry that declares a
/// health check, bounded to [`HEALTH_PROBE_CONCURRENCY`] concurrent probes.
///
/// Probes are display-only: results are recorded on the coordinator and never
/// affect routing, directories or session liveness.
///
/// This convenience form creates a dedicated trust pool per round; the
/// background probe service keeps one pool for its lifetime instead.
pub async fn probe_snapshot(
    health: &Arc<HealthCoordinator>,
    snapshot: &RouteSnapshot,
    timeout: Duration,
) {
    let trust = Arc::new(TrustLoader::new());
    let (_shutdown, shutdown_rx) = tokio::sync::watch::channel(false);
    probe_snapshot_with_shutdown(health, snapshot, timeout, shutdown_rx, trust).await;
}

/// Runs one active probe round that stops as soon as `shutdown` flips.
///
/// Queued probes are never started and in-flight probes are aborted, so the
/// caller can honour a bounded process stop budget regardless of how many
/// probe targets hang. A `true` value (or a dropped shutdown sender) ends the
/// round immediately without recording results for cancelled probes.
pub async fn probe_snapshot_with_shutdown(
    health: &Arc<HealthCoordinator>,
    snapshot: &RouteSnapshot,
    timeout: Duration,
    mut shutdown: tokio::sync::watch::Receiver<bool>,
    trust: Arc<TrustLoader>,
) {
    if *shutdown.borrow() {
        return;
    }
    let semaphore = Arc::new(tokio::sync::Semaphore::new(HEALTH_PROBE_CONCURRENCY));
    let mut tasks = JoinSet::new();
    for (group, entry) in snapshot.iter_entries() {
        if !group.enabled {
            continue;
        }
        let visibility = entry.visibility.unwrap_or(group.visibility);
        if visibility != Visibility::Shared {
            continue;
        }
        let Some(check) = entry.effective_health_check(group) else {
            continue;
        };
        let check = check.clone();
        let host = entry.upstream.host().to_owned();
        let port = entry.upstream.port();
        let tls = entry.upstream.is_https();
        let entry_id = entry.entry_id.clone();
        let permit_source = Arc::clone(&semaphore);
        let mut task_shutdown = shutdown.clone();
        let task_trust = Arc::clone(&trust);
        tasks.spawn(async move {
            if *task_shutdown.borrow() {
                return None;
            }
            let _permit = tokio::select! {
                biased;
                _ = task_shutdown.changed() => return None,
                permit = permit_source.acquire_owned() => match permit {
                    Ok(permit) => permit,
                    Err(_) => return None,
                },
            };
            if *task_shutdown.borrow() {
                return None;
            }
            let success = tokio::select! {
                biased;
                _ = task_shutdown.changed() => return None,
                success = probe_target(&host, port, tls, &check, timeout, &task_trust) => success,
            };
            Some((entry_id, success))
        });
    }
    loop {
        tokio::select! {
            biased;
            changed = shutdown.changed() => {
                if changed.is_err() || *shutdown.borrow() {
                    break;
                }
            }
            joined = tasks.join_next() => {
                match joined {
                    Some(Ok(Some((entry_id, success)))) => {
                        health.record_probe(&entry_id, success, wall_clock_ms());
                    }
                    Some(Ok(None)) | Some(Err(_)) => {}
                    None => return,
                }
            }
        }
    }
    tasks.abort_all();
    while tasks.join_next().await.is_some() {}
}

/// Runs one probe attempt against `host` and the upstream or declared port.
///
/// `tls` marks an `https://` upstream: the HTTP probe then dials through the
/// same gateway HTTPS transport as the forwarding path (operating-system
/// trust roots, registered-authority certificate identity, standard ALPN
/// `http/1.1` only, no plaintext fallback). `trust` is the probe service's
/// own bounded trust pool: probe dials never consume business dial capacity.
/// The probe keeps its own bounded concurrency and timeout, never consumes
/// gateway forwarding resources, does not follow redirects and carries no
/// entry credentials. The TCP probe only checks its explicit port and never
/// implies TLS verification.
pub async fn probe_target(
    host: &str,
    upstream_port: u16,
    tls: bool,
    check: &HealthCheck,
    timeout: Duration,
    trust: &TrustLoader,
) -> bool {
    match check {
        HealthCheck::Http { path } => tokio::time::timeout(
            timeout,
            probe_http(host, upstream_port, tls, path, timeout, trust),
        )
        .await
        .unwrap_or(false),
        HealthCheck::Tcp { port, payload } => {
            tokio::time::timeout(timeout, probe_tcp(host, *port, payload.as_deref()))
                .await
                .unwrap_or(false)
        }
    }
}

fn probe_authority(host: &str, port: u16) -> String {
    if host.contains(':') && !host.starts_with('[') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    }
}

struct AbortOnDrop(tokio::task::JoinHandle<()>);

impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        self.0.abort();
    }
}

async fn probe_http(
    host: &str,
    port: u16,
    tls: bool,
    path: &str,
    timeout: Duration,
    trust: &TrustLoader,
) -> bool {
    if tls {
        // One monotonic absolute deadline per probe dial: trust loading,
        // DNS, TCP and the TLS handshake share it and it is never reset.
        let deadline = Instant::now() + timeout;
        let Ok(stream) = nexcab_gateway::connect_https_upstream(host, port, trust, deadline).await
        else {
            return false;
        };
        probe_http_on_stream(stream, host, port, path).await
    } else {
        let Ok(stream) = TcpStream::connect((host, port)).await else {
            return false;
        };
        probe_http_on_stream(stream, host, port, path).await
    }
}

async fn probe_http_on_stream<S>(stream: S, host: &str, port: u16, path: &str) -> bool
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let io = TokioIo::new(stream);
    let Ok((mut sender, connection)) = hyper::client::conn::http1::handshake(io).await else {
        return false;
    };
    // Drive the HTTP/1 connection in its own task so a server closing right
    // after the response cannot race the request future; dropping this guard
    // aborts the task on timeout or early return.
    let _connection_guard = AbortOnDrop(tokio::spawn(async move {
        let _ = connection.await;
    }));
    let authority = probe_authority(host, port);
    let Ok(request) = Request::builder()
        .method(hyper::Method::GET)
        .uri(path)
        .header(hyper::header::HOST, authority.as_str())
        .header(hyper::header::CONNECTION, "close")
        .body(Empty::<Bytes>::new())
    else {
        return false;
    };
    let Ok(mut response) = sender.send_request(request).await else {
        return false;
    };
    let status = response.status();
    let acceptable = status.is_success() || status.is_redirection();
    // Drain at most HEALTH_PROBE_MAX_BODY_BYTES of the body so the HTTP
    // message boundary is handled by hyper without depending on body text
    // encoding or on the server closing the connection.
    let mut drained = 0usize;
    while let Some(frame) = response.body_mut().frame().await {
        let Ok(frame) = frame else {
            break;
        };
        if let Some(data) = frame.data_ref() {
            drained = drained.saturating_add(data.len());
            if drained >= HEALTH_PROBE_MAX_BODY_BYTES {
                break;
            }
        }
    }
    acceptable
}

async fn probe_tcp(host: &str, port: u16, payload: Option<&str>) -> bool {
    let Ok(mut stream) = TcpStream::connect((host, port)).await else {
        return false;
    };
    let Some(payload) = payload else {
        return true;
    };
    if stream.write_all(payload.as_bytes()).await.is_err() {
        return false;
    }
    let _ = stream.flush().await;
    let mut buffer = [0u8; 64];
    matches!(stream.read(&mut buffer).await, Ok(read) if read > 0)
}

/// Background active-probe loop for the daemon runtime.
///
/// Runs on a dedicated thread and stops through a watch channel before the
/// health coordinator's database handle is released.
pub struct HealthProbeService {
    pub(super) shutdown: tokio::sync::watch::Sender<bool>,
    pub(super) join: Option<std::thread::JoinHandle<()>>,
}

impl std::fmt::Debug for HealthProbeService {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("HealthProbeService")
            .finish_non_exhaustive()
    }
}

impl HealthProbeService {
    /// Spawns the probe loop with the given interval and per-probe timeout.
    pub fn spawn(
        health: Arc<HealthCoordinator>,
        services: Arc<ServiceRegistry>,
        interval: Duration,
        timeout: Duration,
    ) -> Result<Self, String> {
        let (shutdown, mut shutdown_rx) = tokio::sync::watch::channel(false);
        let join = std::thread::Builder::new()
            .name("nexcab-health-probe".to_owned())
            .spawn(move || {
                // The probe service owns a bounded trust pool of its own so
                // probe dials never queue behind or consume business dial
                // capacity; the pool lives and dies with this thread.
                let trust = Arc::new(TrustLoader::with_pool(
                    nexcab_gateway::TRUST_LOAD_WORKERS + 2,
                    nexcab_gateway::TRUST_QUEUE_CAPACITY,
                ));
                let Ok(runtime) = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                else {
                    return;
                };
                runtime.block_on(async move {
                    loop {
                        if *shutdown_rx.borrow() {
                            break;
                        }
                        let snapshot = services.current_snapshot();
                        probe_snapshot_with_shutdown(
                            &health,
                            &snapshot,
                            timeout,
                            shutdown_rx.clone(),
                            Arc::clone(&trust),
                        )
                        .await;
                        tokio::select! {
                            changed = shutdown_rx.changed() => {
                                if changed.is_err() || *shutdown_rx.borrow() {
                                    break;
                                }
                            }
                            _ = tokio::time::sleep(interval) => {}
                        }
                    }
                });
                // Test-only fault hook: delays the thread return after the
                // probe loop exited, modelling a slow probe-thread teardown
                // without weakening the production path.
                #[cfg(test)]
                crate::app::test_hooks::inject_delay("probe_stop_delay");
            })
            .map_err(|error| format!("health probe thread: {error}"))?;
        Ok(Self {
            shutdown,
            join: Some(join),
        })
    }

    /// Delivers the probe-loop shutdown signal without waiting for the thread.
    pub fn request_stop(&self) {
        let _ = self.shutdown.send(true);
    }

    /// Signals shutdown and waits for the probe thread until `deadline`.
    ///
    /// Returns `(result, unjoined)`. On deadline expiry the join handle is
    /// dropped (the thread continues detached), `unjoined` is true and an
    /// error describes the unjoined probe thread so the caller can include the
    /// fact in its final shutdown diagnostics.
    pub fn stop_and_join_before(&mut self, deadline: Instant) -> (Result<(), String>, bool) {
        self.request_stop();
        let Some(join) = self.join.take() else {
            return (Ok(()), false);
        };
        while !join.is_finished() {
            if Instant::now() >= deadline {
                drop(join);
                return (
                    Err("health probe thread did not stop within budget".to_owned()),
                    true,
                );
            }
            std::thread::sleep(Duration::from_millis(1));
        }
        match join.join() {
            Ok(()) => (Ok(()), false),
            Err(_) => (Err("health probe thread panicked".to_owned()), false),
        }
    }

    /// Stops the probe loop and joins its thread within
    /// [`HEALTH_PROBE_STOP_BUDGET`].
    ///
    /// Returns an error when the thread does not finish inside the budget or
    /// panics; the shutdown signal has already been delivered in that case.
    pub fn stop_and_join(&mut self) -> Result<(), String> {
        let deadline = Instant::now() + HEALTH_PROBE_STOP_BUDGET;
        let (result, _unjoined) = self.stop_and_join_before(deadline);
        result
    }
}

impl Drop for HealthProbeService {
    fn drop(&mut self) {
        let _ = self.stop_and_join();
    }
}
