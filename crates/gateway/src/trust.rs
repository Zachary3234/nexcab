//! Bounded blocking work domain for operating-system trust-root loading.
//!
//! Loading the OS trust store is synchronous file/system-store I/O. The
//! gateway forwarding path and the health probes run on current-thread tokio
//! runtimes, where a synchronous load would block the single runtime thread,
//! defeat the surrounding connect deadline and repeat the full parse for
//! every dial. This module moves the load onto a small pool of dedicated OS
//! threads with a strictly bounded job queue.
//!
//! Contract properties (P5 ruling, CAB-008/014 group C):
//!
//! - Every new HTTPS dial obtains a fresh trust snapshot: the pool never
//!   caches a [`ClientConfig`] across dials, so an OS trust change is
//!   observed by the next connection.
//! - One monotonic-clock absolute deadline is created once by the caller and
//!   covers queue waiting, root loading and parsing, DNS, TCP and the TLS
//!   handshake. A late load result is never published as success.
//! - The wait queue is strictly bounded by a semaphore: a permit is held
//!   from queueing until the worker job truly finishes, so an outer timeout
//!   never frees capacity while a load is still live and consecutive
//!   timeouts cannot grow the live job set beyond the pool bound.
//! - A worker slot is held by the blocking job until the job truly finishes;
//!   an outer timeout on the async side does not release the slot early.
//! - Stop never waits on workers: dropping the pool sets a stop flag and
//!   closes the job channels without synchronizing with the worker
//!   threads, so a drop inside a runtime thread or inside a caller's
//!   bounded stop path (gateway thread join, health-probe stop budget) is
//!   never extended by a blocked load. Queued jobs fail fast on the stop
//!   flag without running the load; an in-flight job finishes and its
//!   result stays governed by the caller's deadline; each bounded worker
//!   thread then drains its channel and exits on its own, so the pool
//!   never accumulates unmanaged threads.
//!
//! Production code constructs the pool only through [`TrustLoader::new`] or
//! [`TrustLoader::with_pool`]. [`TrustLoader::with_load_fn`] is a fixture
//! seam for deterministic slow/failing load fixtures used by this crate's
//! tests; it does not change which trust material is validated, only how
//! the load step itself behaves. It is hidden from the generated API
//! documentation: the gateway crate is an internal workspace crate, the
//! seam is never wired to any configuration surface, and embedding code
//! outside this workspace has no supported use for it.

use std::io;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::Instant;

use rustls::ClientConfig;
use tokio::sync::{OwnedSemaphorePermit, Semaphore, mpsc, oneshot};

/// Number of blocking worker slots in the default pool.
pub const TRUST_LOAD_WORKERS: usize = 2;
/// Bounded wait-queue slots per worker channel (default pool total: 8).
pub const TRUST_QUEUE_CAPACITY: usize = 4;

/// One trust-load job: an absolute deadline, the reply channel and the queue
/// permit held until the job truly finishes.
struct TrustJob {
    deadline: Instant,
    reply: oneshot::Sender<io::Result<Arc<ClientConfig>>>,
    _permit: OwnedSemaphorePermit,
}

/// Shared stop bookkeeping for the worker threads.
struct LoadState {
    /// Set by [`TrustLoader::drop`]; queued jobs fail fast without running
    /// the load once this is observed.
    stopping: AtomicBool,
}

/// A bounded pool of OS threads that load OS trust roots synchronously.
///
/// Job delivery is guarded by a semaphore of `workers * queue` permits: a
/// permit is acquired (under the caller's deadline) before queueing and is
/// held by the job until the worker finishes it. Each worker owns one bounded
/// channel; a delivered job is placed in the first channel with free
/// capacity, which the permit bound guarantees exists.
pub struct TrustLoader {
    senders: Vec<mpsc::Sender<TrustJob>>,
    permits: Arc<Semaphore>,
    next: AtomicUsize,
    state: Arc<LoadState>,
}

/// A synchronous trust-load implementation used by every worker slot.
pub type LoadFn = Arc<dyn Fn() -> io::Result<Arc<ClientConfig>> + Send + Sync>;

impl Default for TrustLoader {
    fn default() -> Self {
        Self::new()
    }
}

impl TrustLoader {
    /// Creates the default bounded pool ([`TRUST_LOAD_WORKERS`] slots,
    /// [`TRUST_QUEUE_CAPACITY`] queue slots each) loading the operating
    /// system trust store per dial.
    pub fn new() -> Self {
        Self::with_pool(TRUST_LOAD_WORKERS, TRUST_QUEUE_CAPACITY)
    }

    /// Creates a bounded pool with an explicit worker count and per-worker
    /// queue depth. The health probe service uses a larger pool so probe
    /// dials never queue behind business dials.
    pub fn with_pool(workers: usize, queue: usize) -> Self {
        Self::with_load_fn(
            workers,
            queue,
            Arc::new(crate::tls::load_os_trust_client_config),
        )
    }

    /// Creates a bounded pool whose workers run `load` instead of the OS
    /// trust store.
    ///
    /// This is the deterministic fixture seam for slow-load, failing-load
    /// and late-result tests; it replaces only the load step, never the
    /// deadline checks, the queue bound or the worker bound. Production
    /// assembly uses [`TrustLoader::new`] or [`TrustLoader::with_pool`].
    /// Fixture-only and hidden from the documented API: it is never wired
    /// to any configuration surface.
    #[doc(hidden)]
    pub fn with_load_fn(workers: usize, queue: usize, load: LoadFn) -> Self {
        let workers = workers.max(1);
        let queue = queue.max(1);
        let state = Arc::new(LoadState {
            stopping: AtomicBool::new(false),
        });
        let permits = Arc::new(Semaphore::new(workers * queue));
        let mut senders = Vec::with_capacity(workers);
        for _ in 0..workers {
            let (tx, rx) = mpsc::channel::<TrustJob>(queue);
            let worker_state = Arc::clone(&state);
            let worker_load = Arc::clone(&load);
            std::thread::Builder::new()
                .name("nexcab-trust-load".to_owned())
                .spawn(move || worker_loop(rx, worker_load, worker_state))
                .expect("trust loader worker thread spawn");
            senders.push(tx);
        }
        Self {
            senders,
            permits,
            next: AtomicUsize::new(0),
            state,
        }
    }

    /// Number of blocking worker slots.
    pub fn workers(&self) -> usize {
        self.senders.len()
    }

    /// Loads one fresh trust snapshot for a dial that must not complete
    /// after `deadline`.
    ///
    /// Queue waiting, loading and parsing all count against `deadline`; a
    /// result that arrives after the deadline is discarded, never returned
    /// as success.
    pub async fn load_client_config(&self, deadline: Instant) -> io::Result<Arc<ClientConfig>> {
        // Acquire the queue permit under the original deadline: queue
        // waiting counts against the connect deadline and never resets it.
        let permit = tokio::select! {
            biased;
            permit = self.permits.clone().acquire_owned() => {
                permit.map_err(|_| io::Error::other("trust loader is shutting down"))?
            }
            _ = tokio::time::sleep_until(tokio::time::Instant::from_std(deadline)) => {
                return Err(deadline_exceeded_error(
                    "upstream connect deadline exceeded while queueing trust load",
                ));
            }
        };
        // The permit bound guarantees a channel with free capacity exists;
        // place the job in the first free channel starting round-robin.
        let start = self.next.fetch_add(1, Ordering::Relaxed);
        let (reply_tx, reply_rx) = oneshot::channel();
        let mut job = TrustJob {
            deadline,
            reply: reply_tx,
            _permit: permit,
        };
        let mut placed = false;
        for offset in 0..self.senders.len() {
            let index = (start + offset) % self.senders.len();
            match self.senders[index].try_send(job) {
                Ok(()) => {
                    placed = true;
                    break;
                }
                Err(mpsc::error::TrySendError::Full(returned)) => job = returned,
                Err(mpsc::error::TrySendError::Closed(_)) => {
                    // Dropping the job releases its queue permit.
                    return Err(io::Error::other("trust loader is shutting down"));
                }
            }
        }
        if !placed {
            // Unreachable under the permit bound; fail closed anyway.
            return Err(io::Error::other(
                "trust loader found no free worker channel",
            ));
        }
        // Wait for the worker reply under the same absolute deadline; a
        // late reply is discarded, never published as success.
        tokio::select! {
            biased;
            result = reply_rx => match result {
                Ok(result) => result,
                Err(_) => Err(deadline_exceeded_error(
                    "trust load reply channel closed before the deadline",
                )),
            },
            _ = tokio::time::sleep_until(tokio::time::Instant::from_std(deadline)) => {
                Err(deadline_exceeded_error(
                    "upstream connect deadline exceeded during trust load",
                ))
            }
        }
    }
}

impl Drop for TrustLoader {
    fn drop(&mut self) {
        // Stop without ever waiting on a worker thread. A synchronous wait
        // here would run inside whatever path drops the pool (the gateway
        // thread after the runtime is dropped, the health-probe thread
        // under its bounded join budget) and a blocked load could extend
        // that caller's budget by the whole wait. Instead the drop only
        // marks the pool stopped and closes the channels:
        // - queued jobs fail fast on the stop flag without running the
        //   load when the worker drains them;
        // - an in-flight job finishes; its result stays governed by the
        //   caller's absolute deadline and is discarded when late;
        // - each worker is bounded in number, observes the closed channel
        //   and exits on its own, so threads never accumulate.
        self.state.stopping.store(true, Ordering::Release);
        self.senders.clear();
    }
}

/// One worker: receive jobs until the channel closes, run the load against
/// the absolute deadline, fail queued jobs fast after a stop and never
/// publish a late result.
fn worker_loop(mut rx: mpsc::Receiver<TrustJob>, load: LoadFn, state: Arc<LoadState>) {
    while let Some(job) = rx.blocking_recv() {
        // Stopped pool: queued jobs fail fast without running the load.
        // Deadline already exhausted: likewise fail fast without loading.
        // Dropping the job releases the queue permit in both cases.
        let result = if state.stopping.load(Ordering::Acquire) {
            Err(io::Error::other("trust loader is shutting down"))
        } else if Instant::now() >= job.deadline {
            Err(deadline_exceeded_error(
                "upstream connect deadline exceeded before trust load",
            ))
        } else {
            // A panicking load must not kill the worker slot; surface it as
            // a load failure so the dial fails closed.
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| load()))
                .unwrap_or_else(|_| Err(io::Error::other("trust load panicked")))
        };
        // Late completion never counts: check the original deadline again
        // before publishing.
        let result = if Instant::now() >= job.deadline {
            Err(deadline_exceeded_error(
                "upstream connect deadline exceeded during trust load",
            ))
        } else {
            result
        };
        let _ = job.reply.send(result);
        // The remaining job fields (including the queue permit) drop at the
        // end of this iteration: the slot is held until the job truly ends.
    }
    // Channel closed and drained: the worker exits on its own. There is
    // deliberately no exit handshake with Drop: stop must never wait on a
    // worker thread.
}

/// The shared connect-deadline timeout error. Kind `TimedOut` keeps the
/// existing owner-path 504 mapping; every other trust failure uses a
/// generic non-timeout error that maps to 502 and never leaks paths,
/// certificate content or internal CA details.
pub(crate) fn deadline_exceeded_error(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::TimedOut, message)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    fn placeholder() -> io::Result<Arc<ClientConfig>> {
        Err(io::Error::other("placeholder"))
    }

    #[test]
    fn loader_reports_its_worker_count() {
        let loader = TrustLoader::with_load_fn(3, 2, Arc::new(placeholder));
        assert_eq!(loader.workers(), 3);
    }

    #[tokio::test(flavor = "current_thread")]
    async fn consecutive_timeouts_do_not_grow_the_live_job_set() {
        // A load that never finishes inside the deadline: every dial must
        // fail with the deadline error and the live job set must stay
        // bounded by the pool permit count.
        let calls = Arc::new(AtomicUsize::new(0));
        let counter = Arc::clone(&calls);
        let loader = TrustLoader::with_load_fn(1, 1, {
            Arc::new(move || {
                counter.fetch_add(1, Ordering::SeqCst);
                std::thread::sleep(Duration::from_millis(400));
                placeholder()
            })
        });
        let error = loader
            .load_client_config(Instant::now() + Duration::from_millis(60))
            .await
            .expect_err("deadline must bound the load");
        assert_eq!(error.kind(), io::ErrorKind::TimedOut);
        for _ in 0..8 {
            let error = loader
                .load_client_config(Instant::now() + Duration::from_millis(10))
                .await
                .expect_err("deadline must bound queued loads");
            assert_eq!(error.kind(), io::ErrorKind::TimedOut);
        }
        // One worker slot plus at most the queued job: the permit bound
        // (1 worker * 1 queue slot) caps live jobs at 2.
        assert!(
            calls.load(Ordering::SeqCst) <= 2,
            "pool permit bound respected, calls {}",
            calls.load(Ordering::SeqCst)
        );
        drop(loader);
    }

    #[test]
    fn drop_inside_a_runtime_thread_never_waits_for_a_blocked_worker() {
        // The gateway drops its trust pool on the gateway thread after the
        // runtime is dropped, and the health probe thread drops its pool
        // under a bounded join budget. A synchronous wait for a blocked
        // worker inside Drop would extend both caller paths; the drop must
        // return immediately even when the only worker is busy in a 6 s
        // load.
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .build()
            .expect("runtime");
        runtime.block_on(async {
            let loader = Arc::new(TrustLoader::with_load_fn(1, 1, {
                Arc::new(|| {
                    std::thread::sleep(Duration::from_millis(6_000));
                    placeholder()
                })
            }));
            // Deliver one job and abandon the wait so the only worker is
            // busy with a 6 s load when the last reference is dropped
            // inside the runtime thread itself.
            let _ = tokio::time::timeout(
                Duration::from_millis(100),
                loader.load_client_config(Instant::now() + Duration::from_secs(30)),
            )
            .await;
            let drop_started = Instant::now();
            drop(loader);
            assert!(
                drop_started.elapsed() < Duration::from_millis(50),
                "drop must not wait for a blocked worker, elapsed {:?}",
                drop_started.elapsed()
            );
        });
    }

    #[test]
    fn stop_after_runtime_drop_fails_queued_jobs_without_loading() {
        // Mirrors the gateway stop shape: the runtime is dropped (cancelling
        // the waiting callers) while one job is in flight and two more are
        // queued, then the pool is dropped with those jobs still live.
        // Queued jobs must fail fast without ever running the load, and the
        // drop must not wait for the blocked worker. The test runs on its
        // own thread (not inside a runtime) so it can build, drop and then
        // drop the pool exactly in that order.
        let calls = Arc::new(AtomicUsize::new(0));
        let counter = Arc::clone(&calls);
        // One worker slot and three queue slots: job A can be in flight
        // while jobs B and C sit queued in the worker channel.
        let loader = Arc::new(TrustLoader::with_load_fn(1, 3, {
            Arc::new(move || {
                counter.fetch_add(1, Ordering::SeqCst);
                std::thread::sleep(Duration::from_millis(400));
                placeholder()
            })
        }));
        {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_time()
                .build()
                .expect("runtime");
            runtime.block_on(async {
                let dial = |loader: Arc<TrustLoader>| async move {
                    loader
                        .load_client_config(Instant::now() + Duration::from_secs(30))
                        .await
                };
                // Job A occupies the single worker with a 400 ms load.
                let _a = tokio::spawn(dial(Arc::clone(&loader)));
                while calls.load(Ordering::SeqCst) == 0 {
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
                // Jobs B and C queue behind A and wait for their reply.
                let _b = tokio::spawn(dial(Arc::clone(&loader)));
                let _c = tokio::spawn(dial(Arc::clone(&loader)));
                // All three permits are held: A in flight, B and C queued.
                while loader.permits.available_permits() > 0 {
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
            });
            // Runtime drop cancels the waiting callers and releases their
            // references; the jobs themselves keep their queue permits.
        }
        // The pool's last reference drops here, outside any runtime thread,
        // with A in flight and B/C queued.
        let drop_started = Instant::now();
        drop(loader);
        assert!(
            drop_started.elapsed() < Duration::from_millis(50),
            "drop must not wait for the blocked worker, elapsed {:?}",
            drop_started.elapsed()
        );
        // Let the worker finish A (400 ms) and drain B and C: they must
        // fail fast on the stop flag, so the load runs exactly once.
        std::thread::sleep(Duration::from_millis(700));
        assert_eq!(
            calls.load(Ordering::SeqCst),
            1,
            "queued jobs must fail fast without running the load"
        );
    }

    #[tokio::test(flavor = "current_thread")]
    async fn inflight_late_result_is_discarded_and_never_published() {
        // A load that outlives the caller's deadline: the caller receives
        // the shared deadline error, and the worker's late completion is
        // re-checked against the deadline and never published as success.
        let calls = Arc::new(AtomicUsize::new(0));
        let counter = Arc::clone(&calls);
        let loader = TrustLoader::with_load_fn(1, 1, {
            Arc::new(move || {
                counter.fetch_add(1, Ordering::SeqCst);
                std::thread::sleep(Duration::from_millis(400));
                // A success-shaped result that must never reach the caller.
                Ok(Arc::new(
                    ClientConfig::builder_with_provider(Arc::new(
                        rustls::crypto::aws_lc_rs::default_provider(),
                    ))
                    .with_safe_default_protocol_versions()
                    .expect("safe default protocol versions are valid")
                    .with_root_certificates(rustls::RootCertStore::empty())
                    .with_no_client_auth(),
                ))
            })
        });
        let error = loader
            .load_client_config(Instant::now() + Duration::from_millis(100))
            .await
            .expect_err("the late result must never be published as success");
        assert_eq!(error.kind(), io::ErrorKind::TimedOut);
        // The worker completes the load late; give it time to finish so a
        // regression that publishes the late result would be observable.
        std::thread::sleep(Duration::from_millis(600));
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        drop(loader);
    }
}
