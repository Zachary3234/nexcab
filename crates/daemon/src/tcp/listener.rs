//! Loopback TCP listener lifecycle for shared port mappings.
//!
//! A listener binds a mapped port on loopback only: `127.0.0.1:p` is
//! mandatory and `[::1]:p` is added on a best-effort basis. The wildcard
//! addresses `0.0.0.0` and `::` are never bound.
//!
//! # Ownership and release contract
//!
//! [`bind_loopback`] is the only creator of listening sockets. A successful
//! bind returns an exclusively owned [`BoundLoopback`] handle; every failure
//! returns [`BindFailure`] with no socket left alive. The caller (the mapping
//! coordinator) owns the handle until it either
//!
//! 1. transfers it into [`ListenerRegistry::install`], after which the
//!    registry is the only owner and closes the sockets on
//!    [`ListenerRegistry::remove`], replacement by another port, or
//!    [`ListenerRegistry::shutdown`], or
//! 2. drops it ([`BoundLoopback::release`] is an explicit spelling), which
//!    closes the sockets synchronously and leaves no residue.
//!
//! [`BoundLoopback`] is not cloneable, so two owners cannot exist at once.
//! A handle that is bound but not yet installed does not run an accept loop;
//! the kernel may queue connections on the bound socket during that window
//! and every queued connection still passes through the admission gate once
//! the accept loop starts, or is reset when the handle is dropped.
//!
//! # Admission and forwarding seam
//!
//! Each accepted loopback connection is first evaluated by a
//! [`ConnectionGate`] and only then, when admitted, handed to the optional
//! [`ConnectionSink`]. With a denying gate, or with no sink attached, the
//! accepted stream is closed immediately: no byte is read, written or
//! forwarded, and no forwarding channel is opened. This keeps every path
//! closed until forwarding and authorization wiring are attached explicitly.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpListener as StdTcpListener};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;
use tokio::task::AbortHandle;

mod directory;
#[cfg(test)]
mod tests;

pub use directory::{
    AllocationError, AllocationOutcome, AllocationSource, DirectoryListeners, KeyRetryOutcome,
    KnownMapping, RestoreOutcome, RevokeOutcome, SnapshotOutcome,
};

/// Loopback IPv4 address used for every mapped listener.
pub const IPV4_LOOPBACK: Ipv4Addr = Ipv4Addr::LOCALHOST;
/// Loopback IPv6 address probed on a best-effort basis for every listener.
pub const IPV6_LOOPBACK: Ipv6Addr = Ipv6Addr::LOCALHOST;

/// Initial backoff after an accept error such as descriptor exhaustion.
const INITIAL_ACCEPT_ERROR_BACKOFF: Duration = Duration::from_millis(5);
/// Upper bound for the accept error backoff.
const MAX_ACCEPT_ERROR_BACKOFF: Duration = Duration::from_millis(250);

/// Identity of a listener on a remote service and outbound grant.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct MappingKey {
    /// Owner node identifier (64 lowercase hex characters).
    pub source_node_id: String,
    /// Service entry identifier inside the owner node.
    pub entry_id: String,
    pub(super) grant_id: String,
}

impl MappingKey {
    /// Creates a mapping key from its owner node id and entry id.
    pub fn new(source_node_id: impl Into<String>, entry_id: impl Into<String>) -> Self {
        Self::for_grant(source_node_id, entry_id, "")
    }

    pub(super) fn for_grant(
        source_node_id: impl Into<String>,
        entry_id: impl Into<String>,
        grant_id: impl Into<String>,
    ) -> Self {
        Self {
            source_node_id: source_node_id.into(),
            entry_id: entry_id.into(),
            grant_id: grant_id.into(),
        }
    }
}

/// Why binding a candidate loopback port failed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BindFailureKind {
    /// Port `0` is not a valid mapped port.
    InvalidPort,
    /// `127.0.0.1:p` could not be bound; the candidate is unavailable.
    Ipv4Unavailable {
        /// Operating system error kind of the IPv4 bind attempt.
        kind: io::ErrorKind,
    },
    /// `[::1]:p` is already in use; the IPv4 socket was closed as well and
    /// the candidate port is unavailable.
    Ipv6InUse {
        /// Operating system error kind of the IPv6 bind attempt.
        kind: io::ErrorKind,
    },
    /// `[::1]:p` failed with an error other than an unsupported address
    /// family; the IPv4 socket was closed conservatively and the candidate
    /// port is unavailable.
    Ipv6Unavailable {
        /// Operating system error kind of the IPv6 bind attempt.
        kind: io::ErrorKind,
    },
}

/// Failure of [`bind_loopback`]; no listening socket remains open.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BindFailure {
    /// Candidate port that could not be bound.
    pub port: u16,
    /// Classified failure reason.
    pub kind: BindFailureKind,
}

impl fmt::Display for BindFailure {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.kind {
            BindFailureKind::InvalidPort => {
                write!(formatter, "port 0 is not a valid listener port")
            }
            BindFailureKind::Ipv4Unavailable { kind } => write!(
                formatter,
                "loopback port {} is unavailable on 127.0.0.1 ({kind:?})",
                self.port
            ),
            BindFailureKind::Ipv6InUse { kind } => write!(
                formatter,
                "loopback port {} is in use on [::1] ({kind:?})",
                self.port
            ),
            BindFailureKind::Ipv6Unavailable { kind } => write!(
                formatter,
                "loopback port {} failed on [::1] ({kind:?})",
                self.port
            ),
        }
    }
}

impl std::error::Error for BindFailure {}

impl BindFailure {
    /// Whether the candidate failed because a loopback socket is occupied.
    ///
    /// This maps the failure onto the mapping layer's two-value bind failure
    /// (`InUse` when `true`, `Failed` otherwise) without duplicating its enum.
    pub fn is_port_in_use(&self) -> bool {
        match &self.kind {
            BindFailureKind::Ipv4Unavailable { kind } => *kind == io::ErrorKind::AddrInUse,
            BindFailureKind::Ipv6InUse { .. } => true,
            BindFailureKind::InvalidPort | BindFailureKind::Ipv6Unavailable { .. } => false,
        }
    }

    /// Short diagnostic code compatible with the mapping layer:
    /// `port_in_use` for occupied ports, `bind_failed` for other failures.
    pub fn diagnostic_code(&self) -> &'static str {
        if self.is_port_in_use() {
            "port_in_use"
        } else {
            "bind_failed"
        }
    }
}

/// Exclusively owned loopback listening sockets for one mapped port.
///
/// Dropping the handle closes both sockets synchronously.
pub struct BoundLoopback {
    port: u16,
    v4: StdTcpListener,
    v6: Option<StdTcpListener>,
}

impl BoundLoopback {
    /// Mapped port requested for this handle.
    pub fn port(&self) -> u16 {
        self.port
    }

    /// Whether the best-effort `[::1]:p` socket is also bound.
    pub fn has_ipv6(&self) -> bool {
        self.v6.is_some()
    }

    /// Actual local addresses of the bound sockets.
    pub fn local_addrs(&self) -> io::Result<Vec<SocketAddr>> {
        let mut addrs = vec![self.v4.local_addr()?];
        if let Some(v6) = &self.v6 {
            addrs.push(v6.local_addr()?);
        }
        Ok(addrs)
    }

    /// Explicitly releases the handle, closing the sockets immediately.
    pub fn release(self) {
        drop(self);
    }

    fn into_tokio(self) -> io::Result<TokioBound> {
        let v4 = TcpListener::from_std(self.v4)?;
        let v6 = match self.v6 {
            Some(listener) => Some(TcpListener::from_std(listener)?),
            None => None,
        };
        Ok(TokioBound { v4, v6 })
    }
}

impl fmt::Debug for BoundLoopback {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("BoundLoopback")
            .field("port", &self.port)
            .field("has_ipv6", &self.has_ipv6())
            .finish()
    }
}

/// Binds loopback listeners for `port` following the planned bind order:
///
/// 1. `127.0.0.1:p`; any failure marks the candidate unavailable.
/// 2. `[::1]:p` on a best-effort basis: an unsupported address family keeps
///    the IPv4-only listener; `AddressInUse` closes the IPv4 socket and marks
///    the port unavailable; any other error closes the IPv4 socket
///    conservatively.
pub fn bind_loopback(port: u16) -> Result<BoundLoopback, BindFailure> {
    bind_loopback_with(
        port,
        |addr| {
            let listener = StdTcpListener::bind(addr)?;
            listener.set_nonblocking(true)?;
            Ok(listener)
        },
        |addr| {
            let listener = StdTcpListener::bind(addr)?;
            listener.set_nonblocking(true)?;
            Ok(listener)
        },
    )
}

/// Stateless holder of [`bind_loopback`] for callers that inject the binder.
///
/// The mapping coordinator treats a successful handle as an exclusively owned
/// reservation and must hand it to [`ListenerRegistry::install`] or release
/// it; see the module-level ownership contract.
#[derive(Debug, Clone, Copy, Default)]
pub struct LoopbackBinder;

impl LoopbackBinder {
    /// Binds a candidate loopback port; see [`bind_loopback`].
    pub fn bind(&self, port: u16) -> Result<BoundLoopback, BindFailure> {
        bind_loopback(port)
    }

    /// Mirrors the mapping layer's `PortBinder::bind_loopback` method shape.
    ///
    /// One call is one bind attempt for exactly `port`: no retry and no
    /// fallback to another candidate. The production adapter implements the
    /// mapping layer's binder trait by delegating here and converting
    /// [`BindFailure`] through [`BindFailure::is_port_in_use`]. `BoundLoopback`
    /// is the handle type: dropping it closes every socket bound for the port.
    pub fn bind_loopback(&mut self, port: u16) -> Result<BoundLoopback, BindFailure> {
        bind_loopback(port)
    }
}

fn bind_loopback_with<B4, B6>(
    port: u16,
    bind_v4: B4,
    bind_v6: B6,
) -> Result<BoundLoopback, BindFailure>
where
    B4: FnOnce(SocketAddr) -> io::Result<StdTcpListener>,
    B6: FnOnce(SocketAddr) -> io::Result<StdTcpListener>,
{
    if port == 0 {
        return Err(BindFailure {
            port,
            kind: BindFailureKind::InvalidPort,
        });
    }
    let v4_addr = SocketAddr::new(IpAddr::V4(IPV4_LOOPBACK), port);
    let v4 = match bind_v4(v4_addr) {
        Ok(listener) => listener,
        Err(error) => {
            return Err(BindFailure {
                port,
                kind: BindFailureKind::Ipv4Unavailable { kind: error.kind() },
            });
        }
    };
    let v6_addr = SocketAddr::new(IpAddr::V6(IPV6_LOOPBACK), port);
    let v6 = match bind_v6(v6_addr) {
        Ok(listener) => Some(listener),
        Err(error) if is_family_unsupported(&error) => None,
        Err(error) if is_address_in_use(&error) => {
            drop(v4);
            return Err(BindFailure {
                port,
                kind: BindFailureKind::Ipv6InUse { kind: error.kind() },
            });
        }
        Err(error) => {
            drop(v4);
            return Err(BindFailure {
                port,
                kind: BindFailureKind::Ipv6Unavailable { kind: error.kind() },
            });
        }
    };
    Ok(BoundLoopback { port, v4, v6 })
}

#[cfg(unix)]
fn raw_family_unsupported(code: i32) -> bool {
    code == libc::EAFNOSUPPORT || code == libc::EADDRNOTAVAIL
}

#[cfg(windows)]
fn raw_family_unsupported(code: i32) -> bool {
    // WSAEAFNOSUPPORT and WSAEADDRNOTAVAIL.
    code == 10047 || code == 10049
}

#[cfg(not(any(unix, windows)))]
fn raw_family_unsupported(_code: i32) -> bool {
    false
}

#[cfg(unix)]
fn raw_address_in_use(code: i32) -> bool {
    code == libc::EADDRINUSE
}

#[cfg(windows)]
fn raw_address_in_use(code: i32) -> bool {
    // WSAEADDRINUSE.
    code == 10048
}

#[cfg(not(any(unix, windows)))]
fn raw_address_in_use(_code: i32) -> bool {
    false
}

fn is_family_unsupported(error: &io::Error) -> bool {
    if matches!(
        error.kind(),
        io::ErrorKind::Unsupported | io::ErrorKind::AddrNotAvailable
    ) {
        return true;
    }
    error.raw_os_error().is_some_and(raw_family_unsupported)
}

fn is_address_in_use(error: &io::Error) -> bool {
    if error.kind() == io::ErrorKind::AddrInUse {
        return true;
    }
    error.raw_os_error().is_some_and(raw_address_in_use)
}

/// Per-accepted-connection admission gate evaluated before any forwarding.
///
/// Implementations must be non-blocking and must not panic. The gate is the
/// listener-side entry check: when it returns `false` the accepted stream is
/// closed immediately without reading, writing or opening a channel.
pub trait ConnectionGate: Send + Sync {
    /// Returns whether a new local connection for `key` may be handed off.
    fn admit(&self, key: &MappingKey) -> bool;
}

/// Owner of connections admitted by the gate.
///
/// The listener task calls [`ConnectionSink::accept`] and immediately forgets
/// the stream; implementations own the stream from then on and must return
/// quickly (for example by spawning their own task). No sink is attached by
/// default, in which case every admitted connection is closed immediately.
pub trait ConnectionSink: Send + Sync {
    /// Takes ownership of an admitted loopback connection.
    fn accept(&self, key: MappingKey, stream: TcpStream, peer: SocketAddr);
}

/// Built-in gate that denies every connection.
#[derive(Debug, Default)]
pub struct DenyAllGate;

impl ConnectionGate for DenyAllGate {
    fn admit(&self, _key: &MappingKey) -> bool {
        false
    }
}

/// Snapshot of the listener accept counters.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ListenerCounterSnapshot {
    /// TCP connections accepted across all listeners.
    pub accepted: u64,
    /// Accepted connections refused by the admission gate.
    pub rejected: u64,
    /// Accepted connections handed to a [`ConnectionSink`].
    pub admitted: u64,
    /// Accepted connections the gate allowed but no sink accepted.
    pub unhandled: u64,
    /// Accept calls that returned an operating system error.
    pub accept_errors: u64,
}

#[derive(Debug, Default)]
struct ListenerCounters {
    accepted: AtomicU64,
    rejected: AtomicU64,
    admitted: AtomicU64,
    unhandled: AtomicU64,
    accept_errors: AtomicU64,
}

impl ListenerCounters {
    fn snapshot(&self) -> ListenerCounterSnapshot {
        ListenerCounterSnapshot {
            accepted: self.accepted.load(Ordering::Relaxed),
            rejected: self.rejected.load(Ordering::Relaxed),
            admitted: self.admitted.load(Ordering::Relaxed),
            unhandled: self.unhandled.load(Ordering::Relaxed),
            accept_errors: self.accept_errors.load(Ordering::Relaxed),
        }
    }
}

/// One active listener reported by [`ListenerRegistry::active`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ActiveListener {
    /// Mapping key the listener serves.
    pub key: MappingKey,
    /// Mapped loopback port.
    pub port: u16,
    /// Whether `[::1]:p` is bound in addition to `127.0.0.1:p`.
    pub has_ipv6: bool,
}

/// Outcome of installing a bound loopback handle.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum InstallOutcome {
    /// A new listener was started for the mapping key.
    Started {
        /// Mapped loopback port.
        port: u16,
        /// Whether `[::1]:p` is bound in addition to `127.0.0.1:p`.
        has_ipv6: bool,
    },
    /// The mapping key already had a listener on another port; the previous
    /// listener was closed after the new one started.
    Replaced {
        /// Port the previous listener was bound to.
        previous_port: u16,
        /// New mapped loopback port.
        port: u16,
        /// Whether `[::1]:p` is bound in addition to `127.0.0.1:p`.
        has_ipv6: bool,
    },
}

/// Failure of [`ListenerRegistry::install`]; the consumed handle is closed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum InstallError {
    /// The registry is shut down and accepts no listener.
    Closed,
    /// [`ListenerRegistry::install`] must be awaited inside a Tokio runtime.
    NoRuntime,
    /// Another mapping key already holds a listener on this port.
    PortConflict {
        /// Mapping key that currently owns the port.
        existing_key: MappingKey,
    },
    /// The bound sockets could not be registered with the current runtime.
    RuntimeUnavailable {
        /// Operating system error kind.
        kind: io::ErrorKind,
    },
}

impl fmt::Display for InstallError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Closed => write!(formatter, "listener registry is shut down"),
            Self::NoRuntime => write!(formatter, "listener registry requires a Tokio runtime"),
            Self::PortConflict { existing_key } => {
                write!(formatter, "port already owned by mapping {existing_key:?}")
            }
            Self::RuntimeUnavailable { kind } => {
                write!(
                    formatter,
                    "loopback listener runtime registration failed ({kind:?})"
                )
            }
        }
    }
}

impl std::error::Error for InstallError {}

/// Outcome of removing a mapping key from the registry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RemoveOutcome {
    /// The listener was stopped and its sockets are closed.
    Removed {
        /// Port released by the removed listener.
        port: u16,
    },
    /// No listener was installed for the mapping key.
    Absent,
}

struct RegistryShared {
    gate: Arc<dyn ConnectionGate>,
    sink: Mutex<Option<Arc<dyn ConnectionSink>>>,
    counters: ListenerCounters,
}

struct ListenerEntry {
    port: u16,
    has_ipv6: bool,
    aborts: Vec<AbortHandle>,
    done: watch::Receiver<bool>,
}

/// Entry whose accept tasks were aborted and are being awaited.
///
/// Kept in the registry state until every task of the entry has finished, so
/// a cancelled `remove`/`shutdown` never loses track of a still-running
/// accept task and a repeated call can wait for its full release.
struct StoppingEntry {
    key: MappingKey,
    port: u16,
    aborts: Vec<AbortHandle>,
    done: watch::Receiver<bool>,
}

struct RegistryState {
    entries: BTreeMap<MappingKey, ListenerEntry>,
    stopping: BTreeMap<u64, StoppingEntry>,
    next_stop_id: u64,
    closed: bool,
}

/// Shared completion counter for the accept tasks of one listener entry.
struct TaskCompletion {
    remaining: AtomicUsize,
    done: watch::Sender<bool>,
}

/// Completion guard held by one accept task; dropping it (normal exit,
/// panic or abort) decrements the shared counter and signals `done` when the
/// last task of the entry has finished.
struct TaskGuard {
    completion: Arc<TaskCompletion>,
}

impl Drop for TaskGuard {
    fn drop(&mut self) {
        if self.completion.remaining.fetch_sub(1, Ordering::SeqCst) == 1 {
            let _ = self.completion.done.send(true);
        }
    }
}

struct TokioBound {
    v4: TcpListener,
    v6: Option<TcpListener>,
}

/// Registry that owns every active loopback listener.
///
/// The registry is the only owner of listening sockets after `install`: it
/// closes them on `remove`, on replacing a key with another port, and on
/// `shutdown`. `install`, `remove` and `shutdown` are async and must be
/// awaited inside a Tokio runtime; dropping the registry aborts its accept
/// tasks as a safety net, but callers must use [`ListenerRegistry::shutdown`]
/// for deterministic, awaited release.
pub struct ListenerRegistry {
    shared: Arc<RegistryShared>,
    state: Mutex<RegistryState>,
    runtime: Option<tokio::runtime::Handle>,
}

impl ListenerRegistry {
    /// Creates an empty registry with the given admission gate.
    pub fn new(gate: Arc<dyn ConnectionGate>) -> Self {
        Self {
            runtime: None,
            shared: Arc::new(RegistryShared {
                gate,
                sink: Mutex::new(None),
                counters: ListenerCounters::default(),
            }),
            state: Mutex::new(RegistryState {
                entries: BTreeMap::new(),
                stopping: BTreeMap::new(),
                next_stop_id: 0,
                closed: false,
            }),
        }
    }

    /// Creates a registry whose sockets and accept tasks use `runtime`.
    pub(crate) fn with_runtime(
        gate: Arc<dyn ConnectionGate>,
        runtime: tokio::runtime::Handle,
    ) -> Self {
        let mut registry = Self::new(gate);
        registry.runtime = Some(runtime);
        registry
    }

    /// Attaches the sink that receives admitted connections.
    pub fn attach_sink(&self, sink: Arc<dyn ConnectionSink>) {
        *self.shared.sink.lock().expect("tcp listener sink") = Some(sink);
    }

    /// Detaches the sink; admitted connections are closed until one is
    /// attached again.
    pub fn detach_sink(&self) {
        *self.shared.sink.lock().expect("tcp listener sink") = None;
    }

    /// Returns a snapshot of the accept counters.
    pub fn counters(&self) -> ListenerCounterSnapshot {
        self.shared.counters.snapshot()
    }

    /// Returns the active listeners ordered by mapping key.
    pub fn active(&self) -> Vec<ActiveListener> {
        self.state
            .lock()
            .expect("tcp listener registry")
            .entries
            .iter()
            .map(|(key, entry)| ActiveListener {
                key: key.clone(),
                port: entry.port,
                has_ipv6: entry.has_ipv6,
            })
            .collect()
    }

    /// Returns the port currently listening for `key`, if any.
    pub fn active_port(&self, key: &MappingKey) -> Option<u16> {
        self.state
            .lock()
            .expect("tcp listener registry")
            .entries
            .get(key)
            .map(|entry| entry.port)
    }

    /// Whether the registry has been shut down.
    pub fn is_closed(&self) -> bool {
        self.state.lock().expect("tcp listener registry").closed
    }

    /// Starts stopping the listener for `key` without awaiting.
    ///
    /// Removes the active entry (if any), aborts every accept task
    /// synchronously and tracks the stop in the registry so a later
    /// [`ListenerRegistry::remove`] or [`ListenerRegistry::shutdown`] awaits
    /// its full release. Returns whether a listener was active or already
    /// stopping for `key`. This lets a caller register cleanup responsibility
    /// for a whole batch and initiate every stop before its first await point.
    pub fn begin_remove(&self, key: &MappingKey) -> bool {
        let mut state = self.state.lock().expect("tcp listener registry");
        let mut known = false;
        if let Some(entry) = state.entries.remove(key) {
            begin_stop(&mut state, key.clone(), entry);
            known = true;
        }
        if state.stopping.values().any(|stopping| stopping.key == *key) {
            known = true;
        }
        known
    }

    /// Transfers `bound` into the registry and starts its accept loops.
    ///
    /// The handle is always consumed: on success the registry owns it, and on
    /// error the sockets are closed before the error is returned. When `key`
    /// already has a listener on another port, the new listener starts first
    /// and the previous one is then closed and awaited, so the previous port
    /// is free when this call returns.
    pub async fn install(
        &self,
        key: MappingKey,
        bound: BoundLoopback,
    ) -> Result<InstallOutcome, InstallError> {
        let handle = match &self.runtime {
            Some(runtime) => runtime.clone(),
            None => tokio::runtime::Handle::try_current().map_err(|_| InstallError::NoRuntime)?,
        };
        let port = bound.port();
        let has_ipv6 = bound.has_ipv6();
        let entry_key = key.clone();
        let mut replaced_stop = None;
        let outcome = {
            let mut state = self.state.lock().expect("tcp listener registry");
            if state.closed {
                return Err(InstallError::Closed);
            }
            if let Some(existing_key) = state
                .entries
                .iter()
                .find(|(existing, entry)| *existing != &key && entry.port == port)
                .map(|(existing, _)| existing.clone())
            {
                return Err(InstallError::PortConflict { existing_key });
            }
            let tokio_bound = {
                let _entered = handle.enter();
                bound
                    .into_tokio()
                    .map_err(|error| InstallError::RuntimeUnavailable { kind: error.kind() })?
            };
            let (aborts, done) = spawn_accept_loops(&handle, &self.shared, &key, tokio_bound);
            match state.entries.insert(
                key,
                ListenerEntry {
                    port,
                    has_ipv6,
                    aborts,
                    done,
                },
            ) {
                Some(previous) => {
                    let previous_port = previous.port;
                    replaced_stop = Some(begin_stop(&mut state, entry_key, previous));
                    InstallOutcome::Replaced {
                        previous_port,
                        port,
                        has_ipv6,
                    }
                }
                None => InstallOutcome::Started { port, has_ipv6 },
            }
        };
        if let Some(id) = replaced_stop {
            self.await_stopping(id).await;
        }
        Ok(outcome)
    }

    /// Stops the listener for `key`, closes its sockets and awaits its accept
    /// tasks. Idempotent: removing an absent key reports `Absent`.
    ///
    /// Cancellation-safe: every accept task is aborted before the first await
    /// and the stopping entry stays tracked in the registry until it has
    /// finished, so a cancelled call leaves no unattended task and a repeated
    /// call waits for the full release.
    pub async fn remove(&self, key: &MappingKey) -> RemoveOutcome {
        let (port, ids) = {
            let mut state = self.state.lock().expect("tcp listener registry");
            let mut port = None;
            let mut ids = BTreeSet::new();
            if let Some(entry) = state.entries.remove(key) {
                port = Some(entry.port);
                ids.insert(begin_stop(&mut state, key.clone(), entry));
            }
            for (id, stopping) in &state.stopping {
                if stopping.key == *key {
                    ids.insert(*id);
                    if port.is_none() {
                        port = Some(stopping.port);
                    }
                }
            }
            (port, ids)
        };
        match port {
            Some(port) => {
                for id in ids {
                    self.await_stopping(id).await;
                }
                RemoveOutcome::Removed { port }
            }
            None => RemoveOutcome::Absent,
        }
    }

    /// Closes every listener, awaits all accept tasks and closes the registry
    /// to new installs. Returns the number of listeners stopped from the
    /// active set by this call. Idempotent and cancellation-safe: all accept
    /// tasks are aborted before the first await, entries stay tracked while
    /// stopping, and a repeated call keeps waiting until every task of every
    /// entry (including entries from a cancelled earlier call) has finished.
    pub async fn shutdown(&self) -> usize {
        let stopped = {
            let mut state = self.state.lock().expect("tcp listener registry");
            state.closed = true;
            let entries = std::mem::take(&mut state.entries);
            let count = entries.len();
            for (key, entry) in entries {
                begin_stop(&mut state, key, entry);
            }
            count
        };
        self.wait_all_stopping().await;
        stopped
    }

    /// Awaits the completion of one stopping entry and drops its tracking
    /// record once every accept task has finished.
    async fn await_stopping(&self, id: u64) {
        loop {
            let mut done = match self
                .state
                .lock()
                .expect("tcp listener registry")
                .stopping
                .get(&id)
            {
                Some(entry) => entry.done.clone(),
                None => return,
            };
            if *done.borrow() {
                break;
            }
            if done.changed().await.is_err() {
                break;
            }
        }
        self.state
            .lock()
            .expect("tcp listener registry")
            .stopping
            .remove(&id);
    }

    /// Awaits every entry currently tracked as stopping. Repeats until none
    /// remain so entries added by a concurrent install replacement are also
    /// covered; cancellation leaves the remaining entries tracked for the
    /// next call or for `Drop`.
    async fn wait_all_stopping(&self) {
        loop {
            let pending: Vec<(u64, watch::Receiver<bool>)> = {
                let state = self.state.lock().expect("tcp listener registry");
                state
                    .stopping
                    .iter()
                    .map(|(id, entry)| (*id, entry.done.clone()))
                    .collect()
            };
            if pending.is_empty() {
                return;
            }
            for (id, mut done) in pending {
                while !*done.borrow() {
                    if done.changed().await.is_err() {
                        break;
                    }
                }
                self.state
                    .lock()
                    .expect("tcp listener registry")
                    .stopping
                    .remove(&id);
            }
        }
    }
}

impl Drop for ListenerRegistry {
    fn drop(&mut self) {
        if let Ok(mut state) = self.state.lock() {
            state.closed = true;
            for (_, entry) in std::mem::take(&mut state.entries) {
                for abort in entry.aborts {
                    abort.abort();
                }
            }
            for (_, stopping) in std::mem::take(&mut state.stopping) {
                for abort in stopping.aborts {
                    abort.abort();
                }
            }
        }
    }
}

/// Moves an entry into the stopping table, aborting every accept task
/// synchronously before any await point.
fn begin_stop(state: &mut RegistryState, key: MappingKey, entry: ListenerEntry) -> u64 {
    for abort in &entry.aborts {
        abort.abort();
    }
    let id = state.next_stop_id;
    state.next_stop_id = state.next_stop_id.wrapping_add(1);
    state.stopping.insert(
        id,
        StoppingEntry {
            key,
            port: entry.port,
            aborts: entry.aborts,
            done: entry.done,
        },
    );
    id
}

fn spawn_accept_loops(
    handle: &tokio::runtime::Handle,
    shared: &Arc<RegistryShared>,
    key: &MappingKey,
    bound: TokioBound,
) -> (Vec<AbortHandle>, watch::Receiver<bool>) {
    let TokioBound { v4, v6 } = bound;
    let task_count = if v6.is_some() { 2 } else { 1 };
    let (done_tx, done_rx) = watch::channel(false);
    let completion = Arc::new(TaskCompletion {
        remaining: AtomicUsize::new(task_count),
        done: done_tx,
    });
    let mut aborts = Vec::with_capacity(task_count);
    let guard = TaskGuard {
        completion: Arc::clone(&completion),
    };
    let join = handle.spawn(accept_loop(v4, key.clone(), Arc::clone(shared), guard));
    aborts.push(join.abort_handle());
    if let Some(v6) = v6 {
        let guard = TaskGuard {
            completion: Arc::clone(&completion),
        };
        let join = handle.spawn(accept_loop(v6, key.clone(), Arc::clone(shared), guard));
        aborts.push(join.abort_handle());
    }
    // The join handles are detached: lifecycle is controlled by the stored
    // abort handles and the completion guard each task holds.
    (aborts, done_rx)
}

async fn accept_loop(
    listener: TcpListener,
    key: MappingKey,
    shared: Arc<RegistryShared>,
    _guard: TaskGuard,
) {
    let mut error_backoff = INITIAL_ACCEPT_ERROR_BACKOFF;
    loop {
        match listener.accept().await {
            Ok((stream, peer)) => {
                error_backoff = INITIAL_ACCEPT_ERROR_BACKOFF;
                shared.counters.accepted.fetch_add(1, Ordering::Relaxed);
                let admitted = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    shared.gate.admit(&key)
                }))
                .unwrap_or(false);
                if !admitted {
                    shared.counters.rejected.fetch_add(1, Ordering::Relaxed);
                    drop(stream);
                    continue;
                }
                let sink = shared.sink.lock().expect("tcp listener sink").clone();
                match sink {
                    Some(sink) => {
                        shared.counters.admitted.fetch_add(1, Ordering::Relaxed);
                        let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                            sink.accept(key.clone(), stream, peer);
                        }));
                    }
                    None => {
                        shared.counters.unhandled.fetch_add(1, Ordering::Relaxed);
                        drop(stream);
                    }
                }
            }
            Err(_error) => {
                shared
                    .counters
                    .accept_errors
                    .fetch_add(1, Ordering::Relaxed);
                tokio::time::sleep(error_backoff).await;
                error_backoff = std::cmp::min(error_backoff * 2, MAX_ACCEPT_ERROR_BACKOFF);
            }
        }
    }
}
