//! CAB-011 peer connection state machine.
//!
//! One worker task manages each peer: it derives dial eligibility from the
//! current relations and configured addresses, dials with exponential backoff,
//! performs the CAB-010 handshake, keeps one Ready session per peer, sends and
//! validates `session.heartbeat` frames, closes expired sessions and cancels
//! dialing, backoff and handshakes on stop or revocation.
//!
//! Invariants:
//! - At most one Ready session per peer. A same-direction duplicate keeps the
//!   already-Ready session. When both nodes are active, the session initiated by
//!   the lexicographically smaller node id wins.
//! - Every driver task carries an `io_id`; events from superseded drivers and
//!   heartbeats from old generations are ignored by the worker and the core.
//! - After stop, a late Ready event is rejected and the connection is closed;
//!   backoff timers are cancelled and no new dial is started.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use nexcab_protocol::node_message::{NodeMessage, RelationRevoke, ServiceInvoke};
use nexcab_transport::{ClientConfig, NodeKeypair, TransportSession, TransportStream, dial};
use tokio::io::AsyncWriteExt;
use tokio::sync::{mpsc, oneshot};
use tokio::task::{JoinHandle, JoinSet};
use tokio::time::Instant;

use crate::config::NodeMode;
use crate::directory_sync::{ApplyOutcome, DirectorySyncCoordinator};
use crate::enrollment::{EnrollmentStore, PeerDialHints};
use crate::health::{HealthCoordinator, ReportOutcome, monotonic_now_ms, wall_clock_ms};
use crate::invoke::InvocationCoordinator;
use crate::session::{
    DispatchedSession, SessionDispatcher, SessionEvent, read_node_message, write_node_message,
};

/// Default interval between outgoing `session.heartbeat` frames.
pub const DEFAULT_HEARTBEAT_INTERVAL: Duration = Duration::from_secs(30);
/// Default deadline without a valid heartbeat before a Ready session closes.
pub const DEFAULT_HEARTBEAT_TTL: Duration = Duration::from_secs(90);
/// Base retry delay for an active peer.
pub const DEFAULT_BACKOFF_BASE: Duration = Duration::from_secs(1);
/// Maximum retry delay for an active peer.
pub const DEFAULT_BACKOFF_MAX: Duration = Duration::from_secs(30);
/// Default maximum jitter percentage added to a retry delay.
pub const DEFAULT_JITTER_PERCENT: u32 = 20;
/// Maximum retries exponent considered before clamping to the max delay.
const MAX_BACKOFF_EXPONENT: u32 = 30;
/// Bound on stored peer transition records.
const MAX_TRANSITION_RECORDS: usize = 256;
/// Deadline for one full directory snapshot pull on a Ready session.
const DIRECTORY_SYNC_TIMEOUT: Duration = Duration::from_secs(10);

/// Timing and retry policy for peer connections.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PeerRuntimeConfig {
    /// Interval between outgoing heartbeat frames once Ready.
    pub heartbeat_interval: Duration,
    /// Deadline after the last valid heartbeat before the session closes.
    pub heartbeat_ttl: Duration,
    /// First retry delay for an active peer.
    pub backoff_base: Duration,
    /// Upper bound applied to every retry delay.
    pub backoff_max: Duration,
    /// Jitter percentage (0..=100) added to a retry delay, capped at the max.
    pub jitter_percent: u32,
}

impl Default for PeerRuntimeConfig {
    fn default() -> Self {
        Self {
            heartbeat_interval: DEFAULT_HEARTBEAT_INTERVAL,
            heartbeat_ttl: DEFAULT_HEARTBEAT_TTL,
            backoff_base: DEFAULT_BACKOFF_BASE,
            backoff_max: DEFAULT_BACKOFF_MAX,
            jitter_percent: DEFAULT_JITTER_PERCENT,
        }
    }
}

impl PeerRuntimeConfig {
    /// Returns a validated configuration with in-range jitter.
    fn normalized(mut self) -> Self {
        if self.heartbeat_interval.is_zero() {
            self.heartbeat_interval = DEFAULT_HEARTBEAT_INTERVAL;
        }
        if self.heartbeat_ttl.is_zero() {
            self.heartbeat_ttl = DEFAULT_HEARTBEAT_TTL;
        }
        if self.backoff_base.is_zero() {
            self.backoff_base = DEFAULT_BACKOFF_BASE;
        }
        if self.backoff_max.is_zero() {
            self.backoff_max = DEFAULT_BACKOFF_MAX;
        }
        if self.backoff_max < self.backoff_base {
            self.backoff_max = self.backoff_base;
        }
        self.jitter_percent = self.jitter_percent.min(100);
        self
    }
}

/// Sink receiving one sanitized log line per peer transition.
///
/// The daemon supplies a sink that appends to `logs/nexcabd.log`; tests pass
/// an in-memory collector. The sink must not be called while holding locks
/// that it could re-enter.
pub type PeerLogSink = Arc<dyn Fn(&str) + Send + Sync>;

/// Dial credential bound to an existing peer relation.
#[derive(Clone)]
pub enum DialCredential {
    /// Full peer host public key pinned out of band or during enrollment.
    PublicKey(nexcab_transport::PublicKey),
    /// OpenSSH SHA-256 fingerprint pin (`SHA256:...`).
    Fingerprint(String),
}

impl std::fmt::Debug for DialCredential {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::PublicKey(key) => formatter
                .debug_tuple("DialCredential::PublicKey")
                .field(&nexcab_transport::public_key_fingerprint(key))
                .finish(),
            Self::Fingerprint(pin) => formatter
                .debug_tuple("DialCredential::Fingerprint")
                .field(pin)
                .finish(),
        }
    }
}

/// Environment of one peer re-read from configuration and relations.
#[derive(Debug, Clone)]
pub struct PeerEnvironment {
    /// Local node connection mode.
    pub mode: NodeMode,
    /// Whether at least one active relation exists for this peer.
    pub has_active_grant: bool,
    /// Dial addresses in preference order (configured list first).
    pub addresses: Vec<SocketAddr>,
    /// Bound dial credential; `None` means dialing is refused.
    pub credential: Option<DialCredential>,
}

/// Source of peer eligibility, addresses and credentials.
pub trait PeerDirectory: Send + Sync {
    /// Known peers (configured peers plus peers with relations).
    fn peers(&self) -> Vec<String>;
    /// Re-reads the current environment for `peer`.
    fn environment(&self, peer: &str) -> PeerEnvironment;
}

/// Applies a received protocol 1.1 `relation.revoke` notification to local
/// durable state.
///
/// Returns `Some(deadline)` when the revocation captured in-flight leases that
/// must keep their SSH session alive until the monotonic grace deadline, or
/// `None` when the connection may be re-evaluated immediately.
pub trait RemoteRevocationHandler: Send + Sync {
    /// Applies one authenticated notification from `sender`.
    fn apply_remote_revoke(
        &self,
        sender: &str,
        revoke: &RelationRevoke,
    ) -> Option<std::time::Instant>;
}

/// Directory backed by the daemon configuration and enrollment store.
pub struct StorePeerDirectory {
    store: Arc<Mutex<EnrollmentStore>>,
    local_node_id: String,
    mode: NodeMode,
    configured: BTreeMap<String, Vec<SocketAddr>>,
}

impl StorePeerDirectory {
    /// Creates a store-backed directory for the local node.
    pub fn new(
        store: Arc<Mutex<EnrollmentStore>>,
        local_node_id: String,
        mode: NodeMode,
        configured: BTreeMap<String, Vec<SocketAddr>>,
    ) -> Self {
        Self {
            store,
            local_node_id,
            mode,
            configured,
        }
    }
}

impl PeerDirectory for StorePeerDirectory {
    fn peers(&self) -> Vec<String> {
        let mut peers: BTreeSet<String> = self.configured.keys().cloned().collect();
        if let Ok(mut store) = self.store.lock() {
            if let Ok(active) = store.active_relation_peers() {
                peers.extend(active);
            }
        }
        peers.into_iter().collect()
    }

    fn environment(&self, peer: &str) -> PeerEnvironment {
        let (has_active_grant, hints) = {
            let mut store = match self.store.lock() {
                Ok(store) => store,
                Err(_) => {
                    return PeerEnvironment {
                        mode: self.mode,
                        has_active_grant: false,
                        addresses: Vec::new(),
                        credential: None,
                    };
                }
            };
            let grant = store
                .relations_for(peer)
                .map(|relations| relations.iter().any(|record| record.state == "active"))
                .unwrap_or(false);
            let hints = store
                .peer_dial_hints(&self.local_node_id, peer)
                .unwrap_or_default();
            (grant, hints)
        };
        let mut addresses = self.configured.get(peer).cloned().unwrap_or_default();
        for text in &hints.addresses {
            if let Ok(address) = text.parse::<SocketAddr>() {
                if !addresses.contains(&address) {
                    addresses.push(address);
                }
            }
        }
        let credential = resolve_credential(&hints);
        PeerEnvironment {
            mode: self.mode,
            has_active_grant,
            addresses,
            credential,
        }
    }
}

fn resolve_credential(hints: &PeerDialHints) -> Option<DialCredential> {
    if let Some(key) = hints.public_key_openssh.as_deref() {
        let key = key.trim();
        if !key.is_empty() {
            if let Ok(parsed) = nexcab_transport::parse_public_key(key) {
                return Some(DialCredential::PublicKey(parsed));
            }
        }
    }
    if let Some(pin) = hints.fingerprint_pin.as_deref() {
        if pin.starts_with("SHA256:") {
            return Some(DialCredential::Fingerprint(pin.to_owned()));
        }
    }
    None
}

/// Why a dial or handshake attempt failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DialFailure {
    /// TCP or SSH transport failure before a Ready session.
    Transport,
    /// Bad peer pin, rejected authentication or invalid credential material.
    Rejected,
    /// Permanent protocol incompatibility (major version or below 1.1).
    Protocol,
    /// Handshake framing, identity or timeout failure.
    Handshake,
}

impl DialFailure {
    fn is_permanent(self) -> bool {
        matches!(self, Self::Rejected | Self::Protocol)
    }
}

/// Why a peer is not Ready.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OfflineReason {
    /// The manager or worker stopped.
    Stopped,
    /// Passive mode does not dial.
    PassiveOnly,
    /// No active relation exists for the peer.
    NoActiveGrant,
    /// No dial address is configured or recorded.
    MissingAddress,
    /// No bound public key or fingerprint is available for dialing.
    MissingCredential,
    /// Transport failure while dialing.
    DialFailed,
    /// Handshake failure after connect.
    HandshakeFailed,
    /// Peer credential was rejected or did not match the pin.
    CredentialRejected,
    /// Permanent protocol incompatibility; retries are suppressed.
    ProtocolIncompatible,
    /// No valid heartbeat within the node TTL.
    HeartbeatExpired,
    /// The peer closed the Ready session.
    SessionClosed,
}

/// Observable connection state of one peer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PeerConnectionState {
    /// Not connected; carries the reason.
    Offline(OfflineReason),
    /// An active dial attempt is in flight.
    Connecting,
    /// A Ready session exists.
    Ready {
        /// Current session generation.
        generation: u64,
        /// Whether the local side initiated the Ready session.
        initiated_by_local: bool,
    },
}

/// Snapshot of one peer's connection state and counters.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PeerStatus {
    /// Peer node id.
    pub peer_node_id: String,
    /// Connection state.
    pub state: PeerConnectionState,
    /// Number of dial attempts started since start.
    pub dial_attempts: u64,
    /// Last accepted heartbeat sequence of the current Ready session.
    pub last_heartbeat_seq: u64,
    /// Last scheduled retry delay, when a retry is queued.
    pub last_retry_delay: Option<Duration>,
    /// Address used by the most recent dial attempt.
    pub last_dial_address: Option<SocketAddr>,
}

/// One recorded peer transition for diagnostics and test evidence.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PeerTransition {
    /// Peer node id.
    pub peer_node_id: String,
    /// State after the transition.
    pub state: PeerConnectionState,
    /// Dial attempt counter after the transition.
    pub attempt: u64,
    /// Retry delay scheduled by this transition, if any.
    pub retry_delay: Option<Duration>,
    /// Dial address used by this attempt, if any.
    pub address: Option<SocketAddr>,
}

/// Result of offering a Ready session to the core.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReadyOutcome {
    /// Installed as the current Ready session.
    Accepted,
    /// Preferred session replaced the current one.
    Replaced {
        /// Generation of the closed previous session.
        old_generation: u64,
    },
    /// Current Ready session kept; the offered duplicate is closed.
    DuplicateKept {
        /// Generation of the kept session.
        current_generation: u64,
    },
    /// The core is stopped; the late session must be closed.
    Stopped,
}

/// Directive returned by [`PeerCore::plan`] for the worker to apply.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CoreDirective {
    /// Start one dial attempt now.
    pub dial: bool,
    /// Cancel the in-flight dial/handshake driver, if any.
    pub cancel_dial: bool,
    /// Close the current Ready session of this generation.
    pub close_generation: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ReadyRecord {
    generation: u64,
    initiated_by_local: bool,
    last_seq: u64,
    ttl_deadline: Instant,
}

/// Pure per-peer state machine: duplicate convergence, generation fence, TTL,
/// backoff and stop semantics without any I/O.
#[derive(Debug)]
pub struct PeerCore {
    local_node_id: String,
    peer_node_id: String,
    cfg: PeerRuntimeConfig,
    stopped: bool,
    permanent_failure: Option<OfflineReason>,
    ready: Option<ReadyRecord>,
    offline: OfflineReason,
    connecting: bool,
    attempt: u64,
    next_dial_at: Option<Instant>,
    dial_attempts: u64,
    last_retry_delay: Option<Duration>,
    last_dial_address: Option<SocketAddr>,
}

impl PeerCore {
    /// Creates a core for one peer.
    pub fn new(local_node_id: String, peer_node_id: String, cfg: PeerRuntimeConfig) -> Self {
        Self {
            local_node_id,
            peer_node_id,
            cfg: cfg.normalized(),
            stopped: false,
            permanent_failure: None,
            ready: None,
            offline: OfflineReason::NoActiveGrant,
            connecting: false,
            attempt: 0,
            next_dial_at: None,
            dial_attempts: 0,
            last_retry_delay: None,
            last_dial_address: None,
        }
    }

    /// Whether the core was stopped.
    pub fn is_stopped(&self) -> bool {
        self.stopped
    }

    /// Number of dial attempts started so far (used to rotate addresses).
    pub fn dial_attempts(&self) -> u64 {
        self.dial_attempts
    }

    /// Current generation of the Ready session, if any.
    pub fn current_generation(&self) -> Option<u64> {
        self.ready.as_ref().map(|ready| ready.generation)
    }

    /// Records the address used by the current dial attempt.
    pub fn set_dial_address(&mut self, address: SocketAddr) {
        self.last_dial_address = Some(address);
    }

    /// Returns whether a session initiated by `initiated_by_local` is the
    /// preferred one under the dual-active tiebreak.
    fn is_preferred(&self, initiated_by_local: bool) -> bool {
        if self.local_node_id.as_str() < self.peer_node_id.as_str() {
            initiated_by_local
        } else {
            !initiated_by_local
        }
    }

    /// Evaluates the environment and returns the next action for the worker.
    pub fn plan(&mut self, env: &PeerEnvironment, now: Instant) -> CoreDirective {
        let mut directive = CoreDirective::default();
        if self.stopped {
            return directive;
        }
        if !env.has_active_grant {
            self.next_dial_at = None;
            self.connecting = false;
            self.permanent_failure = None;
            directive.cancel_dial = true;
            if let Some(ready) = self.ready.take() {
                directive.close_generation = Some(ready.generation);
            }
            self.offline = OfflineReason::NoActiveGrant;
            return directive;
        }
        if self.ready.is_some() {
            return directive;
        }
        if env.mode == NodeMode::Passive {
            self.next_dial_at = None;
            self.connecting = false;
            self.last_retry_delay = None;
            directive.cancel_dial = true;
            self.offline = OfflineReason::PassiveOnly;
            return directive;
        }
        if let Some(reason) = &self.permanent_failure {
            self.next_dial_at = None;
            self.connecting = false;
            self.offline = reason.clone();
            return directive;
        }
        if env.addresses.is_empty() {
            self.next_dial_at = None;
            self.connecting = false;
            self.last_retry_delay = None;
            directive.cancel_dial = true;
            self.offline = OfflineReason::MissingAddress;
            return directive;
        }
        if env.credential.is_none() {
            self.next_dial_at = None;
            self.connecting = false;
            self.last_retry_delay = None;
            directive.cancel_dial = true;
            self.offline = OfflineReason::MissingCredential;
            return directive;
        }
        if self.connecting {
            return directive;
        }
        let due = match self.next_dial_at {
            Some(at) => at <= now,
            None => true,
        };
        if due {
            self.connecting = true;
            self.attempt = self.attempt.saturating_add(1);
            self.dial_attempts = self.dial_attempts.saturating_add(1);
            self.next_dial_at = None;
            self.last_retry_delay = None;
            directive.dial = true;
        }
        directive
    }

    /// Records a failed dial or handshake and schedules the next retry.
    pub fn on_dial_failed(&mut self, failure: DialFailure, now: Instant) {
        self.connecting = false;
        if self.ready.is_some() {
            // A concurrent accepted session won; a failed background dial must
            // not disturb backoff for the Ready session.
            return;
        }
        if failure.is_permanent() {
            let reason = match failure {
                DialFailure::Protocol => OfflineReason::ProtocolIncompatible,
                _ => OfflineReason::CredentialRejected,
            };
            self.permanent_failure = Some(reason.clone());
            self.offline = reason;
            self.next_dial_at = None;
            self.last_retry_delay = None;
            return;
        }
        self.offline = match failure {
            DialFailure::Transport => OfflineReason::DialFailed,
            _ => OfflineReason::HandshakeFailed,
        };
        self.schedule_retry(now);
    }

    fn schedule_retry(&mut self, now: Instant) {
        if self.attempt == 0 {
            self.attempt = 1;
        }
        let delay = self.backoff_delay(self.attempt);
        self.next_dial_at = Some(now + delay);
        self.last_retry_delay = Some(delay);
    }

    /// Computes the jittered retry delay for `attempt` (1-based).
    pub fn backoff_delay(&self, attempt: u64) -> Duration {
        let exponent = attempt.saturating_sub(1).min(MAX_BACKOFF_EXPONENT as u64) as u32;
        let factor = 1u32.checked_shl(exponent).unwrap_or(u32::MAX);
        let base = self
            .cfg
            .backoff_base
            .saturating_mul(factor)
            .min(self.cfg.backoff_max);
        if self.cfg.jitter_percent == 0 {
            return base;
        }
        let fraction = jitter_fraction(&self.peer_node_id, attempt, self.cfg.jitter_percent);
        let extra = base.saturating_mul(fraction as u32) / 100;
        base.saturating_add(extra).min(self.cfg.backoff_max)
    }

    /// Re-reads the environment after a refresh, clearing permanent failures
    /// and retrying immediately when no session is Ready.
    pub fn on_refresh(&mut self, now: Instant) {
        if self.stopped {
            return;
        }
        self.permanent_failure = None;
        self.attempt = 0;
        if self.ready.is_none() {
            self.next_dial_at = Some(now);
            self.last_retry_delay = None;
        }
    }

    /// Offers a freshly negotiated Ready session.
    pub fn on_ready(
        &mut self,
        generation: u64,
        initiated_by_local: bool,
        now: Instant,
    ) -> ReadyOutcome {
        if self.stopped {
            return ReadyOutcome::Stopped;
        }
        let new_record = ReadyRecord {
            generation,
            initiated_by_local,
            last_seq: 0,
            ttl_deadline: now + self.cfg.heartbeat_ttl,
        };
        match self.ready.as_ref() {
            None => {
                self.ready = Some(new_record);
                self.connecting = false;
                self.attempt = 0;
                self.next_dial_at = None;
                self.last_retry_delay = None;
                self.permanent_failure = None;
                ReadyOutcome::Accepted
            }
            Some(current) => {
                let new_preferred = self.is_preferred(initiated_by_local);
                let current_preferred = self.is_preferred(current.initiated_by_local);
                if new_preferred && !current_preferred {
                    let old_generation = current.generation;
                    self.ready = Some(new_record);
                    self.connecting = false;
                    self.attempt = 0;
                    self.next_dial_at = None;
                    self.last_retry_delay = None;
                    ReadyOutcome::Replaced { old_generation }
                } else {
                    let current_generation = current.generation;
                    self.connecting = false;
                    ReadyOutcome::DuplicateKept { current_generation }
                }
            }
        }
    }

    /// Returns whether a late Ready offer would be rejected because of stop.
    pub fn rejects_ready(&self) -> bool {
        self.stopped
    }

    /// Applies an incoming heartbeat. Returns `true` only for a strictly newer
    /// sequence of the current generation; duplicates, out-of-order and
    /// old-generation heartbeats never refresh the TTL.
    pub fn on_heartbeat(&mut self, generation: u64, seq: u64, now: Instant) -> bool {
        if self.stopped {
            return false;
        }
        let Some(ready) = self.ready.as_mut() else {
            return false;
        };
        if ready.generation != generation || seq <= ready.last_seq {
            return false;
        }
        ready.last_seq = seq;
        ready.ttl_deadline = now + self.cfg.heartbeat_ttl;
        true
    }

    /// Returns the next instant the worker must wake for TTL or retry timers.
    pub fn next_wake(&self) -> Option<Instant> {
        if self.stopped {
            return None;
        }
        match (&self.ready, self.next_dial_at) {
            (Some(ready), Some(dial)) => Some(ready.ttl_deadline.min(dial)),
            (Some(ready), None) => Some(ready.ttl_deadline),
            (None, Some(dial)) => Some(dial),
            (None, None) => None,
        }
    }

    /// Closes the current Ready session when its heartbeat TTL expired.
    pub fn on_ttl_expired(&mut self, now: Instant) -> Option<u64> {
        if self.stopped {
            return None;
        }
        let ready = self.ready.as_ref()?;
        if now < ready.ttl_deadline {
            return None;
        }
        let generation = ready.generation;
        self.ready = None;
        self.connecting = false;
        self.offline = OfflineReason::HeartbeatExpired;
        self.attempt = 0;
        self.schedule_retry(now);
        Some(generation)
    }

    /// Applies a session close event. Returns `true` when the closed session
    /// was the current Ready session.
    pub fn on_session_closed(&mut self, generation: u64, now: Instant) -> bool {
        if self.stopped {
            return false;
        }
        if self
            .ready
            .as_ref()
            .is_some_and(|ready| ready.generation == generation)
        {
            self.ready = None;
            self.connecting = false;
            self.offline = OfflineReason::SessionClosed;
            self.attempt = 0;
            self.schedule_retry(now);
            return true;
        }
        false
    }

    /// Marks the core stopped; returns the generation of the session that must
    /// be closed, if any.
    pub fn on_stop(&mut self) -> Option<u64> {
        self.stopped = true;
        self.connecting = false;
        self.next_dial_at = None;
        self.last_retry_delay = None;
        self.offline = OfflineReason::Stopped;
        self.ready.take().map(|ready| ready.generation)
    }

    /// Builds an observable snapshot of the peer state.
    pub fn status(&self) -> PeerStatus {
        let state = if let Some(ready) = &self.ready {
            PeerConnectionState::Ready {
                generation: ready.generation,
                initiated_by_local: ready.initiated_by_local,
            }
        } else if self.stopped {
            PeerConnectionState::Offline(OfflineReason::Stopped)
        } else if self.connecting {
            PeerConnectionState::Connecting
        } else {
            PeerConnectionState::Offline(self.offline.clone())
        };
        PeerStatus {
            peer_node_id: self.peer_node_id.clone(),
            state,
            dial_attempts: self.dial_attempts,
            last_heartbeat_seq: self.ready.as_ref().map(|r| r.last_seq).unwrap_or(0),
            last_retry_delay: self.last_retry_delay,
            last_dial_address: self.last_dial_address,
        }
    }

    /// Returns the last scheduling attempt number (1-based, 0 before dialing).
    pub fn attempt(&self) -> u64 {
        self.attempt
    }

    /// Returns a diagnostic label for the current state.
    pub fn state_label(&self) -> String {
        match &self.status().state {
            PeerConnectionState::Offline(reason) => format!("offline:{reason:?}"),
            PeerConnectionState::Connecting => "connecting".to_owned(),
            PeerConnectionState::Ready {
                generation,
                initiated_by_local,
            } => format!("ready:generation={generation}:local_initiated={initiated_by_local}"),
        }
    }
}

fn jitter_fraction(peer_id: &str, attempt: u64, jitter_percent: u32) -> u64 {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for byte in peer_id.as_bytes() {
        hash ^= *byte as u64;
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
    hash ^= attempt.wrapping_mul(0x9e37_79b9_7f4a_7c15);
    hash = hash.wrapping_mul(0xbf58_476d_1ce4_e5b9);
    hash ^= hash >> 31;
    hash % (u64::from(jitter_percent) + 1)
}

enum PeerCommand {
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
    /// Send one best-effort `relation.revoke` notification on the current
    /// Ready session control stream.
    NotifyRevoke {
        message: RelationRevoke,
    },
}

/// One request to open a service business stream on a Ready session.
struct InvokeOpenRequest {
    invoke: ServiceInvoke,
    reply: oneshot::Sender<Result<TransportStream, InvokeStreamError>>,
}

/// Why opening a service business stream failed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum InvokeStreamError {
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
struct RefreshSignal {
    requested: AtomicBool,
    notify: tokio::sync::Notify,
}

impl RefreshSignal {
    fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    fn request(&self) {
        self.requested.store(true, Ordering::SeqCst);
        self.notify.notify_one();
    }

    fn take(&self) -> bool {
        self.requested.swap(false, Ordering::SeqCst)
    }
}

#[derive(Clone)]
struct WorkerHandle {
    command: mpsc::Sender<PeerCommand>,
    refresh: Arc<RefreshSignal>,
}

#[derive(Debug)]
enum DriverEvent {
    Ready {
        io_id: u64,
        generation: u64,
        initiated_by_local: bool,
    },
    Heartbeat {
        io_id: u64,
        generation: u64,
        seq: u64,
    },
    SessionClosed {
        io_id: u64,
        generation: u64,
    },
    DialFailed {
        io_id: u64,
        failure: DialFailure,
    },
    AcceptFailed {
        io_id: u64,
    },
    /// A protocol 1.1 `relation.revoke` notification arrived on the current
    /// generation's control stream.
    RelationRevoke {
        generation: u64,
        sender: String,
        revoke: RelationRevoke,
    },
    /// A reconnect full directory response carried an owner version below the
    /// durable watermark; routing for the peer is blocked.
    DirectoryRollback {
        generation: u64,
        local_version: u64,
        received_version: u64,
    },
}

struct DriverSlot {
    close_tx: Option<mpsc::Sender<()>>,
    push_tx: Option<mpsc::Sender<()>>,
    invoke_tx: Option<mpsc::Sender<InvokeOpenRequest>>,
    revoke_tx: Option<mpsc::Sender<RelationRevoke>>,
    join: JoinHandle<()>,
    generation: Option<u64>,
}

struct Worker {
    peer_id: String,
    core: PeerCore,
    cfg: PeerRuntimeConfig,
    dispatcher: Arc<SessionDispatcher>,
    directory_sync: Option<Arc<DirectorySyncCoordinator>>,
    health: Option<Arc<HealthCoordinator>>,
    invoke: Option<Arc<InvocationCoordinator>>,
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
    fn spawn(
        handle: &tokio::runtime::Handle,
        local_node_id: String,
        peer_id: String,
        cfg: PeerRuntimeConfig,
        dispatcher: Arc<SessionDispatcher>,
        directory_sync: Option<Arc<DirectorySyncCoordinator>>,
        health: Option<Arc<HealthCoordinator>>,
        invoke: Option<Arc<InvocationCoordinator>>,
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
        if self.drivers.values().any(|slot| slot.generation.is_none()) && self.dial_io.is_some() {
            return;
        }
        let Some(credential) = env.credential.clone() else {
            return;
        };
        if env.addresses.is_empty() {
            return;
        }
        let index = (self.core.dial_attempts().saturating_sub(1) as usize) % env.addresses.len();
        let address = env.addresses[index];
        self.core.set_dial_address(address);

        let io_id = self.next_io_id;
        self.next_io_id += 1;
        let (close_tx, close_rx) = mpsc::channel(1);
        let (push_tx, push_rx) = mpsc::channel(8);
        let (invoke_tx, invoke_rx) = mpsc::channel(8);
        let (revoke_tx, revoke_rx) = mpsc::channel(8);
        let dispatcher = Arc::clone(&self.dispatcher);
        let directory_sync = self.directory_sync.clone();
        let health = self.health.clone();
        let invoke = self.invoke.clone();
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
                events_tx,
                close_rx,
                push_rx,
                invoke_rx,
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
                revoke_tx: Some(revoke_tx),
                join,
                generation: None,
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
        let (revoke_tx, revoke_rx) = mpsc::channel(8);
        let dispatcher = Arc::clone(&self.dispatcher);
        let directory_sync = self.directory_sync.clone();
        let health = self.health.clone();
        let invoke = self.invoke.clone();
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
                events_tx,
                close_rx,
                push_rx,
                invoke_rx,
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
                revoke_tx: Some(revoke_tx),
                join,
                generation: None,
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
                let outcome = self.core.on_ready(generation, initiated_by_local, now);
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

fn offline_reason_label(reason: &OfflineReason) -> &'static str {
    match reason {
        OfflineReason::Stopped => "stopped",
        OfflineReason::PassiveOnly => "passive_only",
        OfflineReason::NoActiveGrant => "no_active_grant",
        OfflineReason::MissingAddress => "missing_address",
        OfflineReason::MissingCredential => "missing_credential",
        OfflineReason::DialFailed => "dial_failed",
        OfflineReason::HandshakeFailed => "handshake_failed",
        OfflineReason::CredentialRejected => "credential_rejected",
        OfflineReason::ProtocolIncompatible => "protocol_incompatible",
        OfflineReason::HeartbeatExpired => "heartbeat_expired",
        OfflineReason::SessionClosed => "session_closed",
    }
}

fn describe_peer_state(state: &PeerConnectionState) -> String {
    match state {
        PeerConnectionState::Offline(reason) => {
            format!("offline:{}", offline_reason_label(reason))
        }
        PeerConnectionState::Connecting => "connecting".to_owned(),
        PeerConnectionState::Ready {
            generation,
            initiated_by_local,
        } => format!("ready generation={generation} initiated_by_local={initiated_by_local}"),
    }
}

fn peer_transition_line(peer_id: &str, status: &PeerStatus, attempt: u64) -> String {
    let retry = status
        .last_retry_delay
        .map(|delay| delay.as_millis().to_string())
        .unwrap_or_else(|| "-".to_owned());
    let address = status
        .last_dial_address
        .map(|address| address.to_string())
        .unwrap_or_else(|| "-".to_owned());
    format!(
        "peer {} state={} attempt={} dial_attempts={} retry_ms={} address={} last_heartbeat_seq={}",
        peer_id,
        describe_peer_state(&status.state),
        attempt,
        status.dial_attempts,
        retry,
        address,
        status.last_heartbeat_seq
    )
}

fn classify_transport_error(error: &nexcab_transport::TransportError) -> DialFailure {
    use nexcab_transport::TransportError as E;
    match error {
        E::PinMismatch
        | E::AuthenticationRejected
        | E::InvalidInput(_)
        | E::Key(_)
        | E::UnsupportedKeyAlgorithm => DialFailure::Rejected,
        E::Io(_) | E::Ssh(_) | E::HandshakeTimeout | E::HandshakeFailed | E::SessionClosed => {
            DialFailure::Transport
        }
    }
}

fn classify_session_error(error: &crate::session::SessionError) -> DialFailure {
    use crate::session::SessionError as E;
    match error {
        E::Version(nexcab_protocol::version::VersionError::IncompatibleMajor { .. })
        | E::UnsupportedProtocol { .. } => DialFailure::Protocol,
        E::Transport(inner) => classify_transport_error(inner),
        _ => DialFailure::Handshake,
    }
}

#[allow(clippy::too_many_arguments)]
async fn run_dial_driver(
    io_id: u64,
    address: SocketAddr,
    credential: DialCredential,
    local_key: NodeKeypair,
    dispatcher: Arc<SessionDispatcher>,
    directory_sync: Option<Arc<DirectorySyncCoordinator>>,
    health: Option<Arc<HealthCoordinator>>,
    invoke: Option<Arc<InvocationCoordinator>>,
    events_tx: mpsc::Sender<DriverEvent>,
    mut close_rx: mpsc::Receiver<()>,
    push_rx: mpsc::Receiver<()>,
    invoke_rx: mpsc::Receiver<InvokeOpenRequest>,
    revoke_rx: mpsc::Receiver<RelationRevoke>,
    heartbeat_interval: Duration,
) {
    let handshake_timeout = dispatcher.config().handshake_timeout;
    let dial_future = async {
        let result: Result<TransportSession, DialFailure> = match credential {
            DialCredential::PublicKey(key) => {
                let config = ClientConfig::new(local_key.private_key().clone(), key)
                    .with_handshake_timeout(handshake_timeout);
                dial(address, config)
                    .await
                    .map_err(|error| classify_transport_error(&error))
            }
            DialCredential::Fingerprint(fingerprint) => {
                match ClientConfig::with_fingerprint(local_key.private_key().clone(), &fingerprint)
                {
                    Ok(config) => dial(address, config.with_handshake_timeout(handshake_timeout))
                        .await
                        .map_err(|error| classify_transport_error(&error)),
                    Err(_) => Err(DialFailure::Rejected),
                }
            }
        };
        result
    };
    let session = tokio::select! {
        result = dial_future => match result {
            Ok(session) => session,
            Err(failure) => {
                let _ = events_tx.send(DriverEvent::DialFailed { io_id, failure }).await;
                return;
            }
        },
        _ = close_rx.recv() => return,
    };
    let dispatched = tokio::select! {
        result = dispatcher.dial(session) => result,
        _ = close_rx.recv() => return,
    };
    match dispatched {
        Ok(dispatched) => {
            run_ready_session(
                io_id,
                true,
                dispatched,
                directory_sync,
                health,
                invoke,
                events_tx,
                close_rx,
                push_rx,
                invoke_rx,
                revoke_rx,
                heartbeat_interval,
            )
            .await;
        }
        Err(error) => {
            let _ = events_tx
                .send(DriverEvent::DialFailed {
                    io_id,
                    failure: classify_session_error(&error),
                })
                .await;
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn run_accept_driver(
    io_id: u64,
    session: TransportSession,
    dispatcher: Arc<SessionDispatcher>,
    directory_sync: Option<Arc<DirectorySyncCoordinator>>,
    health: Option<Arc<HealthCoordinator>>,
    invoke: Option<Arc<InvocationCoordinator>>,
    events_tx: mpsc::Sender<DriverEvent>,
    mut close_rx: mpsc::Receiver<()>,
    push_rx: mpsc::Receiver<()>,
    invoke_rx: mpsc::Receiver<InvokeOpenRequest>,
    revoke_rx: mpsc::Receiver<RelationRevoke>,
    heartbeat_interval: Duration,
) {
    let dispatched = tokio::select! {
        result = dispatcher.accept(session) => result,
        _ = close_rx.recv() => return,
    };
    match dispatched {
        Ok(dispatched) => {
            run_ready_session(
                io_id,
                false,
                dispatched,
                directory_sync,
                health,
                invoke,
                events_tx,
                close_rx,
                push_rx,
                invoke_rx,
                revoke_rx,
                heartbeat_interval,
            )
            .await;
        }
        Err(_) => {
            let _ = events_tx.send(DriverEvent::AcceptFailed { io_id }).await;
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn run_ready_session(
    io_id: u64,
    initiated_by_local: bool,
    mut dispatched: DispatchedSession,
    directory_sync: Option<Arc<DirectorySyncCoordinator>>,
    health: Option<Arc<HealthCoordinator>>,
    invoke: Option<Arc<InvocationCoordinator>>,
    events_tx: mpsc::Sender<DriverEvent>,
    mut close_rx: mpsc::Receiver<()>,
    mut push_rx: mpsc::Receiver<()>,
    mut invoke_rx: mpsc::Receiver<InvokeOpenRequest>,
    mut revoke_rx: mpsc::Receiver<RelationRevoke>,
    heartbeat_interval: Duration,
) {
    let mut inbound_invocations: JoinSet<()> = JoinSet::new();
    let generation = dispatched.ready().generation;
    let peer_id = dispatched.ready().peer.node_id().to_owned();
    if events_tx
        .send(DriverEvent::Ready {
            io_id,
            generation,
            initiated_by_local,
        })
        .await
        .is_err()
    {
        let _ = dispatched.close().await;
        return;
    }
    if close_rx.is_closed() {
        let _ = dispatched.close().await;
        return;
    }
    let mut send_seq: u64 = 0;
    let mut next_heartbeat = tokio::time::Instant::now() + heartbeat_interval;
    let health_interval = health
        .as_ref()
        .map(|coordinator| coordinator.report_interval())
        .unwrap_or(heartbeat_interval);
    let mut next_health_report = tokio::time::Instant::now();
    let mut health_sequence: (u64, u64) = (0, 0);
    let mut pull_handle: Option<tokio::task::JoinHandle<()>> = None;
    if let Some(coordinator) = &directory_sync {
        coordinator.on_session_ready(&peer_id, generation);
        // Every Ready session (including reconnects at a new generation) pulls
        // a full snapshot for an active outbound grant. The pull runs in its
        // own task so the event loop keeps serving the peer's `directory.sync`
        // requests concurrently; with mutual authorization both sides would
        // otherwise block waiting for each other until the pull deadline.
        pull_handle =
            spawn_directory_pull(&dispatched, coordinator, &peer_id, generation, &events_tx).await;
    }
    if let Some(coordinator) = &health {
        coordinator.on_session_ready(&peer_id, generation);
    }
    if let Some(coordinator) = &invoke {
        coordinator.on_session_ready(&peer_id, generation);
    }
    loop {
        tokio::select! {
            _ = close_rx.recv() => {
                if let Some(coordinator) = &directory_sync {
                    coordinator.on_session_closed(&peer_id, generation);
                }
                if let Some(coordinator) = &health {
                    coordinator.on_session_closed(&peer_id, generation);
                }
                if let Some(coordinator) = &invoke {
                    coordinator.on_session_closed(&peer_id, generation);
                }
                inbound_invocations.abort_all();
                while inbound_invocations.join_next().await.is_some() {}
                if let Some(handle) = pull_handle.take() {
                    handle.abort();
                }
                let _ = dispatched.close().await;
                return;
            }
            _ = tokio::time::sleep_until(next_heartbeat) => {
                send_seq = send_seq.saturating_add(1);
                if dispatched.send_heartbeat(send_seq).await.is_err() {
                    if let Some(coordinator) = &directory_sync {
                        coordinator.on_session_closed(&peer_id, generation);
                    }
                    if let Some(coordinator) = &health {
                        coordinator.on_session_closed(&peer_id, generation);
                    }
                    if let Some(coordinator) = &invoke {
                        coordinator.on_session_closed(&peer_id, generation);
                    }
                    inbound_invocations.abort_all();
                    while inbound_invocations.join_next().await.is_some() {}
                    if let Some(handle) = pull_handle.take() {
                        handle.abort();
                    }
                    let _ = dispatched.close().await;
                    let _ = events_tx
                        .send(DriverEvent::SessionClosed { io_id, generation })
                        .await;
                    return;
                }
                next_heartbeat = tokio::time::Instant::now() + heartbeat_interval;
            }
            _ = wait_push(&mut push_rx), if directory_sync.is_some() => {
                if let Some(coordinator) = &directory_sync {
                    push_directory_snapshot(&dispatched, coordinator, &peer_id).await;
                }
            }
            _ = tokio::time::sleep_until(next_health_report), if health.is_some() => {
                if let (Some(directory), Some(health_coordinator)) = (&directory_sync, &health) {
                    send_health_report(
                        &dispatched,
                        directory,
                        health_coordinator,
                        &peer_id,
                        &mut health_sequence,
                    )
                    .await;
                }
                next_health_report = tokio::time::Instant::now() + health_interval;
            }
            Some(request) = invoke_rx.recv() => {
                let result = dispatched
                    .open_business_stream(&request.invoke)
                    .await
                    .map_err(|error| InvokeStreamError::Session(error.to_string()));
                let _ = request.reply.send(result);
            }
            Some(message) = revoke_rx.recv() => {
                let _ = dispatched.send_relation_revoke(&message).await;
            }
            _ = inbound_invocations.join_next(), if !inbound_invocations.is_empty() => {}
            event = dispatched.next_event() => {
                match event {
                    SessionEvent::Heartbeat { generation: event_generation, seq, .. } => {
                        let _ = events_tx
                            .send(DriverEvent::Heartbeat {
                                io_id,
                                generation: event_generation,
                                seq,
                            })
                            .await;
                    }
                    SessionEvent::BusinessStream {
                        generation: event_generation,
                        peer_node_id: _,
                        invoke: invoke_metadata,
                        stream,
                    } => {
                        if let Some(coordinator) = &invoke {
                            if event_generation == generation {
                                let coordinator = Arc::clone(coordinator);
                                let peer_id = peer_id.clone();
                                inbound_invocations.spawn(async move {
                                    coordinator
                                        .serve_inbound(
                                            peer_id,
                                            event_generation,
                                            invoke_metadata,
                                            *stream,
                                        )
                                        .await;
                                });
                            }
                        } else {
                            drop(stream);
                        }
                    }
                    SessionEvent::DirectorySyncStream {
                        generation: event_generation,
                        peer_node_id,
                        grant_id,
                        mut stream,
                    } => {
                        // Serve an authorized inbound full directory snapshot on
                        // the same stream; violating streams are closed only.
                        if let Some(coordinator) = &directory_sync {
                            if event_generation == generation {
                                if let Ok(update) = coordinator.serve_directory_sync(
                                    &peer_node_id,
                                    event_generation,
                                    &grant_id,
                                ) {
                                    let _ = write_node_message(
                                        &mut stream,
                                        &NodeMessage::DirectoryUpdate(update),
                                    )
                                    .await;
                                }
                            }
                        }
                        let _ = stream.shutdown().await;
                    }
                    SessionEvent::DirectoryUpdateStream {
                        generation: event_generation,
                        peer_node_id,
                        update,
                        mut stream,
                    } => {
                        if let Some(coordinator) = &directory_sync {
                            if event_generation == generation {
                                if let Some(grant_id) = update.grant_id.as_deref() {
                                    // Pushed snapshots use the push delivery
                                    // route so same-generation out-of-order
                                    // older pushes are ignored without raising
                                    // a rollback alarm.
                                    let _ = coordinator.apply_push(
                                        &peer_node_id,
                                        event_generation,
                                        grant_id,
                                        &update,
                                    );
                                }
                            }
                        }
                        let _ = stream.shutdown().await;
                    }
                    SessionEvent::HealthReportStream {
                        generation: event_generation,
                        peer_node_id,
                        report,
                        mut stream,
                    } => {
                        if event_generation == generation {
                            if let (Some(directory), Some(health_coordinator)) =
                                (&directory_sync, &health)
                            {
                                let outcome = health_coordinator.apply_report_at(
                                    &peer_node_id,
                                    event_generation,
                                    report.grant_id.as_deref(),
                                    &report,
                                    monotonic_now_ms(),
                                    wall_clock_ms(),
                                );
                                if matches!(outcome, Ok(ReportOutcome::FutureVersion { .. })) {
                                    // A future directory version triggers an
                                    // authorised full pull and never overwrites
                                    // health.
                                    if let Some(handle) = pull_handle.take() {
                                        handle.abort();
                                    }
                                    pull_handle = spawn_directory_pull(
                                        &dispatched,
                                        directory,
                                        &peer_node_id,
                                        event_generation,
                                        &events_tx,
                                    )
                                    .await;
                                }
                            }
                        }
                        let _ = stream.shutdown().await;
                    }
                    SessionEvent::RelationRevoke {
                        generation: event_generation,
                        peer_node_id,
                        revoke,
                    } => {
                        if event_generation == generation {
                            let _ = events_tx
                                .send(DriverEvent::RelationRevoke {
                                    generation: event_generation,
                                    sender: peer_node_id,
                                    revoke,
                                })
                                .await;
                        }
                    }
                    SessionEvent::Closed { .. } => {
                        if let Some(coordinator) = &directory_sync {
                            coordinator.on_session_closed(&peer_id, generation);
                        }
                        if let Some(coordinator) = &health {
                            coordinator.on_session_closed(&peer_id, generation);
                        }
                        if let Some(coordinator) = &invoke {
                            coordinator.on_session_closed(&peer_id, generation);
                        }
                        inbound_invocations.abort_all();
                        while inbound_invocations.join_next().await.is_some() {}
                        if let Some(handle) = pull_handle.take() {
                            handle.abort();
                        }
                        let _ = events_tx
                            .send(DriverEvent::SessionClosed { io_id, generation })
                            .await;
                        return;
                    }
                }
            }
        }
    }
}

async fn wait_push(push_rx: &mut mpsc::Receiver<()>) {
    let _ = push_rx.recv().await;
}

/// Spawns an authorised full directory pull for the current Ready generation.
///
/// Used on Ready and when a health report advertises a future directory
/// version; the pull response is applied through the generation-fenced
/// `apply_snapshot` path.
async fn spawn_directory_pull(
    dispatched: &DispatchedSession,
    coordinator: &Arc<DirectorySyncCoordinator>,
    peer_id: &str,
    generation: u64,
    events_tx: &mpsc::Sender<DriverEvent>,
) -> Option<tokio::task::JoinHandle<()>> {
    let grant_id = coordinator.active_outbound_grant(peer_id).ok().flatten()?;
    let mut stream = dispatched
        .open_directory_sync_stream(&grant_id)
        .await
        .ok()?;
    let coord = Arc::clone(coordinator);
    let peer = peer_id.to_owned();
    let events = events_tx.clone();
    Some(tokio::spawn(async move {
        let deadline = tokio::time::Instant::now() + DIRECTORY_SYNC_TIMEOUT;
        let response = tokio::time::timeout_at(deadline, read_node_message(&mut stream)).await;
        let _ = stream.shutdown().await;
        let Ok(Ok(Some((NodeMessage::DirectoryUpdate(update), _)))) = response else {
            return;
        };
        if let Ok(ApplyOutcome::OwnerRollback {
            local_version,
            received_version,
            ..
        }) = coord.apply_snapshot(&peer, generation, &grant_id, &update)
        {
            let _ = events
                .send(DriverEvent::DirectoryRollback {
                    generation,
                    local_version,
                    received_version,
                })
                .await;
        }
    }))
}

/// Sends one owner health report to an authorised direct consumer.
///
/// The report binds to the current publication version and the active inbound
/// grant for `peer_id`; `report_seq` strictly increases within one generation
/// and directory version and resets when the version changes.
async fn send_health_report(
    dispatched: &DispatchedSession,
    directory_sync: &DirectorySyncCoordinator,
    health: &HealthCoordinator,
    peer_id: &str,
    sequence: &mut (u64, u64),
) {
    if !directory_sync.publication_available() {
        return;
    }
    let Ok(Some(grant_id)) = directory_sync.active_inbound_grant(peer_id) else {
        return;
    };
    let Ok(Some(publication)) = directory_sync.local_publication() else {
        return;
    };
    let version = publication.snapshot.version;
    if sequence.0 != version {
        *sequence = (version, 0);
    }
    sequence.1 = sequence.1.saturating_add(1);
    let entry_ids: Vec<String> = publication
        .snapshot
        .entries
        .iter()
        .map(|entry| entry.service.entry_id.clone())
        .collect();
    let report = health.build_report(
        directory_sync.local_node_id(),
        version,
        &grant_id,
        sequence.1,
        &entry_ids,
    );
    if let Ok(mut stream) = dispatched.open_health_report_stream(&report).await {
        let _ = stream.flush().await;
        let _ = stream.shutdown().await;
    }
}

/// Pushes the current local publication to the peer as a full snapshot bound
/// to the active inbound grant.
///
/// Called after a new publication version is persisted; the consumer applies it
/// only on the current generation with a matching outbound grant.
async fn push_directory_snapshot(
    dispatched: &DispatchedSession,
    coordinator: &DirectorySyncCoordinator,
    peer_id: &str,
) {
    if !coordinator.publication_available() {
        return;
    }
    let Ok(Some(grant_id)) = coordinator.active_inbound_grant(peer_id) else {
        return;
    };
    let Ok(Some(publication)) = coordinator.local_publication() else {
        return;
    };
    let mut update = publication.snapshot;
    update.grant_id = Some(grant_id);
    let Ok(mut stream) = dispatched.open_directory_update_stream(&update).await else {
        return;
    };
    let _ = stream.flush().await;
    let _ = stream.shutdown().await;
}

/// Sanitized operator diagnostic for an owner directory version rollback.
///
/// Contains only the peer node id and the two versions: no grant ids, tokens,
/// service upstream addresses or private service details.
fn directory_rollback_line(peer_id: &str, local_version: u64, received_version: u64) -> String {
    format!(
        "peer {peer_id} directory_version_rollback local_watermark={local_version} received={received_version} action=manual_recovery_required cached_projection=offline_unroutable"
    )
}

#[derive(Default)]
struct ManagerState {
    stopped: bool,
    workers: BTreeMap<String, WorkerHandle>,
    joins: BTreeMap<String, JoinHandle<()>>,
}

struct ManagerInner {
    local_node_id: String,
    local_key: NodeKeypair,
    dispatcher: Arc<SessionDispatcher>,
    directory_sync: Option<Arc<DirectorySyncCoordinator>>,
    health: Option<Arc<HealthCoordinator>>,
    invoke: Mutex<Option<std::sync::Weak<InvocationCoordinator>>>,
    revocation: Mutex<Option<Arc<dyn RemoteRevocationHandler>>>,
    directory: Arc<dyn PeerDirectory>,
    cfg: PeerRuntimeConfig,
    log_sink: Option<PeerLogSink>,
    handle: tokio::runtime::Handle,
    state: Mutex<ManagerState>,
    /// Shared stop gate: set before workers are cleared and senders dropped.
    stop_gate: Arc<Mutex<bool>>,
    statuses: Arc<Mutex<BTreeMap<String, PeerStatus>>>,
    transitions: Arc<Mutex<VecDeque<PeerTransition>>>,
}

/// Handle to the per-peer connection workers.
#[derive(Clone)]
pub struct PeerManager {
    inner: Arc<ManagerInner>,
}

impl std::fmt::Debug for PeerManager {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("PeerManager")
            .field("local_node_id", &self.inner.local_node_id)
            .field(
                "stopped",
                &self
                    .inner
                    .state
                    .lock()
                    .map(|state| state.stopped)
                    .unwrap_or(true),
            )
            .finish_non_exhaustive()
    }
}

impl PeerManager {
    /// Creates a peer manager bound to the current tokio runtime.
    ///
    /// Must be called from within a tokio runtime context.
    pub fn new(
        local_node_id: String,
        local_key: NodeKeypair,
        dispatcher: Arc<SessionDispatcher>,
        directory: Arc<dyn PeerDirectory>,
        cfg: PeerRuntimeConfig,
        log_sink: Option<PeerLogSink>,
    ) -> Self {
        Self::new_with_directory_sync(
            local_node_id,
            local_key,
            dispatcher,
            directory,
            cfg,
            log_sink,
            None,
        )
    }

    /// Creates a peer manager that also drives directory synchronisation.
    ///
    /// When `directory_sync` is present, every Ready session registers its
    /// generation, pulls a full snapshot for an active outbound grant and
    /// serves authorized inbound `directory.sync` requests.
    #[allow(clippy::too_many_arguments)]
    pub fn new_with_directory_sync(
        local_node_id: String,
        local_key: NodeKeypair,
        dispatcher: Arc<SessionDispatcher>,
        directory: Arc<dyn PeerDirectory>,
        cfg: PeerRuntimeConfig,
        log_sink: Option<PeerLogSink>,
        directory_sync: Option<Arc<DirectorySyncCoordinator>>,
    ) -> Self {
        Self::new_with_coordinators(
            local_node_id,
            local_key,
            dispatcher,
            directory,
            cfg,
            log_sink,
            directory_sync,
            None,
        )
    }

    /// Creates a peer manager with directory synchronisation and display-only
    /// health reporting attached.
    #[allow(clippy::too_many_arguments)]
    pub fn new_with_coordinators(
        local_node_id: String,
        local_key: NodeKeypair,
        dispatcher: Arc<SessionDispatcher>,
        directory: Arc<dyn PeerDirectory>,
        cfg: PeerRuntimeConfig,
        log_sink: Option<PeerLogSink>,
        directory_sync: Option<Arc<DirectorySyncCoordinator>>,
        health: Option<Arc<HealthCoordinator>>,
    ) -> Self {
        let handle = tokio::runtime::Handle::current();
        let inner = Arc::new(ManagerInner {
            local_node_id,
            local_key,
            dispatcher,
            directory_sync: directory_sync.clone(),
            health,
            invoke: Mutex::new(None),
            revocation: Mutex::new(None),
            directory,
            cfg: cfg.normalized(),
            log_sink,
            handle,
            state: Mutex::new(ManagerState::default()),
            stop_gate: Arc::new(Mutex::new(false)),
            statuses: Arc::new(Mutex::new(BTreeMap::new())),
            transitions: Arc::new(Mutex::new(VecDeque::new())),
        });
        if let Some(coordinator) = directory_sync {
            let weak = Arc::downgrade(&inner);
            coordinator.subscribe(Arc::new(move |_published| {
                if let Some(inner) = weak.upgrade() {
                    if let Ok(state) = inner.state.lock() {
                        for handle in state.workers.values() {
                            let _ = handle.command.try_send(PeerCommand::PushDirectory);
                        }
                    }
                }
            }));
        }
        Self { inner }
    }

    /// Spawns workers for all peers currently known to the directory.
    pub fn start(&self) {
        for peer in self.inner.directory.peers() {
            self.ensure_worker(&peer);
        }
    }

    fn ensure_worker(&self, peer: &str) -> Option<WorkerHandle> {
        // The stopped check, worker creation and join registration all happen
        // under the same state lock that shutdown takes, so a worker cannot be
        // created after shutdown has cleared the manager.
        let mut state = self.inner.state.lock().expect("peer state");
        if state.stopped {
            return None;
        }
        if let Some(handle) = state.workers.get(peer) {
            return Some(handle.clone());
        }
        if peer.len() != 64
            || !peer
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
        {
            return None;
        }
        let (cmd_tx, cmd_rx) = mpsc::channel(8);
        let refresh = RefreshSignal::new();
        let join = Worker::spawn(
            &self.inner.handle,
            self.inner.local_node_id.clone(),
            peer.to_owned(),
            self.inner.cfg.clone(),
            Arc::clone(&self.inner.dispatcher),
            self.inner.directory_sync.clone(),
            self.inner.health.clone(),
            self.inner
                .invoke
                .lock()
                .ok()
                .and_then(|slot| slot.as_ref().and_then(|weak| weak.upgrade())),
            self.inner
                .revocation
                .lock()
                .ok()
                .and_then(|slot| slot.clone()),
            self.inner.local_key.clone(),
            Arc::clone(&self.inner.directory),
            Arc::clone(&self.inner.statuses),
            Arc::clone(&self.inner.transitions),
            self.inner.log_sink.clone(),
            Arc::clone(&refresh),
            Arc::clone(&self.inner.stop_gate),
            cmd_rx,
        );
        let handle = WorkerHandle {
            command: cmd_tx,
            refresh,
        };
        state.workers.insert(peer.to_owned(), handle.clone());
        state.joins.insert(peer.to_owned(), join);
        Some(handle)
    }

    /// Route one accepted passive Ready session to its peer worker.
    ///
    /// A session for an unknown peer or arriving after shutdown is closed.
    pub async fn offer_accepted(&self, session: TransportSession) {
        let peer = session.peer().node_id().to_owned();
        let Some(handle) = self.ensure_worker(&peer) else {
            let _ = session.disconnect().await;
            return;
        };
        if let Err(error) = handle.command.send(PeerCommand::Accepted(session)).await {
            if let PeerCommand::Accepted(session) = error.0 {
                let _ = session.disconnect().await;
            }
        }
    }

    /// Re-reads relations and configuration for `peer` and re-evaluates its
    /// connection state (for example after link, unlink or config change).
    ///
    /// Explicit refreshes are coalesced through a sticky wake-up signal, so
    /// they remain guaranteed even when the ordinary command queue is full.
    pub fn refresh_peer(&self, peer: &str) {
        if let Some(handle) = self.ensure_worker(peer) {
            handle.refresh.request();
        }
    }

    /// Requests a connection evaluation; concurrent callers share the single
    /// worker and its single retry task.
    ///
    /// Ordinary requests never clear a permanent failure, reset the backoff
    /// attempt counter or dial before the scheduled retry deadline. Use
    /// [`PeerManager::refresh_peer`] only for explicit relation or
    /// configuration changes.
    pub fn ensure_connected(&self, peer: &str) {
        if let Some(handle) = self.ensure_worker(peer) {
            let _ = handle.command.try_send(PeerCommand::EnsureConnected);
        }
    }

    /// Attaches the remote revocation handler applied to received
    /// `relation.revoke` notifications.
    pub fn attach_revocation_handler(&self, handler: Arc<dyn RemoteRevocationHandler>) {
        if let Ok(mut slot) = self.inner.revocation.lock() {
            *slot = Some(handler);
        }
    }

    /// Sends one best-effort protocol 1.1 `relation.revoke` notification to
    /// `peer` on its current Ready session control stream.
    pub fn notify_relation_revoke(&self, peer: &str, message: RelationRevoke) {
        let handle = self
            .inner
            .state
            .lock()
            .ok()
            .and_then(|state| state.workers.get(peer).cloned());
        if let Some(handle) = handle {
            let _ = handle
                .command
                .try_send(PeerCommand::NotifyRevoke { message });
        }
    }

    /// Attaches the invocation coordinator used for inbound business streams
    /// and entry-side outbound service channels.
    ///
    /// Must be called before [`PeerManager::start`] so new workers inherit it.
    pub fn attach_invocation(&self, coordinator: Arc<InvocationCoordinator>) {
        if let Ok(mut slot) = self.inner.invoke.lock() {
            *slot = Some(Arc::downgrade(&coordinator));
        }
        for handle in self
            .inner
            .state
            .lock()
            .map(|state| state.workers.values().cloned().collect::<Vec<_>>())
            .unwrap_or_default()
        {
            let _ = handle.command.try_send(PeerCommand::EnsureConnected);
        }
    }

    /// Returns the current Ready session generation of one peer, if any.
    pub fn current_generation(&self, peer: &str) -> Option<u64> {
        match self.status(peer)?.state {
            PeerConnectionState::Ready { generation, .. } => Some(generation),
            _ => None,
        }
    }

    /// Opens one business stream carrying `service.invoke` on the current
    /// Ready session of `peer` at the expected generation.
    pub async fn open_invoke_stream(
        &self,
        peer: &str,
        generation: u64,
        invoke: ServiceInvoke,
    ) -> Result<TransportStream, InvokeStreamError> {
        let Some(handle) = self.ensure_worker(peer) else {
            return Err(InvokeStreamError::Unavailable);
        };
        let (reply_tx, reply_rx) = oneshot::channel();
        handle
            .command
            .send(PeerCommand::OpenInvoke {
                generation,
                request: InvokeOpenRequest {
                    invoke,
                    reply: reply_tx,
                },
            })
            .await
            .map_err(|_| InvokeStreamError::Unavailable)?;
        reply_rx.await.map_err(|_| InvokeStreamError::Unavailable)?
    }

    /// Returns the observable status of one peer.
    pub fn status(&self, peer: &str) -> Option<PeerStatus> {
        self.inner
            .statuses
            .lock()
            .ok()
            .and_then(|statuses| statuses.get(peer).cloned())
    }

    /// Returns all known peer statuses sorted by peer node id.
    pub fn statuses(&self) -> Vec<PeerStatus> {
        self.inner
            .statuses
            .lock()
            .map(|statuses| statuses.values().cloned().collect())
            .unwrap_or_default()
    }

    /// Returns the recorded peer transitions (bounded ring buffer).
    pub fn transitions(&self) -> Vec<PeerTransition> {
        self.inner
            .transitions
            .lock()
            .map(|records| records.iter().cloned().collect())
            .unwrap_or_default()
    }

    /// Stops all workers, cancels dialing/backoff/handshakes and joins tasks.
    ///
    /// After this returns, no new dial or reconnection is started and any late
    /// accepted session is closed by [`PeerManager::offer_accepted`].
    pub async fn shutdown(&self) {
        // Set the worker stop gate first. Workers hold this gate for each
        // synchronous evaluation, so after this point no pending refresh, due
        // backoff retry or queued command can start a new dial attempt.
        {
            let mut stopped = self.inner.stop_gate.lock().expect("stop gate");
            *stopped = true;
        }
        let (workers, joins) = {
            let mut state = self.inner.state.lock().expect("peer state");
            state.stopped = true;
            let workers: Vec<(String, WorkerHandle)> =
                std::mem::take(&mut state.workers).into_iter().collect();
            let joins: Vec<(String, JoinHandle<()>)> =
                std::mem::take(&mut state.joins).into_iter().collect();
            (workers, joins)
        };
        // Dropping the command senders wakes every worker so it observes the
        // stop gate and exits.
        drop(workers);
        let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
        for (_, join) in joins {
            let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
            if remaining.is_zero() || tokio::time::timeout(remaining, join).await.is_err() {
                break;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::NodeMode;
    use tokio::time::Instant;

    fn fast_config() -> PeerRuntimeConfig {
        PeerRuntimeConfig {
            heartbeat_interval: Duration::from_millis(10),
            heartbeat_ttl: Duration::from_millis(50),
            backoff_base: Duration::from_millis(10),
            backoff_max: Duration::from_millis(40),
            jitter_percent: 0,
        }
    }

    fn env(mode: NodeMode, grant: bool, addresses: usize, credential: bool) -> PeerEnvironment {
        PeerEnvironment {
            mode,
            has_active_grant: grant,
            addresses: (0..addresses)
                .map(|index| SocketAddr::from(([127, 0, 0, 1], 39200 + index as u16)))
                .collect(),
            credential: if credential {
                Some(DialCredential::Fingerprint("SHA256:test".to_owned()))
            } else {
                None
            },
        }
    }

    fn make_core(local: &str, peer: &str, cfg: PeerRuntimeConfig) -> PeerCore {
        PeerCore::new(local.to_owned(), peer.to_owned(), cfg)
    }

    #[test]
    fn store_directory_reads_enrollment_hints_and_gates_dialing_on_active_relation() {
        let temp = tempfile::tempdir().expect("tempdir");
        let path = temp.path().join("nexcab.sqlite");
        let store = EnrollmentStore::open(&path).expect("open store");
        let local = "a".repeat(64);
        let peer = "b".repeat(64);
        {
            let connection = rusqlite::Connection::open(&path).expect("sqlite");
            connection
                .execute(
                    "INSERT INTO peers (node_id, key, name, addresses) VALUES (?1, '', '', ?2)",
                    rusqlite::params![peer, "192.168.1.10:5022"],
                )
                .expect("insert peer");
            connection
                .execute(
                    "INSERT INTO enrollment_operations (id, applicant, applicant_key, state, mode, grants, result, created_at, updated_at) \
                     VALUES ('op1', ?1, 'key', 'committed', 'outbound', '[]', ?2, 1, 1)",
                    rusqlite::params![
                        local,
                        format!(
                            "issuer={peer}\nissuer_key=\naddress=192.168.1.20:5023\npin=SHA256:abcdef\nmode=outbound\n"
                        )
                    ],
                )
                .expect("insert operation");
            connection
                .execute(
                    "INSERT INTO relations (peer, direction, state, epoch, grant_id, operation_id) \
                     VALUES (?1, 'outbound', 'active', 1, 'g1', 'op1')",
                    rusqlite::params![peer],
                )
                .expect("insert relation");
        }
        let store = Arc::new(Mutex::new(store));
        let directory = StorePeerDirectory::new(
            Arc::clone(&store),
            local.clone(),
            NodeMode::Active,
            BTreeMap::new(),
        );
        let env = directory.environment(&peer);
        assert!(env.has_active_grant);
        assert_eq!(
            env.addresses,
            vec![
                "192.168.1.10:5022".parse::<SocketAddr>().unwrap(),
                "192.168.1.20:5023".parse::<SocketAddr>().unwrap(),
            ]
        );
        assert!(
            matches!(&env.credential, Some(DialCredential::Fingerprint(pin)) if pin == "SHA256:abcdef")
        );
        assert_eq!(directory.peers(), vec![peer.clone()]);
        assert!(
            make_core(&local, &peer, fast_config())
                .plan(&env, Instant::now())
                .dial
        );

        // Revoking the relation removes the grant and suppresses dialing even
        // though the configured/enrollment hints remain readable.
        {
            let connection = rusqlite::Connection::open(&path).expect("sqlite update");
            connection
                .execute(
                    "UPDATE relations SET state = 'revoked' WHERE peer = ?1",
                    rusqlite::params![peer],
                )
                .expect("revoke relation");
        }
        drop(store);
        let env = directory.environment(&peer);
        assert!(!env.has_active_grant);
        assert!(directory.peers().is_empty());
        assert!(
            !make_core(&local, &peer, fast_config())
                .plan(&env, Instant::now())
                .dial
        );
    }

    #[test]
    fn passive_mode_never_dials_and_reports_reason() {
        let mut core = make_core(
            "a".repeat(64).as_str(),
            "b".repeat(64).as_str(),
            fast_config(),
        );
        let now = Instant::now();
        let directive = core.plan(&env(NodeMode::Passive, true, 1, true), now);
        assert!(!directive.dial);
        assert_eq!(
            core.status().state,
            PeerConnectionState::Offline(OfflineReason::PassiveOnly)
        );
        assert_eq!(core.status().dial_attempts, 0);
        assert!(core.next_wake().is_none());
    }

    #[test]
    fn missing_inputs_are_reported_explicitly() {
        let local = "a".repeat(64);
        let peer = "b".repeat(64);
        let now = Instant::now();
        let mut core = make_core(&local, &peer, fast_config());
        core.plan(&env(NodeMode::Active, false, 1, true), now);
        assert_eq!(
            core.status().state,
            PeerConnectionState::Offline(OfflineReason::NoActiveGrant)
        );
        core.plan(&env(NodeMode::Active, true, 0, true), now);
        assert_eq!(
            core.status().state,
            PeerConnectionState::Offline(OfflineReason::MissingAddress)
        );
        core.plan(&env(NodeMode::Active, true, 1, false), now);
        assert_eq!(
            core.status().state,
            PeerConnectionState::Offline(OfflineReason::MissingCredential)
        );
        let directive = core.plan(&env(NodeMode::Active, true, 1, true), now);
        assert!(directive.dial);
    }

    #[test]
    fn backoff_schedule_is_capped_and_jittered_within_bounds() {
        let cfg = PeerRuntimeConfig {
            backoff_base: Duration::from_secs(1),
            backoff_max: Duration::from_secs(30),
            jitter_percent: 0,
            ..PeerRuntimeConfig::default()
        };
        let core = make_core("aa", "bb", cfg.clone());
        let expected = [1u64, 2, 4, 8, 16, 30, 30];
        for (index, seconds) in expected.iter().enumerate() {
            let attempt = index as u64 + 1;
            assert_eq!(
                core.backoff_delay(attempt),
                Duration::from_secs(*seconds),
                "attempt {attempt}"
            );
        }
        let jittered = make_core(
            "aa",
            "bb",
            PeerRuntimeConfig {
                jitter_percent: 20,
                ..cfg
            },
        );
        for attempt in 1..=8u64 {
            let delay = jittered.backoff_delay(attempt);
            let exponent = attempt.saturating_sub(1).min(5) as u32;
            let base = Duration::from_secs(1)
                .saturating_mul(1u32 << exponent)
                .min(Duration::from_secs(30));
            assert!(delay >= base, "attempt {attempt}: {delay:?} < {base:?}");
            assert!(delay <= base.saturating_mul(120) / 100 + Duration::from_nanos(1));
            assert!(
                delay <= Duration::from_secs(30),
                "attempt {attempt}: {delay:?}"
            );
        }
        // Jitter is deterministic per peer and attempt.
        assert_eq!(
            jittered.backoff_delay(3),
            make_core_with_jitter().backoff_delay(3)
        );
    }

    fn make_core_with_jitter() -> PeerCore {
        let cfg = PeerRuntimeConfig {
            backoff_base: Duration::from_secs(1),
            backoff_max: Duration::from_secs(30),
            jitter_percent: 20,
            ..PeerRuntimeConfig::default()
        };
        make_core("aa", "bb", cfg)
    }

    #[test]
    fn concurrent_plan_calls_coalesce_into_one_dial_and_retry_sequence() {
        let local = "a".repeat(64);
        let peer = "b".repeat(64);
        let now = Instant::now();
        let mut core = make_core(&local, &peer, fast_config());
        let ready = env(NodeMode::Active, true, 1, true);
        assert!(core.plan(&ready, now).dial);
        assert_eq!(core.status().dial_attempts, 1);
        assert_eq!(core.status().state, PeerConnectionState::Connecting);
        for _ in 0..10 {
            assert!(!core.plan(&ready, now).dial);
        }
        assert_eq!(core.status().dial_attempts, 1);
        core.on_dial_failed(DialFailure::Transport, now);
        let retry = core.next_wake().expect("retry queued");
        assert_eq!(retry - now, Duration::from_millis(10));
        assert!(!core.plan(&ready, now).dial);
        assert!(core.plan(&ready, retry).dial);
        assert_eq!(core.status().dial_attempts, 2);
        core.on_dial_failed(DialFailure::Handshake, retry);
        let second = core.next_wake().expect("second retry");
        assert_eq!(second - retry, Duration::from_millis(20));
        assert!(core.plan(&ready, second).dial);
        core.on_dial_failed(DialFailure::Transport, second);
        let third = core.next_wake().expect("third retry");
        assert_eq!(third - second, Duration::from_millis(40));
    }

    #[test]
    fn permanent_failures_stop_retries_until_refresh() {
        let local = "a".repeat(64);
        let peer = "b".repeat(64);
        let now = Instant::now();
        let mut core = make_core(&local, &peer, fast_config());
        let ready = env(NodeMode::Active, true, 1, true);
        assert!(core.plan(&ready, now).dial);
        core.on_dial_failed(DialFailure::Protocol, now);
        assert_eq!(
            core.status().state,
            PeerConnectionState::Offline(OfflineReason::ProtocolIncompatible)
        );
        assert!(core.next_wake().is_none());
        assert!(!core.plan(&ready, now + Duration::from_secs(60)).dial);
        core.on_refresh(now);
        assert!(core.plan(&ready, now).dial);
        assert_eq!(core.status().dial_attempts, 2);
        core.on_dial_failed(DialFailure::Rejected, now);
        assert_eq!(
            core.status().state,
            PeerConnectionState::Offline(OfflineReason::CredentialRejected)
        );
        assert!(!core.plan(&ready, now + Duration::from_secs(60)).dial);
    }

    #[test]
    fn same_direction_duplicate_keeps_already_ready_session() {
        let local = "a".repeat(64);
        let peer = "b".repeat(64);
        let now = Instant::now();
        let mut core = make_core(&local, &peer, fast_config());
        assert_eq!(core.on_ready(1, false, now), ReadyOutcome::Accepted);
        assert_eq!(core.current_generation(), Some(1));
        assert_eq!(
            core.on_ready(2, false, now),
            ReadyOutcome::DuplicateKept {
                current_generation: 1
            }
        );
        assert_eq!(core.current_generation(), Some(1));
        // Old/new generation heartbeat isolation.
        assert!(!core.on_heartbeat(2, 1, now));
        assert!(core.on_heartbeat(1, 1, now));
        assert!(!core.on_heartbeat(1, 1, now));
    }

    #[test]
    fn dual_active_prefers_session_initiated_by_smaller_node_id() {
        let now = Instant::now();
        // Local node is smaller: its own dial is preferred.
        let small = "1".repeat(64);
        let large = "f".repeat(64);
        let mut local_small = make_core(&small, &large, fast_config());
        assert_eq!(local_small.on_ready(1, false, now), ReadyOutcome::Accepted);
        assert_eq!(
            local_small.on_ready(2, true, now),
            ReadyOutcome::Replaced { old_generation: 1 }
        );
        assert_eq!(local_small.current_generation(), Some(2));
        assert_eq!(
            local_small.on_ready(3, false, now),
            ReadyOutcome::DuplicateKept {
                current_generation: 2
            }
        );

        // Local node is larger: the peer-initiated session is preferred.
        let mut local_large = make_core(&large, &small, fast_config());
        assert_eq!(local_large.on_ready(1, true, now), ReadyOutcome::Accepted);
        assert_eq!(
            local_large.on_ready(2, false, now),
            ReadyOutcome::Replaced { old_generation: 1 }
        );
        assert_eq!(local_large.current_generation(), Some(2));
        assert_eq!(
            local_large.on_ready(3, true, now),
            ReadyOutcome::DuplicateKept {
                current_generation: 2
            }
        );
    }

    #[test]
    fn old_generation_events_are_isolated_after_replacement() {
        let local = "1".repeat(64);
        let peer = "f".repeat(64);
        let now = Instant::now();
        let mut core = make_core(&local, &peer, fast_config());
        assert_eq!(core.on_ready(1, false, now), ReadyOutcome::Accepted);
        assert_eq!(
            core.on_ready(2, true, now),
            ReadyOutcome::Replaced { old_generation: 1 }
        );
        // Heartbeats and closes from generation 1 cannot refresh or clear 2.
        assert!(!core.on_heartbeat(1, 5, now));
        assert!(!core.on_session_closed(1, now));
        assert_eq!(core.current_generation(), Some(2));
        assert_eq!(core.status().last_heartbeat_seq, 0);
        let deadline = core.next_wake().expect("ttl timer for generation 2");
        assert_eq!(deadline - now, Duration::from_millis(50));
    }

    #[test]
    fn heartbeat_requires_strictly_increasing_sequence_of_current_generation() {
        let local = "a".repeat(64);
        let peer = "b".repeat(64);
        let now = Instant::now();
        let mut core = make_core(&local, &peer, fast_config());
        assert!(!core.on_heartbeat(1, 1, now));
        assert_eq!(core.on_ready(1, true, now), ReadyOutcome::Accepted);
        assert!(core.on_heartbeat(1, 1, now));
        assert_eq!(core.status().last_heartbeat_seq, 1);
        assert!(!core.on_heartbeat(1, 1, now));
        assert!(!core.on_heartbeat(1, 0, now));
        let later = now + Duration::from_millis(30);
        assert!(core.on_heartbeat(1, 2, later));
        assert_eq!(core.next_wake().unwrap() - later, Duration::from_millis(50));
        assert!(!core.on_heartbeat(2, 3, later));
        assert_eq!(core.status().last_heartbeat_seq, 2);
    }

    #[test]
    fn ttl_expiry_closes_session_and_schedules_reconnect() {
        let local = "a".repeat(64);
        let peer = "b".repeat(64);
        let now = Instant::now();
        let mut core = make_core(&local, &peer, fast_config());
        assert_eq!(core.on_ready(7, true, now), ReadyOutcome::Accepted);
        let deadline = now + Duration::from_millis(50);
        assert!(
            core.on_ttl_expired(deadline - Duration::from_millis(1))
                .is_none()
        );
        assert_eq!(core.on_ttl_expired(deadline), Some(7));
        assert_eq!(core.current_generation(), None);
        assert_eq!(
            core.status().state,
            PeerConnectionState::Offline(OfflineReason::HeartbeatExpired)
        );
        let retry = core.next_wake().expect("retry scheduled");
        assert_eq!(retry, deadline + Duration::from_millis(10));
        let env = env(NodeMode::Active, true, 1, true);
        assert!(!core.plan(&env, deadline).dial);
        assert!(core.plan(&env, retry).dial);
        assert_eq!(core.status().dial_attempts, 1);
    }

    #[test]
    fn stop_cancels_backoff_and_rejects_late_ready() {
        let local = "a".repeat(64);
        let peer = "b".repeat(64);
        let now = Instant::now();
        let mut core = make_core(&local, &peer, fast_config());
        let env = env(NodeMode::Active, true, 1, true);
        assert!(core.plan(&env, now).dial);
        assert_eq!(core.on_stop(), None);
        assert_eq!(
            core.status().state,
            PeerConnectionState::Offline(OfflineReason::Stopped)
        );
        assert!(core.next_wake().is_none());
        assert!(!core.plan(&env, now + Duration::from_secs(10)).dial);
        assert_eq!(core.status().dial_attempts, 1);
        // A late Ready arriving after stop must be rejected.
        assert_eq!(core.on_ready(9, true, now), ReadyOutcome::Stopped);
        assert_eq!(core.current_generation(), None);
        assert!(!core.on_heartbeat(9, 1, now));

        // Stopping a Ready session reports the generation to close.
        let mut ready_core = make_core(
            "a".repeat(64).as_str(),
            "b".repeat(64).as_str(),
            fast_config(),
        );
        assert_eq!(ready_core.on_ready(3, true, now), ReadyOutcome::Accepted);
        assert_eq!(ready_core.on_stop(), Some(3));
        assert_eq!(ready_core.current_generation(), None);
    }

    #[test]
    fn revocation_closes_ready_session_and_suppresses_reconnect() {
        let local = "a".repeat(64);
        let peer = "b".repeat(64);
        let now = Instant::now();
        let mut core = make_core(&local, &peer, fast_config());
        let active = env(NodeMode::Active, true, 1, true);
        assert_eq!(core.on_ready(4, true, now), ReadyOutcome::Accepted);
        let revoked = env(NodeMode::Active, false, 1, true);
        let directive = core.plan(&revoked, now);
        assert_eq!(directive.close_generation, Some(4));
        assert!(!directive.dial);
        assert_eq!(
            core.status().state,
            PeerConnectionState::Offline(OfflineReason::NoActiveGrant)
        );
        assert!(core.next_wake().is_none());
        // While revoked no retry is scheduled; a later re-grant dials again.
        assert!(!core.plan(&revoked, now + Duration::from_secs(60)).dial);
        assert_eq!(core.status().dial_attempts, 0);
        assert!(core.plan(&active, now + Duration::from_secs(60)).dial);
        assert_eq!(core.status().dial_attempts, 1);
    }

    #[test]
    fn session_close_schedules_retry_and_ignores_stale_generation() {
        let local = "a".repeat(64);
        let peer = "b".repeat(64);
        let now = Instant::now();
        let mut core = make_core(&local, &peer, fast_config());
        assert_eq!(core.on_ready(5, true, now), ReadyOutcome::Accepted);
        assert!(!core.on_session_closed(4, now));
        assert_eq!(core.current_generation(), Some(5));
        assert!(core.on_session_closed(5, now));
        assert_eq!(core.current_generation(), None);
        assert_eq!(
            core.status().state,
            PeerConnectionState::Offline(OfflineReason::SessionClosed)
        );
        let retry = core.next_wake().expect("retry scheduled");
        assert_eq!(retry - now, Duration::from_millis(10));
        let active = env(NodeMode::Active, true, 1, true);
        assert!(core.plan(&active, retry).dial);
    }
}
