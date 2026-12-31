//! Pure per-peer connection state machine and diagnostic formatting.

use std::net::SocketAddr;
use std::time::Duration;

use tokio::time::Instant;

use crate::config::NodeMode;

use super::config::{MAX_BACKOFF_EXPONENT, PeerRuntimeConfig};
use super::directory::PeerEnvironment;

/// Why a dial or handshake attempt failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DialFailure {
    /// TCP or SSH transport failure before a Ready session.
    Transport,
    /// Bad peer pin, rejected authentication or invalid credential material.
    Rejected,
    /// Permanent observed protocol incompatibility (outer envelope, framing,
    /// version, identity, capability or ready disagreement).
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
    /// No effective dial address is available.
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
    /// Last effective dial list and its explicit policy.
    dial_addresses: Vec<SocketAddr>,
    address_policy: Option<Vec<SocketAddr>>,
}

/// Pure per-peer state machine: duplicate convergence, generation fence, TTL,
/// backoff and stop semantics without any I/O.
#[derive(Debug)]
pub struct PeerCore {
    local_node_id: String,
    peer_node_id: String,
    cfg: PeerRuntimeConfig,
    stopped: bool,
    mode: NodeMode,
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
            mode: NodeMode::Active,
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
        self.plan_with_address_policy(env, Some(&env.addresses), false, now)
    }

    pub(super) fn plan_with_address_policy(
        &mut self,
        env: &PeerEnvironment,
        address_policy: Option<&[SocketAddr]>,
        startup_dial: bool,
        now: Instant,
    ) -> CoreDirective {
        let mut directive = CoreDirective::default();
        if self.stopped {
            return directive;
        }
        self.mode = env.mode;
        if self.mode == NodeMode::Startup {
            self.next_dial_at = None;
            self.last_retry_delay = None;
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
        if let Some(ready) = &mut self.ready {
            if ready.dial_addresses == env.addresses
                || ready.address_policy.as_deref() == address_policy
            {
                // Enrollment hints affect future dials, not this authenticated session.
                ready.dial_addresses.clone_from(&env.addresses);
                ready.address_policy = address_policy.map(<[SocketAddr]>::to_vec);
                return directive;
            }
            // An explicit policy changed the effective targets.
            let generation = ready.generation;
            self.ready = None;
            self.connecting = false;
            self.attempt = 0;
            self.next_dial_at = None;
            self.last_retry_delay = None;
            self.offline = OfflineReason::SessionClosed;
            directive.close_generation = Some(generation);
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
            // A dial or handshake against an address that is no longer part of
            // the effective list is cancelled so the new target is dialed
            // immediately instead of waiting for the stale attempt to fail.
            let stale_dial = self
                .last_dial_address
                .is_some_and(|address| !env.addresses.contains(&address));
            if !stale_dial {
                return directive;
            }
            self.connecting = false;
            directive.cancel_dial = true;
        }
        if env.mode == NodeMode::Startup && !startup_dial {
            if matches!(
                self.offline,
                OfflineReason::NoActiveGrant
                    | OfflineReason::MissingAddress
                    | OfflineReason::MissingCredential
            ) {
                self.offline = OfflineReason::PassiveOnly;
            }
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

    /// Records a failed dial or handshake and schedules retries in active mode.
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
        if self.mode == NodeMode::Startup {
            return;
        }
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

    /// Resets active retry state after an explicit environment refresh.
    pub fn on_refresh(&mut self, now: Instant) {
        if self.stopped || self.mode == NodeMode::Startup {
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
    ///
    /// `dial_addresses` is the effective dial address list the session was
    /// established under; a later change of that list invalidates the session.
    pub fn on_ready(
        &mut self,
        generation: u64,
        initiated_by_local: bool,
        dial_addresses: Vec<SocketAddr>,
        now: Instant,
    ) -> ReadyOutcome {
        let address_policy = Some(dial_addresses.clone());
        self.on_ready_with_address_policy(
            generation,
            initiated_by_local,
            (dial_addresses, address_policy),
            now,
        )
    }

    pub(super) fn on_ready_with_address_policy(
        &mut self,
        generation: u64,
        initiated_by_local: bool,
        (dial_addresses, address_policy): (Vec<SocketAddr>, Option<Vec<SocketAddr>>),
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
            dial_addresses,
            address_policy,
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

pub(super) fn peer_transition_line(peer_id: &str, status: &PeerStatus, attempt: u64) -> String {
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

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{Arc, Mutex};

    use crate::config::NodeMode;
    use crate::enrollment::EnrollmentStore;
    use crate::peer::directory::{
        DialCredential, PeerDirectory, PeerEnvironment, StorePeerDirectory,
    };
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
        let local = "a".repeat(64);
        crate::storage::create_database(&path, &local).expect("create database");
        let store = EnrollmentStore::open(&path).expect("open store");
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
        let directory =
            StorePeerDirectory::new(Arc::clone(&store), local.clone(), NodeMode::Active);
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
        // though the enrollment hints remain readable.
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
    fn startup_dial_failure_preserves_diagnosis_without_scheduling_retry() {
        let now = Instant::now();
        let current = env(NodeMode::Startup, true, 2, true);
        let first = current.addresses[0];
        for (failure, reason) in [
            (DialFailure::Transport, OfflineReason::DialFailed),
            (DialFailure::Rejected, OfflineReason::CredentialRejected),
            (DialFailure::Protocol, OfflineReason::ProtocolIncompatible),
        ] {
            let mut core = make_core("a", "b", fast_config());
            core.on_refresh(now + Duration::from_millis(1));
            assert!(
                core.plan_with_address_policy(&current, None, true, now)
                    .dial
            );
            core.set_dial_address(first);
            let in_flight = core.plan(&current, now);
            assert!(!in_flight.dial);
            assert!(!in_flight.cancel_dial);
            core.on_dial_failed(failure, now);
            let later = now + Duration::from_secs(30);
            core.on_refresh(later);
            assert!(!core.plan(&current, later).dial);
            assert_eq!(core.status().state, PeerConnectionState::Offline(reason));
            assert_eq!(core.status().dial_attempts, 1);
            assert!(core.next_wake().is_none());
        }
    }

    #[test]
    fn startup_dial_requires_current_inputs_and_is_cancelled_without_replacement() {
        let now = Instant::now();
        let current = env(NodeMode::Startup, true, 1, true);
        let first = current.addresses[0];
        let mut changed = current.clone();
        changed.addresses[0].set_port(first.port() + 1);
        for unavailable in [
            env(NodeMode::Startup, false, 1, true),
            env(NodeMode::Startup, true, 0, true),
            env(NodeMode::Startup, true, 1, false),
        ] {
            let mut core = make_core("a", "b", fast_config());
            assert!(
                !core
                    .plan_with_address_policy(&unavailable, None, true, now)
                    .dial
            );
            core.on_refresh(now);
            assert!(!core.plan(&current, now).dial);
            assert_eq!(core.status().dial_attempts, 0);
        }
        let mut refreshed = make_core("a", "b", fast_config());
        refreshed.on_refresh(now);
        assert!(!refreshed.plan(&changed, now).dial);
        for invalidated in [env(NodeMode::Startup, false, 1, true), changed] {
            let mut core = make_core("a", "b", fast_config());
            assert!(
                core.plan_with_address_policy(&current, None, true, now)
                    .dial
            );
            core.set_dial_address(first);
            let directive = core.plan(&invalidated, now);
            assert!(directive.cancel_dial);
            assert!(!directive.dial);
            assert_eq!(core.status().dial_attempts, 1);
            assert!(core.next_wake().is_none());
        }
    }

    #[test]
    fn startup_dial_reuses_ready_arbitration_and_disconnect_has_no_retry() {
        let now = Instant::now();
        let current = env(NodeMode::Startup, true, 1, true);
        let address = current.addresses[0];
        let mut core = make_core("a", "b", fast_config());
        assert!(
            core.plan_with_address_policy(&current, Some(&current.addresses), true, now)
                .dial
        );
        core.set_dial_address(address);
        assert_eq!(
            core.on_ready(1, false, current.addresses.clone(), now),
            ReadyOutcome::Accepted
        );
        assert_eq!(
            core.on_ready(2, true, current.addresses.clone(), now),
            ReadyOutcome::Replaced { old_generation: 1 }
        );
        assert!(!core.on_session_closed(1, now));
        assert!(core.on_session_closed(2, now));
        assert!(core.next_wake().is_none());
        assert!(!core.plan(&current, now).dial);
        assert_eq!(core.status().dial_attempts, 1);

        core.on_stop();
        assert_eq!(
            core.on_ready(3, false, current.addresses, now),
            ReadyOutcome::Stopped
        );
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
        assert_eq!(
            core.on_ready(1, false, Vec::new(), now),
            ReadyOutcome::Accepted
        );
        assert_eq!(core.current_generation(), Some(1));
        assert_eq!(
            core.on_ready(2, false, Vec::new(), now),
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
        assert_eq!(
            local_small.on_ready(1, false, Vec::new(), now),
            ReadyOutcome::Accepted
        );
        assert_eq!(
            local_small.on_ready(2, true, Vec::new(), now),
            ReadyOutcome::Replaced { old_generation: 1 }
        );
        assert_eq!(local_small.current_generation(), Some(2));
        assert_eq!(
            local_small.on_ready(3, false, Vec::new(), now),
            ReadyOutcome::DuplicateKept {
                current_generation: 2
            }
        );

        // Local node is larger: the peer-initiated session is preferred.
        let mut local_large = make_core(&large, &small, fast_config());
        assert_eq!(
            local_large.on_ready(1, true, Vec::new(), now),
            ReadyOutcome::Accepted
        );
        assert_eq!(
            local_large.on_ready(2, false, Vec::new(), now),
            ReadyOutcome::Replaced { old_generation: 1 }
        );
        assert_eq!(local_large.current_generation(), Some(2));
        assert_eq!(
            local_large.on_ready(3, true, Vec::new(), now),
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
        assert_eq!(
            core.on_ready(1, false, Vec::new(), now),
            ReadyOutcome::Accepted
        );
        assert_eq!(
            core.on_ready(2, true, Vec::new(), now),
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
        assert_eq!(
            core.on_ready(1, true, Vec::new(), now),
            ReadyOutcome::Accepted
        );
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
        assert_eq!(
            core.on_ready(7, true, Vec::new(), now),
            ReadyOutcome::Accepted
        );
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
        assert_eq!(
            core.on_ready(9, true, Vec::new(), now),
            ReadyOutcome::Stopped
        );
        assert_eq!(core.current_generation(), None);
        assert!(!core.on_heartbeat(9, 1, now));

        // Stopping a Ready session reports the generation to close.
        let mut ready_core = make_core(
            "a".repeat(64).as_str(),
            "b".repeat(64).as_str(),
            fast_config(),
        );
        assert_eq!(
            ready_core.on_ready(3, true, Vec::new(), now),
            ReadyOutcome::Accepted
        );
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
        assert_eq!(
            core.on_ready(4, true, active.addresses.clone(), now),
            ReadyOutcome::Accepted
        );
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
    fn address_change_invalidates_ready_session_and_dials_new_target() {
        let local = "a".repeat(64);
        let peer = "b".repeat(64);
        let now = Instant::now();
        let mut core = make_core(&local, &peer, fast_config());
        let original = env(NodeMode::Active, true, 1, true);
        assert_eq!(
            core.on_ready(1, true, original.addresses.clone(), now),
            ReadyOutcome::Accepted
        );
        // An unchanged address list keeps the Ready session.
        let unchanged = core.plan(&original, now);
        assert_eq!(unchanged.close_generation, None);
        assert!(!unchanged.dial);
        assert_eq!(core.current_generation(), Some(1));

        // A changed address list invalidates the old session and starts a new
        // dial immediately instead of waiting for the old connection to fail.
        let moved = PeerEnvironment {
            addresses: vec!["127.0.0.1:39300".parse().unwrap()],
            ..original.clone()
        };
        let directive = core.plan(&moved, now);
        assert_eq!(directive.close_generation, Some(1));
        assert!(directive.dial);
        assert_eq!(core.current_generation(), None);
        assert_eq!(core.status().dial_attempts, 1);
        assert_eq!(core.status().state, PeerConnectionState::Connecting);
        // The replaced generation can no longer refresh or close anything.
        assert!(!core.on_heartbeat(1, 1, now));
        assert!(!core.on_session_closed(1, now));

        core.set_dial_address("127.0.0.1:39300".parse().unwrap());
        // An unchanged list leaves the in-flight dial alone.
        let settled = core.plan(&moved, now);
        assert!(!settled.dial);
        assert!(!settled.cancel_dial);
        assert_eq!(core.status().dial_attempts, 1);

        // Dropping the in-flight dial target cancels it and re-dials at once.
        let moved_again = PeerEnvironment {
            addresses: vec!["127.0.0.1:39400".parse().unwrap()],
            ..moved
        };
        let directive = core.plan(&moved_again, now);
        assert!(directive.cancel_dial);
        assert!(directive.dial);
        assert_eq!(directive.close_generation, None);
        assert_eq!(core.status().dial_attempts, 2);
    }

    #[test]
    fn enrollment_hints_update_baseline_without_retiring_ready_session() {
        let now = Instant::now();
        let mut core = make_core("local", "peer", fast_config());
        let mut env = env(NodeMode::Active, true, 1, true);
        core.on_ready_with_address_policy(1, true, (env.addresses.clone(), None), now);
        env.addresses.push("127.0.0.1:39300".parse().unwrap());
        assert_eq!(
            core.plan_with_address_policy(&env, None, false, now)
                .close_generation,
            None
        );

        // Setting an override with an unchanged list records the explicit
        // policy, allowing a later explicit reorder or clear to take effect.
        assert_eq!(
            core.plan_with_address_policy(&env, Some(&env.addresses), false, now)
                .close_generation,
            None,
        );
        env.addresses.reverse();
        assert_eq!(
            core.plan_with_address_policy(&env, Some(&env.addresses), false, now)
                .close_generation,
            Some(1),
        );
        core.on_ready_with_address_policy(
            2,
            true,
            (env.addresses.clone(), Some(env.addresses.clone())),
            now,
        );
        env.addresses.pop();
        let clear = core.plan_with_address_policy(&env, None, false, now);
        assert_eq!(clear.close_generation, Some(2));
        assert!(clear.dial);
    }

    #[test]
    fn session_close_schedules_retry_and_ignores_stale_generation() {
        let local = "a".repeat(64);
        let peer = "b".repeat(64);
        let now = Instant::now();
        let mut core = make_core(&local, &peer, fast_config());
        assert_eq!(
            core.on_ready(5, true, Vec::new(), now),
            ReadyOutcome::Accepted
        );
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
