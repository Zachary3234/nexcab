//! Peer connection timing, retry policy, and logging configuration.

use std::sync::Arc;
use std::time::Duration;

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
pub(super) const MAX_BACKOFF_EXPONENT: u32 = 30;

/// Bound on stored peer transition records.
pub(super) const MAX_TRANSITION_RECORDS: usize = 256;

/// Deadline for one full directory snapshot pull on a Ready session.
pub(super) const DIRECTORY_SYNC_TIMEOUT: Duration = Duration::from_secs(10);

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
    pub(super) fn normalized(mut self) -> Self {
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
