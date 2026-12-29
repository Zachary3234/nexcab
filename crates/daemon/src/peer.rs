//! CAB-011 peer connection state machine.
//!
//! One worker task manages each peer: it derives dial eligibility from the
//! current relations and effective dial addresses, dials with exponential backoff,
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

mod config;
mod directory;
mod driver;
mod manager;
mod session;
mod state;
mod sync;
mod worker;

pub use config::{
    DEFAULT_BACKOFF_BASE, DEFAULT_BACKOFF_MAX, DEFAULT_HEARTBEAT_INTERVAL, DEFAULT_HEARTBEAT_TTL,
    DEFAULT_JITTER_PERCENT, PeerLogSink, PeerRuntimeConfig,
};
pub use directory::{
    DialCredential, PeerDirectory, PeerEnvironment, RemoteRevocationHandler, StorePeerDirectory,
    effective_dial_addresses,
};
pub use manager::PeerManager;
pub use state::{
    CoreDirective, DialFailure, OfflineReason, PeerConnectionState, PeerCore, PeerStatus,
    PeerTransition, ReadyOutcome,
};
pub use worker::{InvokeStreamError, OpenStreamError};
