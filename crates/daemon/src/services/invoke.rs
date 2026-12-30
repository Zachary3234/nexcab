//! CAB-014 cross-node HTTP invocation coordinator.
//!
//! The entry node routes `/node:{node_ref}/api/{path...}` requests to the
//! owner node over one SSH business channel per invocation. The owner node
//! independently re-verifies the active inbound grant, the shared registered
//! entry and the session generation, returns a one-time `service.accept` or
//! `service.reject` reply, and then serves raw HTTP/1.1 bytes on the same
//! channel.
//!
//! Invariants:
//! - Admission re-checks the current inbound `(grant_id, epoch)`, the current
//!   session generation and the current local registry snapshot; health views
//!   never participate in admission.
//! - Every accepted invocation holds an `InvocationLease` with one global and
//!   one per-service budget permit; dropping or cancelling the channel releases
//!   both permits and removes the lease.
//! - Requests beyond the in-flight budget queue only while both global and
//!   per-service queue slots are available, for at most the queue timeout, and
//!   otherwise fail immediately with `overloaded` (HTTP 503).

mod admission;
mod budget;
mod coordinator;
mod revocation;
mod route;

pub use admission::InvocationLease;
pub use budget::{
    AdmitError, DEFAULT_ACCEPT_TIMEOUT, DEFAULT_CONNECT_TIMEOUT, DEFAULT_GLOBAL_IN_FLIGHT,
    DEFAULT_GLOBAL_QUEUE, DEFAULT_NO_PROGRESS_TIMEOUT, DEFAULT_PER_SERVICE_IN_FLIGHT,
    DEFAULT_PER_SERVICE_QUEUE, DEFAULT_QUEUE_TIMEOUT, DEFAULT_REVOCATION_GRACE, InvocationLimits,
};
pub use coordinator::InvocationCoordinator;
pub use revocation::{RevocationOutcome, RevocationSnapshot, RevokedGrantCapture};
