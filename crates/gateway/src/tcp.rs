//! Remote TCP entry resolution hooks used by `/tcp/node:{node_ref}/{service_id}`.
//!
//! The gateway stays transport-agnostic: the daemon supplies a
//! [`TcpEntryResolver`] that performs the mapping lookup and the entry-side
//! gate (mapping active with an assigned port, session ready and current
//! generation, negotiated TCP capability, active outbound grant and a
//! synchronized shared owner projection) and returns the assigned local
//! mapping port. The gateway then renders the 302 redirect to
//! `http://127.0.0.1:<port>/`. Resolution is a point-in-time read-only
//! check: it never creates or modifies listeners, mappings, or allocation
//! state, and never forwards request bytes.

use std::future::Future;
use std::pin::Pin;

/// Failure from remote TCP entry resolution.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TcpRedirectError {
    /// The entry is not authorized for this node: the relation was revoked,
    /// the entry became private, or the synchronized owner projection no
    /// longer carries the entry as a shared `tcp_port`.
    Unauthorized,
    /// Unknown node reference, unknown entry, or no mapping record for the
    /// entry on this node.
    NotFound,
    /// The mapping is not active or has no assigned port, the session is not
    /// ready, the negotiated protocol/capability is not TCP-ready, or the
    /// resolution channel is overloaded or unavailable.
    Unavailable,
}

/// Future returned by a [`TcpEntryResolver`] resolving one entry.
pub type TcpRedirectFuture<'a> =
    Pin<Box<dyn Future<Output = Result<u16, TcpRedirectError>> + Send + 'a>>;

/// Entry-side resolver for `/tcp/node:{node_ref}/{service_id}` redirects.
///
/// Implementations resolve `node_ref` (a 64-hex node id or a unique display
/// name from synchronized directories) and `service_id` (a raw entry id) to
/// the assigned local mapping port. The gateway maps the outcome to 302 on
/// success and 403/404/503 on [`TcpRedirectError`], always with
/// `Connection: close` and an empty body.
pub trait TcpEntryResolver: Send + Sync {
    /// Resolves one remote entry and returns the assigned local mapping port.
    fn resolve_entry<'a>(&'a self, node_ref: &'a str, service_id: &'a str)
    -> TcpRedirectFuture<'a>;
}
