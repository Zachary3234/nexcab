//! CAB-012 source-isolated remote service directory synchronisation.
//!
//! Two cooperating halves share one SQLite database and one per-peer
//! coordinator lock:
//!
//! - The owner half publishes only the local node's `shared` services. It
//!   assigns a persistent monotonic version (`1..=i64::MAX`), persists the
//!   encoded snapshot before it can be served, and never increments the
//!   version when the visible content is unchanged (health changes are not part
//!   of the publication input).
//! - The consumer half caches snapshots per source node. A durable watermark
//!   (highest version + canonical content digest) is kept independently from
//!   the visible projection so revocation hides the projection while keeping
//!   the watermark. Writes are only accepted through `apply_snapshot`, which
//!   checks the Ready session generation, the authenticated source node id and
//!   the active outbound grant inside the same SQLite transaction as the
//!   watermark comparison, so old-generation or revoked-grant responses can
//!   never touch disk.

mod cache;
mod content;
mod coordinator;
mod publish;
mod store;
mod types;

pub use content::{content_digest, normalize_update, shared_entries};
pub use coordinator::DirectorySyncCoordinator;
pub use types::{
    ApplyOutcome, DirectorySyncError, PublicationListener, PublishOutcome, PublishedDirectory,
    RollbackDiagnostic, SyncState, SyncStatus, Watermark,
};
