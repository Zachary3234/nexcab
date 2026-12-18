//! Node enrollment manager: admin-facing invite/link/unlink service, the
//! read-only node diagnostics, the restricted SSH listener authority, and
//! listener lifecycle.

pub mod session;

mod addresses;
mod authority;
mod link;
mod listener;
mod manager;
mod revocation;
mod status;
mod types;

pub use authority::DaemonAuthority;
pub use listener::{EnrollmentService, local_fingerprint};
pub use manager::NodeManager;
pub use revocation::RemoteRevocationApplier;
pub use types::NodeError;
