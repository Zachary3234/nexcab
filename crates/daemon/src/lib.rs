//! Daemon library: module assembly and local administration.
//!
//! The `nexcabd` binary is the only resident process; the library exposes local
//! administration pieces for integration tests and later tasks.

pub mod admin;
pub mod app;
pub mod directory;
pub mod enrollment;
pub mod node;
pub mod peer;
#[cfg(test)]
#[path = "../tests/common/ports.rs"]
mod ports;
pub mod runtime;
pub mod services;
pub mod storage;
pub mod tcp;
pub use runtime::config;
pub use runtime::identity;
pub use runtime::logging;

// Preserve existing imports for daemon consumers.
pub use admin::stream as shutdown_stream;
pub use directory::store as directory_store;
pub use directory::sync as directory_sync;
pub use node::session;
pub(crate) use runtime::atomic;
pub use services::gateway;
pub use services::health;
pub use services::invoke;
