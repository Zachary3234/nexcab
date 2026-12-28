//! Platform adaptation.
//!
//! Platform IPC and paths, covering Linux and Windows differences,
//! including local channels such as UDS and named pipes.

pub mod ipc;
pub mod paths;
pub mod version;

pub use ipc::{
    AdminEndpoint, IpcError, IpcListener, IpcStream, PendingEvent, PendingObserver,
    PendingOperationKind,
};
#[cfg(windows)]
pub use ipc::{CancelableServerStream, pending_observer_failures};
pub use ipc::{
    FatalIpcError, ShutdownCancelled, fatal_ipc_error, is_fatal_ipc, is_shutdown_cancelled,
    shutdown_cancelled_error,
};
pub use paths::{DirectoryPolicy, HomeError, HomeLayout, ensure_directory, resolve_home_path};
pub use version::{SOFTWARE_VERSION, version_line};
