//! Local administration IPC endpoints, listeners, and streams.
//!
//! The administration plane is local only: Linux uses a Unix domain socket
//! and Windows uses a named pipe. No network listener is created here.

mod endpoint;
mod error;
#[cfg(unix)]
mod unix;
#[cfg(windows)]
mod windows;

pub use endpoint::AdminEndpoint;

/// Kind of a pending Windows overlapped pipe operation observed by an
/// optional test-build observer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PendingOperationKind {
    Accept,
    Read,
    Write,
}

impl PendingOperationKind {
    /// Stable lowercase diagnostic name.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Accept => "accept",
            Self::Read => "read",
            Self::Write => "write",
        }
    }
}

/// Lifecycle observation of one pending operation, keyed by a unique id.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PendingEvent {
    Issued {
        id: u64,
        kind: PendingOperationKind,
        requested: u32,
    },
    Confirmed {
        id: u64,
        kind: PendingOperationKind,
        final_code: u32,
        transferred: u32,
    },
    Released {
        id: u64,
        kind: PendingOperationKind,
    },
}

/// Optional observer passed by test builds; production daemon passes `None`.
pub type PendingObserver = std::sync::Arc<dyn Fn(PendingEvent) + Send + Sync>;
pub use error::{
    FatalIpcError, IpcError, ShutdownCancelled, fatal_ipc_error, is_fatal_ipc,
    is_shutdown_cancelled, shutdown_cancelled_error,
};
#[cfg(unix)]
pub use unix::{IpcListener, IpcStream};
#[cfg(windows)]
pub use windows::{CancelableServerStream, IpcListener, IpcStream, pending_observer_failures};
