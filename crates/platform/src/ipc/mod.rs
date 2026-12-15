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
pub use error::{
    FatalIpcError, IpcError, ShutdownCancelled, fatal_ipc_error, is_fatal_ipc,
    is_shutdown_cancelled, shutdown_cancelled_error,
};
#[cfg(unix)]
pub use unix::{IpcListener, IpcStream};
#[cfg(windows)]
pub use windows::{CancelableServerStream, IpcListener, IpcStream};
