//! Error cases for local administration IPC.

use std::fmt;
use std::io;
use std::path::PathBuf;

/// Errors produced by the local administration IPC layer.
#[derive(Debug)]
pub enum IpcError {
    /// No server is listening at the requested endpoint.
    NotRunning,
    /// Another live server already owns the endpoint.
    EndpointInUse,
    /// The current user is not allowed to use the administration endpoint.
    AccessDenied,
    /// A non-socket object already exists at the socket path.
    EndpointOccupied(PathBuf),
    /// The socket path exceeds the platform `sun_path` limit.
    EndpointPathTooLong,
    /// `XDG_RUNTIME_DIR` is required to derive the default Unix endpoint.
    MissingRuntimeDir,
    /// A parent directory is not a safe location for the local endpoint.
    InsecureDirectory(PathBuf),
    /// The endpoint description is malformed.
    InvalidEndpoint(String),
    /// All server instances are busy and the wait timed out (Windows).
    Busy,
    /// Underlying platform I/O failure.
    Io(io::Error),
}

impl fmt::Display for IpcError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotRunning => write!(formatter, "admin server is not running"),
            Self::EndpointInUse => write!(formatter, "admin endpoint is already in use"),
            Self::AccessDenied => write!(formatter, "access to the admin endpoint was denied"),
            Self::EndpointOccupied(path) => {
                write!(
                    formatter,
                    "admin endpoint path is not a socket: {}",
                    path.display()
                )
            }
            Self::EndpointPathTooLong => write!(formatter, "admin socket path is too long"),
            Self::MissingRuntimeDir => write!(
                formatter,
                "XDG_RUNTIME_DIR is not set; cannot derive the default admin endpoint"
            ),
            Self::InsecureDirectory(path) => write!(
                formatter,
                "admin endpoint directory is not safe: {}",
                path.display()
            ),
            Self::InvalidEndpoint(reason) => write!(formatter, "invalid admin endpoint: {reason}"),
            Self::Busy => write!(formatter, "admin endpoint is busy"),
            Self::Io(error) => write!(formatter, "admin IPC I/O error: {error}"),
        }
    }
}

impl std::error::Error for IpcError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(error) => Some(error),
            _ => None,
        }
    }
}

impl From<io::Error> for IpcError {
    fn from(error: io::Error) -> Self {
        Self::Io(error)
    }
}

/// Marker error for a cancelable server operation that ended because the
/// daemon stop predicate was observed.
///
/// This is intentionally not [`io::ErrorKind::Interrupted`], so framing and
/// write-all retry loops do not retry an operation cancelled by shutdown.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ShutdownCancelled;

impl fmt::Display for ShutdownCancelled {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("admin operation cancelled by shutdown request")
    }
}

impl std::error::Error for ShutdownCancelled {}

/// Builds an I/O error that marks a stop-requested operation cancellation.
pub fn shutdown_cancelled_error() -> io::Error {
    io::Error::other(ShutdownCancelled)
}

/// Returns whether an I/O error marks a stop-requested cancellation.
pub fn is_shutdown_cancelled(error: &io::Error) -> bool {
    error
        .get_ref()
        .is_some_and(|inner| inner.is::<ShutdownCancelled>())
}

/// Marker error for a fatal administration IPC wait, cancel or cleanup
/// failure that must not be classified as an ordinary client disconnect.
#[derive(Debug)]
pub struct FatalIpcError {
    message: String,
}

impl FatalIpcError {
    /// Creates a fatal IPC marker error with a diagnostic message.
    pub fn new(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
        }
    }
}

impl fmt::Display for FatalIpcError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.message)
    }
}

impl std::error::Error for FatalIpcError {}

/// Builds an I/O error that marks a fatal administration IPC failure.
pub fn fatal_ipc_error(message: impl Into<String>) -> io::Error {
    io::Error::other(FatalIpcError::new(message))
}

/// Returns whether an I/O error marks a fatal administration IPC failure.
pub fn is_fatal_ipc(error: &io::Error) -> bool {
    error
        .get_ref()
        .is_some_and(|inner| inner.is::<FatalIpcError>())
}
