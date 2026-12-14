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
