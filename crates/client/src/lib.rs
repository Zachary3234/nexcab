//! Management client.
//!
//! Invokes the daemon via the local admin interface,
//! reusable by the CLI and other clients.

use std::fmt;

use nexcab_platform::{AdminEndpoint, IpcError, IpcStream};
use nexcab_protocol::admin::{AdminDecodeError, AdminMessage};
use nexcab_protocol::frame::{FrameError, read_frame, write_frame};

/// Errors returned by the local administration client.
#[derive(Debug)]
pub enum AdminError {
    /// The local IPC transport failed.
    Ipc(IpcError),
    /// Framing failed on an established connection.
    Frame(FrameError),
    /// The server closed the connection before sending a response.
    ConnectionClosed,
    /// The server sent a payload that is not a known administration message.
    Decode(AdminDecodeError),
    /// The server sent an unexpected response message.
    UnexpectedMessage(AdminMessage),
}

impl fmt::Display for AdminError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Ipc(error) => write!(formatter, "admin client IPC error: {error}"),
            Self::Frame(error) => write!(formatter, "admin client framing error: {error}"),
            Self::ConnectionClosed => {
                write!(
                    formatter,
                    "admin server closed the connection without a response"
                )
            }
            Self::Decode(error) => write!(formatter, "admin client decode error: {error}"),
            Self::UnexpectedMessage(message) => {
                write!(
                    formatter,
                    "admin server sent unexpected message: {message:?}"
                )
            }
        }
    }
}

impl std::error::Error for AdminError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Ipc(error) => Some(error),
            Self::Frame(error) => Some(error),
            Self::Decode(error) => Some(error),
            _ => None,
        }
    }
}

/// Local administration client bound to one IPC connection.
#[derive(Debug)]
pub struct AdminClient {
    stream: IpcStream,
}

impl AdminClient {
    /// Connects to the local administration endpoint.
    ///
    /// Returns [`AdminError::Ipc`] with [`IpcError::NotRunning`] when no server
    /// is listening at the endpoint.
    pub fn connect(endpoint: &AdminEndpoint) -> Result<Self, AdminError> {
        let stream = IpcStream::connect(endpoint).map_err(AdminError::Ipc)?;
        Ok(Self { stream })
    }

    /// Sends one message and returns the server response.
    pub fn exchange(&mut self, request: AdminMessage) -> Result<AdminMessage, AdminError> {
        write_frame(&mut self.stream, request.encode()).map_err(AdminError::Frame)?;
        let payload = read_frame(&mut self.stream)
            .map_err(AdminError::Frame)?
            .ok_or(AdminError::ConnectionClosed)?;
        AdminMessage::decode(&payload).map_err(AdminError::Decode)
    }

    /// Sends a ping and requires a pong response.
    pub fn ping(&mut self) -> Result<(), AdminError> {
        match self.exchange(AdminMessage::Ping)? {
            AdminMessage::Pong => Ok(()),
            other => Err(AdminError::UnexpectedMessage(other)),
        }
    }
}
