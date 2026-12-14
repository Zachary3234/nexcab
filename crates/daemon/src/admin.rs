//! Minimal local administration server for the CAB-002 IPC roundtrip.
//!
//! The server accepts local connections over the platform administration
//! endpoint and answers ping messages with pong messages.

use std::fmt;

use nexcab_platform::{AdminEndpoint, IpcError, IpcListener, IpcStream};
use nexcab_protocol::admin::{AdminDecodeError, AdminMessage};
use nexcab_protocol::frame::{FrameError, read_frame, write_frame};

/// Failures while accepting or serving one local administration connection.
#[derive(Debug)]
pub enum ServeError {
    /// Accepting the local connection failed.
    Ipc(IpcError),
    /// Reading or writing a frame failed.
    Frame(FrameError),
    /// The client sent an unknown administration message.
    Decode(AdminDecodeError),
    /// The client sent a message that is not a valid request.
    UnexpectedMessage(AdminMessage),
}

impl fmt::Display for ServeError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Ipc(error) => write!(formatter, "admin server IPC error: {error}"),
            Self::Frame(error) => write!(formatter, "admin server framing error: {error}"),
            Self::Decode(error) => write!(formatter, "admin server decode error: {error}"),
            Self::UnexpectedMessage(message) => {
                write!(
                    formatter,
                    "admin server received unexpected message: {message:?}"
                )
            }
        }
    }
}

impl std::error::Error for ServeError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Ipc(error) => Some(error),
            Self::Frame(error) => Some(error),
            Self::Decode(error) => Some(error),
            _ => None,
        }
    }
}

/// Local administration server bound to one endpoint.
#[derive(Debug)]
pub struct AdminServer {
    listener: IpcListener,
}

impl AdminServer {
    /// Binds the local administration endpoint.
    pub fn bind(endpoint: &AdminEndpoint) -> Result<Self, IpcError> {
        Ok(Self {
            listener: IpcListener::bind(endpoint)?,
        })
    }

    /// Returns the endpoint this server is bound to.
    pub fn endpoint(&self) -> &AdminEndpoint {
        self.listener.endpoint()
    }

    /// Accepts one local connection and serves requests until the client disconnects.
    ///
    /// Returns the number of requests answered. A clean disconnect at a frame
    /// boundary returns `Ok(count)`. A truncated frame, an oversized frame, or
    /// an unknown message returns the corresponding error and closes only that
    /// connection; the listener remains bound for the next call.
    pub fn serve_one(&self) -> Result<usize, ServeError> {
        let mut stream = self.listener.accept().map_err(ServeError::Ipc)?;
        self.serve_stream(&mut stream)
    }

    fn serve_stream(&self, stream: &mut IpcStream) -> Result<usize, ServeError> {
        let mut answered = 0usize;
        loop {
            match read_frame(stream).map_err(ServeError::Frame)? {
                None => return Ok(answered),
                Some(payload) => {
                    let request = AdminMessage::decode(&payload).map_err(ServeError::Decode)?;
                    let response = match request {
                        AdminMessage::Ping => AdminMessage::Pong,
                        AdminMessage::Pong => {
                            return Err(ServeError::UnexpectedMessage(AdminMessage::Pong));
                        }
                    };
                    write_frame(stream, response.encode()).map_err(ServeError::Frame)?;
                    answered += 1;
                }
            }
        }
    }
}
