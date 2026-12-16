//! TCP connection shutdown handle for bounded connection release.

use std::io;
use std::net::{Shutdown, TcpStream as StdTcpStream};

use tokio::net::TcpStream as TokioTcpStream;

/// Splits a connected TCP stream into the async stream used by the SSH session
/// and a synchronous shutdown handle that closes the underlying socket.
///
/// Shutting down the duplicated socket handle wakes any pending I/O on the
/// async stream and sends a TCP FIN so the peer observes the close promptly,
/// even when a russh session task owns the async stream.
pub(crate) fn split_shutdown_handle(
    stream: TokioTcpStream,
) -> io::Result<(TokioTcpStream, ConnectionCloser)> {
    let std_stream = stream.into_std()?;
    std_stream.set_nonblocking(true)?;
    let handle = std_stream.try_clone()?;
    let stream = TokioTcpStream::from_std(std_stream)?;
    Ok((
        stream,
        ConnectionCloser {
            socket: Some(handle),
        },
    ))
}

/// Shuts down the TCP connection on drop unless transferred to another owner.
pub(crate) struct ConnectionCloser {
    socket: Option<StdTcpStream>,
}

impl ConnectionCloser {
    /// Creates an inactive closer for a connection owned elsewhere.
    pub(crate) fn none() -> Self {
        Self { socket: None }
    }

    /// Shuts down the connection now. Calling this more than once is harmless.
    pub(crate) fn shutdown(&mut self) {
        if let Some(socket) = self.socket.take() {
            let _ = socket.shutdown(Shutdown::Both);
        }
    }

    /// Transfers the shutdown handle to a new owner, leaving this one inactive.
    pub(crate) fn take(&mut self) -> Self {
        Self {
            socket: self.socket.take(),
        }
    }
}

impl Drop for ConnectionCloser {
    fn drop(&mut self) {
        self.shutdown();
    }
}
