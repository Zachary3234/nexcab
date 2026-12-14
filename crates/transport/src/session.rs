//! Authenticated transport session and on-demand business streams.

use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::{mpsc, watch};

use crate::TransportError;
use crate::client::ClientHandler;
use crate::connection::ConnectionCloser;

/// One bidirectional business stream backed by a single SSH session channel.
///
/// Dropping or closing the stream closes only that channel. Other streams and
/// the SSH session stay usable.
pub struct TransportStream {
    inner: StreamInner,
}

enum StreamInner {
    Client(russh::ChannelStream<russh::client::Msg>),
    Server(russh::ChannelStream<russh::server::Msg>),
}

impl TransportStream {
    pub(crate) fn from_client(channel: russh::Channel<russh::client::Msg>) -> Self {
        Self {
            inner: StreamInner::Client(channel.into_stream()),
        }
    }

    pub(crate) fn from_server(channel: russh::Channel<russh::server::Msg>) -> Self {
        Self {
            inner: StreamInner::Server(channel.into_stream()),
        }
    }
}

impl AsyncRead for TransportStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        match &mut self.inner {
            StreamInner::Client(stream) => Pin::new(stream).poll_read(cx, buf),
            StreamInner::Server(stream) => Pin::new(stream).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for TransportStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<Result<usize, io::Error>> {
        match &mut self.inner {
            StreamInner::Client(stream) => Pin::new(stream).poll_write(cx, buf),
            StreamInner::Server(stream) => Pin::new(stream).poll_write(cx, buf),
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Result<(), io::Error>> {
        match &mut self.inner {
            StreamInner::Client(stream) => Pin::new(stream).poll_flush(cx),
            StreamInner::Server(stream) => Pin::new(stream).poll_flush(cx),
        }
    }

    fn poll_shutdown(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Result<(), io::Error>> {
        match &mut self.inner {
            StreamInner::Client(stream) => Pin::new(stream).poll_shutdown(cx),
            StreamInner::Server(stream) => Pin::new(stream).poll_shutdown(cx),
        }
    }
}

pub(crate) enum SessionHandle {
    Client(russh::client::Handle<ClientHandler>),
    Server(russh::server::Handle),
}

/// An authenticated SSH session that carries on-demand streams in both directions.
///
/// Dropping the session shuts down the underlying TCP connection so the peer
/// observes EOF and the SSH session task exits.
pub struct TransportSession {
    handle: SessionHandle,
    incoming: mpsc::Receiver<TransportStream>,
    server_closed: Option<watch::Receiver<bool>>,
    closer: ConnectionCloser,
}

impl Drop for TransportSession {
    fn drop(&mut self) {
        self.closer.shutdown();
    }
}

impl TransportSession {
    pub(crate) fn new(
        handle: SessionHandle,
        incoming: mpsc::Receiver<TransportStream>,
        server_closed: Option<watch::Receiver<bool>>,
        closer: ConnectionCloser,
    ) -> Self {
        Self {
            handle,
            incoming,
            server_closed,
            closer,
        }
    }

    /// Returns `true` once the SSH session has ended.
    pub fn is_closed(&self) -> bool {
        match &self.handle {
            SessionHandle::Client(handle) => handle.is_closed(),
            SessionHandle::Server(_) => self
                .server_closed
                .as_ref()
                .is_none_or(|closed| *closed.borrow()),
        }
    }

    /// Opens a new business stream towards the peer on this session.
    ///
    /// This works from either side of the session: the active dialer and the
    /// passive listener both open SSH `session` channels directly.
    pub async fn open_stream(&self) -> Result<TransportStream, TransportError> {
        match &self.handle {
            SessionHandle::Client(handle) => handle
                .channel_open_session()
                .await
                .map(TransportStream::from_client)
                .map_err(TransportError::Ssh),
            SessionHandle::Server(handle) => handle
                .channel_open_session()
                .await
                .map(TransportStream::from_server)
                .map_err(TransportError::Ssh),
        }
    }

    /// Waits for the next business stream opened by the peer.
    ///
    /// Returns `None` once the session ended and no queued stream remains.
    pub async fn accept_stream(&mut self) -> Option<TransportStream> {
        self.incoming.recv().await
    }

    /// Sends an SSH disconnect for this session.
    pub async fn close(self) -> Result<(), TransportError> {
        match &self.handle {
            SessionHandle::Client(handle) => handle
                .disconnect(
                    russh::Disconnect::ByApplication,
                    "nexcab session closed",
                    "en",
                )
                .await
                .map_err(TransportError::Ssh),
            SessionHandle::Server(handle) => handle
                .disconnect(
                    russh::Disconnect::ByApplication,
                    "nexcab session closed".to_owned(),
                    "en".to_owned(),
                )
                .await
                .map_err(TransportError::Ssh),
        }
    }
}
