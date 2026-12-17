//! Authenticated transport session and on-demand business streams.

use std::collections::VecDeque;
use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};
use std::task::{Context, Poll};

use russh::ChannelId;
use russh::keys::PublicKey;
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::sync::{mpsc, watch};

use crate::TransportError;
use crate::client::ClientHandler;
use crate::connection::ConnectionCloser;
use crate::keys::{node_id_for_public_key, public_key_openssh};

/// Peer identity proven by the SSH authentication of one session.
///
/// The node id is derived from the authenticated SSH public key; callers must
/// treat both values as non-forgeable session context rather than network data.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthenticatedPeer {
    node_id: String,
    public_key_openssh: String,
}

impl AuthenticatedPeer {
    /// Creates an identity from a proven SSH public key.
    pub fn from_public_key(key: &PublicKey) -> Result<Self, TransportError> {
        let public_key_openssh = public_key_openssh(key)?;
        Ok(Self {
            node_id: node_id_for_public_key(key),
            public_key_openssh,
        })
    }

    /// Returns the peer node id (64 lowercase hex characters).
    pub fn node_id(&self) -> &str {
        &self.node_id
    }

    /// Returns the peer public key encoded as one OpenSSH public key line.
    pub fn public_key_openssh(&self) -> &str {
        &self.public_key_openssh
    }
}

/// Maximum number of control-channel data events retained for ordering lookups.
const MAX_CONTROL_DATA_EVENTS: usize = 4096;

/// Packet-order tracker shared by one SSH connection's handler and session.
///
/// The russh handler invokes channel-open and channel-data callbacks in SSH
/// packet order on one event loop. The tracker records that order so the
/// dispatcher can distinguish peer streams opened before the peer's
/// `session.ready` frame from streams opened after it, without relying on
/// task scheduling.
pub(crate) struct StreamOrder {
    next_event: AtomicU64,
    control_channel: Mutex<Option<u32>>,
    control_data: Mutex<VecDeque<(u64, u64)>>,
}

impl StreamOrder {
    pub(crate) fn new() -> Self {
        Self {
            next_event: AtomicU64::new(0),
            control_channel: Mutex::new(None),
            control_data: Mutex::new(VecDeque::new()),
        }
    }

    fn next_seq(&self) -> u64 {
        self.next_event.fetch_add(1, Ordering::SeqCst) + 1
    }

    /// Marks the first opened channel (local or peer) as the control stream.
    pub(crate) fn set_control_channel(&self, id: ChannelId) {
        let mut guard = self.control_channel.lock().expect("stream order");
        if guard.is_none() {
            *guard = Some(u32::from(id));
        }
    }

    /// Records a peer-opened channel and returns its open event sequence.
    pub(crate) fn register_peer_channel(&self, id: ChannelId) -> u64 {
        self.set_control_channel(id);
        self.next_seq()
    }

    /// Records control-channel data bytes in packet order.
    ///
    /// The first channel that delivers data before the control channel id is
    /// known is taken as the control channel. On the dialing side the peer may
    /// send `hello` as soon as the SSH channel-open is confirmed, before the
    /// local `channel_open_session` future resumes and records the local
    /// control channel id; without this the handshake byte offsets would miss
    /// the peer's first data events and Ready-time stream ordering checks
    /// would misclassify legitimate post-Ready streams.
    pub(crate) fn on_data(&self, id: ChannelId, len: usize) {
        if len == 0 {
            return;
        }
        let mut control = self.control_channel.lock().expect("stream order");
        if control.is_none() {
            *control = Some(u32::from(id));
        }
        if *control != Some(u32::from(id)) {
            return;
        }
        drop(control);
        let seq = self.next_seq();
        let mut entries = self.control_data.lock().expect("stream order");
        let total = entries.back().map(|(bytes, _)| *bytes).unwrap_or(0) + len as u64;
        entries.push_back((total, seq));
        while entries.len() > MAX_CONTROL_DATA_EVENTS {
            entries.pop_front();
        }
    }

    /// Returns the event sequence of the control-channel data event that
    /// delivered cumulative byte offset `control_bytes` (1-based).
    fn control_seq_for_offset(&self, control_bytes: u64) -> Option<u64> {
        if control_bytes == 0 {
            return None;
        }
        let entries = self.control_data.lock().expect("stream order");
        if entries
            .back()
            .is_none_or(|(bytes, _)| *bytes < control_bytes)
        {
            return None;
        }
        entries
            .iter()
            .find(|(bytes, _)| *bytes >= control_bytes)
            .map(|(_, seq)| *seq)
    }
}

/// One bidirectional business stream backed by a single SSH session channel.
///
/// Dropping or closing the stream closes only that channel. Other streams and
/// the SSH session stay usable.
pub struct TransportStream {
    inner: StreamInner,
    open_event_seq: Option<u64>,
}

enum StreamInner {
    Client(russh::ChannelStream<russh::client::Msg>),
    Server(russh::ChannelStream<russh::server::Msg>),
}

impl TransportStream {
    pub(crate) fn from_client(
        channel: russh::Channel<russh::client::Msg>,
        open_event_seq: Option<u64>,
    ) -> Self {
        Self {
            inner: StreamInner::Client(channel.into_stream()),
            open_event_seq,
        }
    }

    pub(crate) fn from_server(
        channel: russh::Channel<russh::server::Msg>,
        open_event_seq: Option<u64>,
    ) -> Self {
        Self {
            inner: StreamInner::Server(channel.into_stream()),
            open_event_seq,
        }
    }

    /// Returns the SSH packet-order sequence when the peer opened this stream.
    ///
    /// Locally opened streams have no open event sequence.
    pub fn open_event_seq(&self) -> Option<u64> {
        self.open_event_seq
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
    deferred: VecDeque<TransportStream>,
    server_closed: Option<watch::Receiver<bool>>,
    closer: ConnectionCloser,
    peer: AuthenticatedPeer,
    order: Arc<StreamOrder>,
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
        peer: AuthenticatedPeer,
        order: Arc<StreamOrder>,
    ) -> Self {
        Self {
            handle,
            incoming,
            deferred: VecDeque::new(),
            server_closed,
            closer,
            peer,
            order,
        }
    }

    /// Returns the peer identity proven by the SSH session authentication.
    pub fn peer(&self) -> &AuthenticatedPeer {
        &self.peer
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
            SessionHandle::Client(handle) => {
                let channel = handle
                    .channel_open_session()
                    .await
                    .map_err(TransportError::Ssh)?;
                self.order.set_control_channel(channel.id());
                Ok(TransportStream::from_client(channel, None))
            }
            SessionHandle::Server(handle) => {
                let channel = handle
                    .channel_open_session()
                    .await
                    .map_err(TransportError::Ssh)?;
                self.order.set_control_channel(channel.id());
                Ok(TransportStream::from_server(channel, None))
            }
        }
    }

    /// Waits for the next business stream opened by the peer.
    ///
    /// Returns `None` once the session ended and no queued stream remains.
    pub async fn accept_stream(&mut self) -> Option<TransportStream> {
        if let Some(stream) = self.deferred.pop_front() {
            return Some(stream);
        }
        self.incoming.recv().await
    }

    /// Returns a queued peer-opened stream without waiting, if one is pending.
    pub fn try_accept_stream(&mut self) -> Option<TransportStream> {
        if let Some(stream) = self.deferred.pop_front() {
            return Some(stream);
        }
        self.incoming.try_recv().ok()
    }

    /// Closes peer-opened streams whose channel-open was processed before the
    /// control-channel data event that delivered `control_bytes_read` bytes.
    ///
    /// This uses SSH packet order: a stream opened before the peer sent its
    /// `session.ready` frame is a handshake violation and is closed; streams
    /// opened after that boundary stay queued for Ready classification even if
    /// they arrive before the dispatcher drains the queue. Returns the number
    /// of closed violating streams.
    pub async fn close_streams_opened_before_ready_control_bytes(
        &mut self,
        control_bytes_read: u64,
    ) -> usize {
        let ready_seq = self.order.control_seq_for_offset(control_bytes_read);
        let mut closed = 0usize;
        loop {
            let Some(mut stream) = self.try_accept_stream() else {
                break;
            };
            let violation = match (stream.open_event_seq(), ready_seq) {
                (Some(open_seq), Some(ready_seq)) => open_seq < ready_seq,
                _ => true,
            };
            if violation {
                let _ = stream.shutdown().await;
                closed += 1;
            } else {
                self.deferred.push_front(stream);
                break;
            }
        }
        closed
    }

    /// Sends an SSH disconnect for this session, keeping the value alive.
    pub async fn disconnect(&self) -> Result<(), TransportError> {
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

    /// Sends an SSH disconnect for this session.
    pub async fn close(self) -> Result<(), TransportError> {
        self.disconnect().await
    }
}
