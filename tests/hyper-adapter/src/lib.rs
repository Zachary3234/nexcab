//! Hyper 1.x + Tokio adaptation prototype over real TCP and russh SSH channels.
//!
//! This crate is a standalone validation package: it is outside the production
//! workspace and is never linked into the daemon, gateway, or transport crates.
//! It exercises the production `nexcab-transport` SSH channel streams directly
//! so the Hyper adapter behavior is measured over real russh channel I/O, not
//! only over in-memory pipes.

use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::pin::Pin;
use std::sync::Mutex as StdMutex;
use std::sync::atomic::{AtomicU16, Ordering};
use std::task::{Context, Poll};
use std::time::Duration;

use bytes::Bytes;
use http_body_util::combinators::UnsyncBoxBody;
use http_body_util::{BodyExt, Empty, Full};
use hyper::body::{Body, Frame, Incoming};
use hyper::service::service_fn;
use hyper::{Request, Response};
use hyper_util::rt::TokioIo;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Mutex, mpsc};
use tokio::task::JoinHandle;

pub mod preflight;

use nexcab_transport::{
    ClientConfig, NodeKeypair, ServerConfig, TransportError, TransportListener, TransportSession,
    TransportStream,
};

/// HTTP body type used by the prototype's Hyper services and clients.
pub type BoxBody = UnsyncBoxBody<Bytes, io::Error>;

/// Transport under test.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TransportKind {
    /// Plain Tokio TCP loopback connection.
    Tcp,
    /// Real russh SSH session channel carried over TCP.
    Ssh,
}

impl TransportKind {
    /// Short label used in evidence lines.
    pub fn label(self) -> &'static str {
        match self {
            Self::Tcp => "tcp",
            Self::Ssh => "ssh",
        }
    }
}

/// Type-erased bidirectional async stream.
pub trait AsyncStream: AsyncRead + AsyncWrite + Unpin + Send {}

impl<T> AsyncStream for T where T: AsyncRead + AsyncWrite + Unpin + Send {}

/// Boxed bidirectional stream with explicit Tokio async I/O delegation.
pub struct BoxedStream(Box<dyn AsyncStream>);

impl BoxedStream {
    /// Wraps any bidirectional stream.
    pub fn new<S: AsyncStream + 'static>(stream: S) -> Self {
        Self(Box::new(stream))
    }
}

impl AsyncRead for BoxedStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut *self.0).poll_read(cx, buf)
    }
}

impl AsyncWrite for BoxedStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut *self.0).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut *self.0).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut *self.0).poll_shutdown(cx)
    }
}

/// Stream adapter that yields already-read prefix bytes before the inner stream.
///
/// Used to verify that pre-read bytes are not lost when Hyper is attached after
/// a peek/sniff step.
pub struct PrefixedStream<S> {
    prefix: Vec<u8>,
    position: usize,
    inner: S,
}

impl<S> PrefixedStream<S> {
    /// Creates an adapter over `prefix` followed by `inner`.
    pub fn new(prefix: Vec<u8>, inner: S) -> Self {
        Self {
            prefix,
            position: 0,
            inner,
        }
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for PrefixedStream<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if this.position < this.prefix.len() {
            let available = &this.prefix[this.position..];
            let count = available.len().min(buf.remaining());
            buf.put_slice(&available[..count]);
            this.position += count;
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut this.inner).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for PrefixedStream<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        Pin::new(&mut this.inner).poll_write(cx, buf)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        Pin::new(&mut this.inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        Pin::new(&mut this.inner).poll_shutdown(cx)
    }
}

/// Bounded channel-backed streaming HTTP body.
///
/// Each `send` waits for channel capacity, so a slow consumer propagates
/// backpressure to the producer task.
pub struct ChannelBody {
    receiver: mpsc::Receiver<Bytes>,
}

/// Creates a bounded streaming body and its producer handle.
pub fn channel_body(capacity: usize) -> (mpsc::Sender<Bytes>, BoxBody) {
    let (sender, receiver) = mpsc::channel(capacity);
    (sender, ChannelBody { receiver }.boxed_unsync())
}

impl Body for ChannelBody {
    type Data = Bytes;
    type Error = io::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        let receiver = &mut self.as_mut().get_mut().receiver;
        receiver
            .poll_recv(cx)
            .map(|item| item.map(|data| Ok(Frame::data(data))))
    }
}

/// Converts an incoming Hyper body into the boxed prototype body type.
pub fn incoming_body(body: Incoming) -> BoxBody {
    body.map_err(io::Error::other).boxed_unsync()
}

/// Empty boxed response body.
pub fn empty_body() -> BoxBody {
    fn never(error: std::convert::Infallible) -> io::Error {
        match error {}
    }
    Empty::<Bytes>::new().map_err(never).boxed_unsync()
}

/// Fixed-content boxed response body.
pub fn full_body(data: impl Into<Bytes>) -> BoxBody {
    fn never(error: std::convert::Infallible) -> io::Error {
        match error {}
    }
    Full::new(data.into()).map_err(never).boxed_unsync()
}

/// Server builder configured near the production header limits.
pub fn server_builder() -> hyper::server::conn::http1::Builder {
    let mut builder = hyper::server::conn::http1::Builder::new();
    builder.max_headers(128);
    builder.max_header_size(32 * 1024);
    builder.auto_date_header(false);
    builder
}

/// Runs one Hyper HTTP/1 connection over `stream` until it completes.
pub async fn serve_one<S, F, Fut>(stream: S, handler: F) -> Result<(), hyper::Error>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    F: Fn(Request<Incoming>) -> Fut + Send + 'static,
    Fut: Future<Output = Result<Response<BoxBody>, std::convert::Infallible>> + Send + 'static,
{
    let service = service_fn(handler);
    server_builder()
        .serve_connection(TokioIo::new(stream), service)
        .await
}

/// Client-side Hyper HTTP/1 connection handle.
pub struct HttpClientConnection {
    /// Request sender.
    pub sender: hyper::client::conn::http1::SendRequest<BoxBody>,
    /// Connection task driving the transport.
    pub task: JoinHandle<Result<(), hyper::Error>>,
}

/// Performs a Hyper HTTP/1 client handshake over `stream`.
pub async fn http_client<S>(stream: S) -> Result<HttpClientConnection, hyper::Error>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let (sender, connection) = hyper::client::conn::http1::handshake(TokioIo::new(stream)).await?;
    let task = tokio::spawn(connection);
    Ok(HttpClientConnection { sender, task })
}

static PORT_CURSOR: AtomicU16 = AtomicU16::new(0);

fn port_bind_ip() -> IpAddr {
    std::env::var("NEXCAB_PROTOTYPE_BIND_HOST")
        .ok()
        .and_then(|value| value.parse().ok())
        .unwrap_or(IpAddr::V4(Ipv4Addr::LOCALHOST))
}

fn connect_addr_for(addr: SocketAddr) -> SocketAddr {
    if let Ok(host) = std::env::var("NEXCAB_PROTOTYPE_CONNECT_HOST") {
        if let Ok(ip) = host.parse::<IpAddr>() {
            return SocketAddr::new(ip, addr.port());
        }
    }
    if addr.ip().is_unspecified() {
        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), addr.port())
    } else {
        addr
    }
}

fn candidate_ports() -> impl Iterator<Item = SocketAddr> {
    let start = PORT_CURSOR.fetch_add(1, Ordering::Relaxed) % 100;
    let ip = port_bind_ip();
    (0..100).map(move |offset| {
        let port = 39200 + ((start as usize + offset) % 100) as u16;
        SocketAddr::new(ip, port)
    })
}

/// One endpoint capable of accepting and dialing connections over TCP or real SSH channels.
///
/// For SSH, one authenticated russh session is kept per endpoint and every
/// `connect` call opens a new `session` channel through the peer's real
/// `channel_open_session` path; the server task accepts those channels through
/// `TransportSession::accept_stream`.
pub struct Endpoint {
    kind: TransportKind,
    addr: SocketAddr,
    state: EndpointState,
    server_task: StdMutex<Option<JoinHandle<()>>>,
}

enum EndpointState {
    Tcp {
        listener: TcpListener,
    },
    Ssh {
        inbound: Mutex<mpsc::Receiver<TransportStream>>,
        client_session: Mutex<Option<TransportSession>>,
    },
}

impl Endpoint {
    /// Binds a loopback endpoint on a free port in the 39200-39299 range.
    pub async fn bind(kind: TransportKind) -> io::Result<Self> {
        match kind {
            TransportKind::Tcp => {
                let listener = bind_tcp().await?;
                let addr = listener.local_addr()?;
                Ok(Self {
                    kind,
                    addr,
                    state: EndpointState::Tcp { listener },
                    server_task: StdMutex::new(None),
                })
            }
            TransportKind::Ssh => bind_ssh_endpoint().await,
        }
    }

    /// Transport kind of this endpoint.
    pub fn kind(&self) -> TransportKind {
        self.kind
    }

    /// Bound address.
    pub fn local_addr(&self) -> SocketAddr {
        self.addr
    }

    /// Dials one connection towards this endpoint.
    pub async fn connect(&self) -> io::Result<BoxedStream> {
        match &self.state {
            EndpointState::Tcp { .. } => {
                let stream = TcpStream::connect(connect_addr_for(self.addr)).await?;
                stream.set_nodelay(true)?;
                Ok(BoxedStream::new(stream))
            }
            EndpointState::Ssh { client_session, .. } => {
                let guard = client_session.lock().await;
                let session = guard.as_ref().ok_or_else(|| {
                    io::Error::new(io::ErrorKind::NotConnected, "ssh session missing")
                })?;
                session
                    .open_stream()
                    .await
                    .map(BoxedStream::new)
                    .map_err(io::Error::other)
            }
        }
    }

    /// Accepts the next connection on this endpoint.
    pub async fn accept(&self) -> io::Result<BoxedStream> {
        match &self.state {
            EndpointState::Tcp { listener } => {
                let (stream, _) = listener.accept().await?;
                stream.set_nodelay(true)?;
                Ok(BoxedStream::new(stream))
            }
            EndpointState::Ssh { inbound, .. } => {
                let mut guard = inbound.lock().await;
                guard.recv().await.map(BoxedStream::new).ok_or_else(|| {
                    io::Error::new(io::ErrorKind::UnexpectedEof, "ssh channel stream ended")
                })
            }
        }
    }
}

impl Drop for Endpoint {
    fn drop(&mut self) {
        if let Ok(mut guard) = self.server_task.lock() {
            if let Some(task) = guard.take() {
                task.abort();
            }
        }
    }
}

/// Binds a local probe TCP listener on a free port in 39200-39299.
pub async fn bind_tcp_listener() -> io::Result<TcpListener> {
    bind_tcp().await
}

async fn bind_tcp() -> io::Result<TcpListener> {
    for addr in candidate_ports() {
        match TcpListener::bind(addr).await {
            Ok(listener) => {
                let _ = listener.local_addr()?;
                return Ok(listener);
            }
            Err(error) if error.kind() == io::ErrorKind::AddrInUse => continue,
            Err(error) => return Err(error),
        }
    }
    Err(io::Error::new(
        io::ErrorKind::AddrInUse,
        "no free port in 39200-39299",
    ))
}

async fn bind_ssh_endpoint() -> io::Result<Endpoint> {
    let host_key = NodeKeypair::generate().map_err(io::Error::other)?;
    let client_key = NodeKeypair::generate().map_err(io::Error::other)?;
    let mut listener = None;
    let mut last_error = None;
    for addr in candidate_ports() {
        let config = ServerConfig::new(
            host_key.private_key().clone(),
            vec![client_key.public_key().clone()],
        );
        match TransportListener::bind(addr, config).await {
            Ok(bound) => {
                listener = Some(bound);
                break;
            }
            Err(TransportError::Io(error)) if error.kind() == io::ErrorKind::AddrInUse => {
                last_error = Some(error);
                continue;
            }
            Err(error) => return Err(io::Error::other(error)),
        }
    }
    let listener = listener.ok_or_else(|| {
        last_error.unwrap_or_else(|| {
            io::Error::new(io::ErrorKind::AddrInUse, "no free SSH port in 39200-39299")
        })
    })?;
    let addr = listener.local_addr().map_err(io::Error::other)?;
    let (stream_tx, stream_rx) = mpsc::channel(64);
    let server_task = tokio::spawn(async move {
        let Ok(mut session) = listener.accept().await else {
            return;
        };
        while let Some(stream) = session.accept_stream().await {
            if stream_tx.send(stream).await.is_err() {
                break;
            }
        }
    });
    let client_config = ClientConfig::new(
        client_key.private_key().clone(),
        host_key.public_key().clone(),
    );
    let client_session = match nexcab_transport::dial(connect_addr_for(addr), client_config).await {
        Ok(session) => session,
        Err(error) => {
            server_task.abort();
            return Err(io::Error::other(error));
        }
    };
    Ok(Endpoint {
        kind: TransportKind::Ssh,
        addr,
        state: EndpointState::Ssh {
            inbound: Mutex::new(stream_rx),
            client_session: Mutex::new(Some(client_session)),
        },
        server_task: StdMutex::new(Some(server_task)),
    })
}

/// Parsed raw HTTP/1 response for raw wire-level assertions.
#[derive(Debug)]
pub struct RawResponse {
    /// Response status code.
    pub status: u16,
    /// Response status line and headers.
    pub head: String,
    /// Response body decoded from Content-Length or chunked framing.
    pub body: Vec<u8>,
}

/// Raw byte-level connection for interim responses, pipelining, and disconnect checks.
pub struct RawConn {
    /// Underlying stream.
    pub stream: BoxedStream,
    /// Bytes already read from the stream but not consumed by the caller.
    pub pending: Vec<u8>,
}

impl RawConn {
    /// Wraps a stream.
    pub fn new(stream: BoxedStream) -> Self {
        Self {
            stream,
            pending: Vec::new(),
        }
    }

    /// Writes all bytes and flushes before `deadline`.
    pub async fn write_all(
        &mut self,
        bytes: &[u8],
        deadline: tokio::time::Instant,
    ) -> io::Result<()> {
        timeout_at(deadline, "write", self.stream.write_all(bytes)).await??;
        timeout_at(deadline, "flush", self.stream.flush()).await??;
        Ok(())
    }

    async fn read_more(&mut self, deadline: tokio::time::Instant) -> io::Result<usize> {
        let mut buffer = [0u8; 16 * 1024];
        let count = timeout_at(deadline, "read", self.stream.read(&mut buffer)).await??;
        self.pending.extend_from_slice(&buffer[..count]);
        Ok(count)
    }

    async fn read_until_pattern(
        &mut self,
        needle: &[u8],
        deadline: tokio::time::Instant,
        limit: usize,
    ) -> io::Result<Vec<u8>> {
        loop {
            if let Some(position) = find_subsequence(&self.pending, needle) {
                let end = position + needle.len();
                return Ok(self.pending.drain(..end).collect());
            }
            if self.pending.len() > limit {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "raw HTTP header exceeds test limit",
                ));
            }
            if self.read_more(deadline).await? == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "EOF before delimiter",
                ));
            }
        }
    }

    /// Reads one HTTP head block terminated by CRLF CRLF.
    pub async fn read_head(&mut self, deadline: tokio::time::Instant) -> io::Result<String> {
        let bytes = self
            .read_until_pattern(b"\r\n\r\n", deadline, 64 * 1024)
            .await?;
        Ok(String::from_utf8_lossy(&bytes).into_owned())
    }

    async fn read_exact_bytes(
        &mut self,
        length: usize,
        deadline: tokio::time::Instant,
    ) -> io::Result<Vec<u8>> {
        while self.pending.len() < length {
            if self.read_more(deadline).await? == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "EOF inside declared HTTP body",
                ));
            }
        }
        Ok(self.pending.drain(..length).collect())
    }

    async fn read_line(&mut self, deadline: tokio::time::Instant) -> io::Result<String> {
        let bytes = self
            .read_until_pattern(b"\r\n", deadline, 64 * 1024)
            .await?;
        Ok(String::from_utf8_lossy(&bytes[..bytes.len() - 2]).into_owned())
    }

    /// Reads one final HTTP/1 response, decoding Content-Length or chunked bodies.
    pub async fn read_response(
        &mut self,
        deadline: tokio::time::Instant,
    ) -> io::Result<RawResponse> {
        let head = self.read_head(deadline).await?;
        let status = parse_status(&head)?;
        if status == 100 {
            return Ok(RawResponse {
                status,
                head,
                body: Vec::new(),
            });
        }
        let mut content_length = None;
        let mut chunked = false;
        for line in head.lines().skip(1) {
            let Some((name, value)) = line.split_once(':') else {
                continue;
            };
            let name = name.trim().to_ascii_lowercase();
            let value = value.trim();
            if name == "content-length" {
                content_length = Some(value.parse::<usize>().map_err(|_| {
                    io::Error::new(io::ErrorKind::InvalidData, "invalid content-length")
                })?);
            } else if name == "transfer-encoding" && value.to_ascii_lowercase().contains("chunked")
            {
                chunked = true;
            }
        }
        let body = if chunked {
            self.read_chunked(deadline).await?
        } else if let Some(length) = content_length {
            self.read_exact_bytes(length, deadline).await?
        } else {
            self.read_until_eof(deadline).await?
        };
        Ok(RawResponse { status, head, body })
    }

    async fn read_chunked(&mut self, deadline: tokio::time::Instant) -> io::Result<Vec<u8>> {
        let mut body = Vec::new();
        loop {
            let line = self.read_line(deadline).await?;
            let size_text = line.split(';').next().unwrap_or("").trim();
            let size = usize::from_str_radix(size_text, 16)
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid chunk size"))?;
            if size == 0 {
                loop {
                    let trailer = self.read_line(deadline).await?;
                    if trailer.is_empty() {
                        break;
                    }
                }
                break;
            }
            let chunk = self.read_exact_bytes(size, deadline).await?;
            body.extend_from_slice(&chunk);
            let terminator = self.read_exact_bytes(2, deadline).await?;
            if terminator != b"\r\n" {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "chunk missing CRLF",
                ));
            }
        }
        Ok(body)
    }

    /// Reads until EOF and returns all remaining bytes.
    pub async fn read_until_eof(&mut self, deadline: tokio::time::Instant) -> io::Result<Vec<u8>> {
        loop {
            if self.read_more(deadline).await? == 0 {
                return Ok(std::mem::take(&mut self.pending));
            }
        }
    }

    /// Waits for the peer to close or reset the connection before `deadline`.
    pub async fn wait_for_trusted_close(
        &mut self,
        deadline: tokio::time::Instant,
    ) -> CloseObservation {
        if !self.pending.is_empty() {
            return CloseObservation::UnexpectedData(self.pending.len());
        }
        observe_close(&mut self.stream, deadline).await
    }
}

/// Classification of the peer close observation used by shutdown and early-response tests.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CloseObservation {
    /// Peer closed cleanly with EOF (read returned 0).
    Eof,
    /// Peer reset or aborted the connection; only explainable reset kinds are trusted.
    Reset(io::ErrorKind),
    /// No EOF or reset was observed before the deadline.
    Timeout,
    /// Unexpected data arrived while waiting for closure.
    UnexpectedData(usize),
    /// A read error that does not represent a trusted connection close.
    UnexpectedError(io::ErrorKind, String),
}

impl CloseObservation {
    /// Returns true only for EOF or an explainable connection reset kind.
    pub fn is_trusted_close(&self) -> bool {
        match self {
            Self::Eof => true,
            Self::Reset(kind) => matches!(
                kind,
                io::ErrorKind::ConnectionReset
                    | io::ErrorKind::ConnectionAborted
                    | io::ErrorKind::BrokenPipe
            ),
            Self::Timeout | Self::UnexpectedData(_) | Self::UnexpectedError(_, _) => false,
        }
    }

    /// Short label used in evidence lines.
    pub fn label(&self) -> String {
        match self {
            Self::Eof => "eof".to_owned(),
            Self::Reset(kind) => format!("reset:{kind:?}"),
            Self::Timeout => "timeout".to_owned(),
            Self::UnexpectedData(count) => format!("unexpected_data:{count}"),
            Self::UnexpectedError(kind, _) => format!("unexpected_error:{kind:?}"),
        }
    }
}

/// Observes peer closure until `deadline`, distinguishing EOF, explainable reset,
/// timeout, unexpected data, and non-close errors.
pub async fn observe_close<S: AsyncRead + Unpin>(
    stream: &mut S,
    deadline: tokio::time::Instant,
) -> CloseObservation {
    let mut buffer = [0u8; 1024];
    match tokio::time::timeout_at(deadline, stream.read(&mut buffer)).await {
        Err(_) => CloseObservation::Timeout,
        Ok(Ok(0)) => CloseObservation::Eof,
        Ok(Ok(count)) => CloseObservation::UnexpectedData(count),
        Ok(Err(error))
            if matches!(
                error.kind(),
                io::ErrorKind::ConnectionReset
                    | io::ErrorKind::ConnectionAborted
                    | io::ErrorKind::BrokenPipe
            ) =>
        {
            CloseObservation::Reset(error.kind())
        }
        Ok(Err(error)) => CloseObservation::UnexpectedError(error.kind(), error.to_string()),
    }
}

/// Evidence that a sampled producer stopped making progress before completion.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StallEvidence {
    /// Sampled counters in order.
    pub samples: Vec<usize>,
    /// Number of consecutive unchanged intervals at the end of the sample list.
    pub stable_intervals: usize,
}

/// Requires an initial nonzero sample, at least `required_stable_intervals`
/// unchanged trailing samples, and that the last sample is below `total_limit`.
///
/// A continuously slow writer never produces the required trailing plateau and
/// returns `None`; zero samples are rejected as missing prior writes.
pub fn detect_stall(
    samples: &[usize],
    required_stable_intervals: usize,
    total_limit: usize,
) -> Option<StallEvidence> {
    if samples.len() < required_stable_intervals + 1 {
        return None;
    }
    let first = *samples.first()?;
    let last = *samples.last()?;
    if first == 0 || last == 0 || last >= total_limit {
        return None;
    }
    let mut stable_intervals = 0usize;
    for pair in samples.windows(2).rev() {
        if pair[0] == pair[1] && pair[1] > 0 {
            stable_intervals += 1;
        } else {
            break;
        }
    }
    if stable_intervals < required_stable_intervals {
        return None;
    }
    Some(StallEvidence {
        samples: samples.to_vec(),
        stable_intervals,
    })
}

fn parse_status(head: &str) -> io::Result<u16> {
    let line = head.lines().next().unwrap_or("");
    let mut parts = line.split_whitespace();
    let _version = parts.next();
    let status = parts
        .next()
        .and_then(|value| value.parse::<u16>().ok())
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "missing HTTP status"))?;
    Ok(status)
}

fn find_subsequence(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() {
        return Some(0);
    }
    haystack
        .windows(needle.len())
        .position(|window| window == needle)
}

async fn timeout_at<F: Future>(
    deadline: tokio::time::Instant,
    label: &str,
    future: F,
) -> io::Result<F::Output> {
    match tokio::time::timeout_at(deadline, future).await {
        Ok(output) => Ok(output),
        Err(_) => Err(io::Error::new(
            io::ErrorKind::TimedOut,
            format!("timed out during {label}"),
        )),
    }
}

/// Deterministic chunk generator used by streaming and backpressure tests.
pub fn pattern_chunk(index: usize, length: usize) -> Bytes {
    let mut data = Vec::with_capacity(length);
    for position in 0..length {
        let value = ((index * 31 + position * 17 + 7) % 251) as u8;
        data.push(value);
    }
    Bytes::from(data)
}

/// Incremental FNV-1a checksum update.
pub fn fnv1a_update(hash: &mut u64, bytes: &[u8]) {
    for byte in bytes {
        *hash ^= *byte as u64;
        *hash = hash.wrapping_mul(0x100000001b3);
    }
}

/// FNV-1a checksum used to assert stream content without retaining every byte.
pub fn fnv1a(bytes: &[u8]) -> u64 {
    let mut hash = 0xcbf29ce484222325u64;
    fnv1a_update(&mut hash, bytes);
    hash
}

/// Initial FNV-1a offset basis.
pub const FNV1A_OFFSET_BASIS: u64 = 0xcbf29ce484222325;

/// Prints one structured evidence line.
pub fn evidence(label: &str, kind: TransportKind, fields: &[(&str, String)]) {
    let mut line = format!("PROTO_EVIDENCE label={label} transport={}", kind.label());
    for (key, value) in fields {
        line.push(' ');
        line.push_str(key);
        line.push('=');
        line.push_str(value);
    }
    println!("{line}");
}

/// Wraps an async block with a hard timeout and returns elapsed milliseconds.
pub async fn with_deadline_ms<F: Future<Output = ()>>(
    label: &str,
    timeout: Duration,
    future: F,
) -> Result<u128, String> {
    let started = std::time::Instant::now();
    match tokio::time::timeout(timeout, future).await {
        Ok(()) => Ok(started.elapsed().as_millis()),
        Err(_) => Err(format!(
            "{label} exceeded timeout cap {} ms",
            timeout.as_millis()
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::detect_stall;
    use super::{CloseObservation, observe_close};
    use std::io;
    use std::pin::Pin;
    use std::task::{Context, Poll};
    use tokio::io::{AsyncRead, ReadBuf};

    struct OneShotReader {
        item: Option<io::Result<u8>>,
    }

    impl AsyncRead for OneShotReader {
        fn poll_read(
            mut self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            match self.item.take() {
                Some(Ok(byte)) => {
                    buf.put_slice(&[byte]);
                    Poll::Ready(Ok(()))
                }
                Some(Err(error)) => Poll::Ready(Err(error)),
                None => Poll::Pending,
            }
        }
    }

    #[tokio::test]
    async fn close_observation_distinguishes_eof_reset_and_non_close_error() {
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_millis(80);

        // Use a real duplex EOF source for the EOF case.
        let (mut client, server) = tokio::io::duplex(16);
        drop(server);
        assert_eq!(
            observe_close(&mut client, deadline).await,
            CloseObservation::Eof
        );

        let mut reset_reader = OneShotReader {
            item: Some(Err(io::Error::new(
                io::ErrorKind::ConnectionReset,
                "scripted reset",
            ))),
        };
        assert_eq!(
            observe_close(&mut reset_reader, deadline).await,
            CloseObservation::Reset(io::ErrorKind::ConnectionReset)
        );

        let mut broken_reader = OneShotReader {
            item: Some(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "scripted pipe",
            ))),
        };
        assert_eq!(
            observe_close(&mut broken_reader, deadline).await,
            CloseObservation::Reset(io::ErrorKind::BrokenPipe)
        );

        let mut other_error_reader = OneShotReader {
            item: Some(Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "scripted non-close error",
            ))),
        };
        let observation = observe_close(&mut other_error_reader, deadline).await;
        assert!(matches!(
            observation,
            CloseObservation::UnexpectedError(io::ErrorKind::PermissionDenied, _)
        ));
        assert!(!observation.is_trusted_close());

        let mut data_reader = OneShotReader {
            item: Some(Ok(b'x')),
        };
        assert_eq!(
            observe_close(&mut data_reader, deadline).await,
            CloseObservation::UnexpectedData(1)
        );
    }

    #[tokio::test]
    async fn close_observation_reports_late_close_timeout() {
        let (_client, mut server) = tokio::io::duplex(16);
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_millis(60);
        let observation = observe_close(&mut server, deadline).await;
        assert_eq!(observation, CloseObservation::Timeout);
        assert!(!observation.is_trusted_close());
    }

    #[test]
    fn stall_detection_requires_nonzero_plateau_and_rejects_slow_progress() {
        let stalled = detect_stall(&[128, 128, 128], 2, 1024).expect("plateau is stalled");
        assert_eq!(stalled.stable_intervals, 2);
        assert_eq!(stalled.samples, vec![128, 128, 128]);

        assert_eq!(detect_stall(&[128, 129, 130, 131], 2, 1024), None);
        assert_eq!(detect_stall(&[0, 0, 0], 2, 1024), None);
        assert_eq!(detect_stall(&[128, 128, 129], 2, 1024), None);
        assert_eq!(detect_stall(&[128, 128, 1024], 2, 1024), None);
        assert_eq!(detect_stall(&[128, 128], 2, 1024), None);
    }
}
