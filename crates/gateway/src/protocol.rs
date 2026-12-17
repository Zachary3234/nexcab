//! Hyper-based request preflight, response framing observation, and upstream
//! response validation used by the production gateway connection layer.

use std::collections::VecDeque;
use std::io;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Waker};

use bytes::Bytes;
use http_body_util::combinators::UnsyncBoxBody;
use http_body_util::{BodyExt, Empty, Full};
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper::{Request, Response, StatusCode};
use hyper_util::rt::TokioIo;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::watch;

/// Boxed response body used by the production gateway Hyper handlers.
pub type BoxBody = UnsyncBoxBody<Bytes, io::Error>;

/// Wraps a Hyper incoming body as the gateway response body.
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

/// Production request head limit (request line plus headers, CRLF included).
pub const MAX_REQUEST_HEAD_BYTES: usize = 32 * 1024;
/// Production single request line/header line limit (CRLF included).
pub const MAX_HEADER_LINE_BYTES: usize = 8 * 1024;
/// Production maximum header count.
pub const MAX_HEADER_COUNT: usize = 128;
/// Maximum response headers on the client wire: the 128-field upstream input
/// limit plus gateway-added Server, Connection, and framing headers with
/// slack for Hyper's implicit header handling.
const MAX_RESPONSE_OUTPUT_HEADERS: usize = MAX_HEADER_COUNT + 4;
/// Maximum response head bytes on the client wire: the 64 KiB upstream input
/// limit plus slack for gateway-added headers.
const MAX_RESPONSE_OUTPUT_HEAD_BYTES: usize = MAX_RESPONSE_HEAD_BYTES + 4096;
/// Production maximum chunk-size line limit (CRLF included).
pub const MAX_CHUNK_LINE_BYTES: usize = 1024;
/// Production maximum chunked trailer block limit (CRLF included).
pub const MAX_CHUNK_TRAILER_BYTES: usize = 8 * 1024;
/// Production upstream response head limit.
pub const MAX_RESPONSE_HEAD_BYTES: usize = 64 * 1024;
/// Policy used for HTTP/1.0 requests carrying `Transfer-Encoding: chunked`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Http10ChunkedPolicy {
    /// Reject HTTP/1.0 chunked requests as invalid (Hyper's native behavior).
    Reject,
    /// Normalize the transport head so Hyper accepts the chunked body while
    /// preserving the HTTP/1.0 keep-alive decision.
    NormalizeToHttp11,
}

/// Which request phase was active when a preflight error was observed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ErrorPhase {
    /// Request head parsing.
    Head,
    /// Request target validation.
    Target,
    /// Request body framing validation.
    Body,
}

/// Contract-mapped local error response description.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PreflightError {
    /// HTTP status code.
    pub status: u16,
    /// HTTP reason phrase.
    pub reason: &'static str,
    /// Response body bytes as text.
    pub body: &'static str,
    /// Phase where the error was detected.
    pub phase: ErrorPhase,
    /// Diagnostic detail.
    pub detail: String,
}

impl PreflightError {
    fn too_large(detail: &str) -> Self {
        Self {
            status: 431,
            reason: "Request Header Fields Too Large",
            body: "bad request\n",
            phase: ErrorPhase::Head,
            detail: detail.to_owned(),
        }
    }

    fn unsupported_version(detail: &str) -> Self {
        Self {
            status: 505,
            reason: "HTTP Version Not Supported",
            body: "bad request\n",
            phase: ErrorPhase::Head,
            detail: detail.to_owned(),
        }
    }

    fn bad_head(detail: &str) -> Self {
        Self {
            status: 400,
            reason: "Bad Request",
            body: "bad request\n",
            phase: ErrorPhase::Head,
            detail: detail.to_owned(),
        }
    }

    fn bad_target(detail: &str) -> Self {
        Self {
            status: 400,
            reason: "Bad Request",
            body: "invalid request target\n",
            phase: ErrorPhase::Target,
            detail: detail.to_owned(),
        }
    }

    fn bad_body(detail: &str) -> Self {
        Self {
            status: 400,
            reason: "Bad Request",
            body: "invalid request body\n",
            phase: ErrorPhase::Body,
            detail: detail.to_owned(),
        }
    }
}

/// Options for the isolated preflight server prototype.
#[derive(Clone, Debug)]
pub struct PreflightOptions {
    /// HTTP/1.0 chunked compatibility policy.
    pub http10_chunked: Http10ChunkedPolicy,
    /// Hyper `max_buf_size` override (A budget allows 40 KiB).
    pub max_buf_size: Option<usize>,
    /// Hyper `max_header_size` configuration.
    pub max_header_size: usize,
    /// Hyper `max_headers` configuration.
    pub max_headers: usize,
    /// Single request/header line limit (from GatewayLimits).
    pub max_line_bytes: usize,
}

impl Default for PreflightOptions {
    fn default() -> Self {
        Self {
            http10_chunked: Http10ChunkedPolicy::NormalizeToHttp11,
            max_buf_size: Some(40 * 1024),
            max_header_size: MAX_REQUEST_HEAD_BYTES,
            max_headers: MAX_HEADER_COUNT,
            max_line_bytes: MAX_HEADER_LINE_BYTES,
        }
    }
}

/// Shared stop signal that wakes a parked preflight reader.
pub struct StopGate {
    stopped: AtomicBool,
    waker: Mutex<Option<Waker>>,
}

impl StopGate {
    /// Creates a new stop gate.
    pub fn new() -> Arc<Self> {
        Arc::new(Self {
            stopped: AtomicBool::new(false),
            waker: Mutex::new(None),
        })
    }

    /// Signals stop and wakes a parked reader.
    pub fn stop(&self) {
        self.stopped.store(true, Ordering::SeqCst);
        if let Some(waker) = self.waker.lock().expect("stop waker lock").take() {
            waker.wake();
        }
    }

    /// Returns whether stop was signalled.
    pub fn is_stopped(&self) -> bool {
        self.stopped.load(Ordering::SeqCst)
    }

    fn register(&self, waker: &Waker) {
        if self.stopped.load(Ordering::SeqCst) {
            waker.wake_by_ref();
            return;
        }
        let mut slot = self.waker.lock().expect("stop waker lock");
        match slot.as_ref() {
            Some(existing) if existing.will_wake(waker) => {}
            _ => *slot = Some(waker.clone()),
        }
    }
}

/// Validated raw trailer bytes captured from a chunked request body.
pub type TrailerCapture = Arc<Mutex<Vec<u8>>>;

/// Raw request method and target preserved from the validated request line.
#[derive(Clone, Debug)]
pub struct RequestMeta {
    /// Request method.
    pub method: String,
    /// Raw request target bytes as text.
    pub target: String,
    /// Raw validated trailer block bytes captured from the client wire.
    pub raw_trailers: TrailerCapture,
}

/// Shared error, stop, and response-wire completion state per connection.
pub struct PreflightShared {
    /// First contract error observed by the preflight scanner.
    pub error: Mutex<Option<PreflightError>>,
    /// Number of complete request heads accepted.
    pub accepted_heads: AtomicUsize,
    /// Number of responses whose body ended with an error.
    pub failed_responses: AtomicUsize,
    /// Whether a pending preflight error response must be suppressed.
    pub suppress_error_response: AtomicBool,
    /// Whether a write/flush failure was observed on the client stream.
    pub client_write_failed: AtomicBool,
    /// Whether Hyper error was deliberately injected by preflight read errors.
    pub preflight_error_injected: AtomicBool,
    /// Responses observed complete on the wire and successfully flushed.
    pub flushed_complete_responses: AtomicUsize,
    /// Per-response metadata pushed by the service for wire framing observation.
    wire_meta: Mutex<VecDeque<WireMeta>>,
    /// Per-response output metadata for client wire trailer injection.
    response_output_meta: Mutex<VecDeque<ResponseOutputMeta>>,
    /// Per-request raw method/target metadata for the service handler.
    request_meta: Mutex<VecDeque<RequestMeta>>,
    /// Whether wire framing could not be confirmed.
    pub wire_framing_failed: AtomicBool,
    /// Waker for a preflight reader waiting for prior responses before
    /// reporting a subsequent request-head error.
    response_waker: Mutex<Option<Waker>>,
}

impl PreflightShared {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            error: Mutex::new(None),
            accepted_heads: AtomicUsize::new(0),
            failed_responses: AtomicUsize::new(0),
            suppress_error_response: AtomicBool::new(false),
            client_write_failed: AtomicBool::new(false),
            preflight_error_injected: AtomicBool::new(false),
            flushed_complete_responses: AtomicUsize::new(0),
            wire_meta: Mutex::new(VecDeque::new()),
            response_output_meta: Mutex::new(VecDeque::new()),
            request_meta: Mutex::new(VecDeque::new()),
            wire_framing_failed: AtomicBool::new(false),
            response_waker: Mutex::new(None),
        })
    }

    fn record_error(&self, error: PreflightError) {
        let mut slot = self.error.lock().expect("preflight error lock");
        if slot.is_none() {
            *slot = Some(error);
        }
    }

    fn wake_response_waiter(&self) {
        if let Some(waker) = self
            .response_waker
            .lock()
            .expect("response waker lock")
            .take()
        {
            waker.wake();
        }
    }

    fn note_wire_framing_failed(&self) {
        self.wire_framing_failed.store(true, Ordering::SeqCst);
        self.suppress_error_response.store(true, Ordering::SeqCst);
        self.wake_response_waiter();
    }

    fn register_response_waker(&self, waker: &Waker) {
        let mut slot = self.response_waker.lock().expect("response waker lock");
        match slot.as_ref() {
            Some(existing) if existing.will_wake(waker) => {}
            _ => *slot = Some(waker.clone()),
        }
    }
}

struct WireMeta {
    is_head: bool,
    status: u16,
}

/// Response trailer block captured from the upstream wire for client output.
#[derive(Clone)]
pub struct ResponseTrailerCapture(pub TrailerCapture);

struct ResponseOutputMeta {
    is_head: bool,
    status: u16,
    raw_trailers: TrailerCapture,
}

enum WireChunkPhase {
    Line(Vec<u8>),
    Data(u64),
    Crlf([u8; 2], usize),
    Trailer { line: Vec<u8>, block: Vec<u8> },
}

#[derive(Debug, PartialEq, Eq)]
enum WireChunkStep {
    Pending(usize),
    Complete(usize),
    Failed(usize),
}

struct WireChunkState {
    phase: WireChunkPhase,
}

impl WireChunkState {
    fn new() -> Self {
        Self {
            phase: WireChunkPhase::Line(Vec::new()),
        }
    }

    fn feed(&mut self, data: &[u8]) -> WireChunkStep {
        let mut index = 0usize;
        while index < data.len() {
            let mut next_phase = None;
            let mut failed = false;
            match &mut self.phase {
                WireChunkPhase::Line(line) => {
                    let byte = data[index];
                    index += 1;
                    line.push(byte);
                    if line.len() > 1024 {
                        failed = true;
                    } else if byte == b'\n' {
                        if line.len() < 2 || line[line.len() - 2] != b'\r' {
                            failed = true;
                        } else if let Some(size) = validate_chunk_size_line(line) {
                            next_phase = Some(if size == 0 {
                                WireChunkPhase::Trailer {
                                    line: Vec::new(),
                                    block: Vec::new(),
                                }
                            } else {
                                WireChunkPhase::Data(size)
                            });
                        } else {
                            failed = true;
                        }
                    }
                }
                WireChunkPhase::Data(remaining) => {
                    let available = data.len() - index;
                    let take = available.min(usize::try_from(*remaining).unwrap_or(usize::MAX));
                    index += take;
                    *remaining -= take as u64;
                    if *remaining == 0 {
                        next_phase = Some(WireChunkPhase::Crlf([0, 0], 0));
                    }
                }
                WireChunkPhase::Crlf(bytes, filled) => {
                    bytes[*filled] = data[index];
                    *filled += 1;
                    index += 1;
                    if *filled == 2 {
                        if bytes != b"\r\n" {
                            failed = true;
                        } else {
                            next_phase = Some(WireChunkPhase::Line(Vec::new()));
                        }
                    }
                }
                WireChunkPhase::Trailer { line, block } => {
                    let byte = data[index];
                    index += 1;
                    line.push(byte);
                    if line.len() > MAX_HEADER_LINE_BYTES
                        || block.len().saturating_add(line.len()) > MAX_CHUNK_TRAILER_BYTES
                    {
                        failed = true;
                    } else if byte == b'\n' {
                        if line.len() < 2 || line[line.len() - 2] != b'\r' {
                            failed = true;
                        } else if line.len() == 2 {
                            block.extend_from_slice(line);
                            if validate_trailer_block(block) {
                                return WireChunkStep::Complete(index);
                            }
                            failed = true;
                        } else {
                            block.extend_from_slice(line);
                            line.clear();
                        }
                    }
                }
            }
            if failed {
                return WireChunkStep::Failed(index);
            }
            if let Some(phase) = next_phase {
                self.phase = phase;
            }
        }
        WireChunkStep::Pending(index)
    }
}

fn validate_trailer_block(block: &[u8]) -> bool {
    if block.is_empty() || block.len() > MAX_CHUNK_TRAILER_BYTES + 2 {
        return false;
    }
    let mut synthetic = Vec::with_capacity(block.len() + 32);
    synthetic.extend_from_slice(b"HTTP/1.1 200 OK\r\n");
    synthetic.extend_from_slice(block);
    let mut headers = [httparse::EMPTY_HEADER; MAX_HEADER_COUNT];
    let mut response = httparse::Response::new(&mut headers);
    matches!(
        response.parse(&synthetic),
        Ok(httparse::Status::Complete(used)) if used == synthetic.len()
    )
}

enum WireBodyState {
    Head,
    Fixed(u64),
    Chunked(WireChunkState),
    UntilEof,
    Failed,
}

struct ResponseWireObserver {
    shared: Arc<PreflightShared>,
    head_buf: Vec<u8>,
    state: WireBodyState,
    failed: bool,
}

fn validate_chunk_size_line(line: &[u8]) -> Option<u64> {
    if line.len() < 3 || !line.ends_with(b"\r\n") {
        return None;
    }
    let content = &line[..line.len() - 2];
    let delimiter = content
        .iter()
        .position(|byte| matches!(*byte, b';' | b' ' | b'\t'))
        .unwrap_or(content.len());
    let size_part = &content[..delimiter];
    if size_part.is_empty() || !size_part.iter().all(|byte| byte.is_ascii_hexdigit()) {
        return None;
    }
    match httparse::parse_chunk_size(line) {
        Ok(httparse::Status::Complete((used, size))) if used == line.len() => {
            let strict = u64::from_str_radix(std::str::from_utf8(size_part).ok()?, 16).ok()?;
            if strict == size { Some(size) } else { None }
        }
        _ => None,
    }
}

impl ResponseWireObserver {
    fn new(shared: Arc<PreflightShared>) -> Self {
        Self {
            shared,
            head_buf: Vec::new(),
            state: WireBodyState::Head,
            failed: false,
        }
    }

    fn is_failed(&self) -> bool {
        self.failed
    }

    fn fail(&mut self) {
        if !self.failed {
            self.failed = true;
            self.state = WireBodyState::Failed;
            self.shared.note_wire_framing_failed();
        }
    }

    fn feed(&mut self, data: &[u8]) -> usize {
        let mut completed = 0usize;
        let mut index = 0usize;
        while index < data.len() && !self.failed {
            match &mut self.state {
                WireBodyState::Head => {
                    self.head_buf.push(data[index]);
                    index += 1;
                    if self.head_buf.len() > MAX_RESPONSE_OUTPUT_HEAD_BYTES {
                        self.fail();
                        break;
                    }
                    if self.head_buf.ends_with(b"\r\n\r\n") {
                        let head = std::mem::take(&mut self.head_buf);
                        let mut headers = [httparse::EMPTY_HEADER; MAX_RESPONSE_OUTPUT_HEADERS];
                        let mut response = httparse::Response::new(&mut headers);
                        let parsed = matches!(
                            response.parse(&head),
                            Ok(httparse::Status::Complete(used)) if used == head.len()
                        );
                        if !parsed {
                            self.fail();
                            break;
                        }
                        let status = response.code.unwrap_or(0);
                        if (100..200).contains(&status) && status != 101 {
                            continue;
                        }
                        let meta = self
                            .shared
                            .wire_meta
                            .lock()
                            .expect("wire meta lock")
                            .pop_front();
                        let is_head = meta.as_ref().is_some_and(|value| value.is_head);
                        let meta_status = meta.map(|value| value.status).unwrap_or(0);
                        let effective_status = if status == 0 { meta_status } else { status };
                        let bodyless = is_head
                            || effective_status == 204
                            || effective_status == 304
                            || (100..200).contains(&effective_status);
                        let mut content_length = None;
                        let mut chunked = false;
                        let mut transfer_seen = false;
                        let mut invalid = false;
                        for header in response.headers.iter() {
                            if header.name.eq_ignore_ascii_case("content-length") {
                                if content_length.is_some() {
                                    invalid = true;
                                    break;
                                }
                                match std::str::from_utf8(header.value)
                                    .ok()
                                    .and_then(|value| value.trim().parse::<u64>().ok())
                                {
                                    Some(length) => content_length = Some(length),
                                    None => {
                                        invalid = true;
                                        break;
                                    }
                                }
                            } else if header.name.eq_ignore_ascii_case("transfer-encoding") {
                                if transfer_seen {
                                    invalid = true;
                                    break;
                                }
                                transfer_seen = true;
                                if !std::str::from_utf8(header.value)
                                    .map(|value| value.trim().eq_ignore_ascii_case("chunked"))
                                    .unwrap_or(false)
                                {
                                    invalid = true;
                                    break;
                                }
                                chunked = true;
                            }
                        }
                        if invalid || (chunked && content_length.is_some()) {
                            self.fail();
                            break;
                        }
                        if bodyless {
                            self.state = WireBodyState::Head;
                            completed += 1;
                        } else if chunked {
                            self.state = WireBodyState::Chunked(WireChunkState::new());
                        } else if let Some(length) = content_length {
                            if length == 0 {
                                self.state = WireBodyState::Head;
                                completed += 1;
                            } else {
                                self.state = WireBodyState::Fixed(length);
                            }
                        } else {
                            self.state = WireBodyState::UntilEof;
                        }
                    }
                }
                WireBodyState::Fixed(remaining) => {
                    let available = data.len() - index;
                    let take = available.min(usize::try_from(*remaining).unwrap_or(usize::MAX));
                    index += take;
                    *remaining -= take as u64;
                    if *remaining == 0 {
                        self.state = WireBodyState::Head;
                        completed += 1;
                    }
                }
                WireBodyState::Chunked(chunked) => match chunked.feed(&data[index..]) {
                    WireChunkStep::Pending(used) => {
                        index += used;
                    }
                    WireChunkStep::Complete(used) => {
                        index += used;
                        self.state = WireBodyState::Head;
                        completed += 1;
                    }
                    WireChunkStep::Failed(_used) => {
                        self.fail();
                        break;
                    }
                },
                WireBodyState::UntilEof => {
                    index = data.len();
                }
                WireBodyState::Failed => break,
            }
        }
        completed
    }
}

type BoxHandler = Arc<
    dyn Fn(
            Request<Incoming>,
        ) -> Pin<
            Box<
                dyn std::future::Future<
                        Output = Result<Response<BoxBody>, std::convert::Infallible>,
                    > + Send,
            >,
        > + Send
        + Sync,
>;

/// Removes hop-by-hop `Trailer` header lines from an outgoing head and keeps
/// close-delimited responses on the HTTP/1.1 status line. Hyper 1.13's server
/// encoder only selects close-delimited framing when the response version is
/// HTTP/1.0; the gateway restores HTTP/1.1 on the wire for that framing mode.
fn filter_outgoing_head(head: &[u8]) -> Vec<u8> {
    let end = head.len().saturating_sub(2);
    let text = String::from_utf8_lossy(&head[..end]);
    let mut output = Vec::with_capacity(head.len());
    for (index, line) in text.split("\r\n").enumerate() {
        if index > 0 {
            if let Some((name, _)) = line.split_once(':') {
                if name.eq_ignore_ascii_case("trailer") {
                    continue;
                }
            }
        } else if let Some(rest) = line.strip_prefix("HTTP/1.0 ") {
            output.extend_from_slice(format!("HTTP/1.1 {rest}").as_bytes());
            output.extend_from_slice(b"\r\n");
            continue;
        }
        output.extend_from_slice(line.as_bytes());
        output.extend_from_slice(b"\r\n");
    }
    output
}

/// Writes a stream while removing any `Trailer` header line from the first
/// response/request head before it reaches the wire. Hyper still sees the
/// header it needs to encode trailers; the external hop-by-hop contract does
/// not expose it.
pub struct StripTrailerHeaderWriter<W: AsyncWrite + Unpin> {
    raw: W,
    head_buf: Vec<u8>,
    pending: Vec<u8>,
    pending_pos: usize,
    head_done: bool,
}

impl<W: AsyncWrite + Unpin> StripTrailerHeaderWriter<W> {
    /// Wraps a write half.
    pub fn new(raw: W) -> Self {
        Self {
            raw,
            head_buf: Vec::new(),
            pending: Vec::new(),
            pending_pos: 0,
            head_done: false,
        }
    }

    fn filter_head(head: &[u8]) -> Vec<u8> {
        filter_outgoing_head(head)
    }

    fn drain_pending(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while self.pending_pos < self.pending.len() {
            let available =
                match Pin::new(&mut self.raw).poll_write(cx, &self.pending[self.pending_pos..]) {
                    Poll::Ready(Ok(0)) => {
                        return Poll::Ready(Err(io::Error::other("zero-length raw write")));
                    }
                    Poll::Ready(Ok(count)) => count,
                    Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                    Poll::Pending => return Poll::Pending,
                };
            self.pending_pos += available;
        }
        self.pending.clear();
        self.pending_pos = 0;
        Poll::Ready(Ok(()))
    }
}

impl<W: AsyncWrite + Unpin> AsyncWrite for StripTrailerHeaderWriter<W> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if self.pending_pos < self.pending.len() {
            match self.drain_pending(cx) {
                Poll::Ready(Ok(())) => {}
                Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                Poll::Pending => return Poll::Pending,
            }
        }
        if self.head_done {
            return Pin::new(&mut self.raw).poll_write(cx, buf);
        }
        self.head_buf.extend_from_slice(buf);
        if let Some(position) = self.head_buf.windows(4).position(|w| w == b"\r\n\r\n") {
            let head_end = position + 4;
            let head = self.head_buf[..head_end].to_vec();
            let rest = self.head_buf[head_end..].to_vec();
            self.head_buf.clear();
            self.head_done = true;
            let mut filtered = StripTrailerHeaderWriter::<W>::filter_head(&head);
            filtered.extend_from_slice(&rest);
            self.pending = filtered;
            self.pending_pos = 0;
            match self.drain_pending(cx) {
                Poll::Ready(Ok(())) => {}
                Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                Poll::Pending => {}
            }
        }
        Poll::Ready(Ok(buf.len()))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if self.pending_pos < self.pending.len() {
            match self.drain_pending(cx) {
                Poll::Ready(Ok(())) => {}
                Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                Poll::Pending => return Poll::Pending,
            }
        }
        Pin::new(&mut self.raw).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if self.pending_pos < self.pending.len() {
            match self.drain_pending(cx) {
                Poll::Ready(Ok(())) => {}
                Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                Poll::Pending => return Poll::Pending,
            }
        }
        Pin::new(&mut self.raw).poll_shutdown(cx)
    }
}

#[derive(Debug)]
enum RequestWirePhase {
    PassThrough,
    ChunkLine(Vec<u8>),
    ChunkData(u64),
    ChunkCrlf([u8; 2], usize),
    TrailerLine(Vec<u8>),
    Done,
}

/// Streams outgoing request bytes while stripping hop-by-hop Trailer headers
/// and re-injecting the validated raw request trailer block at the terminal
/// chunk. Hyper's client encoder only writes trailer fields declared in the
/// request's Trailer header; capturing the raw block preserves undeclared
/// fields and original casing without buffering the request body.
struct RequestTrailerWriter<W: AsyncWrite + Unpin> {
    raw: W,
    head_buf: Vec<u8>,
    head_done: bool,
    chunked: bool,
    pending: Vec<u8>,
    pending_pos: usize,
    phase: RequestWirePhase,
    raw_trailers: Option<TrailerCapture>,
}

impl<W: AsyncWrite + Unpin> RequestTrailerWriter<W> {
    fn new(raw: W, raw_trailers: Option<TrailerCapture>) -> Self {
        Self {
            raw,
            head_buf: Vec::new(),
            head_done: false,
            chunked: false,
            pending: Vec::new(),
            pending_pos: 0,
            phase: RequestWirePhase::PassThrough,
            raw_trailers,
        }
    }

    fn head_is_chunked(head: &[u8]) -> bool {
        let end = head.len().saturating_sub(2);
        let text = String::from_utf8_lossy(&head[..end]);
        for line in text.split("\r\n").skip(1) {
            if let Some((name, value)) = line.split_once(':') {
                if name.eq_ignore_ascii_case("transfer-encoding") {
                    return value
                        .split(',')
                        .any(|token| token.trim().eq_ignore_ascii_case("chunked"));
                }
            }
        }
        false
    }

    fn drain_pending(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while self.pending_pos < self.pending.len() {
            let available =
                match Pin::new(&mut self.raw).poll_write(cx, &self.pending[self.pending_pos..]) {
                    Poll::Ready(Ok(0)) => {
                        return Poll::Ready(Err(io::Error::other("zero-length raw write")));
                    }
                    Poll::Ready(Ok(count)) => count,
                    Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                    Poll::Pending => return Poll::Pending,
                };
            self.pending_pos += available;
        }
        self.pending.clear();
        self.pending_pos = 0;
        Poll::Ready(Ok(()))
    }

    fn process_body(&mut self, buf: &[u8]) -> io::Result<()> {
        let mut index = 0usize;
        while index < buf.len() {
            let mut trailer_done = false;
            match &mut self.phase {
                RequestWirePhase::PassThrough | RequestWirePhase::Done => {
                    self.pending.extend_from_slice(&buf[index..]);
                    index = buf.len();
                }
                RequestWirePhase::ChunkLine(line) => {
                    let byte = buf[index];
                    index += 1;
                    line.push(byte);
                    if line.len() > MAX_CHUNK_LINE_BYTES + 1024 {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "outgoing chunk line exceeds limit",
                        ));
                    }
                    if byte == b'\n' {
                        let content = &line[..line.len().saturating_sub(2)];
                        let text = String::from_utf8_lossy(content);
                        let size_text = text.split(';').next().unwrap_or("").trim();
                        let size = u64::from_str_radix(size_text, 16).map_err(|_| {
                            io::Error::new(io::ErrorKind::InvalidData, "bad chunk size")
                        })?;
                        self.pending.extend_from_slice(line);
                        line.clear();
                        self.phase = if size == 0 {
                            RequestWirePhase::TrailerLine(Vec::new())
                        } else {
                            RequestWirePhase::ChunkData(size)
                        };
                    }
                }
                RequestWirePhase::ChunkData(remaining) => {
                    let take = ((*remaining).min((buf.len() - index) as u64)) as usize;
                    self.pending.extend_from_slice(&buf[index..index + take]);
                    index += take;
                    *remaining -= take as u64;
                    if *remaining == 0 {
                        self.phase = RequestWirePhase::ChunkCrlf([0, 0], 0);
                    }
                }
                RequestWirePhase::ChunkCrlf(bytes, filled) => {
                    bytes[*filled] = buf[index];
                    *filled += 1;
                    index += 1;
                    if *filled == 2 {
                        self.pending.extend_from_slice(bytes);
                        self.phase = RequestWirePhase::ChunkLine(Vec::new());
                    }
                }
                RequestWirePhase::TrailerLine(line) => {
                    let byte = buf[index];
                    index += 1;
                    line.push(byte);
                    if line.len() > MAX_HEADER_LINE_BYTES + 8 {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "outgoing trailer line exceeds limit",
                        ));
                    }
                    if byte == b'\n' {
                        let content = &line[..line.len().saturating_sub(2)];
                        if content.is_empty() {
                            let injected = self
                                .raw_trailers
                                .as_ref()
                                .map(|capture| {
                                    capture.lock().expect("trailer capture lock").clone()
                                })
                                .unwrap_or_default();
                            if injected.is_empty() {
                                self.pending.extend_from_slice(b"\r\n");
                            } else {
                                self.pending.extend_from_slice(&injected);
                            }
                            trailer_done = true;
                        }
                        line.clear();
                    }
                }
            }
            if trailer_done {
                self.phase = RequestWirePhase::Done;
            }
        }
        Ok(())
    }

    fn process_input(&mut self, buf: &[u8]) -> io::Result<()> {
        if !self.head_done {
            self.head_buf.extend_from_slice(buf);
            if let Some(position) = self.head_buf.windows(4).position(|w| w == b"\r\n\r\n") {
                let head_end = position + 4;
                let head = self.head_buf[..head_end].to_vec();
                let rest = self.head_buf[head_end..].to_vec();
                self.head_buf.clear();
                self.head_done = true;
                let filtered = filter_outgoing_head(&head);
                self.chunked = Self::head_is_chunked(&filtered);
                self.pending.extend_from_slice(&filtered);
                self.phase = if self.chunked {
                    RequestWirePhase::ChunkLine(Vec::new())
                } else {
                    RequestWirePhase::PassThrough
                };
                if !rest.is_empty() {
                    self.process_body(&rest)?;
                }
            } else if self.head_buf.len() > MAX_REQUEST_HEAD_BYTES + 4096 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "outgoing request head exceeds limit",
                ));
            }
            return Ok(());
        }
        self.process_body(buf)
    }
}

impl<W: AsyncWrite + Unpin> AsyncWrite for RequestTrailerWriter<W> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if self.pending_pos < self.pending.len() {
            match self.drain_pending(cx) {
                Poll::Ready(Ok(())) => {}
                Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                Poll::Pending => return Poll::Pending,
            }
        }
        if self.head_done && matches!(self.phase, RequestWirePhase::PassThrough) {
            return Pin::new(&mut self.raw).poll_write(cx, buf);
        }
        if let Err(error) = self.process_input(buf) {
            return Poll::Ready(Err(error));
        }
        match self.drain_pending(cx) {
            Poll::Ready(Ok(())) => Poll::Ready(Ok(buf.len())),
            Poll::Ready(Err(error)) => Poll::Ready(Err(error)),
            Poll::Pending => Poll::Ready(Ok(buf.len())),
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if self.pending_pos < self.pending.len() {
            match self.drain_pending(cx) {
                Poll::Ready(Ok(())) => {}
                Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                Poll::Pending => return Poll::Pending,
            }
        }
        Pin::new(&mut self.raw).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if self.pending_pos < self.pending.len() {
            match self.drain_pending(cx) {
                Poll::Ready(Ok(())) => {}
                Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                Poll::Pending => return Poll::Pending,
            }
        }
        Pin::new(&mut self.raw).poll_shutdown(cx)
    }
}

#[derive(Debug)]
enum ResponseWirePhase {
    Head(Vec<u8>),
    Fixed(u64),
    ChunkLine(Vec<u8>),
    ChunkData(u64),
    ChunkCrlf([u8; 2], usize),
    TrailerLine(Vec<u8>),
    UntilEof,
}

/// Streams client response bytes while replacing Hyper's encoded trailer block
/// with the validated raw trailers captured from the upstream wire. The
/// response body itself is forwarded incrementally; only one input buffer is
/// queued when the socket applies backpressure.
struct ResponseTrailerWriter<W: AsyncWrite + Unpin> {
    raw: W,
    shared: Arc<PreflightShared>,
    pending: Vec<u8>,
    pending_pos: usize,
    phase: ResponseWirePhase,
    current_trailers: TrailerCapture,
}

impl<W: AsyncWrite + Unpin> ResponseTrailerWriter<W> {
    fn new(raw: W, shared: Arc<PreflightShared>) -> Self {
        Self {
            raw,
            shared,
            pending: Vec::new(),
            pending_pos: 0,
            phase: ResponseWirePhase::Head(Vec::new()),
            current_trailers: Arc::new(Mutex::new(Vec::new())),
        }
    }

    fn drain_pending(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while self.pending_pos < self.pending.len() {
            let available =
                match Pin::new(&mut self.raw).poll_write(cx, &self.pending[self.pending_pos..]) {
                    Poll::Ready(Ok(0)) => {
                        return Poll::Ready(Err(io::Error::other("zero-length raw write")));
                    }
                    Poll::Ready(Ok(count)) => count,
                    Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                    Poll::Pending => return Poll::Pending,
                };
            self.pending_pos += available;
        }
        self.pending.clear();
        self.pending_pos = 0;
        Poll::Ready(Ok(()))
    }

    fn handle_head(&mut self, head: &[u8]) -> io::Result<ResponseWirePhase> {
        let mut headers = [httparse::EMPTY_HEADER; MAX_RESPONSE_OUTPUT_HEADERS];
        let mut response = httparse::Response::new(&mut headers);
        match response.parse(head) {
            Ok(httparse::Status::Complete(used)) if used == head.len() => {}
            _ => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "gateway emitted an invalid response head",
                ));
            }
        }
        let status = response.code.unwrap_or(0);
        if (100..200).contains(&status) && status != 101 {
            return Ok(ResponseWirePhase::Head(Vec::new()));
        }
        let meta = self
            .shared
            .response_output_meta
            .lock()
            .expect("response output meta lock")
            .pop_front();
        let is_head = meta.as_ref().is_some_and(|value| value.is_head);
        let meta_status = meta.as_ref().map(|value| value.status).unwrap_or(0);
        let effective_status = if status == 0 { meta_status } else { status };
        if let Some(meta) = meta {
            self.current_trailers = meta.raw_trailers;
        } else {
            self.current_trailers = Arc::new(Mutex::new(Vec::new()));
        }
        let bodyless = is_head
            || effective_status == 204
            || effective_status == 304
            || (100..200).contains(&effective_status);
        let mut chunked = false;
        let mut content_length = None;
        for header in response.headers.iter() {
            if header.name.eq_ignore_ascii_case("transfer-encoding") {
                if std::str::from_utf8(header.value)
                    .map(|value| value.trim().eq_ignore_ascii_case("chunked"))
                    .unwrap_or(false)
                {
                    chunked = true;
                }
            } else if header.name.eq_ignore_ascii_case("content-length") {
                content_length = std::str::from_utf8(header.value)
                    .ok()
                    .and_then(|value| value.trim().parse::<u64>().ok());
            }
        }
        if bodyless {
            return Ok(ResponseWirePhase::Head(Vec::new()));
        }
        if chunked {
            return Ok(ResponseWirePhase::ChunkLine(Vec::new()));
        }
        if let Some(length) = content_length {
            if length == 0 {
                return Ok(ResponseWirePhase::Head(Vec::new()));
            }
            return Ok(ResponseWirePhase::Fixed(length));
        }
        Ok(ResponseWirePhase::UntilEof)
    }

    fn process_input(&mut self, buf: &[u8]) -> io::Result<()> {
        let mut index = 0usize;
        while index < buf.len() {
            let phase = std::mem::replace(&mut self.phase, ResponseWirePhase::UntilEof);
            match phase {
                ResponseWirePhase::Head(mut head) => {
                    let byte = buf[index];
                    index += 1;
                    head.push(byte);
                    if head.len() > MAX_RESPONSE_OUTPUT_HEAD_BYTES {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "outgoing response head exceeds limit",
                        ));
                    }
                    if head.ends_with(b"\r\n\r\n") {
                        let next = self.handle_head(&head)?;
                        self.pending.extend_from_slice(&head);
                        self.phase = next;
                    } else {
                        self.phase = ResponseWirePhase::Head(head);
                    }
                }
                ResponseWirePhase::Fixed(mut remaining) => {
                    let take = ((remaining).min((buf.len() - index) as u64)) as usize;
                    self.pending.extend_from_slice(&buf[index..index + take]);
                    index += take;
                    remaining -= take as u64;
                    self.phase = if remaining == 0 {
                        ResponseWirePhase::Head(Vec::new())
                    } else {
                        ResponseWirePhase::Fixed(remaining)
                    };
                }
                ResponseWirePhase::ChunkLine(mut line) => {
                    let byte = buf[index];
                    index += 1;
                    line.push(byte);
                    if byte == b'\n' {
                        let content = &line[..line.len().saturating_sub(2)];
                        let text = String::from_utf8_lossy(content);
                        let size_text = text.split(';').next().unwrap_or("").trim();
                        let size = u64::from_str_radix(size_text, 16).map_err(|_| {
                            io::Error::new(io::ErrorKind::InvalidData, "bad response chunk size")
                        })?;
                        self.pending.extend_from_slice(&line);
                        self.phase = if size == 0 {
                            ResponseWirePhase::TrailerLine(Vec::new())
                        } else {
                            ResponseWirePhase::ChunkData(size)
                        };
                    } else {
                        self.phase = ResponseWirePhase::ChunkLine(line);
                    }
                }
                ResponseWirePhase::ChunkData(mut remaining) => {
                    let take = ((remaining).min((buf.len() - index) as u64)) as usize;
                    self.pending.extend_from_slice(&buf[index..index + take]);
                    index += take;
                    remaining -= take as u64;
                    self.phase = if remaining == 0 {
                        ResponseWirePhase::ChunkCrlf([0, 0], 0)
                    } else {
                        ResponseWirePhase::ChunkData(remaining)
                    };
                }
                ResponseWirePhase::ChunkCrlf(mut bytes, mut filled) => {
                    bytes[filled] = buf[index];
                    filled += 1;
                    index += 1;
                    if filled == 2 {
                        self.pending.extend_from_slice(&bytes);
                        self.phase = ResponseWirePhase::ChunkLine(Vec::new());
                    } else {
                        self.phase = ResponseWirePhase::ChunkCrlf(bytes, filled);
                    }
                }
                ResponseWirePhase::TrailerLine(mut line) => {
                    let byte = buf[index];
                    index += 1;
                    line.push(byte);
                    if byte == b'\n' {
                        let content = &line[..line.len().saturating_sub(2)];
                        if content.is_empty() {
                            let injected = self
                                .current_trailers
                                .lock()
                                .expect("response trailer capture lock")
                                .clone();
                            if injected.is_empty() {
                                self.pending.extend_from_slice(b"\r\n");
                            } else {
                                self.pending.extend_from_slice(&injected);
                            }
                            self.phase = ResponseWirePhase::Head(Vec::new());
                        } else {
                            line.clear();
                            self.phase = ResponseWirePhase::TrailerLine(line);
                        }
                    } else {
                        self.phase = ResponseWirePhase::TrailerLine(line);
                    }
                }
                ResponseWirePhase::UntilEof => {
                    self.pending.extend_from_slice(&buf[index..]);
                    index = buf.len();
                    self.phase = ResponseWirePhase::UntilEof;
                }
            }
        }
        Ok(())
    }
}

impl<W: AsyncWrite + Unpin> AsyncWrite for ResponseTrailerWriter<W> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if self.pending_pos < self.pending.len() {
            match self.drain_pending(cx) {
                Poll::Ready(Ok(())) => {}
                Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                Poll::Pending => return Poll::Pending,
            }
        }
        if matches!(self.phase, ResponseWirePhase::UntilEof) {
            return Pin::new(&mut self.raw).poll_write(cx, buf);
        }
        if let Err(error) = self.process_input(buf) {
            return Poll::Ready(Err(error));
        }
        match self.drain_pending(cx) {
            Poll::Ready(Ok(())) => Poll::Ready(Ok(buf.len())),
            Poll::Ready(Err(error)) => Poll::Ready(Err(error)),
            Poll::Pending => Poll::Ready(Ok(buf.len())),
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if self.pending_pos < self.pending.len() {
            match self.drain_pending(cx) {
                Poll::Ready(Ok(())) => {}
                Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                Poll::Pending => return Poll::Pending,
            }
        }
        Pin::new(&mut self.raw).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if self.pending_pos < self.pending.len() {
            match self.drain_pending(cx) {
                Poll::Ready(Ok(())) => {}
                Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                Poll::Pending => return Poll::Pending,
            }
        }
        Pin::new(&mut self.raw).poll_shutdown(cx)
    }
}

/// HTTP client connection with upstream response framing validation.
pub struct ValidatedHttpClient {
    /// Hyper request sender.
    pub sender: hyper::client::conn::http1::SendRequest<BoxBody>,
    /// Connection driver task.
    pub task: tokio::task::JoinHandle<Result<(), hyper::Error>>,
    /// Latest upstream response trailer capture slot.
    pub response_trailers: Arc<Mutex<Option<TrailerCapture>>>,
}

struct TrackingInner<W> {
    raw: W,
    observer: ResponseWireObserver,
    pending_completed: usize,
    shared: Arc<PreflightShared>,
}

struct TrackingWriter<W> {
    inner: Arc<Mutex<TrackingInner<W>>>,
}

impl<W> Clone for TrackingWriter<W> {
    fn clone(&self) -> Self {
        Self {
            inner: Arc::clone(&self.inner),
        }
    }
}

impl<W: AsyncWrite + Unpin> TrackingWriter<W> {
    fn new(raw: W, shared: Arc<PreflightShared>) -> Self {
        Self {
            inner: Arc::new(Mutex::new(TrackingInner {
                raw,
                observer: ResponseWireObserver::new(Arc::clone(&shared)),
                pending_completed: 0,
                shared,
            })),
        }
    }

    fn mark_write_failed(inner: &mut TrackingInner<W>) {
        inner
            .shared
            .client_write_failed
            .store(true, Ordering::SeqCst);
        inner
            .shared
            .suppress_error_response
            .store(true, Ordering::SeqCst);
        inner.shared.wake_response_waiter();
    }
}

impl<W: AsyncWrite + Unpin> AsyncWrite for TrackingWriter<W> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let mut inner = self.inner.lock().expect("tracking writer lock");
        let result = Pin::new(&mut inner.raw).poll_write(cx, buf);
        match result {
            Poll::Ready(Ok(count)) => {
                if count > 0 {
                    let completed = inner.observer.feed(&buf[..count]);
                    if inner.observer.is_failed() {
                        TrackingWriter::mark_write_failed(&mut inner);
                        return Poll::Ready(Err(io::Error::other(
                            "response wire framing could not be confirmed",
                        )));
                    }
                    inner.pending_completed += completed;
                }
                Poll::Ready(Ok(count))
            }
            Poll::Ready(Err(error)) => {
                TrackingWriter::mark_write_failed(&mut inner);
                Poll::Ready(Err(error))
            }
            Poll::Pending => Poll::Pending,
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let mut inner = self.inner.lock().expect("tracking writer lock");
        let result = Pin::new(&mut inner.raw).poll_flush(cx);
        match result {
            Poll::Ready(Ok(())) => {
                if inner.pending_completed > 0 {
                    inner
                        .shared
                        .flushed_complete_responses
                        .fetch_add(inner.pending_completed, Ordering::SeqCst);
                    inner.pending_completed = 0;
                    inner.shared.wake_response_waiter();
                }
                Poll::Ready(Ok(()))
            }
            Poll::Ready(Err(error)) => {
                TrackingWriter::mark_write_failed(&mut inner);
                Poll::Ready(Err(error))
            }
            Poll::Pending => Poll::Pending,
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        // The connection driver decides when to shut down the shared write
        // half; Hyper's connection shutdown must not close the socket before
        // the deferred local error response can be written.
        Poll::Ready(Ok(()))
    }
}

async fn write_error_to_shared<W: AsyncWrite + Unpin>(
    writer: &TrackingWriter<W>,
    error: &PreflightError,
) -> io::Result<()> {
    let head = format!(
        "HTTP/1.1 {} {}\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        error.status,
        error.reason,
        error.body.len()
    );
    let bytes = [head.into_bytes(), error.body.as_bytes().to_vec()].concat();
    let mut position = 0usize;
    while position < bytes.len() {
        std::future::poll_fn(|cx| {
            let mut inner = writer.inner.lock().expect("tracking writer lock");
            match Pin::new(&mut inner.raw).poll_write(cx, &bytes[position..]) {
                Poll::Ready(Ok(count)) if count > 0 => {
                    position += count;
                    Poll::Ready(Ok(()))
                }
                Poll::Ready(Ok(_)) => Poll::Ready(Err(io::Error::other("zero-length write"))),
                Poll::Ready(Err(error)) => {
                    TrackingWriter::mark_write_failed(&mut inner);
                    Poll::Ready(Err(error))
                }
                Poll::Pending => Poll::Pending,
            }
        })
        .await?;
    }
    std::future::poll_fn(|cx| {
        let mut inner = writer.inner.lock().expect("tracking writer lock");
        Pin::new(&mut inner.raw).poll_flush(cx)
    })
    .await
}

async fn shutdown_shared<W: AsyncWrite + Unpin>(writer: &TrackingWriter<W>) {
    let _ = std::future::poll_fn(|cx| {
        let mut inner = writer.inner.lock().expect("tracking writer lock");
        Pin::new(&mut inner.raw).poll_shutdown(cx)
    })
    .await;
}

/// Serves one production gateway client connection with Hyper while preserving
/// the gateway request/response contract limits and stop observation.
pub async fn serve_connection<S, F, Fut>(
    stream: S,
    handler: F,
    options: PreflightOptions,
    mut stop: watch::Receiver<bool>,
) -> io::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    F: Fn(Request<Incoming>) -> Fut + Send + Sync + 'static,
    Fut: std::future::Future<Output = Result<Response<BoxBody>, std::convert::Infallible>>
        + Send
        + 'static,
{
    let shared = PreflightShared::new();
    let stop_gate = StopGate::new();
    let (raw_reader, raw_writer) = tokio::io::split(stream);
    let preflight = PreflightRead::new(
        raw_reader,
        options.clone(),
        Arc::clone(&shared),
        Some(Arc::clone(&stop_gate)),
    );
    let writer = TrackingWriter::new(
        ResponseTrailerWriter::new(
            StripTrailerHeaderWriter::new(raw_writer),
            Arc::clone(&shared),
        ),
        Arc::clone(&shared),
    );
    let shared_for_service = Arc::clone(&shared);
    let handler: BoxHandler = Arc::new(move |request| Box::pin(handler(request)));
    let service = service_fn(move |mut request: Request<Incoming>| {
        let handler = Arc::clone(&handler);
        let shared = Arc::clone(&shared_for_service);
        async move {
            if let Some(meta) = shared
                .request_meta
                .lock()
                .expect("request meta lock")
                .pop_front()
            {
                request.extensions_mut().insert(meta);
            }
            let is_head = request.method() == hyper::Method::HEAD;
            let mut response = (handler)(request).await?;
            response = guard_informational(response);
            let status = response.status();
            let raw_trailers = response
                .extensions_mut()
                .remove::<ResponseTrailerCapture>()
                .map(|capture| capture.0)
                .unwrap_or_else(|| Arc::new(Mutex::new(Vec::new())));
            shared
                .wire_meta
                .lock()
                .expect("wire meta lock")
                .push_back(WireMeta {
                    is_head,
                    status: status.as_u16(),
                });
            shared
                .response_output_meta
                .lock()
                .expect("response output meta lock")
                .push_back(ResponseOutputMeta {
                    is_head,
                    status: status.as_u16(),
                    raw_trailers,
                });
            Ok::<_, std::convert::Infallible>(response)
        }
    });
    let mut builder = hyper::server::conn::http1::Builder::new();
    builder.max_headers(options.max_headers);
    builder.max_header_size(options.max_header_size);
    builder.auto_date_header(false);
    builder.title_case_headers(true);
    if let Some(max_buf_size) = options.max_buf_size {
        builder.max_buf_size(max_buf_size);
    }
    let joined = tokio::io::join(preflight, writer.clone());
    let mut connection = Box::pin(builder.serve_connection(TokioIo::new(joined), service));
    let mut stop_enabled = true;
    if *stop.borrow() {
        stop_gate.stop();
        connection.as_mut().graceful_shutdown();
        stop_enabled = false;
    }
    let hyper_result: Result<(), hyper::Error> = loop {
        tokio::select! {
            biased;
            result = connection.as_mut() => break result,
            changed = stop.changed(), if stop_enabled => {
                match changed {
                    Ok(()) => {
                        if *stop.borrow() {
                            stop_gate.stop();
                            connection.as_mut().graceful_shutdown();
                            stop_enabled = false;
                        }
                    }
                    Err(_) => stop_enabled = false,
                }
            }
        }
    };
    drop(connection);
    let error = shared.error.lock().expect("preflight error lock").clone();
    let hyper_result_error = hyper_result.is_err();
    let injected = shared.preflight_error_injected.load(Ordering::SeqCst);
    let mut suppressed = shared.suppress_error_response.load(Ordering::SeqCst)
        || shared.client_write_failed.load(Ordering::SeqCst)
        || shared.wire_framing_failed.load(Ordering::SeqCst);
    if error.is_some() && hyper_result_error && !injected {
        suppressed = true;
    }
    if error
        .as_ref()
        .is_some_and(|error| error.phase == ErrorPhase::Body)
    {
        suppressed = true;
    }
    if let (Some(error), false) = (&error, suppressed) {
        let _ = write_error_to_shared(&writer, error).await;
    }
    shutdown_shared(&writer).await;
    Ok(())
}

fn guard_informational(response: Response<BoxBody>) -> Response<BoxBody> {
    if response.status().is_informational() {
        let mut guarded = Response::new(full_body("bad upstream response\n"));
        *guarded.status_mut() = StatusCode::BAD_GATEWAY;
        guarded.headers_mut().insert(
            hyper::header::CONTENT_TYPE,
            hyper::header::HeaderValue::from_static("text/plain; charset=utf-8"),
        );
        guarded.headers_mut().insert(
            hyper::header::CONNECTION,
            hyper::header::HeaderValue::from_static("close"),
        );
        guarded
    } else {
        response
    }
}

enum RequestBody {
    ContentLength(u64),
    Chunked(ChunkScanner),
}

struct RequestHeadParsed {
    method: String,
    target: String,
    http_1_0: bool,
    body: Option<RequestBody>,
}

enum RequestState {
    Head,
    Body(RequestBody),
}

#[derive(Debug, PartialEq, Eq)]
enum DeferredGate {
    Pending,
    Release,
    Suppress,
}

fn deferred_gate(shared: &PreflightShared, required: usize, stop_requested: bool) -> DeferredGate {
    let flushed = shared.flushed_complete_responses.load(Ordering::SeqCst);
    let failed = shared.failed_responses.load(Ordering::SeqCst);
    let driver_failed = shared.client_write_failed.load(Ordering::SeqCst)
        || shared.wire_framing_failed.load(Ordering::SeqCst);
    if failed > 0 || stop_requested || driver_failed {
        DeferredGate::Suppress
    } else if flushed < required {
        DeferredGate::Pending
    } else {
        DeferredGate::Release
    }
}

/// AsyncRead wrapper that validates each request head and body framing before
/// forwarding the original bytes to Hyper.
pub struct PreflightRead<S> {
    inner: S,
    raw: Vec<u8>,
    raw_pos: usize,
    out: Vec<u8>,
    out_pos: usize,
    state: RequestState,
    head_buf: Vec<u8>,
    head_line_len: usize,
    head_line_count: usize,
    policy: Http10ChunkedPolicy,
    shared: Arc<PreflightShared>,
    stop: Option<Arc<StopGate>>,
    pause_feed: bool,
    eof_returned: bool,
    deferred_required_responses: usize,
    max_line_bytes: usize,
}

impl<S: AsyncRead + Unpin> PreflightRead<S> {
    fn new(
        inner: S,
        options: PreflightOptions,
        shared: Arc<PreflightShared>,
        stop: Option<Arc<StopGate>>,
    ) -> Self {
        Self {
            inner,
            raw: Vec::new(),
            raw_pos: 0,
            out: Vec::new(),
            out_pos: 0,
            state: RequestState::Head,
            head_buf: Vec::new(),
            head_line_len: 0,
            head_line_count: 0,
            policy: options.http10_chunked,
            shared,
            stop,
            pause_feed: false,
            eof_returned: false,
            deferred_required_responses: 0,
            max_line_bytes: options.max_line_bytes,
        }
    }

    fn fail(&self, error: PreflightError) -> io::Error {
        let message = format!("preflight status={} detail={}", error.status, error.detail);
        self.shared.record_error(error);
        self.shared
            .preflight_error_injected
            .store(true, Ordering::SeqCst);
        io::Error::new(io::ErrorKind::InvalidData, message)
    }

    fn reset_head(&mut self) {
        self.state = RequestState::Head;
        self.head_buf.clear();
        self.head_line_len = 0;
        self.head_line_count = 0;
        self.pause_feed = true;
    }

    fn append_head_byte(&mut self, byte: u8) -> Result<(), PreflightError> {
        self.head_buf.push(byte);
        self.head_line_len += 1;
        if self.head_buf.len() > MAX_REQUEST_HEAD_BYTES {
            return Err(PreflightError::too_large("request head exceeds 32 KiB"));
        }
        if byte == b'\n' {
            if self.head_buf.len() < 2 || self.head_buf[self.head_buf.len() - 2] != b'\r' {
                return Err(PreflightError::bad_head("bare LF in request head"));
            }
            if self.head_line_len > self.max_line_bytes {
                return Err(PreflightError::too_large(
                    "request line/header exceeds configured line limit",
                ));
            }
            let empty_line = self.head_line_len == 2;
            self.head_line_len = 0;
            if empty_line {
                if self.head_line_count == 0 {
                    return Err(PreflightError::bad_head("empty request head"));
                }
                let mut parsed = validate_request_head(&self.head_buf, self.policy)?;
                let http_1_0 = parsed.http_1_0;
                let chunked_request = matches!(parsed.body, Some(RequestBody::Chunked(_)));
                let raw_trailers: TrailerCapture = Arc::new(Mutex::new(Vec::new()));
                if let Some(RequestBody::Chunked(scanner)) = &mut parsed.body {
                    scanner.trailer_capture = Some(Arc::clone(&raw_trailers));
                }
                let rewritten = if http_1_0 && chunked_request {
                    if self.policy == Http10ChunkedPolicy::Reject {
                        return Err(PreflightError::bad_head(
                            "HTTP/1.0 chunked request rejected by policy",
                        ));
                    }
                    normalize_http10_chunked_head(&self.head_buf)
                } else {
                    self.head_buf.clone()
                };
                self.shared
                    .request_meta
                    .lock()
                    .expect("request meta lock")
                    .push_back(RequestMeta {
                        method: parsed.method.clone(),
                        target: parsed.target.clone(),
                        raw_trailers,
                    });
                self.out.extend_from_slice(&rewritten);
                self.shared.accepted_heads.fetch_add(1, Ordering::SeqCst);
                self.head_buf.clear();
                self.head_line_count = 0;
                self.state = match parsed.body {
                    Some(body) => RequestState::Body(body),
                    None => RequestState::Head,
                };
                self.pause_feed = true;
            } else {
                self.head_line_count += 1;
                if self.head_line_count > 1 + MAX_HEADER_COUNT {
                    return Err(PreflightError::too_large("too many request headers"));
                }
            }
        }
        Ok(())
    }

    fn feed_byte(&mut self, byte: u8) -> Result<(), PreflightError> {
        match &mut self.state {
            RequestState::Head => self.append_head_byte(byte)?,
            RequestState::Body(RequestBody::ContentLength(remaining)) => {
                self.out.push(byte);
                *remaining -= 1;
                if *remaining == 0 {
                    self.reset_head();
                }
            }
            RequestState::Body(RequestBody::Chunked(scanner)) => {
                let mut out = std::mem::take(&mut self.out);
                let result = scanner.feed(byte, &mut out);
                self.out = out;
                result?;
                if scanner.complete {
                    self.reset_head();
                }
            }
        }
        Ok(())
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for PreflightRead<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        loop {
            if self.out_pos < self.out.len()
                && (self.raw_pos >= self.raw.len()
                    || self.pause_feed
                    || self.out.len() - self.out_pos >= 8192)
            {
                let available = &self.out[self.out_pos..];
                let count = available.len().min(buf.remaining());
                buf.put_slice(&available[..count]);
                self.out_pos += count;
                if self.out_pos == self.out.len() {
                    self.out.clear();
                    self.out_pos = 0;
                }
                return Poll::Ready(Ok(()));
            }
            if self.deferred_required_responses > 0 {
                let stop_requested = self.stop.as_ref().is_some_and(|stop| stop.is_stopped());
                match deferred_gate(
                    &self.shared,
                    self.deferred_required_responses,
                    stop_requested,
                ) {
                    DeferredGate::Pending => {
                        self.shared.register_response_waker(cx.waker());
                        if let Some(stop) = &self.stop {
                            stop.register(cx.waker());
                        }
                        return Poll::Pending;
                    }
                    DeferredGate::Suppress => {
                        self.deferred_required_responses = 0;
                        self.shared
                            .preflight_error_injected
                            .store(true, Ordering::SeqCst);
                        self.shared
                            .suppress_error_response
                            .store(true, Ordering::SeqCst);
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "preflight deferred error suppressed after response failure/stop",
                        )));
                    }
                    DeferredGate::Release => {}
                }
                self.deferred_required_responses = 0;
                self.shared
                    .preflight_error_injected
                    .store(true, Ordering::SeqCst);
                let detail = self
                    .shared
                    .error
                    .lock()
                    .expect("preflight error lock")
                    .as_ref()
                    .map(|error| error.detail.clone())
                    .unwrap_or_else(|| "subsequent request head error".to_owned());
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("preflight deferred head error detail={detail}"),
                )));
            }
            if let Some(stop) = &self.stop {
                if stop.is_stopped() && matches!(self.state, RequestState::Head) {
                    let accepted = self.shared.accepted_heads.load(Ordering::SeqCst);
                    let flushed = self
                        .shared
                        .flushed_complete_responses
                        .load(Ordering::SeqCst);
                    if flushed >= accepted {
                        self.eof_returned = true;
                        return Poll::Ready(Ok(()));
                    }
                    // Let an accepted in-flight response finish within the
                    // drain budget; the listener aborts the task at the hard
                    // cutoff if it is still pending.
                    self.shared.register_response_waker(cx.waker());
                    stop.register(cx.waker());
                    return Poll::Pending;
                }
            }
            if self.raw_pos < self.raw.len() {
                if self.pause_feed {
                    self.pause_feed = false;
                    if self.out.is_empty() {
                        continue;
                    }
                }
                let byte = self.raw[self.raw_pos];
                self.raw_pos += 1;
                if self.raw_pos == self.raw.len() {
                    self.raw.clear();
                    self.raw_pos = 0;
                }
                if let Err(error) = self.feed_byte(byte) {
                    let subsequent_head_error = self.shared.accepted_heads.load(Ordering::SeqCst)
                        > 0
                        && matches!(error.phase, ErrorPhase::Head | ErrorPhase::Target);
                    if subsequent_head_error {
                        // Keep the first response ordered before the error
                        // response: record the error and wait until every
                        // previously accepted request has produced its full
                        // response before Hyper is allowed to fail the read.
                        self.shared.record_error(error);
                        self.deferred_required_responses =
                            self.shared.accepted_heads.load(Ordering::SeqCst);
                        continue;
                    }
                    return Poll::Ready(Err(self.fail(error)));
                }
                continue;
            }
            if self.eof_returned {
                return Poll::Ready(Ok(()));
            }
            let mut temp = [0u8; 8192];
            let mut readbuf = ReadBuf::new(&mut temp);
            match Pin::new(&mut self.inner).poll_read(cx, &mut readbuf) {
                Poll::Pending => {
                    if let Some(stop) = &self.stop {
                        stop.register(cx.waker());
                    }
                    return Poll::Pending;
                }
                Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                Poll::Ready(Ok(())) => {
                    let count = readbuf.filled().len();
                    if count == 0 {
                        if matches!(self.state, RequestState::Head)
                            && self.head_buf.is_empty()
                            && self.out.is_empty()
                        {
                            self.eof_returned = true;
                            return Poll::Ready(Ok(()));
                        }
                        let error = match self.state {
                            RequestState::Head => {
                                PreflightError::bad_head("truncated request head before CRLF CRLF")
                            }
                            RequestState::Body(_) => {
                                PreflightError::bad_body("truncated request body")
                            }
                        };
                        return Poll::Ready(Err(self.fail(error)));
                    }
                    self.raw.extend_from_slice(readbuf.filled());
                }
            }
        }
    }
}

fn is_token_byte(byte: u8) -> bool {
    matches!(
        byte,
        b'!' | b'#'
            | b'$'
            | b'%'
            | b'&'
            | b'\''
            | b'*'
            | b'+'
            | b'-'
            | b'.'
            | b'^'
            | b'_'
            | b'`'
            | b'|'
            | b'~'
            | b'0'..=b'9'
            | b'A'..=b'Z'
            | b'a'..=b'z'
    )
}

fn check_header_syntax(name: &[u8], value: &[u8]) -> Result<(), PreflightError> {
    if name.is_empty() || !name.iter().all(|byte| is_token_byte(*byte)) {
        return Err(PreflightError::bad_head("invalid header name"));
    }
    let value = std::str::from_utf8(value)
        .map_err(|_| PreflightError::bad_head("header value is not UTF-8"))?;
    if value
        .chars()
        .any(|character| character.is_control() && character != '\t')
    {
        return Err(PreflightError::bad_head(
            "control character in header value",
        ));
    }
    Ok(())
}

fn validate_request_head(
    head: &[u8],
    _policy: Http10ChunkedPolicy,
) -> Result<RequestHeadParsed, PreflightError> {
    let line_end = head
        .windows(2)
        .position(|window| window == b"\r\n")
        .ok_or_else(|| PreflightError::bad_head("request line without CRLF"))?;
    let line = std::str::from_utf8(&head[..line_end])
        .map_err(|_| PreflightError::bad_head("request line is not UTF-8"))?;
    let mut parts = line.split(' ');
    let method = parts.next().unwrap_or("");
    let target = parts.next().unwrap_or("");
    let version = parts.next().unwrap_or("");
    if parts.next().is_some()
        || method.is_empty()
        || target.is_empty()
        || !method.bytes().all(is_token_byte)
    {
        return Err(PreflightError::bad_head("malformed request line"));
    }
    let mut array = [httparse::EMPTY_HEADER; MAX_HEADER_COUNT];
    let mut request = httparse::Request::new(&mut array);
    match request.parse(head) {
        Ok(httparse::Status::Complete(_)) => {}
        Ok(httparse::Status::Partial) => {
            return Err(PreflightError::bad_head("partial request head"));
        }
        Err(httparse::Error::Version) => {
            return Err(PreflightError::unsupported_version(
                "unsupported HTTP version in request line",
            ));
        }
        Err(httparse::Error::TooManyHeaders) => {
            return Err(PreflightError::too_large("too many request headers"));
        }
        Err(_) => return Err(PreflightError::bad_head("httparse rejected request head")),
    }
    let http_1_1 = match version {
        "HTTP/1.1" => true,
        "HTTP/1.0" => false,
        _ => {
            return Err(PreflightError::unsupported_version(
                "only HTTP/1.1 and HTTP/1.0 are accepted",
            ));
        }
    };
    if !target.starts_with('/') {
        return Err(PreflightError::bad_target(
            "request target is not origin-form",
        ));
    }
    let mut content_length: Option<u64> = None;
    let mut transfer_chunked = false;
    let mut transfer_seen = false;
    for header in request.headers.iter() {
        if header.name.is_empty() {
            continue;
        }
        check_header_syntax(header.name.as_bytes(), header.value)?;
        if header.name.eq_ignore_ascii_case("content-length") {
            if content_length.is_some() {
                return Err(PreflightError::bad_head("duplicate Content-Length"));
            }
            let value = std::str::from_utf8(header.value)
                .map_err(|_| PreflightError::bad_head("invalid Content-Length value"))?;
            let trimmed = value.trim_matches([' ', '\t']);
            if trimmed.is_empty() || !trimmed.bytes().all(|byte| byte.is_ascii_digit()) {
                return Err(PreflightError::bad_head("invalid Content-Length value"));
            }
            content_length = Some(
                trimmed
                    .parse::<u64>()
                    .map_err(|_| PreflightError::bad_head("Content-Length overflow"))?,
            );
        } else if header.name.eq_ignore_ascii_case("transfer-encoding") {
            if transfer_seen {
                return Err(PreflightError::bad_head("duplicate Transfer-Encoding"));
            }
            transfer_seen = true;
            let value = std::str::from_utf8(header.value)
                .map_err(|_| PreflightError::bad_head("invalid Transfer-Encoding value"))?;
            let trimmed = value.trim_matches([' ', '\t']);
            if !trimmed.eq_ignore_ascii_case("chunked") {
                return Err(PreflightError::bad_head(
                    "unsupported Transfer-Encoding value",
                ));
            }
            transfer_chunked = true;
        }
    }
    let body = if transfer_chunked {
        if content_length.is_some() {
            return Err(PreflightError::bad_head(
                "Content-Length and Transfer-Encoding coexist",
            ));
        }
        Some(RequestBody::Chunked(ChunkScanner::new()))
    } else {
        content_length.map(RequestBody::ContentLength)
    };
    Ok(RequestHeadParsed {
        method: method.to_owned(),
        target: target.to_owned(),
        http_1_0: !http_1_1,
        body,
    })
}

fn normalize_http10_chunked_head(head: &[u8]) -> Vec<u8> {
    let end = head.len() - 4;
    let text = String::from_utf8_lossy(&head[..end]);
    let mut lines = text.split("\r\n");
    let request_line = lines.next().unwrap_or("");
    let mut output = Vec::new();
    if let Some(prefix) = request_line.strip_suffix(" HTTP/1.0") {
        output.extend_from_slice(format!("{prefix} HTTP/1.1\r\n").as_bytes());
    } else {
        output.extend_from_slice(request_line.as_bytes());
        output.extend_from_slice(b"\r\n");
    }
    let mut keep_alive = false;
    let mut connection_lines = Vec::new();
    let mut other_lines = Vec::new();
    for line in lines {
        if line.is_empty() {
            continue;
        }
        if let Some((name, value)) = line.split_once(':') {
            if name.eq_ignore_ascii_case("connection") {
                connection_lines.push(value.to_owned());
                for token in value.split(',') {
                    if token.trim().eq_ignore_ascii_case("keep-alive") {
                        keep_alive = true;
                    }
                }
                continue;
            }
        }
        other_lines.push(line.to_owned());
    }
    for line in other_lines {
        output.extend_from_slice(line.as_bytes());
        output.extend_from_slice(b"\r\n");
    }
    let connection = if keep_alive { "keep-alive" } else { "close" };
    output.extend_from_slice(format!("Connection: {connection}\r\n\r\n").as_bytes());
    output
}

#[derive(Clone)]
struct ChunkScanner {
    phase: ChunkScannerPhase,
    complete: bool,
    trailer_capture: Option<TrailerCapture>,
}

#[derive(Clone)]
enum ChunkScannerPhase {
    Line(Vec<u8>),
    Data { remaining: u64 },
    Crlf { bytes: [u8; 2], filled: usize },
    Trailer { line: Vec<u8>, consumed: usize },
}

impl ChunkScanner {
    fn new() -> Self {
        Self {
            phase: ChunkScannerPhase::Line(Vec::new()),
            complete: false,
            trailer_capture: None,
        }
    }

    fn feed(&mut self, byte: u8, out: &mut Vec<u8>) -> Result<(), PreflightError> {
        let trailer_capture = self.trailer_capture.clone();
        match &mut self.phase {
            ChunkScannerPhase::Line(line) => {
                line.push(byte);
                if line.len() > MAX_CHUNK_LINE_BYTES {
                    return Err(PreflightError::bad_body("chunk-size line exceeds 1 KiB"));
                }
                if byte == b'\n' {
                    if line.len() < 2 || line[line.len() - 2] != b'\r' {
                        return Err(PreflightError::bad_body("bare LF in chunk-size line"));
                    }
                    let content = &line[..line.len() - 2];
                    if content.iter().any(|b| *b < 0x20 || *b == 0x7f) {
                        return Err(PreflightError::bad_body("control byte in chunk-size line"));
                    }
                    let text = std::str::from_utf8(content)
                        .map_err(|_| PreflightError::bad_body("chunk-size line is not UTF-8"))?;
                    let size_text = text.split(';').next().unwrap_or("");
                    if size_text.is_empty() || !size_text.bytes().all(|b| b.is_ascii_hexdigit()) {
                        return Err(PreflightError::bad_body("invalid chunk size"));
                    }
                    let size = u64::from_str_radix(size_text, 16)
                        .map_err(|_| PreflightError::bad_body("chunk size overflow"))?;
                    out.extend_from_slice(line);
                    self.phase = if size == 0 {
                        ChunkScannerPhase::Trailer {
                            line: Vec::new(),
                            consumed: 0,
                        }
                    } else {
                        ChunkScannerPhase::Data { remaining: size }
                    };
                }
            }
            ChunkScannerPhase::Data { remaining } => {
                out.push(byte);
                *remaining -= 1;
                if *remaining == 0 {
                    self.phase = ChunkScannerPhase::Crlf {
                        bytes: [0, 0],
                        filled: 0,
                    };
                }
            }
            ChunkScannerPhase::Crlf { bytes, filled } => {
                bytes[*filled] = byte;
                *filled += 1;
                if *filled == 2 {
                    if bytes != b"\r\n" {
                        return Err(PreflightError::bad_body("chunk data missing trailing CRLF"));
                    }
                    out.extend_from_slice(b"\r\n");
                    self.phase = ChunkScannerPhase::Line(Vec::new());
                }
            }
            ChunkScannerPhase::Trailer { line, consumed } => {
                if let Some(capture) = &trailer_capture {
                    capture.lock().expect("trailer capture lock").push(byte);
                }
                *consumed += 1;
                if *consumed > MAX_CHUNK_TRAILER_BYTES {
                    return Err(PreflightError::bad_body("chunked trailers exceed 8 KiB"));
                }
                line.push(byte);
                if byte == b'\n' {
                    if line.len() < 2 || line[line.len() - 2] != b'\r' {
                        return Err(PreflightError::bad_body("bare LF in trailer line"));
                    }
                    if line.len() > MAX_HEADER_LINE_BYTES {
                        return Err(PreflightError::bad_body("trailer line exceeds 8 KiB"));
                    }
                    let content = &line[..line.len() - 2];
                    if !content.is_empty() {
                        validate_trailer_line(content)?;
                    }
                    out.extend_from_slice(line);
                    if content.is_empty() {
                        self.complete = true;
                    } else {
                        *line = Vec::new();
                    }
                }
            }
        }
        Ok(())
    }
}

fn validate_trailer_line(content: &[u8]) -> Result<(), PreflightError> {
    if content.starts_with(b" ") || content.starts_with(b"\t") {
        return Err(PreflightError::bad_body("obs-fold trailer rejected"));
    }
    let text = std::str::from_utf8(content)
        .map_err(|_| PreflightError::bad_body("trailer line is not UTF-8"))?;
    let (name, value) = text
        .split_once(':')
        .ok_or_else(|| PreflightError::bad_body("malformed trailer line"))?;
    if name.is_empty() || !name.bytes().all(is_token_byte) {
        return Err(PreflightError::bad_body("invalid trailer name"));
    }
    let value = value.trim_matches([' ', '\t']);
    if value
        .chars()
        .any(|character| character.is_control() && character != '\t')
    {
        return Err(PreflightError::bad_body(
            "control character in trailer value",
        ));
    }
    Ok(())
}

/// AsyncRead wrapper that validates upstream response heads and chunked
/// framing before Hyper's client parser sees them.
pub struct ResponseFramingRead<S> {
    inner: S,
    raw: Vec<u8>,
    raw_pos: usize,
    out: Vec<u8>,
    out_pos: usize,
    head: bool,
    head_buf: Vec<u8>,
    head_line_len: usize,
    head_header_count: usize,
    body: ResponseBodyState,
    pause_feed: bool,
    eof_returned: bool,
    pending_error: Option<io::Error>,
    trailer_slot: Option<Arc<Mutex<Option<TrailerCapture>>>>,
}

enum ResponseBodyState {
    Head,
    ContentLength(u64),
    Chunked(ChunkScanner),
    UntilEof,
    Done,
}

impl<S: AsyncRead + Unpin> ResponseFramingRead<S> {
    fn with_trailer_slot(
        inner: S,
        trailer_slot: Option<Arc<Mutex<Option<TrailerCapture>>>>,
    ) -> Self {
        Self {
            inner,
            raw: Vec::new(),
            raw_pos: 0,
            out: Vec::new(),
            out_pos: 0,
            head: true,
            head_buf: Vec::new(),
            head_line_len: 0,
            head_header_count: 0,
            body: ResponseBodyState::Head,
            pause_feed: false,
            eof_returned: false,
            pending_error: None,
            trailer_slot,
        }
    }

    fn invalid(&self, message: &str) -> io::Error {
        io::Error::new(io::ErrorKind::InvalidData, message.to_owned())
    }

    fn reset_response_head(&mut self) {
        self.head = true;
        self.body = ResponseBodyState::Head;
        self.head_buf.clear();
        self.head_line_len = 0;
        self.head_header_count = 0;
        self.pause_feed = true;
    }

    fn append_head_byte(&mut self, byte: u8) -> io::Result<()> {
        self.head_buf.push(byte);
        self.head_line_len += 1;
        if self.head_buf.len() > MAX_RESPONSE_HEAD_BYTES {
            return Err(self.invalid("upstream response head exceeds 64 KiB"));
        }
        if byte == b'\n' {
            if self.head_buf.len() < 2 || self.head_buf[self.head_buf.len() - 2] != b'\r' {
                return Err(self.invalid("bare LF in upstream response head"));
            }
            if self.head_line_len > MAX_HEADER_LINE_BYTES {
                return Err(self.invalid("upstream response line exceeds 8 KiB"));
            }
            let empty_line = self.head_line_len == 2;
            self.head_line_len = 0;
            if empty_line {
                if self.head_header_count == 0 {
                    return Err(self.invalid("empty upstream response head"));
                }
                let head = self.head_buf.clone();
                let parsed =
                    validate_response_head(&head).map_err(|message| self.invalid(&message))?;
                match parsed {
                    ResponseHeadParsed::Informational => {
                        self.out.extend_from_slice(&head);
                        self.reset_response_head();
                    }
                    ResponseHeadParsed::Final(mut body) => {
                        let capture: TrailerCapture = Arc::new(Mutex::new(Vec::new()));
                        if let ResponseBodyState::Chunked(scanner) = &mut body {
                            scanner.trailer_capture = Some(Arc::clone(&capture));
                        }
                        if let Some(slot) = &self.trailer_slot {
                            *slot.lock().expect("response trailer slot lock") = Some(capture);
                        }
                        self.out.extend_from_slice(&head);
                        self.head = false;
                        self.head_buf.clear();
                        self.head_header_count = 0;
                        self.body = body;
                        self.pause_feed = true;
                    }
                }
            } else {
                self.head_header_count += 1;
                if self.head_header_count > MAX_HEADER_COUNT + 1 {
                    return Err(self.invalid("too many upstream response headers"));
                }
            }
        }
        Ok(())
    }

    fn feed_byte(&mut self, byte: u8) -> io::Result<()> {
        if self.head {
            self.append_head_byte(byte)?;
            return Ok(());
        }
        match &mut self.body {
            ResponseBodyState::ContentLength(remaining) => {
                self.out.push(byte);
                *remaining -= 1;
                if *remaining == 0 {
                    self.body = ResponseBodyState::Done;
                }
            }
            ResponseBodyState::Chunked(scanner) => {
                let mut out = std::mem::take(&mut self.out);
                let result = scanner
                    .feed(byte, &mut out)
                    .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error.detail));
                self.out = out;
                result?;
                if scanner.complete {
                    self.body = ResponseBodyState::Done;
                }
            }
            ResponseBodyState::UntilEof | ResponseBodyState::Done => {
                self.out.push(byte);
            }
            ResponseBodyState::Head => {}
        }
        Ok(())
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for ResponseFramingRead<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        loop {
            if self.out_pos < self.out.len()
                && (self.raw_pos >= self.raw.len()
                    || self.pause_feed
                    || self.out.len() - self.out_pos >= 8192)
            {
                let available = &self.out[self.out_pos..];
                let count = available.len().min(buf.remaining());
                buf.put_slice(&available[..count]);
                self.out_pos += count;
                if self.out_pos == self.out.len() {
                    self.out.clear();
                    self.out_pos = 0;
                }
                return Poll::Ready(Ok(()));
            }
            if self.out_pos == self.out.len() {
                if let Some(error) = self.pending_error.take() {
                    return Poll::Ready(Err(error));
                }
            }
            if self.raw_pos < self.raw.len() {
                if self.pause_feed {
                    self.pause_feed = false;
                    if self.out.is_empty() {
                        continue;
                    }
                }
                let byte = self.raw[self.raw_pos];
                self.raw_pos += 1;
                if self.raw_pos == self.raw.len() {
                    self.raw.clear();
                    self.raw_pos = 0;
                }
                if let Err(error) = self.feed_byte(byte) {
                    self.pending_error = Some(error);
                    self.raw.clear();
                    self.raw_pos = 0;
                    continue;
                }
                continue;
            }
            if self.eof_returned {
                return Poll::Ready(Ok(()));
            }
            let mut temp = [0u8; 8192];
            let mut readbuf = ReadBuf::new(&mut temp);
            match Pin::new(&mut self.inner).poll_read(cx, &mut readbuf) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                Poll::Ready(Ok(())) => {
                    let count = readbuf.filled().len();
                    if count == 0 {
                        if self.head_buf.is_empty() && self.out.is_empty() {
                            self.eof_returned = true;
                            return Poll::Ready(Ok(()));
                        }
                        return Poll::Ready(Err(self.invalid("truncated upstream response")));
                    }
                    self.raw.extend_from_slice(readbuf.filled());
                }
            }
        }
    }
}

enum ResponseHeadParsed {
    Informational,
    Final(ResponseBodyState),
}

fn validate_response_head(head: &[u8]) -> Result<ResponseHeadParsed, String> {
    let line_end = head
        .windows(2)
        .position(|window| window == b"\r\n")
        .ok_or_else(|| "upstream status line without CRLF".to_owned())?;
    let line = std::str::from_utf8(&head[..line_end])
        .map_err(|_| "upstream status line is not UTF-8".to_owned())?;
    let (version, rest) = line
        .split_once(' ')
        .ok_or_else(|| "malformed upstream status line".to_owned())?;
    if version != "HTTP/1.1" && version != "HTTP/1.0" {
        return Err("unsupported upstream HTTP version".to_owned());
    }
    let code_text = rest.split(' ').next().unwrap_or("");
    if code_text.len() != 3 || !code_text.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err("invalid upstream status code".to_owned());
    }
    let code: u16 = code_text
        .parse()
        .map_err(|_| "invalid upstream status code".to_owned())?;
    if !(100..=599).contains(&code) {
        return Err("upstream status code out of range".to_owned());
    }
    if code == 101 {
        return Err("upstream 101 upgrade rejected".to_owned());
    }
    let mut array = [httparse::EMPTY_HEADER; MAX_HEADER_COUNT];
    let mut response = httparse::Response::new(&mut array);
    match response.parse(head) {
        Ok(httparse::Status::Complete(_)) => {}
        Ok(httparse::Status::Partial) => {
            return Err("partial upstream response head".to_owned());
        }
        Err(httparse::Error::TooManyHeaders) => {
            return Err("too many upstream response headers".to_owned());
        }
        Err(_) => return Err("httparse rejected upstream response head".to_owned()),
    }
    let mut content_length: Option<u64> = None;
    let mut transfer_seen = false;
    let mut transfer_chunked = false;
    for header in response.headers.iter() {
        if header.name.is_empty() {
            continue;
        }
        check_header_syntax(header.name.as_bytes(), header.value).map_err(|error| error.detail)?;
        if header.name.eq_ignore_ascii_case("content-length") {
            if content_length.is_some() {
                return Err("duplicate upstream Content-Length".to_owned());
            }
            let value = std::str::from_utf8(header.value)
                .map_err(|_| "upstream Content-Length is not UTF-8".to_owned())?;
            let trimmed = value.trim_matches([' ', '\t']);
            if trimmed.is_empty() || !trimmed.bytes().all(|b| b.is_ascii_digit()) {
                return Err("invalid upstream Content-Length value".to_owned());
            }
            content_length = Some(
                trimmed
                    .parse::<u64>()
                    .map_err(|_| "upstream Content-Length overflow".to_owned())?,
            );
        } else if header.name.eq_ignore_ascii_case("transfer-encoding") {
            if transfer_seen {
                return Err("duplicate upstream Transfer-Encoding".to_owned());
            }
            transfer_seen = true;
            let value = std::str::from_utf8(header.value)
                .map_err(|_| "upstream Transfer-Encoding is not UTF-8".to_owned())?;
            let trimmed = value.trim_matches([' ', '\t']);
            if !trimmed.eq_ignore_ascii_case("chunked") {
                return Err("unsupported upstream Transfer-Encoding value".to_owned());
            }
            transfer_chunked = true;
        }
    }
    if (100..200).contains(&code) {
        return Ok(ResponseHeadParsed::Informational);
    }
    let body = if transfer_chunked {
        if content_length.is_some() {
            return Err("upstream Content-Length and Transfer-Encoding coexist".to_owned());
        }
        ResponseBodyState::Chunked(ChunkScanner::new())
    } else if let Some(length) = content_length {
        ResponseBodyState::ContentLength(length)
    } else {
        ResponseBodyState::UntilEof
    };
    Ok(ResponseHeadParsed::Final(body))
}

/// Runs a Hyper HTTP/1 client over an upstream stream whose response wire
/// bytes are validated by [`ResponseFramingRead`].
pub async fn http_client_validated<S>(
    stream: S,
    raw_trailers: Option<TrailerCapture>,
) -> Result<ValidatedHttpClient, hyper::Error>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let (reader, writer) = tokio::io::split(stream);
    let mut builder = hyper::client::conn::http1::Builder::new();
    builder.max_headers(MAX_HEADER_COUNT);
    builder.max_header_size(MAX_RESPONSE_HEAD_BYTES);
    builder.title_case_headers(true);
    let response_trailers: Arc<Mutex<Option<TrailerCapture>>> = Arc::new(Mutex::new(None));
    let (sender, connection) = builder
        .handshake(TokioIo::new(tokio::io::join(
            ResponseFramingRead::with_trailer_slot(reader, Some(Arc::clone(&response_trailers))),
            RequestTrailerWriter::new(writer, raw_trailers),
        )))
        .await?;
    let task = tokio::spawn(connection);
    Ok(ValidatedHttpClient {
        sender,
        task,
        response_trailers,
    })
}

#[cfg(test)]
mod observer_tests {
    use super::*;

    fn observer_with_chunked_head(shared: &Arc<PreflightShared>) -> ResponseWireObserver {
        shared
            .wire_meta
            .lock()
            .expect("wire meta lock")
            .push_back(WireMeta {
                is_head: false,
                status: 200,
            });
        let mut observer = ResponseWireObserver::new(Arc::clone(shared));
        assert!(!observer.is_failed());
        assert_eq!(
            observer.feed(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n"),
            0
        );
        observer
    }

    #[test]
    fn httparse_candidate_covers_response_head_and_chunk_size_syntax() {
        assert_eq!(
            httparse::parse_chunk_size(b"3735AB1;foo bar*\r\n"),
            Ok(httparse::Status::Complete((18, 57891505)))
        );
        assert!(httparse::parse_chunk_size(b"Z\r\n").is_err());
        assert!(httparse::parse_chunk_size(b"1ffffffffffffffff\r\n").is_err());
        // Documented library leniency: missing digits / whitespace-only / extension-only lines parse as size 0.
        assert!(matches!(
            httparse::parse_chunk_size(b"\r\n"),
            Ok(httparse::Status::Complete((_, 0)))
        ));
        assert!(matches!(
            httparse::parse_chunk_size(b"   \r\n"),
            Ok(httparse::Status::Complete((_, 0)))
        ));
        assert!(matches!(
            httparse::parse_chunk_size(b";ext\r\n"),
            Ok(httparse::Status::Complete((_, 0)))
        ));
        let mut headers = [httparse::EMPTY_HEADER; 16];
        let mut response = httparse::Response::new(&mut headers);
        assert!(matches!(
            response.parse(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n"),
            Ok(httparse::Status::Complete(_))
        ));
        let mut headers = [httparse::EMPTY_HEADER; 16];
        let mut response = httparse::Response::new(&mut headers);
        assert!(
            response
                .parse(b"HTTP/1.1 200 OK\r\nBadHeader\r\n\r\n")
                .is_err()
        );
    }

    #[test]
    fn wire_observer_rejects_invalid_chunk_size_without_completion_or_400_gate() {
        let shared = PreflightShared::new();
        let mut observer = observer_with_chunked_head(&shared);
        // Static counterexample from review: invalid chunk size must not become size 0.
        assert_eq!(observer.feed(b"Z\r\n\r\n"), 0);
        assert!(observer.is_failed());
        assert_eq!(shared.flushed_complete_responses.load(Ordering::SeqCst), 0);
        assert!(shared.wire_framing_failed.load(Ordering::SeqCst));
        assert!(shared.suppress_error_response.load(Ordering::SeqCst));
        assert_eq!(deferred_gate(&shared, 1, false), DeferredGate::Suppress);

        let shared = PreflightShared::new();
        let mut observer = observer_with_chunked_head(&shared);
        assert_eq!(observer.feed(b"1ffffffffffffffff\r\n\r\n"), 0);
        assert!(observer.is_failed());
        assert_eq!(deferred_gate(&shared, 1, false), DeferredGate::Suppress);
    }

    #[test]
    fn wire_observer_rejects_invalid_chunk_data_crlf_and_trailers() {
        let shared = PreflightShared::new();
        let mut observer = observer_with_chunked_head(&shared);
        // Second review counterexample: data trailer bytes must be CRLF, not arbitrary bytes.
        assert_eq!(observer.feed(b"1\r\naXX\r\n0\r\n\r\n"), 0);
        assert!(observer.is_failed());
        assert_eq!(shared.flushed_complete_responses.load(Ordering::SeqCst), 0);
        assert!(shared.suppress_error_response.load(Ordering::SeqCst));
        assert_eq!(deferred_gate(&shared, 1, false), DeferredGate::Suppress);

        let shared = PreflightShared::new();
        let mut observer = observer_with_chunked_head(&shared);
        assert_eq!(observer.feed(b"1\r\na\r\n0\r\nBadTrailer\r\n\r\n"), 0);
        assert!(observer.is_failed());
        assert_eq!(deferred_gate(&shared, 1, false), DeferredGate::Suppress);
    }

    #[test]
    fn wire_observer_accepts_complete_chunked_response_and_releases_only_after_flush_count() {
        let shared = PreflightShared::new();
        let mut observer = observer_with_chunked_head(&shared);
        assert_eq!(observer.feed(b"1\r\na\r\n0\r\nX-T: v\r\n\r\n"), 1);
        assert!(!observer.is_failed());
        assert_eq!(shared.flushed_complete_responses.load(Ordering::SeqCst), 0);
        assert_eq!(deferred_gate(&shared, 1, false), DeferredGate::Pending);
        shared
            .flushed_complete_responses
            .fetch_add(1, Ordering::SeqCst);
        assert_eq!(deferred_gate(&shared, 1, false), DeferredGate::Release);
    }
    fn feed_split(
        shared: &Arc<PreflightShared>,
        input: &[u8],
        split_at: usize,
    ) -> (usize, ResponseWireObserver) {
        let mut observer = observer_with_chunked_head(shared);
        let completed = observer.feed(&input[..split_at]) + observer.feed(&input[split_at..]);
        (completed, observer)
    }

    #[test]
    fn wire_observer_invalid_chunk_categories_split_at_every_byte_position_never_complete_or_release()
     {
        let invalid_inputs: [&[u8]; 9] = [
            b"\r\n\r\n",
            b"   \r\n\r\n",
            b"\t \r\n\r\n",
            b";ext\r\n\r\n",
            b" ;ext\r\n\r\n",
            b"Z\r\n\r\n",
            b"1ffffffffffffffff\r\n\r\n",
            b"1\r\naXX\r\n0\r\n\r\n",
            b"1\r\na\r\n0\r\nBadTrailer\r\n\r\n",
        ];
        for input in invalid_inputs {
            for split_at in 0..=input.len() {
                let shared = PreflightShared::new();
                let (completed, observer) = feed_split(&shared, input, split_at);
                assert_eq!(completed, 0, "input={input:?} split={split_at}");
                assert!(observer.is_failed(), "input={input:?} split={split_at}");
                assert_eq!(shared.flushed_complete_responses.load(Ordering::SeqCst), 0);
                assert!(shared.wire_framing_failed.load(Ordering::SeqCst));
                assert!(shared.suppress_error_response.load(Ordering::SeqCst));
                assert_eq!(
                    deferred_gate(&shared, 1, false),
                    DeferredGate::Suppress,
                    "input={input:?} split={split_at}"
                );
            }
            let shared = PreflightShared::new();
            let mut observer = observer_with_chunked_head(&shared);
            let mut completed = 0;
            for byte in input.iter() {
                completed += observer.feed(std::slice::from_ref(byte));
            }
            assert_eq!(completed, 0, "bytewise {input:?}");
            assert!(observer.is_failed());
            assert_eq!(deferred_gate(&shared, 1, false), DeferredGate::Suppress);
        }
    }

    #[test]
    fn wire_observer_valid_chunked_and_zero_chunk_split_at_every_byte_waits_for_flush() {
        let valid_inputs: [&[u8]; 3] = [
            b"0\r\n\r\n",
            b"1\r\na\r\n0\r\nX-T: v\r\n\r\n",
            b"1;ext=a\r\na\r\n0\r\n\r\n",
        ];
        for input in valid_inputs {
            for split_at in 0..=input.len() {
                let shared = PreflightShared::new();
                let (completed, observer) = feed_split(&shared, input, split_at);
                assert_eq!(completed, 1, "input={input:?} split={split_at}");
                assert!(!observer.is_failed(), "input={input:?} split={split_at}");
                assert_eq!(shared.flushed_complete_responses.load(Ordering::SeqCst), 0);
                assert!(!shared.wire_framing_failed.load(Ordering::SeqCst));
                assert_eq!(deferred_gate(&shared, 1, false), DeferredGate::Pending);
                shared
                    .flushed_complete_responses
                    .fetch_add(1, Ordering::SeqCst);
                assert_eq!(deferred_gate(&shared, 1, false), DeferredGate::Release);
            }
        }
    }
}
