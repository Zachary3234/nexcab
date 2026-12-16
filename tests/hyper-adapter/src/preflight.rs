//! Isolated preflight and response-writing validation prototype.
//!
//! The production gateway currently has its own HTTP reader/writer. This
//! module validates one feasible adaptation for a Hyper-based replacement:
//! a bounded pass-through line/head scanner uses `httparse` 1.10.1 for header
//! syntax, enforces the existing gateway contract limits, and forwards the
//! original bytes to Hyper. It does not implement an HTTP encoder or buffer
//! whole bodies.

use std::collections::VecDeque;
use std::io;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Waker};
use std::time::Duration;

use http_body_util::BodyExt;
use hyper::body::{Body, Frame, Incoming};
use hyper::service::service_fn;
use hyper::{Request, Response, StatusCode};
use hyper_util::rt::TokioIo;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::sync::{mpsc, watch};

use crate::{BoxBody, full_body};

/// Production request head limit (request line plus headers, CRLF included).
pub const MAX_REQUEST_HEAD_BYTES: usize = 32 * 1024;
/// Production single request line/header line limit (CRLF included).
pub const MAX_HEADER_LINE_BYTES: usize = 8 * 1024;
/// Production maximum header count.
pub const MAX_HEADER_COUNT: usize = 128;
/// Production maximum chunk-size line limit (CRLF included).
pub const MAX_CHUNK_LINE_BYTES: usize = 1024;
/// Production maximum chunked trailer block limit (CRLF included).
pub const MAX_CHUNK_TRAILER_BYTES: usize = 8 * 1024;
/// Production upstream response head limit.
pub const MAX_RESPONSE_HEAD_BYTES: usize = 64 * 1024;
/// Production per-connection reader buffer budget.
pub const CONNECTION_BUFFER_BYTES: usize = 16 * 1024;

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

/// Shared simultaneous sampler across multiple preflight connections.
#[derive(Debug)]
pub struct PreflightMonitor {
    state: Mutex<MonitorState>,
}

#[derive(Debug)]
struct MonitorState {
    current_effective: usize,
    peak_effective_simultaneous: usize,
    current_retained: usize,
    peak_retained_simultaneous: usize,
    peak_transient: usize,
}

impl PreflightMonitor {
    /// Creates a monitor that shares current/peak totals across connections.
    pub fn new() -> Arc<Self> {
        Arc::new(Self {
            state: Mutex::new(MonitorState {
                current_effective: 0,
                peak_effective_simultaneous: 0,
                current_retained: 0,
                peak_retained_simultaneous: 0,
                peak_transient: 0,
            }),
        })
    }

    fn update(&self, effective_delta: isize, retained_delta: isize) {
        let mut state = self.state.lock().expect("monitor state lock");
        state.current_effective = state
            .current_effective
            .saturating_add_signed(effective_delta);
        state.current_retained = state.current_retained.saturating_add_signed(retained_delta);
        state.peak_effective_simultaneous = state
            .peak_effective_simultaneous
            .max(state.current_effective);
        state.peak_retained_simultaneous =
            state.peak_retained_simultaneous.max(state.current_retained);
    }

    fn record_transient(&self, extra_bytes: usize) {
        let mut state = self.state.lock().expect("monitor state lock");
        state.peak_transient = state
            .peak_transient
            .max(state.current_effective.saturating_add(extra_bytes));
    }

    /// Returns (simultaneous effective bytes peak, simultaneous retained capacity peak, max transient extra bytes).
    pub fn peaks(&self) -> (usize, usize, usize) {
        let state = self.state.lock().expect("monitor state lock");
        (
            state.peak_effective_simultaneous,
            state.peak_retained_simultaneous,
            state.peak_transient,
        )
    }
}

/// Options for the isolated preflight server prototype.
#[derive(Clone, Debug)]
pub struct PreflightOptions {
    /// HTTP/1.0 chunked policy under test.
    pub http10_chunked: Http10ChunkedPolicy,
    /// Hyper `max_buf_size` override used by the L-02 buffer probe.
    pub max_buf_size: Option<usize>,
    /// Hyper `max_header_size` configuration.
    pub max_header_size: usize,
    /// Hyper `max_headers` configuration.
    pub max_headers: usize,
    /// Optional simultaneous monitor shared across concurrent connections.
    pub monitor: Option<Arc<PreflightMonitor>>,
    /// Shared stop budget covering write, drain, flush, shutdown and task reaping.
    pub stop_budget: Duration,
}

impl Default for PreflightOptions {
    fn default() -> Self {
        Self {
            http10_chunked: Http10ChunkedPolicy::NormalizeToHttp11,
            max_buf_size: None,
            max_header_size: MAX_REQUEST_HEAD_BYTES,
            max_headers: MAX_HEADER_COUNT,
            monitor: None,
            stop_budget: Duration::from_millis(200),
        }
    }
}

/// Shared stop signal that wakes a parked preflight reader.
pub struct StopGate {
    stopped: AtomicBool,
    stop_at: Mutex<Option<tokio::time::Instant>>,
    notify: tokio::sync::Notify,
    waker: Mutex<Option<Waker>>,
}

impl StopGate {
    /// Creates a new stop gate.
    pub fn new() -> Arc<Self> {
        Arc::new(Self {
            stopped: AtomicBool::new(false),
            stop_at: Mutex::new(None),
            notify: tokio::sync::Notify::new(),
            waker: Mutex::new(None),
        })
    }

    /// Signals stop and wakes a parked reader.
    pub fn stop(&self) {
        if !self.stopped.swap(true, Ordering::SeqCst) {
            *self.stop_at.lock().expect("stop time lock") = Some(tokio::time::Instant::now());
            self.notify.notify_waiters();
        }
        if let Some(waker) = self.waker.lock().expect("stop waker lock").take() {
            waker.wake();
        }
    }

    /// Returns the shared stop deadline when stop has been signalled.
    pub fn deadline(&self, budget: Duration) -> Option<tokio::time::Instant> {
        self.stop_at
            .lock()
            .expect("stop time lock")
            .map(|instant| instant + budget)
    }

    /// Waits until the shared stop deadline expires, or forever when no stop is configured.
    pub async fn wait_deadline(gate: Option<Arc<Self>>, budget: Duration) {
        let Some(gate) = gate else {
            std::future::pending::<()>().await;
            return;
        };
        loop {
            if gate.is_stopped() {
                break;
            }
            let notified = gate.notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            if gate.is_stopped() {
                break;
            }
            notified.await;
        }
        if let Some(deadline) = gate.deadline(budget) {
            tokio::time::sleep_until(deadline).await;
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

/// Shared measurement and error state produced by [`PreflightRead`].
pub struct PreflightShared {
    /// First contract error observed by the preflight scanner.
    pub error: Mutex<Option<PreflightError>>,
    /// Peak staged bytes held for one pending head.
    pub peak_head_bytes: AtomicUsize,
    /// Peak bytes queued for Hyper delivery.
    pub peak_out_bytes: AtomicUsize,
    /// Number of complete request heads accepted.
    pub accepted_heads: AtomicUsize,
    /// Peak effective live bytes (head staging + unread raw + pending out).
    pub peak_effective_bytes: AtomicUsize,
    /// Peak sum of Vec capacities retained by preflight buffers.
    pub peak_retained_capacity_bytes: AtomicUsize,
    /// Peak extra bytes held in temporary copies (head copy/normalized copy).
    pub peak_transient_replica_bytes: AtomicUsize,
    /// Number of responses whose body reached completion.
    pub completed_responses: AtomicUsize,
    /// Number of responses whose body ended with an error.
    pub failed_responses: AtomicUsize,
    /// Whether a pending preflight error response must be suppressed.
    pub suppress_error_response: AtomicBool,
    /// Whether a write/flush failure was observed on the client stream.
    pub client_write_failed: AtomicBool,
    /// Whether Hyper error was deliberately injected by preflight read errors.
    pub preflight_error_injected: AtomicBool,
    /// Whether the driver had to be cancelled at the shared stop deadline.
    pub stop_deadline_exceeded: AtomicBool,
    /// Whether the internal driver task was joined before returning.
    pub driver_task_reaped: AtomicBool,
    /// Responses observed complete on the wire and successfully flushed.
    pub flushed_complete_responses: AtomicUsize,
    /// Per-response metadata pushed by the service for wire framing observation.
    wire_meta: Mutex<VecDeque<WireMeta>>,
    /// Whether wire framing could not be confirmed.
    pub wire_framing_failed: AtomicBool,
    /// Waker for a preflight reader waiting for prior responses before
    /// reporting a subsequent request-head error.
    response_waker: Mutex<Option<Waker>>,
    /// Response bytes written to the client by the driver.
    pub response_bytes: AtomicUsize,
}

impl PreflightShared {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            error: Mutex::new(None),
            peak_head_bytes: AtomicUsize::new(0),
            peak_out_bytes: AtomicUsize::new(0),
            accepted_heads: AtomicUsize::new(0),
            peak_effective_bytes: AtomicUsize::new(0),
            peak_retained_capacity_bytes: AtomicUsize::new(0),
            peak_transient_replica_bytes: AtomicUsize::new(0),
            completed_responses: AtomicUsize::new(0),
            failed_responses: AtomicUsize::new(0),
            suppress_error_response: AtomicBool::new(false),
            client_write_failed: AtomicBool::new(false),
            preflight_error_injected: AtomicBool::new(false),
            stop_deadline_exceeded: AtomicBool::new(false),
            driver_task_reaped: AtomicBool::new(false),
            flushed_complete_responses: AtomicUsize::new(0),
            wire_meta: Mutex::new(VecDeque::new()),
            wire_framing_failed: AtomicBool::new(false),
            response_waker: Mutex::new(None),
            response_bytes: AtomicUsize::new(0),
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

    fn note_response_completed(&self) {
        self.completed_responses.fetch_add(1, Ordering::SeqCst);
        self.wake_response_waiter();
    }

    fn note_response_failed(&self) {
        self.failed_responses.fetch_add(1, Ordering::SeqCst);
        self.suppress_error_response.store(true, Ordering::SeqCst);
        self.wake_response_waiter();
    }

    fn note_wire_framing_failed(&self) {
        self.wire_framing_failed.store(true, Ordering::SeqCst);
        self.suppress_error_response.store(true, Ordering::SeqCst);
        self.wake_response_waiter();
    }

    fn record_transient(&self, extra_bytes: usize) {
        self.peak_transient_replica_bytes
            .fetch_max(extra_bytes, Ordering::SeqCst);
    }

    fn register_response_waker(&self, waker: &Waker) {
        let mut slot = self.response_waker.lock().expect("response waker lock");
        match slot.as_ref() {
            Some(existing) if existing.will_wake(waker) => {}
            _ => *slot = Some(waker.clone()),
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum CompletionState {
    Pending,
    Completed,
    Failed,
}

#[derive(Clone, Copy, Debug)]
struct WireMeta {
    is_head: bool,
    status: u16,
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

    fn on_eof(&mut self) -> usize {
        if matches!(self.state, WireBodyState::UntilEof) {
            self.state = WireBodyState::Head;
            1
        } else {
            0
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
                    if self.head_buf.len() > MAX_RESPONSE_HEAD_BYTES {
                        self.fail();
                        break;
                    }
                    if self.head_buf.ends_with(b"\r\n\r\n") {
                        let head = std::mem::take(&mut self.head_buf);
                        let mut headers = [httparse::EMPTY_HEADER; MAX_HEADER_COUNT];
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
                        let is_head = meta.is_some_and(|value| value.is_head);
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

struct CompletionBody {
    inner: BoxBody,
    shared: Arc<PreflightShared>,
    state: CompletionState,
    bodyless: bool,
    expected_length: Option<u64>,
    delivered: u64,
    saw_end: bool,
}

impl CompletionBody {
    fn new(
        inner: BoxBody,
        shared: Arc<PreflightShared>,
        bodyless: bool,
        declared_length: Option<u64>,
        declared_invalid: bool,
    ) -> Self {
        let exact = inner.size_hint().exact();
        let expected_length = if bodyless {
            None
        } else {
            match declared_length {
                Some(declared) => Some(declared),
                None => exact,
            }
        };
        let framing_mismatch = !bodyless
            && (declared_invalid
                || matches!((declared_length, exact), (Some(declared), Some(n)) if n != declared));
        let mut body = Self {
            inner,
            shared,
            state: CompletionState::Pending,
            bodyless,
            expected_length,
            delivered: 0,
            saw_end: false,
        };
        if framing_mismatch {
            body.mark_failed();
        }
        body
    }

    fn mark_completed(&mut self) {
        if self.state == CompletionState::Pending {
            self.state = CompletionState::Completed;
            self.shared.note_response_completed();
        }
    }

    fn mark_failed(&mut self) {
        if self.state == CompletionState::Pending {
            self.state = CompletionState::Failed;
            self.shared.note_response_failed();
        }
    }
}

impl Body for CompletionBody {
    type Data = bytes::Bytes;
    type Error = io::Error;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        let this = self.get_mut();
        let result = Pin::new(&mut this.inner).poll_frame(cx);
        match &result {
            Poll::Ready(None) => {
                this.saw_end = true;
                if !this.bodyless {
                    if let Some(expected) = this.expected_length {
                        if this.delivered != expected {
                            this.mark_failed();
                        }
                    }
                }
            }
            Poll::Ready(Some(Err(_))) => this.mark_failed(),
            Poll::Ready(Some(Ok(frame))) => {
                if let Some(data) = frame.data_ref() {
                    this.delivered = this.delivered.saturating_add(data.len() as u64);
                    if !this.bodyless {
                        if let Some(expected) = this.expected_length {
                            if this.delivered > expected {
                                this.mark_failed();
                            }
                        }
                    }
                }
            }
            Poll::Pending => {}
        }
        result
    }

    fn is_end_stream(&self) -> bool {
        self.inner.is_end_stream()
    }

    fn size_hint(&self) -> hyper::body::SizeHint {
        self.inner.size_hint()
    }
}

impl Drop for CompletionBody {
    fn drop(&mut self) {
        if self.state != CompletionState::Pending {
            return;
        }
        if self.bodyless {
            self.mark_completed();
            return;
        }
        match self.expected_length {
            Some(expected) => {
                if self.delivered == expected && self.saw_end {
                    self.mark_completed();
                } else if self.delivered == expected {
                    // Hyper can finish a fixed-size body without polling the
                    // trailing None once the declared length is complete.
                    self.mark_completed();
                } else {
                    self.mark_failed();
                }
            }
            None => {
                if self.saw_end {
                    self.mark_completed();
                } else {
                    self.mark_failed();
                }
            }
        }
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

/// Runs an isolated Hyper server behind the request preflight validator.
pub async fn serve_preflight<S, F, Fut>(
    stream: S,
    handler: F,
    options: PreflightOptions,
    stop: Option<watch::Receiver<bool>>,
) -> PreflightOutcome
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    F: Fn(Request<Incoming>) -> Fut + Send + Sync + 'static,
    Fut: std::future::Future<Output = Result<Response<BoxBody>, std::convert::Infallible>>
        + Send
        + 'static,
{
    let shared = PreflightShared::new();
    let stop_for_connect = stop.clone();
    let stop_gate = stop.as_ref().map(|_| StopGate::new());
    let (raw_reader, raw_writer) = tokio::io::split(stream);
    let preflight = PreflightRead::new(
        raw_reader,
        options.clone(),
        Arc::clone(&shared),
        stop_gate.clone(),
    );
    let shared_for_service = Arc::clone(&shared);
    let (response_writer, mut response_reader) = tokio::io::duplex(CONNECTION_BUFFER_BYTES);
    let (command_tx, mut command_rx) = mpsc::unbounded_channel::<DriverCommand>();
    let driver_shared = Arc::clone(&shared);

    let driver_stop_gate = stop_gate.clone();
    let driver_stop_budget = options.stop_budget;
    let driver_shared_stop = Arc::clone(&shared);
    let driver = tokio::spawn(async move {
        let driver_inner = async move {
            let mut raw_writer = raw_writer;
            let mut buffer = [0u8; 8192];
            let mut response_done = false;
            let mut observer = ResponseWireObserver::new(Arc::clone(&driver_shared));
            loop {
                tokio::select! {
                    biased;
                    command = command_rx.recv() => {
                        // The Hyper connection task has finished before the outer
                        // task sends this command. Drain every response byte it
                        // queued in the duplex before writing a preflight error or
                        // shutting the client stream down.
                        let mut write_failed = driver_shared
                            .client_write_failed
                            .load(Ordering::SeqCst);
                        let mut completed_in_drain = 0usize;
                        loop {
                            match response_reader.read(&mut buffer).await {
                                Ok(0) => break,
                                Ok(count) => {
                                    completed_in_drain += observer.feed(&buffer[..count]);
                                    if observer.is_failed() {
                                        write_failed = true;
                                        break;
                                    }
                                    if raw_writer.write_all(&buffer[..count]).await.is_err() {
                                        write_failed = true;
                                        break;
                                    }
                                    driver_shared.response_bytes.fetch_add(count, Ordering::SeqCst);
                                }
                                Err(_) => {
                                    write_failed = true;
                                    break;
                                }
                            }
                        }
                        if !write_failed && raw_writer.flush().await.is_err() {
                            write_failed = true;
                        }
                        if !write_failed && completed_in_drain > 0 {
                            driver_shared
                                .flushed_complete_responses
                                .fetch_add(completed_in_drain, Ordering::SeqCst);
                            driver_shared.wake_response_waiter();
                        }
                        if write_failed {
                            driver_shared
                                .client_write_failed
                                .store(true, Ordering::SeqCst);
                            driver_shared
                                .suppress_error_response
                                .store(true, Ordering::SeqCst); driver_shared.wake_response_waiter();
                            let _ = raw_writer.shutdown().await;
                            return;
                        }
                        if let Some(DriverCommand::Error(error)) = command {
                            // Body-phase errors surface through the Hyper request
                            // body stream; the proxy handler maps them to the
                            // contract error response (for example 400 invalid
                            // request body). Only synthesize the local error when
                            // the handler produced no response.
                            let handler_responded =
                                driver_shared.response_bytes.load(Ordering::SeqCst) > 0;
                            let suppressed = driver_shared
                                .suppress_error_response
                                .load(Ordering::SeqCst);
                            if !suppressed
                                && !(error.phase == ErrorPhase::Body && handler_responded)
                                && write_preflight_error(&mut raw_writer, &error)
                                    .await
                                    .is_err()
                            {
                                driver_shared
                                    .client_write_failed
                                    .store(true, Ordering::SeqCst);
                                driver_shared
                                    .suppress_error_response
                                    .store(true, Ordering::SeqCst); driver_shared.wake_response_waiter();
                                let _ = raw_writer.shutdown().await;
                                return;
                            }
                        }
                        let _ = raw_writer.flush().await;
                        let _ = raw_writer.shutdown().await;
                        return;
                    }
                    result = response_reader.read(&mut buffer), if !response_done => {
                        match result {
                            Ok(0) => {
                                response_done = true;
                                let eof_completed = observer.on_eof();
                                if eof_completed > 0 {
                                    driver_shared
                                        .flushed_complete_responses
                                        .fetch_add(eof_completed, Ordering::SeqCst);
                                    driver_shared.wake_response_waiter();
                                }
                            }
                            Ok(count) => {
                                let completed = observer.feed(&buffer[..count]);
                                if observer.is_failed() {
                                    return;
                                }
                                if raw_writer.write_all(&buffer[..count]).await.is_err() {
                                    driver_shared
                                        .client_write_failed
                                        .store(true, Ordering::SeqCst);
                                    driver_shared
                                        .suppress_error_response
                                        .store(true, Ordering::SeqCst); driver_shared.wake_response_waiter();
                                    return;
                                }
                                driver_shared.response_bytes.fetch_add(count, Ordering::SeqCst);
                                if raw_writer.flush().await.is_err() {
                                    driver_shared
                                        .client_write_failed
                                        .store(true, Ordering::SeqCst);
                                    driver_shared
                                        .suppress_error_response
                                        .store(true, Ordering::SeqCst); driver_shared.wake_response_waiter();
                                    return;
                                }
                                if completed > 0 {
                                    driver_shared
                                        .flushed_complete_responses
                                        .fetch_add(completed, Ordering::SeqCst);
                                    driver_shared.wake_response_waiter();
                                }
                            }
                            Err(_) => {
                                driver_shared
                                    .client_write_failed
                                    .store(true, Ordering::SeqCst);
                                driver_shared
                                    .suppress_error_response
                                    .store(true, Ordering::SeqCst); driver_shared.wake_response_waiter();
                                return;
                            }
                        }
                    }
                }
            }
        };
        tokio::pin!(driver_inner);
        tokio::select! {
            biased;
            _ = driver_inner.as_mut() => {}
            _ = StopGate::wait_deadline(driver_stop_gate, driver_stop_budget) => {
                driver_shared_stop
                    .stop_deadline_exceeded
                    .store(true, Ordering::SeqCst);
                driver_shared_stop
                    .suppress_error_response
                    .store(true, Ordering::SeqCst);
                driver_shared_stop.wake_response_waiter();
            }
        }
    });

    let stop_task = stop.map(|mut stop_rx| {
        let gate = stop_gate.clone().expect("stop gate exists");
        tokio::spawn(async move {
            if *stop_rx.borrow() {
                gate.stop();
                return;
            }
            while stop_rx.changed().await.is_ok() {
                if *stop_rx.borrow() {
                    gate.stop();
                    return;
                }
            }
        })
    });

    let handler: BoxHandler = Arc::new(move |request| Box::pin(handler(request)));
    let service = service_fn(move |request: Request<Incoming>| {
        let handler = Arc::clone(&handler);
        let shared_for_response = Arc::clone(&shared_for_service);
        async move {
            let is_head = request.method() == hyper::Method::HEAD;
            let response = (handler)(request).await?;
            let response = guard_informational(response);
            let status = response.status();
            shared_for_response
                .wire_meta
                .lock()
                .expect("wire meta lock")
                .push_back(WireMeta {
                    is_head,
                    status: status.as_u16(),
                });
            let bodyless = is_head
                || status == StatusCode::NO_CONTENT
                || status == StatusCode::NOT_MODIFIED
                || status.is_informational();
            let (declared_length, declared_invalid) =
                match response.headers().get(hyper::header::CONTENT_LENGTH) {
                    Some(value) => match value
                        .to_str()
                        .ok()
                        .and_then(|text| text.trim().parse::<u64>().ok())
                    {
                        Some(length) => (Some(length), false),
                        None => (None, true),
                    },
                    None => (None, false),
                };
            let response = response.map(|body| {
                CompletionBody::new(
                    body,
                    Arc::clone(&shared_for_response),
                    bodyless,
                    declared_length,
                    declared_invalid,
                )
                .boxed_unsync()
            });
            Ok::<_, std::convert::Infallible>(response)
        }
    });

    let mut builder = hyper::server::conn::http1::Builder::new();
    builder.max_headers(options.max_headers);
    builder.max_header_size(options.max_header_size);
    builder.auto_date_header(false);
    if let Some(max_buf_size) = options.max_buf_size {
        builder.max_buf_size(max_buf_size);
    }
    let joined = tokio::io::join(preflight, response_writer);
    let stop_select = stop_for_connect.clone();
    let mut connection = Box::pin(builder.serve_connection(TokioIo::new(joined), service));
    let hyper_result = if let Some(mut stop_rx) = stop_select {
        let stop_future = async move {
            if *stop_rx.borrow() {
                return;
            }
            loop {
                if stop_rx.changed().await.is_err() {
                    std::future::pending::<()>().await;
                }
                if *stop_rx.borrow() {
                    return;
                }
            }
        };
        tokio::pin!(stop_future);
        tokio::select! {
            biased;
            result = connection.as_mut() => Some(result),
            _ = stop_future.as_mut() => {
                if let Some(gate) = &stop_gate {
                    gate.stop();
                }
                shared
                    .suppress_error_response
                    .store(true, Ordering::SeqCst);
                None
            }
        }
    } else {
        Some(connection.as_mut().await)
    };
    drop(connection);

    let error = shared.error.lock().expect("preflight error lock").clone();
    let hyper_result_error = matches!(hyper_result, Some(Err(_)));
    let injected = shared.preflight_error_injected.load(Ordering::SeqCst);
    let mut suppressed = shared.suppress_error_response.load(Ordering::SeqCst);
    if error.is_some() && hyper_result_error && !injected {
        suppressed = true;
        shared.suppress_error_response.store(true, Ordering::SeqCst);
    }
    let command = match &error {
        Some(error) if !suppressed => DriverCommand::Error(error.clone()),
        _ => DriverCommand::Shutdown,
    };
    let _ = command_tx.send(command);
    let _ = driver.await;
    shared.driver_task_reaped.store(true, Ordering::SeqCst);
    if let Some(task) = stop_task {
        task.abort();
        let _ = task.await;
    }
    drop(hyper_result);
    let client_write_failed = shared.client_write_failed.load(Ordering::SeqCst);
    let stop_deadline_exceeded = shared.stop_deadline_exceeded.load(Ordering::SeqCst);
    if client_write_failed || stop_deadline_exceeded {
        suppressed = true;
        shared.suppress_error_response.store(true, Ordering::SeqCst);
    }
    suppressed = suppressed || shared.suppress_error_response.load(Ordering::SeqCst);

    PreflightOutcome {
        error,
        peak_head_bytes: shared.peak_head_bytes.load(Ordering::SeqCst),
        peak_out_bytes: shared.peak_out_bytes.load(Ordering::SeqCst),
        accepted_heads: shared.accepted_heads.load(Ordering::SeqCst),
        peak_effective_bytes: shared.peak_effective_bytes.load(Ordering::SeqCst),
        peak_retained_capacity_bytes: shared.peak_retained_capacity_bytes.load(Ordering::SeqCst),
        peak_transient_replica_bytes: shared.peak_transient_replica_bytes.load(Ordering::SeqCst),
        failed_responses: shared.failed_responses.load(Ordering::SeqCst),
        error_suppressed: suppressed,
        client_write_failed,
        hyper_result_error,
        stop_deadline_exceeded,
        stop_budget_ms: options.stop_budget.as_millis() as u64,
        driver_task_reaped: shared.driver_task_reaped.load(Ordering::SeqCst),
        flushed_complete_responses: shared.flushed_complete_responses.load(Ordering::SeqCst),
    }
}

/// Outcome of one isolated preflight server connection.
#[derive(Debug)]
pub struct PreflightOutcome {
    /// Contract error observed by the scanner, if any.
    pub error: Option<PreflightError>,
    /// Peak staged head bytes held in the scanner.
    pub peak_head_bytes: usize,
    /// Peak queued output bytes.
    pub peak_out_bytes: usize,
    /// Number of request heads accepted by the scanner.
    pub accepted_heads: usize,
    /// Peak effective live bytes (head staging + unread raw + pending out).
    pub peak_effective_bytes: usize,
    /// Peak sum of Vec capacities retained by preflight buffers.
    pub peak_retained_capacity_bytes: usize,
    /// Peak extra bytes held in temporary copies.
    pub peak_transient_replica_bytes: usize,
    /// Number of response bodies that ended with an error.
    pub failed_responses: usize,
    /// Whether a pending preflight error response was suppressed.
    pub error_suppressed: bool,
    /// Whether the client stream observed a write or flush failure.
    pub client_write_failed: bool,
    /// Whether the Hyper connection returned an error.
    pub hyper_result_error: bool,
    /// Whether the driver was cancelled at the shared stop deadline.
    pub stop_deadline_exceeded: bool,
    /// Shared stop budget in milliseconds.
    pub stop_budget_ms: u64,
    /// Whether the internal driver task was joined before returning.
    pub driver_task_reaped: bool,
    /// Responses observed complete on the wire and flushed successfully.
    pub flushed_complete_responses: usize,
}

enum DriverCommand {
    Error(PreflightError),
    Shutdown,
}

async fn write_preflight_error<W: AsyncWrite + Unpin>(
    writer: &mut W,
    error: &PreflightError,
) -> io::Result<()> {
    let head = format!(
        "HTTP/1.1 {} {}\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        error.status,
        error.reason,
        error.body.len()
    );
    writer.write_all(head.as_bytes()).await?;
    writer.write_all(error.body.as_bytes()).await?;
    writer.flush().await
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
        || shared.stop_deadline_exceeded.load(Ordering::SeqCst)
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
    monitor: Option<Arc<PreflightMonitor>>,
    last_effective: usize,
    last_retained: usize,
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
            monitor: options.monitor,
            last_effective: 0,
            last_retained: 0,
        }
    }

    fn record_peak(&mut self) {
        let head = self.head_buf.len();
        let head_capacity = self.head_buf.capacity();
        let out = self.out.len().saturating_sub(self.out_pos);
        let out_capacity = self.out.capacity();
        let raw = self.raw.len().saturating_sub(self.raw_pos);
        let raw_capacity = self.raw.capacity();
        let effective = head.saturating_add(out).saturating_add(raw);
        let retained = head_capacity
            .saturating_add(out_capacity)
            .saturating_add(raw_capacity);
        self.shared
            .peak_head_bytes
            .fetch_max(head, Ordering::SeqCst);
        self.shared.peak_out_bytes.fetch_max(out, Ordering::SeqCst);
        self.shared
            .peak_effective_bytes
            .fetch_max(effective, Ordering::SeqCst);
        self.shared
            .peak_retained_capacity_bytes
            .fetch_max(retained, Ordering::SeqCst);
        if let Some(monitor) = &self.monitor {
            let effective_delta = effective as isize - self.last_effective as isize;
            let retained_delta = retained as isize - self.last_retained as isize;
            monitor.update(effective_delta, retained_delta);
            self.last_effective = effective;
            self.last_retained = retained;
        }
    }

    fn record_transient(&self, extra_bytes: usize) {
        self.shared.record_transient(extra_bytes);
        if let Some(monitor) = &self.monitor {
            monitor.record_transient(extra_bytes);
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
            if self.head_line_len > MAX_HEADER_LINE_BYTES {
                return Err(PreflightError::too_large(
                    "request line/header exceeds 8 KiB",
                ));
            }
            let empty_line = self.head_line_len == 2;
            self.head_line_len = 0;
            if empty_line {
                if self.head_line_count == 0 {
                    return Err(PreflightError::bad_head("empty request head"));
                }
                let parsed = validate_request_head(&self.head_buf, self.policy)?;
                if parsed.http_1_0 && matches!(parsed.body, Some(RequestBody::Chunked(_))) {
                    if self.policy == Http10ChunkedPolicy::Reject {
                        return Err(PreflightError::bad_head(
                            "HTTP/1.0 chunked request rejected by policy",
                        ));
                    }
                    let rewritten = normalize_http10_chunked_head(&self.head_buf);
                    self.record_transient(rewritten.len().saturating_mul(2));
                    let (out, head) = (&mut self.out, &self.head_buf);
                    let _ = head;
                    out.extend_from_slice(&rewritten);
                } else {
                    let head_len = self.head_buf.len();
                    self.record_transient(head_len);
                    let (out, head) = (&mut self.out, &self.head_buf);
                    out.extend_from_slice(head);
                }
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
        self.record_peak();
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
            if self.out_pos < self.out.len() {
                let available = &self.out[self.out_pos..];
                let count = available.len().min(buf.remaining());
                buf.put_slice(&available[..count]);
                self.out_pos += count;
                if self.out_pos == self.out.len() {
                    self.out.clear();
                    self.out_pos = 0;
                }
                self.record_peak();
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
                    self.eof_returned = true;
                    return Poll::Ready(Ok(()));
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
                    self.record_peak();
                }
            }
        }
    }
}

impl<S> Drop for PreflightRead<S> {
    fn drop(&mut self) {
        if let Some(monitor) = &self.monitor {
            monitor.update(
                -(self.last_effective as isize),
                -(self.last_retained as isize),
            );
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
        }
    }

    fn feed(&mut self, byte: u8, out: &mut Vec<u8>) -> Result<(), PreflightError> {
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
}

enum ResponseBodyState {
    Head,
    ContentLength(u64),
    Chunked(ChunkScanner),
    UntilEof,
    Done,
}

impl<S: AsyncRead + Unpin> ResponseFramingRead<S> {
    /// Creates a response framing validator around an upstream read half.
    pub fn new(inner: S) -> Self {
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
                    ResponseHeadParsed::Final(body) => {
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
            if self.out_pos < self.out.len() {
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
                    return Poll::Ready(Err(error));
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
) -> Result<crate::HttpClientConnection, hyper::Error>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let (reader, writer) = tokio::io::split(stream);
    let mut builder = hyper::client::conn::http1::Builder::new();
    builder.max_headers(MAX_HEADER_COUNT);
    builder.max_header_size(MAX_RESPONSE_HEAD_BYTES);
    let (sender, connection) = builder
        .handshake(TokioIo::new(tokio::io::join(
            ResponseFramingRead::new(reader),
            writer,
        )))
        .await?;
    let task = tokio::spawn(connection);
    Ok(crate::HttpClientConnection { sender, task })
}

/// Convenience request head validator used by unit tests.
pub fn validate_request_head_bytes(
    head: &[u8],
    policy: Http10ChunkedPolicy,
) -> Result<(), PreflightError> {
    validate_request_head(head, policy).map(|_| ())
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
