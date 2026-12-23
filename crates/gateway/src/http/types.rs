//! Shared gateway protocol limits, state, and configuration types.

use std::collections::VecDeque;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::task::Waker;

/// Production request head limit (request line plus headers, CRLF included).
pub const MAX_REQUEST_HEAD_BYTES: usize = 32 * 1024;
/// Production single request line/header line limit (CRLF included).
pub const MAX_HEADER_LINE_BYTES: usize = 8 * 1024;
/// Production maximum header count.
pub const MAX_HEADER_COUNT: usize = 128;
/// Maximum response headers on the client wire: the 128-field upstream input
/// limit plus gateway-added Server, Connection, and framing headers with
/// slack for Hyper's implicit header handling.
pub(super) const MAX_RESPONSE_OUTPUT_HEADERS: usize = MAX_HEADER_COUNT + 4;
/// Maximum response head bytes on the client wire: the 64 KiB upstream input
/// limit plus slack for gateway-added headers.
pub(super) const MAX_RESPONSE_OUTPUT_HEAD_BYTES: usize = MAX_RESPONSE_HEAD_BYTES + 4096;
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
    pub(super) fn too_large(detail: &str) -> Self {
        Self {
            status: 431,
            reason: "Request Header Fields Too Large",
            body: "bad request\n",
            phase: ErrorPhase::Head,
            detail: detail.to_owned(),
        }
    }

    pub(super) fn unsupported_version(detail: &str) -> Self {
        Self {
            status: 505,
            reason: "HTTP Version Not Supported",
            body: "bad request\n",
            phase: ErrorPhase::Head,
            detail: detail.to_owned(),
        }
    }

    pub(super) fn bad_head(detail: &str) -> Self {
        Self {
            status: 400,
            reason: "Bad Request",
            body: "bad request\n",
            phase: ErrorPhase::Head,
            detail: detail.to_owned(),
        }
    }

    pub(super) fn bad_target(detail: &str) -> Self {
        Self {
            status: 400,
            reason: "Bad Request",
            body: "invalid request target\n",
            phase: ErrorPhase::Target,
            detail: detail.to_owned(),
        }
    }

    pub(super) fn bad_body(detail: &str) -> Self {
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

    pub(super) fn register(&self, waker: &Waker) {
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
    pub(super) wire_meta: Mutex<VecDeque<WireMeta>>,
    /// Per-response output metadata for client wire trailer injection.
    pub(super) response_output_meta: Mutex<VecDeque<ResponseOutputMeta>>,
    /// Per-request raw method/target metadata for the service handler.
    pub(super) request_meta: Mutex<VecDeque<RequestMeta>>,
    /// Whether wire framing could not be confirmed.
    pub wire_framing_failed: AtomicBool,
    /// Whether a WebSocket upgrade was committed on this connection.
    ///
    /// Once set, the connection IO stack switches to transparent tunnel mode:
    /// the request reader stops validating request heads and the response
    /// writers stop observing response framing, because only WebSocket bytes
    /// travel on the connection after the committed `101`.
    upgraded: AtomicBool,
    /// Waker for a preflight reader waiting for prior responses before
    /// reporting a subsequent request-head error.
    response_waker: Mutex<Option<Waker>>,
}

impl PreflightShared {
    pub(super) fn new() -> Arc<Self> {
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
            upgraded: AtomicBool::new(false),
            response_waker: Mutex::new(None),
        })
    }

    /// Returns whether a WebSocket upgrade was committed on this connection.
    pub(super) fn is_upgraded(&self) -> bool {
        self.upgraded.load(Ordering::SeqCst)
    }

    /// Marks this connection as upgraded (committed WebSocket `101`).
    pub(super) fn note_upgraded(&self) {
        self.upgraded.store(true, Ordering::SeqCst);
    }

    pub(super) fn record_error(&self, error: PreflightError) {
        let mut slot = self.error.lock().expect("preflight error lock");
        if slot.is_none() {
            *slot = Some(error);
        }
    }

    pub(super) fn wake_response_waiter(&self) {
        if let Some(waker) = self
            .response_waker
            .lock()
            .expect("response waker lock")
            .take()
        {
            waker.wake();
        }
    }

    pub(super) fn note_wire_framing_failed(&self) {
        self.wire_framing_failed.store(true, Ordering::SeqCst);
        self.suppress_error_response.store(true, Ordering::SeqCst);
        self.wake_response_waiter();
    }

    pub(super) fn register_response_waker(&self, waker: &Waker) {
        let mut slot = self.response_waker.lock().expect("response waker lock");
        match slot.as_ref() {
            Some(existing) if existing.will_wake(waker) => {}
            _ => *slot = Some(waker.clone()),
        }
    }
}

pub(super) struct WireMeta {
    pub(super) is_head: bool,
    pub(super) status: u16,
}

/// Response trailer block captured from the upstream wire for client output.
#[derive(Clone)]
pub struct ResponseTrailerCapture(pub TrailerCapture);

pub(super) struct ResponseOutputMeta {
    pub(super) is_head: bool,
    pub(super) status: u16,
    pub(super) raw_trailers: TrailerCapture,
}
