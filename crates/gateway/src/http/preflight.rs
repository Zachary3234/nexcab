//! Request-side preflight validation and read wrapper.

use std::io;
use std::pin::Pin;
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};

use tokio::io::{AsyncRead, ReadBuf};

use super::framing::ChunkScanner;
use super::types::{
    ErrorPhase, Http10ChunkedPolicy, MAX_HEADER_COUNT, MAX_REQUEST_HEAD_BYTES, PreflightError,
    PreflightOptions, PreflightShared, RequestMeta, StopGate, TrailerCapture,
};

enum RequestBody {
    ContentLength(u64),
    Chunked(ChunkScanner),
}

struct RequestHeadParsed {
    method: String,
    target: String,
    http_1_0: bool,
    body: Option<RequestBody>,
    /// HTTP/1.1 head carrying an explicit WebSocket upgrade intent
    /// (`Upgrade: websocket`). Trailing bytes after such a head belong to
    /// the upgraded session (or are discarded when the candidate is
    /// rejected, which always closes the connection); they must never be
    /// parsed as a subsequent request head.
    upgrade_intent: bool,
}

enum RequestState {
    Head,
    Body(RequestBody),
}

#[derive(Debug, PartialEq, Eq)]
pub(super) enum DeferredGate {
    Pending,
    Release,
    Suppress,
}

pub(super) fn deferred_gate(
    shared: &PreflightShared,
    required: usize,
    stop_requested: bool,
) -> DeferredGate {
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
    /// Set when the most recently accepted head carried a WebSocket upgrade
    /// intent; trailing bytes are then held instead of head-parsed.
    hold_after_head: bool,
}

impl<S: AsyncRead + Unpin> PreflightRead<S> {
    pub(super) fn new(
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
            hold_after_head: false,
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
                if parsed.upgrade_intent {
                    // Hold trailing bytes: a WebSocket upgrade candidate
                    // either commits (the tunnel delivers them) or is
                    // rejected with a connection-closing response.
                    self.hold_after_head = true;
                }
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
        if self.shared.is_upgraded() {
            return self.poll_read_tunnel(cx, buf);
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
            if let Some(stop) = &self.stop
                && stop.is_stopped()
                && matches!(self.state, RequestState::Head)
            {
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
            if self.raw_pos < self.raw.len() {
                if self.hold_after_head && matches!(self.state, RequestState::Head) {
                    // WebSocket upgrade candidate: park the buffered bytes
                    // for the post-upgrade tunnel read instead of parsing
                    // them as a subsequent request head. Hyper's read-ahead
                    // stays pending until the connection is upgraded (the
                    // relay reads through the tunnel) or ends.
                    if let Some(stop) = &self.stop {
                        stop.register(cx.waker());
                    }
                    return Poll::Pending;
                }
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

impl<S: AsyncRead + Unpin> PreflightRead<S> {
    /// Transparent post-upgrade tunnel read.
    ///
    /// After a committed WebSocket `101` the connection carries only raw
    /// WebSocket bytes: bytes buffered during the request phase (pre-read
    /// first frames that shared the handshake segment) are delivered without
    /// head validation, then the inner reader is streamed through. Zero
    /// filled bytes signal EOF and end the relay direction. A stopped
    /// connection ends the tunnel as a backstop; the relay's own stop watch
    /// is the primary cancellation path.
    fn poll_read_tunnel(
        &mut self,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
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
            let available = &self.raw[self.raw_pos..];
            let count = available.len().min(buf.remaining());
            buf.put_slice(&available[..count]);
            self.raw_pos += count;
            if self.raw_pos == self.raw.len() {
                self.raw.clear();
                self.raw_pos = 0;
            }
            return Poll::Ready(Ok(()));
        }
        if let Some(stop) = &self.stop
            && stop.is_stopped()
        {
            return Poll::Ready(Ok(()));
        }
        match Pin::new(&mut self.inner).poll_read(cx, buf) {
            Poll::Pending => {
                if let Some(stop) = &self.stop {
                    stop.register(cx.waker());
                }
                Poll::Pending
            }
            other => other,
        }
    }
}

pub(super) fn is_token_byte(byte: u8) -> bool {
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

pub(super) fn check_header_syntax(name: &[u8], value: &[u8]) -> Result<(), PreflightError> {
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
    let mut websocket_upgrade_intent = false;
    for header in request.headers.iter() {
        if header.name.is_empty() {
            continue;
        }
        check_header_syntax(header.name.as_bytes(), header.value)?;
        if header.name.eq_ignore_ascii_case("upgrade")
            && std::str::from_utf8(header.value)
                .map(|value| value.trim().eq_ignore_ascii_case("websocket"))
                .unwrap_or(false)
        {
            websocket_upgrade_intent = true;
        }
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
        upgrade_intent: http_1_1 && websocket_upgrade_intent,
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
        if let Some((name, value)) = line.split_once(':')
            && name.eq_ignore_ascii_case("connection")
        {
            connection_lines.push(value.to_owned());
            for token in value.split(',') {
                if token.trim().eq_ignore_ascii_case("keep-alive") {
                    keep_alive = true;
                }
            }
            continue;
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
