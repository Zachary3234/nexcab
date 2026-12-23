//! Request and response wire framing state machines and observation.

use std::io;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};

use tokio::io::{AsyncRead, ReadBuf};

use super::preflight::{check_header_syntax, is_token_byte};
use super::types::{
    MAX_CHUNK_LINE_BYTES, MAX_CHUNK_TRAILER_BYTES, MAX_HEADER_COUNT, MAX_HEADER_LINE_BYTES,
    MAX_RESPONSE_HEAD_BYTES, MAX_RESPONSE_OUTPUT_HEAD_BYTES, MAX_RESPONSE_OUTPUT_HEADERS,
    PreflightError, PreflightShared, TrailerCapture,
};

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

pub(super) struct ResponseWireObserver {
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
    pub(super) fn new(shared: Arc<PreflightShared>) -> Self {
        Self {
            shared,
            head_buf: Vec::new(),
            state: WireBodyState::Head,
            failed: false,
        }
    }

    pub(super) fn is_failed(&self) -> bool {
        self.failed
    }

    fn fail(&mut self) {
        if !self.failed {
            self.failed = true;
            self.state = WireBodyState::Failed;
            self.shared.note_wire_framing_failed();
        }
    }

    pub(super) fn feed(&mut self, data: &[u8]) -> usize {
        if self.shared.is_upgraded() {
            // Post-upgrade tunnel: the committed `101` head and every byte
            // after it are WebSocket traffic, not HTTP responses. Never
            // observe them; counting or framing failures here would corrupt
            // the relayed session.
            return 0;
        }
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

#[derive(Clone)]
pub(super) struct ChunkScanner {
    phase: ChunkScannerPhase,
    pub(super) complete: bool,
    pub(super) trailer_capture: Option<TrailerCapture>,
}

#[derive(Clone)]
enum ChunkScannerPhase {
    Line(Vec<u8>),
    Data { remaining: u64 },
    Crlf { bytes: [u8; 2], filled: usize },
    Trailer { line: Vec<u8>, consumed: usize },
}

impl ChunkScanner {
    pub(super) fn new() -> Self {
        Self {
            phase: ChunkScannerPhase::Line(Vec::new()),
            complete: false,
            trailer_capture: None,
        }
    }

    pub(super) fn feed(&mut self, byte: u8, out: &mut Vec<u8>) -> Result<(), PreflightError> {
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
    pub(super) fn with_trailer_slot(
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
            if self.out_pos == self.out.len()
                && let Some(error) = self.pending_error.take()
            {
                return Poll::Ready(Err(error));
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

#[cfg(test)]
mod observer_tests {
    use super::*;

    use std::sync::atomic::Ordering;

    use crate::http::preflight::{DeferredGate, deferred_gate};
    use crate::http::types::WireMeta;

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
