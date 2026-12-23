//! Outgoing response wire writer and informational response guards.

use std::io;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};

use hyper::{Response, StatusCode};
use tokio::io::AsyncWrite;

use super::body::{BoxBody, full_body};
use super::types::{
    MAX_RESPONSE_OUTPUT_HEAD_BYTES, MAX_RESPONSE_OUTPUT_HEADERS, PreflightShared, TrailerCapture,
};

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
pub(super) struct ResponseTrailerWriter<W: AsyncWrite + Unpin> {
    raw: W,
    shared: Arc<PreflightShared>,
    pending: Vec<u8>,
    pending_pos: usize,
    phase: ResponseWirePhase,
    current_trailers: TrailerCapture,
}

impl<W: AsyncWrite + Unpin> ResponseTrailerWriter<W> {
    pub(super) fn new(raw: W, shared: Arc<PreflightShared>) -> Self {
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
        if self.shared.is_upgraded() {
            // Post-upgrade tunnel: write WebSocket bytes through untouched.
            return Pin::new(&mut self.raw).poll_write(cx, buf);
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

// The post-upgrade tunnel bypass in `poll_write` keeps the relayed WebSocket
// bytes out of `process_input`; `poll_flush`/`poll_shutdown` already pass
// through to the wrapped writer once any queued head bytes are drained.

pub(super) fn guard_informational(response: Response<BoxBody>) -> Response<BoxBody> {
    // A committed WebSocket `101` is an informational status by HTTP range
    // but is the legal terminal state of an upgrade transaction; only other
    // 1xx responses are rejected here.
    if response.status().is_informational() && response.status() != StatusCode::SWITCHING_PROTOCOLS
    {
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
