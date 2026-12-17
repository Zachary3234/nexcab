//! Outgoing request wire writer that re-injects validated raw trailers.

use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};

use tokio::io::AsyncWrite;

use super::trailer::filter_outgoing_head;
use super::types::{
    MAX_CHUNK_LINE_BYTES, MAX_HEADER_LINE_BYTES, MAX_REQUEST_HEAD_BYTES, TrailerCapture,
};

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
pub(super) struct RequestTrailerWriter<W: AsyncWrite + Unpin> {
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
    pub(super) fn new(raw: W, raw_trailers: Option<TrailerCapture>) -> Self {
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
