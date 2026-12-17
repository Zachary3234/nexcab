//! Outgoing head filtering and hop-by-hop trailer header stripping.

use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};

use tokio::io::AsyncWrite;

/// Removes hop-by-hop `Trailer` header lines from an outgoing head and keeps
/// close-delimited responses on the HTTP/1.1 status line. Hyper 1.13's server
/// encoder only selects close-delimited framing when the response version is
/// HTTP/1.0; the gateway restores HTTP/1.1 on the wire for that framing mode.
pub(super) fn filter_outgoing_head(head: &[u8]) -> Vec<u8> {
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
