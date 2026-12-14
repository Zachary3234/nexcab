//! Bounded length-prefixed framing for node protocol messages.
//!
//! Each node frame is a 4-byte big-endian payload length followed by one
//! MessagePack payload. Payloads must be non-empty and at most
//! [`MAX_NODE_FRAME_BYTES`] bytes. Both the blocking reader and the incremental
//! decoder reject oversized declarations before allocating the payload buffer.
//!
//! The incremental [`NodeFrameDecoder`] accepts arbitrary chunk boundaries:
//! one frame split across many chunks and many consecutive frames delivered in
//! one chunk decode identically. After a framing error the decoder is poisoned;
//! callers must close the stream instead of attempting to resynchronize. If a
//! single chunk completes valid frames before a later framing error, the error
//! is returned and the frames from that chunk are discarded because the stream
//! must be closed.

use std::fmt;
use std::io::{self, Read, Write};

/// Maximum accepted payload size of one node protocol frame in bytes (1 MiB).
pub const MAX_NODE_FRAME_BYTES: usize = 1024 * 1024;

/// Length of the big-endian payload length header in bytes.
pub const NODE_FRAME_HEADER_BYTES: usize = 4;

/// Framing failures on node protocol streams.
#[derive(Debug)]
pub enum NodeFrameError {
    /// Underlying blocking stream I/O error.
    Io(io::Error),
    /// The stream or decoder ended inside a frame header or payload.
    Truncated,
    /// The declared or supplied payload exceeds [`MAX_NODE_FRAME_BYTES`].
    FrameTooLarge { length: usize },
    /// A frame declared or supplied an empty payload (length zero).
    EmptyPayload,
}

impl fmt::Display for NodeFrameError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(error) => write!(formatter, "node frame I/O error: {error}"),
            Self::Truncated => write!(formatter, "stream ended inside a node frame"),
            Self::FrameTooLarge { length } => write!(
                formatter,
                "node frame length {length} exceeds limit {MAX_NODE_FRAME_BYTES}"
            ),
            Self::EmptyPayload => write!(formatter, "node frame payload must not be empty"),
        }
    }
}

impl std::error::Error for NodeFrameError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(error) => Some(error),
            _ => None,
        }
    }
}

impl From<io::Error> for NodeFrameError {
    fn from(error: io::Error) -> Self {
        Self::Io(error)
    }
}

/// Encodes one bounded node frame (length header plus payload).
pub fn encode_frame(payload: &[u8]) -> Result<Vec<u8>, NodeFrameError> {
    validate_length(payload.len())?;
    let mut frame = Vec::with_capacity(NODE_FRAME_HEADER_BYTES + payload.len());
    frame.extend_from_slice(
        &u32::try_from(payload.len())
            .expect("validated node frame length fits in u32")
            .to_be_bytes(),
    );
    frame.extend_from_slice(payload);
    Ok(frame)
}

/// Writes one bounded node frame and flushes the writer.
pub fn write_frame<W: Write + ?Sized>(
    writer: &mut W,
    payload: &[u8],
) -> Result<(), NodeFrameError> {
    let frame = encode_frame(payload)?;
    writer.write_all(&frame)?;
    writer.flush()?;
    Ok(())
}

/// Reads one bounded node frame from a blocking reader.
///
/// Returns `Ok(None)` when the stream ends cleanly at a frame boundary. A
/// stream that ends inside a header or payload returns [`NodeFrameError::Truncated`].
pub fn read_frame<R: Read + ?Sized>(reader: &mut R) -> Result<Option<Vec<u8>>, NodeFrameError> {
    let mut header = [0u8; NODE_FRAME_HEADER_BYTES];
    if !read_full(reader, &mut header, true)? {
        return Ok(None);
    }
    let length = u32::from_be_bytes(header) as usize;
    validate_length(length)?;
    let mut payload = vec![0u8; length];
    if !read_full(reader, &mut payload, false)? {
        return Err(NodeFrameError::Truncated);
    }
    Ok(Some(payload))
}

/// Incremental node frame decoder that tolerates arbitrary chunk boundaries.
///
/// Feed chunks with [`NodeFrameDecoder::feed`] and collect every completed
/// frame. When the stream ends, call [`NodeFrameDecoder::finish`] to reject a
/// frame truncated mid-header or mid-payload.
#[derive(Debug)]
pub struct NodeFrameDecoder {
    pending: Vec<u8>,
    expected_payload: Option<usize>,
    failed: Option<StreamFailure>,
}

#[derive(Debug, Clone, Copy)]
enum StreamFailure {
    FrameTooLarge(usize),
    EmptyPayload,
}

impl StreamFailure {
    fn into_error(self) -> NodeFrameError {
        match self {
            Self::FrameTooLarge(length) => NodeFrameError::FrameTooLarge { length },
            Self::EmptyPayload => NodeFrameError::EmptyPayload,
        }
    }
}

impl Default for NodeFrameDecoder {
    fn default() -> Self {
        Self::new()
    }
}

impl NodeFrameDecoder {
    /// Creates an empty incremental decoder.
    pub fn new() -> Self {
        Self {
            pending: Vec::new(),
            expected_payload: None,
            failed: None,
        }
    }

    /// Consumes one chunk and returns every frame completed by this chunk.
    ///
    /// The internal buffer is bounded to one frame header plus one maximum
    /// payload. Oversized or empty declared lengths are rejected as soon as the
    /// header is complete, before any payload is buffered. Once a framing error
    /// is returned the decoder is poisoned and must be discarded.
    pub fn feed(&mut self, chunk: &[u8]) -> Result<Vec<Vec<u8>>, NodeFrameError> {
        if let Some(failure) = self.failed {
            return Err(failure.into_error());
        }
        let mut frames = Vec::new();
        let mut index = 0;
        while index < chunk.len() {
            let Some(expected_payload) = self.expected_payload else {
                let take = (NODE_FRAME_HEADER_BYTES - self.pending.len()).min(chunk.len() - index);
                self.pending.extend_from_slice(&chunk[index..index + take]);
                index += take;
                if self.pending.len() == NODE_FRAME_HEADER_BYTES {
                    let length = u32::from_be_bytes([
                        self.pending[0],
                        self.pending[1],
                        self.pending[2],
                        self.pending[3],
                    ]) as usize;
                    if let Err(error) = validate_length(length) {
                        let failure = match error {
                            NodeFrameError::FrameTooLarge { length } => {
                                StreamFailure::FrameTooLarge(length)
                            }
                            NodeFrameError::EmptyPayload => StreamFailure::EmptyPayload,
                            _ => unreachable!("length validation only rejects size problems"),
                        };
                        self.failed = Some(failure);
                        self.pending.clear();
                        return Err(failure.into_error());
                    }
                    self.expected_payload = Some(length);
                }
                continue;
            };
            let buffered_payload = self.pending.len() - NODE_FRAME_HEADER_BYTES;
            let remaining = expected_payload - buffered_payload;
            let take = remaining.min(chunk.len() - index);
            self.pending.extend_from_slice(&chunk[index..index + take]);
            index += take;
            if self.pending.len() - NODE_FRAME_HEADER_BYTES == expected_payload {
                frames.push(self.pending[NODE_FRAME_HEADER_BYTES..].to_vec());
                self.pending.clear();
                self.expected_payload = None;
            }
        }
        Ok(frames)
    }

    /// Confirms the stream ended at a frame boundary.
    pub fn finish(&self) -> Result<(), NodeFrameError> {
        if let Some(failure) = self.failed {
            return Err(failure.into_error());
        }
        if self.pending.is_empty() {
            Ok(())
        } else {
            Err(NodeFrameError::Truncated)
        }
    }
}

fn validate_length(length: usize) -> Result<(), NodeFrameError> {
    if length == 0 {
        Err(NodeFrameError::EmptyPayload)
    } else if length > MAX_NODE_FRAME_BYTES {
        Err(NodeFrameError::FrameTooLarge { length })
    } else {
        Ok(())
    }
}

fn read_full<R: Read + ?Sized>(
    reader: &mut R,
    buffer: &mut [u8],
    eof_is_clean: bool,
) -> Result<bool, NodeFrameError> {
    let mut filled = 0;
    while filled < buffer.len() {
        match reader.read(&mut buffer[filled..]) {
            Ok(0) if filled == 0 && eof_is_clean => return Ok(false),
            Ok(0) => return Err(NodeFrameError::Truncated),
            Ok(read) => filled += read,
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(error) => return Err(NodeFrameError::Io(error)),
        }
    }
    Ok(true)
}
