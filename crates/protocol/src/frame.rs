//! Bounded length-prefixed framing for local administration streams.
//!
//! Each frame is a 4-byte big-endian payload length followed by the payload.
//! The decoder rejects oversized frames before allocating the payload buffer.

use std::fmt;
use std::io::{self, Read, Write};

/// Maximum accepted payload size of one local administration frame in bytes.
pub const MAX_ADMIN_FRAME_BYTES: usize = 64 * 1024;

/// Framing failures on a local administration stream.
#[derive(Debug)]
pub enum FrameError {
    /// Underlying stream I/O error.
    Io(io::Error),
    /// The stream ended inside a frame header or payload.
    Truncated,
    /// The declared or supplied payload exceeds [`MAX_ADMIN_FRAME_BYTES`].
    FrameTooLarge { length: usize },
}

impl fmt::Display for FrameError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(error) => write!(formatter, "frame I/O error: {error}"),
            Self::Truncated => write!(formatter, "stream ended inside a frame"),
            Self::FrameTooLarge { length } => write!(
                formatter,
                "frame length {length} exceeds limit {MAX_ADMIN_FRAME_BYTES}"
            ),
        }
    }
}

impl std::error::Error for FrameError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(error) => Some(error),
            _ => None,
        }
    }
}

impl From<io::Error> for FrameError {
    fn from(error: io::Error) -> Self {
        Self::Io(error)
    }
}

/// Writes one bounded frame and flushes the writer.
pub fn write_frame<W: Write + ?Sized>(writer: &mut W, payload: &[u8]) -> Result<(), FrameError> {
    if payload.len() > MAX_ADMIN_FRAME_BYTES {
        return Err(FrameError::FrameTooLarge {
            length: payload.len(),
        });
    }
    let header = u32::try_from(payload.len())
        .expect("payload length is bounded by MAX_ADMIN_FRAME_BYTES")
        .to_be_bytes();
    writer.write_all(&header)?;
    writer.write_all(payload)?;
    writer.flush()?;
    Ok(())
}

/// Reads one bounded frame.
///
/// Returns `Ok(None)` when the stream ends cleanly at a frame boundary. A
/// stream that ends inside a header or payload returns [`FrameError::Truncated`].
pub fn read_frame<R: Read + ?Sized>(reader: &mut R) -> Result<Option<Vec<u8>>, FrameError> {
    let mut header = [0u8; 4];
    if !read_full(reader, &mut header, true)? {
        return Ok(None);
    }
    let length = u32::from_be_bytes(header) as usize;
    if length > MAX_ADMIN_FRAME_BYTES {
        return Err(FrameError::FrameTooLarge { length });
    }
    let mut payload = vec![0u8; length];
    if !read_full(reader, &mut payload, false)? {
        return Err(FrameError::Truncated);
    }
    Ok(Some(payload))
}

/// Fills `buffer`; returns `Ok(false)` on EOF at a clean boundary when `eof_is_clean` is set.
fn read_full<R: Read + ?Sized>(
    reader: &mut R,
    buffer: &mut [u8],
    eof_is_clean: bool,
) -> Result<bool, FrameError> {
    let mut filled = 0;
    while filled < buffer.len() {
        match reader.read(&mut buffer[filled..]) {
            Ok(0) if filled == 0 && eof_is_clean => return Ok(false),
            Ok(0) => return Err(FrameError::Truncated),
            Ok(read) => filled += read,
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(error) => return Err(FrameError::Io(error)),
        }
    }
    Ok(true)
}

#[cfg(test)]
mod tests {
    use std::io::Cursor;

    use super::{FrameError, MAX_ADMIN_FRAME_BYTES, read_frame, write_frame};

    #[test]
    fn roundtrips_multiple_frames() {
        let mut encoded = Vec::new();
        write_frame(&mut encoded, b"first").expect("write first frame");
        write_frame(&mut encoded, b"").expect("write empty frame");
        write_frame(&mut encoded, b"third").expect("write third frame");

        let mut reader = Cursor::new(encoded);
        assert_eq!(read_frame(&mut reader).unwrap(), Some(b"first".to_vec()));
        assert_eq!(read_frame(&mut reader).unwrap(), Some(Vec::new()));
        assert_eq!(read_frame(&mut reader).unwrap(), Some(b"third".to_vec()));
        assert_eq!(read_frame(&mut reader).unwrap(), None);
    }

    #[test]
    fn truncated_header_is_reported() {
        let mut reader = Cursor::new(vec![0u8, 0u8]);
        assert!(matches!(
            read_frame(&mut reader),
            Err(FrameError::Truncated)
        ));
    }

    #[test]
    fn truncated_payload_is_reported() {
        let mut encoded = Vec::new();
        write_frame(&mut encoded, b"payload").expect("write frame");
        encoded.pop();
        let mut reader = Cursor::new(encoded);
        assert!(matches!(
            read_frame(&mut reader),
            Err(FrameError::Truncated)
        ));
    }

    #[test]
    fn oversized_frame_is_rejected_before_payload() {
        let declared = (MAX_ADMIN_FRAME_BYTES + 1) as u32;
        let mut reader = Cursor::new(declared.to_be_bytes().to_vec());
        assert!(matches!(
            read_frame(&mut reader),
            Err(FrameError::FrameTooLarge { length }) if length == MAX_ADMIN_FRAME_BYTES + 1
        ));
    }

    #[test]
    fn oversized_write_is_rejected() {
        let mut sink = Vec::new();
        let payload = vec![0u8; MAX_ADMIN_FRAME_BYTES + 1];
        assert!(matches!(
            write_frame(&mut sink, &payload),
            Err(FrameError::FrameTooLarge { .. })
        ));
        assert!(sink.is_empty());
    }

    #[test]
    fn interrupted_reads_are_retried() {
        struct InterruptOnce {
            data: Vec<u8>,
            position: usize,
            interrupted: bool,
        }

        impl std::io::Read for InterruptOnce {
            fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
                if !self.interrupted {
                    self.interrupted = true;
                    return Err(std::io::Error::from(std::io::ErrorKind::Interrupted));
                }
                let remaining = &self.data[self.position..];
                let count = remaining.len().min(buffer.len());
                buffer[..count].copy_from_slice(&remaining[..count]);
                self.position += count;
                Ok(count)
            }
        }

        let mut encoded = Vec::new();
        write_frame(&mut encoded, b"ping").expect("write frame");
        let mut reader = InterruptOnce {
            data: encoded,
            position: 0,
            interrupted: false,
        };
        assert_eq!(read_frame(&mut reader).unwrap(), Some(b"ping".to_vec()));
    }
}
