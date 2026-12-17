//! Node message framing helpers for session control and business streams.

use nexcab_protocol::node_frame::{
    MAX_NODE_FRAME_BYTES, NODE_FRAME_HEADER_BYTES, NodeFrameError, encode_frame,
};
use nexcab_protocol::node_message::{NodeMessage, decode_message, encode_message};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use super::types::SessionError;

/// Writes one node message frame and flushes the writer.
pub async fn write_node_message<W: AsyncWrite + Unpin + ?Sized>(
    writer: &mut W,
    message: &NodeMessage,
) -> Result<(), SessionError> {
    let payload = encode_message(message).map_err(SessionError::Message)?;
    let frame = encode_frame(&payload).map_err(SessionError::Frame)?;
    writer
        .write_all(&frame)
        .await
        .map_err(|error| SessionError::Frame(NodeFrameError::Io(error)))?;
    writer
        .flush()
        .await
        .map_err(|error| SessionError::Frame(NodeFrameError::Io(error)))?;
    Ok(())
}

/// Reads one node message frame, returning the message and frame byte count.
///
/// Returns `Ok(None)` on a clean EOF at a frame boundary.
pub async fn read_node_message<R: AsyncRead + Unpin + ?Sized>(
    reader: &mut R,
) -> Result<Option<(NodeMessage, usize)>, SessionError> {
    match read_node_frame_async(reader).await {
        Ok(Some(payload)) => {
            let frame_bytes = NODE_FRAME_HEADER_BYTES + payload.len();
            decode_message(&payload)
                .map(|message| Some((message, frame_bytes)))
                .map_err(SessionError::Message)
        }
        Ok(None) => Ok(None),
        Err(error) => Err(SessionError::Frame(error)),
    }
}

pub(super) async fn read_node_frame_async<R: AsyncRead + Unpin + ?Sized>(
    reader: &mut R,
) -> Result<Option<Vec<u8>>, NodeFrameError> {
    let mut header = [0u8; NODE_FRAME_HEADER_BYTES];
    let mut filled = 0;
    while filled < NODE_FRAME_HEADER_BYTES {
        match reader.read(&mut header[filled..]).await {
            Ok(0) if filled == 0 => return Ok(None),
            Ok(0) => return Err(NodeFrameError::Truncated),
            Ok(read) => filled += read,
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(error) => return Err(NodeFrameError::Io(error)),
        }
    }
    let length = u32::from_be_bytes(header) as usize;
    if length == 0 {
        return Err(NodeFrameError::EmptyPayload);
    }
    if length > MAX_NODE_FRAME_BYTES {
        return Err(NodeFrameError::FrameTooLarge { length });
    }
    let mut payload = vec![0u8; length];
    reader.read_exact(&mut payload).await.map_err(|error| {
        if error.kind() == std::io::ErrorKind::UnexpectedEof {
            NodeFrameError::Truncated
        } else {
            NodeFrameError::Io(error)
        }
    })?;
    Ok(Some(payload))
}
