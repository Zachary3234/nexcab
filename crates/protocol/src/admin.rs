//! Minimal local administration message for the CAB-002 IPC roundtrip.
//!
//! The full management protocol is defined by a later task; this module only
//! provides a bounded request and response that verifies the local IPC path.

use std::fmt;

const PING_PAYLOAD: &[u8] = b"ping";
const PONG_PAYLOAD: &[u8] = b"pong";

/// Minimal administration message exchanged over the local IPC stream.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AdminMessage {
    /// Liveness request from the client.
    Ping,
    /// Liveness response from the daemon.
    Pong,
}

/// Failure to decode an administration message payload.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AdminDecodeError {
    /// The payload is not a known administration message.
    UnknownMessage,
}

impl fmt::Display for AdminDecodeError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnknownMessage => write!(formatter, "unknown administration message"),
        }
    }
}

impl std::error::Error for AdminDecodeError {}

impl AdminMessage {
    /// Returns the payload bytes of this message.
    pub const fn encode(self) -> &'static [u8] {
        match self {
            Self::Ping => PING_PAYLOAD,
            Self::Pong => PONG_PAYLOAD,
        }
    }

    /// Decodes a message payload.
    pub fn decode(payload: &[u8]) -> Result<Self, AdminDecodeError> {
        if payload == PING_PAYLOAD {
            Ok(Self::Ping)
        } else if payload == PONG_PAYLOAD {
            Ok(Self::Pong)
        } else {
            Err(AdminDecodeError::UnknownMessage)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{AdminDecodeError, AdminMessage};

    #[test]
    fn roundtrips_known_messages() {
        assert_eq!(
            AdminMessage::decode(AdminMessage::Ping.encode()),
            Ok(AdminMessage::Ping)
        );
        assert_eq!(
            AdminMessage::decode(AdminMessage::Pong.encode()),
            Ok(AdminMessage::Pong)
        );
    }

    #[test]
    fn rejects_unknown_payloads() {
        assert_eq!(
            AdminMessage::decode(b"nope"),
            Err(AdminDecodeError::UnknownMessage)
        );
        assert_eq!(
            AdminMessage::decode(b""),
            Err(AdminDecodeError::UnknownMessage)
        );
    }
}
