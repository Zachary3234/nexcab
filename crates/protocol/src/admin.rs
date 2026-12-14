//! Local management protocol (CAB-006).
//!
//! Management messages travel in the bounded local administration frames from
//! [`crate::frame`] as named MessagePack maps. The management protocol has its
//! own `major.minor` version, independent of the node protocol and of the
//! software release version: matching major versions are compatible and
//! negotiate the lower minor version; a different major version is rejected
//! with an explicit error response that carries the daemon protocol version.
//!
//! The baseline defines two requests (`ping` and `status`) and three response
//! shapes (`pong`, `status`, and `error`). Unknown request types and malformed
//! payloads are rejected with an `unsupported_request` error response. Unknown
//! fields inside a known message are ignored so that compatible minor versions
//! can append optional fields.

use std::fmt;

use serde::{Deserialize, Serialize};

/// Management protocol baseline version defined by CAB-006.
pub const ADMIN_PROTOCOL_VERSION: AdminProtocolVersion =
    AdminProtocolVersion { major: 1, minor: 0 };

/// Management protocol version exchanged by local administration messages.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct AdminProtocolVersion {
    /// Major version. Receivers reject a different major version.
    pub major: u16,
    /// Minor version. Backward-compatible additions stay within one major.
    pub minor: u16,
}

/// Failures while validating or negotiating management protocol versions.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AdminVersionError {
    /// Protocol major version zero is reserved and not valid on the wire.
    InvalidMajor { version: AdminProtocolVersion },
    /// The two sides do not share a management protocol major version.
    IncompatibleMajor {
        local: AdminProtocolVersion,
        peer: AdminProtocolVersion,
    },
}

impl fmt::Display for AdminVersionError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidMajor { version } => write!(
                formatter,
                "management protocol version {version} has invalid major version zero"
            ),
            Self::IncompatibleMajor { local, peer } => write!(
                formatter,
                "incompatible management protocol major versions: local {local}, peer {peer}"
            ),
        }
    }
}

impl std::error::Error for AdminVersionError {}

impl AdminProtocolVersion {
    /// Creates a management protocol version.
    pub const fn new(major: u16, minor: u16) -> Self {
        Self { major, minor }
    }

    /// Rejects version zero majors reserved for invalid or absent values.
    pub fn validate(self) -> Result<(), AdminVersionError> {
        if self.major == 0 {
            Err(AdminVersionError::InvalidMajor { version: self })
        } else {
            Ok(())
        }
    }

    /// Negotiates one management session version with a peer.
    ///
    /// A different major version is rejected. Within the same major version the
    /// negotiated minor is the lower of both sides so neither side is required
    /// to understand features it did not announce.
    pub fn negotiate(self, peer: Self) -> Result<Self, AdminVersionError> {
        self.validate()?;
        peer.validate()?;
        if self.major != peer.major {
            return Err(AdminVersionError::IncompatibleMajor { local: self, peer });
        }
        Ok(Self {
            major: self.major,
            minor: self.minor.min(peer.minor),
        })
    }
}

impl fmt::Display for AdminProtocolVersion {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{}.{}", self.major, self.minor)
    }
}

/// Daemon status returned by a successful `status` request.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DaemonStatus {
    /// Software release version of the running daemon.
    pub software_version: String,
    /// Local node id as 64 lowercase hex characters.
    pub node_id: String,
    /// SQLite schema version applied by the daemon at startup.
    pub schema_version: u32,
}

/// Management request body, tagged by its `type` field on the wire.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum AdminRequestBody {
    /// Liveness request.
    Ping,
    /// Daemon status request.
    Status,
}

/// Machine-readable error codes returned by the daemon.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AdminErrorCode {
    /// The request used an incompatible management protocol version.
    IncompatibleVersion,
    /// The request payload was malformed or used an unknown request type.
    UnsupportedRequest,
    /// The daemon failed to serve a valid request.
    Internal,
}

impl fmt::Display for AdminErrorCode {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let text = match self {
            Self::IncompatibleVersion => "incompatible_version",
            Self::UnsupportedRequest => "unsupported_request",
            Self::Internal => "internal",
        };
        formatter.write_str(text)
    }
}

/// Management response body, tagged by its `type` field on the wire.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum AdminResponseBody {
    /// Response to a liveness request.
    Pong,
    /// Response to a status request.
    Status {
        /// Daemon status snapshot.
        status: DaemonStatus,
    },
    /// Error response carrying a stable code and a human-readable message.
    Error {
        /// Stable error code.
        code: AdminErrorCode,
        /// Human-readable explanation; never contains secrets.
        message: String,
    },
}

/// Management request envelope carrying the client protocol version.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdminRequest {
    /// Management protocol version used by the client.
    pub protocol: AdminProtocolVersion,
    /// Request body.
    pub body: AdminRequestBody,
}

/// Management response envelope carrying the daemon protocol version.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdminResponse {
    /// Management protocol version used by the daemon (negotiated when majors match).
    pub protocol: AdminProtocolVersion,
    /// Response body.
    pub body: AdminResponseBody,
}

impl AdminResponse {
    /// Builds an error response envelope.
    pub fn error(
        protocol: AdminProtocolVersion,
        code: AdminErrorCode,
        message: impl Into<String>,
    ) -> Self {
        Self {
            protocol,
            body: AdminResponseBody::Error {
                code,
                message: message.into(),
            },
        }
    }
}

/// Failure to decode a management protocol payload.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AdminDecodeError {
    /// The payload is not a valid management protocol message.
    InvalidMessage,
}

impl fmt::Display for AdminDecodeError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidMessage => write!(formatter, "invalid management protocol message"),
        }
    }
}

impl std::error::Error for AdminDecodeError {}

/// Failure to encode a management protocol message.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AdminEncodeError {
    /// The message could not be serialized.
    Failed,
}

impl fmt::Display for AdminEncodeError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Failed => write!(formatter, "failed to encode management protocol message"),
        }
    }
}

impl std::error::Error for AdminEncodeError {}

/// Encodes one management request as a named MessagePack payload.
pub fn encode_request(request: &AdminRequest) -> Result<Vec<u8>, AdminEncodeError> {
    rmp_serde::to_vec_named(request).map_err(|_| AdminEncodeError::Failed)
}

/// Decodes one management request payload.
pub fn decode_request(payload: &[u8]) -> Result<AdminRequest, AdminDecodeError> {
    rmp_serde::from_slice(payload).map_err(|_| AdminDecodeError::InvalidMessage)
}

/// Encodes one management response as a named MessagePack payload.
pub fn encode_response(response: &AdminResponse) -> Result<Vec<u8>, AdminEncodeError> {
    rmp_serde::to_vec_named(response).map_err(|_| AdminEncodeError::Failed)
}

/// Decodes one management response payload.
pub fn decode_response(payload: &[u8]) -> Result<AdminResponse, AdminDecodeError> {
    rmp_serde::from_slice(payload).map_err(|_| AdminDecodeError::InvalidMessage)
}

#[cfg(test)]
mod tests {
    use serde::Serialize;

    use super::{
        ADMIN_PROTOCOL_VERSION, AdminErrorCode, AdminProtocolVersion, AdminRequest,
        AdminRequestBody, AdminResponse, AdminResponseBody, DaemonStatus, decode_request,
        decode_response, encode_request, encode_response,
    };

    fn sample_status() -> DaemonStatus {
        DaemonStatus {
            software_version: "0.1.0".to_owned(),
            node_id: "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef".to_owned(),
            schema_version: 1,
        }
    }

    #[test]
    fn version_negotiation_matrix() {
        let v10 = AdminProtocolVersion::new(1, 0);
        let v11 = AdminProtocolVersion::new(1, 1);
        let v20 = AdminProtocolVersion::new(2, 0);
        assert_eq!(v10.negotiate(v10), Ok(v10));
        assert_eq!(v10.negotiate(v11), Ok(v10));
        assert_eq!(v11.negotiate(v10), Ok(v10));
        assert_eq!(v11.negotiate(v11), Ok(v11));
        assert!(matches!(
            v10.negotiate(v20),
            Err(super::AdminVersionError::IncompatibleMajor { local, peer })
                if local == v10 && peer == v20
        ));
        assert!(matches!(
            v20.negotiate(v10),
            Err(super::AdminVersionError::IncompatibleMajor { .. })
        ));
        assert_eq!(ADMIN_PROTOCOL_VERSION, v10);
    }

    #[test]
    fn zero_major_is_rejected() {
        let invalid = AdminProtocolVersion::new(0, 0);
        assert!(matches!(
            invalid.validate(),
            Err(super::AdminVersionError::InvalidMajor { version }) if version == invalid
        ));
        assert!(matches!(
            invalid.negotiate(ADMIN_PROTOCOL_VERSION),
            Err(super::AdminVersionError::InvalidMajor { .. })
        ));
    }

    #[test]
    fn requests_roundtrip() {
        for body in [AdminRequestBody::Ping, AdminRequestBody::Status] {
            let request = AdminRequest {
                protocol: ADMIN_PROTOCOL_VERSION,
                body,
            };
            let payload = encode_request(&request).expect("encode request");
            assert_eq!(decode_request(&payload), Ok(request));
        }
    }

    #[test]
    fn responses_roundtrip() {
        let responses = [
            AdminResponse {
                protocol: ADMIN_PROTOCOL_VERSION,
                body: AdminResponseBody::Pong,
            },
            AdminResponse {
                protocol: ADMIN_PROTOCOL_VERSION,
                body: AdminResponseBody::Status {
                    status: sample_status(),
                },
            },
            AdminResponse::error(
                ADMIN_PROTOCOL_VERSION,
                AdminErrorCode::IncompatibleVersion,
                "incompatible management protocol version: daemon 1.0, client 2.0",
            ),
            AdminResponse::error(
                ADMIN_PROTOCOL_VERSION,
                AdminErrorCode::UnsupportedRequest,
                "malformed management request",
            ),
            AdminResponse::error(
                ADMIN_PROTOCOL_VERSION,
                AdminErrorCode::Internal,
                "status unavailable",
            ),
        ];
        for response in responses {
            let payload = encode_response(&response).expect("encode response");
            assert_eq!(decode_response(&payload), Ok(response));
        }
    }

    #[test]
    fn unknown_fields_in_known_messages_are_ignored() {
        #[derive(Serialize)]
        struct FutureRequest {
            protocol: AdminProtocolVersion,
            body: AdminRequestBody,
            future_field: u32,
        }

        let payload = rmp_serde::to_vec_named(&FutureRequest {
            protocol: ADMIN_PROTOCOL_VERSION,
            body: AdminRequestBody::Status,
            future_field: 7,
        })
        .expect("encode future request");
        assert_eq!(
            decode_request(&payload),
            Ok(AdminRequest {
                protocol: ADMIN_PROTOCOL_VERSION,
                body: AdminRequestBody::Status,
            })
        );
    }

    #[test]
    fn unknown_request_type_is_rejected() {
        #[derive(Serialize)]
        #[serde(tag = "type", rename_all = "snake_case")]
        enum FutureRequestBody {
            FutureCommand,
        }

        #[derive(Serialize)]
        struct FutureRequest {
            protocol: AdminProtocolVersion,
            body: FutureRequestBody,
        }

        let payload = rmp_serde::to_vec_named(&FutureRequest {
            protocol: ADMIN_PROTOCOL_VERSION,
            body: FutureRequestBody::FutureCommand,
        })
        .expect("encode unknown request");
        assert_eq!(
            decode_request(&payload),
            Err(super::AdminDecodeError::InvalidMessage)
        );
    }

    #[test]
    fn malformed_payloads_are_rejected() {
        for payload in [b"".as_slice(), b"nope".as_slice(), &[0xc1, 0xff]] {
            assert_eq!(
                decode_request(payload),
                Err(super::AdminDecodeError::InvalidMessage)
            );
            assert_eq!(
                decode_response(payload),
                Err(super::AdminDecodeError::InvalidMessage)
            );
        }
    }
}
