//! Local administration server.
//!
//! The server accepts local connections over the platform administration
//! endpoint and serves the versioned management protocol defined by
//! `nexcab_protocol::admin`. Requests that use an incompatible management
//! protocol major version, an unknown request type, or a malformed payload are
//! answered with an error response carrying the daemon protocol version; the
//! daemon keeps serving subsequent connections.

use std::fmt;
use std::io::{Read, Write};

#[cfg(unix)]
use nexcab_platform::IpcStream;
use nexcab_platform::{AdminEndpoint, IpcError, IpcListener};
use nexcab_protocol::admin::{
    ADMIN_PROTOCOL_VERSION, AdminEncodeError, AdminErrorCode, AdminRequestBody, AdminResponse,
    AdminResponseBody, DaemonStatus, decode_request, encode_response,
};
use nexcab_protocol::frame::{FrameError, read_frame, write_frame};

/// Failures while accepting or serving one local administration connection.
///
/// Protocol-level failures (unknown request types, incompatible versions, or
/// malformed payloads) are returned to the client as error responses and are
/// not reported through this type.
#[derive(Debug)]
pub enum ServeError {
    /// Accepting the local connection failed.
    Ipc(IpcError),
    /// Reading or writing a frame failed.
    Frame(FrameError),
    /// Encoding a response failed.
    Encode(AdminEncodeError),
}

impl fmt::Display for ServeError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Ipc(error) => write!(formatter, "admin server IPC error: {error}"),
            Self::Frame(error) => write!(formatter, "admin server framing error: {error}"),
            Self::Encode(error) => write!(formatter, "admin server encode error: {error}"),
        }
    }
}

impl std::error::Error for ServeError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Ipc(error) => Some(error),
            Self::Frame(error) => Some(error),
            Self::Encode(error) => Some(error),
        }
    }
}

impl From<AdminEncodeError> for ServeError {
    fn from(error: AdminEncodeError) -> Self {
        Self::Encode(error)
    }
}

/// Local administration server bound to one endpoint.
#[derive(Debug)]
pub struct AdminServer {
    listener: IpcListener,
    status: DaemonStatus,
}

impl AdminServer {
    /// Binds the local administration endpoint.
    ///
    /// `status` is the daemon status snapshot returned to successful `status`
    /// requests for the lifetime of this server.
    pub fn bind(endpoint: &AdminEndpoint, status: DaemonStatus) -> Result<Self, IpcError> {
        Ok(Self {
            listener: IpcListener::bind(endpoint)?,
            status,
        })
    }

    /// Returns the endpoint this server is bound to.
    pub fn endpoint(&self) -> &AdminEndpoint {
        self.listener.endpoint()
    }

    /// Returns the daemon status snapshot served by this server.
    pub fn status(&self) -> &DaemonStatus {
        &self.status
    }

    /// Accepts one local connection and serves requests until the client disconnects.
    ///
    /// Returns the number of requests answered. A clean disconnect at a frame
    /// boundary returns `Ok(count)`. A truncated frame, an oversized frame, or
    /// a write failure returns the corresponding error and closes only that
    /// connection; the listener remains bound for the next call.
    pub fn serve_one(&self) -> Result<usize, ServeError> {
        let mut stream = self.listener.accept().map_err(ServeError::Ipc)?;
        self.serve_connection(&mut stream)
    }

    /// Waits up to `timeout` for one local connection without serving it.
    ///
    /// Returns `Ok(None)` when no client connected within the timeout. Unix
    /// only: the Windows named pipe listener blocks until a client connects.
    #[cfg(unix)]
    pub fn accept_timeout(
        &self,
        timeout: std::time::Duration,
    ) -> Result<Option<IpcStream>, ServeError> {
        self.listener
            .accept_timeout(timeout)
            .map_err(ServeError::Ipc)
    }

    /// Serves management requests on one accepted stream until the client
    /// disconnects or a frame error occurs.
    ///
    /// The stream is generic so callers can supply an interruptible wrapper
    /// around the platform stream without changing the protocol handling.
    pub fn serve_connection<S: Read + Write>(&self, stream: &mut S) -> Result<usize, ServeError> {
        let mut answered = 0usize;
        loop {
            match read_frame(stream).map_err(ServeError::Frame)? {
                None => return Ok(answered),
                Some(payload) => {
                    let response = respond_to(&self.status, &payload);
                    let encoded = encode_response(&response)?;
                    write_frame(stream, &encoded).map_err(ServeError::Frame)?;
                    answered += 1;
                }
            }
        }
    }
}

/// Builds the response for one request payload without performing I/O.
fn respond_to(status: &DaemonStatus, payload: &[u8]) -> AdminResponse {
    let server_version = ADMIN_PROTOCOL_VERSION;
    let request = match decode_request(payload) {
        Ok(request) => request,
        Err(error) => {
            return AdminResponse::error(
                server_version,
                AdminErrorCode::UnsupportedRequest,
                format!("invalid management request: {error}"),
            );
        }
    };
    let client_version = request.protocol;
    if client_version.validate().is_err() || client_version.major != server_version.major {
        return AdminResponse::error(
            server_version,
            AdminErrorCode::IncompatibleVersion,
            format!(
                "incompatible management protocol version: daemon {server_version}, client {client_version}"
            ),
        );
    }
    let negotiated = match client_version.negotiate(server_version) {
        Ok(version) => version,
        Err(error) => {
            return AdminResponse::error(
                server_version,
                AdminErrorCode::IncompatibleVersion,
                format!("{error}"),
            );
        }
    };
    let body = match request.body {
        AdminRequestBody::Ping => AdminResponseBody::Pong,
        AdminRequestBody::Status => AdminResponseBody::Status {
            status: status.clone(),
        },
    };
    AdminResponse {
        protocol: negotiated,
        body,
    }
}

#[cfg(test)]
mod tests {
    use nexcab_protocol::admin::{
        ADMIN_PROTOCOL_VERSION, AdminErrorCode, AdminProtocolVersion, AdminRequest,
        AdminRequestBody, AdminResponseBody, DaemonStatus, encode_request,
    };

    use super::respond_to;

    fn sample_status() -> DaemonStatus {
        DaemonStatus {
            software_version: "0.1.0".to_owned(),
            node_id: "a".repeat(64),
            schema_version: 1,
        }
    }

    #[test]
    fn ping_request_is_answered_with_pong() {
        let payload = encode_request(&AdminRequest {
            protocol: ADMIN_PROTOCOL_VERSION,
            body: AdminRequestBody::Ping,
        })
        .expect("encode ping");
        let response = respond_to(&sample_status(), &payload);
        assert_eq!(response.protocol, ADMIN_PROTOCOL_VERSION);
        assert_eq!(response.body, AdminResponseBody::Pong);
    }

    #[test]
    fn status_request_returns_the_configured_snapshot() {
        let status = sample_status();
        let payload = encode_request(&AdminRequest {
            protocol: ADMIN_PROTOCOL_VERSION,
            body: AdminRequestBody::Status,
        })
        .expect("encode status");
        let response = respond_to(&status, &payload);
        assert_eq!(response.protocol, ADMIN_PROTOCOL_VERSION);
        assert_eq!(response.body, AdminResponseBody::Status { status });
    }

    #[test]
    fn compatible_minor_negotiates_the_lower_minor() {
        let payload = encode_request(&AdminRequest {
            protocol: AdminProtocolVersion::new(1, 2),
            body: AdminRequestBody::Status,
        })
        .expect("encode status");
        let response = respond_to(&sample_status(), &payload);
        assert_eq!(response.protocol, AdminProtocolVersion::new(1, 0));
        assert!(matches!(response.body, AdminResponseBody::Status { .. }));
    }

    #[test]
    fn incompatible_major_returns_an_explicit_error_with_the_daemon_version() {
        let payload = encode_request(&AdminRequest {
            protocol: AdminProtocolVersion::new(2, 0),
            body: AdminRequestBody::Status,
        })
        .expect("encode status");
        let response = respond_to(&sample_status(), &payload);
        assert_eq!(response.protocol, ADMIN_PROTOCOL_VERSION);
        match response.body {
            AdminResponseBody::Error { code, message } => {
                assert_eq!(code, AdminErrorCode::IncompatibleVersion);
                assert!(message.contains("daemon 1.0"));
                assert!(message.contains("client 2.0"));
            }
            other => panic!("unexpected response body: {other:?}"),
        }
    }

    #[test]
    fn invalid_major_zero_returns_an_incompatible_version_error() {
        let payload = encode_request(&AdminRequest {
            protocol: AdminProtocolVersion::new(0, 1),
            body: AdminRequestBody::Ping,
        })
        .expect("encode ping");
        let response = respond_to(&sample_status(), &payload);
        match response.body {
            AdminResponseBody::Error { code, .. } => {
                assert_eq!(code, AdminErrorCode::IncompatibleVersion);
            }
            other => panic!("unexpected response body: {other:?}"),
        }
    }

    #[test]
    fn malformed_payload_returns_an_unsupported_request_error() {
        let response = respond_to(&sample_status(), b"not-a-management-request");
        assert_eq!(response.protocol, ADMIN_PROTOCOL_VERSION);
        match response.body {
            AdminResponseBody::Error { code, message } => {
                assert_eq!(code, AdminErrorCode::UnsupportedRequest);
                assert!(message.contains("invalid management request"));
            }
            other => panic!("unexpected response body: {other:?}"),
        }
    }
}
