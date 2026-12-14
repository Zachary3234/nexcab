//! Local administration server.
//!
//! The server accepts local connections over the platform administration
//! endpoint and serves the versioned management protocol defined by
//! `nexcab_protocol::admin`. Requests that use an incompatible management
//! protocol major version, an unknown request type, or a malformed payload are
//! answered with an error response carrying the daemon protocol version; the
//! daemon keeps serving subsequent connections. CAB-007 adds service
//! registration requests backed by the shared [`ServiceRegistry`] snapshot.

use std::fmt;
use std::io::{Read, Write};
use std::sync::Arc;

#[cfg(unix)]
use nexcab_platform::IpcStream;
use nexcab_platform::{AdminEndpoint, IpcError, IpcListener};
use nexcab_protocol::admin::{
    ADMIN_PROTOCOL_VERSION, AdminEncodeError, AdminErrorCode, AdminRequestBody, AdminResponse,
    AdminResponseBody, DaemonStatus, NotificationStatus, ServiceEndpointType, ServiceEntryView,
    ServiceGroupView, ServiceHealthCheck, ServiceVisibility, decode_request, encode_response,
};
use nexcab_protocol::frame::{FrameError, read_frame, write_frame};

use crate::services::{CommitOutcome, NotificationOutcome, ServiceError, ServiceRegistry};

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
    services: Option<Arc<ServiceRegistry>>,
}

impl AdminServer {
    /// Binds the local administration endpoint without a service registry.
    ///
    /// `status` is the daemon status snapshot returned to successful `status`
    /// requests for the lifetime of this server. Service registration requests
    /// return an `internal` error unless the server is bound with
    /// [`AdminServer::bind_with_services`].
    pub fn bind(endpoint: &AdminEndpoint, status: DaemonStatus) -> Result<Self, IpcError> {
        Ok(Self {
            listener: IpcListener::bind(endpoint)?,
            status,
            services: None,
        })
    }

    /// Binds the local administration endpoint with the shared service
    /// registry used to serve CAB-007 service registration requests.
    pub fn bind_with_services(
        endpoint: &AdminEndpoint,
        status: DaemonStatus,
        services: Arc<ServiceRegistry>,
    ) -> Result<Self, IpcError> {
        Ok(Self {
            listener: IpcListener::bind(endpoint)?,
            status,
            services: Some(services),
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
                    let response = respond_to(&self.status, self.services.as_deref(), &payload);
                    let encoded = encode_response(&response)?;
                    write_frame(stream, &encoded).map_err(ServeError::Frame)?;
                    answered += 1;
                }
            }
        }
    }
}

/// Builds the response for one request payload without performing I/O.
fn respond_to(
    status: &DaemonStatus,
    services: Option<&ServiceRegistry>,
    payload: &[u8],
) -> AdminResponse {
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
    let minimum_minor = request.body.min_minor();
    if minimum_minor > negotiated.minor {
        return AdminResponse::error(
            negotiated,
            AdminErrorCode::UnsupportedRequest,
            format!(
                "management request requires protocol minor {minimum_minor}, negotiated {negotiated}"
            ),
        );
    }
    match request.body {
        AdminRequestBody::Ping => AdminResponse {
            protocol: negotiated,
            body: AdminResponseBody::Pong,
        },
        AdminRequestBody::Status => AdminResponse {
            protocol: negotiated,
            body: AdminResponseBody::Status {
                status: status.clone(),
            },
        },
        AdminRequestBody::ServiceAdd { group_id, toml } => {
            with_services(negotiated, services, |registry| {
                registry.add_group(&group_id, &toml)
            })
        }
        AdminRequestBody::ServiceUpdate { group_id, toml } => {
            with_services(negotiated, services, |registry| {
                registry.update_group(&group_id, &toml)
            })
        }
        AdminRequestBody::ServiceRemove { group_id } => {
            with_services(negotiated, services, |registry| {
                registry.remove_group(&group_id)
            })
        }
        AdminRequestBody::ServiceEnable { group_id } => {
            with_services(negotiated, services, |registry| {
                registry.set_enabled(&group_id, true)
            })
        }
        AdminRequestBody::ServiceDisable { group_id } => {
            with_services(negotiated, services, |registry| {
                registry.set_enabled(&group_id, false)
            })
        }
        AdminRequestBody::ServiceList => match services {
            Some(registry) => {
                let snapshot = registry.current_snapshot();
                AdminResponse {
                    protocol: negotiated,
                    body: AdminResponseBody::ServiceList {
                        snapshot_version: snapshot.version(),
                        groups: snapshot.groups().iter().map(group_view).collect(),
                    },
                }
            }
            None => missing_registry(negotiated),
        },
        AdminRequestBody::ServiceShow { group_id } => match services {
            Some(registry) => {
                let snapshot = registry.current_snapshot();
                match snapshot.group(&group_id) {
                    Some(group) => AdminResponse {
                        protocol: negotiated,
                        body: AdminResponseBody::ServiceShow {
                            snapshot_version: snapshot.version(),
                            group: group_view(group),
                        },
                    },
                    None => AdminResponse::error(
                        negotiated,
                        AdminErrorCode::ServiceNotFound,
                        format!("service group {group_id:?} does not exist"),
                    ),
                }
            }
            None => missing_registry(negotiated),
        },
        AdminRequestBody::Reload => {
            with_services(negotiated, services, |registry| registry.reload())
        }
    }
}

fn with_services(
    protocol: nexcab_protocol::admin::AdminProtocolVersion,
    services: Option<&ServiceRegistry>,
    operation: impl FnOnce(&ServiceRegistry) -> Result<CommitOutcome, ServiceError>,
) -> AdminResponse {
    let Some(registry) = services else {
        return missing_registry(protocol);
    };
    match operation(registry) {
        Ok(outcome) => AdminResponse {
            protocol,
            body: AdminResponseBody::ServiceChanged {
                snapshot_version: outcome.snapshot_version,
                notification: notification_status(outcome.notification),
            },
        },
        Err(error) => service_error_response(protocol, error),
    }
}

fn missing_registry(protocol: nexcab_protocol::admin::AdminProtocolVersion) -> AdminResponse {
    AdminResponse::error(
        protocol,
        AdminErrorCode::Internal,
        "service registry is unavailable",
    )
}

fn service_error_response(
    protocol: nexcab_protocol::admin::AdminProtocolVersion,
    error: ServiceError,
) -> AdminResponse {
    let code = match &error {
        ServiceError::InvalidGroupId { .. }
        | ServiceError::Parse { .. }
        | ServiceError::InvalidConfig { .. }
        | ServiceError::Validation { .. } => AdminErrorCode::InvalidService,
        ServiceError::GroupExists { .. } => AdminErrorCode::ServiceExists,
        ServiceError::NotFound { .. } => AdminErrorCode::ServiceNotFound,
        ServiceError::Conflict { .. } => AdminErrorCode::ServiceConflict,
        ServiceError::CommitFailed { .. } => AdminErrorCode::CommitFailed,
    };
    AdminResponse::error(protocol, code, error.to_string())
}

fn notification_status(outcome: NotificationOutcome) -> NotificationStatus {
    match outcome {
        NotificationOutcome::Delivered => NotificationStatus::Delivered,
        NotificationOutcome::QueueFull => NotificationStatus::QueueFull,
        NotificationOutcome::ReceiverClosed => NotificationStatus::ReceiverClosed,
    }
}

fn visibility_to_protocol(visibility: nexcab_core::Visibility) -> ServiceVisibility {
    match visibility {
        nexcab_core::Visibility::Local => ServiceVisibility::Local,
        nexcab_core::Visibility::Shared => ServiceVisibility::Shared,
    }
}

fn endpoint_type_to_protocol(endpoint_type: nexcab_core::EndpointType) -> ServiceEndpointType {
    match endpoint_type {
        nexcab_core::EndpointType::HttpPath => ServiceEndpointType::HttpPath,
        nexcab_core::EndpointType::TcpPort => ServiceEndpointType::TcpPort,
    }
}

fn health_check_to_protocol(health_check: &nexcab_core::HealthCheck) -> ServiceHealthCheck {
    match health_check {
        nexcab_core::HealthCheck::Http { path } => ServiceHealthCheck::Http { path: path.clone() },
        nexcab_core::HealthCheck::Tcp { port, payload } => ServiceHealthCheck::Tcp {
            port: *port,
            payload: payload.clone(),
        },
    }
}

fn group_view(group: &nexcab_core::ServiceGroup) -> ServiceGroupView {
    ServiceGroupView {
        group_id: group.group_id.clone(),
        name: group.name.clone(),
        visibility: visibility_to_protocol(group.visibility),
        enabled: group.enabled,
        health_check: group.health_check.as_ref().map(health_check_to_protocol),
        entries: group
            .entries
            .iter()
            .map(|entry| ServiceEntryView {
                entry_id: entry.entry_id.clone(),
                name: entry.name.clone(),
                endpoint_type: endpoint_type_to_protocol(entry.endpoint_type),
                endpoint: entry.endpoint.clone(),
                upstream: entry.upstream.display().to_owned(),
                visibility: visibility_to_protocol(entry.effective_visibility(group)),
                auth: entry.auth,
                health_check: entry
                    .effective_health_check(group)
                    .map(health_check_to_protocol),
            })
            .collect(),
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
        let response = respond_to(&sample_status(), None, &payload);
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
        let response = respond_to(&status, None, &payload);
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
        let response = respond_to(&sample_status(), None, &payload);
        assert_eq!(response.protocol, AdminProtocolVersion::new(1, 1));
        assert!(matches!(response.body, AdminResponseBody::Status { .. }));
    }

    #[test]
    fn old_client_minor_cannot_send_service_requests() {
        let payload = encode_request(&AdminRequest {
            protocol: AdminProtocolVersion::new(1, 0),
            body: AdminRequestBody::ServiceList,
        })
        .expect("encode service list");
        let response = respond_to(&sample_status(), None, &payload);
        assert_eq!(response.protocol, AdminProtocolVersion::new(1, 0));
        match response.body {
            AdminResponseBody::Error { code, message } => {
                assert_eq!(code, AdminErrorCode::UnsupportedRequest);
                assert!(message.contains("protocol minor 1"));
            }
            other => panic!("unexpected response body: {other:?}"),
        }
    }

    #[test]
    fn service_request_without_registry_returns_internal_error() {
        let payload = encode_request(&AdminRequest {
            protocol: ADMIN_PROTOCOL_VERSION,
            body: AdminRequestBody::ServiceList,
        })
        .expect("encode service list");
        let response = respond_to(&sample_status(), None, &payload);
        match response.body {
            AdminResponseBody::Error { code, message } => {
                assert_eq!(code, AdminErrorCode::Internal);
                assert!(message.contains("service registry is unavailable"));
            }
            other => panic!("unexpected response body: {other:?}"),
        }
    }

    #[test]
    fn incompatible_major_returns_an_explicit_error_with_the_daemon_version() {
        let payload = encode_request(&AdminRequest {
            protocol: AdminProtocolVersion::new(2, 0),
            body: AdminRequestBody::Status,
        })
        .expect("encode status");
        let response = respond_to(&sample_status(), None, &payload);
        assert_eq!(response.protocol, ADMIN_PROTOCOL_VERSION);
        match response.body {
            AdminResponseBody::Error { code, message } => {
                assert_eq!(code, AdminErrorCode::IncompatibleVersion);
                assert!(message.contains("daemon 1.1"));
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
        let response = respond_to(&sample_status(), None, &payload);
        match response.body {
            AdminResponseBody::Error { code, .. } => {
                assert_eq!(code, AdminErrorCode::IncompatibleVersion);
            }
            other => panic!("unexpected response body: {other:?}"),
        }
    }

    #[test]
    fn service_errors_map_to_stable_protocol_codes() {
        use nexcab_protocol::admin::AdminProtocolVersion;

        use super::service_error_response;
        use crate::services::ServiceError;

        let protocol = AdminProtocolVersion::new(1, 1);
        let cases = [
            (
                ServiceError::InvalidGroupId {
                    group_id: "bad".to_owned(),
                },
                AdminErrorCode::InvalidService,
            ),
            (
                ServiceError::InvalidConfig {
                    group_id: "web".to_owned(),
                    reason: "bad".to_owned(),
                },
                AdminErrorCode::InvalidService,
            ),
            (
                ServiceError::GroupExists {
                    group_id: "web".to_owned(),
                },
                AdminErrorCode::ServiceExists,
            ),
            (
                ServiceError::NotFound {
                    group_id: "web".to_owned(),
                },
                AdminErrorCode::ServiceNotFound,
            ),
            (
                ServiceError::Conflict {
                    message: "conflict".to_owned(),
                },
                AdminErrorCode::ServiceConflict,
            ),
            (
                ServiceError::CommitFailed {
                    group_id: "web".to_owned(),
                    message: "disk full".to_owned(),
                },
                AdminErrorCode::CommitFailed,
            ),
        ];
        for (error, expected) in cases {
            match service_error_response(protocol, error).body {
                AdminResponseBody::Error { code, .. } => assert_eq!(code, expected),
                other => panic!("unexpected response body: {other:?}"),
            }
        }
    }

    #[test]
    fn malformed_payload_returns_an_unsupported_request_error() {
        let response = respond_to(&sample_status(), None, b"not-a-management-request");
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
