//! Local administration server.
//!
//! The server accepts local connections over the platform administration
//! endpoint and serves the versioned management protocol defined by
//! `nexcab_protocol::admin`. Requests that use an incompatible management
//! protocol major version, an unknown request type, or a malformed payload are
//! answered with an error response carrying the daemon protocol version; the
//! daemon keeps serving subsequent connections. The interface supports service
//! registration requests backed by the shared [`ServiceRegistry`] snapshot.

mod catalog;
pub mod stream;

use std::fmt;
use std::io::{Read, Write};
use std::net::SocketAddr;
use std::sync::Arc;

#[cfg(unix)]
use nexcab_platform::IpcStream;
use nexcab_platform::{AdminEndpoint, IpcError, IpcListener};
use nexcab_protocol::admin::{
    ADMIN_PROTOCOL_VERSION, AdminDecodeError, AdminEncodeError, AdminErrorCode, AdminRequestBody,
    AdminResponse, AdminResponseBody, DaemonStatus, MappingMode, MappingState, NodeAddressView,
    NotificationStatus, TcpMappingView, decode_request, encode_response,
};
use nexcab_protocol::frame::{FrameError, MAX_ADMIN_FRAME_BYTES, read_frame, write_frame};
use nexcab_protocol::message::EndpointType as WireEndpointType;

use crate::directory_sync::DirectorySyncCoordinator;
use crate::enrollment::reference::{AliasAction, NodeResolution, ReferenceError};
use crate::health::HealthCoordinator;
use crate::node::{NodeError, NodeManager};
use crate::services::view::{group_view, groups_views};
use crate::services::{CommitOutcome, NotificationOutcome, ServiceError, ServiceRegistry};
use crate::tcp::management::{TcpMappingCommandFailure, TcpMappingHandle};
use crate::tcp::mapping::{MappingCommandError, TcpMapping};

/// Fixed short ASCII message used when an error diagnostic would exceed the
/// bounded management frame. The error code and protocol version are always
/// preserved; the original message is dropped rather than truncated.
pub const OVERSIZED_ERROR_FALLBACK_MESSAGE: &str =
    "message omitted: exceeds management frame limit";

/// Fixed safe message for a management request without the explicit outer
/// envelope. The server writes `incompatible_version` in a new outer envelope
/// and closes that connection without any business dispatch.
pub const INCOMPATIBLE_ENVELOPE_MESSAGE: &str = "incompatible management protocol envelope";

/// Which response kind a test measurement override applies to.
///
/// Valid node address inputs cannot reach the 64 KiB boundary, so tests inject
/// an oversized measurement for these response kinds to verify pre-commit
/// rejection and read-only overflow handling without fabricating invalid user
/// input.
#[doc(hidden)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AdminMeasuredResponse {
    /// `node_address_list` response.
    NodeAddressList,
    /// `node_address_set` response.
    NodeAddressSet,
    /// `node_address_clear` response.
    NodeAddressClear,
}

/// Test-only measurement override for one management response kind.
#[doc(hidden)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AdminMeasurementOverride {
    /// Response kind whose measured byte length is replaced.
    pub response: AdminMeasuredResponse,
    /// Injected byte length used for the frame-limit decision.
    pub bytes: usize,
}

/// Fixed safe messages for the management protocol 1.0 TCP mapping paths.
///
/// Raw SQLite and internal diagnostics never reach the wire on these paths:
/// every error keeps its stable code and carries exactly one fixed message.
const TCP_MAPPING_REQUEST_INVALID: &str = "invalid tcp mapping request";
const TCP_MAPPING_NOT_FOUND: &str = "tcp mapping not found";
const TCP_MAPPING_NOT_TCP_PORT: &str = "target is not a remote tcp_port mapping";
const TCP_PORT_CONFLICT_MESSAGE: &str = "tcp port is already assigned to another mapping";
const TCP_PORT_UNAVAILABLE_MESSAGE: &str = "tcp port is unavailable";
const TCP_POOL_EXHAUSTED_MESSAGE: &str = "tcp port pool is exhausted";
const TCP_MAPPING_SERVICE_UNAVAILABLE: &str = "tcp mapping service is unavailable";
const TCP_MAPPING_LIST_TOO_LARGE: &str = "tcp mapping list response exceeds management frame limit";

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
    /// A non-error response exceeded the frame limit, which would violate the
    /// pre-commit response-size invariant. No response is truncated.
    ResponseTooLarge { length: usize },
}

impl fmt::Display for ServeError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Ipc(error) => write!(formatter, "admin server IPC error: {error}"),
            Self::Frame(error) => write!(formatter, "admin server framing error: {error}"),
            Self::Encode(error) => write!(formatter, "admin server encode error: {error}"),
            Self::ResponseTooLarge { length } => write!(
                formatter,
                "admin response payload requires {length} bytes, exceeding limit {MAX_ADMIN_FRAME_BYTES}"
            ),
        }
    }
}

impl std::error::Error for ServeError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Ipc(error) => Some(error),
            Self::Frame(error) => Some(error),
            Self::Encode(error) => Some(error),
            Self::ResponseTooLarge { .. } => None,
        }
    }
}

impl From<AdminEncodeError> for ServeError {
    fn from(error: AdminEncodeError) -> Self {
        Self::Encode(error)
    }
}

impl ServeError {
    /// Returns whether this error is the expected stop-requested cancellation
    /// of a cancelable server operation.
    pub fn is_shutdown_cancelled(&self) -> bool {
        match self {
            Self::Ipc(IpcError::Io(error)) => nexcab_platform::is_shutdown_cancelled(error),
            Self::Frame(FrameError::Io(error)) => nexcab_platform::is_shutdown_cancelled(error),
            _ => false,
        }
    }

    /// Returns whether this error is a fatal administration IPC wait, cancel,
    /// or completion failure that must be reported through the coordinator.
    pub fn is_fatal_ipc(&self) -> bool {
        match self {
            Self::Ipc(IpcError::Io(error)) => nexcab_platform::is_fatal_ipc(error),
            Self::Frame(FrameError::Io(error)) => nexcab_platform::is_fatal_ipc(error),
            _ => false,
        }
    }
}

/// Debug view of the attached mapping handle: [`TcpMappingHandle`] only
/// derives `Clone` (its channel sender has no `Debug` implementation), so the
/// server stores this wrapper to keep [`AdminServer`]'s `Debug` derivation.
struct DebugTcpMappingHandle(TcpMappingHandle);

impl fmt::Debug for DebugTcpMappingHandle {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("TcpMappingHandle")
            .finish_non_exhaustive()
    }
}

/// Local administration server bound to one endpoint.
#[derive(Debug)]
pub struct AdminServer {
    listener: IpcListener,
    status: DaemonStatus,
    services: Option<Arc<ServiceRegistry>>,
    nodes: Option<Arc<NodeManager>>,
    directory_sync: Option<Arc<DirectorySyncCoordinator>>,
    health: Option<Arc<HealthCoordinator>>,
    tcp_mappings: Option<DebugTcpMappingHandle>,
    measurement_override: Option<AdminMeasurementOverride>,
    gateway: Option<SocketAddr>,
}

impl AdminServer {
    /// Supplies the actual HTTP listener address after gateway startup.
    pub fn with_gateway(mut self, gateway: SocketAddr) -> Self {
        self.gateway = Some(gateway);
        self
    }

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
            nodes: None,
            directory_sync: None,
            health: None,
            tcp_mappings: None,
            measurement_override: None,
            gateway: None,
        })
    }

    /// Binds the local administration endpoint with the shared service
    /// registry used to serve service registration requests.
    pub fn bind_with_services(
        endpoint: &AdminEndpoint,
        status: DaemonStatus,
        services: Arc<ServiceRegistry>,
    ) -> Result<Self, IpcError> {
        Ok(Self {
            listener: IpcListener::bind(endpoint)?,
            status,
            services: Some(services),
            nodes: None,
            directory_sync: None,
            health: None,
            tcp_mappings: None,
            measurement_override: None,
            gateway: None,
        })
    }

    /// Attaches the node enrollment manager to this server.
    pub fn with_nodes(mut self, nodes: Arc<NodeManager>) -> Self {
        self.nodes = Some(nodes);
        self
    }

    /// Attaches the directory synchronisation coordinator to this server so
    /// service mutations republish the owner directory and unlink revokes the
    /// cached projection.
    pub fn with_directory_sync(mut self, directory_sync: Arc<DirectorySyncCoordinator>) -> Self {
        self.directory_sync = Some(directory_sync);
        self
    }

    /// Attaches the display-only health coordinator so unlink clears revoked
    /// outbound health views together with the cached directory projection.
    pub fn with_health(mut self, health: Arc<HealthCoordinator>) -> Self {
        self.health = Some(health);
        self
    }

    /// Attaches the bounded TCP mapping management handle so management
    /// protocol 1.0 mapping requests are served by the mapping worker.
    ///
    /// Without a handle, `tcp_mapping_list` answers an empty list and the
    /// show/set requests answer the fixed internal diagnostic; the handle
    /// type is crate-private, so this builder is crate-internal as well.
    pub(crate) fn with_tcp_mappings(mut self, tcp_mappings: TcpMappingHandle) -> Self {
        self.tcp_mappings = Some(DebugTcpMappingHandle(tcp_mappings));
        self
    }

    /// Replaces the measured length of one response kind for tests.
    #[doc(hidden)]
    pub fn with_measurement_override(mut self, measurement: AdminMeasurementOverride) -> Self {
        self.measurement_override = Some(measurement);
        self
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

    /// Waits for one local connection while polling `should_stop` on Windows.
    ///
    /// Returns `Ok(None)` when stop was observed before a connection was
    /// dispatched. Pending pipe operations are cancelled with `CancelIoEx`
    /// and completed before returning.
    #[cfg(windows)]
    pub fn accept_cancelable<F: Fn() -> bool>(
        &self,
        should_stop: F,
        poll_interval: std::time::Duration,
    ) -> Result<Option<nexcab_platform::CancelableServerStream<F>>, ServeError> {
        self.listener
            .accept_cancelable(should_stop, poll_interval)
            .map_err(ServeError::Ipc)
    }

    /// Windows cancelable accept with an optional test-build pending observer.
    #[cfg(windows)]
    pub fn accept_cancelable_observed<F: Fn() -> bool>(
        &self,
        should_stop: F,
        poll_interval: std::time::Duration,
        observer: Option<nexcab_platform::PendingObserver>,
    ) -> Result<Option<nexcab_platform::CancelableServerStream<F>>, ServeError> {
        self.listener
            .accept_cancelable_observed(should_stop, poll_interval, observer)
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
                    let (response, close) = respond_to_with_nodes(
                        &self.status,
                        self.services.as_deref(),
                        self.nodes.as_deref(),
                        self.directory_sync.as_deref(),
                        self.health.as_deref(),
                        self.tcp_mappings.as_ref().map(|wrapper| &wrapper.0),
                        self.measurement_override,
                        self.gateway,
                        &payload,
                    );
                    let encoded = encode_bounded_response(&response)?;
                    write_frame(stream, &encoded).map_err(ServeError::Frame)?;
                    answered += 1;
                    if close {
                        return Ok(answered);
                    }
                }
            }
        }
    }
}

/// Builds the response for one request payload without performing I/O.
#[cfg(test)]
fn respond_to(
    status: &DaemonStatus,
    services: Option<&ServiceRegistry>,
    payload: &[u8],
) -> AdminResponse {
    respond_to_with_nodes(
        status, services, None, None, None, None, None, None, payload,
    )
    .0
}

#[allow(clippy::too_many_arguments)]
fn respond_to_with_nodes(
    status: &DaemonStatus,
    services: Option<&ServiceRegistry>,
    nodes: Option<&NodeManager>,
    directory_sync: Option<&DirectorySyncCoordinator>,
    health: Option<&HealthCoordinator>,
    tcp_mappings: Option<&TcpMappingHandle>,
    measurement: Option<AdminMeasurementOverride>,
    gateway: Option<SocketAddr>,
    payload: &[u8],
) -> (AdminResponse, bool) {
    let server_version = ADMIN_PROTOCOL_VERSION;
    let request = match decode_request(payload) {
        Ok(request) => request,
        Err(AdminDecodeError::UnsupportedEnvelope) => {
            return (
                AdminResponse::error(
                    server_version,
                    AdminErrorCode::IncompatibleVersion,
                    INCOMPATIBLE_ENVELOPE_MESSAGE,
                ),
                true,
            );
        }
        Err(error) => {
            return (
                AdminResponse::error(
                    server_version,
                    AdminErrorCode::UnsupportedRequest,
                    format!("invalid management request: {error}"),
                ),
                false,
            );
        }
    };
    let client_version = request.protocol;
    if client_version.validate().is_err() || client_version.major != server_version.major {
        return (
            AdminResponse::error(
                server_version,
                AdminErrorCode::IncompatibleVersion,
                format!(
                    "incompatible management protocol version: daemon {server_version}, client {client_version}"
                ),
            ),
            false,
        );
    }
    let negotiated = match client_version.negotiate(server_version) {
        Ok(version) => version,
        Err(error) => {
            return (
                AdminResponse::error(
                    server_version,
                    AdminErrorCode::IncompatibleVersion,
                    format!("{error}"),
                ),
                false,
            );
        }
    };
    if negotiated.minor < request.body.minimum_minor() {
        return (
            AdminResponse::error(
                negotiated,
                AdminErrorCode::UnsupportedRequest,
                "request requires a newer management protocol",
            ),
            false,
        );
    }
    let response = dispatch_request(
        status,
        services,
        nodes,
        directory_sync,
        health,
        tcp_mappings,
        measurement,
        gateway,
        negotiated,
        request.body,
    );
    (response, false)
}

#[allow(clippy::too_many_arguments)]
fn dispatch_request(
    status: &DaemonStatus,
    services: Option<&ServiceRegistry>,
    nodes: Option<&NodeManager>,
    directory_sync: Option<&DirectorySyncCoordinator>,
    health: Option<&HealthCoordinator>,
    tcp_mappings: Option<&TcpMappingHandle>,
    measurement: Option<AdminMeasurementOverride>,
    gateway: Option<SocketAddr>,
    negotiated: nexcab_protocol::admin::AdminProtocolVersion,
    mut body: AdminRequestBody,
) -> AdminResponse {
    let lookup = |reference: &str, tcp: bool| match nodes {
        Some(nodes) => nodes.resolve_node_reference(reference),
        None if tcp => directory_sync
            .ok_or(ReferenceError::Unavailable)
            .and_then(|sync| {
                sync.resolve_node_reference(reference)
                    .map_err(|_| ReferenceError::Unavailable)
            }),
        None => Err(ReferenceError::Unavailable),
    };
    if let Err((code, message)) = resolve_target(&mut body, lookup) {
        return AdminResponse::error(negotiated, code, message);
    }
    match body {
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
            with_services(negotiated, services, directory_sync, |registry| {
                registry.add_group(&group_id, &toml)
            })
        }
        AdminRequestBody::ServiceUpdate { group_id, toml } => {
            with_services(negotiated, services, directory_sync, |registry| {
                registry.update_group(&group_id, &toml)
            })
        }
        AdminRequestBody::ServiceRemove { group_id } => {
            with_services(negotiated, services, directory_sync, |registry| {
                registry.remove_group(&group_id)
            })
        }
        AdminRequestBody::ServiceEnable { group_id } => {
            with_services(negotiated, services, directory_sync, |registry| {
                registry.set_enabled(&group_id, true)
            })
        }
        AdminRequestBody::ServiceDisable { group_id } => {
            with_services(negotiated, services, directory_sync, |registry| {
                registry.set_enabled(&group_id, false)
            })
        }
        AdminRequestBody::ServiceCatalog { query } => {
            let context = catalog::Context {
                nodes,
                directory_sync,
                health,
                tcp_mappings,
            };
            context.response(negotiated, services, gateway, query)
        }
        AdminRequestBody::ServiceList => match services {
            Some(registry) => {
                let snapshot = registry.current_snapshot();
                AdminResponse {
                    protocol: negotiated,
                    body: AdminResponseBody::ServiceList {
                        snapshot_version: snapshot.version(),
                        groups: groups_views(&snapshot),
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
            with_services(negotiated, services, directory_sync, |registry| {
                registry.reload()
            })
        }
        AdminRequestBody::Invite { mode, ttl_secs } => match nodes {
            Some(nodes) => match nodes.invite(&mode, ttl_secs) {
                Ok(invite) => AdminResponse {
                    protocol: negotiated,
                    body: AdminResponseBody::Invite { invite },
                },
                Err(error) => node_error_response(negotiated, error),
            },
            None => missing_nodes(negotiated),
        },
        AdminRequestBody::InviteRestricted {
            mode,
            ttl_secs,
            allowed_source_cidrs,
        } => match nodes {
            Some(nodes) => match nodes.invite_restricted(&mode, ttl_secs, &allowed_source_cidrs) {
                Ok((invite, allowed_source_cidrs)) => AdminResponse {
                    protocol: negotiated,
                    body: AdminResponseBody::InviteRestricted {
                        invite,
                        allowed_source_cidrs,
                    },
                },
                Err(error) => node_error_response(negotiated, error),
            },
            None => missing_nodes(negotiated),
        },
        AdminRequestBody::Link {
            address,
            token,
            pin,
        } => match nodes {
            Some(nodes) => match nodes.link(&address, &token, &pin) {
                Ok(operation) => AdminResponse {
                    protocol: negotiated,
                    body: AdminResponseBody::Linked { operation },
                },
                Err(error) => node_error_response(negotiated, error),
            },
            None => missing_nodes(negotiated),
        },
        AdminRequestBody::Unlink { peer, direction } => match nodes {
            Some(nodes) => match nodes.unlink(&peer, direction.as_deref()) {
                Ok(revoked) => {
                    for record in revoked
                        .iter()
                        .filter(|record| record.direction == "outbound")
                    {
                        // A replacement may already have synced while the IPC
                        // reply was queued. Clear only the retired grant.
                        if let Some(health) = health {
                            health.retire_grant(&record.peer, &record.grant_id);
                        }
                        if let Some(coordinator) = directory_sync {
                            coordinator.observe_outbound_revocation(&record.peer, &record.grant_id);
                        }
                    }
                    AdminResponse {
                        protocol: negotiated,
                        body: AdminResponseBody::Unlinked { revoked },
                    }
                }
                Err(error) => node_error_response(negotiated, error),
            },
            None => missing_nodes(negotiated),
        },
        AdminRequestBody::NodeList => match nodes {
            Some(nodes) => match nodes.node_list() {
                Ok(nodes) => node_list_response(negotiated, nodes),
                Err(error) => node_diagnostic_error_response(negotiated, error),
            },
            None => missing_nodes(negotiated),
        },
        AdminRequestBody::NodeShow { peer } => match nodes {
            Some(nodes) => match nodes.node_show(&peer) {
                Ok(node) => AdminResponse {
                    protocol: negotiated,
                    body: AdminResponseBody::NodeShow { node },
                },
                Err(error) => node_diagnostic_error_response(negotiated, error),
            },
            None => missing_nodes(negotiated),
        },
        AdminRequestBody::NodeAliasShow { peer } => {
            alias_response(negotiated, nodes, &peer, AliasAction::Show)
        }
        AdminRequestBody::NodeAliasSet { peer, alias } => {
            alias_response(negotiated, nodes, &peer, AliasAction::Set(&alias))
        }
        AdminRequestBody::NodeAliasClear { peer } => {
            alias_response(negotiated, nodes, &peer, AliasAction::Clear)
        }
        AdminRequestBody::NodeAddressList { peer } => match nodes {
            Some(nodes) => match nodes.node_address_list(&peer) {
                Ok(node) => node_address_response(
                    negotiated,
                    |node| AdminResponseBody::NodeAddressList { node },
                    node,
                    measurement,
                    AdminMeasuredResponse::NodeAddressList,
                ),
                Err(error) => node_address_error_response(negotiated, error),
            },
            None => missing_nodes(negotiated),
        },
        AdminRequestBody::NodeAddressSet { peer, addresses } => match nodes {
            Some(nodes) => {
                let result = nodes.node_address_set_checked(&peer, &addresses, |node| {
                    let response = AdminResponse {
                        protocol: negotiated,
                        body: AdminResponseBody::NodeAddressSet { node: node.clone() },
                    };
                    check_measured(
                        &response,
                        measurement,
                        AdminMeasuredResponse::NodeAddressSet,
                    )
                });
                match result {
                    Ok(node) => AdminResponse {
                        protocol: negotiated,
                        body: AdminResponseBody::NodeAddressSet { node },
                    },
                    Err(error) => node_address_error_response(negotiated, error),
                }
            }
            None => missing_nodes(negotiated),
        },
        AdminRequestBody::NodeAddressClear { peer } => match nodes {
            Some(nodes) => {
                let result = nodes.node_address_clear_checked(&peer, |node| {
                    let response = AdminResponse {
                        protocol: negotiated,
                        body: AdminResponseBody::NodeAddressClear { node: node.clone() },
                    };
                    check_measured(
                        &response,
                        measurement,
                        AdminMeasuredResponse::NodeAddressClear,
                    )
                });
                match result {
                    Ok(node) => AdminResponse {
                        protocol: negotiated,
                        body: AdminResponseBody::NodeAddressClear { node },
                    },
                    Err(error) => node_address_error_response(negotiated, error),
                }
            }
            None => missing_nodes(negotiated),
        },
        AdminRequestBody::TcpMappingList => tcp_mapping_list_response(negotiated, tcp_mappings),
        AdminRequestBody::TcpMappingShow {
            source_node_ref: source_node_id,
            entry_id,
        } => tcp_mapping_show_response(
            negotiated,
            tcp_mappings,
            services,
            directory_sync,
            &status.node_id,
            source_node_id,
            entry_id,
        ),
        AdminRequestBody::TcpMappingSetPort {
            source_node_ref: source_node_id,
            entry_id,
            port,
        } => tcp_mapping_set_port_response(
            negotiated,
            tcp_mappings,
            services,
            directory_sync,
            &status.node_id,
            source_node_id,
            entry_id,
            port,
        ),
        AdminRequestBody::TcpMappingSetAuto {
            source_node_ref: source_node_id,
            entry_id,
        } => tcp_mapping_set_auto_response(
            negotiated,
            tcp_mappings,
            services,
            directory_sync,
            &status.node_id,
            source_node_id,
            entry_id,
        ),
    }
}

fn reference_error(error: ReferenceError) -> (AdminErrorCode, &'static str) {
    match error {
        ReferenceError::Invalid => (AdminErrorCode::InvalidNodeRequest, "invalid node request"),
        ReferenceError::NotFound => (AdminErrorCode::NodeNotFound, "peer not found"),
        ReferenceError::Ambiguous => (
            AdminErrorCode::AmbiguousNodeReference,
            "ambiguous peer reference",
        ),
        ReferenceError::AliasConflict => (
            AdminErrorCode::AliasConflict,
            "alias already assigned to another node",
        ),
        ReferenceError::AliasNotFound => (AdminErrorCode::AliasNotFound, "alias not found"),
        ReferenceError::Unavailable => {
            (AdminErrorCode::Internal, "node references are unavailable")
        }
    }
}

fn alias_response(
    protocol: nexcab_protocol::admin::AdminProtocolVersion,
    nodes: Option<&NodeManager>,
    peer: &str,
    action: AliasAction<'_>,
) -> AdminResponse {
    let Some(nodes) = nodes else {
        return missing_nodes(protocol);
    };
    match nodes.node_alias(peer, action) {
        Ok((node_id, alias)) => AdminResponse {
            protocol,
            body: AdminResponseBody::NodeAlias { node_id, alias },
        },
        Err(error) => {
            let (code, message) = reference_error(error);
            AdminResponse::error(protocol, code, message)
        }
    }
}

// Pin the selected identity once for the whole request, including post-commit
// notifications. Alias operations resolve inside their own transaction.
fn resolve_target(
    body: &mut AdminRequestBody,
    lookup: impl FnOnce(&str, bool) -> Result<NodeResolution, ReferenceError>,
) -> Result<(), (AdminErrorCode, &'static str)> {
    let invalid_tcp = (
        AdminErrorCode::InvalidTcpRequest,
        TCP_MAPPING_REQUEST_INVALID,
    );
    let (reference, tcp) = match body {
        AdminRequestBody::ServiceCatalog {
            query:
                nexcab_protocol::admin::CatalogQuery::Node { peer }
                | nexcab_protocol::admin::CatalogQuery::Target { peer, .. }
                | nexcab_protocol::admin::CatalogQuery::Entry { peer, .. },
        }
        | AdminRequestBody::Unlink { peer, .. }
        | AdminRequestBody::NodeShow { peer }
        | AdminRequestBody::NodeAddressList { peer }
        | AdminRequestBody::NodeAddressSet { peer, .. }
        | AdminRequestBody::NodeAddressClear { peer } => (peer, false),
        AdminRequestBody::TcpMappingSetPort { port, .. } if !(1..=65_535).contains(port) => {
            return Err(invalid_tcp);
        }
        AdminRequestBody::TcpMappingShow {
            source_node_ref,
            entry_id,
        }
        | AdminRequestBody::TcpMappingSetPort {
            source_node_ref,
            entry_id,
            ..
        }
        | AdminRequestBody::TcpMappingSetAuto {
            source_node_ref,
            entry_id,
        } => {
            if !valid_service_target(entry_id) {
                return Err(invalid_tcp);
            }
            (source_node_ref, true)
        }
        _ => return Ok(()),
    };
    if nexcab_core::is_node_id(reference) {
        return Ok(());
    }
    if nexcab_core::validate_node_reference(reference).is_err() {
        return Err(if tcp {
            invalid_tcp
        } else {
            reference_error(ReferenceError::Invalid)
        });
    }
    let id = lookup(reference, tcp)
        .and_then(NodeResolution::unique)
        .map_err(reference_error)?;
    if !nexcab_core::is_node_id(&id) {
        return Err(reference_error(ReferenceError::Unavailable));
    }
    *reference = id;
    Ok(())
}

/// Returns whether `value` is a valid remote service identifier:
/// non-empty, at most 256 bytes and free of control characters.
fn valid_service_target(value: &str) -> bool {
    !value.is_empty() && value.len() <= 256 && !value.chars().any(char::is_control)
}

/// Why a mapping target without a committed mapping row is rejected.
enum AbsentTcpTarget {
    /// The local node holds an entry with this id (any endpoint type).
    LocalEntry,
    /// The synchronized owner projection holds the entry as a non-`tcp_port`
    /// entry.
    ProjectionNonTcpPort,
    /// No local entry and no matching projection entry.
    NotFound,
}

/// Classifies a target whose mapping row is absent (or that points at the
/// local node). Storage read failures report `Err(())` so the caller answers
/// the fixed internal diagnostic instead of guessing a classification.
fn classify_absent_tcp_target(
    local_target: bool,
    services: Option<&ServiceRegistry>,
    directory_sync: Option<&DirectorySyncCoordinator>,
    source_node_id: &str,
    entry_id: &str,
) -> Result<AbsentTcpTarget, ()> {
    if local_target {
        let Some(registry) = services else {
            return Err(());
        };
        let snapshot = registry.current_snapshot();
        let found = snapshot
            .groups()
            .iter()
            .any(|group| group.entries.iter().any(|entry| entry.entry_id == entry_id));
        return Ok(if found {
            AbsentTcpTarget::LocalEntry
        } else {
            AbsentTcpTarget::NotFound
        });
    }
    let Some(coordinator) = directory_sync else {
        return Err(());
    };
    let projection = coordinator.projection(source_node_id).map_err(|_| ())?;
    let Some(update) = projection else {
        return Ok(AbsentTcpTarget::NotFound);
    };
    match update
        .entries
        .iter()
        .find(|entry| entry.service.entry_id == entry_id)
    {
        // A `tcp_port` entry without a mapping row (for example a released
        // mapping) is still a remote target shape, but the mapping itself is
        // unknown here.
        None => Ok(AbsentTcpTarget::NotFound),
        Some(entry) if entry.service.endpoint_type == WireEndpointType::TcpPort => {
            Ok(AbsentTcpTarget::NotFound)
        }
        Some(_) => Ok(AbsentTcpTarget::ProjectionNonTcpPort),
    }
}

/// Builds the fixed error response for an absent target classification.
fn absent_tcp_target_response(
    protocol: nexcab_protocol::admin::AdminProtocolVersion,
    target: AbsentTcpTarget,
) -> AdminResponse {
    match target {
        AbsentTcpTarget::LocalEntry | AbsentTcpTarget::ProjectionNonTcpPort => {
            AdminResponse::error(
                protocol,
                AdminErrorCode::TcpTargetNotTcpPort,
                TCP_MAPPING_NOT_TCP_PORT,
            )
        }
        AbsentTcpTarget::NotFound => AdminResponse::error(
            protocol,
            AdminErrorCode::TcpTargetNotFound,
            TCP_MAPPING_NOT_FOUND,
        ),
    }
}

/// Converts one worker mapping row into the read-only protocol view.
fn tcp_mapping_view(mapping: TcpMapping) -> TcpMappingView {
    TcpMappingView {
        source_node_id: mapping.source_node_id,
        entry_id: mapping.entry_id,
        assigned_port: mapping.assigned_port,
        mode: match mapping.mode {
            crate::tcp::mapping::MappingMode::Auto => MappingMode::Auto,
            crate::tcp::mapping::MappingMode::Manual => MappingMode::Manual,
        },
        state: match mapping.state {
            crate::tcp::mapping::MappingState::Active => MappingState::Active,
            crate::tcp::mapping::MappingState::Unallocated => MappingState::Unallocated,
            crate::tcp::mapping::MappingState::Conflict => MappingState::Conflict,
        },
        last_error: mapping.last_error,
    }
}

/// Maps one management command failure onto the frozen 1.0 error codes.
///
/// `Missing` and storage failures keep the fixed internal diagnostic; raw
/// SQLite text never reaches the wire.
fn tcp_mapping_command_failure_response(
    protocol: nexcab_protocol::admin::AdminProtocolVersion,
    failure: TcpMappingCommandFailure,
) -> AdminResponse {
    match failure {
        TcpMappingCommandFailure::Unavailable => AdminResponse::error(
            protocol,
            AdminErrorCode::Internal,
            TCP_MAPPING_SERVICE_UNAVAILABLE,
        ),
        TcpMappingCommandFailure::Operation(error) => match error {
            MappingCommandError::PortConflict => AdminResponse::error(
                protocol,
                AdminErrorCode::TcpPortConflict,
                TCP_PORT_CONFLICT_MESSAGE,
            ),
            MappingCommandError::PortUnavailable => AdminResponse::error(
                protocol,
                AdminErrorCode::TcpPortUnavailable,
                TCP_PORT_UNAVAILABLE_MESSAGE,
            ),
            MappingCommandError::PoolExhausted => AdminResponse::error(
                protocol,
                AdminErrorCode::TcpPoolExhausted,
                TCP_POOL_EXHAUSTED_MESSAGE,
            ),
            MappingCommandError::Missing | MappingCommandError::Storage(_) => AdminResponse::error(
                protocol,
                AdminErrorCode::Internal,
                TCP_MAPPING_SERVICE_UNAVAILABLE,
            ),
        },
    }
}

/// Builds the bounded `tcp_mapping_list` response from the mapping worker.
///
/// Without a handle the list stays empty (test server behaviour); worker
/// failures answer the fixed internal diagnostic. The complete envelope is
/// encoded and measured before it is returned; an oversized list is rejected
/// with `response_too_large` instead of being truncated, and the connection
/// stays usable.
fn tcp_mapping_list_response(
    protocol: nexcab_protocol::admin::AdminProtocolVersion,
    tcp_mappings: Option<&TcpMappingHandle>,
) -> AdminResponse {
    let Some(handle) = tcp_mappings else {
        return AdminResponse {
            protocol,
            body: AdminResponseBody::TcpMappingList {
                mappings: Vec::new(),
            },
        };
    };
    let rows = match handle.list_blocking() {
        Ok(rows) => rows,
        Err(_) => {
            return AdminResponse::error(
                protocol,
                AdminErrorCode::Internal,
                TCP_MAPPING_SERVICE_UNAVAILABLE,
            );
        }
    };
    tcp_mapping_list_response_from_rows(protocol, rows)
}

/// Builds the list response from worker rows: sorted views within the
/// management frame limit (testable core of `tcp_mapping_list_response`).
fn tcp_mapping_list_response_from_rows(
    protocol: nexcab_protocol::admin::AdminProtocolVersion,
    rows: Vec<TcpMapping>,
) -> AdminResponse {
    let mut mappings: Vec<TcpMappingView> = rows.into_iter().map(tcp_mapping_view).collect();
    mappings.sort_by(|left, right| {
        (&left.source_node_id, &left.entry_id).cmp(&(&right.source_node_id, &right.entry_id))
    });
    let response = AdminResponse {
        protocol,
        body: AdminResponseBody::TcpMappingList { mappings },
    };
    match encode_response(&response) {
        Ok(encoded) if encoded.len() <= MAX_ADMIN_FRAME_BYTES => response,
        Ok(_) => AdminResponse::error(
            protocol,
            AdminErrorCode::ResponseTooLarge,
            TCP_MAPPING_LIST_TOO_LARGE,
        ),
        Err(_) => AdminResponse::error(
            protocol,
            AdminErrorCode::Internal,
            TCP_MAPPING_SERVICE_UNAVAILABLE,
        ),
    }
}

/// Looks up a validated `tcp_mapping_show` target.
#[allow(clippy::too_many_arguments)]
fn tcp_mapping_show_response(
    protocol: nexcab_protocol::admin::AdminProtocolVersion,
    tcp_mappings: Option<&TcpMappingHandle>,
    services: Option<&ServiceRegistry>,
    directory_sync: Option<&DirectorySyncCoordinator>,
    local_node_id: &str,
    source_node_id: String,
    entry_id: String,
) -> AdminResponse {
    if source_node_id == local_node_id {
        return match classify_absent_tcp_target(
            true,
            services,
            directory_sync,
            &source_node_id,
            &entry_id,
        ) {
            Ok(target) => absent_tcp_target_response(protocol, target),
            Err(()) => AdminResponse::error(
                protocol,
                AdminErrorCode::Internal,
                TCP_MAPPING_SERVICE_UNAVAILABLE,
            ),
        };
    }
    let Some(handle) = tcp_mappings else {
        return AdminResponse::error(
            protocol,
            AdminErrorCode::Internal,
            TCP_MAPPING_SERVICE_UNAVAILABLE,
        );
    };
    match handle.lookup_blocking(&source_node_id, &entry_id) {
        Ok(Some(mapping)) => AdminResponse {
            protocol,
            body: AdminResponseBody::TcpMappingShow {
                mapping: tcp_mapping_view(mapping),
            },
        },
        Ok(None) => match classify_absent_tcp_target(
            false,
            services,
            directory_sync,
            &source_node_id,
            &entry_id,
        ) {
            Ok(target) => absent_tcp_target_response(protocol, target),
            Err(()) => AdminResponse::error(
                protocol,
                AdminErrorCode::Internal,
                TCP_MAPPING_SERVICE_UNAVAILABLE,
            ),
        },
        Err(failure) => tcp_mapping_command_failure_response(protocol, failure),
    }
}

/// Classifies the validated target before the bounded port mutation.
#[allow(clippy::too_many_arguments)]
fn tcp_mapping_set_port_response(
    protocol: nexcab_protocol::admin::AdminProtocolVersion,
    tcp_mappings: Option<&TcpMappingHandle>,
    services: Option<&ServiceRegistry>,
    directory_sync: Option<&DirectorySyncCoordinator>,
    local_node_id: &str,
    source_node_id: String,
    entry_id: String,
    port: u32,
) -> AdminResponse {
    if source_node_id == local_node_id {
        return match classify_absent_tcp_target(
            true,
            services,
            directory_sync,
            &source_node_id,
            &entry_id,
        ) {
            Ok(target) => absent_tcp_target_response(protocol, target),
            Err(()) => AdminResponse::error(
                protocol,
                AdminErrorCode::Internal,
                TCP_MAPPING_SERVICE_UNAVAILABLE,
            ),
        };
    }
    let Some(handle) = tcp_mappings else {
        return AdminResponse::error(
            protocol,
            AdminErrorCode::Internal,
            TCP_MAPPING_SERVICE_UNAVAILABLE,
        );
    };
    // Frozen classification order: the remote mapping row must exist before
    // the mutation runs; an absent row classifies against the local snapshot
    // and the synchronized owner projection.
    match handle.lookup_blocking(&source_node_id, &entry_id) {
        Err(failure) => tcp_mapping_command_failure_response(protocol, failure),
        Ok(None) => match classify_absent_tcp_target(
            false,
            services,
            directory_sync,
            &source_node_id,
            &entry_id,
        ) {
            Ok(target) => absent_tcp_target_response(protocol, target),
            Err(()) => AdminResponse::error(
                protocol,
                AdminErrorCode::Internal,
                TCP_MAPPING_SERVICE_UNAVAILABLE,
            ),
        },
        Ok(Some(_)) => match handle.set_port_blocking(&source_node_id, &entry_id, port as u16) {
            Ok(mapping) => AdminResponse {
                protocol,
                body: AdminResponseBody::TcpMappingSetPort {
                    mapping: tcp_mapping_view(mapping),
                },
            },
            Err(failure) => tcp_mapping_command_failure_response(protocol, failure),
        },
    }
}

/// Classifies the validated target before restoring automatic allocation.
#[allow(clippy::too_many_arguments)]
fn tcp_mapping_set_auto_response(
    protocol: nexcab_protocol::admin::AdminProtocolVersion,
    tcp_mappings: Option<&TcpMappingHandle>,
    services: Option<&ServiceRegistry>,
    directory_sync: Option<&DirectorySyncCoordinator>,
    local_node_id: &str,
    source_node_id: String,
    entry_id: String,
) -> AdminResponse {
    if source_node_id == local_node_id {
        return match classify_absent_tcp_target(
            true,
            services,
            directory_sync,
            &source_node_id,
            &entry_id,
        ) {
            Ok(target) => absent_tcp_target_response(protocol, target),
            Err(()) => AdminResponse::error(
                protocol,
                AdminErrorCode::Internal,
                TCP_MAPPING_SERVICE_UNAVAILABLE,
            ),
        };
    }
    let Some(handle) = tcp_mappings else {
        return AdminResponse::error(
            protocol,
            AdminErrorCode::Internal,
            TCP_MAPPING_SERVICE_UNAVAILABLE,
        );
    };
    match handle.lookup_blocking(&source_node_id, &entry_id) {
        Err(failure) => tcp_mapping_command_failure_response(protocol, failure),
        Ok(None) => match classify_absent_tcp_target(
            false,
            services,
            directory_sync,
            &source_node_id,
            &entry_id,
        ) {
            Ok(target) => absent_tcp_target_response(protocol, target),
            Err(()) => AdminResponse::error(
                protocol,
                AdminErrorCode::Internal,
                TCP_MAPPING_SERVICE_UNAVAILABLE,
            ),
        },
        Ok(Some(_)) => match handle.set_auto_blocking(&source_node_id, &entry_id) {
            Ok(mapping) => AdminResponse {
                protocol,
                body: AdminResponseBody::TcpMappingSetAuto {
                    mapping: tcp_mapping_view(mapping),
                },
            },
            Err(failure) => tcp_mapping_command_failure_response(protocol, failure),
        },
    }
}

/// Builds a node list response within the management frame limit.
///
/// The complete response is encoded and measured before it is returned. A
/// list that would exceed the bounded management frame is rejected with
/// `response_too_large` instead of being truncated or written oversized.
fn node_list_response(
    protocol: nexcab_protocol::admin::AdminProtocolVersion,
    nodes: Vec<nexcab_protocol::admin::NodeSummaryView>,
) -> AdminResponse {
    let response = AdminResponse {
        protocol,
        body: AdminResponseBody::NodeList { nodes },
    };
    match encode_response(&response) {
        Ok(encoded) if encoded.len() <= MAX_ADMIN_FRAME_BYTES => response,
        Ok(_) => AdminResponse::error(
            protocol,
            AdminErrorCode::ResponseTooLarge,
            "node list response exceeds management frame limit",
        ),
        Err(_) => AdminResponse::error(
            protocol,
            AdminErrorCode::Internal,
            "node list response could not be encoded",
        ),
    }
}

/// Builds a bounded node address response within the management frame limit.
///
/// Address lists are capped by the daemon store, but the complete envelope is
/// still encoded and measured before it is returned; an oversized response is
/// rejected with `response_too_large` instead of being truncated or written.
fn node_address_response(
    protocol: nexcab_protocol::admin::AdminProtocolVersion,
    body: fn(NodeAddressView) -> AdminResponseBody,
    node: NodeAddressView,
    measurement: Option<AdminMeasurementOverride>,
    kind: AdminMeasuredResponse,
) -> AdminResponse {
    let response = AdminResponse {
        protocol,
        body: body(node),
    };
    match measured_len(&response, measurement, kind) {
        Ok(length) if length <= MAX_ADMIN_FRAME_BYTES => response,
        Ok(_) => AdminResponse::error(
            protocol,
            AdminErrorCode::ResponseTooLarge,
            "node address response exceeds management frame limit",
        ),
        Err(_) => AdminResponse::error(
            protocol,
            AdminErrorCode::Internal,
            "node address response could not be encoded",
        ),
    }
}

/// Measures one response, applying any test measurement override for `kind`.
fn measured_len(
    response: &AdminResponse,
    measurement: Option<AdminMeasurementOverride>,
    kind: AdminMeasuredResponse,
) -> Result<usize, AdminEncodeError> {
    let encoded = encode_response(response)?;
    if let Some(override_) = measurement
        && override_.response == kind
    {
        return Ok(override_.bytes);
    }
    Ok(encoded.len())
}

/// Rejects a candidate response whose measured length exceeds the frame limit.
fn check_measured(
    response: &AdminResponse,
    measurement: Option<AdminMeasurementOverride>,
    kind: AdminMeasuredResponse,
) -> Result<(), NodeError> {
    match measured_len(response, measurement, kind) {
        Ok(length) if length <= MAX_ADMIN_FRAME_BYTES => Ok(()),
        Ok(_) => Err(NodeError::ResponseTooLarge),
        Err(_) => Err(NodeError::Internal(
            "node address response could not be encoded".to_owned(),
        )),
    }
}

/// Builds a node address maintenance error response with a fixed safe message.
///
/// Address operations read and write enrollment storage, so internal errors can
/// carry raw SQLite diagnostics. This mapping is limited to the address
/// requests and always substitutes a fixed message per error class; the stable
/// error code is preserved and no raw error text reaches the client or wire.
fn node_address_error_response(
    protocol: nexcab_protocol::admin::AdminProtocolVersion,
    error: NodeError,
) -> AdminResponse {
    let (code, message) = match error {
        NodeError::InvalidRequest(_) => {
            (AdminErrorCode::InvalidNodeRequest, "invalid node request")
        }
        NodeError::NotFound(_) => (AdminErrorCode::NodeNotFound, "no active relation for peer"),
        NodeError::ResponseTooLarge => (
            AdminErrorCode::ResponseTooLarge,
            "node address response exceeds management frame limit",
        ),
        _ => (
            AdminErrorCode::Internal,
            "node address maintenance is unavailable",
        ),
    };
    AdminResponse::error(protocol, code, message)
}

/// Builds a node diagnostics error response with a fixed safe message.
///
/// Diagnostics read enrollment storage and in-memory peer state, so their
/// errors can carry raw SQLite or internal diagnostics. This mapping is
/// limited to `node_list`/`node_show` and always substitutes a fixed message
/// per error class; the stable error code is preserved and no raw error text
/// reaches the client or the wire.
fn node_diagnostic_error_response(
    protocol: nexcab_protocol::admin::AdminProtocolVersion,
    error: NodeError,
) -> AdminResponse {
    let (code, message) = match error {
        NodeError::InvalidRequest(_) => (
            AdminErrorCode::InvalidNodeRequest,
            "peer must be 64 lowercase hex characters",
        ),
        NodeError::NotFound(_) => (AdminErrorCode::NodeNotFound, "no active relation for peer"),
        NodeError::ResponseTooLarge => (
            AdminErrorCode::ResponseTooLarge,
            "node list response exceeds management frame limit",
        ),
        _ => (AdminErrorCode::Internal, "node diagnostics are unavailable"),
    };
    AdminResponse::error(protocol, code, message)
}

fn missing_nodes(protocol: nexcab_protocol::admin::AdminProtocolVersion) -> AdminResponse {
    AdminResponse::error(
        protocol,
        AdminErrorCode::Internal,
        "node enrollment manager is unavailable",
    )
}

fn node_error_response(
    protocol: nexcab_protocol::admin::AdminProtocolVersion,
    error: NodeError,
) -> AdminResponse {
    let code = match &error {
        NodeError::InvalidRequest(_) => AdminErrorCode::InvalidNodeRequest,
        NodeError::Conflict(_) => AdminErrorCode::NodeConflict,
        NodeError::Expired => AdminErrorCode::NodeExpired,
        NodeError::TokenInvalid(_) => AdminErrorCode::NodeTokenInvalid,
        NodeError::IdentityMismatch(_) => AdminErrorCode::NodeIdentityMismatch,
        NodeError::NotFound(_) => AdminErrorCode::NodeNotFound,
        NodeError::Network(_) => AdminErrorCode::NodeNetwork,
        NodeError::ResponseTooLarge => AdminErrorCode::ResponseTooLarge,
        NodeError::Internal(_) => AdminErrorCode::Internal,
    };
    AdminResponse::error(protocol, code, error.to_string())
}

/// Encodes one management response for the bounded administration frame.
///
/// Every response, success or error, passes through this single outlet. The
/// complete MessagePack envelope is encoded and measured first. If an error
/// response exceeds 64 KiB (for example a large TOML parse diagnostic or an
/// escaped group id), the message is replaced by the fixed ASCII fallback while
/// preserving the protocol version and error code, and the full envelope is
/// re-encoded and verified. No character-count truncation or UTF-8 slicing is
/// performed.
///
/// Non-error responses must already have passed pre-commit candidate
/// validation; an oversized non-error response is an invariant violation and
/// is never truncated.
fn encode_bounded_response(response: &AdminResponse) -> Result<Vec<u8>, ServeError> {
    let encoded = encode_response(response)?;
    if encoded.len() <= MAX_ADMIN_FRAME_BYTES {
        return Ok(encoded);
    }
    if matches!(response.body, AdminResponseBody::ServiceCatalog { .. }) {
        return encode_bounded_response(&AdminResponse::error(
            response.protocol,
            AdminErrorCode::ResponseTooLarge,
            catalog::TOO_LARGE,
        ));
    }
    if let AdminResponseBody::Error { code, .. } = &response.body {
        let fallback =
            AdminResponse::error(response.protocol, *code, OVERSIZED_ERROR_FALLBACK_MESSAGE);
        let fallback_encoded = encode_response(&fallback)?;
        if fallback_encoded.len() <= MAX_ADMIN_FRAME_BYTES {
            return Ok(fallback_encoded);
        }
        return Err(ServeError::ResponseTooLarge {
            length: fallback_encoded.len(),
        });
    }
    Err(ServeError::ResponseTooLarge {
        length: encoded.len(),
    })
}

fn with_services(
    protocol: nexcab_protocol::admin::AdminProtocolVersion,
    services: Option<&ServiceRegistry>,
    directory_sync: Option<&DirectorySyncCoordinator>,
    operation: impl FnOnce(&ServiceRegistry) -> Result<CommitOutcome, ServiceError>,
) -> AdminResponse {
    let Some(registry) = services else {
        return missing_registry(protocol);
    };
    match operation(registry) {
        Ok(outcome) => {
            if let Some(coordinator) = directory_sync {
                // Every committed service change (or reload) rebuilds the
                // owner publication; unchanged content keeps its version in the
                // running node. A publication failure is reported explicitly:
                // the local service change is committed, but remote directory
                // service stays unavailable until a later publish succeeds.
                let snapshot = registry.current_snapshot();
                if let Err(error) = coordinator.republish(&snapshot) {
                    let reason = coordinator
                        .publication_failure()
                        .unwrap_or_else(|| error.to_string());
                    return AdminResponse::error(
                        protocol,
                        AdminErrorCode::PublicationFailed,
                        format!(
                            "service change committed (snapshot_version={}) but remote directory publication failed: {reason}; remote directory service is unavailable until a later successful publish",
                            outcome.snapshot_version
                        ),
                    );
                }
            }
            AdminResponse {
                protocol,
                body: AdminResponseBody::ServiceChanged {
                    snapshot_version: outcome.snapshot_version,
                    notification: notification_status(outcome.notification),
                },
            }
        }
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
        ServiceError::ReloadRequired { .. } => AdminErrorCode::ReloadRequired,
        ServiceError::ResponseTooLarge { .. } => AdminErrorCode::ResponseTooLarge,
        ServiceError::EncodeFailed { .. } => AdminErrorCode::Internal,
    };
    AdminResponse::error(protocol, code, error.to_string())
}

fn notification_status(outcome: NotificationOutcome) -> NotificationStatus {
    match outcome {
        NotificationOutcome::Enqueued => NotificationStatus::Enqueued,
        NotificationOutcome::QueueFull => NotificationStatus::QueueFull,
        NotificationOutcome::ReceiverClosed => NotificationStatus::ReceiverClosed,
    }
}

#[cfg(test)]
mod tests {
    use nexcab_protocol::admin::{
        ADMIN_PROTOCOL_VERSION, AdminErrorCode, AdminProtocolVersion, AdminRequest,
        AdminRequestBody, AdminResponse, AdminResponseBody, DaemonStatus, decode_response,
        encode_request, encode_response,
    };
    use nexcab_protocol::frame::MAX_ADMIN_FRAME_BYTES;

    use super::{
        OVERSIZED_ERROR_FALLBACK_MESSAGE, ServeError, encode_bounded_response, respond_to,
    };

    fn sample_status() -> DaemonStatus {
        DaemonStatus {
            software_version: "0.1.0".to_owned(),
            node_id: "a".repeat(64),
            schema_version: 2,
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
    fn future_minor_known_request_clamps_to_baseline_response() {
        let payload = encode_request(&AdminRequest {
            protocol: AdminProtocolVersion::new(1, 2),
            body: AdminRequestBody::Status,
        })
        .expect("encode status");
        let response = respond_to(&sample_status(), None, &payload);
        assert_eq!(response.protocol, ADMIN_PROTOCOL_VERSION);
        assert!(matches!(response.body, AdminResponseBody::Status { .. }));
    }

    #[test]
    fn protocol_1_0_keeps_old_requests_and_rejects_catalog_before_dispatch() {
        let protocol = AdminProtocolVersion::new(1, 0);
        let send = |body| {
            let payload = encode_request(&AdminRequest { protocol, body }).unwrap();
            let response = respond_to(&sample_status(), None, &payload);
            assert_eq!(response.protocol, protocol);
            response.body
        };
        assert_eq!(send(AdminRequestBody::Ping), AdminResponseBody::Pong);
        assert!(matches!(
            send(AdminRequestBody::ServiceList),
            AdminResponseBody::Error {
                code: AdminErrorCode::Internal,
                ..
            }
        ));
        assert!(matches!(
            send(AdminRequestBody::ServiceCatalog {
                query: nexcab_protocol::admin::CatalogQuery::All,
            }),
            AdminResponseBody::Error {
                code: AdminErrorCode::UnsupportedRequest,
                ..
            }
        ));
    }

    #[test]
    fn restricted_invite_is_rejected_at_management_1_0() {
        let baseline = AdminProtocolVersion::new(1, 0);
        let payload = encode_request(&AdminRequest {
            protocol: baseline,
            body: AdminRequestBody::InviteRestricted {
                mode: "outbound".to_owned(),
                ttl_secs: 600,
                allowed_source_cidrs: vec!["127.0.0.1/32".to_owned()],
            },
        })
        .expect("encode restricted invite");
        let response = respond_to(&sample_status(), None, &payload);
        assert_eq!(response.protocol, baseline);
        assert!(matches!(
            response.body,
            AdminResponseBody::Error {
                code: AdminErrorCode::UnsupportedRequest,
                ..
            }
        ));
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
                assert!(message.contains(&format!("daemon {ADMIN_PROTOCOL_VERSION}")));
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

        let protocol = AdminProtocolVersion::new(1, 0);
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
            (
                ServiceError::ReloadRequired {
                    group_id: "web".to_owned(),
                },
                AdminErrorCode::ReloadRequired,
            ),
            (
                ServiceError::ResponseTooLarge {
                    response: "service_list",
                    group_id: None,
                    bytes: 70_000,
                    limit: 65_536,
                },
                AdminErrorCode::ResponseTooLarge,
            ),
            (
                ServiceError::EncodeFailed {
                    message: "encode".to_owned(),
                },
                AdminErrorCode::Internal,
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

    fn encoded_len(response: &AdminResponse) -> usize {
        encode_response(response).expect("encode response").len()
    }

    fn message_for_encoded_target(code: AdminErrorCode, target: usize) -> String {
        let mut length = target;
        loop {
            let message = "a".repeat(length);
            let size = encoded_len(&AdminResponse::error(
                ADMIN_PROTOCOL_VERSION,
                code,
                message.clone(),
            ));
            if size == target {
                return message;
            }
            assert!(length > 0, "target below envelope overhead");
            if size > target {
                length -= size - target;
            } else {
                length += target - size;
            }
        }
    }

    #[test]
    fn short_error_messages_preserve_control_and_multibyte_diagnostics() {
        let message = "bad \"测试\"\n\t\u{1}\u{1f600} tail";
        let response = AdminResponse::error(
            ADMIN_PROTOCOL_VERSION,
            AdminErrorCode::InvalidService,
            message,
        );
        let encoded = encode_bounded_response(&response).expect("bounded encode");
        assert!(encoded.len() <= MAX_ADMIN_FRAME_BYTES);
        let decoded = decode_response(&encoded).expect("decode response");
        assert_eq!(decoded.protocol, ADMIN_PROTOCOL_VERSION);
        match decoded.body {
            AdminResponseBody::Error {
                code,
                message: decoded_message,
            } => {
                assert_eq!(code, AdminErrorCode::InvalidService);
                assert_eq!(decoded_message, message);
            }
            other => panic!("unexpected body: {other:?}"),
        }
    }

    #[test]
    fn every_error_code_falls_back_to_fixed_short_message_at_limit() {
        let codes = [
            AdminErrorCode::IncompatibleVersion,
            AdminErrorCode::UnsupportedRequest,
            AdminErrorCode::Internal,
            AdminErrorCode::InvalidService,
            AdminErrorCode::ServiceExists,
            AdminErrorCode::ServiceNotFound,
            AdminErrorCode::ServiceConflict,
            AdminErrorCode::CommitFailed,
            AdminErrorCode::ReloadRequired,
            AdminErrorCode::ResponseTooLarge,
        ];
        let huge = format!("{}错误\n\t\u{1}", "x".repeat(70_000));
        for code in codes {
            let response = AdminResponse::error(ADMIN_PROTOCOL_VERSION, code, huge.clone());
            let encoded = encode_bounded_response(&response).expect("fallback encode");
            assert!(encoded.len() <= MAX_ADMIN_FRAME_BYTES);
            let decoded = decode_response(&encoded).expect("decode fallback");
            assert_eq!(decoded.protocol, ADMIN_PROTOCOL_VERSION);
            match decoded.body {
                AdminResponseBody::Error {
                    code: decoded_code,
                    message,
                } => {
                    assert_eq!(decoded_code, code);
                    assert_eq!(message, OVERSIZED_ERROR_FALLBACK_MESSAGE);
                }
                other => panic!("unexpected body: {other:?}"),
            }
        }
    }

    #[test]
    fn error_envelope_boundary_preserves_message_at_limit_and_falls_back_over_limit() {
        let at_limit_message =
            message_for_encoded_target(AdminErrorCode::InvalidService, MAX_ADMIN_FRAME_BYTES);
        let at_limit = AdminResponse::error(
            ADMIN_PROTOCOL_VERSION,
            AdminErrorCode::InvalidService,
            at_limit_message.clone(),
        );
        assert_eq!(encoded_len(&at_limit), MAX_ADMIN_FRAME_BYTES);
        let encoded = encode_bounded_response(&at_limit).expect("at-limit encode");
        assert_eq!(encoded.len(), MAX_ADMIN_FRAME_BYTES);
        let decoded = decode_response(&encoded).expect("decode at-limit response");
        match decoded.body {
            AdminResponseBody::Error { code, message } => {
                assert_eq!(code, AdminErrorCode::InvalidService);
                assert_eq!(message, at_limit_message);
            }
            other => panic!("unexpected body: {other:?}"),
        }

        let over_limit_message = format!("{at_limit_message}b");
        let over_limit = AdminResponse::error(
            ADMIN_PROTOCOL_VERSION,
            AdminErrorCode::InvalidService,
            over_limit_message,
        );
        assert_eq!(encoded_len(&over_limit), MAX_ADMIN_FRAME_BYTES + 1);
        let encoded = encode_bounded_response(&over_limit).expect("over-limit fallback");
        assert!(encoded.len() <= MAX_ADMIN_FRAME_BYTES);
        let decoded = decode_response(&encoded).expect("decode fallback response");
        match decoded.body {
            AdminResponseBody::Error { code, message } => {
                assert_eq!(code, AdminErrorCode::InvalidService);
                assert_eq!(message, OVERSIZED_ERROR_FALLBACK_MESSAGE);
            }
            other => panic!("unexpected body: {other:?}"),
        }
    }

    #[test]
    fn oversized_non_error_response_is_rejected_not_truncated() {
        let long_name = "x".repeat(70_000);
        let response = AdminResponse {
            protocol: ADMIN_PROTOCOL_VERSION,
            body: AdminResponseBody::ServiceShow {
                snapshot_version: 1,
                group: nexcab_protocol::admin::ServiceGroupView {
                    group_id: "g".to_owned(),
                    name: long_name,
                    visibility: nexcab_protocol::admin::ServiceVisibility::Local,
                    enabled: true,
                    health_check: None,
                    entries: Vec::new(),
                },
            },
        };
        let error = encode_bounded_response(&response)
            .expect_err("oversized success must not be truncated or emitted");
        assert!(matches!(error, ServeError::ResponseTooLarge { .. }));
    }

    // ---- Management protocol 1.0 TCP mapping dispatch ----

    use nexcab_protocol::admin::{
        MappingMode as WireMappingMode, MappingState as WireMappingState,
    };
    use nexcab_protocol::message::{
        DirectoryEntry, DirectoryUpdate, EndpointType, ServiceStatus, ServiceSummary,
    };

    use std::path::Path;
    use std::sync::Arc;

    use super::{
        TCP_MAPPING_LIST_TOO_LARGE, TCP_MAPPING_NOT_FOUND, TCP_MAPPING_NOT_TCP_PORT,
        TCP_MAPPING_REQUEST_INVALID, TCP_MAPPING_SERVICE_UNAVAILABLE, TCP_POOL_EXHAUSTED_MESSAGE,
        TCP_PORT_CONFLICT_MESSAGE, TCP_PORT_UNAVAILABLE_MESSAGE, respond_to_with_nodes,
        tcp_mapping_list_response_from_rows,
    };
    use crate::directory_sync::DirectorySyncCoordinator;
    use crate::tcp::forward::TcpCoordinator;
    use crate::tcp::management::{TcpMappingHandle, command_channel};
    use crate::tcp::mapping as tcp_mapping;
    use crate::tcp::runtime::MappingWorker;

    const LOCAL_NODE: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const REMOTE_NODE: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
    const GRANT_ID: &str = "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc";
    const OTHER_NODE: &str = "dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd";

    /// Local registry with one `http_path` and one local `tcp_port` entry,
    /// used to exercise local-target classification.
    fn local_registry(services: &Path) -> crate::services::ServiceRegistry {
        let (registry, _) = crate::services::ServiceRegistry::open(services.to_path_buf(), 8)
            .expect("registry open");
        registry
            .add_group(
                "loc",
                "name = \"Local\"\nvisibility = \"local\"\n[[entries]]\nid = \"webapi\"\nendpoint_type = \"http_path\"\nendpoint = \"/web/\"\nupstream = \"http://127.0.0.1:9/\"\n[[entries]]\nid = \"localtcp\"\nendpoint_type = \"tcp_port\"\nupstream = \"127.0.0.1:9\"\n",
            )
            .expect("local group registration");
        registry
    }

    /// Fixture with a running mapping worker: the remote owner projects two
    /// shared `tcp_port` entries (`echo`, `echo2`) under a single-port pool,
    /// so `echo` allocates the pool port and `echo2` stays `unallocated` with
    /// `pool_exhausted`.
    struct MappingFixture {
        // Keeps the fixture database, services directory and worker files
        // alive for the whole test.
        _temp: tempfile::TempDir,
        registry: Arc<crate::services::ServiceRegistry>,
        directory: Arc<DirectorySyncCoordinator>,
        worker: MappingWorker,
        handle: TcpMappingHandle,
        pool_port: u16,
    }

    impl MappingFixture {
        async fn new() -> Self {
            let temp = tempfile::tempdir().expect("temp dir");
            let path = temp.path().join("tcp.sqlite");
            crate::storage::create_database(&path, LOCAL_NODE).expect("create database");
            let directory = Arc::new(
                DirectorySyncCoordinator::open(&path, LOCAL_NODE).expect("directory sync open"),
            );
            let connection = rusqlite::Connection::open(&path).expect("mapping database");
            connection
                .execute(
                    "INSERT INTO relations (peer,direction,state,epoch,grant_id,operation_id) \
                     VALUES (?1,'outbound','active',1,?2,'operation')",
                    rusqlite::params![REMOTE_NODE, GRANT_ID],
                )
                .expect("outbound relation");
            connection
                .execute(
                    "INSERT INTO relations (peer,direction,state,epoch,grant_id,operation_id) \
                     VALUES (?1,'outbound','active',1,?2,'operation')",
                    rusqlite::params![OTHER_NODE, GRANT_ID],
                )
                .expect("other outbound relation");
            drop(connection);
            directory.on_session_ready(REMOTE_NODE, 1);
            directory.on_session_ready(OTHER_NODE, 1);
            let tcp_entries = |ids: [&str; 2]| -> Vec<DirectoryEntry> {
                ids.into_iter()
                    .map(|entry_id| DirectoryEntry {
                        service: ServiceSummary {
                            entry_id: entry_id.to_owned(),
                            name: entry_id.to_owned(),
                            endpoint_type: EndpointType::TcpPort,
                            endpoint: None,
                            group_id: "tcp".to_owned(),
                            group_name: "TCP".to_owned(),
                        },
                        status: ServiceStatus::Unknown,
                        last_updated: 0,
                    })
                    .collect()
            };
            directory
                .apply_snapshot(
                    REMOTE_NODE,
                    1,
                    GRANT_ID,
                    &DirectoryUpdate {
                        node_id: REMOTE_NODE.to_owned(),
                        node_name: "owner-node".to_owned(),
                        version: 1,
                        grant_id: Some(GRANT_ID.to_owned()),
                        entries: tcp_entries(["echo", "echo2"]),
                    },
                )
                .expect("remote tcp projection");
            directory
                .apply_snapshot(
                    OTHER_NODE,
                    1,
                    GRANT_ID,
                    &DirectoryUpdate {
                        node_id: OTHER_NODE.to_owned(),
                        node_name: "other-node".to_owned(),
                        version: 1,
                        grant_id: Some(GRANT_ID.to_owned()),
                        entries: vec![DirectoryEntry {
                            service: ServiceSummary {
                                entry_id: "httpp".to_owned(),
                                name: "HTTP".to_owned(),
                                endpoint_type: EndpointType::HttpPath,
                                endpoint: Some("/web/".to_owned()),
                                group_id: "web".to_owned(),
                                group_name: "Web".to_owned(),
                            },
                            status: ServiceStatus::Unknown,
                            last_updated: 0,
                        }],
                    },
                )
                .expect("other projection");
            let services = temp.path().join("services");
            std::fs::create_dir(&services).expect("services dir");
            let registry = Arc::new(local_registry(&services));
            let coordinator = Arc::new(TcpCoordinator::new(
                LOCAL_NODE,
                directory.clone(),
                Arc::clone(&registry),
            ));
            let pool_port = free_loopback_port();
            let pool = crate::config::TcpPool {
                start: pool_port,
                end: pool_port,
            };
            let (handle, receiver) = command_channel();
            let mut worker = MappingWorker::spawn_with_commands(path, pool, coordinator, receiver)
                .expect("mapping worker spawn");
            worker.ready().await.expect("mapping worker ready");
            Self {
                _temp: temp,
                registry,
                directory,
                worker,
                handle,
                pool_port,
            }
        }

        async fn shutdown(mut self) {
            self.worker.request_stop();
            let _ = self.worker.shutdown().await;
        }
    }

    /// A free loopback port outside the fixture pool range, released again so
    /// the worker can bind it.
    fn free_loopback_port() -> u16 {
        static NEXT: std::sync::atomic::AtomicU16 = std::sync::atomic::AtomicU16::new(42_000);
        for _ in 0..1000 {
            let port = NEXT.fetch_add(32, std::sync::atomic::Ordering::Relaxed);
            if let Ok(bound) = crate::tcp::listener::bind_loopback(port) {
                bound.release();
                return port;
            }
        }
        panic!("no free loopback port for the admin mapping fixture");
    }

    fn mapping_request(protocol: AdminProtocolVersion, body: AdminRequestBody) -> Vec<u8> {
        encode_request(&AdminRequest { protocol, body }).expect("encode admin request")
    }

    fn admin_response(fixture: &MappingFixture, payload: &[u8]) -> AdminResponse {
        let status = DaemonStatus {
            software_version: "0.1.0".to_owned(),
            node_id: LOCAL_NODE.to_owned(),
            schema_version: 1,
        };
        respond_to_with_nodes(
            &status,
            Some(fixture.registry.as_ref()),
            None,
            Some(fixture.directory.as_ref()),
            None,
            Some(&fixture.handle),
            None,
            None,
            payload,
        )
        .0
    }

    fn error_code_and_message(response: &AdminResponse) -> (AdminErrorCode, &str) {
        match &response.body {
            AdminResponseBody::Error { code, message } => (*code, message.as_str()),
            other => panic!("unexpected success body: {other:?}"),
        }
    }

    #[test]
    fn tcp_mapping_requests_are_served_at_baseline_without_minor_gates() {
        let payload = mapping_request(ADMIN_PROTOCOL_VERSION, AdminRequestBody::TcpMappingList);
        let response = respond_to(&sample_status(), None, &payload);
        assert_eq!(response.protocol, ADMIN_PROTOCOL_VERSION);
        match response.body {
            AdminResponseBody::TcpMappingList { mappings } => assert!(mappings.is_empty()),
            other => panic!("unexpected response body: {other:?}"),
        }
        let ping = mapping_request(ADMIN_PROTOCOL_VERSION, AdminRequestBody::Ping);
        let response = respond_to(&sample_status(), None, &ping);
        assert_eq!(response.protocol, ADMIN_PROTOCOL_VERSION);
        assert_eq!(response.body, AdminResponseBody::Pong);
    }

    #[test]
    fn tcp_mapping_without_handle_keeps_test_server_behaviour() {
        let status = sample_status();
        let list = mapping_request(ADMIN_PROTOCOL_VERSION, AdminRequestBody::TcpMappingList);
        let response = respond_to(&status, None, &list);
        assert_eq!(response.protocol, ADMIN_PROTOCOL_VERSION);
        match response.body {
            AdminResponseBody::TcpMappingList { mappings } => assert!(mappings.is_empty()),
            other => panic!("unexpected body: {other:?}"),
        }
        for body in [
            AdminRequestBody::TcpMappingShow {
                source_node_ref: REMOTE_NODE.to_owned(),
                entry_id: "echo".to_owned(),
            },
            AdminRequestBody::TcpMappingSetPort {
                source_node_ref: REMOTE_NODE.to_owned(),
                entry_id: "echo".to_owned(),
                port: 50_000,
            },
            AdminRequestBody::TcpMappingSetAuto {
                source_node_ref: REMOTE_NODE.to_owned(),
                entry_id: "echo".to_owned(),
            },
        ] {
            let payload = mapping_request(ADMIN_PROTOCOL_VERSION, body);
            let response = respond_to(&status, None, &payload);
            let (code, message) = error_code_and_message(&response);
            assert_eq!(code, AdminErrorCode::Internal);
            assert_eq!(message, TCP_MAPPING_SERVICE_UNAVAILABLE);
        }
    }

    #[tokio::test]
    async fn tcp_mapping_list_is_sorted_and_oversized_lists_are_rejected() {
        let row = |source: &str, entry: &str, port: Option<u16>| tcp_mapping::TcpMapping {
            source_node_id: source.to_owned(),
            entry_id: entry.to_owned(),
            grant_id: "c".repeat(64),
            assigned_port: port,
            mode: tcp_mapping::MappingMode::Auto,
            state: tcp_mapping::MappingState::Active,
            last_error: None,
            updated_at: 0,
        };
        let response = tcp_mapping_list_response_from_rows(
            ADMIN_PROTOCOL_VERSION,
            vec![
                row(REMOTE_NODE, "zeta", Some(50_002)),
                row(OTHER_NODE, "alpha", Some(50_001)),
                row(REMOTE_NODE, "alpha", Some(50_000)),
            ],
        );
        match response.body {
            AdminResponseBody::TcpMappingList { mappings } => {
                let ids: Vec<(&str, &str)> = mappings
                    .iter()
                    .map(|view| (view.source_node_id.as_str(), view.entry_id.as_str()))
                    .collect();
                assert_eq!(
                    ids,
                    vec![
                        (REMOTE_NODE, "alpha"),
                        (REMOTE_NODE, "zeta"),
                        (OTHER_NODE, "alpha"),
                    ]
                );
            }
            other => panic!("unexpected body: {other:?}"),
        }
        // An oversized entry id pushes the full envelope past the frame
        // limit; the list is rejected, not truncated or disconnected.
        let huge = row(REMOTE_NODE, &"x".repeat(70_000), Some(50_000));
        let response = tcp_mapping_list_response_from_rows(ADMIN_PROTOCOL_VERSION, vec![huge]);
        let (code, message) = error_code_and_message(&response);
        assert_eq!(code, AdminErrorCode::ResponseTooLarge);
        assert_eq!(message, TCP_MAPPING_LIST_TOO_LARGE);
    }

    #[tokio::test]
    async fn tcp_mapping_show_returns_views_with_omitted_optional_fields() {
        let fixture = MappingFixture::new().await;
        let show = |entry_id: &str| {
            mapping_request(
                ADMIN_PROTOCOL_VERSION,
                AdminRequestBody::TcpMappingShow {
                    source_node_ref: REMOTE_NODE.to_owned(),
                    entry_id: entry_id.to_owned(),
                },
            )
        };
        let response = admin_response(&fixture, &show("echo"));
        assert_eq!(response.protocol, ADMIN_PROTOCOL_VERSION);
        let view = match response.body {
            AdminResponseBody::TcpMappingShow { mapping } => mapping,
            other => panic!("unexpected body: {other:?}"),
        };
        assert_eq!(view.source_node_id, REMOTE_NODE);
        assert_eq!(view.entry_id, "echo");
        assert_eq!(view.assigned_port, Some(fixture.pool_port));
        assert_eq!(view.mode, WireMappingMode::Auto);
        assert_eq!(view.state, WireMappingState::Active);
        assert_eq!(view.last_error, None);

        // The unallocated row omits `assigned_port` and keeps the short
        // diagnostic code.
        let response = admin_response(&fixture, &show("echo2"));
        let view = match &response.body {
            AdminResponseBody::TcpMappingShow { mapping } => mapping.clone(),
            other => panic!("unexpected body: {other:?}"),
        };
        assert_eq!(view.assigned_port, None);
        assert_eq!(view.state, WireMappingState::Unallocated);
        assert_eq!(view.last_error.as_deref(), Some("pool_exhausted"));
        // Optional keys are omitted from the wire map, not sent as null.
        let encoded = encode_response(&response).expect("encode show response");
        let decoded =
            nexcab_protocol::admin::decode_response(&encoded).expect("decode show response");
        match decoded.body {
            AdminResponseBody::TcpMappingShow { mapping } => {
                assert_eq!(mapping.assigned_port, None);
                assert_eq!(mapping.last_error.as_deref(), Some("pool_exhausted"));
            }
            other => panic!("unexpected decoded body: {other:?}"),
        }
        fixture.shutdown().await;
    }

    #[tokio::test]
    async fn tcp_mapping_target_classification_covers_all_shapes() {
        let fixture = MappingFixture::new().await;
        let show = |source: &str, entry: &str| {
            mapping_request(
                ADMIN_PROTOCOL_VERSION,
                AdminRequestBody::TcpMappingShow {
                    source_node_ref: source.to_owned(),
                    entry_id: entry.to_owned(),
                },
            )
        };
        // Local node targets: any existing local entry (including a local
        // `tcp_port` entry) is a type error; a missing one is not found.
        let response = admin_response(&fixture, &show(LOCAL_NODE, "webapi"));
        let (code, message) = error_code_and_message(&response);
        assert_eq!(code, AdminErrorCode::TcpTargetNotTcpPort);
        assert_eq!(message, TCP_MAPPING_NOT_TCP_PORT);
        let response = admin_response(&fixture, &show(LOCAL_NODE, "localtcp"));
        let (code, _) = error_code_and_message(&response);
        assert_eq!(code, AdminErrorCode::TcpTargetNotTcpPort);
        let response = admin_response(&fixture, &show(LOCAL_NODE, "missing"));
        let (code, message) = error_code_and_message(&response);
        assert_eq!(code, AdminErrorCode::TcpTargetNotFound);
        assert_eq!(message, TCP_MAPPING_NOT_FOUND);
        // Remote targets: an existing mapping row is valid; a projection
        // entry of non-`tcp_port` type is a type error; anything else is not
        // found.
        let response = admin_response(&fixture, &show(OTHER_NODE, "httpp"));
        let (code, message) = error_code_and_message(&response);
        assert_eq!(code, AdminErrorCode::TcpTargetNotTcpPort);
        assert_eq!(message, TCP_MAPPING_NOT_TCP_PORT);
        let response = admin_response(&fixture, &show(OTHER_NODE, "missing"));
        let (code, message) = error_code_and_message(&response);
        assert_eq!(code, AdminErrorCode::TcpTargetNotFound);
        assert_eq!(message, TCP_MAPPING_NOT_FOUND);
        let response = admin_response(&fixture, &show(REMOTE_NODE, "echo"));
        assert!(matches!(
            response.body,
            AdminResponseBody::TcpMappingShow { .. }
        ));
        for reference in ["owner-node", &REMOTE_NODE[..63], &REMOTE_NODE[..4]] {
            let response = admin_response(&fixture, &show(reference, "echo"));
            let AdminResponseBody::TcpMappingShow { mapping } = response.body else {
                panic!("unknown reference {reference:?}");
            };
            assert_eq!(mapping.source_node_id, REMOTE_NODE);
        }
        let missing = admin_response(&fixture, &show("missing-owner", "echo"));
        assert_eq!(
            error_code_and_message(&missing).0,
            AdminErrorCode::NodeNotFound
        );
        // Invalid parameters never reach reference lookup or classification.
        for mut body in [
            AdminRequestBody::TcpMappingShow {
                source_node_ref: "owner-node".to_owned(),
                entry_id: String::new(),
            },
            AdminRequestBody::TcpMappingSetAuto {
                source_node_ref: "owner-node".to_owned(),
                entry_id: "x".repeat(257),
            },
            AdminRequestBody::TcpMappingSetPort {
                source_node_ref: "owner-node".to_owned(),
                entry_id: "echo".to_owned(),
                port: 65_536,
            },
            AdminRequestBody::TcpMappingShow {
                source_node_ref: "invalid\tref".to_owned(),
                entry_id: "echo".to_owned(),
            },
            AdminRequestBody::TcpMappingShow {
                source_node_ref: "n".repeat(256),
                entry_id: "echo".to_owned(),
            },
            AdminRequestBody::TcpMappingShow {
                source_node_ref: REMOTE_NODE.to_owned(),
                entry_id: String::new(),
            },
            AdminRequestBody::TcpMappingShow {
                source_node_ref: REMOTE_NODE.to_owned(),
                entry_id: "x".repeat(257),
            },
            AdminRequestBody::TcpMappingShow {
                source_node_ref: REMOTE_NODE.to_owned(),
                entry_id: "ec\nho".to_owned(),
            },
            AdminRequestBody::TcpMappingSetPort {
                source_node_ref: REMOTE_NODE.to_owned(),
                entry_id: "echo".to_owned(),
                port: 0,
            },
            AdminRequestBody::TcpMappingSetPort {
                source_node_ref: REMOTE_NODE.to_owned(),
                entry_id: "echo".to_owned(),
                port: 65_536,
            },
        ] {
            let body_debug = format!("{body:?}");
            assert_eq!(
                super::resolve_target(&mut body, |_, _| panic!(
                    "unexpected lookup for {body_debug}"
                )),
                Err((
                    AdminErrorCode::InvalidTcpRequest,
                    TCP_MAPPING_REQUEST_INVALID
                )),
                "{body_debug}"
            );
            let payload = mapping_request(ADMIN_PROTOCOL_VERSION, body);
            let response = admin_response(&fixture, &payload);
            let (code, message) = error_code_and_message(&response);
            assert_eq!(code, AdminErrorCode::InvalidTcpRequest, "{body_debug}");
            assert_eq!(message, TCP_MAPPING_REQUEST_INVALID);
        }
        fixture.shutdown().await;
    }

    #[tokio::test]
    async fn tcp_mapping_set_port_and_auto_map_worker_errors_with_fixed_messages() {
        let fixture = MappingFixture::new().await;
        let set_port = |entry_id: &str, port: u32| {
            mapping_request(
                ADMIN_PROTOCOL_VERSION,
                AdminRequestBody::TcpMappingSetPort {
                    source_node_ref: REMOTE_NODE.to_owned(),
                    entry_id: entry_id.to_owned(),
                    port,
                },
            )
        };
        let set_auto = |entry_id: &str| {
            mapping_request(
                ADMIN_PROTOCOL_VERSION,
                AdminRequestBody::TcpMappingSetAuto {
                    source_node_ref: REMOTE_NODE.to_owned(),
                    entry_id: entry_id.to_owned(),
                },
            )
        };
        let committed_port = |entry_id: &str| -> Option<u16> {
            let row = fixture
                .handle
                .lookup_blocking(REMOTE_NODE, entry_id)
                .expect("lookup")
                .expect("row");
            row.assigned_port
        };
        // Idempotent success on the current port: auto becomes manual and
        // the port stays.
        let response = admin_response(&fixture, &set_port("echo", fixture.pool_port as u32));
        let view = match response.body {
            AdminResponseBody::TcpMappingSetPort { mapping } => mapping,
            other => panic!("unexpected body: {other:?}"),
        };
        assert_eq!(view.mode, WireMappingMode::Manual);
        assert_eq!(view.state, WireMappingState::Active);
        assert_eq!(view.assigned_port, Some(fixture.pool_port));
        // A free port outside the pool succeeds for the unallocated row.
        let manual_port = free_loopback_port();
        let response = admin_response(&fixture, &set_port("echo2", manual_port as u32));
        let view = match response.body {
            AdminResponseBody::TcpMappingSetPort { mapping } => mapping,
            other => panic!("unexpected body: {other:?}"),
        };
        assert_eq!(view.mode, WireMappingMode::Manual);
        assert_eq!(view.state, WireMappingState::Active);
        assert_eq!(view.assigned_port, Some(manual_port));
        // A port owned by another row conflicts; the old row stays intact.
        let response = admin_response(&fixture, &set_port("echo2", fixture.pool_port as u32));
        let (code, message) = error_code_and_message(&response);
        assert_eq!(code, AdminErrorCode::TcpPortConflict);
        assert_eq!(message, TCP_PORT_CONFLICT_MESSAGE);
        assert_eq!(committed_port("echo2"), Some(manual_port));
        // A port held by an external listener cannot be bound.
        let occupied = std::net::TcpListener::bind("127.0.0.1:0").expect("occupy port");
        let occupied_port = occupied.local_addr().unwrap().port();
        let response = admin_response(&fixture, &set_port("echo2", occupied_port as u32));
        let (code, message) = error_code_and_message(&response);
        assert_eq!(code, AdminErrorCode::TcpPortUnavailable);
        assert_eq!(message, TCP_PORT_UNAVAILABLE_MESSAGE);
        assert_eq!(committed_port("echo2"), Some(manual_port));
        // Restore auto with the pool occupied by another row exhausts the
        // pool and preserves the manual row.
        let response = admin_response(&fixture, &set_auto("echo2"));
        let (code, message) = error_code_and_message(&response);
        assert_eq!(code, AdminErrorCode::TcpPoolExhausted);
        assert_eq!(message, TCP_POOL_EXHAUSTED_MESSAGE);
        assert_eq!(committed_port("echo2"), Some(manual_port));
        // Restore auto inside the pool keeps the port and switches mode.
        let response = admin_response(&fixture, &set_auto("echo"));
        let view = match response.body {
            AdminResponseBody::TcpMappingSetAuto { mapping } => mapping,
            other => panic!("unexpected body: {other:?}"),
        };
        assert_eq!(view.mode, WireMappingMode::Auto);
        assert_eq!(view.state, WireMappingState::Active);
        assert_eq!(view.assigned_port, Some(fixture.pool_port));
        drop(occupied);
        fixture.shutdown().await;
    }

    #[tokio::test]
    async fn tcp_mapping_set_commands_classify_absent_targets_before_mutating() {
        let fixture = MappingFixture::new().await;
        let set_port = |source: &str, entry: &str, port: u32| {
            mapping_request(
                ADMIN_PROTOCOL_VERSION,
                AdminRequestBody::TcpMappingSetPort {
                    source_node_ref: source.to_owned(),
                    entry_id: entry.to_owned(),
                    port,
                },
            )
        };
        let set_auto = |source: &str, entry: &str| {
            mapping_request(
                ADMIN_PROTOCOL_VERSION,
                AdminRequestBody::TcpMappingSetAuto {
                    source_node_ref: source.to_owned(),
                    entry_id: entry.to_owned(),
                },
            )
        };
        // Local targets never reach the worker.
        let response = admin_response(&fixture, &set_port(LOCAL_NODE, "webapi", 50_000));
        let (code, message) = error_code_and_message(&response);
        assert_eq!(code, AdminErrorCode::TcpTargetNotTcpPort);
        assert_eq!(message, TCP_MAPPING_NOT_TCP_PORT);
        let response = admin_response(&fixture, &set_auto(LOCAL_NODE, "missing"));
        let (code, message) = error_code_and_message(&response);
        assert_eq!(code, AdminErrorCode::TcpTargetNotFound);
        assert_eq!(message, TCP_MAPPING_NOT_FOUND);
        // Remote absent rows classify without mutating.
        let response = admin_response(&fixture, &set_port(REMOTE_NODE, "missing", 50_000));
        let (code, message) = error_code_and_message(&response);
        assert_eq!(code, AdminErrorCode::TcpTargetNotFound);
        assert_eq!(message, TCP_MAPPING_NOT_FOUND);
        let response = admin_response(&fixture, &set_auto(OTHER_NODE, "httpp"));
        let (code, message) = error_code_and_message(&response);
        assert_eq!(code, AdminErrorCode::TcpTargetNotTcpPort);
        assert_eq!(message, TCP_MAPPING_NOT_TCP_PORT);
        // The existing rows are untouched after the classified failures.
        let row = fixture
            .handle
            .lookup_blocking(REMOTE_NODE, "echo")
            .expect("lookup")
            .expect("row");
        assert_eq!(row.state, tcp_mapping::MappingState::Active);
        assert_eq!(row.assigned_port, Some(fixture.pool_port));
        fixture.shutdown().await;
    }

    fn flat_ping_payload() -> Vec<u8> {
        // Legacy flat `{protocol: {major: 1, minor: 0}, body: {type: "ping"}}`
        // payload without the management outer envelope.
        let mut payload = vec![0x82];
        payload.push(0xa8);
        payload.extend_from_slice(b"protocol");
        payload.extend_from_slice(&[0x82, 0xa5]);
        payload.extend_from_slice(b"major");
        payload.push(0x01);
        payload.push(0xa5);
        payload.extend_from_slice(b"minor");
        payload.push(0x00);
        payload.push(0xa4);
        payload.extend_from_slice(b"body");
        payload.extend_from_slice(&[0x81, 0xa4]);
        payload.extend_from_slice(b"type");
        payload.push(0xa4);
        payload.extend_from_slice(b"ping");
        payload
    }

    #[test]
    fn legacy_flat_request_gets_new_envelope_incompatible_version_and_requests_close() {
        let payload = flat_ping_payload();
        let (response, close) = super::respond_to_with_nodes(
            &sample_status(),
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            &payload,
        );
        assert!(close, "outer envelope failure must close the connection");
        assert_eq!(response.protocol, ADMIN_PROTOCOL_VERSION);
        match response.body {
            AdminResponseBody::Error { code, message } => {
                assert_eq!(code, AdminErrorCode::IncompatibleVersion);
                assert_eq!(message, super::INCOMPATIBLE_ENVELOPE_MESSAGE);
            }
            other => panic!("unexpected response: {other:?}"),
        }
    }

    #[test]
    fn unknown_request_precedes_wrong_major_and_both_keep_connection_open() {
        let unknown = encode_request(&AdminRequest {
            protocol: AdminProtocolVersion::new(2, 0),
            body: AdminRequestBody::Ping,
        })
        .expect("encode future request");
        // Corrupt the inner body type so inner decoding fails before the
        // protocol version check.
        let unknown_bytes = {
            let mut bytes = unknown;
            let position = bytes
                .windows(4)
                .position(|window| window == b"ping")
                .expect("type bytes present");
            bytes[position..position + 4].copy_from_slice(b"nope");
            bytes
        };
        let (response, close) = super::respond_to_with_nodes(
            &sample_status(),
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            &unknown_bytes,
        );
        assert!(!close);
        assert_eq!(response.protocol, ADMIN_PROTOCOL_VERSION);
        match response.body {
            AdminResponseBody::Error { code, .. } => {
                assert_eq!(code, AdminErrorCode::UnsupportedRequest);
            }
            other => panic!("unexpected response: {other:?}"),
        }

        let wrong_major = encode_request(&AdminRequest {
            protocol: AdminProtocolVersion::new(2, 0),
            body: AdminRequestBody::Ping,
        })
        .expect("encode wrong major");
        let (response, close) = super::respond_to_with_nodes(
            &sample_status(),
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            &wrong_major,
        );
        assert!(!close);
        assert_eq!(response.protocol, ADMIN_PROTOCOL_VERSION);
        match response.body {
            AdminResponseBody::Error { code, .. } => {
                assert_eq!(code, AdminErrorCode::IncompatibleVersion);
            }
            other => panic!("unexpected response: {other:?}"),
        }
    }
}
