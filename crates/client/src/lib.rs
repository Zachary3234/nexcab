//! Management client.
//!
//! Invokes the daemon over the local administration interface using the
//! versioned management protocol. The client distinguishes a daemon that is
//! not running, an incompatible management protocol version, and any other
//! request failure so the CLI can report them under separate exit codes.

use std::fmt;

use nexcab_platform::{AdminEndpoint, IpcError, IpcStream};
use nexcab_protocol::admin::{
    ADMIN_PROTOCOL_VERSION, AdminDecodeError, AdminEncodeError, AdminErrorCode,
    AdminProtocolVersion, AdminRequest, AdminRequestBody, AdminResponse, AdminResponseBody,
    CatalogQuery, DaemonStatus, NodeAddressView, NodeDetailView, NodeInviteResult,
    NodeOperationView, NodeRelationView, NodeSummaryView, ServiceCatalog, ServiceChange,
    ServiceListResult, ServiceShowResult, TcpMappingView, decode_response, encode_request,
};
use nexcab_protocol::cidr::InviteSourceCidrs;
use nexcab_protocol::frame::{FrameError, read_frame, write_frame};

/// Errors returned by the local administration client.
#[derive(Debug)]
pub enum AdminError {
    /// The local IPC transport failed.
    Ipc(IpcError),
    /// Framing failed on an established connection.
    Frame(FrameError),
    /// The server closed the connection before sending a response.
    ConnectionClosed,
    /// The server sent a payload that is not a valid management response.
    Decode(AdminDecodeError),
    /// The request could not be encoded.
    Encode(AdminEncodeError),
    /// The daemon answered without the explicit management outer envelope
    /// (for example a legacy flat prototype response).
    IncompatibleEnvelope,
    /// The daemon speaks an incompatible management protocol major version.
    IncompatibleVersion {
        /// Management protocol version used by this client.
        client: AdminProtocolVersion,
        /// Management protocol version reported by the daemon.
        daemon: AdminProtocolVersion,
    },
    /// The daemon answered with an error response.
    ServerError {
        /// Stable error code returned by the daemon.
        code: AdminErrorCode,
        /// Human-readable explanation returned by the daemon.
        message: String,
    },
    /// The daemon answered with a response type that does not match the request.
    UnexpectedResponse,
}

impl fmt::Display for AdminError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Ipc(error) => write!(formatter, "admin client IPC error: {error}"),
            Self::Frame(error) => write!(formatter, "admin client framing error: {error}"),
            Self::ConnectionClosed => {
                write!(
                    formatter,
                    "admin server closed the connection without a response"
                )
            }
            Self::Decode(error) => write!(formatter, "admin client decode error: {error}"),
            Self::Encode(error) => write!(formatter, "admin client encode error: {error}"),
            Self::IncompatibleEnvelope => {
                write!(formatter, "incompatible management protocol envelope")
            }
            Self::IncompatibleVersion { client, daemon } => write!(
                formatter,
                "incompatible management protocol version: client {client}, daemon {daemon}"
            ),
            Self::ServerError { code, message } => {
                write!(formatter, "admin server returned error {code}: {message}")
            }
            Self::UnexpectedResponse => {
                write!(formatter, "admin server sent an unexpected response")
            }
        }
    }
}

impl std::error::Error for AdminError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Ipc(error) => Some(error),
            Self::Frame(error) => Some(error),
            Self::Decode(error) => Some(error),
            Self::Encode(error) => Some(error),
            _ => None,
        }
    }
}

impl From<IpcError> for AdminError {
    fn from(error: IpcError) -> Self {
        Self::Ipc(error)
    }
}

/// Local administration client bound to one IPC connection.
#[derive(Debug)]
pub struct AdminClient {
    stream: IpcStream,
}

impl AdminClient {
    /// Connects to the local administration endpoint.
    ///
    /// Returns [`AdminError::Ipc`] with [`IpcError::NotRunning`] when no server
    /// is listening at the endpoint, and [`IpcError::AccessDenied`] when the
    /// endpoint belongs to another user or denies the current user.
    pub fn connect(endpoint: &AdminEndpoint) -> Result<Self, AdminError> {
        let stream = IpcStream::connect(endpoint).map_err(AdminError::Ipc)?;
        Ok(Self { stream })
    }

    /// Sends one management request and returns the response body.
    ///
    /// Error responses from the daemon are converted into
    /// [`AdminError::ServerError`] or [`AdminError::IncompatibleVersion`].
    pub fn request(&mut self, body: AdminRequestBody) -> Result<AdminResponseBody, AdminError> {
        let request = AdminRequest {
            protocol: ADMIN_PROTOCOL_VERSION,
            body,
        };
        let payload = encode_request(&request).map_err(AdminError::Encode)?;
        write_frame(&mut self.stream, &payload).map_err(AdminError::Frame)?;
        let payload = read_frame(&mut self.stream)
            .map_err(AdminError::Frame)?
            .ok_or(AdminError::ConnectionClosed)?;
        let response = match decode_response(&payload) {
            Ok(response) => response,
            Err(AdminDecodeError::UnsupportedEnvelope) => {
                return Err(AdminError::IncompatibleEnvelope);
            }
            Err(error) => return Err(AdminError::Decode(error)),
        };
        self.interpret(response, request.body.minimum_minor())
    }

    fn interpret(
        &self,
        response: AdminResponse,
        minimum_minor: u16,
    ) -> Result<AdminResponseBody, AdminError> {
        let client = ADMIN_PROTOCOL_VERSION;
        if response.protocol.major != client.major || response.protocol.minor < minimum_minor {
            return Err(AdminError::IncompatibleVersion {
                client,
                daemon: response.protocol,
            });
        }
        if response.protocol.minor > client.minor {
            return Err(AdminError::Decode(AdminDecodeError::InvalidMessage));
        }
        match response.body {
            AdminResponseBody::Error {
                code: AdminErrorCode::IncompatibleVersion,
                ..
            } => Err(AdminError::IncompatibleVersion {
                client,
                daemon: response.protocol,
            }),
            AdminResponseBody::Error { code, message } => {
                Err(AdminError::ServerError { code, message })
            }
            body => Ok(body),
        }
    }

    /// Requests visible local and remote services without changing routing state.
    pub fn service_catalog(&mut self, query: CatalogQuery) -> Result<ServiceCatalog, AdminError> {
        match self.request(AdminRequestBody::ServiceCatalog { query })? {
            AdminResponseBody::ServiceCatalog { catalog } => Ok(catalog),
            _ => Err(AdminError::UnexpectedResponse),
        }
    }

    /// Sends a ping and requires a pong response.
    pub fn ping(&mut self) -> Result<(), AdminError> {
        match self.request(AdminRequestBody::Ping)? {
            AdminResponseBody::Pong => Ok(()),
            _ => Err(AdminError::UnexpectedResponse),
        }
    }

    /// Requests the daemon status snapshot.
    pub fn status(&mut self) -> Result<DaemonStatus, AdminError> {
        match self.request(AdminRequestBody::Status)? {
            AdminResponseBody::Status { status } => Ok(status),
            _ => Err(AdminError::UnexpectedResponse),
        }
    }

    /// Creates or fully replaces a service group from TOML content.
    pub fn service_add(&mut self, group_id: &str, toml: &str) -> Result<ServiceChange, AdminError> {
        self.service_change(AdminRequestBody::ServiceAdd {
            group_id: group_id.to_owned(),
            toml: toml.to_owned(),
        })
    }

    /// Replaces an existing service group from TOML content.
    pub fn service_update(
        &mut self,
        group_id: &str,
        toml: &str,
    ) -> Result<ServiceChange, AdminError> {
        self.service_change(AdminRequestBody::ServiceUpdate {
            group_id: group_id.to_owned(),
            toml: toml.to_owned(),
        })
    }

    /// Removes an existing service group.
    pub fn service_remove(&mut self, group_id: &str) -> Result<ServiceChange, AdminError> {
        self.service_change(AdminRequestBody::ServiceRemove {
            group_id: group_id.to_owned(),
        })
    }

    /// Enables an existing service group.
    pub fn service_enable(&mut self, group_id: &str) -> Result<ServiceChange, AdminError> {
        self.service_change(AdminRequestBody::ServiceEnable {
            group_id: group_id.to_owned(),
        })
    }

    /// Disables an existing service group.
    pub fn service_disable(&mut self, group_id: &str) -> Result<ServiceChange, AdminError> {
        self.service_change(AdminRequestBody::ServiceDisable {
            group_id: group_id.to_owned(),
        })
    }

    /// Lists service groups from the current snapshot.
    pub fn service_list(&mut self) -> Result<ServiceListResult, AdminError> {
        match self.request(AdminRequestBody::ServiceList)? {
            AdminResponseBody::ServiceList {
                snapshot_version,
                groups,
            } => Ok(ServiceListResult {
                snapshot_version,
                groups,
            }),
            _ => Err(AdminError::UnexpectedResponse),
        }
    }

    /// Shows one service group from the current snapshot.
    pub fn service_show(&mut self, group_id: &str) -> Result<ServiceShowResult, AdminError> {
        match self.request(AdminRequestBody::ServiceShow {
            group_id: group_id.to_owned(),
        })? {
            AdminResponseBody::ServiceShow {
                snapshot_version,
                group,
            } => Ok(ServiceShowResult {
                snapshot_version,
                group,
            }),
            _ => Err(AdminError::UnexpectedResponse),
        }
    }

    /// Lists the TCP mappings held for remote entries (protocol 1.0).
    ///
    /// The daemon returns the mappings sorted by `(source_node_id, entry_id)`.
    pub fn tcp_mapping_list(&mut self) -> Result<Vec<TcpMappingView>, AdminError> {
        match self.request(AdminRequestBody::TcpMappingList)? {
            AdminResponseBody::TcpMappingList { mappings } => Ok(mappings),
            _ => Err(AdminError::UnexpectedResponse),
        }
    }

    /// Shows one remote TCP mapping (protocol 1.0).
    pub fn tcp_mapping_show(
        &mut self,
        source_node_ref: &str,
        entry_id: &str,
    ) -> Result<TcpMappingView, AdminError> {
        match self.request(AdminRequestBody::TcpMappingShow {
            source_node_ref: source_node_ref.to_owned(),
            entry_id: entry_id.to_owned(),
        })? {
            AdminResponseBody::TcpMappingShow { mapping } => Ok(mapping),
            _ => Err(AdminError::UnexpectedResponse),
        }
    }

    /// Binds one remote TCP mapping to a fixed loopback port (protocol 1.0).
    ///
    /// `port` is carried as a wire `u32`; the daemon validates the `1..=65535`
    /// range and answers a conflict, an unavailable port or a pool problem with
    /// the dedicated TCP mapping error codes.
    pub fn tcp_mapping_set_port(
        &mut self,
        source_node_ref: &str,
        entry_id: &str,
        port: u32,
    ) -> Result<TcpMappingView, AdminError> {
        match self.request(AdminRequestBody::TcpMappingSetPort {
            source_node_ref: source_node_ref.to_owned(),
            entry_id: entry_id.to_owned(),
            port,
        })? {
            AdminResponseBody::TcpMappingSetPort { mapping } => Ok(mapping),
            _ => Err(AdminError::UnexpectedResponse),
        }
    }

    /// Restores pool-driven automatic port allocation for one mapping
    /// (protocol 1.0).
    pub fn tcp_mapping_set_auto(
        &mut self,
        source_node_ref: &str,
        entry_id: &str,
    ) -> Result<TcpMappingView, AdminError> {
        match self.request(AdminRequestBody::TcpMappingSetAuto {
            source_node_ref: source_node_ref.to_owned(),
            entry_id: entry_id.to_owned(),
        })? {
            AdminResponseBody::TcpMappingSetAuto { mapping } => Ok(mapping),
            _ => Err(AdminError::UnexpectedResponse),
        }
    }

    /// Creates a signed node invitation token.
    pub fn invite(&mut self, mode: &str, ttl_secs: u64) -> Result<NodeInviteResult, AdminError> {
        match self.request(AdminRequestBody::Invite {
            mode: mode.to_owned(),
            ttl_secs,
        })? {
            AdminResponseBody::Invite { invite } => Ok(invite),
            _ => Err(AdminError::UnexpectedResponse),
        }
    }

    /// Creates a signed source-restricted invitation using management protocol 1.1.
    pub fn invite_restricted(
        &mut self,
        mode: &str,
        ttl_secs: u64,
        allowed_source_cidrs: &InviteSourceCidrs,
    ) -> Result<(NodeInviteResult, Vec<String>), AdminError> {
        let requested = allowed_source_cidrs.to_strings();
        match self.request(AdminRequestBody::InviteRestricted {
            mode: mode.to_owned(),
            ttl_secs,
            allowed_source_cidrs: requested.clone(),
        })? {
            AdminResponseBody::InviteRestricted {
                invite,
                allowed_source_cidrs,
            } if invite.token.starts_with("v2:") && allowed_source_cidrs == requested => {
                Ok((invite, allowed_source_cidrs))
            }
            _ => Err(AdminError::UnexpectedResponse),
        }
    }

    /// Consumes an invitation token and commits directed relations.
    pub fn link(
        &mut self,
        address: &str,
        token: &str,
        pin: &str,
    ) -> Result<NodeOperationView, AdminError> {
        match self.request(AdminRequestBody::Link {
            address: address.to_owned(),
            token: token.to_owned(),
            pin: pin.to_owned(),
        })? {
            AdminResponseBody::Linked { operation } => Ok(operation),
            _ => Err(AdminError::UnexpectedResponse),
        }
    }

    /// Revokes one or both directions for a peer.
    pub fn unlink(
        &mut self,
        peer: &str,
        direction: Option<&str>,
    ) -> Result<Vec<NodeRelationView>, AdminError> {
        match self.request(AdminRequestBody::Unlink {
            peer: peer.to_owned(),
            direction: direction.map(str::to_owned),
        })? {
            AdminResponseBody::Unlinked { revoked } => Ok(revoked),
            _ => Err(AdminError::UnexpectedResponse),
        }
    }

    /// Lists nodes with at least one active relation.
    pub fn node_list(&mut self) -> Result<Vec<NodeSummaryView>, AdminError> {
        match self.request(AdminRequestBody::NodeList)? {
            AdminResponseBody::NodeList { nodes } => Ok(nodes),
            _ => Err(AdminError::UnexpectedResponse),
        }
    }

    /// Shows one node with at least one active relation.
    pub fn node_show(&mut self, peer: &str) -> Result<NodeDetailView, AdminError> {
        match self.request(AdminRequestBody::NodeShow {
            peer: peer.to_owned(),
        })? {
            AdminResponseBody::NodeShow { node } => Ok(node),
            _ => Err(AdminError::UnexpectedResponse),
        }
    }

    /// Looks up the selected node's private alias on this machine.
    pub fn node_alias_show(&mut self, peer: &str) -> Result<(String, Option<String>), AdminError> {
        match self.request(AdminRequestBody::NodeAliasShow {
            peer: peer.to_owned(),
        })? {
            AdminResponseBody::NodeAlias { node_id, alias } => Ok((node_id, alias)),
            _ => Err(AdminError::UnexpectedResponse),
        }
    }

    /// Assigns an alias and returns the resolved ID and stored spelling.
    pub fn node_alias_set(
        &mut self,
        peer: &str,
        alias: &str,
    ) -> Result<(String, String), AdminError> {
        self.change_alias(AdminRequestBody::NodeAliasSet {
            peer: peer.to_owned(),
            alias: alias.to_owned(),
        })
    }

    /// Clears the alias and returns the resolved ID and previous spelling.
    pub fn node_alias_clear(&mut self, peer: &str) -> Result<(String, String), AdminError> {
        self.change_alias(AdminRequestBody::NodeAliasClear {
            peer: peer.to_owned(),
        })
    }

    fn change_alias(&mut self, request: AdminRequestBody) -> Result<(String, String), AdminError> {
        match self.request(request)? {
            AdminResponseBody::NodeAlias {
                node_id,
                alias: Some(alias),
            } => Ok((node_id, alias)),
            _ => Err(AdminError::UnexpectedResponse),
        }
    }

    /// Lists the effective dial addresses of one enrolled peer.
    pub fn node_address_list(&mut self, peer: &str) -> Result<NodeAddressView, AdminError> {
        match self.request(AdminRequestBody::NodeAddressList {
            peer: peer.to_owned(),
        })? {
            AdminResponseBody::NodeAddressList { node } => Ok(node),
            _ => Err(AdminError::UnexpectedResponse),
        }
    }

    /// Replaces the local dial address override of one enrolled peer.
    pub fn node_address_set(
        &mut self,
        peer: &str,
        addresses: &[String],
    ) -> Result<NodeAddressView, AdminError> {
        match self.request(AdminRequestBody::NodeAddressSet {
            peer: peer.to_owned(),
            addresses: addresses.to_vec(),
        })? {
            AdminResponseBody::NodeAddressSet { node } => Ok(node),
            _ => Err(AdminError::UnexpectedResponse),
        }
    }

    /// Removes the local dial address override of one enrolled peer.
    pub fn node_address_clear(&mut self, peer: &str) -> Result<NodeAddressView, AdminError> {
        match self.request(AdminRequestBody::NodeAddressClear {
            peer: peer.to_owned(),
        })? {
            AdminResponseBody::NodeAddressClear { node } => Ok(node),
            _ => Err(AdminError::UnexpectedResponse),
        }
    }

    /// Reloads all service files from disk.
    pub fn reload(&mut self) -> Result<ServiceChange, AdminError> {
        self.service_change(AdminRequestBody::Reload)
    }

    fn service_change(&mut self, body: AdminRequestBody) -> Result<ServiceChange, AdminError> {
        match self.request(body)? {
            AdminResponseBody::ServiceChanged {
                snapshot_version,
                notification,
            } => Ok(ServiceChange {
                snapshot_version,
                notification,
            }),
            _ => Err(AdminError::UnexpectedResponse),
        }
    }
}

#[cfg(windows)]
impl AdminClient {
    /// Connects and checks the connected pipe's server process ID before any
    /// management request can be sent.
    pub fn connect_for_process(
        endpoint: &AdminEndpoint,
        expected_pid: std::num::NonZeroU32,
    ) -> Result<Self, AdminError> {
        let client = Self::connect(endpoint)?;
        let pid = client.stream.server_process_id().map_err(IpcError::Io)?;
        if pid != expected_pid.get() {
            return Err(IpcError::Io(std::io::Error::other(
                "admin pipe belongs to a different process",
            ))
            .into());
        }
        Ok(client)
    }
}
