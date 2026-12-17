//! Entry-node routing to remote owners and owner stream opening.

use nexcab_gateway::{RemoteNodeRouter, RemoteRouteError, RemoteStream};
use nexcab_protocol::node_message::{NodeMessage, ServiceInvoke, ServiceRejectCode};

use crate::session::read_node_message;

use super::coordinator::InvocationCoordinator;

impl InvocationCoordinator {
    fn resolve_node(&self, node_ref: &str) -> Result<String, RemoteRouteError> {
        if is_node_id(node_ref) {
            return Ok(node_ref.to_owned());
        }
        match self.directory_sync.resolve_display_name(node_ref) {
            Ok(Some(node_id)) => Ok(node_id),
            _ => Err(RemoteRouteError::NotFound),
        }
    }

    fn match_remote_entry(
        &self,
        peer: &str,
        service_path: &str,
    ) -> Result<Option<String>, RemoteRouteError> {
        let projection = self
            .directory_sync
            .projection(peer)
            .map_err(|_| RemoteRouteError::Unavailable)?;
        let Some(update) = projection else {
            return Ok(None);
        };
        for entry in &update.entries {
            if entry.service.endpoint_type != nexcab_protocol::node_message::EndpointType::HttpPath
            {
                continue;
            }
            let Some(endpoint) = entry.service.endpoint.as_deref() else {
                continue;
            };
            let matched = if endpoint.ends_with('/') {
                service_path.starts_with(endpoint)
            } else {
                service_path == endpoint
            };
            if matched {
                return Ok(Some(endpoint.to_owned()));
            }
        }
        Ok(None)
    }
}

pub(super) fn is_valid_grant_id(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

fn is_node_id(value: &str) -> bool {
    value.len() == 64 && is_valid_grant_id(value)
}

impl RemoteNodeRouter for InvocationCoordinator {
    fn open_service<'a>(
        &'a self,
        node_ref: &'a str,
        service_path: &'a str,
    ) -> nexcab_gateway::remote::RemoteOpenFuture<'a> {
        Box::pin(async move {
            let peer = self.resolve_node(node_ref)?;
            let outbound = self
                .directory_sync
                .active_outbound_grant(&peer)
                .map_err(|_| RemoteRouteError::Unavailable)?;
            let Some(grant_id) = outbound else {
                return Err(RemoteRouteError::Unauthorized);
            };
            let Some(registered_path) = self.match_remote_entry(&peer, service_path)? else {
                return Err(RemoteRouteError::NotFound);
            };
            let routable = self
                .directory_sync
                .is_routable(&peer)
                .map_err(|_| RemoteRouteError::Unavailable)?;
            if !routable {
                return Err(RemoteRouteError::Unavailable);
            }
            let Some(peers) = self.peers.lock().ok().and_then(|slot| slot.clone()) else {
                return Err(RemoteRouteError::Unavailable);
            };
            let Some(generation) = peers.current_generation(&peer) else {
                return Err(RemoteRouteError::Unavailable);
            };
            let invoke = ServiceInvoke {
                service_path: registered_path,
                grant_id: Some(grant_id),
            };
            let deadline = tokio::time::Instant::now() + self.limits.accept_timeout;
            let mut stream = match tokio::time::timeout_at(
                deadline,
                peers.open_invoke_stream(&peer, generation, invoke),
            )
            .await
            {
                Ok(Ok(stream)) => stream,
                Ok(Err(_)) => return Err(RemoteRouteError::Unavailable),
                Err(_) => return Err(RemoteRouteError::Deadline),
            };
            let reply =
                match tokio::time::timeout_at(deadline, read_node_message(&mut stream)).await {
                    Ok(Ok(Some((message, _)))) => message,
                    Ok(Ok(None)) | Ok(Err(_)) => return Err(RemoteRouteError::ProtocolError),
                    Err(_) => return Err(RemoteRouteError::Deadline),
                };
            match reply {
                NodeMessage::ServiceAccept(_) => Ok(Box::new(stream) as Box<dyn RemoteStream>),
                NodeMessage::ServiceReject(reject) => Err(match reject.code {
                    ServiceRejectCode::Unauthorized => RemoteRouteError::Unauthorized,
                    ServiceRejectCode::NotFound => RemoteRouteError::NotFound,
                    ServiceRejectCode::Unavailable => RemoteRouteError::Unavailable,
                    ServiceRejectCode::Overloaded => RemoteRouteError::Overloaded,
                    ServiceRejectCode::UpstreamFailure => RemoteRouteError::UpstreamFailure,
                    ServiceRejectCode::ProtocolError => RemoteRouteError::ProtocolError,
                    ServiceRejectCode::Deadline => RemoteRouteError::Deadline,
                }),
                _ => Err(RemoteRouteError::ProtocolError),
            }
        })
    }
}
