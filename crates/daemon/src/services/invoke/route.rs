//! Entry-node routing to remote owners and owner stream opening.

use nexcab_gateway::{RemoteNodeRouter, RemoteRouteError, RemoteStream};
use nexcab_protocol::node_message::{NodeMessage, ServiceInvoke, ServiceRejectCode, UpgradeKind};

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

    /// Resolves one cross-node invocation target: peer id, outbound grant,
    /// registered path, routability and the current Ready session generation.
    fn resolve_invocation(
        &self,
        node_ref: &str,
        service_path: &str,
    ) -> Result<ResolvedInvocation, RemoteRouteError> {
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
        Ok(ResolvedInvocation {
            peer,
            generation,
            grant_id,
            registered_path,
        })
    }
}

/// Resolved target of one cross-node invocation.
struct ResolvedInvocation {
    peer: String,
    generation: u64,
    grant_id: String,
    registered_path: String,
}

/// Maps one owner `service.reject` code to the entry-side route error.
fn reject_route_error(code: ServiceRejectCode) -> RemoteRouteError {
    match code {
        ServiceRejectCode::Unauthorized => RemoteRouteError::Unauthorized,
        ServiceRejectCode::NotFound => RemoteRouteError::NotFound,
        ServiceRejectCode::Unavailable => RemoteRouteError::Unavailable,
        ServiceRejectCode::Overloaded => RemoteRouteError::Overloaded,
        ServiceRejectCode::UpstreamFailure => RemoteRouteError::UpstreamFailure,
        ServiceRejectCode::ProtocolError => RemoteRouteError::ProtocolError,
        ServiceRejectCode::Deadline => RemoteRouteError::Deadline,
        ServiceRejectCode::NotImplemented => RemoteRouteError::NotImplemented,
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
            let resolved = self.resolve_invocation(node_ref, service_path)?;
            let invoke = ServiceInvoke {
                service_path: resolved.registered_path,
                grant_id: Some(resolved.grant_id),
                upgrade: None,
            };
            let deadline = tokio::time::Instant::now() + self.limits.accept_timeout;
            let peers = self
                .peers
                .lock()
                .ok()
                .and_then(|slot| slot.clone())
                .ok_or(RemoteRouteError::Unavailable)?;
            let mut stream = match tokio::time::timeout_at(
                deadline,
                peers.open_invoke_stream(&resolved.peer, resolved.generation, invoke),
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
                NodeMessage::ServiceReject(reject) => Err(reject_route_error(reject.code)),
                _ => Err(RemoteRouteError::ProtocolError),
            }
        })
    }

    fn open_service_ws<'a>(
        &'a self,
        node_ref: &'a str,
        service_path: &'a str,
    ) -> nexcab_gateway::remote::RemoteOpenFuture<'a> {
        Box::pin(async move {
            // P5 WebSocket contract: the current Ready session generation of
            // the owner must have negotiated `websocket:1`. The check reads
            // the per-generation flag recorded at `session.ready` (never a
            // protocol version, tcp capability, empty accept, directory
            // entry or HTTP header guess); without it the request is
            // rejected before any business stream opens (501) and never
            // degraded to a plain invoke or a plain GET.
            let peer_id = self.resolve_node(node_ref)?;
            if !self.websocket_enabled(&peer_id) {
                return Err(RemoteRouteError::NotImplemented);
            }
            let resolved = self.resolve_invocation(node_ref, service_path)?;
            // Re-check the flag against the resolved current generation: the
            // session may have reconnected between the two lookups.
            if !self.websocket_enabled(&resolved.peer) {
                return Err(RemoteRouteError::NotImplemented);
            }
            // The WS wire form: reserved `ws:` prefix + registered path +
            // the explicit upgrade intent (the codec enforces the pairing).
            let invoke = ServiceInvoke {
                service_path: format!("ws:{}", resolved.registered_path),
                grant_id: Some(resolved.grant_id),
                upgrade: Some(UpgradeKind::WebSocket),
            };
            let deadline = tokio::time::Instant::now() + self.limits.accept_timeout;
            let peers = self
                .peers
                .lock()
                .ok()
                .and_then(|slot| slot.clone())
                .ok_or(RemoteRouteError::Unavailable)?;
            let mut stream = match tokio::time::timeout_at(
                deadline,
                peers.open_invoke_stream(&resolved.peer, resolved.generation, invoke),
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
                // Only the explicit upgrade confirmation is WS admission; a
                // plain empty `service.accept {}` (or any other message) is
                // a protocol error and never a WS admission.
                NodeMessage::ServiceAccept(accept)
                    if accept.upgrade == Some(UpgradeKind::WebSocket) =>
                {
                    Ok(Box::new(stream) as Box<dyn RemoteStream>)
                }
                NodeMessage::ServiceAccept(_) => Err(RemoteRouteError::ProtocolError),
                NodeMessage::ServiceReject(reject) => Err(reject_route_error(reject.code)),
                _ => Err(RemoteRouteError::ProtocolError),
            }
        })
    }
}
