//! Entry-node routing to remote owners and owner stream opening.

use nexcab_gateway::{RemoteNodeRouter, RemoteRouteError, RemoteStream};
use nexcab_protocol::message::{NodeMessage, ServiceInvoke, ServiceRejectCode, UpgradeKind};

use crate::directory_sync::{DirectorySyncError, retry_sqlite_until};
use crate::session::read_node_message;
use tokio::time::Instant;

use super::coordinator::InvocationCoordinator;

impl InvocationCoordinator {
    async fn resolve_node(
        &self,
        node_ref: &str,
        deadline: Instant,
    ) -> Result<String, RemoteRouteError> {
        if is_node_id(node_ref) {
            return Ok(node_ref.to_owned());
        }
        route_read(deadline, || {
            self.directory_sync.resolve_display_name(node_ref)
        })
        .await?
        .ok_or(RemoteRouteError::NotFound)
    }

    async fn match_remote_entry(
        &self,
        peer: &str,
        service_path: &str,
        deadline: Instant,
    ) -> Result<Option<String>, RemoteRouteError> {
        let projection = route_read(deadline, || self.directory_sync.projection(peer)).await?;
        let Some(update) = projection else {
            return Ok(None);
        };
        for entry in &update.entries {
            if entry.service.endpoint_type != nexcab_protocol::message::EndpointType::HttpPath {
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
    async fn resolve_invocation(
        &self,
        peer: String,
        service_path: &str,
        deadline: Instant,
    ) -> Result<ResolvedInvocation, RemoteRouteError> {
        let outbound = route_read(deadline, || {
            self.directory_sync.active_outbound_grant(&peer)
        })
        .await?;
        let Some(grant_id) = outbound else {
            return Err(RemoteRouteError::Unauthorized);
        };
        let Some(registered_path) = self
            .match_remote_entry(&peer, service_path, deadline)
            .await?
        else {
            return Err(RemoteRouteError::NotFound);
        };
        let routable = route_read(deadline, || self.directory_sync.is_routable(&peer)).await?;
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

async fn route_read<T>(
    deadline: Instant,
    read: impl FnMut() -> Result<T, DirectorySyncError>,
) -> Result<T, RemoteRouteError> {
    let result = retry_sqlite_until(deadline, read).await;
    if Instant::now() >= deadline {
        return Err(RemoteRouteError::Deadline);
    }
    result.map_err(|_| RemoteRouteError::Unavailable)
}

/// Resolved target of one cross-node invocation.
struct ResolvedInvocation {
    peer: String,
    generation: u64,
    grant_id: String,
    registered_path: String,
}

/// Classifies the owner's one-shot reply to a PLAIN `service.invoke`.
///
/// Frozen W0 §3.1: a plain invocation only accepts a `service.accept` whose
/// `upgrade` is absent. An accept carrying an `upgrade` value on a plain
/// call is a protocol error (fail closed): the business stream is closed
/// (the stream argument drops on every error path), no HTTP bytes are ever
/// written to it, and the call is never retried as a plain GET.
fn plain_invoke_open_reply(
    reply: NodeMessage,
    stream: Box<dyn RemoteStream>,
) -> Result<Box<dyn RemoteStream>, RemoteRouteError> {
    match reply {
        NodeMessage::ServiceAccept(accept) if accept.upgrade.is_none() => Ok(stream),
        NodeMessage::ServiceAccept(_) => Err(RemoteRouteError::ProtocolError),
        NodeMessage::ServiceReject(reject) => Err(reject_route_error(reject.code)),
        _ => Err(RemoteRouteError::ProtocolError),
    }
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
            let deadline = Instant::now() + self.limits.accept_timeout;
            let peer_id = self.resolve_node(node_ref, deadline).await?;
            let resolved = self
                .resolve_invocation(peer_id, service_path, deadline)
                .await?;
            let invoke = ServiceInvoke {
                service_path: resolved.registered_path,
                grant_id: Some(resolved.grant_id),
                upgrade: None,
            };
            let peers = self
                .peers
                .lock()
                .ok()
                .and_then(|slot| slot.clone())
                .ok_or(RemoteRouteError::Unavailable)?;
            // The deadline includes directory reads. Open the business stream once.
            if Instant::now() >= deadline {
                return Err(RemoteRouteError::Deadline);
            }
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
            plain_invoke_open_reply(reply, Box::new(stream) as Box<dyn RemoteStream>)
        })
    }

    fn open_service_ws<'a>(
        &'a self,
        node_ref: &'a str,
        service_path: &'a str,
    ) -> nexcab_gateway::remote::RemoteOpenFuture<'a> {
        Box::pin(async move {
            let deadline = Instant::now() + self.limits.accept_timeout;
            // P5 WebSocket contract: the current Ready session generation of
            // the owner must have negotiated `websocket:1`. The check reads
            // the per-generation flag recorded at `session.ready` (never a
            // protocol version, tcp capability, empty accept, directory
            // entry or HTTP header guess); without it the request is
            // rejected before any business stream opens (501) and never
            // degraded to a plain invoke or a plain GET.
            let peer_id = self.resolve_node(node_ref, deadline).await?;
            if !self.websocket_enabled(&peer_id) {
                return Err(RemoteRouteError::NotImplemented);
            }
            let resolved = self
                .resolve_invocation(peer_id, service_path, deadline)
                .await?;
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
            let peers = self
                .peers
                .lock()
                .ok()
                .and_then(|slot| slot.clone())
                .ok_or(RemoteRouteError::Unavailable)?;
            // The deadline includes directory reads. Open the business stream once.
            if Instant::now() >= deadline {
                return Err(RemoteRouteError::Deadline);
            }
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

#[cfg(test)]
mod tests {
    use super::*;
    use nexcab_protocol::message::{ServiceAccept, ServiceReject};
    use tokio::io::{AsyncReadExt, AsyncWriteExt, duplex};

    /// Frozen W0 §3.1/§5.2 behavior fixture (plain side): a plain
    /// invocation receiving an accept carrying `upgrade:"websocket"` is a
    /// protocol error and fails closed — the business stream is closed, no
    /// HTTP bytes are written to it, and there is no plain-GET fallback.
    #[tokio::test]
    async fn plain_invoke_rejects_accept_carrying_upgrade() {
        let (mine, mut peer) = duplex(64);
        let result = plain_invoke_open_reply(
            NodeMessage::ServiceAccept(ServiceAccept {
                upgrade: Some(UpgradeKind::WebSocket),
            }),
            Box::new(mine) as Box<dyn RemoteStream>,
        );
        let error = result.err().expect("accept with upgrade must be rejected");
        assert_eq!(error, RemoteRouteError::ProtocolError);
        // Fail closed: the stream the error path drops closes the business
        // channel; the peer observes EOF and never any bytes.
        let mut buf = [0u8; 8];
        let read = peer.read(&mut buf).await.expect("peer read");
        assert_eq!(read, 0, "business stream must be closed, got {read} bytes");
    }

    /// A plain empty `service.accept {}` remains the only plain admission:
    /// the admitted stream is the very business stream, usable unchanged.
    #[tokio::test]
    async fn plain_invoke_admits_plain_accept_only() {
        let (mine, mut peer) = duplex(64);
        let mut admitted = plain_invoke_open_reply(
            NodeMessage::ServiceAccept(ServiceAccept { upgrade: None }),
            Box::new(mine) as Box<dyn RemoteStream>,
        )
        .expect("plain accept admits");
        admitted
            .write_all(b"GET / HTTP/1.1\r\n")
            .await
            .expect("admitted stream write");
        let mut buf = [0u8; 32];
        let count = peer.read(&mut buf).await.expect("peer read");
        assert_eq!(&buf[..count], b"GET / HTTP/1.1\r\n");
    }

    /// Rejection codes keep their existing mapping; a plain call reading any
    /// other message (for example a nested `service.invoke`) is a protocol
    /// error.
    #[tokio::test]
    async fn plain_invoke_maps_reject_codes_and_other_messages() {
        let (mine, _peer) = duplex(64);
        let result = plain_invoke_open_reply(
            NodeMessage::ServiceReject(ServiceReject {
                code: ServiceRejectCode::NotFound,
            }),
            Box::new(mine) as Box<dyn RemoteStream>,
        );
        let error = result.err().expect("reject code must map");
        assert_eq!(error, RemoteRouteError::NotFound);

        let (mine, _peer) = duplex(64);
        let result = plain_invoke_open_reply(
            NodeMessage::ServiceInvoke(ServiceInvoke {
                service_path: "/v1/".to_owned(),
                grant_id: None,
                upgrade: None,
            }),
            Box::new(mine) as Box<dyn RemoteStream>,
        );
        let error = result.err().expect("other message must be rejected");
        assert_eq!(error, RemoteRouteError::ProtocolError);
    }
}
