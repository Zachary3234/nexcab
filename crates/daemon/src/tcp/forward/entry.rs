//! Entry-side TCP tunnel establishment and bounded forwarding.
//!
//! The entry node never opens an SSH channel and never sends a frame when the
//! entry-side projection and authorization gate (`entry_ready`) fails. Before
//! `tcp.accept` is received no byte of the local client is read or forwarded;
//! the whole establishment phase (channel open, `tcp.open` write, one reply
//! read) shares one bounded `establish_timeout` deadline from permit
//! acquisition.

use std::sync::Arc;

use nexcab_protocol::message::{
    EndpointType as WireEndpointType, NodeMessage, ServiceRejectCode, TcpOpen,
};
use nexcab_protocol::version::tcp_channel_enabled;
use nexcab_transport::TransportError;
use tokio::sync::watch;
use tokio::time::Instant;

use crate::session::{read_node_message, write_node_message};

use super::budget::TcpPermit;
use super::copy::{
    ChannelSide, CopyOutcome, ForwardStream, PeerClosedSignal, copy_bidirectional_guarded,
    wait_cancel_receiver,
};
use super::{EntryTunnelRecord, TcpCoordinator};

/// Guard for one entry-side tunnel: removes the cancellation record and
/// releases the budget permit exactly once when dropped.
struct EntryTunnelGuard {
    coordinator: Arc<TcpCoordinator>,
    id: u64,
    permit: Option<TcpPermit>,
}

impl Drop for EntryTunnelGuard {
    fn drop(&mut self) {
        if let Ok(mut tunnels) = self.coordinator.entry_tunnels.lock() {
            tunnels.remove(&self.id);
        }
        let _ = self.permit.take();
    }
}

/// Why the entry node refused a local connection before opening any channel.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EntryDenial {
    /// The local mapping record is not `active` (unallocated/conflict/absent).
    MappingInactive,
    /// No Ready session for the peer, or its generation is not current.
    SessionNotReady,
    /// The session did not negotiate protocol major 1 with `tcp` == 1 and
    /// `tcp.complete` == 1.
    ProtocolNotReady,
    /// No active outbound grant for the peer.
    Unauthorized,
    /// The owner directory projection is not synchronized or lacks the shared
    /// `tcp_port` entry.
    NotFound,
    /// The entry-side TCP connection budget is exhausted.
    Overloaded,
}

/// Entry-side diagnostic record of a wire rejection code from an owner.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EntryRejection {
    /// Owner node id that rejected the channel.
    pub peer: String,
    /// Local service entry id that was requested.
    pub entry_id: String,
    /// Rejection code carried by the single `tcp.reject` reply.
    pub code: ServiceRejectCode,
}

/// Result of handling one local client connection on the entry node.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EntryOutcome {
    /// Owner accepted and both directions reached EOF (half-closes honoured).
    Forwarded {
        /// Bytes copied from the local client to the owner upstream.
        uploaded: u64,
        /// Bytes copied from the owner upstream back to the local client.
        downloaded: u64,
    },
    /// A read/write error broke an established connection.
    Interrupted {
        /// Bytes copied from the local client to the owner upstream.
        uploaded: u64,
        /// Bytes copied from the owner upstream back to the local client.
        downloaded: u64,
    },
    /// Refused locally before any SSH channel was opened or frame sent.
    Denied(EntryDenial),
    /// Owner replied with one `tcp.reject { code }`.
    Rejected(ServiceRejectCode),
    /// Establishment failed after the permit was taken (deadline, closed
    /// channel, malformed or unexpected reply); the permit was released.
    EstablishFailed,
}

/// Waits for the marker unless cancellation or peer closure interrupts it.
pub(super) async fn wait_completion_marker<F, T>(
    marker: F,
    cancel: &mut tokio::sync::watch::Receiver<bool>,
    peer: &mut PeerClosedSignal,
) -> Option<T>
where
    F: std::future::Future<Output = T>,
{
    tokio::select! {
        biased;
        _ = super::copy::wait_cancel_receiver(cancel) => None,
        _ = peer.wait() => None,
        result = marker => Some(result),
    }
}

/// Maps the completion-marker send result to the entry outcome.
///
/// Only a successfully enqueued completion marker confirms a forwarded tunnel;
/// any marker send failure is treated as an abort (`Interrupted`).
pub(super) fn completed_after_marker(
    marker: Result<(), TransportError>,
    uploaded: u64,
    downloaded: u64,
) -> EntryOutcome {
    match marker {
        Ok(()) => EntryOutcome::Forwarded {
            uploaded,
            downloaded,
        },
        Err(_) => EntryOutcome::Interrupted {
            uploaded,
            downloaded,
        },
    }
}

impl TcpCoordinator {
    /// Checks the current session, outbound grant and its visible service.
    fn entry_ready(
        &self,
        peer: &str,
        entry_id: &str,
        mapping_active: bool,
        expected_grant: Option<&str>,
    ) -> Result<(u64, String), EntryDenial> {
        if !mapping_active {
            return Err(EntryDenial::MappingInactive);
        }
        let session = self
            .sessions
            .lock()
            .expect("tcp sessions")
            .get(peer)
            .cloned()
            .ok_or(EntryDenial::SessionNotReady)?;
        if !tcp_channel_enabled(
            session.negotiated.protocol,
            &session.negotiated.capabilities,
        ) {
            return Err(EntryDenial::ProtocolNotReady);
        }
        let (grant, projection, synced_generation) = self
            .directory_sync
            .outbound_projection(peer)
            .map_err(|_| EntryDenial::SessionNotReady)?;
        let grant = grant.ok_or(EntryDenial::Unauthorized)?;
        if expected_grant.is_some_and(|expected| expected != grant) {
            return Err(EntryDenial::Unauthorized);
        }
        let update = projection.ok_or(EntryDenial::NotFound)?;
        if synced_generation != Some(session.generation) {
            return Err(EntryDenial::SessionNotReady);
        }
        if !update.entries.iter().any(|entry| {
            entry.service.entry_id == entry_id
                && entry.service.endpoint_type == WireEndpointType::TcpPort
        }) {
            return Err(EntryDenial::NotFound);
        }
        Ok((session.generation, grant))
    }

    /// Checks the current authorization and the actual bound listener before
    /// returning a redirect to the port in the selected row.
    pub(crate) fn redirect_gate(
        &self,
        peer: &str,
        entry_id: &str,
        mapping_active: bool,
        grant_id: &str,
        port: u16,
    ) -> Result<(), EntryDenial> {
        let _admission = self.lock_admission();
        self.entry_ready(peer, entry_id, mapping_active, Some(grant_id))?;
        let key = super::MappingKey::for_grant(peer, entry_id, grant_id);
        let active = self
            .active_mappings
            .lock()
            .expect("tcp active mappings")
            .get(&key)
            .copied();
        if active != Some(self.mapping_revision(&key))
            || self
                .mapping_listeners()
                .and_then(|listeners| listeners.active_port(&key))
                != Some(port)
        {
            return Err(EntryDenial::MappingInactive);
        }
        Ok(())
    }

    /// Handles one local TCP client connection on the entry node.
    ///
    /// Callers using an explicit stream supply the local mapping state.
    /// Production listeners also supply their installed grant and revision.
    /// The local client connection closes when the tunnel ends or is refused.
    pub async fn serve_local_connection<S>(
        self: Arc<Self>,
        peer: String,
        entry_id: String,
        mapping_active: bool,
        client: S,
    ) -> EntryOutcome
    where
        S: ForwardStream,
    {
        self.serve_local_connection_checked(
            super::MappingKey::new(peer, entry_id),
            mapping_active,
            None,
            client,
        )
        .await
    }

    /// Serves a production mapping only while its installation revision remains current.
    pub(crate) async fn serve_local_connection_at_revision<S>(
        self: Arc<Self>,
        key: super::MappingKey,
        expected: (u64, u64),
        client: S,
    ) -> EntryOutcome
    where
        S: ForwardStream,
    {
        self.serve_local_connection_checked(key, true, Some(expected), client)
            .await
    }

    async fn serve_local_connection_checked<S>(
        self: Arc<Self>,
        key: super::MappingKey,
        mapping_active: bool,
        expected: Option<(u64, u64)>,
        mut client: S,
    ) -> EntryOutcome
    where
        S: ForwardStream,
    {
        let peer = &key.source_node_id;
        let entry_id = &key.entry_id;
        // Keep generation verification and tunnel registration atomic with
        // session-close publication. No I/O or await runs under this lock.
        let (generation, grant_id, mut cancel_rx, guard, deadline) = {
            let _admission = self.lock_admission();
            if expected.is_some_and(|stamp| self.mapping_revision(&key) != stamp) {
                drop(client);
                return EntryOutcome::Denied(EntryDenial::MappingInactive);
            }
            let expected_grant = expected.map(|_| key.grant_id.as_str());
            let (generation, grant_id) =
                match self.entry_ready(peer, entry_id, mapping_active, expected_grant) {
                    Ok(values) => values,
                    Err(denial) => {
                        drop(client);
                        return EntryOutcome::Denied(denial);
                    }
                };
            // Entry-side budget covers every mapped connection, including stalled
            // establishment; denial happens before any channel is opened.
            let budget_key = format!("{peer}/{}", entry_id);
            let Some(permit) = self.budget.try_acquire(&budget_key) else {
                drop(client);
                return EntryOutcome::Denied(EntryDenial::Overloaded);
            };
            let deadline = Instant::now() + self.limits.establish_timeout;
            // Register the tunnel before any channel work so a session close
            // cancels establishment and copying immediately.
            let tunnel_id = self
                .next_entry_tunnel
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst)
                | (1 << 63);
            let (cancel_tx, cancel_rx) = watch::channel(false);
            self.entry_tunnels
                .lock()
                .expect("tcp entry tunnels")
                .insert(
                    tunnel_id,
                    EntryTunnelRecord {
                        grant_id: grant_id.clone(),
                        entry_id: entry_id.clone(),
                        grace: None,
                        peer: peer.clone(),
                        generation,
                        cancel: cancel_tx,
                    },
                );
            let guard = EntryTunnelGuard {
                coordinator: Arc::clone(&self),
                id: tunnel_id,
                permit: Some(permit),
            };

            (generation, grant_id, cancel_rx, guard, deadline)
        };

        let stream = {
            let peers = self.peers.lock().ok().and_then(|slot| slot.clone());
            let Some(peers) = peers else {
                drop(client);
                drop(guard);
                return EntryOutcome::EstablishFailed;
            };
            // Bound the whole channel-open wait by the shared deadline. If the
            // channel-open completes late, the dropped future drops the
            // resulting stream so the late channel closes without any
            // `tcp.open` frame.
            let open_future = peers.open_stream(peer, generation);
            tokio::pin!(open_future);
            let open_or_cancel = tokio::select! {
                biased;
                _ = wait_cancel_receiver(&mut cancel_rx) => None,
                result = super::owner::wait_before_deadline(deadline, &mut open_future) => match result {
                    Ok(Ok(stream)) => Some(stream),
                    Ok(Err(_)) | Err(_) => None,
                },
            };
            let Some(stream) = open_or_cancel else {
                drop(client);
                drop(guard);
                return EntryOutcome::EstablishFailed;
            };
            stream
        };
        let mut stream = stream;
        // `tcp.open` is the first and only frame before the reply.
        let open = NodeMessage::TcpOpen(TcpOpen {
            entry_id: entry_id.clone(),
            grant_id,
        });
        let written = {
            let mut write_future = Box::pin(write_node_message(&mut stream, &open));
            tokio::select! {
                biased;
                _ = wait_cancel_receiver(&mut cancel_rx) => false,
                result = super::owner::wait_before_deadline(deadline, write_future.as_mut()) => {
                    matches!(result, Ok(Ok(())))
                }
            }
        };
        if !written {
            drop(stream);
            drop(client);
            drop(guard);
            return EntryOutcome::EstablishFailed;
        }
        let reply = {
            let mut read_future = Box::pin(read_node_message(&mut stream));
            tokio::select! {
                biased;
                _ = wait_cancel_receiver(&mut cancel_rx) => None,
                result = super::owner::wait_before_deadline(deadline, read_future.as_mut()) => match result {
                    Ok(Ok(Some((message, _)))) => Some(message),
                    _ => None,
                },
            }
        };
        let Some(reply) = reply else {
            drop(stream);
            drop(client);
            drop(guard);
            return EntryOutcome::EstablishFailed;
        };
        match reply {
            NodeMessage::TcpAccept(_) => {}
            NodeMessage::TcpReject(reject) => {
                // Any rejection code closes the local connection immediately
                // without forwarding any byte in either direction.
                self.record_entry_rejection(peer, entry_id, reject.code);
                drop(stream);
                drop(client);
                drop(guard);
                return EntryOutcome::Rejected(reject.code);
            }
            _ => {
                drop(stream);
                drop(client);
                drop(guard);
                return EntryOutcome::EstablishFailed;
            }
        }
        // Peer full-close signal for the SSH channel: a half-close (EOF) does
        // not fire it, a full channel close aborts an idle read or blocked
        // write so the local client and permit are released promptly.
        let mut peer_closed = PeerClosedSignal::from_watcher(stream.peer_closed_watcher());
        // Byte-stream stage: `left` is the local client (upload), `right` is
        // the SSH channel (download).
        // `right` is the SSH channel: a full peer channel close stops the
        // client-to-channel direction while channel-to-client drains.
        let outcome = copy_bidirectional_guarded(
            &mut client,
            &mut stream,
            self.limits.buffer_bytes,
            Some(&mut cancel_rx),
            Some((&mut peer_closed, ChannelSide::Right)),
        )
        .await;
        let result = match outcome {
            CopyOutcome::Completed {
                left_to_right,
                right_to_left,
            } => {
                // Only a fully completed bidirectional copy with the local
                // sink drained may confirm graceful completion on the owner.
                // The marker is enqueued on the same channel after the EOF
                // shutdown and before this stream's CHANNEL_CLOSE; a send
                // failure is treated as an abort (no completion confirmation).
                let marker = wait_completion_marker(
                    stream.send_completion_marker(),
                    &mut cancel_rx,
                    &mut peer_closed,
                )
                .await;
                match marker {
                    Some(result) => completed_after_marker(result, left_to_right, right_to_left),
                    None => EntryOutcome::Interrupted {
                        uploaded: left_to_right,
                        downloaded: right_to_left,
                    },
                }
            }
            CopyOutcome::Cancelled {
                left_to_right,
                right_to_left,
            }
            | CopyOutcome::Failed {
                left_to_right,
                right_to_left,
            } => EntryOutcome::Interrupted {
                uploaded: left_to_right,
                downloaded: right_to_left,
            },
        };
        // Drop the channel (closing only this channel) and client before the
        // tunnel guard releases the permit.
        drop(stream);
        drop(client);
        drop(guard);
        result
    }
}
