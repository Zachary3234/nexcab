//! Owner-side TCP channel admission, upstream dial and reply deadlines.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

use nexcab_core::{EndpointType, RouteSnapshot, ServiceEntry, ServiceGroup, Visibility};
use nexcab_protocol::node_message::{
    NodeMessage, ServiceRejectCode, TcpAccept, TcpOpen, TcpReject,
};
use nexcab_protocol::version::tcp_channel_enabled;
use tokio::io::AsyncWrite;
use tokio::net::TcpStream;
use tokio::sync::watch;
use tokio::time::Instant;

use crate::session::{NegotiatedSession, write_node_message};

use super::budget::TcpPermit;
use super::copy::{
    ChannelSide, ForwardStream, PeerClosedSignal, copy_bidirectional_guarded, wait_cancel_receiver,
};
use super::{LeaseRecord, TcpAdmitError, TcpCoordinator, TcpLease};

/// Gives an elapsed deadline precedence over a simultaneously ready operation.
/// The owned operation is dropped before this function returns on expiration.
pub(super) async fn wait_before_deadline<F>(
    deadline: Instant,
    operation: F,
) -> Result<F::Output, ()>
where
    F: std::future::Future,
{
    use std::task::Poll;

    let delay = tokio::time::sleep_until(deadline);
    tokio::pin!(delay, operation);
    std::future::poll_fn(|cx| {
        // The timer driver may not have advanced since the previous poll.
        if Instant::now() >= deadline || delay.as_mut().poll(cx).is_ready() {
            return Poll::Ready(Err(()));
        }
        match operation.as_mut().poll(cx) {
            Poll::Ready(result) if Instant::now() < deadline => Poll::Ready(Ok(result)),
            Poll::Ready(_) => Poll::Ready(Err(())),
            Poll::Pending => Poll::Pending,
        }
    })
    .await
}

enum DialOutcome {
    Connected(TcpStream),
    Failed,
    TimedOut,
    Cancelled,
}

/// Resources and identifiers produced by the owner admission section.
struct AdmittedOwner {
    lease_id: u64,
    epoch: u64,
    upstream_addr: SocketAddr,
    permit: TcpPermit,
    cancel: watch::Receiver<bool>,
    grace: Arc<std::sync::Mutex<Option<Instant>>>,
}

impl TcpCoordinator {
    /// Verifies admission steps 5.1–5.5 against current local state.
    ///
    /// Must be called while holding the cross-peer admission lock so the
    /// check is serialized with published revocation and entry-change events.
    /// Returns the inbound edge epoch and the loopback upstream socket address.
    fn evaluate_admission(
        &self,
        peer: &str,
        generation: u64,
        grant_id: &str,
        entry_id: &str,
    ) -> Result<(u64, SocketAddr), TcpAdmitError> {
        // 5.1: Ready session, current generation, authenticated peer.
        if !self.generation_is_current(peer, generation) {
            return Err(TcpAdmitError::Unavailable);
        }
        // 5.2: active inbound grant equal to the presented grant id, not
        // revoked, current epoch. Only local relations are consulted; the
        // caller's directory projection is never required.
        let active = self
            .directory_sync
            .active_inbound_relation(peer)
            .map_err(|_| TcpAdmitError::Unavailable)?;
        let Some((active_grant, epoch)) = active else {
            return Err(TcpAdmitError::Unauthorized);
        };
        if active_grant != grant_id {
            return Err(TcpAdmitError::Unauthorized);
        }
        if self.is_revoked_inbound(peer, grant_id) {
            return Err(TcpAdmitError::Unauthorized);
        }
        // 5.3–5.5: current immutable local registry snapshot holds the entry
        // under exactly this entry id (no path, prefix or case folding).
        let snapshot = self.registry.current_snapshot();
        let Some((group, entry)) = find_entry(&snapshot, entry_id) else {
            return Err(TcpAdmitError::NotFound);
        };
        // 5.4: only `tcp_port` entries are forwardable.
        if entry.endpoint_type != EndpointType::TcpPort {
            return Err(TcpAdmitError::NotFound);
        }
        // 5.5: effective visibility must be `shared`; an entry in a disabled
        // group is not effectively published and behaves as absent.
        if !group.enabled {
            return Err(TcpAdmitError::NotFound);
        }
        if entry.effective_visibility(group) != Visibility::Shared {
            return Err(TcpAdmitError::Unauthorized);
        }
        let upstream = loopback_address(entry).ok_or(TcpAdmitError::NotFound)?;
        Ok((epoch, upstream))
    }

    /// Owns the 5.6 budget reservation and lease registration under the
    /// admission lock; returns everything the connection task needs.
    fn admit_owner(
        self: &Arc<Self>,
        peer: &str,
        generation: u64,
        grant_id: &str,
        entry_id: &str,
    ) -> Result<AdmittedOwner, TcpAdmitError> {
        let _lock = self.lock_admission();
        let (epoch, upstream) = self.evaluate_admission(peer, generation, grant_id, entry_id)?;
        // 5.6: budget reservation without waiting. Over-budget connections
        // never register a lease, never reserve permits and never dial.
        let Some(permit) = self.budget.try_acquire(entry_id) else {
            return Err(TcpAdmitError::Overloaded);
        };
        let id = self.next_lease.fetch_add(1, Ordering::SeqCst);
        let (cancel_tx, cancel_rx) = watch::channel(false);
        let grace = Arc::new(std::sync::Mutex::new(None));
        self.leases.lock().expect("tcp leases").insert(
            id,
            LeaseRecord {
                peer: peer.to_owned(),
                grant_id: grant_id.to_owned(),
                epoch,
                entry_id: entry_id.to_owned(),
                generation,
                cancel: cancel_tx,
                grace: Arc::clone(&grace),
            },
        );
        Ok(AdmittedOwner {
            lease_id: id,
            epoch,
            upstream_addr: upstream,
            permit,
            cancel: cancel_rx,
            grace,
        })
    }

    /// Serves one inbound `tcp.open` business channel on the owner node.
    ///
    /// Follows the connection establishment order: protocol gate 5.0, admission
    /// section 5.1–5.6 under the admission lock, upstream dial 5.7 outside the
    /// lock, re-verification under the lock, at most one `tcp.accept` or
    /// `tcp.reject` reply, and the bounded byte-stream stage. Every path that
    /// acquired a lease releases it exactly once after the channel is closed.
    pub async fn serve_inbound<S>(
        self: Arc<Self>,
        peer: String,
        generation: u64,
        negotiated: &NegotiatedSession,
        open: TcpOpen,
        mut stream: S,
    ) where
        S: ForwardStream,
    {
        // Peer full-close signal (SSH CHANNEL_CLOSE only; a half-close does
        // not fire it), sampled before any stage moves the stream.
        let mut peer_closed = PeerClosedSignal::from_watcher(stream.peer_closed_watcher());
        // 5.0: incompatible sessions get no reply frame at all; the violating
        // channel is closed as a protocol error, without any `tcp.reject`.
        if !tcp_channel_enabled(negotiated.protocol, &negotiated.capabilities) {
            drop(stream);
            return;
        }
        let admitted = self.admit_owner(&peer, generation, &open.grant_id, &open.entry_id);
        let AdmittedOwner {
            lease_id,
            epoch,
            upstream_addr,
            permit,
            cancel: cancel_rx,
            grace,
        } = match admitted {
            Ok(values) => values,
            Err(error) => {
                // 5.1–5.6 failed before any resource was acquired: at most one
                // `tcp.reject` when the channel is still writable, then close.
                let code = error.reject_code();
                let _ = write_reply(
                    &mut stream,
                    &NodeMessage::TcpReject(TcpReject { code }),
                    self.limits.reply_write_timeout,
                    None,
                    None,
                )
                .await;
                drop(stream);
                return;
            }
        };
        // The lease guard owns the lease record and both budget permits from
        // here on: dropping it releases them exactly once.
        let lease = TcpLease {
            coordinator: Arc::clone(&self),
            id: lease_id,
            permit: Some(permit),
            peer: peer.clone(),
            grant_id: open.grant_id.clone(),
            epoch,
            entry_id: open.entry_id.clone(),
            generation,
            cancel: cancel_rx,
            grace: Arc::clone(&grace),
        };

        // 5.7: connect the loopback upstream outside the admission lock inside
        // the connect_timeout deadline while the lease and permits stay held.
        let dial_deadline = Instant::now() + self.limits.connect_timeout;
        let mut cancel_wait = lease.cancel_receiver();
        let dial_outcome = {
            let dial_future = self.dialer.dial(upstream_addr);
            tokio::pin!(dial_future);
            let dial = wait_before_deadline(dial_deadline, &mut dial_future);
            tokio::pin!(dial);
            tokio::select! {
                biased;
                _ = wait_cancel_receiver(&mut cancel_wait) => DialOutcome::Cancelled,
                _ = peer_closed.wait() => DialOutcome::Cancelled,
                result = &mut dial => match result {
                    Ok(Ok(upstream)) => DialOutcome::Connected(upstream),
                    Ok(Err(_)) => DialOutcome::Failed,
                    Err(_) => DialOutcome::TimedOut,
                },
            }
        };
        let mut upstream = match dial_outcome {
            DialOutcome::Connected(upstream) => upstream,
            DialOutcome::Cancelled => {
                // Forced cancellation arrived first: close the channel without
                // any new frame, release upstream/lease exactly once.
                drop(stream);
                drop(lease);
                return;
            }
            DialOutcome::Failed => {
                let _ = self
                    .reply_reject(&mut stream, ServiceRejectCode::UpstreamFailure, &lease)
                    .await;
                drop(stream);
                drop(lease);
                return;
            }
            DialOutcome::TimedOut => {
                // Dial deadline only ends the dial; the reply write window is
                // still bounded by the grace deadline when the lease is
                // captured (never past t0 + grace).
                let _ = self
                    .reply_reject(&mut stream, ServiceRejectCode::Deadline, &lease)
                    .await;
                drop(stream);
                drop(lease);
                return;
            }
        };

        // A peer that fully closed the channel during the dial needs no reply:
        // close both ends and release the lease and permits once.
        if peer_closed.is_fired() {
            drop(upstream);
            drop(stream);
            drop(lease);
            return;
        }
        // Re-verify under the admission lock after the dial: only a lease that
        // is still current and not captured may be accepted.
        let reverified = {
            let _lock = self.lock_admission();
            let captured = lease.grace_deadline().is_some();
            match self.evaluate_admission(&peer, generation, &open.grant_id, &open.entry_id) {
                Ok(_) if !captured => Ok(()),
                Ok(_) => Err(TcpAdmitError::Unavailable),
                Err(error) => Err(error),
            }
        };
        if let Err(error) = reverified {
            let _ = self
                .reply_reject(&mut stream, error.reject_code(), &lease)
                .await;
            drop(upstream);
            drop(stream);
            drop(lease);
            return;
        }

        // Write the single `tcp.accept {}` reply bounded by the reply write
        // deadline and the grace deadline, and raced against forced cancel.
        let accepted = write_reply(
            &mut stream,
            &NodeMessage::TcpAccept(TcpAccept {}),
            self.limits.reply_write_timeout,
            lease.grace_deadline(),
            Some(&mut cancel_wait),
        )
        .await;
        if accepted.is_err() {
            // Blocked write timed out, was cancelled, or the deadline already
            // passed: no further frame is attempted; close both ends.
            drop(upstream);
            drop(stream);
            drop(lease);
            return;
        }
        // Byte-stream stage: both directions copy with bounded buffers, honour
        // half-close, and stop on cancel/error/full channel close. The channel
        // and upstream are dropped inside the copy before the lease guard is
        // released.
        // `left` is the SSH channel: a full peer channel close stops the
        // upstream-to-channel direction while channel-to-upstream drains.
        let _outcome = copy_bidirectional_guarded(
            &mut stream,
            &mut upstream,
            self.limits.buffer_bytes,
            Some(&mut cancel_wait),
            Some((&mut peer_closed, ChannelSide::Left)),
        )
        .await;
        // Drop both ends before releasing the lease guard so the channel close
        // is initiated while the lease is still held and every path frees
        // upstream and permits exactly once.
        drop(stream);
        drop(upstream);
        drop(lease);
    }

    async fn reply_reject<S>(
        &self,
        stream: &mut S,
        code: ServiceRejectCode,
        lease: &TcpLease,
    ) -> Result<(), ()>
    where
        S: AsyncWrite + Unpin,
    {
        let mut cancel = lease.cancel_receiver();
        write_reply(
            stream,
            &NodeMessage::TcpReject(TcpReject { code }),
            self.limits.reply_write_timeout,
            lease.grace_deadline(),
            Some(&mut cancel),
        )
        .await
    }
}

/// Computes the reply write deadline `D_write = min(now + reply_timeout,
/// grace_deadline)`; returns `None` when `D_write <= now` (no write may start).
fn reply_write_deadline(
    now: Instant,
    reply_timeout: Duration,
    grace_deadline: Option<Instant>,
) -> Option<Instant> {
    let base = now + reply_timeout;
    let deadline = match grace_deadline {
        Some(grace) if grace < base => grace,
        _ => base,
    };
    if deadline <= now {
        None
    } else {
        Some(deadline)
    }
}

/// Writes one reply frame bounded by `D_write` and raced against cancel.
///
/// Returns `Err(())` without any write attempt when the write window is closed.
async fn write_reply<S>(
    stream: &mut S,
    message: &NodeMessage,
    reply_timeout: Duration,
    grace_deadline: Option<Instant>,
    mut cancel: Option<&mut watch::Receiver<bool>>,
) -> Result<(), ()>
where
    S: AsyncWrite + Unpin + ?Sized,
{
    if cancel.as_ref().is_some_and(|rx| *rx.borrow()) {
        return Err(());
    }
    let now = Instant::now();
    let Some(deadline) = reply_write_deadline(now, reply_timeout, grace_deadline) else {
        return Err(());
    };
    let write = write_node_message(stream, message);
    tokio::pin!(write);
    tokio::select! {
        biased;
        _ = super::copy::wait_cancel(&mut cancel) => Err(()),
        result = wait_before_deadline(deadline, &mut write) => match result {
            Ok(Ok(())) => Ok(()),
            _ => Err(()),
        },
    }
}

fn find_entry<'a>(
    snapshot: &'a RouteSnapshot,
    entry_id: &str,
) -> Option<(&'a ServiceGroup, &'a ServiceEntry)> {
    snapshot
        .iter_entries()
        .find(|(_, entry)| entry.entry_id == entry_id)
}

/// Resolves the loopback upstream socket address of a `tcp_port` entry.
fn loopback_address(entry: &ServiceEntry) -> Option<SocketAddr> {
    let host = entry.upstream.host();
    let port = entry.upstream.port();
    if let Ok(ip) = host.parse::<IpAddr>() {
        return ip.is_loopback().then(|| SocketAddr::new(ip, port));
    }
    if host.eq_ignore_ascii_case("localhost") {
        return Some(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port));
    }
    None
}

#[cfg(test)]
mod deadline_tests {
    use super::wait_before_deadline;
    use std::sync::{
        Arc,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    };
    use std::task::Poll;
    use std::time::Duration;
    use tokio::time::Instant;

    #[tokio::test]
    async fn expired_deadline_does_not_poll_a_ready_operation() {
        let polled = AtomicBool::new(false);
        let result = wait_before_deadline(Instant::now() - Duration::from_secs(1), async {
            polled.store(true, Ordering::SeqCst);
            7
        })
        .await;
        assert_eq!(result, Err(()));
        assert!(!polled.load(Ordering::SeqCst));
    }

    #[tokio::test]
    async fn resumed_pending_operation_cannot_win_an_expired_deadline() {
        let ready = AtomicBool::new(false);
        let polls = AtomicUsize::new(0);
        let operation = std::future::poll_fn(|_| {
            polls.fetch_add(1, Ordering::SeqCst);
            if ready.load(Ordering::SeqCst) {
                Poll::Ready(7)
            } else {
                Poll::Pending
            }
        });
        let deadline = Instant::now() + Duration::from_secs(1);
        let wait = wait_before_deadline(deadline, operation);
        tokio::pin!(wait);
        std::future::poll_fn(|cx| {
            assert!(wait.as_mut().poll(cx).is_pending());
            Poll::Ready(())
        })
        .await;
        let initial_polls = polls.load(Ordering::SeqCst);
        // Stay in the same runtime poll so its timer driver cannot advance.
        std::thread::sleep(
            deadline.saturating_duration_since(Instant::now()) + Duration::from_millis(10),
        );
        ready.store(true, Ordering::SeqCst);
        assert_eq!(wait.await, Err(()));
        assert_eq!(polls.load(Ordering::SeqCst), initial_polls);
    }

    #[tokio::test]
    async fn deadline_drops_owned_pending_operation_before_returning() {
        struct Dropped(Arc<AtomicBool>);
        impl Drop for Dropped {
            fn drop(&mut self) {
                self.0.store(true, Ordering::SeqCst);
            }
        }
        let dropped = Arc::new(AtomicBool::new(false));
        let guard = Dropped(Arc::clone(&dropped));
        let operation = async move {
            let _guard = guard;
            std::future::pending::<()>().await;
        };
        assert!(
            wait_before_deadline(Instant::now() + Duration::from_millis(10), operation)
                .await
                .is_err()
        );
        assert!(dropped.load(Ordering::SeqCst));
    }

    #[tokio::test]
    async fn operation_before_deadline_returns_its_original_result() {
        assert_eq!(
            wait_before_deadline(Instant::now() + Duration::from_secs(1), async {
                Ok::<_, ()>(7)
            })
            .await,
            Ok(Ok(7))
        );
    }
}
