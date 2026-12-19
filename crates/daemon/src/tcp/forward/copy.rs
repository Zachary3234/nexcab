//! Bounded bidirectional byte copy for established TCP forwarding channels.
//!
//! Each direction owns one fixed application buffer of at most
//! [`super::DEFAULT_TCP_BUFFER_BYTES`] bytes and only issues the next read
//! after the previous chunk was fully written. A blocked write therefore stops
//! reading from the source (backpressure) instead of buffering without bound,
//! dropping or reordering bytes.
//!
//! Half-close is preserved: a clean EOF in one direction shuts down only the
//! peer's write half (transport write-half shutdown propagating FIN/EOF) and
//! stops that direction; the reverse direction keeps copying until it reaches
//! EOF too. Errors and forced cancellation end both directions and close both
//! ends.
//!
//! Close semantics do not rely on progress heuristics or timers:
//! - A peer that finishes its outbound direction cleanly always emits
//!   CHANNEL_EOF after its last data byte before the channel closes; an
//!   aborted outbound direction closes without EOF. SSH channel control
//!   messages are delivered in packet order and are not subject to the data
//!   receive window, so this stays observable under backpressure.
//! - The entry side (`ChannelSide::Right`) is the graceful closer: it closes
//!   the channel only after both of its directions completed (after draining
//!   all received bytes to its local sink at whatever pace the sink reads).
//!   The owner side (`ChannelSide::Left`) therefore never closes a channel
//!   while the entry is still copying in the graceful flow: any peer close the
//!   entry observes while still running is an owner abort and stops both
//!   directions immediately.
//! - The entry side sends the negotiated same-channel completion marker only
//!   after the bidirectional copy returned `Completed` (both directions
//!   succeeded and all channel-to-local bytes were drained to the local sink)
//!   and before dropping the channel; a marker send failure is treated as an
//!   abort. Any aborted path closes the channel without sending the marker.
//! - On the owner side a peer close is graceful only when **three** facts
//!   hold: the peer sent EOF before closing (`peer_eof_seen`), the owner's own
//!   channel write half actually completed its `shutdown` (its EOF was really
//!   sent), and the peer's completion marker was confirmed for this channel
//!   after its EOF and before closing (never an early or wrong-channel
//!   marker). Only then does the channel-to-upstream direction drain already
//!   delivered bytes without any time bound. Any other owner close (missing
//!   EOF, missing local EOF, or missing confirmation) fails closed as an
//!   abort and stops both directions immediately. When the owner itself
//!   completes both directions gracefully it keeps the channel open until the
//!   entry closes it (the entry is the closer), releasing only afterwards.

use std::future::Future;
use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use nexcab_transport::ChannelCloseWatcher;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::watch;

use super::budget::DEFAULT_TCP_BUFFER_BYTES;

/// Byte stream handled by the TCP forwarding engine.
///
/// Plain TCP/duplex streams have no peer channel-close signal; SSH business
/// channels expose one so a full peer channel close can be told apart from a
/// unidirectional half-close without idle timeouts.
pub trait ForwardStream: AsyncRead + AsyncWrite + Unpin + Send + 'static {
    /// Returns a watcher resolving when the peer fully closes the channel.
    ///
    /// `None` for streams without a distinguishable full-close signal.
    fn peer_closed_watcher(&self) -> Option<ChannelCloseWatcher> {
        None
    }
}

impl ForwardStream for tokio::net::TcpStream {}

impl ForwardStream for tokio::io::DuplexStream {}

impl ForwardStream for nexcab_transport::TransportStream {
    fn peer_closed_watcher(&self) -> Option<ChannelCloseWatcher> {
        Some(self.closed_watcher())
    }
}

/// Which copy side is the SSH channel the [`PeerClosedSignal`] describes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChannelSide {
    /// `left` stream of the copy is the SSH channel.
    Left,
    /// `right` stream of the copy is the SSH channel.
    Right,
}

/// Whether the peer sent CHANNEL_EOF on the channel before fully closing it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PeerCloseKind {
    /// The peer half-closed its outbound direction (EOF) before closing: the
    /// graceful close path of a peer that finished sending all its data.
    AfterPeerEof,
    /// The channel closed without a prior peer EOF: an aborted outbound
    /// direction (forced cancel, channel drop, session end).
    WithoutPeerEof,
}

/// Whether an owner-side peer close is a graceful completion.
///
/// Graceful requires all three facts: the peer sent CHANNEL_EOF before
/// closing, the owner's own channel write half actually completed its
/// shutdown (its EOF was sent), and the peer sent the negotiated same-channel
/// completion marker after its EOF and before closing. EOF facts alone are
/// ambiguous (an entry aborted mid-drain after both sides sent EOF looks
/// identical to a completed copy); only the marker proves the entry finished
/// copying both directions and draining to its local sink without aborting.
/// Any missing fact fails closed as an abort.
pub(super) fn owner_close_is_graceful(
    kind: Option<PeerCloseKind>,
    local_channel_eof_sent: bool,
    peer_completion_confirmed: bool,
) -> bool {
    kind == Some(PeerCloseKind::AfterPeerEof) && local_channel_eof_sent && peer_completion_confirmed
}

/// Reusable signal resolving once the peer fully closed a forwarding channel.
///
/// A peer half-close (SSH CHANNEL_EOF) never resolves it; only a full channel
/// close does. `wait()` can be polled from several `select!` stages of one
/// connection (dial, reply, copy) and stays resolved after the first fire;
/// `close_kind()` then reports whether the peer had sent EOF before closing.
pub struct PeerClosedSignal {
    future: Option<Pin<Box<dyn Future<Output = PeerCloseKind> + Send>>>,
    fired: bool,
    kind: Option<PeerCloseKind>,
    watcher: Option<ChannelCloseWatcher>,
    completion_confirmed: bool,
}

impl PeerClosedSignal {
    /// A signal that never fires (streams without a full-close signal).
    pub fn never() -> Self {
        Self {
            future: None,
            fired: false,
            kind: None,
            watcher: None,
            completion_confirmed: false,
        }
    }

    /// Builds a signal from an optional peer channel-close watcher.
    pub fn from_watcher(watcher: Option<ChannelCloseWatcher>) -> Self {
        match watcher {
            Some(watcher) => {
                let wait_watcher = watcher.clone();
                Self {
                    future: Some(Box::pin(async move {
                        wait_watcher.closed().await;
                        if wait_watcher.peer_eof_seen() {
                            PeerCloseKind::AfterPeerEof
                        } else {
                            PeerCloseKind::WithoutPeerEof
                        }
                    })),
                    fired: false,
                    kind: None,
                    watcher: Some(watcher),
                    completion_confirmed: false,
                }
            }
            None => Self::never(),
        }
    }

    /// Builds a signal from an arbitrary future and close kind (unit tests).
    ///
    /// The synthetic signal represents a peer whose completion marker was
    /// already confirmed for an EOF close.
    #[cfg(test)]
    pub(super) fn from_future(
        kind: PeerCloseKind,
        future: Pin<Box<dyn Future<Output = ()> + Send>>,
    ) -> Self {
        Self::from_future_with_completion(kind, kind == PeerCloseKind::AfterPeerEof, future)
    }

    /// Builds a signal from an arbitrary future, close kind and explicit
    /// completion-marker confirmation flag (unit tests).
    #[cfg(test)]
    pub(super) fn from_future_with_completion(
        kind: PeerCloseKind,
        completion_confirmed: bool,
        future: Pin<Box<dyn Future<Output = ()> + Send>>,
    ) -> Self {
        Self {
            future: Some(Box::pin(async move {
                future.await;
                kind
            })),
            fired: false,
            kind: None,
            watcher: None,
            completion_confirmed,
        }
    }

    /// Returns whether the peer already fully closed the channel.
    pub fn is_fired(&self) -> bool {
        self.fired
    }

    /// Returns whether this signal can ever fire (a watcher or test future
    /// exists). `never()` signals cannot fire and waiters must not block on
    /// them.
    pub fn is_expected(&self) -> bool {
        self.future.is_some()
    }

    /// Peer-close kind observed when the signal fired.
    pub fn close_kind(&self) -> Option<PeerCloseKind> {
        self.kind
    }

    /// Whether the peer completion marker was confirmed for this channel.
    pub fn peer_completion_confirmed(&self) -> bool {
        self.watcher.as_ref().map_or(
            self.completion_confirmed,
            ChannelCloseWatcher::peer_completion_confirmed,
        )
    }

    /// Resolves once the peer fully closed the channel.
    ///
    /// Never resolves while no watcher exists or while the channel is only
    /// half-closed.
    pub async fn wait(&mut self) {
        if self.fired {
            return;
        }
        match self.future.as_mut() {
            Some(future) => {
                let kind = future.as_mut().await;
                self.kind = Some(kind);
                self.fired = true;
            }
            None => std::future::pending::<()>().await,
        }
    }
}

impl std::fmt::Debug for PeerClosedSignal {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("PeerClosedSignal")
            .field("fired", &self.fired)
            .field("kind", &self.kind)
            .finish_non_exhaustive()
    }
}

async fn wait_peer_closed(peer_closed: &mut Option<(&mut PeerClosedSignal, ChannelSide)>) {
    match peer_closed.as_mut() {
        Some((signal, _)) => signal.wait().await,
        None => std::future::pending::<()>().await,
    }
}

/// Waits until the cancellation watch is set to `true`.
///
/// `None` never resolves so the select branch stays disabled.
pub(super) async fn wait_cancel(cancel: &mut Option<&mut watch::Receiver<bool>>) {
    match cancel.as_deref_mut() {
        Some(receiver) => {
            wait_cancel_receiver(receiver).await;
        }
        None => std::future::pending::<()>().await,
    }
}

/// Waits until the cancellation watch is set to `true`.
pub(super) async fn wait_cancel_receiver(cancel: &mut watch::Receiver<bool>) {
    loop {
        let cancelled = {
            let value = cancel.borrow();
            *value
        };
        if cancelled {
            return;
        }
        if cancel.changed().await.is_err() {
            // The sender belongs to the live lease / tunnel guard; dropping it
            // without a cancel signal only happens when the guard is gone, so
            // there is nothing left to wait for.
            std::future::pending::<()>().await;
        }
    }
}

/// Outcome of one bounded bidirectional copy.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CopyOutcome {
    /// Both directions reached EOF and closed their peer write halves.
    Completed {
        /// Bytes copied from `left` to `right`.
        left_to_right: u64,
        /// Bytes copied from `right` to `left`.
        right_to_left: u64,
    },
    /// A forced cancellation signal stopped the copy.
    Cancelled {
        /// Bytes copied from `left` to `right` before cancellation.
        left_to_right: u64,
        /// Bytes copied from `right` to `left`.
        right_to_left: u64,
    },
    /// A read/write error or an aborting peer close stopped the copy.
    Failed {
        /// Bytes copied from `left` to `right` before the error.
        left_to_right: u64,
        /// Bytes copied from `right` to `left` before the error.
        right_to_left: u64,
    },
}

/// Bounded bidirectional copy of `left` and `right`.
///
/// When both ends are dropped on return the underlying streams are closed.
/// `cancel` is polled with priority so a forced cancel closes both ends
/// promptly even while a write is blocked on backpressure.
///
/// `peer_closed` resolves only when the peer fully closed the SSH channel (not
/// on a unidirectional half-close) and reports whether the peer had sent EOF
/// before closing. The close handling follows the role-based graceful close
/// protocol described in the module documentation: no progress heuristics and
/// no timers are used, the channel-to-upstream drain after a graceful peer
/// close is unbounded, and every aborting peer close stops the affected
/// directions immediately.
///
/// The per-direction buffer is clamped to `1..=64 KiB` (`DEFAULT_TCP_BUFFER_BYTES`).
pub async fn copy_bidirectional_guarded<A, B>(
    left: A,
    right: B,
    buffer_bytes: usize,
    mut cancel: Option<&mut watch::Receiver<bool>>,
    mut peer_closed: Option<(&mut PeerClosedSignal, ChannelSide)>,
) -> CopyOutcome
where
    A: AsyncRead + AsyncWrite + Unpin,
    B: AsyncRead + AsyncWrite + Unpin,
{
    // Upper bound enforced here as well as in `TcpLimits`: one direction never
    // buffers more than R7's 64 KiB regardless of caller input.
    let buffer_bytes = buffer_bytes.clamp(1, DEFAULT_TCP_BUFFER_BYTES);
    if cancel.as_ref().is_some_and(|rx| *rx.borrow()) {
        return CopyOutcome::Cancelled {
            left_to_right: 0,
            right_to_left: 0,
        };
    }
    let (mut left_read, mut left_write) = tokio::io::split(left);
    let (mut right_read, mut right_write) = tokio::io::split(right);
    let mut left_to_right = 0u64;
    let mut right_to_left = 0u64;
    let mut left_done = false;
    let mut right_done = false;
    let mut abort_forward = false;
    let mut abort_backward = false;
    let mut peer_closed_handled = false;
    let mut aborted = false;
    let channel_side = peer_closed.as_ref().map(|(_, side)| *side);
    // Set by the copy direction that writes into the SSH channel side, right
    // after its `shutdown()` completed: proves the local CHANNEL_EOF was
    // actually sent (independent of when the loop records direction
    // completion, and immune to a close callback racing with that completion).
    let local_channel_eof_sent = Arc::new(AtomicBool::new(false));
    let (forward_eof, backward_eof) = match channel_side {
        // Channel is the left stream: the backward direction writes into it.
        Some(ChannelSide::Left) => (None, Some(Arc::clone(&local_channel_eof_sent))),
        // Channel is the right stream: the forward direction writes into it.
        Some(ChannelSide::Right) => (Some(Arc::clone(&local_channel_eof_sent)), None),
        None => (None, None),
    };
    let forward = copy_direction(&mut left_read, &mut right_write, buffer_bytes, forward_eof);
    let backward = copy_direction(&mut right_read, &mut left_write, buffer_bytes, backward_eof);
    tokio::pin!(forward);
    tokio::pin!(backward);
    loop {
        if (left_done || abort_forward) && (right_done || abort_backward) {
            // Graceful completion of the owner side: the entry is the
            // designated closer, so the owner keeps the channel and its lease
            // alive until the entry closes after finishing its own drain.
            if !aborted {
                if let Some((signal, ChannelSide::Left)) = peer_closed.as_mut() {
                    if signal.is_expected() && !signal.is_fired() {
                        let cancelled = tokio::select! {
                            biased;
                            _ = wait_cancel(&mut cancel) => true,
                            _ = signal.wait() => false,
                        };
                        if cancelled {
                            return CopyOutcome::Cancelled {
                                left_to_right,
                                right_to_left,
                            };
                        }
                    }
                }
            }
            return if aborted {
                CopyOutcome::Failed {
                    left_to_right,
                    right_to_left,
                }
            } else {
                CopyOutcome::Completed {
                    left_to_right,
                    right_to_left,
                }
            };
        }
        enum Step {
            Cancel,
            PeerClosed,
            Forward(io::Result<u64>),
            Backward(io::Result<u64>),
        }
        let step = {
            let peer_closed_branch = wait_peer_closed(&mut peer_closed);
            tokio::pin!(peer_closed_branch);
            tokio::select! {
                biased;
                _ = wait_cancel(&mut cancel) => Step::Cancel,
                _ = &mut peer_closed_branch, if !peer_closed_handled => Step::PeerClosed,
                result = &mut forward, if !left_done && !abort_forward => Step::Forward(result),
                result = &mut backward, if !right_done && !abort_backward => Step::Backward(result),
            }
        };
        match step {
            Step::Cancel => {
                return CopyOutcome::Cancelled {
                    left_to_right,
                    right_to_left,
                };
            }
            Step::PeerClosed => {
                peer_closed_handled = true;
                let (kind, completion_confirmed) = match peer_closed.as_ref() {
                    Some((signal, _)) => (signal.close_kind(), signal.peer_completion_confirmed()),
                    None => (None, false),
                };
                match channel_side {
                    // Entry side: the owner never closes a channel first in the
                    // graceful flow (it waits for the entry closer), so a peer
                    // close observed here while still copying is an owner abort
                    // and stops both directions immediately.
                    Some(ChannelSide::Right) => {
                        if !left_done {
                            abort_forward = true;
                        }
                        if !right_done {
                            abort_backward = true;
                        }
                        aborted = true;
                    }
                    // Owner side: graceful only when the peer sent EOF *and*
                    // this side actually sent its own channel EOF. Then stop
                    // writing into the closed channel at once and let the
                    // channel-to-upstream direction drain already delivered
                    // bytes without any time bound. Otherwise the close is an
                    // abort (e.g. the entry aborted after its EOF while the
                    // owner had not finished its own outbound direction) and
                    // stops both directions immediately.
                    Some(ChannelSide::Left) => {
                        let local_eof_sent = local_channel_eof_sent.load(Ordering::SeqCst);
                        if !owner_close_is_graceful(kind, local_eof_sent, completion_confirmed) {
                            if !right_done {
                                abort_backward = true;
                            }
                            if !left_done {
                                abort_forward = true;
                            }
                            aborted = true;
                        }
                        // Graceful: the backward direction has actually sent
                        // its channel EOF shutdown (it completes normally), and
                        // the channel-to-upstream direction keeps draining
                        // already delivered bytes without any time bound.
                    }
                    None => {
                        if !left_done {
                            abort_forward = true;
                        }
                        if !right_done {
                            abort_backward = true;
                        }
                        aborted = true;
                    }
                }
            }
            Step::Forward(Ok(bytes)) => {
                left_done = true;
                left_to_right = bytes;
            }
            Step::Backward(Ok(bytes)) => {
                right_done = true;
                right_to_left = bytes;
            }
            Step::Forward(Err(_)) | Step::Backward(Err(_)) => {
                return CopyOutcome::Failed {
                    left_to_right,
                    right_to_left,
                };
            }
        }
    }
}

async fn copy_direction<R, W>(
    reader: &mut R,
    writer: &mut W,
    buffer_bytes: usize,
    eof_sent: Option<Arc<AtomicBool>>,
) -> io::Result<u64>
where
    R: AsyncRead + Unpin + ?Sized,
    W: AsyncWrite + Unpin + ?Sized,
{
    let mut buffer = vec![0u8; buffer_bytes];
    let mut total = 0u64;
    loop {
        let read = reader.read(&mut buffer).await?;
        if read == 0 {
            // Clean EOF in this direction: propagate the half-close and stop
            // only this direction; the reverse direction keeps transferring.
            writer.shutdown().await?;
            if let Some(flag) = eof_sent {
                // The outbound half-close completed: the local EOF is really
                // on the wire (shutdown awaited), not inferred from whichever
                // task branch gets scheduled first.
                flag.store(true, Ordering::SeqCst);
            }
            return Ok(total);
        }
        writer.write_all(&buffer[..read]).await?;
        writer.flush().await?;
        total += read as u64;
    }
}
