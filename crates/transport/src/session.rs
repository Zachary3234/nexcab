//! Authenticated transport session and on-demand business streams.

use std::collections::{BTreeMap, VecDeque};
use std::future::Future;
use std::io;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, Weak};
use std::task::{Context, Poll};

use russh::keys::PublicKey;
use russh::{ChannelId, ChannelMsg, ChannelReadHalf, ChannelWriteHalf, Sig};
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::sync::{mpsc, watch};
use tokio::task::JoinHandle;

use crate::TransportError;
use crate::client::ClientHandler;
use crate::connection::ConnectionCloser;
use crate::keys::{node_id_for_public_key, public_key_openssh};

/// Peer identity proven by the SSH authentication of one session.
///
/// The node id is derived from the authenticated SSH public key; callers must
/// treat both values as non-forgeable session context rather than network data.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthenticatedPeer {
    node_id: String,
    public_key_openssh: String,
}

impl AuthenticatedPeer {
    /// Creates an identity from a proven SSH public key.
    pub fn from_public_key(key: &PublicKey) -> Result<Self, TransportError> {
        let public_key_openssh = public_key_openssh(key)?;
        Ok(Self {
            node_id: node_id_for_public_key(key),
            public_key_openssh,
        })
    }

    /// Returns the peer node id (64 lowercase hex characters).
    pub fn node_id(&self) -> &str {
        &self.node_id
    }

    /// Returns the peer public key encoded as one OpenSSH public key line.
    pub fn public_key_openssh(&self) -> &str {
        &self.public_key_openssh
    }
}

/// Maximum number of control-channel data events retained for ordering lookups.
const MAX_CONTROL_DATA_EVENTS: usize = 4096;

/// Packet-order tracker shared by one SSH connection's handler and session.
///
/// The russh handler invokes channel-open and channel-data callbacks in SSH
/// packet order on one event loop. The tracker records that order so the
/// dispatcher can distinguish peer streams opened before the peer's
/// `session.ready` frame from streams opened after it, without relying on
/// task scheduling.
pub(crate) struct StreamOrder {
    next_event: AtomicU64,
    control_channel: Mutex<Option<u32>>,
    control_data: Mutex<VecDeque<(u64, u64)>>,
}

impl StreamOrder {
    pub(crate) fn new() -> Self {
        Self {
            next_event: AtomicU64::new(0),
            control_channel: Mutex::new(None),
            control_data: Mutex::new(VecDeque::new()),
        }
    }

    fn next_seq(&self) -> u64 {
        self.next_event.fetch_add(1, Ordering::SeqCst) + 1
    }

    /// Marks the first opened channel (local or peer) as the control stream.
    pub(crate) fn set_control_channel(&self, id: ChannelId) {
        let mut guard = self.control_channel.lock().expect("stream order");
        if guard.is_none() {
            *guard = Some(u32::from(id));
        }
    }

    /// Records a peer-opened channel and returns its open event sequence.
    pub(crate) fn register_peer_channel(&self, id: ChannelId) -> u64 {
        self.set_control_channel(id);
        self.next_seq()
    }

    /// Records control-channel data bytes in packet order.
    ///
    /// The first channel that delivers data before the control channel id is
    /// known is taken as the control channel. On the dialing side the peer may
    /// send `hello` as soon as the SSH channel-open is confirmed, before the
    /// local `channel_open_session` future resumes and records the local
    /// control channel id; without this the handshake byte offsets would miss
    /// the peer's first data events and Ready-time stream ordering checks
    /// would misclassify legitimate post-Ready streams.
    pub(crate) fn on_data(&self, id: ChannelId, len: usize) {
        if len == 0 {
            return;
        }
        let mut control = self.control_channel.lock().expect("stream order");
        if control.is_none() {
            *control = Some(u32::from(id));
        }
        if *control != Some(u32::from(id)) {
            return;
        }
        drop(control);
        let seq = self.next_seq();
        let mut entries = self.control_data.lock().expect("stream order");
        let total = entries.back().map(|(bytes, _)| *bytes).unwrap_or(0) + len as u64;
        entries.push_back((total, seq));
        while entries.len() > MAX_CONTROL_DATA_EVENTS {
            entries.pop_front();
        }
    }

    /// Returns the event sequence of the control-channel data event that
    /// delivered cumulative byte offset `control_bytes` (1-based).
    fn control_seq_for_offset(&self, control_bytes: u64) -> Option<u64> {
        if control_bytes == 0 {
            return None;
        }
        let entries = self.control_data.lock().expect("stream order");
        if entries
            .back()
            .is_none_or(|(bytes, _)| *bytes < control_bytes)
        {
            return None;
        }
        entries
            .iter()
            .find(|(bytes, _)| *bytes >= control_bytes)
            .map(|(_, seq)| *seq)
    }
}

/// Peer-observed lifecycle state of one SSH channel.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ChannelPeerState {
    /// Neither a half-close nor a full close has been observed from the peer.
    #[default]
    Open,
    /// The peer sent CHANNEL_EOF: no more bytes will arrive from the peer on
    /// this channel, but the reverse direction stays open.
    HalfClosed,
    /// The peer sent CHANNEL_CLOSE or the SSH session ended: the channel is
    /// fully closed in both directions.
    Closed,
}

/// Merges a newly observed peer state into the current state.
///
/// `Closed` is terminal; `HalfClosed` never downgrades to `Open`.
fn merge_channel_state(current: ChannelPeerState, next: ChannelPeerState) -> ChannelPeerState {
    match (current, next) {
        (ChannelPeerState::Closed, _) | (_, ChannelPeerState::Closed) => ChannelPeerState::Closed,
        (_, ChannelPeerState::HalfClosed) => ChannelPeerState::HalfClosed,
        (state, _) => state,
    }
}

/// Maximum number of early EOF/CLOSE events buffered for a channel whose
/// stream object has not been registered yet.
const MAX_PENDING_CHANNEL_EVENTS: usize = 32;
/// Maximum number of recently released channel ids remembered so late
/// callbacks after reclamation are ignored instead of creating new records.
const MAX_RELEASED_CHANNEL_IDS: usize = 128;

/// Per-channel peer state shared by the stream and every watcher of it.
///
/// The record lives exactly as long as at least one `TransportStream` or
/// [`ChannelCloseWatcher`] holds it and is removed from the session registry
/// when the last handle is dropped, so per-session channel tracking stays
/// bounded by the number of live channels.
pub(crate) struct ChannelEntry {
    id: u32,
    state: Mutex<ChannelPeerState>,
    /// Whether a peer CHANNEL_EOF was observed before any full close.
    peer_eof_seen: AtomicBool,
    /// Whether the peer sent a valid same-channel TCP completion marker
    /// (after CHANNEL_EOF and before any full close) for this channel.
    peer_completion_confirmed: AtomicBool,
    version_tx: watch::Sender<u64>,
    registry: Weak<ChannelPeerStates>,
}

impl ChannelEntry {
    fn new(id: u32, initial: ChannelPeerState, registry: Weak<ChannelPeerStates>) -> Self {
        let (version_tx, _version_rx) = watch::channel(0u64);
        let peer_eof_seen = initial == ChannelPeerState::HalfClosed;
        Self {
            id,
            state: Mutex::new(initial),
            peer_eof_seen: AtomicBool::new(peer_eof_seen),
            peer_completion_confirmed: AtomicBool::new(false),
            version_tx,
            registry,
        }
    }

    fn state(&self) -> ChannelPeerState {
        let state = self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        *state
    }

    fn peer_eof_seen(&self) -> bool {
        self.peer_eof_seen.load(Ordering::SeqCst)
    }

    fn peer_completion_confirmed(&self) -> bool {
        self.peer_completion_confirmed.load(Ordering::SeqCst)
    }

    fn upgrade(&self, next: ChannelPeerState) {
        if next == ChannelPeerState::HalfClosed {
            self.peer_eof_seen.store(true, Ordering::SeqCst);
        }
        let changed = {
            let mut state = self
                .state
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            let merged = merge_channel_state(*state, next);
            let changed = merged != *state;
            *state = merged;
            changed
        };
        if changed {
            self.version_tx.send_modify(|version| {
                *version = version.wrapping_add(1);
            });
        }
    }

    #[cfg(test)]
    fn closed_watcher_for_test(self: &Arc<Self>) -> ChannelCloseWatcher {
        ChannelCloseWatcher {
            entry: Arc::clone(self),
        }
    }

    async fn closed(&self) {
        loop {
            let mut version_rx = self.version_tx.subscribe();
            if self.state() == ChannelPeerState::Closed {
                return;
            }
            if version_rx.changed().await.is_err() {
                return;
            }
        }
    }
}

impl Drop for ChannelEntry {
    fn drop(&mut self) {
        if let Some(registry) = self.registry.upgrade() {
            registry.release(self.id);
        }
    }
}

#[derive(Default)]
struct ChannelRegistryState {
    /// Live channels keyed by local channel id (weak; the entry removes itself
    /// from the registry when its last handle drops).
    channels: BTreeMap<u32, Weak<ChannelEntry>>,
    /// Bounded early EOF/CLOSE events for channels not registered yet.
    pending: VecDeque<(u32, ChannelPeerState)>,
    /// Bounded ring of recently reclaimed channel ids: late callbacks for
    /// these are dropped instead of creating new records.
    released: VecDeque<u32>,
    /// Terminal session state set by `close_all`: once the SSH session ended
    /// every channel is closed and late registrations start `Closed`.
    session_closed: bool,
}

/// Session-scoped tracker of peer-observed channel EOF and close events.
///
/// The SSH handler callbacks (`channel_eof`, `channel_close`) record the
/// peer's channel lifecycle here so streams can distinguish a half-close from
/// a full channel close without polling or idle timeouts. Records are
/// reclaimed with the channel lifecycle: an entry disappears when its stream
/// and all watchers are dropped; early callbacks are buffered (bounded) until
/// registration; late callbacks for released ids are ignored.
pub(crate) struct ChannelPeerStates {
    registry: Mutex<ChannelRegistryState>,
}

impl ChannelPeerStates {
    pub(crate) fn new() -> Self {
        Self {
            registry: Mutex::new(ChannelRegistryState::default()),
        }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, ChannelRegistryState> {
        self.registry
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    /// Creates the per-channel record for `channel`, consuming any early
    /// EOF/CLOSE event recorded before registration.
    ///
    /// A disconnected session is terminal: after `close_all` any registered
    /// channel starts `Closed`, so its watchers complete immediately
    /// regardless of whether the early event arrived before or after the
    /// disconnect.
    pub(crate) fn register(self: &Arc<Self>, channel: u32) -> Arc<ChannelEntry> {
        let mut registry = self.lock();
        registry.channels.retain(|_, weak| weak.strong_count() > 0);
        let initial = if registry.session_closed {
            ChannelPeerState::Closed
        } else {
            registry
                .pending
                .iter()
                .position(|(pending_id, _)| *pending_id == channel)
                .and_then(|position| registry.pending.remove(position))
                .map(|(_, state)| state)
                .unwrap_or(ChannelPeerState::Open)
        };
        registry.released.retain(|released| *released != channel);
        // Creating the new entry does not touch the registry and the returned
        // strong reference is never dropped while the lock is held.
        let entry = Arc::new(ChannelEntry::new(channel, initial, Arc::downgrade(self)));
        registry.channels.insert(channel, Arc::downgrade(&entry));
        entry
    }

    pub(crate) fn record_eof(&self, channel: ChannelId) {
        self.record_id(u32::from(channel), ChannelPeerState::HalfClosed);
    }

    pub(crate) fn record_close(&self, channel: ChannelId) {
        self.record_id(u32::from(channel), ChannelPeerState::Closed);
    }

    /// Records a peer same-channel TCP completion marker for `channel`.
    ///
    /// Only an already registered, still-open channel that has already
    /// observed the peer's CHANNEL_EOF can be confirmed. Markers for early
    /// (not yet registered), unknown, released or already closed channels are
    /// dropped without buffering: an early or wrong-channel marker is invalid
    /// and must never confirm a later close.
    pub(crate) fn record_completion(&self, channel: ChannelId) {
        self.record_completion_id(u32::from(channel));
    }

    fn record_completion_id(&self, id: u32) {
        let entry = {
            let registry = self.lock();
            if registry.session_closed {
                return;
            }
            match registry.channels.get(&id).and_then(Weak::upgrade) {
                Some(entry) => entry,
                None => return,
            }
        };
        if entry.state() == ChannelPeerState::Closed || !entry.peer_eof_seen() {
            return;
        }
        entry
            .peer_completion_confirmed
            .store(true, Ordering::SeqCst);
    }

    fn record_id(&self, id: u32, next: ChannelPeerState) {
        // Upgrade the entry and release the registry lock *before* notifying
        // watchers or dropping the local strong reference. Notifying can block
        // on a watcher-side borrow guard, and dropping the last reference runs
        // `ChannelEntry::drop` -> `release`, which takes the registry lock
        // again; doing either under the registry lock would self-deadlock.
        let entry = {
            let mut registry = self.lock();
            if registry.session_closed {
                // Terminal closed state: late events after the session ended
                // change nothing and are not buffered.
                return;
            }
            match registry.channels.get(&id).and_then(Weak::upgrade) {
                Some(entry) => Some(entry),
                None => {
                    if registry.released.contains(&id) {
                        // Late callback for an already reclaimed channel:
                        // ignore so it never resurrects a record.
                    } else if let Some((_, pending_state)) = registry
                        .pending
                        .iter_mut()
                        .find(|(pending_id, _)| *pending_id == id)
                    {
                        *pending_state = merge_channel_state(*pending_state, next);
                    } else {
                        // Early callback: the stream object for this channel is
                        // created a moment after the SSH callback. Keep a
                        // bounded buffer until then.
                        if registry.pending.len() >= MAX_PENDING_CHANNEL_EVENTS {
                            registry.pending.pop_front();
                        }
                        registry.pending.push_back((id, next));
                    }
                    None
                }
            }
        };
        if let Some(entry) = entry {
            // Outside the registry lock: watcher notification may wait on a
            // watcher-side borrow guard and the final drop re-enters only
            // `release` on the now-unlocked registry.
            entry.upgrade(next);
            drop(entry);
        }
    }

    /// Marks the session terminal and every live channel fully closed.
    ///
    /// Buffered early events are dropped; any channel registered after this
    /// point starts `Closed` and its watcher completes immediately.
    pub(crate) fn close_all(self: &Arc<Self>) {
        let entries: Vec<Arc<ChannelEntry>> = {
            let mut registry = self.lock();
            registry.session_closed = true;
            registry.pending.clear();
            registry.released.clear();
            let entries = registry
                .channels
                .values()
                .filter_map(Weak::upgrade)
                .collect::<Vec<_>>();
            registry.channels.retain(|_, weak| weak.strong_count() > 0);
            entries
        };
        // Notify and release outside the registry lock.
        for entry in entries {
            entry.upgrade(ChannelPeerState::Closed);
        }
    }

    fn release(&self, id: u32) {
        let mut registry = self.lock();
        registry.channels.remove(&id);
        if registry.session_closed {
            // Terminal session: late callbacks are already ignored, so the
            // released-id ring is no longer needed.
            return;
        }
        if registry.released.len() >= MAX_RELEASED_CHANNEL_IDS {
            registry.released.pop_front();
        }
        registry.released.push_back(id);
    }

    /// Number of retained channel records: live channel entries plus buffered
    /// early callbacks (diagnostics; returns to zero when no channel lives).
    pub(crate) fn tracked_records(&self) -> usize {
        let registry = self.lock();
        let live = registry
            .channels
            .values()
            .filter(|weak| weak.strong_count() > 0)
            .count();
        live + registry.pending.len()
    }
}

/// Watcher that resolves when the peer fully closes one SSH channel.
///
/// A peer half-close (CHANNEL_EOF) leaves the watcher pending; only a full
/// channel close (CHANNEL_CLOSE or session end) resolves it. The watcher keeps
/// the channel record alive until it is dropped.
#[derive(Clone)]
pub struct ChannelCloseWatcher {
    entry: Arc<ChannelEntry>,
}

impl ChannelCloseWatcher {
    /// Returns whether the peer already fully closed the channel.
    pub fn is_closed(&self) -> bool {
        self.entry.state() == ChannelPeerState::Closed
    }

    /// Current peer-observed state of the channel.
    pub fn peer_state(&self) -> ChannelPeerState {
        self.entry.state()
    }

    /// Returns whether the peer sent CHANNEL_EOF for this channel before any
    /// full close (CHANNEL_CLOSE / session end).
    ///
    /// SSH channel control messages are delivered in packet order and are not
    /// subject to the data receive window, so this stays observable under
    /// sustained data backpressure: a graceful peer always finishes its
    /// outbound direction with EOF before closing, an aborted outbound
    /// direction closes without EOF.
    pub fn peer_eof_seen(&self) -> bool {
        self.entry.peer_eof_seen()
    }

    /// Returns whether the peer sent the negotiated same-channel TCP
    /// completion marker after its CHANNEL_EOF and before any full close.
    ///
    /// Early markers (before the stream was registered or before the peer's
    /// EOF), wrong-channel markers and markers after close never set this.
    pub fn peer_completion_confirmed(&self) -> bool {
        self.entry.peer_completion_confirmed()
    }

    /// Resolves once the peer fully closes the channel.
    pub async fn closed(&self) {
        self.entry.closed().await;
    }
}

impl std::fmt::Debug for ChannelCloseWatcher {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("ChannelCloseWatcher")
            .field("channel", &self.entry.id)
            .field("state", &self.peer_state())
            .finish()
    }
}

/// One bidirectional business stream backed by a single SSH session channel.
///
/// Dropping or closing the stream closes only that channel. Other streams and
/// the SSH session stay usable.
pub struct TransportStream {
    write: StreamWrite,
    inbound: mpsc::Receiver<Inbound>,
    read_task: JoinHandle<()>,
    current: Option<(Vec<u8>, usize)>,
    read_eof: bool,
    write_pending: Option<Pin<Box<dyn Future<Output = io::Result<usize>> + Send + Sync>>>,
    shutdown_pending: Option<Pin<Box<dyn Future<Output = io::Result<()>> + Send + Sync>>>,
    shutdown_done: bool,
    open_event_seq: Option<u64>,
    entry: Arc<ChannelEntry>,
}

/// Bounded transport bridge read queue capacity.
///
/// One queued packet (at most the configured 32 KiB SSH maximum packet size)
/// plus the packet held by the read task while it awaits a free slot bounds
/// the bridge's extra read-side buffering to 64 KiB per direction.
const BRIDGE_INBOUND_CAPACITY: usize = 1;
/// Maximum chunk copied into one pending transport write operation.
const BRIDGE_WRITE_CHUNK: usize = 32 * 1024;
/// Custom SSH signal name used by the SSH-client side as the same-channel
/// TCP completion marker.
pub(crate) const TCP_COMPLETION_SIGNAL: &str = "nexcab-tcp-complete";
/// Reserved SSH exit-status value used by the SSH-server side as the
/// same-channel TCP completion marker ("NCTC").
pub(crate) const TCP_COMPLETION_EXIT_STATUS: u32 = 0x4E43_5443;

enum Inbound {
    Data(Vec<u8>),
    Eof,
}

enum StreamWrite {
    /// Locally we are the SSH client (dialer): completion marker uses the
    /// standard `"signal"` channel request with a reserved custom signal name.
    Client(Arc<ChannelWriteHalf<russh::client::Msg>>),
    /// Locally we are the SSH server (accepted side): completion marker uses
    /// the standard `"exit-status"` channel request with a reserved value.
    Server(Arc<ChannelWriteHalf<russh::server::Msg>>),
}

async fn forward_channel_reads(mut read_half: ChannelReadHalf, tx: mpsc::Sender<Inbound>) {
    loop {
        match read_half.wait().await {
            Some(ChannelMsg::Data { data }) => {
                if tx.send(Inbound::Data(data.to_vec())).await.is_err() {
                    break;
                }
            }
            Some(ChannelMsg::Eof) | Some(ChannelMsg::Close) | None => {
                let _ = tx.send(Inbound::Eof).await;
                break;
            }
            // Window adjustments, completion-marker notifications (recorded by
            // the handler hooks) and other control messages never enter the
            // raw byte stream.
            Some(_) => {}
        }
    }
}

impl TransportStream {
    fn from_split(
        write: StreamWrite,
        read_half: ChannelReadHalf,
        entry: Arc<ChannelEntry>,
        open_event_seq: Option<u64>,
    ) -> Self {
        let (inbound_tx, inbound_rx) = mpsc::channel(BRIDGE_INBOUND_CAPACITY);
        let read_task = tokio::spawn(forward_channel_reads(read_half, inbound_tx));
        Self {
            write,
            inbound: inbound_rx,
            read_task,
            current: None,
            read_eof: false,
            write_pending: None,
            shutdown_pending: None,
            shutdown_done: false,
            open_event_seq,
            entry,
        }
    }

    pub(crate) fn from_client(
        channel: russh::Channel<russh::client::Msg>,
        open_event_seq: Option<u64>,
        states: Arc<ChannelPeerStates>,
    ) -> Self {
        let id = channel.id();
        let entry = states.register(u32::from(id));
        let (read_half, write_half) = channel.split();
        Self::from_split(
            StreamWrite::Client(Arc::new(write_half)),
            read_half,
            entry,
            open_event_seq,
        )
    }

    pub(crate) fn from_server(
        channel: russh::Channel<russh::server::Msg>,
        open_event_seq: Option<u64>,
        states: Arc<ChannelPeerStates>,
    ) -> Self {
        let id = channel.id();
        let entry = states.register(u32::from(id));
        let (read_half, write_half) = channel.split();
        Self::from_split(
            StreamWrite::Server(Arc::new(write_half)),
            read_half,
            entry,
            open_event_seq,
        )
    }

    /// Returns the SSH packet-order sequence when the peer opened this stream.
    ///
    /// Locally opened streams have no open event sequence.
    pub fn open_event_seq(&self) -> Option<u64> {
        self.open_event_seq
    }

    /// Returns a watcher that resolves when the peer fully closes this channel.
    ///
    /// A peer half-close (CHANNEL_EOF) does not resolve it; only CHANNEL_CLOSE
    /// or the end of the SSH session does.
    pub fn closed_watcher(&self) -> ChannelCloseWatcher {
        ChannelCloseWatcher {
            entry: Arc::clone(&self.entry),
        }
    }

    /// Returns whether the peer fully closed this channel.
    pub fn is_closed_by_peer(&self) -> bool {
        self.entry.state() == ChannelPeerState::Closed
    }

    /// Sends the same-channel TCP completion marker to the peer.
    ///
    /// The marker is a standard SSH CHANNEL_REQUEST, never raw channel data:
    /// the SSH client side sends `"signal"` with the reserved custom signal
    /// name, the SSH server side sends `"exit-status"` with the reserved
    /// status code. Callers must only invoke this after the channel write
    /// half completed its EOF shutdown; the request is enqueued on the same
    /// session sender after that EOF and before the stream's CHANNEL_CLOSE.
    /// A send failure is an error so callers treat the tunnel as aborted.
    pub async fn send_completion_marker(&mut self) -> Result<(), TransportError> {
        match &self.write {
            StreamWrite::Client(write_half) => write_half
                .signal(Sig::Custom(TCP_COMPLETION_SIGNAL.to_owned()))
                .await
                .map_err(TransportError::Ssh),
            StreamWrite::Server(write_half) => write_half
                .exit_status(TCP_COMPLETION_EXIT_STATUS)
                .await
                .map_err(TransportError::Ssh),
        }
    }

    fn start_write(
        &self,
        owned: Vec<u8>,
    ) -> Pin<Box<dyn Future<Output = io::Result<usize>> + Send + Sync>> {
        match &self.write {
            StreamWrite::Client(write_half) => {
                let write_half = Arc::clone(write_half);
                Box::pin(async move {
                    let len = owned.len();
                    let mut writer = write_half.make_writer_ext(None);
                    writer.write_all(&owned).await?;
                    Ok(len)
                })
            }
            StreamWrite::Server(write_half) => {
                let write_half = Arc::clone(write_half);
                Box::pin(async move {
                    let len = owned.len();
                    let mut writer = write_half.make_writer_ext(None);
                    writer.write_all(&owned).await?;
                    Ok(len)
                })
            }
        }
    }

    fn start_shutdown(&self) -> Pin<Box<dyn Future<Output = io::Result<()>> + Send + Sync>> {
        match &self.write {
            StreamWrite::Client(write_half) => {
                let write_half = Arc::clone(write_half);
                Box::pin(async move {
                    let mut writer = write_half.make_writer_ext(None);
                    writer.shutdown().await
                })
            }
            StreamWrite::Server(write_half) => {
                let write_half = Arc::clone(write_half);
                Box::pin(async move {
                    let mut writer = write_half.make_writer_ext(None);
                    writer.shutdown().await
                })
            }
        }
    }
}

impl Drop for TransportStream {
    fn drop(&mut self) {
        self.read_task.abort();
        // Close only this channel after every byte/EOF/marker already accepted
        // by the session sender; a pending write future is discarded together
        // with its unaccepted chunk, matching dropping a `ChannelStream`.
        match &self.write {
            StreamWrite::Client(write_half) => {
                let write_half = Arc::clone(write_half);
                tokio::spawn(async move {
                    let _ = write_half.close().await;
                });
            }
            StreamWrite::Server(write_half) => {
                let write_half = Arc::clone(write_half);
                tokio::spawn(async move {
                    let _ = write_half.close().await;
                });
            }
        }
    }
}

impl AsyncRead for TransportStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = &mut *self;
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        loop {
            if let Some((data, mut offset)) = this.current.take() {
                let readable = buf.remaining().min(data.len() - offset);
                buf.put_slice(&data[offset..offset + readable]);
                offset += readable;
                if offset < data.len() {
                    this.current = Some((data, offset));
                }
                return Poll::Ready(Ok(()));
            }
            if this.read_eof {
                return Poll::Ready(Ok(()));
            }
            match this.inbound.poll_recv(cx) {
                Poll::Ready(Some(Inbound::Data(data))) => {
                    this.current = Some((data, 0));
                }
                Poll::Ready(Some(Inbound::Eof)) | Poll::Ready(None) => {
                    this.read_eof = true;
                    return Poll::Ready(Ok(()));
                }
                Poll::Pending => return Poll::Pending,
            }
        }
    }
}

impl AsyncWrite for TransportStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<Result<usize, io::Error>> {
        let this = &mut *self;
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        if this.write_pending.is_none() {
            let len = buf.len().min(BRIDGE_WRITE_CHUNK);
            let owned = buf[..len].to_vec();
            this.write_pending = Some(this.start_write(owned));
        }
        let result = match this.write_pending.as_mut() {
            Some(future) => match future.as_mut().poll(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(result) => result,
            },
            None => unreachable!("pending write future was just created"),
        };
        this.write_pending = None;
        Poll::Ready(result)
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<Result<(), io::Error>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Result<(), io::Error>> {
        let this = &mut *self;
        if this.shutdown_done {
            return Poll::Ready(Ok(()));
        }
        // A shutdown must never overtake a pending data write.
        if let Some(future) = this.write_pending.as_mut() {
            match future.as_mut().poll(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Ok(_)) => {
                    this.write_pending = None;
                }
                Poll::Ready(Err(error)) => {
                    this.write_pending = None;
                    return Poll::Ready(Err(error));
                }
            }
        }
        if this.shutdown_pending.is_none() {
            this.shutdown_pending = Some(this.start_shutdown());
        }
        let result = match this.shutdown_pending.as_mut() {
            Some(future) => match future.as_mut().poll(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(result) => result,
            },
            None => unreachable!("pending shutdown future was just created"),
        };
        this.shutdown_pending = None;
        if result.is_ok() {
            this.shutdown_done = true;
        }
        Poll::Ready(result)
    }
}

pub(crate) enum SessionHandle {
    Client(russh::client::Handle<ClientHandler>),
    Server(russh::server::Handle),
}

/// An authenticated SSH session that carries on-demand streams in both directions.
///
/// Dropping the session shuts down the underlying TCP connection so the peer
/// observes EOF and the SSH session task exits.
pub struct TransportSession {
    handle: SessionHandle,
    incoming: mpsc::Receiver<TransportStream>,
    deferred: VecDeque<TransportStream>,
    server_closed: Option<watch::Receiver<bool>>,
    closer: ConnectionCloser,
    peer: AuthenticatedPeer,
    order: Arc<StreamOrder>,
    states: Arc<ChannelPeerStates>,
}

impl Drop for TransportSession {
    fn drop(&mut self) {
        self.closer.shutdown();
    }
}

impl TransportSession {
    pub(crate) fn new(
        handle: SessionHandle,
        incoming: mpsc::Receiver<TransportStream>,
        server_closed: Option<watch::Receiver<bool>>,
        closer: ConnectionCloser,
        peer: AuthenticatedPeer,
        order: Arc<StreamOrder>,
        states: Arc<ChannelPeerStates>,
    ) -> Self {
        Self {
            handle,
            incoming,
            deferred: VecDeque::new(),
            server_closed,
            closer,
            peer,
            order,
            states,
        }
    }

    /// Returns the peer identity proven by the SSH session authentication.
    pub fn peer(&self) -> &AuthenticatedPeer {
        &self.peer
    }

    /// Number of retained per-channel tracking records for this session.
    ///
    /// Records are reclaimed with the channel lifecycle; when no stream or
    /// watcher lives this returns zero (diagnostics and tests).
    pub fn tracked_channel_records(&self) -> usize {
        self.states.tracked_records()
    }

    /// Returns `true` once the SSH session has ended.
    pub fn is_closed(&self) -> bool {
        match &self.handle {
            SessionHandle::Client(handle) => handle.is_closed(),
            SessionHandle::Server(_) => self
                .server_closed
                .as_ref()
                .is_none_or(|closed| *closed.borrow()),
        }
    }

    /// Opens a new business stream towards the peer on this session.
    ///
    /// This works from either side of the session: the active dialer and the
    /// passive listener both open SSH `session` channels directly.
    pub async fn open_stream(&self) -> Result<TransportStream, TransportError> {
        match &self.handle {
            SessionHandle::Client(handle) => {
                let channel = handle
                    .channel_open_session()
                    .await
                    .map_err(TransportError::Ssh)?;
                self.order.set_control_channel(channel.id());
                Ok(TransportStream::from_client(
                    channel,
                    None,
                    Arc::clone(&self.states),
                ))
            }
            SessionHandle::Server(handle) => {
                let channel = handle
                    .channel_open_session()
                    .await
                    .map_err(TransportError::Ssh)?;
                self.order.set_control_channel(channel.id());
                Ok(TransportStream::from_server(
                    channel,
                    None,
                    Arc::clone(&self.states),
                ))
            }
        }
    }

    /// Waits for the next business stream opened by the peer.
    ///
    /// Returns `None` once the session ended and no queued stream remains.
    pub async fn accept_stream(&mut self) -> Option<TransportStream> {
        if let Some(stream) = self.deferred.pop_front() {
            return Some(stream);
        }
        self.incoming.recv().await
    }

    /// Returns a queued peer-opened stream without waiting, if one is pending.
    pub fn try_accept_stream(&mut self) -> Option<TransportStream> {
        if let Some(stream) = self.deferred.pop_front() {
            return Some(stream);
        }
        self.incoming.try_recv().ok()
    }

    /// Closes peer-opened streams whose channel-open was processed before the
    /// control-channel data event that delivered `control_bytes_read` bytes.
    ///
    /// This uses SSH packet order: a stream opened before the peer sent its
    /// `session.ready` frame is a handshake violation and is closed; streams
    /// opened after that boundary stay queued for Ready classification even if
    /// they arrive before the dispatcher drains the queue. Returns the number
    /// of closed violating streams.
    pub async fn close_streams_opened_before_ready_control_bytes(
        &mut self,
        control_bytes_read: u64,
    ) -> usize {
        let ready_seq = self.order.control_seq_for_offset(control_bytes_read);
        let mut closed = 0usize;
        loop {
            let Some(mut stream) = self.try_accept_stream() else {
                break;
            };
            let violation = match (stream.open_event_seq(), ready_seq) {
                (Some(open_seq), Some(ready_seq)) => open_seq < ready_seq,
                _ => true,
            };
            if violation {
                let _ = stream.shutdown().await;
                closed += 1;
            } else {
                self.deferred.push_front(stream);
                break;
            }
        }
        closed
    }

    /// Sends an SSH disconnect for this session, keeping the value alive.
    pub async fn disconnect(&self) -> Result<(), TransportError> {
        match &self.handle {
            SessionHandle::Client(handle) => handle
                .disconnect(
                    russh::Disconnect::ByApplication,
                    "nexcab session closed",
                    "en",
                )
                .await
                .map_err(TransportError::Ssh),
            SessionHandle::Server(handle) => handle
                .disconnect(
                    russh::Disconnect::ByApplication,
                    "nexcab session closed".to_owned(),
                    "en".to_owned(),
                )
                .await
                .map_err(TransportError::Ssh),
        }
    }

    /// Sends an SSH disconnect for this session.
    pub async fn close(self) -> Result<(), TransportError> {
        self.disconnect().await
    }
}

#[cfg(test)]
mod tests {
    use super::{
        ChannelCloseWatcher, ChannelEntry, ChannelPeerState, ChannelPeerStates,
        MAX_PENDING_CHANNEL_EVENTS,
    };
    use std::sync::mpsc;
    use std::sync::{Arc, Barrier};
    use std::time::{Duration, Instant};

    #[test]
    fn peer_eof_before_close_is_recorded_separately_from_abrupt_close() {
        // EOF then close: peer_eof_seen true even though state is terminal
        // Closed.
        let states = Arc::new(ChannelPeerStates::new());
        let entry = states.register(1);
        let watcher = ChannelCloseWatcher {
            entry: Arc::clone(&entry),
        };
        assert!(!watcher.peer_eof_seen());
        states.record_id(1, ChannelPeerState::HalfClosed);
        assert!(watcher.peer_eof_seen());
        states.record_id(1, ChannelPeerState::Closed);
        assert_eq!(watcher.peer_state(), ChannelPeerState::Closed);
        assert!(
            watcher.peer_eof_seen(),
            "EOF recorded before a graceful close must stay observable"
        );
        drop(watcher);
        drop(entry);
        assert_eq!(states.tracked_records(), 0);

        // Close without EOF: abrupt close leaves peer_eof_seen false.
        let states = Arc::new(ChannelPeerStates::new());
        let entry = states.register(2);
        let watcher = ChannelCloseWatcher {
            entry: Arc::clone(&entry),
        };
        states.record_id(2, ChannelPeerState::Closed);
        assert_eq!(watcher.peer_state(), ChannelPeerState::Closed);
        assert!(!watcher.peer_eof_seen());
        drop(watcher);
        drop(entry);
        assert_eq!(states.tracked_records(), 0);

        // Session end (close_all) is not a peer EOF.
        let states = Arc::new(ChannelPeerStates::new());
        let entry = states.register(3);
        let watcher = ChannelCloseWatcher {
            entry: Arc::clone(&entry),
        };
        states.close_all();
        assert!(watcher.is_closed());
        assert!(!watcher.peer_eof_seen());
        drop(watcher);
        drop(entry);
        assert_eq!(states.tracked_records(), 0);
    }

    #[test]
    fn early_callbacks_are_consumed_on_registration_and_records_reclaim() {
        let states = Arc::new(ChannelPeerStates::new());
        // Early EOF/CLOSE arrives before the stream object is registered.
        states.record_id(7, ChannelPeerState::Closed);
        assert_eq!(states.tracked_records(), 1);
        let entry = states.register(7);
        assert_eq!(entry.state(), ChannelPeerState::Closed);
        // The pending record was consumed into the live entry.
        assert_eq!(states.tracked_records(), 1);
        drop(entry);
        assert_eq!(states.tracked_records(), 0);
    }

    #[test]
    fn late_callbacks_after_release_are_ignored_and_do_not_resurrect_records() {
        let states = Arc::new(ChannelPeerStates::new());
        let entry = states.register(9);
        drop(entry);
        assert_eq!(states.tracked_records(), 0);
        states.record_id(9, ChannelPeerState::HalfClosed);
        states.record_id(9, ChannelPeerState::Closed);
        assert_eq!(states.tracked_records(), 0);
    }

    #[test]
    fn live_watcher_keeps_record_until_dropped() {
        let states = Arc::new(ChannelPeerStates::new());
        let entry = states.register(11);
        let watcher = ChannelCloseWatcher {
            entry: Arc::clone(&entry),
        };
        drop(entry);
        assert_eq!(states.tracked_records(), 1);
        assert_eq!(watcher.peer_state(), ChannelPeerState::Open);
        // A close observed by the registry still reaches the watcher.
        states.record_id(11, ChannelPeerState::Closed);
        assert!(watcher.is_closed());
        drop(watcher);
        assert_eq!(states.tracked_records(), 0);
    }

    #[test]
    fn unknown_early_callbacks_are_bounded() {
        let states = Arc::new(ChannelPeerStates::new());
        for id in 0..500u32 {
            states.record_id(id, ChannelPeerState::HalfClosed);
        }
        assert_eq!(states.tracked_records(), MAX_PENDING_CHANNEL_EVENTS);
        assert!(states.tracked_records() <= MAX_PENDING_CHANNEL_EVENTS);
        // Session end clears buffered early events.
        states.close_all();
        assert_eq!(states.tracked_records(), 0);
    }

    fn callback_with_last_reference_release(next: ChannelPeerState) {
        let states = Arc::new(ChannelPeerStates::new());
        let entry: Arc<ChannelEntry> = states.register(1);
        let watcher = ChannelCloseWatcher {
            entry: Arc::clone(&entry),
        };
        // Hold a read borrow on the channel version watch so the callback
        // blocks inside watcher notification after upgrading the weak entry.
        let version_rx = entry.version_tx.subscribe();
        let borrow_guard = version_rx.borrow();
        let (done_tx, done_rx) = mpsc::channel();
        let thread_states = Arc::clone(&states);
        let handle = std::thread::spawn(move || {
            thread_states.record_id(1, next);
            let _ = done_tx.send(());
        });
        // entry + watcher + callback's local strong reference = 3.
        let deadline = Instant::now() + Duration::from_secs(2);
        while Arc::strong_count(&entry) < 3 {
            assert!(
                Instant::now() < deadline,
                "callback did not upgrade the entry"
            );
            std::thread::sleep(Duration::from_millis(1));
        }
        // Release every external reference while the callback is paused so its
        // local strong reference is the last one alive.
        drop(watcher);
        drop(entry);
        drop(borrow_guard);
        done_rx
            .recv_timeout(Duration::from_secs(1))
            .expect("close callback must return without self-deadlock");
        handle.join().expect("callback thread join");
        assert_eq!(states.tracked_records(), 0);
    }

    #[test]
    fn close_callback_with_last_reference_release_returns_and_reclaims() {
        callback_with_last_reference_release(ChannelPeerState::Closed);
    }

    #[test]
    fn eof_callback_with_last_reference_release_returns_and_reclaims() {
        callback_with_last_reference_release(ChannelPeerState::HalfClosed);
    }

    #[test]
    fn disconnect_terminal_state_is_irreversible_in_both_orders() {
        // Order A: early close event -> disconnect -> late register.
        let states = Arc::new(ChannelPeerStates::new());
        states.record_id(1, ChannelPeerState::Closed);
        states.close_all();
        let entry = states.register(1);
        assert_eq!(entry.state(), ChannelPeerState::Closed);
        let watcher = ChannelCloseWatcher {
            entry: Arc::clone(&entry),
        };
        assert!(watcher.is_closed());
        drop(watcher);
        drop(entry);
        assert_eq!(states.tracked_records(), 0);

        // Order B: disconnect first -> event after disconnect -> late register.
        let states = Arc::new(ChannelPeerStates::new());
        states.close_all();
        states.record_id(2, ChannelPeerState::HalfClosed);
        let entry = states.register(2);
        assert_eq!(
            entry.state(),
            ChannelPeerState::Closed,
            "late register after disconnect must start Closed"
        );
        let watcher = ChannelCloseWatcher {
            entry: Arc::clone(&entry),
        };
        assert!(watcher.is_closed());
        drop(watcher);
        drop(entry);
        assert_eq!(states.tracked_records(), 0);

        // Order C: live entry before disconnect stays terminal Closed; further
        // events cannot reopen or downgrade it.
        let states = Arc::new(ChannelPeerStates::new());
        let entry = states.register(3);
        states.close_all();
        assert_eq!(entry.state(), ChannelPeerState::Closed);
        states.record_id(3, ChannelPeerState::HalfClosed);
        assert_eq!(entry.state(), ChannelPeerState::Closed);
        drop(entry);
        assert_eq!(states.tracked_records(), 0);
    }

    #[tokio::test]
    async fn disconnect_then_late_register_watcher_completes_immediately() {
        let states = Arc::new(ChannelPeerStates::new());
        states.close_all();
        let entry = states.register(7);
        assert_eq!(entry.state(), ChannelPeerState::Closed);
        let watcher = ChannelCloseWatcher {
            entry: Arc::clone(&entry),
        };
        tokio::time::timeout(Duration::from_millis(100), watcher.closed())
            .await
            .expect("watcher must complete immediately after disconnect");
        drop(watcher);
        drop(entry);
        assert_eq!(states.tracked_records(), 0);
    }

    #[test]
    fn register_and_close_all_are_terminal_in_both_concurrent_orders() {
        for _ in 0..50 {
            let states = Arc::new(ChannelPeerStates::new());
            let barrier = Arc::new(Barrier::new(2));
            let register_states = Arc::clone(&states);
            let register_barrier = Arc::clone(&barrier);
            let registrar = std::thread::spawn(move || {
                register_barrier.wait();
                register_states.register(11)
            });
            let close_states = Arc::clone(&states);
            let close_barrier = Arc::clone(&barrier);
            let closer = std::thread::spawn(move || {
                close_barrier.wait();
                close_states.close_all();
            });
            let entry = registrar.join().expect("registrar join");
            closer.join().expect("closer join");
            assert_eq!(
                entry.state(),
                ChannelPeerState::Closed,
                "register racing with disconnect must still start Closed"
            );
            let watcher = ChannelCloseWatcher {
                entry: Arc::clone(&entry),
            };
            assert!(watcher.is_closed());
            drop(watcher);
            drop(entry);
            assert_eq!(states.tracked_records(), 0);
        }
    }

    #[test]
    fn close_all_marks_live_entries_closed_once() {
        let states = Arc::new(ChannelPeerStates::new());
        let first = states.register(1);
        let second = states.register(2);
        let watcher = first.closed_watcher_for_test();
        states.close_all();
        assert!(second.state() == ChannelPeerState::Closed);
        assert!(watcher.is_closed());
        drop(first);
        drop(second);
        drop(watcher);
        assert_eq!(states.tracked_records(), 0);
    }

    #[test]
    fn completion_marker_requires_registered_channel_peer_eof_and_open_state() {
        let states = Arc::new(ChannelPeerStates::new());
        // Early marker before stream registration is dropped, not buffered.
        states.record_completion_id(5);
        let entry = states.register(5);
        let watcher = ChannelCloseWatcher {
            entry: Arc::clone(&entry),
        };
        assert!(!watcher.peer_completion_confirmed());
        // Marker before the peer EOF is ignored.
        states.record_completion_id(5);
        assert!(!watcher.peer_completion_confirmed());
        // Marker on a different channel never confirms this channel.
        let other = states.register(6);
        let other_watcher = ChannelCloseWatcher {
            entry: Arc::clone(&other),
        };
        states.record_id(6, ChannelPeerState::HalfClosed);
        states.record_completion_id(6);
        assert!(other_watcher.peer_completion_confirmed());
        assert!(!watcher.peer_completion_confirmed());
        // After peer EOF, a marker on this channel confirms it; CLOSE keeps it
        // observable while closed state stays terminal.
        states.record_id(5, ChannelPeerState::HalfClosed);
        states.record_completion_id(5);
        assert!(watcher.peer_completion_confirmed());
        states.record_id(5, ChannelPeerState::Closed);
        assert!(watcher.peer_completion_confirmed());
        // A marker after CLOSE is ignored and does not change the flag (test
        // on a channel closed without marker first).
        let late = states.register(7);
        let late_watcher = ChannelCloseWatcher {
            entry: Arc::clone(&late),
        };
        states.record_id(7, ChannelPeerState::HalfClosed);
        states.record_id(7, ChannelPeerState::Closed);
        states.record_completion_id(7);
        assert!(!late_watcher.peer_completion_confirmed());
        // Marker after release is ignored and does not resurrect a record.
        drop(other_watcher);
        drop(other);
        let tracked_before = states.tracked_records();
        states.record_completion_id(6);
        assert_eq!(states.tracked_records(), tracked_before);
        // Session end is terminal: markers after disconnect are dropped.
        states.close_all();
        states.record_completion_id(5);
        assert!(!watcher.is_closed() || watcher.peer_completion_confirmed());
        drop(watcher);
        drop(entry);
        drop(late_watcher);
        drop(late);
    }
}
