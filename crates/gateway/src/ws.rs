//! Local WebSocket data plane for the gateway (CAB-008/CAB-014, P5).
//!
//! This module is the single production route for WebSocket upgrades on
//! locally registered `http_path` services, per the frozen P5 wire contract:
//! a controlled HTTP/1.1 `Upgrade` transaction with a one-shot authorized
//! business flow and bounded transparent bidirectional forwarding. A WebSocket
//! session is the special terminal state of one HTTP transaction: the gateway
//! never implements a full frame protocol here, it validates the handshake,
//! commits the `101` only after the upstream `101` is verified, and then
//! relays raw bytes in both directions through fixed per-direction buffers.
//!
//! Wiring (verified by the W0 isolated prototype):
//! - the server connection is driven with `http1::Builder::serve_connection`
//!   plus `Connection::with_upgrades()`; the service extracts the upgrade IO
//!   handle with `hyper::upgrade::on(&mut req)` before returning the `101`;
//! - hyper hands the connection IO (including pre-read bytes beyond the
//!   handshake head) to the relay through `hyper::upgrade::Upgraded`;
//! - the upstream side uses `client::conn::http1` with `with_upgrades()` and
//!   the same `upgrade::on` handoff;
//! - the gateway connection IO stack (preflight reader, response writers)
//!   switches to transparent tunnel mode once the upgrade is committed, so
//!   relayed bytes are never head-validated or response-observed.
//!
//! Failure mapping (frozen contract): illegal handshake candidate 400,
//! Origin/policy denial 403, entry without WebSocket enabled 501, bad or
//! mismatched upstream `101` 502, handshake deadline 504, session admission
//! over the concurrent-session bound 503. After a committed `101` only
//! WebSocket bytes travel on the connection; no second HTTP response is ever
//! appended.

use std::collections::BTreeMap;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use base64ct::{Base64, Encoding};
use hyper::body::Incoming;
use hyper::header::{HeaderMap, HeaderValue};
use hyper::upgrade::Upgraded;
use hyper::{Method, Request, Response, StatusCode, Uri, Version};
use hyper_util::rt::TokioIo;
use nexcab_core::WebSocketPolicy;
use sha1::{Digest, Sha1};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::watch;

use crate::http::{BoxBody, RequestMeta, empty_body, full_body};
use crate::mapping::{GatewayResolution, ServiceRoute, route_request};
use crate::remote::RemoteStream;
use crate::server::{connection_tokens_hyper, is_hop_by_hop_lower};
use crate::tls::{UpstreamStream, connect_https_upstream};
use crate::trust::TrustLoader;

/// RFC 6455 magic GUID concatenated with the client key before hashing.
const WS_GUID: &[u8] = b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11";

/// Maximum accepted `Sec-WebSocket-Key` header length in bytes.
const MAX_WS_KEY_BYTES: usize = 256;
/// Maximum number of client-offered subprotocols accepted from one request.
const MAX_WS_PROTOCOLS: usize = 64;

/// Per-direction copy buffer of the bounded relay. The buffer is allocated
/// once per session and never grows with message size, so in-flight bytes
/// stay bounded regardless of payload size. The final production value is
/// subject to the main-contract implementation gate; this is a bounded first
/// version value (same as the W0 prototype measurement).
pub const WS_RELAY_BUFFER_BYTES: usize = 16 * 1024;

/// Default bound on simultaneously live WebSocket sessions per gateway.
/// WebSocket business flows never enter the upstream connection pool (zero
/// borrow, zero return); they are bounded only by this independent session
/// admission plus the handshake/no-progress/close limits below.
pub const DEFAULT_MAX_CONCURRENT_WS_SESSIONS: usize = 64;

/// Deadline covering the upstream dial, upgrade request send, and `101`
/// validation. Expiry maps to 504.
///
/// This is the independent WebSocket handshake limit of the frozen contract
/// (W0 §6: WS sessions are bounded only by their own in-flight/handshake/
/// no-progress/close limits). It is deliberately distinct from the owner
/// node-connect deadline (5 s, `DEFAULT_CONNECT_TIMEOUT` in the daemon
/// invocation budget) that governs plain owner upstream connects: the two
/// limits serve different transactions and are not interchangeable.
pub const WS_UPSTREAM_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);

/// Per-session no-progress deadline: if neither relay direction moves bytes
/// within this window the session is torn down. Slow or stalled clients are
/// never waited on indefinitely.
pub const WS_NO_PROGRESS_TIMEOUT: Duration = Duration::from_secs(60);

/// Bound on the teardown close phase (copy drain plus best-effort Close).
/// A stalled peer must not hold the teardown open past this budget.
pub const WS_CLOSE_BUDGET: Duration = Duration::from_secs(2);

/// Best-effort courtesy Close frame emitted to the client when the gateway
/// tears a session down for stop or no-progress: opcode `0x8` (Close), FIN
/// set, unmasked (server-to-client), length 2, status code 1001 (Going
/// Away). Reserved status code 1006 is never sent on the wire. The gateway
/// does not promise a compliant Close; the frame is written best-effort
/// within [`WS_CLOSE_BUDGET`].
const WS_CLOSE_GOING_AWAY: [u8; 4] = [0x88, 0x02, 0x03, 0xE9];

/// Computes the `Sec-WebSocket-Accept` value for a client key.
///
/// `base64(sha1(key || GUID))` per RFC 6455 §1.3.
pub fn websocket_accept(key: &str) -> String {
    let mut hasher = Sha1::new();
    hasher.update(key.as_bytes());
    hasher.update(WS_GUID);
    let digest = hasher.finalize();
    Base64::encode_string(digest.as_slice())
}

/// Parsed parameters of a client WebSocket upgrade request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WsHandshake {
    /// Client `Sec-WebSocket-Key` (used to compute the accept value).
    pub key: String,
    /// Client-offered subprotocols in request order.
    pub protocols: Vec<String>,
    /// `Origin` header value when exactly one Origin was sent.
    pub origin: Option<String>,
    /// Whether the request carried no `Origin` header at all.
    pub missing_origin: bool,
}

/// Rejection of a client WebSocket upgrade request before any upstream dial.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WsRequestRejection {
    /// The request is not a legal HTTP/1.1 WebSocket `GET`.
    BadRequest,
    /// The client offered a WebSocket extension (first version forbids them).
    ExtensionDenied,
}

impl WsRequestRejection {
    /// Maps the rejection to the gateway HTTP status.
    pub fn status(self) -> StatusCode {
        match self {
            Self::BadRequest | Self::ExtensionDenied => StatusCode::BAD_REQUEST,
        }
    }
}

/// Policy rejection of a WebSocket handshake after routing matched.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WsPolicyRejection {
    /// The entry does not have WebSocket enabled.
    NotEnabled,
    /// The Origin is present but not in the configured allow list.
    OriginDenied,
    /// The request carried no Origin and the service forbids missing Origin.
    MissingOriginDenied,
}

impl WsPolicyRejection {
    /// Maps the rejection to the gateway HTTP status.
    pub fn status(self) -> StatusCode {
        match self {
            Self::NotEnabled => StatusCode::NOT_IMPLEMENTED,
            Self::OriginDenied | Self::MissingOriginDenied => StatusCode::FORBIDDEN,
        }
    }
}

fn header_name(name: &'static str) -> hyper::header::HeaderName {
    hyper::header::HeaderName::from_static(name)
}

fn connection_tokens(headers: &HeaderMap) -> Vec<String> {
    let mut tokens = Vec::new();
    for value in headers.get_all(hyper::header::CONNECTION) {
        if let Ok(text) = value.to_str() {
            for token in text.split(',') {
                let token = token.trim().to_ascii_lowercase();
                if !token.is_empty() {
                    tokens.push(token);
                }
            }
        }
    }
    tokens
}

fn header_str<'h>(headers: &'h HeaderMap, name: &hyper::header::HeaderName) -> Option<&'h str> {
    headers.get(name).and_then(|value| value.to_str().ok())
}

/// Parses one `Sec-WebSocket-Protocol` list into ordered tokens.
fn parse_protocol_list(value: &str) -> Option<Vec<String>> {
    let mut protocols = Vec::new();
    for token in value.split(',') {
        let token = token.trim();
        if token.is_empty() {
            return None;
        }
        if !token
            .bytes()
            .all(|byte| (0x21..0x7f).contains(&byte) && byte != b' ')
        {
            return None;
        }
        protocols.push(token.to_owned());
        if protocols.len() > MAX_WS_PROTOCOLS {
            return None;
        }
    }
    Some(protocols)
}

/// Validates the client key is base64 of exactly 16 bytes.
fn valid_ws_key(key: &str) -> bool {
    if key.is_empty() || key.len() > MAX_WS_KEY_BYTES {
        return false;
    }
    let mut decoded = [0u8; 16];
    matches!(Base64::decode(key.as_bytes(), &mut decoded), Ok(bytes) if bytes.len() == 16)
}

/// Validates a client request is a legal HTTP/1.1 WebSocket `GET` upgrade and
/// extracts the handshake parameters.
///
/// Enforces the first-version rules: `GET` only (never `CONNECT`), HTTP/1.1
/// only, `Connection: Upgrade` + `Upgrade: websocket`,
/// `Sec-WebSocket-Version: 13`, a valid `Sec-WebSocket-Key`, no
/// `Sec-WebSocket-Extensions`, at most one `Origin`, and well-formed ordered
/// subprotocol lists.
pub fn parse_ws_handshake(
    method: Method,
    version: Version,
    headers: &HeaderMap,
) -> Result<WsHandshake, WsRequestRejection> {
    if method != Method::GET || version != Version::HTTP_11 {
        return Err(WsRequestRejection::BadRequest);
    }
    let tokens = connection_tokens(headers);
    if !tokens.iter().any(|token| token == "upgrade") {
        return Err(WsRequestRejection::BadRequest);
    }
    let upgrade = header_name("upgrade");
    let websocket_upgrade = header_str(headers, &upgrade)
        .map(|value| value.trim().eq_ignore_ascii_case("websocket"))
        .unwrap_or(false);
    if !websocket_upgrade {
        return Err(WsRequestRejection::BadRequest);
    }
    let version = header_name("sec-websocket-version");
    let version_ok = header_str(headers, &version)
        .map(|value| value.trim() == "13")
        .unwrap_or(false);
    if !version_ok {
        return Err(WsRequestRejection::BadRequest);
    }
    let key_header = header_name("sec-websocket-key");
    let key = header_str(headers, &key_header)
        .unwrap_or("")
        .trim()
        .to_owned();
    if !valid_ws_key(&key) {
        return Err(WsRequestRejection::BadRequest);
    }
    let extensions = header_name("sec-websocket-extensions");
    if headers.contains_key(extensions) {
        return Err(WsRequestRejection::ExtensionDenied);
    }
    let protocol_header = header_name("sec-websocket-protocol");
    let protocols = {
        let mut parsed = Vec::new();
        for value in headers.get_all(protocol_header) {
            let text = value.to_str().map_err(|_| WsRequestRejection::BadRequest)?;
            let list = parse_protocol_list(text).ok_or(WsRequestRejection::BadRequest)?;
            parsed.extend(list);
            if parsed.len() > MAX_WS_PROTOCOLS {
                return Err(WsRequestRejection::BadRequest);
            }
        }
        parsed
    };
    let origin_header = header_name("origin");
    let mut origin_values = Vec::new();
    for value in headers.get_all(origin_header) {
        let text = value.to_str().map_err(|_| WsRequestRejection::BadRequest)?;
        origin_values.push(text.to_owned());
    }
    let (origin, missing_origin) = match origin_values.len() {
        0 => (None, true),
        1 => (Some(origin_values[0].clone()), false),
        // Duplicate Origin headers are malformed.
        _ => return Err(WsRequestRejection::BadRequest),
    };
    Ok(WsHandshake {
        key,
        protocols,
        origin,
        missing_origin,
    })
}

/// Evaluates the frozen Origin/subprotocol policy for a matched entry.
///
/// Origin rules: an exact configured `scheme://host[:port]` match is required;
/// `null`, malformed, and cross-origin values are denied. A request without an
/// Origin is allowed only when the service explicitly permits missing Origin
/// (the default denies anonymous local handshakes without Origin). The
/// subprotocol allow list constrains what the upstream may select; the
/// selection itself is validated against the upstream `101`.
pub fn evaluate_ws_policy(
    handshake: &WsHandshake,
    policy: Option<&WebSocketPolicy>,
) -> Result<(), WsPolicyRejection> {
    let Some(policy) = policy else {
        return Err(WsPolicyRejection::NotEnabled);
    };
    if handshake.missing_origin {
        if policy.allow_missing_origin {
            return Ok(());
        }
        return Err(WsPolicyRejection::MissingOriginDenied);
    }
    let origin = handshake.origin.as_deref().unwrap_or_default();
    if origin.eq_ignore_ascii_case("null") {
        return Err(WsPolicyRejection::OriginDenied);
    }
    if policy
        .allowed_origins
        .iter()
        .any(|allowed| allowed == origin)
    {
        return Ok(());
    }
    Err(WsPolicyRejection::OriginDenied)
}

/// Builds the client-facing `101 Switching Protocols` header set.
pub(crate) fn client_101_headers(
    key: &str,
    selected_subprotocol: Option<&str>,
) -> Vec<(&'static str, String)> {
    let mut headers = vec![
        ("Upgrade", "websocket".to_owned()),
        ("Connection", "Upgrade".to_owned()),
        ("Sec-WebSocket-Accept", websocket_accept(key)),
    ];
    if let Some(protocol) = selected_subprotocol {
        headers.push(("Sec-WebSocket-Protocol", protocol.to_owned()));
    }
    headers
}

/// Response extension marking a committed WebSocket `101`.
///
/// The connection service wrapper switches the per-connection IO stack to
/// transparent tunnel mode when it sees this marker, before Hyper writes the
/// `101` head.
#[derive(Debug, Clone)]
pub(crate) struct WsUpgradeCommitted;

/// Resource limits for the local WebSocket data plane.
///
/// All values are fixed first-version bounded values; the final production
/// numbers are subject to the main-contract implementation gate (裁决 D).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WsLimits {
    /// Maximum simultaneously live WebSocket sessions (handshake plus
    /// in-flight); sessions beyond this bound are rejected with 503 without
    /// dialing the upstream.
    pub max_concurrent_sessions: usize,
    /// Deadline covering upstream dial, upgrade request, and `101`
    /// validation; expiry maps to 504.
    pub handshake_timeout: Duration,
    /// Per-session no-progress deadline; a session with no bytes moved in
    /// either direction within this window is torn down.
    pub no_progress_timeout: Duration,
    /// Bound on the teardown close phase (copy drain plus best-effort
    /// Close frame).
    pub close_budget: Duration,
}

impl Default for WsLimits {
    fn default() -> Self {
        Self {
            max_concurrent_sessions: DEFAULT_MAX_CONCURRENT_WS_SESSIONS,
            handshake_timeout: WS_UPSTREAM_HANDSHAKE_TIMEOUT,
            no_progress_timeout: WS_NO_PROGRESS_TIMEOUT,
            close_budget: WS_CLOSE_BUDGET,
        }
    }
}

/// Admission control for concurrent WebSocket sessions.
///
/// WebSocket business flows never enter the upstream connection pool (zero
/// borrow, zero return per the frozen contract); this admission counter is
/// their only concurrency bound. The handshake and the whole relay session
/// hold one admission slot; the slot is released when the relay task ends.
///
/// The daemon shares one instance per node for cross-node WebSocket
/// sessions (owner-side admission checks the bound before sending
/// `service.accept {upgrade}`); the gateway server uses one for its local
/// and entry-side cross-node sessions.
pub struct WsAdmission {
    /// Limits in force for sessions admitted by this instance.
    pub limits: WsLimits,
    active: AtomicUsize,
}

impl WsAdmission {
    /// Creates an admission controller with the given limits.
    pub fn new(limits: WsLimits) -> Arc<Self> {
        Arc::new(Self {
            limits,
            active: AtomicUsize::new(0),
        })
    }

    /// Acquires one session slot, or returns `None` when the bound is
    /// reached (the caller maps this to 503 without dialing).
    pub fn try_acquire(self: &Arc<Self>) -> Option<WsSessionGuard> {
        let current = self.active.fetch_add(1, Ordering::SeqCst);
        if current + 1 > self.limits.max_concurrent_sessions {
            self.active.fetch_sub(1, Ordering::SeqCst);
            return None;
        }
        Some(WsSessionGuard {
            admission: Arc::clone(self),
        })
    }

    /// Returns the current number of live WebSocket sessions.
    pub fn active_sessions(&self) -> usize {
        self.active.load(Ordering::SeqCst)
    }
}

/// RAII guard holding one WebSocket admission slot; releases it on drop
/// (relay task end, handshake failure, or panic unwinding).
pub struct WsSessionGuard {
    admission: Arc<WsAdmission>,
}

impl Drop for WsSessionGuard {
    fn drop(&mut self) {
        self.admission.active.fetch_sub(1, Ordering::SeqCst);
    }
}

/// Per-entry live session close senders, keyed by `(group_id, entry_id)`.
type WsEntrySenders = BTreeMap<(String, String), Vec<watch::Sender<bool>>>;

/// Live local WebSocket sessions keyed by their registered route entry
/// (`group_id`, `entry_id`).
///
/// The daemon attaches one table per node to the service registry: a
/// registry commit that removes, disables, privatizes, or withdraws the
/// WebSocket policy of an entry closes exactly the sessions routed through
/// it (frozen contract 裁决 D: service remove/disable/privatize must close
/// both ends). Each registered session owns one external close handle; the
/// relay task (or an in-flight handshake) holds the deregistration handle
/// and drops it at its end. Closing signals every handle of the entry and
/// never blocks: the relay then tears both directions down within its
/// close budget like any other gateway-initiated trigger, and the dropped
/// registration releases the table slot.
pub struct WsEntrySessions {
    inner: Mutex<WsEntrySenders>,
}

impl WsEntrySessions {
    /// Creates an empty session table.
    pub fn new() -> Arc<Self> {
        Arc::new(Self {
            inner: Mutex::new(BTreeMap::new()),
        })
    }

    /// Registers one live session for a route entry and returns the
    /// deregistration handle plus the receiver the session waits on.
    ///
    /// Callers register after policy admission and before the upstream
    /// dial, so a concurrent registry commit cancels even a handshake in
    /// flight. The receiver resolves only on an explicit close signal.
    pub fn register(
        self: &Arc<Self>,
        group_id: &str,
        entry_id: &str,
    ) -> (WsSessionRegistration, watch::Receiver<bool>) {
        let (tx, rx) = watch::channel(false);
        let key = (group_id.to_owned(), entry_id.to_owned());
        {
            let mut inner = self
                .inner
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            inner.entry(key.clone()).or_default().push(tx.clone());
        }
        (
            WsSessionRegistration {
                sessions: Arc::clone(self),
                key,
                tx,
            },
            rx,
        )
    }

    /// Returns the route entries with at least one live session, in
    /// deterministic order.
    pub fn active_entries(&self) -> Vec<(String, String)> {
        let inner = self
            .inner
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        inner.keys().cloned().collect()
    }

    /// Signals cancellation to every live session of one route entry.
    ///
    /// Idempotent when no session matches. The handles stay registered
    /// until their sessions end; the signal only wakes the waiters, so a
    /// stalled relay never holds up the registry commit.
    pub fn close_entry(&self, group_id: &str, entry_id: &str) {
        let key = (group_id.to_owned(), entry_id.to_owned());
        let senders = match self.inner.lock() {
            Ok(inner) => inner.get(&key).cloned().unwrap_or_default(),
            Err(poisoned) => poisoned.into_inner().get(&key).cloned().unwrap_or_default(),
        };
        for sender in senders {
            // `send_replace` wakes receivers even before any subscription
            // exists and never blocks.
            sender.send_replace(true);
        }
    }
}

/// Deregistration handle for one live session in a [`WsEntrySessions`
/// table; dropping it removes the session's close handle from the table
/// (relay task end, handshake failure, or panic unwinding).
pub struct WsSessionRegistration {
    sessions: Arc<WsEntrySessions>,
    key: (String, String),
    tx: watch::Sender<bool>,
}

impl Drop for WsSessionRegistration {
    fn drop(&mut self) {
        let mut inner = self
            .sessions
            .inner
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if let Some(handles) = inner.get_mut(&self.key) {
            handles.retain(|sender| !sender.same_channel(&self.tx));
            if handles.is_empty() {
                inner.remove(&self.key);
            }
        }
    }
}

/// Cooperative cancellation primitive built on `tokio::sync::watch`, so the
/// relay needs no dependency beyond the pinned tokio `sync` feature.
///
/// Dropping every clone is treated as cancellation: blocked copies must not
/// hang forever when their owner disappears. (W0 prototype pattern.)
#[derive(Clone)]
pub(crate) struct Cancel {
    tx: watch::Sender<bool>,
}

impl Cancel {
    /// Creates an uncancelled token.
    pub(crate) fn new() -> Self {
        let (tx, _) = watch::channel(false);
        Self { tx }
    }

    /// Signals cancellation to every listener.
    ///
    /// Uses `send_replace` so the value is updated even when no receiver has
    /// subscribed yet (a later subscriber then observes the cancellation
    /// immediately; `send` would skip the update at zero receivers).
    pub(crate) fn cancel(&self) {
        self.tx.send_replace(true);
    }

    /// Resolves when `cancel()` is called or every clone is dropped.
    pub(crate) async fn cancelled(&self) {
        let mut rx = self.tx.subscribe();
        loop {
            if *rx.borrow_and_update() {
                return;
            }
            if rx.changed().await.is_err() {
                return;
            }
        }
    }
}

/// Adapts a hyper `upgrade::Upgraded` IO to tokio's `AsyncRead`/`AsyncWrite`
/// so the relay can use tokio extension methods on it.
///
/// `Upgraded` implements hyper's own `rt::Read`/`rt::Write` traits, not the
/// tokio ones, so a bridge is required (W0 prototype pattern). The read
/// bridge initializes the tokio buffer's unfilled region, lets hyper fill
/// part of it, and advances the tokio cursor by exactly the number of bytes
/// hyper reports as filled; the safety invariant of `ReadBuf::advance`
/// therefore holds.
pub(crate) struct UpgradedAsTokio {
    inner: Upgraded,
}

impl UpgradedAsTokio {
    /// Wraps an upgraded IO.
    pub(crate) fn new(inner: Upgraded) -> Self {
        Self { inner }
    }
}

impl AsyncRead for UpgradedAsTokio {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        // Initialize the unfilled region so hyper may write into it, then
        // build a hyper ReadBuf over exactly that region.
        let unfilled = buf.initialize_unfilled();
        let mut hyper_buf = hyper::rt::ReadBuf::new(unfilled);
        let cursor = hyper_buf.unfilled();
        match hyper::rt::Read::poll_read(std::pin::Pin::new(&mut self.inner), cx, cursor) {
            std::task::Poll::Ready(Ok(())) => {
                let filled = hyper_buf.filled().len();
                // `initialize_unfilled` initialized the whole region and hyper
                // advanced its cursor by exactly `filled` bytes into it, so
                // those bytes are initialized (tokio's `advance` is safe).
                buf.advance(filled);
                std::task::Poll::Ready(Ok(()))
            }
            std::task::Poll::Ready(Err(err)) => std::task::Poll::Ready(Err(err)),
            std::task::Poll::Pending => std::task::Poll::Pending,
        }
    }
}

impl AsyncWrite for UpgradedAsTokio {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<io::Result<usize>> {
        hyper::rt::Write::poll_write(std::pin::Pin::new(&mut self.inner), cx, buf)
    }

    fn poll_flush(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        hyper::rt::Write::poll_flush(std::pin::Pin::new(&mut self.inner), cx)
    }

    fn poll_shutdown(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        hyper::rt::Write::poll_shutdown(std::pin::Pin::new(&mut self.inner), cx)
    }
}

/// Shared timestamp of the last observed relay progress (either direction).
pub(crate) struct ProgressClock {
    last: Mutex<Instant>,
}

impl ProgressClock {
    /// Creates a clock started at now.
    pub(crate) fn new() -> Self {
        Self {
            last: Mutex::new(Instant::now()),
        }
    }

    /// Records progress at now.
    pub(crate) fn touch(&self) {
        let mut last = self
            .last
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        *last = Instant::now();
    }

    /// Returns how long it has been since the last observed progress.
    pub(crate) fn idle_for(&self) -> Duration {
        self.last
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .elapsed()
    }
}

/// Copies `reader` into `writer` through one fixed buffer, aborting promptly
/// on cancellation and recording progress. Returns the number of payload
/// bytes copied before the copy ended (EOF, cancellation, or error).
///
/// The buffer is allocated once per call and never grows with payload size,
/// which is the boundedness property of the relay. A zero-length write is
/// treated as an error rather than spinning. EOF on the reader propagates a
/// graceful half-close on the writer direction. (W0 prototype pattern with
/// the zero-write hardening.)
pub(crate) async fn copy_bounded<R, W>(
    mut reader: R,
    mut writer: W,
    buffer: usize,
    cancel: &Cancel,
    progress: &ProgressClock,
) -> io::Result<u64>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let mut buf = vec![0u8; buffer];
    let mut total = 0u64;
    loop {
        let n = tokio::select! {
            biased;
            _ = cancel.cancelled() => return Ok(total),
            res = reader.read(&mut buf) => res?,
        };
        if n == 0 {
            // Peer closed: propagate a graceful half-close.
            let _ = writer.shutdown().await;
            return Ok(total);
        }
        progress.touch();
        total += n as u64;
        let mut offset = 0usize;
        while offset < n {
            let written = tokio::select! {
                biased;
                _ = cancel.cancelled() => return Ok(total),
                res = writer.write(&buf[offset..n]) => res?,
            };
            if written == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::WriteZero,
                    "zero-length write on relay direction",
                ));
            }
            progress.touch();
            offset += written;
        }
    }
}

/// Failure of the upstream WebSocket handshake.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum WsUpstreamFailure {
    /// The upstream did not return a valid, matching `101` (502).
    BadUpstream,
    /// The upstream connection or I/O failed (502).
    UpstreamIo,
    /// The upstream handshake deadline expired (504).
    Deadline,
}

/// One established upstream WebSocket session.
struct UpstreamWsSession {
    /// The upstream byte stream positioned after the validated `101`,
    /// including any bytes hyper pre-read beyond the `101` head.
    upgraded: Upgraded,
    /// Subprotocol selected by the upstream, if any.
    selected_subprotocol: Option<String>,
}

/// Per-connection WebSocket server context handed to the request handler.
///
/// Cloned per request; a committed relay keeps its own clone of the stop
/// watch (the relay outlives the connection task after the upgrade handoff).
#[derive(Clone)]
pub(crate) struct WsServerContext {
    /// Connection stop watch; a committed relay cancels on it.
    stop: watch::Receiver<bool>,
    /// WebSocket admission (limits plus the concurrent-session counter).
    admission: Arc<WsAdmission>,
    /// Live-session table keyed by route entry (registry-close hook).
    sessions: Arc<WsEntrySessions>,
    /// Bounded OS trust pool shared with the server's HTTPS forwarding
    /// path. WebSocket upstream dials reuse the https dial semantics
    /// (W0 §6): `route.tls` entries dial via `connect_https_upstream`
    /// through this pool (OS CA trust included).
    trust: Arc<TrustLoader>,
}

impl WsServerContext {
    /// Creates the per-connection context.
    pub(crate) fn new(
        stop: watch::Receiver<bool>,
        admission: Arc<WsAdmission>,
        sessions: Arc<WsEntrySessions>,
        trust: Arc<TrustLoader>,
    ) -> Self {
        Self {
            stop,
            admission,
            sessions,
            trust,
        }
    }

    /// Runs one WebSocket upgrade candidate for a routed local service.
    pub(crate) async fn handle_upgrade(
        &self,
        request: Request<Incoming>,
        route: ServiceRoute,
    ) -> Response<BoxBody> {
        handle_local_ws_upgrade(
            request,
            route,
            self.stop.clone(),
            Arc::clone(&self.admission),
            Arc::clone(&self.sessions),
            &self.trust,
        )
        .await
    }

    /// Tries to acquire one cross-node WebSocket session slot before any
    /// business stream opens; `None` means the bound is reached (503).
    pub(crate) fn try_acquire_remote_ws_session(&self) -> Option<WsSessionGuard> {
        self.admission.try_acquire()
    }

    /// Runs one cross-node WebSocket upgrade candidate on the entry node:
    /// the owner stream is already admitted (`service.accept
    /// {upgrade:"websocket"}` seen by the router), so this forwards the
    /// client handshake, validates the owner `101`, and relays bytes.
    pub(crate) async fn handle_remote_upgrade(
        &self,
        request: Request<Incoming>,
        stream: Box<dyn RemoteStream>,
        target: String,
        host_fallback: String,
        guard: WsSessionGuard,
    ) -> Response<BoxBody> {
        handle_remote_ws_upgrade(
            request,
            stream,
            target,
            host_fallback,
            self.stop.clone(),
            Arc::clone(&self.admission),
            guard,
        )
        .await
    }
}

/// Returns whether a routed request carries an explicit WebSocket upgrade
/// intent (`Upgrade: websocket`). Other upgrade mechanisms (for example
/// `h2c`) keep the existing plain-proxy behavior unchanged.
pub(crate) fn is_ws_upgrade_candidate(request: &Request<Incoming>) -> bool {
    request
        .headers()
        .get(hyper::header::UPGRADE)
        .and_then(|value| value.to_str().ok())
        .map(|value| value.trim().eq_ignore_ascii_case("websocket"))
        .unwrap_or(false)
}

/// Handles one WebSocket upgrade candidate for a locally registered service.
///
/// Order (frozen contract): illegal handshake candidate 400; entry without
/// WebSocket enabled 501; Origin/policy denial 403; admission over bound 503;
/// upstream dial/`101` failure 502; handshake deadline 504. The `101` is
/// committed to the client only after the upstream `101` is fully validated;
/// the relay task then owns both upgraded IOs until the session ends.
pub(crate) async fn handle_local_ws_upgrade(
    mut request: Request<Incoming>,
    route: ServiceRoute,
    stop: watch::Receiver<bool>,
    admission: Arc<WsAdmission>,
    sessions: Arc<WsEntrySessions>,
    trust: &TrustLoader,
) -> Response<BoxBody> {
    // The dispatcher inserts the OnUpgrade handle into the REQUEST head when
    // the request carries an Upgrade mechanism; extract it before returning
    // any 101 (a dropped handle on an error path cancels the upgrade).
    let on_upgrade = hyper::upgrade::on(&mut request);

    let handshake = match parse_ws_handshake(
        request.method().clone(),
        request.version(),
        request.headers(),
    ) {
        Ok(handshake) => handshake,
        Err(_) => {
            return ws_error_response(StatusCode::BAD_REQUEST, b"invalid websocket handshake\n");
        }
    };

    let Some(policy) = route.ws.as_ref() else {
        return ws_error_response(
            StatusCode::NOT_IMPLEMENTED,
            b"websocket is not enabled for this service\n",
        );
    };
    if evaluate_ws_policy(&handshake, Some(policy)).is_err() {
        return ws_error_response(StatusCode::FORBIDDEN, b"websocket policy denied\n");
    }

    let Some(guard) = admission.try_acquire() else {
        return ws_error_response(StatusCode::SERVICE_UNAVAILABLE, b"overloaded\n");
    };

    // Register the session against its route entry before dialing: a
    // registry commit that removes, disables, privatizes, or withdraws the
    // policy while the handshake is in flight cancels it through this
    // handle (裁决 D). The registration drops on every failure path and
    // moves into the relay task on success.
    let (registration, entry_cancel) = sessions.register(&route.group_id, &route.entry_id);

    // The select only produces the outcome; the registration and cancel
    // handle move into the relay just on the committed path. On every
    // other path they drop at scope end, which deregisters the session.
    enum HandshakeOutcome {
        /// The route entry was withdrawn mid-handshake (裁决 D): no 101 is
        /// committed and the client receives a plain HTTP error instead.
        Cancelled,
        /// The upstream handshake deadline expired (504).
        Deadline,
        /// The upstream dial, handshake, or `101` validation failed (502).
        Failed,
        /// The upstream `101` was fully validated.
        Committed(UpstreamWsSession),
    }

    let outcome = tokio::select! {
        _ = wait_for_entry_close(entry_cancel.clone()) => HandshakeOutcome::Cancelled,
        outcome = upstream_ws_handshake(
            &route,
            &handshake,
            request.headers(),
            policy,
            &admission.limits,
            trust,
        ) => match outcome {
            Ok(session) => HandshakeOutcome::Committed(session),
            Err(WsUpstreamFailure::Deadline) => HandshakeOutcome::Deadline,
            Err(_) => HandshakeOutcome::Failed,
        },
    };

    match outcome {
        HandshakeOutcome::Cancelled => {
            ws_error_response(StatusCode::SERVICE_UNAVAILABLE, b"service unavailable\n")
        }
        HandshakeOutcome::Deadline => ws_error_response(
            StatusCode::GATEWAY_TIMEOUT,
            b"websocket handshake timed out\n",
        ),
        HandshakeOutcome::Failed => {
            ws_error_response(StatusCode::BAD_GATEWAY, b"bad upstream response\n")
        }
        HandshakeOutcome::Committed(session) => {
            let response = ws_101_response(&handshake.key, session.selected_subprotocol.as_deref());
            spawn_ws_relay(
                on_upgrade,
                session.upgraded,
                stop,
                guard,
                Arc::clone(&admission),
                Some((entry_cancel, registration)),
            );
            response
        }
    }
}

/// Builds a local gateway error response with the standard gateway shape
/// (plain text body, `Connection: close`).
fn ws_error_response(status: StatusCode, body: &'static [u8]) -> Response<BoxBody> {
    let mut response = Response::new(full_body(body));
    *response.status_mut() = status;
    response.headers_mut().insert(
        hyper::header::CONTENT_TYPE,
        hyper::header::HeaderValue::from_static("text/plain; charset=utf-8"),
    );
    response.headers_mut().insert(
        hyper::header::CONNECTION,
        hyper::header::HeaderValue::from_static("close"),
    );
    response
}

/// Builds the committed client-facing `101 Switching Protocols` response.
fn ws_101_response(key: &str, selected_subprotocol: Option<&str>) -> Response<BoxBody> {
    let mut builder = Response::builder().status(StatusCode::SWITCHING_PROTOCOLS);
    for (name, value) in client_101_headers(key, selected_subprotocol) {
        builder = builder.header(name, value);
    }
    let mut response = builder
        .body(empty_body())
        .expect("101 response head is always valid");
    response.extensions_mut().insert(WsUpgradeCommitted);
    response
}

/// Dials one local upstream with the shared connect semantics (no inner
/// deadline; the caller wraps the whole handshake in one deadline).
async fn connect_upstream(host: &str, port: u16) -> io::Result<TcpStream> {
    if let Ok(address) = host.parse::<IpAddr>() {
        return TcpStream::connect(SocketAddr::new(address, port)).await;
    }
    let mut addresses = tokio::net::lookup_host((host, port)).await?;
    let mut last_error = None;
    let mut attempted = false;
    for address in addresses.by_ref() {
        attempted = true;
        match TcpStream::connect(address).await {
            Ok(stream) => return Ok(stream),
            Err(error) => last_error = Some(error),
        }
    }
    if !attempted {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            "upstream host resolved to no addresses",
        ));
    }
    Err(last_error.unwrap_or_else(|| io::Error::other("upstream connection failed")))
}

/// Performs the upstream WebSocket handshake over a fresh connection.
///
/// Sends the upgrade `GET` (reconstructing the hop-by-hop Upgrade headers and
/// forwarding the client's non-hop-by-hop handshake headers, including its
/// `Sec-WebSocket-Key` so the end-to-end accept value matches), reads and
/// validates the `101` (status, `Upgrade`, `Connection`,
/// `Sec-WebSocket-Accept`, no extension selection, and subprotocol selection
/// within client-offer ∩ service-allow), and captures the upgraded IO with
/// hyper's pre-read buffer. The whole exchange is bounded by
/// `limits.handshake_timeout`; expiry maps to [`WsUpstreamFailure::Deadline`].
///
/// The upstream dial reuses the https dial semantics (W0 §6): an entry
/// registered with an `https://` upstream (`route.tls`) dials through
/// [`connect_https_upstream`] with the shared trust pool (OS CA trust,
/// registered-authority identity, ALPN `http/1.1` only, never a plaintext
/// downgrade) under the single handshake deadline; a plaintext entry keeps
/// the plain TCP dial.
async fn upstream_ws_handshake(
    route: &ServiceRoute,
    handshake: &WsHandshake,
    client_headers: &HeaderMap,
    policy: &WebSocketPolicy,
    limits: &WsLimits,
    trust: &TrustLoader,
) -> Result<UpstreamWsSession, WsUpstreamFailure> {
    let target: Uri = route
        .target
        .parse()
        .map_err(|_| WsUpstreamFailure::BadUpstream)?;
    let request = build_upstream_request(target, route, client_headers);
    let outcome = tokio::time::timeout(limits.handshake_timeout, async {
        // The dial shares the single handshake deadline (created once, never
        // reset), the same semantics as the https forwarding path.
        let deadline = Instant::now() + limits.handshake_timeout;
        let io = if route.tls {
            let tls = connect_https_upstream(&route.host, route.port, trust, deadline)
                .await
                .map_err(|_| WsUpstreamFailure::UpstreamIo)?;
            UpstreamStream::Tls(tls)
        } else {
            let stream = connect_upstream(&route.host, route.port)
                .await
                .map_err(|_| WsUpstreamFailure::UpstreamIo)?;
            let _ = stream.set_nodelay(true);
            UpstreamStream::Plain(stream)
        };
        let mut builder = hyper::client::conn::http1::Builder::new();
        builder.max_headers(crate::http::MAX_HEADER_COUNT);
        builder.max_header_size(crate::http::MAX_RESPONSE_HEAD_BYTES);
        builder.title_case_headers(true);
        let (mut sender, conn) = builder
            .handshake(TokioIo::new(io))
            .await
            .map_err(|_| WsUpstreamFailure::UpstreamIo)?;
        // Drive the client connection with upgrades enabled; the handoff
        // resolves through `upgrade::on` below. On any failure path the
        // sender drop lets the connection task finish and release the
        // socket.
        let conn_task = tokio::spawn(conn.with_upgrades());
        let mut response = sender
            .send_request(request)
            .await
            .map_err(|_| WsUpstreamFailure::UpstreamIo)?;
        let selected = validate_upstream_101(&response, handshake, policy)?;
        let upgraded = hyper::upgrade::on(&mut response)
            .await
            .map_err(|_| WsUpstreamFailure::UpstreamIo)?;
        drop(conn_task);
        Ok::<_, WsUpstreamFailure>((upgraded, selected))
    })
    .await;
    match outcome {
        Err(_) => Err(WsUpstreamFailure::Deadline),
        Ok(result) => result.map(|(upgraded, selected_subprotocol)| UpstreamWsSession {
            upgraded,
            selected_subprotocol,
        }),
    }
}

/// Builds the upstream upgrade request: the mapped target, the upstream
/// authority, and the client's handshake headers minus hop-by-hop and body
/// framing fields (the handshake carries no body). `Sec-WebSocket-Key`,
/// `Sec-WebSocket-Version`, `Sec-WebSocket-Protocol` (order preserved),
/// `Origin`, and any other non-hop-by-hop client headers are forwarded
/// verbatim.
fn build_upstream_request(
    target: Uri,
    route: &ServiceRoute,
    client_headers: &HeaderMap,
) -> Request<BoxBody> {
    let mut headers = HeaderMap::new();
    let request_tokens = connection_tokens_hyper(client_headers);
    for (name, value) in client_headers {
        let lower = name.as_str();
        if lower == "host"
            || lower == "content-length"
            || lower == "expect"
            || lower == "trailer"
            || is_hop_by_hop_lower(lower, &request_tokens)
        {
            continue;
        }
        headers.append(name.clone(), value.clone());
    }
    if let Ok(value) = hyper::header::HeaderValue::from_str(&route.authority) {
        headers.insert(hyper::header::HOST, value);
    }
    headers.insert(
        hyper::header::UPGRADE,
        hyper::header::HeaderValue::from_static("websocket"),
    );
    headers.insert(
        hyper::header::CONNECTION,
        hyper::header::HeaderValue::from_static("Upgrade"),
    );
    let mut request = Request::builder()
        .method(Method::GET)
        .uri(target)
        .body(empty_body())
        .expect("valid upstream upgrade request");
    *request.headers_mut() = headers;
    request
}

/// Validates the upstream `101` response against the client handshake and the
/// service policy.
///
/// The status must be `101`; `Upgrade: websocket` and a `Connection` token
/// containing `upgrade` are required; no extension may be selected (the first
/// version rejects extensions); `Sec-WebSocket-Accept` must equal
/// `websocket_accept(key)` for the forwarded client key; and any selected
/// subprotocol must be exactly one client-offered token that is also within
/// the service allow list.
fn validate_upstream_101(
    response: &Response<Incoming>,
    handshake: &WsHandshake,
    policy: &WebSocketPolicy,
) -> Result<Option<String>, WsUpstreamFailure> {
    if response.status() != StatusCode::SWITCHING_PROTOCOLS {
        return Err(WsUpstreamFailure::BadUpstream);
    }
    let headers = response.headers();
    let upgrade_ok = headers
        .get(hyper::header::UPGRADE)
        .and_then(|value| value.to_str().ok())
        .map(|value| value.trim().eq_ignore_ascii_case("websocket"))
        .unwrap_or(false);
    if !upgrade_ok {
        return Err(WsUpstreamFailure::BadUpstream);
    }
    let tokens = connection_tokens_hyper(headers);
    if !tokens.contains("upgrade") {
        return Err(WsUpstreamFailure::BadUpstream);
    }
    if headers.contains_key(hyper::header::SEC_WEBSOCKET_EXTENSIONS) {
        // The client offered no extension (rejected at parse time); an
        // upstream selection is a mismatch.
        return Err(WsUpstreamFailure::BadUpstream);
    }
    let accept = headers
        .get(hyper::header::SEC_WEBSOCKET_ACCEPT)
        .and_then(|value| value.to_str().ok())
        .map(|value| value.trim());
    let expected = websocket_accept(&handshake.key);
    if accept != Some(expected.as_str()) {
        return Err(WsUpstreamFailure::BadUpstream);
    }
    let mut selected_protocols = Vec::new();
    for value in headers.get_all(hyper::header::SEC_WEBSOCKET_PROTOCOL) {
        let text = value.to_str().map_err(|_| WsUpstreamFailure::BadUpstream)?;
        selected_protocols.push(text);
    }
    let selected = match selected_protocols.len() {
        0 => None,
        1 => {
            let value = selected_protocols[0].trim();
            // A selection is a single token, never a comma list.
            if value.is_empty() || value.contains(',') {
                return Err(WsUpstreamFailure::BadUpstream);
            }
            let offered = handshake.protocols.iter().any(|item| item == value);
            let allowed = policy.subprotocols.iter().any(|item| item == value);
            if !offered || !allowed {
                return Err(WsUpstreamFailure::BadUpstream);
            }
            Some(value.to_owned())
        }
        // More than one selection line is a mismatch.
        _ => return Err(WsUpstreamFailure::BadUpstream),
    };
    Ok(selected)
}

/// Why a relay session stopped copying.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RelayTrigger {
    /// The client-to-upstream direction ended (peer EOF or error).
    ForwardEnd,
    /// The upstream-to-client direction ended (peer EOF or error).
    BackwardEnd,
    /// The connection stop watch fired (gateway shutdown).
    Stop,
    /// Neither direction moved bytes within the no-progress deadline.
    NoProgress,
    /// A registry commit withdrew the route entry (remove, disable,
    /// privatize, or WebSocket policy withdrawal): close both ends
    /// (frozen contract 裁决 D).
    EntryClosed,
}

/// Waits for an entry-close signal to fire.
///
/// Only an explicit `true` closes the session. Sender removal without a
/// close value (deregistration at session end) is not a trigger; the
/// session remains governed by the other waits.
async fn wait_for_entry_close(mut cancel: watch::Receiver<bool>) {
    loop {
        if *cancel.borrow_and_update() {
            return;
        }
        match cancel.changed().await {
            Ok(()) => {}
            Err(_) => std::future::pending::<()>().await,
        }
    }
}

/// Waits for the connection stop watch to fire.
///
/// Only an explicit `true` is a stop signal. A dropped sender without a stop
/// value (the connection task finished after the upgrade handoff on the
/// direct `serve_connection` path) is not a stop; the session remains
/// governed by the other triggers.
async fn wait_for_stop(mut stop: watch::Receiver<bool>) {
    loop {
        if *stop.borrow_and_update() {
            return;
        }
        match stop.changed().await {
            Ok(()) => {}
            Err(_) => std::future::pending::<()>().await,
        }
    }
}

/// Resolves when the session makes no progress within `timeout`, or when
/// cancellation is signalled. Progress in either direction resets the
/// deadline.
async fn watchdog(cancel: &Cancel, progress: &ProgressClock, timeout: Duration) {
    loop {
        let idle = progress.idle_for();
        if idle >= timeout {
            return;
        }
        let remaining = timeout.saturating_sub(idle);
        tokio::select! {
            _ = cancel.cancelled() => return,
            _ = tokio::time::sleep(remaining) => {}
        }
    }
}

/// Spawns the bounded transparent bidirectional relay for one committed
/// WebSocket session.
///
/// The task owns both upgraded IO objects (client side via the `OnUpgrade`
/// handoff, upstream side from the validated handshake) plus the admission
/// guard, and runs two fixed-buffer copies with one shared cancellation
/// token and progress clock. Any trigger (peer EOF in either direction,
/// connection stop, no-progress deadline, cancellation) tears the session
/// down: copies abort promptly, a best-effort Close frame (status 1001, never
/// reserved code 1006) is written to the client within the close budget for
/// stop/no-progress triggers, and every split half — and with it both
/// upgraded IO objects and their sockets — is dropped when the task ends.
/// Transparent forwarding means fragmented messages, binary payloads,
/// Ping/Pong, and Close frames all pass through byte-exactly; the gateway
/// does not promise a compliant Close of its own.
fn spawn_ws_relay(
    on_upgrade: hyper::upgrade::OnUpgrade,
    upstream_upgraded: Upgraded,
    stop: watch::Receiver<bool>,
    guard: WsSessionGuard,
    admission: Arc<WsAdmission>,
    entry_close: Option<(watch::Receiver<bool>, WsSessionRegistration)>,
) {
    let limits = admission.limits;
    tokio::spawn(async move {
        // Hold the admission slot and (for local gateway sessions) the
        // entry-table registration for the whole session lifetime; both
        // release when the task ends. Owner-side and entry-side cross-node
        // relays pass `None`: their teardown is governed by the lease and
        // connection triggers, not by the local registry entry table.
        let _guard = guard;
        let (entry_cancel, _registration) = match entry_close {
            Some((cancel, registration)) => (Some(cancel), Some(registration)),
            None => (None, None),
        };
        let client_upgraded = match on_upgrade.await {
            Ok(io) => io,
            // The 101 handoff failed (for example the client vanished before
            // the head was written): the upstream socket drops here.
            Err(_) => return,
        };
        let client_io = UpgradedAsTokio::new(client_upgraded);
        let (client_read, mut client_write) = tokio::io::split(client_io);
        let upstream_io = UpgradedAsTokio::new(upstream_upgraded);
        let (upstream_read, upstream_write) = tokio::io::split(upstream_io);

        let cancel = Cancel::new();
        let progress = Arc::new(ProgressClock::new());

        // Two independent bounded copies; the backward copy borrows the
        // client write half so the teardown phase can emit the best-effort
        // Close after the copies stop.
        let mut forward = Box::pin(copy_bounded(
            client_read,
            upstream_write,
            WS_RELAY_BUFFER_BYTES,
            &cancel,
            &progress,
        ));
        let mut backward = Box::pin(copy_bounded(
            upstream_read,
            &mut client_write,
            WS_RELAY_BUFFER_BYTES,
            &cancel,
            &progress,
        ));

        let (trigger, forward_alive, backward_alive) = tokio::select! {
            _ = forward.as_mut() => (RelayTrigger::ForwardEnd, false, true),
            _ = backward.as_mut() => (RelayTrigger::BackwardEnd, true, false),
            _ = wait_for_stop(stop) => (RelayTrigger::Stop, true, true),
            _ = async {
                match entry_cancel.as_ref() {
                    Some(cancel) => wait_for_entry_close(cancel.clone()).await,
                    None => std::future::pending::<()>().await,
                }
            } => (RelayTrigger::EntryClosed, true, true),
            _ = watchdog(&cancel, &progress, limits.no_progress_timeout) => {
                (RelayTrigger::NoProgress, true, true)
            }
        };

        // Teardown: cancel interrupts any copy still running; the bounded
        // drain lets it observe the cancellation and return (a copy that
        // ignores cancellation is abandoned when this task ends, and the
        // sockets drop with it).
        cancel.cancel();
        let _ = tokio::time::timeout(limits.close_budget, async {
            if forward_alive {
                let _ = forward.as_mut().await;
            }
            if backward_alive {
                let _ = backward.as_mut().await;
            }
        })
        .await;
        drop(forward);
        drop(backward);

        if matches!(
            trigger,
            RelayTrigger::Stop | RelayTrigger::NoProgress | RelayTrigger::EntryClosed
        ) {
            // Best-effort courtesy Close to the client within the budget; a
            // stalled client must not hold the teardown open.
            let _ = tokio::time::timeout(limits.close_budget, async {
                client_write.write_all(&WS_CLOSE_GOING_AWAY).await?;
                client_write.flush().await
            })
            .await;
        }
        // Task end drops the remaining split halves and the borrowed client
        // write half: both upgraded IO objects and their sockets close.
    });
}

/// Owner-side context for one cross-node WebSocket business stream.
///
/// The daemon constructs it after the one-time admission checks passed and
/// `service.accept {upgrade:"websocket"}` was sent: the lease-bound snapshot
/// and entry id fix the re-verification target, and the shared admission
/// guard (acquired before the accept) bounds the session for its whole life.
pub struct OwnerWsContext {
    /// Lease-bound registry snapshot re-verified at admission time.
    pub snapshot: Arc<nexcab_core::RouteSnapshot>,
    /// Fixed registered entry id admitted for this invocation.
    pub entry_id: String,
    /// Admission cancellation receiver: a revocation grace expiry tears the
    /// session down through the connection driver and the relay.
    pub cancel: watch::Receiver<bool>,
    /// Shared concurrent WebSocket session admission (holds the limits).
    pub admission: Arc<WsAdmission>,
    /// Bounded OS trust pool for the owner-side upstream dial. The WS
    /// upstream reuses the https dial semantics (W0 §6): an entry
    /// registered with an `https://` upstream dials via
    /// `connect_https_upstream` through this pool (OS CA trust included).
    pub trust: Arc<TrustLoader>,
    /// Pre-acquired session slot, held for the whole relay session.
    ///
    /// The handler takes it exactly once (the one-request-per-channel rule
    /// guarantees a single successful call) and the relay task owns it from
    /// then; every failure path leaves it in the context, and dropping the
    /// context releases the slot.
    pub guard: std::sync::Mutex<Option<WsSessionGuard>>,
    /// Registry-commit close handle for the admitted entry (frozen contract
    /// 裁决 D, cross-node): `(close receiver, deregistration handle)`.
    ///
    /// The daemon registers the live session against its route entry before
    /// the accept reply, so a registry commit that removes, disables,
    /// privatizes, or withdraws the WebSocket policy also cancels a handshake
    /// in flight. The handler takes the handle exactly once (the
    /// one-request-per-channel rule), races the upstream handshake against
    /// the receiver, and moves the handle into the relay task on commit;
    /// every other path drops it, which deregisters the session. `None`
    /// leaves the stage without a registry-close trigger (lease and
    /// connection triggers only).
    pub entry_close: std::sync::Mutex<Option<(watch::Receiver<bool>, WsSessionRegistration)>>,
}

/// Serves one owner-side cross-node WebSocket business stream.
///
/// Called by the daemon only after the WS-form `service.invoke` passed the
/// independent admission checks (negotiated `websocket:1`, grant/generation
/// fence, shared visibility, entry WebSocket policy, resource permit, WS
/// session bound) and the `service.accept {upgrade:"websocket"}` reply was
/// sent. The handler then re-verifies per the frozen contract §3.2.4:
///
/// - the actual request target must re-match the admitted entry (400 on
///   mismatch, never dialing the upstream);
/// - the request must be a legal WebSocket handshake candidate (400 on a
///   plain GET or any malformed handshake; never downgraded to a plain
///   forward);
/// - Origin and subprotocols must satisfy the entry policy (403);
/// - only after the upstream `101` is fully validated is the `101` committed
///   to the entry node and the bounded transparent relay started (bad `101`
///   502, deadline 504, never a downgrade);
/// - a registry commit that removes, disables, privatizes, or withdraws the
///   WebSocket policy of the admitted entry closes the session (frozen
///   contract 裁决 D): a handshake in flight is cancelled without a `101`
///   (503), a committed session tears both ends down within its close
///   budget.
///
/// After the committed `101` only WebSocket bytes travel on the business
/// stream; a second HTTP request on the channel is impossible.
pub async fn serve_owner_ws_stream<S>(stream: S, context: OwnerWsContext) -> io::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let served = Arc::new(AtomicUsize::new(0));
    let context = Arc::new(context);
    let stop = context.cancel.clone();
    crate::remote::serve_authorized_stream(
        stream,
        move |request| {
            let context = Arc::clone(&context);
            let served = Arc::clone(&served);
            async move { Ok(owner_ws_request_handler(request, context, served).await) }
        },
        stop,
    )
    .await
}

/// One request handler of the owner-side cross-node WebSocket stage.
///
/// Enforces the frozen contract §3.2.4 post-accept checks in order: single
/// request per channel (400), admitted-entry re-match (400), legal
/// WebSocket handshake candidate (400, never a plain forward), entry
/// WebSocket policy (403, defensive 501), upstream `101` validation (502 /
/// 504, never a downgrade), then the `101` commit and the bounded relay.
async fn owner_ws_request_handler(
    mut request: Request<Incoming>,
    context: Arc<OwnerWsContext>,
    served: Arc<AtomicUsize>,
) -> Response<BoxBody> {
    // One request per business channel: after the committed 101 only
    // WebSocket bytes travel, but a second request before the handoff is a
    // protocol violation (400).
    if served.fetch_add(1, Ordering::SeqCst) != 0 {
        return ws_error_response(StatusCode::BAD_REQUEST, b"bad request\n");
    }
    // The handshake handle must be extracted before returning any 101 (a
    // dropped handle on an error path cancels the upgrade).
    let on_upgrade = hyper::upgrade::on(&mut request);
    let (method, target) = match request.extensions().get::<RequestMeta>() {
        Some(meta) => (meta.method.clone(), meta.target.clone()),
        None => (
            request.method().as_str().to_owned(),
            request.uri().to_string(),
        ),
    };
    // Post-accept re-verification (frozen contract §3.2.4): the actual
    // request target must re-match the admitted entry; a mismatch is a 400
    // and never dials the upstream.
    if !target.starts_with('/') {
        return ws_error_response(StatusCode::BAD_REQUEST, b"bad request\n");
    }
    let public_target = format!("/api{target}");
    let route = match route_request(&context.snapshot, &method, &public_target) {
        GatewayResolution::Service(route) if route.entry_id == context.entry_id => route,
        _ => {
            return ws_error_response(StatusCode::BAD_REQUEST, b"bad request\n");
        }
    };
    // A plain GET or any malformed handshake fails with 400 and is never
    // downgraded to a plain HTTP forward.
    let handshake = match parse_ws_handshake(
        request.method().clone(),
        request.version(),
        request.headers(),
    ) {
        Ok(handshake) => handshake,
        Err(_) => {
            return ws_error_response(StatusCode::BAD_REQUEST, b"invalid websocket handshake\n");
        }
    };
    let Some(policy) = route.ws.as_ref() else {
        // Defensive: the daemon verified the entry policy before sending the
        // accept; a race that removed it now still refuses the upgrade
        // (501), never a plain forward.
        return ws_error_response(
            StatusCode::NOT_IMPLEMENTED,
            b"websocket is not enabled for this service\n",
        );
    };
    if evaluate_ws_policy(&handshake, Some(policy)).is_err() {
        return ws_error_response(StatusCode::FORBIDDEN, b"websocket policy denied\n");
    }
    // 裁决 D (cross-node): take the registry-commit close handle exactly
    // once and race the upstream handshake against it, mirroring the local
    // path: a commit that removes, disables, privatizes, or withdraws the
    // WebSocket policy of the admitted entry cancels a handshake in flight
    // (no 101 is committed) and closes an already committed session. Without
    // an attached registry table the receiver can never fire and the stage
    // keeps the lease/connection-governed teardown.
    let (entry_cancel, registration) = match context
        .entry_close
        .lock()
        .expect("ws entry close handle")
        .take()
    {
        Some((cancel, registration)) => (cancel, Some(registration)),
        None => {
            // A sender-less channel never resolves: the select then
            // waits only on the handshake, exactly as before.
            let (tx, rx) = watch::channel(false);
            drop(tx);
            (rx, None)
        }
    };
    enum OwnerHandshakeOutcome {
        /// The route entry was withdrawn mid-handshake (裁决 D): no 101 is
        /// committed and the client receives a plain HTTP error instead.
        Cancelled,
        /// The upstream handshake deadline expired (504).
        Deadline,
        /// The upstream dial, handshake, or `101` validation failed (502).
        Failed,
        /// The upstream `101` was fully validated.
        Committed(UpstreamWsSession),
    }
    let outcome = tokio::select! {
        _ = wait_for_entry_close(entry_cancel.clone()) => OwnerHandshakeOutcome::Cancelled,
        outcome = upstream_ws_handshake(
            &route,
            &handshake,
            request.headers(),
            policy,
            &context.admission.limits,
            &context.trust,
        ) => match outcome {
            Ok(session) => OwnerHandshakeOutcome::Committed(session),
            Err(WsUpstreamFailure::Deadline) => OwnerHandshakeOutcome::Deadline,
            Err(_) => OwnerHandshakeOutcome::Failed,
        },
    };
    match outcome {
        OwnerHandshakeOutcome::Cancelled => {
            // Dropping the registration deregisters the session; dropping
            // the on_upgrade handle cancels the client upgrade.
            drop(registration);
            ws_error_response(StatusCode::SERVICE_UNAVAILABLE, b"service unavailable\n")
        }
        OwnerHandshakeOutcome::Deadline => ws_error_response(
            StatusCode::GATEWAY_TIMEOUT,
            b"websocket handshake timed out\n",
        ),
        OwnerHandshakeOutcome::Failed => {
            ws_error_response(StatusCode::BAD_GATEWAY, b"bad upstream response\n")
        }
        OwnerHandshakeOutcome::Committed(session) => {
            let response = ws_101_response(&handshake.key, session.selected_subprotocol.as_deref());
            let guard = context
                .guard
                .lock()
                .expect("ws session guard")
                .take()
                .expect("session slot taken exactly once per channel");
            spawn_ws_relay(
                on_upgrade,
                session.upgraded,
                context.cancel.clone(),
                guard,
                Arc::clone(&context.admission),
                registration.map(|registration| (entry_cancel, registration)),
            );
            response
        }
    }
}

/// Outcome of the bounded entry-side owner handshake exchange.
enum RemoteHandshakeOutcome {
    /// The owner committed a validated `101`: the selected subprotocol and
    /// the upgraded business-stream IO.
    Committed(Option<String>, Upgraded),
    /// A mapped HTTP error response (status, fixed body).
    Rejected(StatusCode, &'static [u8]),
}

/// Failure of the entry-side owner `101` validation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RemoteWsFailure {
    /// The owner committed a malformed or mismatched `101` (502).
    BadCommit,
    /// The owner returned an explicit HTTP error status for the WS
    /// transaction. The owner enforces the mapping (400 malformed,
    /// 403 Origin/permission, 501 no policy, 502 bad upstream, 503
    /// 裁决 D / overload, 504 deadline) and is the authority on it; the
    /// status is passed through to the client.
    Status(StatusCode),
}

/// Handles one cross-node WebSocket upgrade candidate on the entry node.
///
/// The owner stream is already admitted (the router only returns it after
/// `service.accept {upgrade:"websocket"}`), so this stage forwards the
/// client handshake over the business channel, validates the owner `101`
/// against the client handshake, commits the `101` to the client only after
/// validation, and starts the bounded transparent relay.
///
/// The whole owner exchange (client handshake, upgrade request send, `101`
/// validation, upgraded IO handoff) is bounded by the independent WS
/// handshake limit (`limits.handshake_timeout`, expiry 504) and observes
/// the connection stop watch (a gateway shutdown during the handshake
/// aborts it with 503 instead of hanging). The owner is the authority on
/// the WS transaction's mapping: its contract error statuses
/// (400/403/501/502/503/504) pass through; a broken channel or a
/// malformed/mismatched `101` is 502. Never retried as a plain request.
async fn handle_remote_ws_upgrade(
    mut request: Request<Incoming>,
    stream: Box<dyn RemoteStream>,
    target: String,
    host_fallback: String,
    stop: watch::Receiver<bool>,
    admission: Arc<WsAdmission>,
    guard: WsSessionGuard,
) -> Response<BoxBody> {
    // Extract the client handshake handle before any reply: an error path
    // that drops the handle cancels the client upgrade.
    let on_upgrade = hyper::upgrade::on(&mut request);
    let handshake = match parse_ws_handshake(
        request.method().clone(),
        request.version(),
        request.headers(),
    ) {
        Ok(handshake) => handshake,
        Err(_) => {
            return ws_error_response(StatusCode::BAD_REQUEST, b"invalid websocket handshake\n");
        }
    };

    // Build the owner-bound upgrade request: the rewritten target (the
    // registered service path plus query), the client's non-hop-by-hop
    // handshake headers (including its `Sec-WebSocket-Key` so the end-to-end
    // accept value matches), and the reconstructed Upgrade headers.
    let request_tokens = connection_tokens_hyper(request.headers());
    let mut headers = HeaderMap::new();
    let mut host_value = None;
    for (name, value) in request.headers() {
        let lower = name.as_str();
        if lower == "host" {
            host_value = Some(value.clone());
            continue;
        }
        if lower == "content-length"
            || lower == "expect"
            || lower == "trailer"
            || is_hop_by_hop_lower(lower, &request_tokens)
        {
            continue;
        }
        headers.append(name.clone(), value.clone());
    }
    let host = host_value.unwrap_or_else(|| {
        HeaderValue::from_str(&host_fallback).unwrap_or_else(|_| HeaderValue::from_static("node"))
    });
    headers.insert(hyper::header::HOST, host);
    headers.insert(
        hyper::header::UPGRADE,
        hyper::header::HeaderValue::from_static("websocket"),
    );
    headers.insert(
        hyper::header::CONNECTION,
        hyper::header::HeaderValue::from_static("Upgrade"),
    );
    let upstream_uri = match target.parse::<Uri>() {
        Ok(uri) => uri,
        Err(_) => {
            return ws_error_response(StatusCode::BAD_REQUEST, b"invalid websocket handshake\n");
        }
    };
    let mut owner_request = Request::builder()
        .method(Method::GET)
        .uri(upstream_uri)
        .body(empty_body())
        .expect("valid owner upgrade request");
    *owner_request.headers_mut() = headers;

    // The owner exchange (client handshake, upgrade request send, `101`
    // validation and the upgraded IO handoff) is bounded by the independent
    // WS handshake limit (W0 §6: WS is governed only by its own
    // handshake/in-flight/no-progress/close limits): expiry maps to 504
    // following the owner-deadline convention, and the connection stop watch
    // aborts a handshake in flight during gateway shutdown instead of
    // hanging. The owner contract error statuses (400/403/501/502/503/504)
    // keep their pass-through mapping below.
    let limits = admission.limits;
    let exchange = async {
        // One hyper client connection over the admitted business stream with
        // upgrades enabled; the handoff resolves through `upgrade::on` below.
        let mut builder = hyper::client::conn::http1::Builder::new();
        builder.max_headers(crate::http::MAX_HEADER_COUNT);
        builder.max_header_size(crate::http::MAX_RESPONSE_HEAD_BYTES);
        builder.title_case_headers(true);
        let (mut sender, conn) = match builder.handshake(TokioIo::new(stream)).await {
            Ok(pair) => pair,
            Err(_) => {
                return RemoteHandshakeOutcome::Rejected(
                    StatusCode::BAD_GATEWAY,
                    b"bad owner channel\n",
                );
            }
        };
        let conn_task = tokio::spawn(conn.with_upgrades());
        let mut response = match sender.send_request(owner_request).await {
            Ok(response) => response,
            Err(_) => {
                drop(conn_task);
                return RemoteHandshakeOutcome::Rejected(
                    StatusCode::BAD_GATEWAY,
                    b"bad owner channel\n",
                );
            }
        };

        // The owner either committed a validated `101` or replied with an
        // HTTP error. The owner is the authority on the WS transaction's
        // mapping, so its contract error statuses (400/403/501/502/503/504)
        // are passed through; a broken channel or a malformed/mismatched
        // `101` is a bad gateway. Never downgrade to a plain request.
        let selected = match validate_remote_101(&response, &handshake) {
            Ok(selected) => selected,
            Err(RemoteWsFailure::Status(status)) => {
                drop(conn_task);
                return RemoteHandshakeOutcome::Rejected(status, b"websocket handshake rejected\n");
            }
            Err(_) => {
                drop(conn_task);
                return RemoteHandshakeOutcome::Rejected(
                    StatusCode::BAD_GATEWAY,
                    b"bad owner response\n",
                );
            }
        };
        let upgraded = match hyper::upgrade::on(&mut response).await {
            Ok(io) => io,
            Err(_) => {
                drop(conn_task);
                return RemoteHandshakeOutcome::Rejected(
                    StatusCode::BAD_GATEWAY,
                    b"bad owner response\n",
                );
            }
        };
        drop(conn_task);
        RemoteHandshakeOutcome::Committed(selected, upgraded)
    };
    let outcome = tokio::select! {
        result = tokio::time::timeout(limits.handshake_timeout, exchange) => match result {
            Err(_) => RemoteHandshakeOutcome::Rejected(
                StatusCode::GATEWAY_TIMEOUT,
                b"websocket handshake timed out\n",
            ),
            Ok(outcome) => outcome,
        },
        // Gateway shutdown during the handshake: abort through the stop watch
        // instead of hanging. The exchange future drops with it (closing the
        // business stream and releasing the session slot at scope end) and
        // the client receives the gateway shutdown error instead.
        _ = wait_for_stop(stop.clone()) => RemoteHandshakeOutcome::Rejected(
            StatusCode::SERVICE_UNAVAILABLE,
            b"service unavailable\n",
        ),
    };
    let (selected, upgraded) = match outcome {
        RemoteHandshakeOutcome::Committed(selected, upgraded) => (selected, upgraded),
        RemoteHandshakeOutcome::Rejected(status, body) => {
            return ws_error_response(status, body);
        }
    };

    let response = ws_101_response(&handshake.key, selected.as_deref());
    spawn_ws_relay(on_upgrade, upgraded, stop, guard, admission, None);
    response
}

/// Validates the owner `101` against the client handshake.
///
/// The owner already validated the real upstream `101` (accept value,
/// upgrade headers, subprotocol within client-offer ∩ service-allow); this
/// re-checks the hop the entry node can verify independently: status, `Up`
/// grade/`Connection` headers, the accept value for the forwarded client
/// key, no extension selection, and a single selected subprotocol that the
/// client offered. A non-101 owner reply passes the owner's contract error
/// status through (the owner is the authority on the mapping); a malformed
/// or mismatched `101` is a protocol error (502) and never a commit.
fn validate_remote_101(
    response: &Response<Incoming>,
    handshake: &WsHandshake,
) -> Result<Option<String>, RemoteWsFailure> {
    if response.status() != StatusCode::SWITCHING_PROTOCOLS {
        // The owner enforces the WS transaction's HTTP mapping and is the
        // authority on it; pass the contract statuses through and collapse
        // anything unexpected to a bad gateway.
        let passthrough = matches!(
            response.status(),
            StatusCode::BAD_REQUEST
                | StatusCode::FORBIDDEN
                | StatusCode::NOT_IMPLEMENTED
                | StatusCode::SERVICE_UNAVAILABLE
                | StatusCode::GATEWAY_TIMEOUT
                | StatusCode::BAD_GATEWAY
        );
        return Err(RemoteWsFailure::Status(if passthrough {
            response.status()
        } else {
            StatusCode::BAD_GATEWAY
        }));
    }
    let headers = response.headers();
    let upgrade_ok = headers
        .get(hyper::header::UPGRADE)
        .and_then(|value| value.to_str().ok())
        .map(|value| value.trim().eq_ignore_ascii_case("websocket"))
        .unwrap_or(false);
    if !upgrade_ok {
        return Err(RemoteWsFailure::BadCommit);
    }
    let tokens = connection_tokens_hyper(headers);
    if !tokens.contains("upgrade") {
        return Err(RemoteWsFailure::BadCommit);
    }
    if headers.contains_key(hyper::header::SEC_WEBSOCKET_EXTENSIONS) {
        return Err(RemoteWsFailure::BadCommit);
    }
    let accept = headers
        .get(hyper::header::SEC_WEBSOCKET_ACCEPT)
        .and_then(|value| value.to_str().ok())
        .map(|value| value.trim());
    let expected = websocket_accept(&handshake.key);
    if accept != Some(expected.as_str()) {
        return Err(RemoteWsFailure::BadCommit);
    }
    let mut selected_protocols = Vec::new();
    for value in headers.get_all(hyper::header::SEC_WEBSOCKET_PROTOCOL) {
        let text = value.to_str().map_err(|_| RemoteWsFailure::BadCommit)?;
        selected_protocols.push(text);
    }
    let selected = match selected_protocols.len() {
        0 => None,
        1 => {
            let value = selected_protocols[0].trim();
            if value.is_empty() || value.contains(',') {
                return Err(RemoteWsFailure::BadCommit);
            }
            if !handshake.protocols.iter().any(|item| item == value) {
                return Err(RemoteWsFailure::BadCommit);
            }
            Some(value.to_owned())
        }
        _ => return Err(RemoteWsFailure::BadCommit),
    };
    Ok(selected)
}

#[cfg(test)]
mod tests {
    use super::*;
    use hyper::header::{HeaderMap, HeaderValue};
    use tokio::io::AsyncWriteExt;

    /// RFC 6455 §1.3 canonical example.
    const RFC_KEY: &str = "dGhlIHNhbXBsZSBub25jZQ==";
    const RFC_ACCEPT: &str = "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=";

    fn ws_header_map(origin: Option<&str>, protocols: &[&str], extensions: bool) -> HeaderMap {
        let mut headers = HeaderMap::new();
        headers.insert(
            hyper::header::CONNECTION,
            HeaderValue::from_static("Upgrade"),
        );
        headers.insert(
            header_name("upgrade"),
            HeaderValue::from_static("websocket"),
        );
        headers.insert(
            header_name("sec-websocket-version"),
            HeaderValue::from_static("13"),
        );
        headers.insert(
            header_name("sec-websocket-key"),
            HeaderValue::from_static(RFC_KEY),
        );
        if let Some(origin) = origin {
            headers.insert(
                header_name("origin"),
                HeaderValue::from_str(origin).unwrap(),
            );
        }
        if !protocols.is_empty() {
            headers.insert(
                header_name("sec-websocket-protocol"),
                HeaderValue::from_str(&protocols.join(", ")).unwrap(),
            );
        }
        if extensions {
            headers.insert(
                header_name("sec-websocket-extensions"),
                HeaderValue::from_static("permessage-deflate"),
            );
        }
        headers
    }

    fn policy(origins: &[&str], allow_missing: bool, subprotocols: &[&str]) -> WebSocketPolicy {
        WebSocketPolicy {
            allowed_origins: origins.iter().map(|s| (*s).to_owned()).collect(),
            allow_missing_origin: allow_missing,
            subprotocols: subprotocols.iter().map(|s| (*s).to_owned()).collect(),
        }
    }

    #[test]
    fn accept_matches_rfc6455_example() {
        assert_eq!(websocket_accept(RFC_KEY), RFC_ACCEPT);
    }

    #[test]
    fn parse_accepts_valid_upgrade() {
        let headers = ws_header_map(Some("https://ok.example"), &["chat", "superchat"], false);
        let handshake =
            parse_ws_handshake(Method::GET, Version::HTTP_11, &headers).expect("valid upgrade");
        assert_eq!(handshake.key, RFC_KEY);
        assert_eq!(handshake.protocols, vec!["chat", "superchat"]);
        assert_eq!(handshake.origin.as_deref(), Some("https://ok.example"));
        assert!(!handshake.missing_origin);
    }

    #[test]
    fn parse_rejects_non_get_and_non_11() {
        let headers = ws_header_map(None, &[], false);
        assert_eq!(
            parse_ws_handshake(Method::POST, Version::HTTP_11, &headers),
            Err(WsRequestRejection::BadRequest)
        );
        assert_eq!(
            parse_ws_handshake(Method::GET, Version::HTTP_10, &headers),
            Err(WsRequestRejection::BadRequest)
        );
        assert_eq!(
            parse_ws_handshake(Method::CONNECT, Version::HTTP_11, &headers),
            Err(WsRequestRejection::BadRequest)
        );
    }

    #[test]
    fn parse_rejects_missing_upgrade_tokens() {
        let mut headers = ws_header_map(None, &[], false);
        headers.remove(hyper::header::CONNECTION);
        assert_eq!(
            parse_ws_handshake(Method::GET, Version::HTTP_11, &headers),
            Err(WsRequestRejection::BadRequest)
        );
        let mut headers2 = ws_header_map(None, &[], false);
        headers2.insert(header_name("upgrade"), HeaderValue::from_static("h2c"));
        assert_eq!(
            parse_ws_handshake(Method::GET, Version::HTTP_11, &headers2),
            Err(WsRequestRejection::BadRequest)
        );
    }

    #[test]
    fn parse_rejects_bad_key_and_version() {
        let mut headers = ws_header_map(None, &[], false);
        headers.insert(
            header_name("sec-websocket-key"),
            HeaderValue::from_static("short"),
        );
        assert_eq!(
            parse_ws_handshake(Method::GET, Version::HTTP_11, &headers),
            Err(WsRequestRejection::BadRequest)
        );
        let mut headers2 = ws_header_map(None, &[], false);
        headers2.insert(
            header_name("sec-websocket-version"),
            HeaderValue::from_static("8"),
        );
        assert_eq!(
            parse_ws_handshake(Method::GET, Version::HTTP_11, &headers2),
            Err(WsRequestRejection::BadRequest)
        );
    }

    #[test]
    fn parse_rejects_extensions() {
        let headers = ws_header_map(None, &[], true);
        assert_eq!(
            parse_ws_handshake(Method::GET, Version::HTTP_11, &headers),
            Err(WsRequestRejection::ExtensionDenied)
        );
    }

    #[test]
    fn parse_rejects_duplicate_origin() {
        let mut headers = ws_header_map(None, &[], false);
        headers.append(
            header_name("origin"),
            HeaderValue::from_static("https://a.example"),
        );
        headers.append(
            header_name("origin"),
            HeaderValue::from_static("https://b.example"),
        );
        assert_eq!(
            parse_ws_handshake(Method::GET, Version::HTTP_11, &headers),
            Err(WsRequestRejection::BadRequest)
        );
    }

    #[test]
    fn policy_requires_enabled_entry() {
        let headers = ws_header_map(None, &[], false);
        let handshake = parse_ws_handshake(Method::GET, Version::HTTP_11, &headers).expect("valid");
        assert_eq!(
            evaluate_ws_policy(&handshake, None),
            Err(WsPolicyRejection::NotEnabled)
        );
    }

    #[test]
    fn policy_origin_exact_match() {
        let pol = policy(&["https://ok.example"], false, &[]);
        let ok = parse_ws_handshake(
            Method::GET,
            Version::HTTP_11,
            &ws_header_map(Some("https://ok.example"), &[], false),
        )
        .expect("valid");
        assert!(evaluate_ws_policy(&ok, Some(&pol)).is_ok());

        let cross = parse_ws_handshake(
            Method::GET,
            Version::HTTP_11,
            &ws_header_map(Some("https://evil.example"), &[], false),
        )
        .expect("valid");
        assert_eq!(
            evaluate_ws_policy(&cross, Some(&pol)),
            Err(WsPolicyRejection::OriginDenied)
        );

        let null = parse_ws_handshake(
            Method::GET,
            Version::HTTP_11,
            &ws_header_map(Some("null"), &[], false),
        )
        .expect("valid");
        assert_eq!(
            evaluate_ws_policy(&null, Some(&pol)),
            Err(WsPolicyRejection::OriginDenied)
        );
    }

    #[test]
    fn policy_missing_origin_requires_explicit_allow() {
        let deny = policy(&["https://ok.example"], false, &[]);
        let missing = parse_ws_handshake(
            Method::GET,
            Version::HTTP_11,
            &ws_header_map(None, &[], false),
        )
        .expect("valid");
        assert_eq!(
            evaluate_ws_policy(&missing, Some(&deny)),
            Err(WsPolicyRejection::MissingOriginDenied)
        );

        let allow = policy(&[], true, &[]);
        assert!(evaluate_ws_policy(&missing, Some(&allow)).is_ok());
    }

    #[test]
    fn client_101_headers_include_accept_and_optional_protocol() {
        let headers = client_101_headers(RFC_KEY, Some("chat"));
        assert!(headers.contains(&("Sec-WebSocket-Accept", RFC_ACCEPT.to_owned())));
        assert!(headers.contains(&("Sec-WebSocket-Protocol", "chat".to_owned())));
        let headers2 = client_101_headers(RFC_KEY, None);
        assert!(!headers2.iter().any(|(n, _)| *n == "Sec-WebSocket-Protocol"));
    }

    #[test]
    fn close_frame_courtesy_uses_non_reserved_status() {
        let frame = WS_CLOSE_GOING_AWAY;
        // FIN + Close opcode (byte 0x88). Byte 1 must be 0x02: the MASK bit
        // (0x80) is clear because the gateway sends this frame to the client,
        // and the payload length is 2 (the status code).
        assert_eq!(frame[0], 0x88);
        assert_eq!(frame[0] & 0x0F, 0x08, "opcode must be Close");
        assert_eq!(frame[1] & 0x80, 0x00, "server frame must be unmasked");
        assert_eq!(frame[1] & 0x7F, 0x02, "payload length must be 2");
        let status = u16::from_be_bytes([frame[2], frame[3]]);
        // Status 1001 (Going Away); reserved code 1006 must never be sent.
        assert_eq!(status, 1001);
        assert_ne!(status, 1006);
    }

    #[tokio::test]
    async fn cancel_token_signals_waiters() {
        let cancel = Cancel::new();
        let listener = {
            let cancel = cancel.clone();
            tokio::spawn(async move { cancel.cancelled().await })
        };
        // Waiters on clones resolve when any clone signals cancellation.
        cancel.cancel();
        tokio::time::timeout(Duration::from_secs(1), listener)
            .await
            .expect("cancelled future resolved")
            .expect("task did not panic");
    }

    #[tokio::test]
    async fn copy_bounded_copies_then_propagates_eof() {
        let (mut source, mut sink) = tokio::io::duplex(64 * 1024);
        let cancel = Cancel::new();
        let progress = ProgressClock::new();
        let writer = tokio::spawn(async move {
            source.write_all(b"hello relay").await.unwrap();
            source.shutdown().await.unwrap();
        });
        let mut collected = Vec::new();
        let copied = tokio::time::timeout(
            Duration::from_secs(5),
            copy_bounded(
                &mut sink,
                &mut collected,
                WS_RELAY_BUFFER_BYTES,
                &cancel,
                &progress,
            ),
        )
        .await
        .expect("copy timeout")
        .expect("copy error");
        assert_eq!(copied, 11);
        assert_eq!(collected, b"hello relay");
        assert!(progress.idle_for() < Duration::from_secs(5));
        writer.await.unwrap();
    }

    #[tokio::test]
    async fn copy_bounded_interrupts_promptly_on_cancel() {
        // A stalled write peer: the copy blocks on its write side (the
        // output duplex is never drained) and must be interrupted promptly
        // by cancellation, per the W0 cancellation evidence.
        let (mut source, reader) = tokio::io::duplex(16 * 1024);
        let (stalled_tx, _stalled_rx) = tokio::io::duplex(1024);
        let fill = tokio::spawn(async move {
            let payload = vec![0xabu8; 16 * 1024];
            let _ = source.write_all(&payload).await;
        });
        let cancel = Cancel::new();
        let cancel_signal = cancel.clone();
        let copier = tokio::spawn(async move {
            let progress = ProgressClock::new();
            copy_bounded(reader, stalled_tx, 1024, &cancel, &progress).await
        });
        // Let the copy fill the stalled output and block on its write side.
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert!(
            !copier.is_finished(),
            "copy should be blocked on the stalled writer"
        );
        cancel_signal.cancel();
        let result = tokio::time::timeout(Duration::from_secs(2), copier)
            .await
            .expect("copy did not finish after cancel")
            .expect("copy task panicked");
        assert!(result.is_ok());
        fill.abort();
    }

    #[tokio::test]
    async fn watchdog_resolves_on_no_progress() {
        let cancel = Cancel::new();
        let progress = ProgressClock::new();
        // No progress within the 50 ms window must resolve the watchdog.
        let result = tokio::time::timeout(
            Duration::from_secs(2),
            watchdog(&cancel, &progress, Duration::from_millis(50)),
        )
        .await;
        assert!(result.is_ok(), "watchdog did not resolve");
    }

    #[test]
    fn entry_sessions_register_close_and_deregister() {
        let sessions = WsEntrySessions::new();
        let (registration, mut cancel) = sessions.register("grp", "ent");
        assert_eq!(
            sessions.active_entries(),
            vec![("grp".to_owned(), "ent".to_owned())]
        );
        // Closing signals the waiter.
        sessions.close_entry("grp", "ent");
        assert!(*cancel.borrow_and_update(), "close signal did not arrive");
        // Closing an unknown entry is a no-op.
        sessions.close_entry("grp", "other");
        // Deregistration on drop removes the entry.
        drop(registration);
        assert!(sessions.active_entries().is_empty());
    }

    #[test]
    fn entry_sessions_close_signals_every_session_of_the_entry() {
        let sessions = WsEntrySessions::new();
        let (reg1, mut cancel1) = sessions.register("grp", "ent");
        let (_reg2, mut cancel2) = sessions.register("grp", "ent");
        let (_reg3, mut cancel3) = sessions.register("other", "ent");
        sessions.close_entry("grp", "ent");
        assert!(*cancel1.borrow_and_update());
        assert!(*cancel2.borrow_and_update());
        assert!(
            !*cancel3.borrow_and_update(),
            "a different entry must not be closed"
        );
        // Partial deregistration keeps the remaining handle signallable.
        drop(reg1);
        sessions.close_entry("grp", "ent");
        assert!(*cancel2.borrow_and_update());
        drop(_reg2);
        drop(_reg3);
        assert!(sessions.active_entries().is_empty());
    }

    #[tokio::test]
    async fn entry_sessions_wait_resolves_on_close_signal() {
        let sessions = WsEntrySessions::new();
        let (_registration, cancel) = sessions.register("grp", "ent");
        // Signal from another task, mirroring the registry commit path.
        let closer = {
            let sessions = Arc::clone(&sessions);
            tokio::spawn(async move {
                tokio::time::sleep(Duration::from_millis(20)).await;
                sessions.close_entry("grp", "ent");
            })
        };
        let result =
            tokio::time::timeout(Duration::from_secs(2), wait_for_entry_close(cancel)).await;
        assert!(result.is_ok(), "wait did not resolve on close");
        closer.await.expect("closer task panicked");
    }
}
