//! Restricted SSH enrollment authentication and control channel adapter.
//!
//! Initial enrollment uses SSH `keyboard-interactive` and verifies the signed
//! invite token and applicant public-key possession proof during
//! authentication. Recovery after token expiry uses SSH `publickey` restricted
//! to already bound applicant keys. Enrollment/recovery sessions allow only a
//! single restricted control channel carrying versioned enrollment frames;
//! they never receive business streams.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use nexcab_protocol::enrollment::{
    EnrollCommitted, EnrollConfirm, EnrollError, EnrollRecover, EnrollRequest, EnrollResponse,
    EnrollStatus, EnrollmentErrorCode, EnrollmentMessage, EnrollmentState, GrantRef, GrantResult,
    InviteMode, decode_enrollment_message, encode_enrollment_message,
};
use russh::client::{
    Config as ClientSshConfig, Handler as ClientHandlerTrait, KeyboardInteractiveAuthResponse,
    Msg as ClientMsg, Session as ClientSession,
};
use russh::keys::{PrivateKeyWithHashAlg, PublicKey};
use russh::server::{
    Auth, Config as ServerSshConfig, Handler as ServerHandlerTrait, Msg as ServerMsg,
    Response as ServerAuthResponse, Session as ServerSession,
};
use russh::{Channel, ChannelStream, MethodKind, MethodSet};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, oneshot, watch};

use crate::connection::ConnectionCloser;
use crate::keys::{
    InviteTokenClaims, NodeKeypair, node_id_for_public_key, parse_public_key,
    public_key_fingerprint, random_hex, sign_enrollment_proof, verify_enrollment_proof,
    verify_invite_token,
};
use crate::session::{
    AuthenticatedPeer, SessionHandle, StreamOrder, TransportSession, TransportStream,
};
use crate::{INCOMING_STREAM_QUEUE, TransportError};

pub(crate) const ENROLL_USER: &str = "nexcab-enroll";
pub(crate) const RECOVERY_USER: &str = "nexcab-recovery";
pub(crate) const READY_USER: &str = "nexcab";
const CHALLENGE_PREFIX: &str = "enrollment-challenge:";
const MAX_FRAME_BYTES: usize = 1024 * 1024;

/// Default maximum failed recovery attempts allowed per applicant key within
/// one rate-limit window before that key is rejected uniformly.
pub const DEFAULT_RECOVERY_MAX_FAILURES: u32 = 5;
/// Default recovery failure rate-limit window.
pub const DEFAULT_RECOVERY_FAILURE_WINDOW: Duration = Duration::from_secs(60);
/// Upper bound on tracked per-key failure windows to keep memory bounded.
const MAX_TRACKED_RECOVERY_KEYS: usize = 4096;

struct FailureWindow {
    failures: u32,
    since: Instant,
}

struct RecoveryRateLimiter {
    max_failures: u32,
    window: Duration,
    entries: Mutex<HashMap<String, FailureWindow>>,
}

impl RecoveryRateLimiter {
    fn new(max_failures: u32, window: Duration) -> Self {
        Self {
            max_failures: max_failures.max(1),
            window: if window.is_zero() {
                Duration::from_millis(1)
            } else {
                window
            },
            entries: Mutex::new(HashMap::new()),
        }
    }

    /// Returns whether `key` may attempt recovery now; expired windows reset.
    fn allowed(&self, key: &str) -> bool {
        let Ok(mut entries) = self.entries.lock() else {
            return false;
        };
        let now = Instant::now();
        if let Some(entry) = entries.get(key) {
            if now.duration_since(entry.since) >= self.window {
                entries.remove(key);
                return true;
            }
            return entry.failures < self.max_failures;
        }
        true
    }

    /// Records one failed recovery attempt for `key`.
    fn record_failure(&self, key: &str) {
        let Ok(mut entries) = self.entries.lock() else {
            return;
        };
        let now = Instant::now();
        if let Some(entry) = entries.get_mut(key) {
            if now.duration_since(entry.since) >= self.window {
                *entry = FailureWindow {
                    failures: 1,
                    since: now,
                };
            } else {
                entry.failures = entry.failures.saturating_add(1);
            }
            return;
        }
        // Keep the failure map bounded: drop expired entries first, then
        // evict the oldest entry when the cap is reached.
        entries.retain(|_, entry| now.duration_since(entry.since) < self.window);
        if entries.len() >= MAX_TRACKED_RECOVERY_KEYS {
            if let Some(oldest) = entries
                .iter()
                .min_by_key(|(_, entry)| entry.since)
                .map(|(key, _)| key.clone())
            {
                entries.remove(&oldest);
            }
        }
        entries.insert(
            key.to_owned(),
            FailureWindow {
                failures: 1,
                since: now,
            },
        );
    }

    /// Clears failures after a successful bound recovery operation.
    fn record_success(&self, key: &str) {
        if let Ok(mut entries) = self.entries.lock() {
            entries.remove(key);
        }
    }
}

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

/// Issuer-side view returned by [`EnrollmentAuthority`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EnrollmentView {
    /// Invite mode.
    pub mode: InviteMode,
    /// Current operation state.
    pub state: EnrollmentState,
    /// Per-edge grants.
    pub grants: Vec<GrantResult>,
}

/// Issuer-side persistence interface implemented by the daemon store.
pub trait EnrollmentAuthority: Send + Sync {
    /// Verifies/binds an invite after token and proof verification.
    fn bind(
        &self,
        claims: &InviteTokenClaims,
        applicant_key_openssh: &str,
        operation_id: &str,
        now: u64,
    ) -> Result<String, EnrollmentErrorCode>;
    /// Prepares grants for a bound operation.
    fn prepare(
        &self,
        applicant_node: &str,
        operation_id: &str,
        mode: InviteMode,
        offered: &[GrantRef],
        now: u64,
    ) -> Result<EnrollmentView, EnrollmentErrorCode>;
    /// Confirms and commits active relations.
    fn confirm(
        &self,
        applicant_node: &str,
        operation_id: &str,
        grants: &[GrantRef],
        applicant_addresses: &str,
        now: u64,
    ) -> Result<EnrollmentView, EnrollmentErrorCode>;
    /// Recovers a bound operation after token expiry.
    fn recover(
        &self,
        applicant_node: &str,
        operation_id: &str,
        now: u64,
    ) -> Result<EnrollmentView, EnrollmentErrorCode>;
    /// Returns the bound applicant node id for a public key, if any.
    fn bound_applicant(&self, applicant_key_openssh: &str) -> Option<String>;
    /// Returns whether a key is authorized for a normal Ready session.
    fn ready_key_authorized(&self, _key_openssh: &str) -> bool {
        false
    }
}

/// Passive restricted enrollment listener configuration.
pub struct EnrollmentServerConfig {
    host_key: NodeKeypair,
    authority: Arc<dyn EnrollmentAuthority>,
    recovery_limiter: Arc<RecoveryRateLimiter>,
    ready_sessions: Option<mpsc::Sender<TransportSession>>,
}

impl EnrollmentServerConfig {
    /// Creates a listener configuration with the local host key and authority.
    pub fn new(host_key: NodeKeypair, authority: Arc<dyn EnrollmentAuthority>) -> Self {
        Self {
            host_key,
            authority,
            recovery_limiter: Arc::new(RecoveryRateLimiter::new(
                DEFAULT_RECOVERY_MAX_FAILURES,
                DEFAULT_RECOVERY_FAILURE_WINDOW,
            )),
            ready_sessions: None,
        }
    }

    /// Sets the queue that receives authenticated Ready-role sessions.
    ///
    /// Without a configured queue the Ready authentication path is rejected;
    /// enrollment and recovery sessions stay isolated and are never handed off.
    pub fn with_ready_sessions(mut self, ready_sessions: mpsc::Sender<TransportSession>) -> Self {
        self.ready_sessions = Some(ready_sessions);
        self
    }

    /// Overrides the per-key recovery failure limit and fixed window duration.
    pub fn with_recovery_rate_limit(mut self, max_failures: u32, window: Duration) -> Self {
        self.recovery_limiter = Arc::new(RecoveryRateLimiter::new(max_failures, window));
        self
    }

    /// Returns the local node id.
    pub fn node_id(&self) -> String {
        self.host_key.node_id()
    }
}

/// Passive enrollment SSH listener.
pub struct EnrollmentServer {
    listener: TcpListener,
    config: Arc<EnrollmentServerConfig>,
}

impl EnrollmentServer {
    /// Binds the listener on `addr`.
    pub async fn bind(
        addr: SocketAddr,
        config: EnrollmentServerConfig,
    ) -> Result<Self, TransportError> {
        let listener = TcpListener::bind(addr).await?;
        Ok(Self {
            listener,
            config: Arc::new(config),
        })
    }

    /// Returns the bound local address.
    pub fn local_addr(&self) -> Result<SocketAddr, TransportError> {
        self.listener.local_addr().map_err(TransportError::Io)
    }

    /// Serves connections until `shutdown` becomes true or is dropped.
    pub async fn serve_until(self, mut shutdown: watch::Receiver<bool>) {
        loop {
            if *shutdown.borrow() {
                break;
            }
            tokio::select! {
                changed = shutdown.changed() => {
                    if changed.is_err() || *shutdown.borrow() {
                        break;
                    }
                }
                accepted = self.listener.accept() => {
                    let Ok((stream, _peer)) = accepted else { break; };
                    let _ = stream.set_nodelay(true);
                    let config = Arc::clone(&self.config);
                    tokio::spawn(async move {
                        let (incoming_tx, incoming_rx) = mpsc::channel(INCOMING_STREAM_QUEUE);
                        let (established_tx, established_rx) = oneshot::channel();
                        let (closed_tx, closed_rx) = watch::channel(false);
                        let order = Arc::new(StreamOrder::new());
                        let handler = ServerHandlerImpl::new(
                            config.clone(),
                            Some(incoming_tx),
                            Some(established_tx),
                            Arc::clone(&order),
                        );
                        let mut methods = MethodSet::empty();
                        methods.push(MethodKind::PublicKey);
                        methods.push(MethodKind::KeyboardInteractive);
                        let ssh_config = Arc::new(ServerSshConfig {
                            keys: vec![config.host_key.private_key().clone()],
                            methods,
                            ..Default::default()
                        });
                        let Ok(running) = russh::server::run_stream(ssh_config, stream, handler).await else {
                            return;
                        };
                        let running = tokio::spawn(async move {
                            let _ = running.await;
                            let _ = closed_tx.send(true);
                        });
                        // Ready sessions are handed to the dispatcher queue; other
                        // roles stay inside the enrollment handler and never yield a
                        // transport session.
                        if let Ok((handle, peer)) = established_rx.await {
                            let session = TransportSession::new(
                                SessionHandle::Server(handle),
                                incoming_rx,
                                Some(closed_rx),
                                ConnectionCloser::none(),
                                peer,
                                order,
                            );
                            match &config.ready_sessions {
                                Some(ready) => {
                                    if let Err(rejected) = ready.send(session).await {
                                        let _ = rejected.0.disconnect().await;
                                    }
                                }
                                None => {
                                    let _ = session.disconnect().await;
                                }
                            }
                        }
                        let _ = running.await;
                    });
                }
            }
        }
    }
}

#[derive(Clone)]
enum Role {
    Pending,
    Enrollment {
        applicant_node: String,
        operation_id: String,
    },
    Recovery {
        applicant_node: String,
        key_openssh: String,
    },
    Ready,
}

struct ServerHandlerImpl {
    config: Arc<EnrollmentServerConfig>,
    role: Role,
    challenge: Option<String>,
    control_open: bool,
    auth_attempts: Arc<std::sync::atomic::AtomicUsize>,
    incoming: Option<mpsc::Sender<TransportStream>>,
    established: Option<oneshot::Sender<(russh::server::Handle, AuthenticatedPeer)>>,
    authenticated: Option<PublicKey>,
    order: Arc<StreamOrder>,
}

impl ServerHandlerImpl {
    fn new(
        config: Arc<EnrollmentServerConfig>,
        incoming: Option<mpsc::Sender<TransportStream>>,
        established: Option<oneshot::Sender<(russh::server::Handle, AuthenticatedPeer)>>,
        order: Arc<StreamOrder>,
    ) -> Self {
        Self {
            config,
            role: Role::Pending,
            challenge: None,
            control_open: false,
            auth_attempts: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
            incoming,
            established,
            authenticated: None,
            order,
        }
    }
}

impl ServerHandlerTrait for ServerHandlerImpl {
    type Error = russh::Error;

    async fn auth_keyboard_interactive<'a>(
        &'a mut self,
        user: &str,
        _submethods: &str,
        response: Option<ServerAuthResponse<'a>>,
    ) -> Result<Auth, Self::Error> {
        if response.is_none() {
            self.auth_attempts
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            if user != ENROLL_USER {
                return Ok(Auth::reject());
            }
            let challenge = random_hex(16);
            self.challenge = Some(challenge.clone());
            return Ok(Auth::Partial {
                name: "nexcab-enrollment".into(),
                instructions: "return token, operation id, applicant key and proof".into(),
                prompts: vec![(format!("{CHALLENGE_PREFIX}{challenge}").into(), false)].into(),
            });
        }
        let Some(challenge) = self.challenge.clone() else {
            return Ok(Auth::reject());
        };
        let mut responses = response.expect("checked some");
        let Some(first) = responses.next() else {
            return Ok(Auth::reject());
        };
        let text = String::from_utf8_lossy(&first).to_string();
        let parts: Vec<&str> = text.splitn(5, '|').collect();
        if parts.len() != 5 || parts[0] != "enroll" {
            return Ok(Auth::reject());
        }
        let token = parts[1];
        let operation_id = parts[2];
        let applicant_key = parts[3];
        let proof_hex = parts[4];
        let Ok(applicant_pub) = parse_public_key(applicant_key) else {
            return Ok(Auth::reject());
        };
        if verify_enrollment_proof(&applicant_pub, &challenge, token, operation_id, proof_hex)
            .is_err()
        {
            return Ok(Auth::reject());
        }
        let now = now_secs();
        let Ok(claims) = verify_invite_token(&self.config.host_key, token, now) else {
            return Ok(Auth::reject());
        };
        let Ok(applicant_node) =
            self.config
                .authority
                .bind(&claims, applicant_key, operation_id, now)
        else {
            return Ok(Auth::reject());
        };
        if applicant_node != node_id_for_public_key(&applicant_pub) {
            return Ok(Auth::reject());
        }
        self.role = Role::Enrollment {
            applicant_node,
            operation_id: operation_id.to_owned(),
        };
        Ok(Auth::Accept)
    }

    async fn auth_publickey_offered(
        &mut self,
        user: &str,
        public_key: &PublicKey,
    ) -> Result<Auth, Self::Error> {
        let key = public_key.to_openssh().unwrap_or_default();
        match user {
            RECOVERY_USER => {
                if !self.config.recovery_limiter.allowed(&key) {
                    return Ok(Auth::reject());
                }
                if self.config.authority.bound_applicant(&key).is_some() {
                    Ok(Auth::Accept)
                } else {
                    self.config.recovery_limiter.record_failure(&key);
                    Ok(Auth::reject())
                }
            }
            READY_USER
                if self.config.ready_sessions.is_some()
                    && self.config.authority.ready_key_authorized(&key) =>
            {
                Ok(Auth::Accept)
            }
            READY_USER | ENROLL_USER => Ok(Auth::reject()),
            _ => Ok(Auth::reject()),
        }
    }

    async fn auth_publickey(
        &mut self,
        user: &str,
        public_key: &PublicKey,
    ) -> Result<Auth, Self::Error> {
        let key = public_key.to_openssh().unwrap_or_default();
        match user {
            RECOVERY_USER => {
                if !self.config.recovery_limiter.allowed(&key) {
                    return Ok(Auth::reject());
                }
                match self.config.authority.bound_applicant(&key) {
                    Some(applicant_node) => {
                        self.role = Role::Recovery {
                            applicant_node,
                            key_openssh: key,
                        };
                        Ok(Auth::Accept)
                    }
                    None => {
                        self.config.recovery_limiter.record_failure(&key);
                        Ok(Auth::reject())
                    }
                }
            }
            READY_USER
                if self.config.ready_sessions.is_some()
                    && self.config.authority.ready_key_authorized(&key) =>
            {
                self.role = Role::Ready;
                self.authenticated = Some(public_key.clone());
                Ok(Auth::Accept)
            }
            _ => Ok(Auth::reject()),
        }
    }

    async fn auth_succeeded(&mut self, session: &mut ServerSession) -> Result<(), Self::Error> {
        if matches!(self.role, Role::Ready) {
            if let (Some(established), Some(key)) =
                (self.established.take(), self.authenticated.as_ref())
            {
                if let Ok(peer) = AuthenticatedPeer::from_public_key(key) {
                    let _ = established.send((session.handle(), peer));
                }
            }
        }
        Ok(())
    }

    async fn data(
        &mut self,
        channel: russh::ChannelId,
        data: &[u8],
        _session: &mut ServerSession,
    ) -> Result<(), Self::Error> {
        self.order.on_data(channel, data.len());
        Ok(())
    }

    async fn channel_open_session(
        &mut self,
        channel: Channel<ServerMsg>,
        _session: &mut ServerSession,
    ) -> Result<bool, Self::Error> {
        match self.role.clone() {
            Role::Enrollment {
                applicant_node,
                operation_id,
            } => {
                if self.control_open {
                    return Ok(false);
                }
                self.control_open = true;
                let config = Arc::clone(&self.config);
                let role = Role::Enrollment {
                    applicant_node,
                    operation_id,
                };
                tokio::spawn(async move {
                    serve_control(channel.into_stream(), role, config).await;
                });
                Ok(true)
            }
            Role::Recovery {
                applicant_node,
                key_openssh,
            } => {
                if self.control_open {
                    return Ok(false);
                }
                self.control_open = true;
                let config = Arc::clone(&self.config);
                let role = Role::Recovery {
                    applicant_node,
                    key_openssh,
                };
                tokio::spawn(async move {
                    serve_control(channel.into_stream(), role, config).await;
                });
                Ok(true)
            }
            Role::Ready => {
                // Ready-role channels belong to CAB-010; enrollment and recovery
                // roles never expose streams to business consumers.
                match &self.incoming {
                    Some(incoming) => {
                        let open_seq = self.order.register_peer_channel(channel.id());
                        match incoming
                            .try_send(TransportStream::from_server(channel, Some(open_seq)))
                        {
                            Ok(()) => Ok(true),
                            Err(_) => Ok(false),
                        }
                    }
                    None => Ok(false),
                }
            }
            Role::Pending => Ok(false),
        }
    }
}

async fn serve_control(
    stream: ChannelStream<ServerMsg>,
    role: Role,
    config: Arc<EnrollmentServerConfig>,
) {
    let (mut reader, mut writer) = tokio::io::split(stream);
    loop {
        let Ok(payload) = read_enrollment_frame(&mut reader).await else {
            break;
        };
        let Ok(message) = decode_enrollment_message(&payload) else {
            let _ = write_enrollment_message(
                &mut writer,
                &EnrollmentMessage::Error(EnrollError {
                    protocol: nexcab_protocol::enrollment::ENROLLMENT_PROTOCOL_VERSION,
                    code: EnrollmentErrorCode::InvalidGrants,
                }),
            )
            .await;
            break;
        };
        let now = now_secs();
        let response = match &role {
            Role::Enrollment {
                applicant_node,
                operation_id,
            } => handle_enrollment_message(&config, applicant_node, operation_id, message, now),
            Role::Recovery {
                applicant_node,
                key_openssh,
            } => handle_recovery_message(&config, applicant_node, key_openssh, message, now),
            _ => error_message(EnrollmentErrorCode::IdentityMismatch),
        };
        if write_enrollment_message(&mut writer, &response)
            .await
            .is_err()
        {
            break;
        }
        if matches!(response, EnrollmentMessage::Error(_)) {
            break;
        }
    }
    let _ = writer.shutdown().await;
}

fn error_message(code: EnrollmentErrorCode) -> EnrollmentMessage {
    EnrollmentMessage::Error(EnrollError {
        protocol: nexcab_protocol::enrollment::ENROLLMENT_PROTOCOL_VERSION,
        code,
    })
}

fn view_message(operation_id: &str, view: EnrollmentView, committed: bool) -> EnrollmentMessage {
    let grants: Vec<GrantResult> = view.grants;
    if committed {
        EnrollmentMessage::Committed(EnrollCommitted {
            protocol: nexcab_protocol::enrollment::ENROLLMENT_PROTOCOL_VERSION,
            operation_id: operation_id.to_owned(),
            mode: view.mode,
            state: view.state,
            grants,
        })
    } else {
        EnrollmentMessage::Status(EnrollStatus {
            protocol: nexcab_protocol::enrollment::ENROLLMENT_PROTOCOL_VERSION,
            operation_id: operation_id.to_owned(),
            mode: view.mode,
            state: view.state,
            grants,
        })
    }
}

fn handle_enrollment_message(
    config: &EnrollmentServerConfig,
    applicant_node: &str,
    bound_operation: &str,
    message: EnrollmentMessage,
    now: u64,
) -> EnrollmentMessage {
    let local_node = config.node_id();
    match message {
        EnrollmentMessage::Request(request) => {
            if request.operation_id != bound_operation {
                return error_message(EnrollmentErrorCode::IdentityMismatch);
            }
            if request.applicant != applicant_node || request.issuer != local_node {
                return error_message(EnrollmentErrorCode::IdentityMismatch);
            }
            match config.authority.prepare(
                applicant_node,
                &request.operation_id,
                request.mode,
                &request.grants,
                now,
            ) {
                Ok(view) => {
                    let grants: Vec<GrantRef> = view
                        .grants
                        .iter()
                        .map(|item| GrantRef {
                            caller: item.caller.clone(),
                            owner: item.owner.clone(),
                            grant_id: item.grant_id.clone(),
                        })
                        .collect();
                    EnrollmentMessage::Response(EnrollResponse {
                        protocol: nexcab_protocol::enrollment::ENROLLMENT_PROTOCOL_VERSION,
                        operation_id: request.operation_id,
                        mode: view.mode,
                        state: EnrollmentState::Pending,
                        grants,
                    })
                }
                Err(code) => error_message(code),
            }
        }
        EnrollmentMessage::Confirm(confirm) => {
            if confirm.operation_id != bound_operation {
                return error_message(EnrollmentErrorCode::IdentityMismatch);
            }
            match config.authority.confirm(
                applicant_node,
                &confirm.operation_id,
                &confirm.grants,
                "",
                now,
            ) {
                Ok(view) => view_message(&confirm.operation_id, view, true),
                Err(code) => error_message(code),
            }
        }
        _ => error_message(EnrollmentErrorCode::InvalidGrants),
    }
}

fn handle_recovery_message(
    config: &EnrollmentServerConfig,
    applicant_node: &str,
    key_openssh: &str,
    message: EnrollmentMessage,
    now: u64,
) -> EnrollmentMessage {
    if !config.recovery_limiter.allowed(key_openssh) {
        return error_message(EnrollmentErrorCode::IdentityMismatch);
    }
    let reject_uniform = |limiter: &RecoveryRateLimiter| {
        limiter.record_failure(key_openssh);
        error_message(EnrollmentErrorCode::IdentityMismatch)
    };
    match message {
        EnrollmentMessage::Recover(recover) => {
            match config
                .authority
                .recover(applicant_node, &recover.operation_id, now)
            {
                Ok(view) => {
                    config.recovery_limiter.record_success(key_openssh);
                    view_message(&recover.operation_id, view, false)
                }
                Err(
                    EnrollmentErrorCode::IdentityMismatch | EnrollmentErrorCode::OperationNotFound,
                ) => reject_uniform(&config.recovery_limiter),
                Err(code) => error_message(code),
            }
        }
        EnrollmentMessage::Confirm(confirm) => {
            match config.authority.confirm(
                applicant_node,
                &confirm.operation_id,
                &confirm.grants,
                "",
                now,
            ) {
                Ok(view) => {
                    config.recovery_limiter.record_success(key_openssh);
                    view_message(&confirm.operation_id, view, true)
                }
                Err(
                    EnrollmentErrorCode::IdentityMismatch | EnrollmentErrorCode::OperationNotFound,
                ) => reject_uniform(&config.recovery_limiter),
                Err(code) => error_message(code),
            }
        }
        _ => error_message(EnrollmentErrorCode::InvalidGrants),
    }
}

async fn write_enrollment_frame<W: AsyncWriteExt + Unpin>(
    writer: &mut W,
    message: &EnrollmentMessage,
) -> Result<(), TransportError> {
    let payload = encode_enrollment_message(message)
        .map_err(|e| TransportError::InvalidInput(e.to_string()))?;
    let len = u32::try_from(payload.len())
        .map_err(|_| TransportError::InvalidInput("frame too large".to_owned()))?;
    if payload.len() > MAX_FRAME_BYTES {
        return Err(TransportError::InvalidInput("frame too large".to_owned()));
    }
    writer
        .write_all(&len.to_be_bytes())
        .await
        .map_err(TransportError::Io)?;
    writer
        .write_all(&payload)
        .await
        .map_err(TransportError::Io)?;
    writer.flush().await.map_err(TransportError::Io)
}

async fn write_enrollment_message<W: AsyncWriteExt + Unpin>(
    writer: &mut W,
    message: &EnrollmentMessage,
) -> Result<(), TransportError> {
    write_enrollment_frame(writer, message).await
}

async fn read_enrollment_frame<R: AsyncReadExt + Unpin>(
    reader: &mut R,
) -> Result<Vec<u8>, TransportError> {
    let mut header = [0u8; 4];
    reader
        .read_exact(&mut header)
        .await
        .map_err(TransportError::Io)?;
    let len = u32::from_be_bytes(header) as usize;
    if len == 0 || len > MAX_FRAME_BYTES {
        return Err(TransportError::InvalidInput(
            "invalid frame length".to_owned(),
        ));
    }
    let mut payload = vec![0u8; len];
    reader
        .read_exact(&mut payload)
        .await
        .map_err(TransportError::Io)?;
    Ok(payload)
}

/// Active enrollment client configuration.
pub struct EnrollmentClientConfig {
    client_key: NodeKeypair,
    expected_server_key: Option<PublicKey>,
    expected_fingerprint: Option<String>,
    handshake_timeout: Duration,
}

impl EnrollmentClientConfig {
    /// Creates a client configuration pinned to the issuer host key.
    pub fn new(client_key: NodeKeypair, expected_server_key: PublicKey) -> Self {
        Self {
            client_key,
            expected_server_key: Some(expected_server_key),
            expected_fingerprint: None,
            handshake_timeout: Duration::from_secs(10),
        }
    }

    /// Creates a client configuration pinned to an OpenSSH SHA-256 fingerprint.
    pub fn new_pinned(client_key: NodeKeypair, fingerprint: &str) -> Self {
        Self {
            client_key,
            expected_server_key: None,
            expected_fingerprint: Some(fingerprint.to_owned()),
            handshake_timeout: Duration::from_secs(10),
        }
    }

    /// Overrides the handshake timeout.
    pub fn with_handshake_timeout(mut self, timeout: Duration) -> Self {
        self.handshake_timeout = timeout;
        self
    }
}

/// Callback used by the applicant daemon to persist the pending local
/// operation before confirming it with the issuer.
pub trait EnrollmentClientRecorder: Send + Sync {
    /// Records prepared grants and issuer identity for `operation_id`.
    fn on_prepared(
        &self,
        operation_id: &str,
        issuer_node: &str,
        issuer_key_openssh: &str,
        mode: InviteMode,
        grants: &[GrantRef],
    ) -> Result<(), EnrollmentErrorCode>;
}

/// Client-side enrollment error.
#[derive(Debug)]
pub enum EnrollmentClientError {
    /// Transport or protocol failure.
    Transport(TransportError),
    /// Issuer rejected the request with a typed code.
    Rejected(EnrollmentErrorCode),
    /// Server key did not match the pinned identity before auth.
    PinMismatch,
    /// Unexpected response type/version.
    UnexpectedResponse(String),
}

impl std::fmt::Display for EnrollmentClientError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Transport(error) => write!(f, "enrollment transport error: {error}"),
            Self::Rejected(code) => write!(f, "enrollment rejected: {}", code.as_str()),
            Self::PinMismatch => write!(f, "issuer public key did not match the pinned key"),
            Self::UnexpectedResponse(message) => {
                write!(f, "unexpected enrollment response: {message}")
            }
        }
    }
}

impl std::error::Error for EnrollmentClientError {}

impl From<TransportError> for EnrollmentClientError {
    fn from(error: TransportError) -> Self {
        Self::Transport(error)
    }
}

impl From<std::io::Error> for EnrollmentClientError {
    fn from(error: std::io::Error) -> Self {
        Self::Transport(TransportError::Io(error))
    }
}

struct ClientHandler {
    expected_server_key: Option<PublicKey>,
    expected_fingerprint: Option<String>,
    observed_server_key: Arc<std::sync::Mutex<Option<PublicKey>>>,
    pin_mismatch: Arc<std::sync::atomic::AtomicBool>,
}

impl ClientHandlerTrait for ClientHandler {
    type Error = russh::Error;

    async fn check_server_key(
        &mut self,
        server_public_key: &PublicKey,
    ) -> Result<bool, Self::Error> {
        let ok = match (&self.expected_server_key, &self.expected_fingerprint) {
            (Some(expected), _) => server_public_key == expected,
            (None, Some(expected)) => &public_key_fingerprint(server_public_key) == expected,
            (None, None) => false,
        };
        if ok {
            if let Ok(mut slot) = self.observed_server_key.lock() {
                *slot = Some(server_public_key.clone());
            }
        } else {
            self.pin_mismatch
                .store(true, std::sync::atomic::Ordering::SeqCst);
        }
        Ok(ok)
    }

    async fn server_channel_open_session(
        &mut self,
        _channel: Channel<ClientMsg>,
        _session: &mut ClientSession,
    ) -> Result<(), Self::Error> {
        Ok(())
    }
}

async fn connect_pinned(
    addr: SocketAddr,
    config: &EnrollmentClientConfig,
) -> Result<(russh::client::Handle<ClientHandler>, PublicKey), EnrollmentClientError> {
    let stream = tokio::time::timeout(config.handshake_timeout, TcpStream::connect(addr))
        .await
        .map_err(|_| TransportError::HandshakeTimeout)??;
    stream.set_nodelay(true)?;
    let pin_mismatch = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let observed_server_key = Arc::new(std::sync::Mutex::new(None));
    let handler = ClientHandler {
        expected_server_key: config.expected_server_key.clone(),
        expected_fingerprint: config.expected_fingerprint.clone(),
        observed_server_key: Arc::clone(&observed_server_key),
        pin_mismatch: Arc::clone(&pin_mismatch),
    };
    let result = tokio::time::timeout(
        config.handshake_timeout,
        russh::client::connect_stream(Arc::new(ClientSshConfig::default()), stream, handler),
    )
    .await
    .map_err(|_| TransportError::HandshakeTimeout)?;
    match result {
        Ok(handle) => {
            let key = observed_server_key
                .lock()
                .ok()
                .and_then(|slot| slot.clone())
                .ok_or(EnrollmentClientError::PinMismatch)?;
            Ok((handle, key))
        }
        Err(error) => {
            if pin_mismatch.load(std::sync::atomic::Ordering::SeqCst) {
                Err(EnrollmentClientError::PinMismatch)
            } else {
                Err(EnrollmentClientError::Transport(TransportError::Ssh(error)))
            }
        }
    }
}

fn protocol_response_to_error(message: &EnrollmentMessage) -> Option<EnrollmentErrorCode> {
    match message {
        EnrollmentMessage::Error(error) => Some(error.code),
        _ => None,
    }
}

async fn send_and_receive(
    stream: &mut ChannelStream<ClientMsg>,
    message: &EnrollmentMessage,
) -> Result<EnrollmentMessage, EnrollmentClientError> {
    write_enrollment_frame(stream, message).await?;
    let payload = read_enrollment_frame(stream).await?;
    let response = decode_enrollment_message(&payload)
        .map_err(|e| EnrollmentClientError::UnexpectedResponse(e.to_string()))?;
    if let Some(code) = protocol_response_to_error(&response) {
        return Err(EnrollmentClientError::Rejected(code));
    }
    Ok(response)
}

/// Runs the full enrollment exchange from an applicant node.
///
/// Returns the committed operation status after the issuer atomically commits
/// the exact prepared grant list. A lost final response is recoverable through
/// [`enroll_recover`] using the same applicant key and operation id.
pub async fn enroll_link(
    addr: SocketAddr,
    config: &EnrollmentClientConfig,
    token: &str,
    operation_id: &str,
    mode: InviteMode,
    offered_grant_id: Option<&str>,
    recorder: Option<&dyn EnrollmentClientRecorder>,
) -> Result<EnrollmentMessage, EnrollmentClientError> {
    let (mut handle, issuer_pub) = connect_pinned(addr, config).await?;
    let issuer_node = node_id_for_public_key(&issuer_pub);
    let issuer_key = issuer_pub.to_openssh().map_err(TransportError::Key)?;
    let start = tokio::time::timeout(
        config.handshake_timeout,
        handle.authenticate_keyboard_interactive_start(ENROLL_USER, None::<String>),
    )
    .await
    .map_err(|_| TransportError::HandshakeTimeout)?
    .map_err(|error| EnrollmentClientError::Transport(TransportError::Ssh(error)))?;
    let challenge = match start {
        KeyboardInteractiveAuthResponse::InfoRequest { prompts, .. } => {
            let prompt = prompts
                .first()
                .ok_or_else(|| {
                    EnrollmentClientError::UnexpectedResponse("missing challenge prompt".to_owned())
                })?
                .prompt
                .clone();
            prompt
                .strip_prefix(CHALLENGE_PREFIX)
                .ok_or_else(|| {
                    EnrollmentClientError::UnexpectedResponse("bad challenge prompt".to_owned())
                })?
                .to_string()
        }
        _ => {
            return Err(EnrollmentClientError::UnexpectedResponse(
                "enrollment auth did not request challenge".to_owned(),
            ));
        }
    };
    let proof = sign_enrollment_proof(&config.client_key, &challenge, token, operation_id)?;
    let applicant_key = config
        .client_key
        .public_key()
        .to_openssh()
        .map_err(|error| EnrollmentClientError::Transport(TransportError::Key(error)))?;
    let response = format!("enroll|{token}|{operation_id}|{applicant_key}|{proof}");
    let auth_result = tokio::time::timeout(
        config.handshake_timeout,
        handle.authenticate_keyboard_interactive_respond(vec![response]),
    )
    .await
    .map_err(|_| TransportError::HandshakeTimeout)?
    .map_err(|error| EnrollmentClientError::Transport(TransportError::Ssh(error)))?;
    match auth_result {
        KeyboardInteractiveAuthResponse::Success => {}
        _ => {
            return Err(EnrollmentClientError::Rejected(
                EnrollmentErrorCode::InvalidToken,
            ));
        }
    }
    let channel = handle
        .channel_open_session()
        .await
        .map_err(|error| EnrollmentClientError::Transport(TransportError::Ssh(error)))?;
    let mut stream = channel.into_stream();
    let applicant_node = config.client_key.node_id();
    let offered: Vec<GrantRef> = match mode {
        InviteMode::Outbound => Vec::new(),
        InviteMode::Mutual => {
            let Some(grant_id) = offered_grant_id else {
                return Err(EnrollmentClientError::UnexpectedResponse(
                    "mutual enrollment requires an offered grant id".to_owned(),
                ));
            };
            vec![GrantRef {
                caller: issuer_node.clone(),
                owner: applicant_node.clone(),
                grant_id: grant_id.to_owned(),
            }]
        }
    };
    let request = EnrollmentMessage::Request(EnrollRequest {
        protocol: nexcab_protocol::enrollment::ENROLLMENT_PROTOCOL_VERSION,
        operation_id: operation_id.to_owned(),
        mode,
        applicant: applicant_node,
        issuer: issuer_node.clone(),
        grants: offered,
    });
    let response = send_and_receive(&mut stream, &request).await?;
    let EnrollmentMessage::Response(response) = response else {
        return Err(EnrollmentClientError::UnexpectedResponse(
            "expected enroll.response".to_owned(),
        ));
    };
    if response.operation_id != operation_id || response.mode != mode {
        return Err(EnrollmentClientError::UnexpectedResponse(
            "response operation/mode mismatch".to_owned(),
        ));
    }
    if let Some(recorder) = recorder {
        recorder
            .on_prepared(
                operation_id,
                &issuer_node,
                &issuer_key,
                mode,
                &response.grants,
            )
            .map_err(EnrollmentClientError::Rejected)?;
    }
    let confirm = EnrollmentMessage::Confirm(EnrollConfirm {
        protocol: nexcab_protocol::enrollment::ENROLLMENT_PROTOCOL_VERSION,
        operation_id: operation_id.to_owned(),
        grants: response.grants,
    });
    let committed = send_and_receive(&mut stream, &confirm).await?;
    if !matches!(committed, EnrollmentMessage::Committed(_)) {
        return Err(EnrollmentClientError::UnexpectedResponse(
            "expected enroll.committed".to_owned(),
        ));
    }
    Ok(committed)
}

/// Recovers a bound operation over the restricted publickey recovery path.
///
/// The caller's key must be the applicant key bound to the operation; no
/// active relation and no unexpired token are required.
pub async fn enroll_recover(
    addr: SocketAddr,
    config: &EnrollmentClientConfig,
    operation_id: &str,
) -> Result<EnrollmentMessage, EnrollmentClientError> {
    let (mut handle, _issuer_pub) = connect_pinned(addr, config).await?;
    let key = PrivateKeyWithHashAlg::new(Arc::new(config.client_key.private_key().clone()), None);
    let auth = tokio::time::timeout(
        config.handshake_timeout,
        handle.authenticate_publickey(RECOVERY_USER, key),
    )
    .await
    .map_err(|_| TransportError::HandshakeTimeout)?
    .map_err(|error| EnrollmentClientError::Transport(TransportError::Ssh(error)))?;
    if !auth.success() {
        return Err(EnrollmentClientError::Rejected(
            EnrollmentErrorCode::IdentityMismatch,
        ));
    }
    let channel = handle
        .channel_open_session()
        .await
        .map_err(|error| EnrollmentClientError::Transport(TransportError::Ssh(error)))?;
    let mut stream = channel.into_stream();
    let recover = EnrollmentMessage::Recover(EnrollRecover {
        protocol: nexcab_protocol::enrollment::ENROLLMENT_PROTOCOL_VERSION,
        operation_id: operation_id.to_owned(),
    });
    let response = send_and_receive(&mut stream, &recover).await?;
    if !matches!(response, EnrollmentMessage::Status(_)) {
        return Err(EnrollmentClientError::UnexpectedResponse(
            "expected enroll.status".to_owned(),
        ));
    }
    Ok(response)
}

/// Confirms a bound pending operation on the recovery channel.
pub async fn enroll_recover_confirm(
    addr: SocketAddr,
    config: &EnrollmentClientConfig,
    operation_id: &str,
    grants: &[GrantRef],
) -> Result<EnrollmentMessage, EnrollmentClientError> {
    let (mut handle, _issuer_pub) = connect_pinned(addr, config).await?;
    let key = PrivateKeyWithHashAlg::new(Arc::new(config.client_key.private_key().clone()), None);
    let auth = tokio::time::timeout(
        config.handshake_timeout,
        handle.authenticate_publickey(RECOVERY_USER, key),
    )
    .await
    .map_err(|_| TransportError::HandshakeTimeout)?
    .map_err(|error| EnrollmentClientError::Transport(TransportError::Ssh(error)))?;
    if !auth.success() {
        return Err(EnrollmentClientError::Rejected(
            EnrollmentErrorCode::IdentityMismatch,
        ));
    }
    let channel = handle
        .channel_open_session()
        .await
        .map_err(|error| EnrollmentClientError::Transport(TransportError::Ssh(error)))?;
    let mut stream = channel.into_stream();
    let confirm = EnrollmentMessage::Confirm(EnrollConfirm {
        protocol: nexcab_protocol::enrollment::ENROLLMENT_PROTOCOL_VERSION,
        operation_id: operation_id.to_owned(),
        grants: grants.to_vec(),
    });
    let response = send_and_receive(&mut stream, &confirm).await?;
    if !matches!(response, EnrollmentMessage::Committed(_)) {
        return Err(EnrollmentClientError::UnexpectedResponse(
            "expected enroll.committed".to_owned(),
        ));
    }
    Ok(response)
}
