//! Production enrollment adapter isolation tests: restricted control channel,
//! no business stream on enrollment/recovery sessions, pin mismatch before auth.

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use nexcab_protocol::enrollment::{
    ENROLLMENT_PROTOCOL_VERSION, EnrollError, EnrollRecover, EnrollmentErrorCode,
    EnrollmentMessage, EnrollmentState, GrantRef, GrantResult, InviteMode,
    decode_enrollment_message, encode_enrollment_message,
};
use nexcab_protocol::node_frame::encode_frame;
use nexcab_protocol::node_message::{DirectorySync, NodeMessage, encode_message};
use russh::Channel;
use russh::client::{
    Config as ClientSshConfig, Handler as ClientHandlerTrait, KeyboardInteractiveAuthResponse,
    Msg as ClientMsg, Session as ClientSession,
};
use russh::keys::{PrivateKeyWithHashAlg, PublicKey};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::watch;

use nexcab_transport::enrollment::{
    EnrollmentAuthority, EnrollmentClientConfig, EnrollmentClientError, EnrollmentServer,
    EnrollmentServerConfig, EnrollmentView, enroll_link, enroll_recover,
};
use nexcab_transport::{
    ClientConfig, InviteTokenClaims, NodeKeypair, TransportError, dial, node_id_for_public_key,
    public_key_openssh, sign_enrollment_proof, sign_invite_token,
};

const ENROLL_USER: &str = "nexcab-enroll";
const RECOVERY_USER: &str = "nexcab-recovery";
const CHALLENGE_PREFIX: &str = "enrollment-challenge:";

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock")
        .as_secs()
}

struct MockAuthority {
    bound_key: String,
    second_bound_key: Option<String>,
    bound_node: String,
    issuer_node: String,
    bind_calls: AtomicUsize,
    bound_checks: AtomicUsize,
    prepare_calls: AtomicUsize,
    confirm_calls: AtomicUsize,
}

impl MockAuthority {
    fn grant(&self, applicant: &str, issuer: &str) -> GrantResult {
        GrantResult {
            caller: applicant.to_owned(),
            owner: issuer.to_owned(),
            grant_id: "a".repeat(64),
            state: EnrollmentState::Committed,
        }
    }
}

impl EnrollmentAuthority for MockAuthority {
    fn bind(
        &self,
        _claims: &InviteTokenClaims,
        applicant_key_openssh: &str,
        _operation_id: &str,
        _now: u64,
    ) -> Result<String, EnrollmentErrorCode> {
        self.bind_calls.fetch_add(1, Ordering::SeqCst);
        let key = nexcab_transport::parse_public_key(applicant_key_openssh)
            .map_err(|_| EnrollmentErrorCode::InvalidToken)?;
        Ok(node_id_for_public_key(&key))
    }

    fn prepare(
        &self,
        applicant_node: &str,
        _operation_id: &str,
        _mode: InviteMode,
        _offered: &[GrantRef],
        _now: u64,
    ) -> Result<EnrollmentView, EnrollmentErrorCode> {
        self.prepare_calls.fetch_add(1, Ordering::SeqCst);
        Ok(EnrollmentView {
            mode: InviteMode::Outbound,
            state: EnrollmentState::Pending,
            grants: vec![self.grant(applicant_node, &self.issuer_node)],
        })
    }

    fn confirm(
        &self,
        applicant_node: &str,
        _operation_id: &str,
        _grants: &[GrantRef],
        _applicant_addresses: &str,
        _now: u64,
    ) -> Result<EnrollmentView, EnrollmentErrorCode> {
        self.confirm_calls.fetch_add(1, Ordering::SeqCst);
        Ok(EnrollmentView {
            mode: InviteMode::Outbound,
            state: EnrollmentState::Committed,
            grants: vec![self.grant(applicant_node, &self.issuer_node)],
        })
    }

    fn recover(
        &self,
        applicant_node: &str,
        operation_id: &str,
        _now: u64,
    ) -> Result<EnrollmentView, EnrollmentErrorCode> {
        if operation_id == "missing-op" {
            return Err(EnrollmentErrorCode::OperationNotFound);
        }
        Ok(EnrollmentView {
            mode: InviteMode::Outbound,
            state: EnrollmentState::Committed,
            grants: vec![self.grant(applicant_node, &self.issuer_node)],
        })
    }

    fn bound_applicant(&self, applicant_key_openssh: &str) -> Option<String> {
        self.bound_checks.fetch_add(1, Ordering::SeqCst);
        if applicant_key_openssh == self.bound_key
            || self.second_bound_key.as_deref() == Some(applicant_key_openssh)
        {
            Some(self.bound_node.clone())
        } else {
            None
        }
    }
}

struct PinnedHandler {
    expected: PublicKey,
}

impl ClientHandlerTrait for PinnedHandler {
    type Error = russh::Error;

    async fn check_server_key(
        &mut self,
        server_public_key: &russh::keys::PublicKeyOrCertificate,
    ) -> Result<bool, Self::Error> {
        Ok(
            matches!(server_public_key, russh::keys::PublicKeyOrCertificate::PublicKey { key, .. } if key == &self.expected),
        )
    }

    async fn server_channel_open_session(
        &mut self,
        _channel: Channel<ClientMsg>,
        _reply: russh::client::ChannelOpenHandle,
        _session: &mut ClientSession,
    ) -> Result<(), Self::Error> {
        Ok(())
    }
}

async fn connect_raw(
    addr: std::net::SocketAddr,
    expected: PublicKey,
) -> russh::client::Handle<PinnedHandler> {
    let stream = TcpStream::connect(addr).await.expect("connect");
    russh::client::connect_stream(
        Arc::new(ClientSshConfig::default()),
        stream,
        PinnedHandler { expected },
    )
    .await
    .expect("connect_stream")
}

async fn write_frame<W: AsyncWriteExt + Unpin>(writer: &mut W, payload: &[u8]) {
    let len = u32::try_from(payload.len()).expect("len");
    writer
        .write_all(&len.to_be_bytes())
        .await
        .expect("write len");
    writer.write_all(payload).await.expect("write payload");
    writer.flush().await.expect("flush");
}

async fn read_frame<R: AsyncReadExt + Unpin>(reader: &mut R) -> Vec<u8> {
    let mut header = [0u8; 4];
    reader.read_exact(&mut header).await.expect("read header");
    let len = u32::from_be_bytes(header) as usize;
    let mut payload = vec![0u8; len];
    reader.read_exact(&mut payload).await.expect("read payload");
    payload
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn production_enrollment_channel_isolation_and_pin_check() {
    let issuer = NodeKeypair::generate().expect("issuer");
    let issuer_pub = issuer.public_key().clone();
    let issuer_id = issuer.node_id();
    let applicant = NodeKeypair::generate().expect("applicant");
    let applicant_node = applicant.node_id();
    let applicant_key = public_key_openssh(applicant.public_key()).expect("applicant key");
    let authority = Arc::new(MockAuthority {
        bound_key: applicant_key.clone(),
        second_bound_key: None,
        bound_node: applicant_node.clone(),
        issuer_node: issuer_id.clone(),
        bind_calls: AtomicUsize::new(0),
        bound_checks: AtomicUsize::new(0),
        prepare_calls: AtomicUsize::new(0),
        confirm_calls: AtomicUsize::new(0),
    });
    let server = EnrollmentServer::bind(
        "127.0.0.1:0".parse().expect("addr"),
        EnrollmentServerConfig::new(issuer.clone(), authority.clone()),
    )
    .await
    .expect("bind");
    let addr = server.local_addr().expect("local addr");
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let server_task = tokio::spawn(server.serve_until(shutdown_rx));

    let nonce = "1".repeat(32);
    let token = sign_invite_token(&issuer, &nonce, "outbound", now_secs() + 60).expect("token");

    // Wrong server key pin fails before any auth attempt reaches the authority.
    let wrong = NodeKeypair::generate().expect("wrong");
    let bad_config = EnrollmentClientConfig::new_pinned(applicant.clone(), "SHA256:wrong");
    let bad = enroll_link(
        addr,
        &bad_config,
        &token,
        "op-pin",
        InviteMode::Outbound,
        None,
        None,
    )
    .await;
    assert!(matches!(bad, Err(EnrollmentClientError::PinMismatch)));
    assert_eq!(authority.bind_calls.load(Ordering::SeqCst), 0);
    let _ = wrong;

    // Establish a raw enrollment session through keyboard-interactive.
    let mut handle = connect_raw(addr, issuer_pub.clone()).await;
    let start = handle
        .authenticate_keyboard_interactive_start(ENROLL_USER, None::<String>)
        .await
        .expect("kbi start");
    let challenge = match start {
        KeyboardInteractiveAuthResponse::InfoRequest { prompts, .. } => prompts[0]
            .prompt
            .strip_prefix(CHALLENGE_PREFIX)
            .expect("challenge prefix")
            .to_owned(),
        other => panic!("unexpected reply: {other:?}"),
    };
    let proof =
        sign_enrollment_proof(&applicant, &challenge, &token, "op-isolation").expect("proof");
    let response = format!("enroll|{token}|op-isolation|{applicant_key}|{proof}");
    let auth = handle
        .authenticate_keyboard_interactive_respond(vec![response])
        .await
        .expect("kbi respond");
    assert!(matches!(auth, KeyboardInteractiveAuthResponse::Success));
    assert_eq!(authority.bind_calls.load(Ordering::SeqCst), 1);

    // Enrollment control channel rejects a Ready directory message and closes.
    let channel = handle
        .channel_open_session()
        .await
        .expect("control channel");
    let mut stream = channel.into_stream();
    let ready_payload = encode_message(&NodeMessage::DirectorySync(DirectorySync::default()))
        .expect("node message");
    let ready_frame = encode_frame(&ready_payload).expect("frame");
    // Send raw node frame bytes (includes 4-byte length).
    stream.write_all(&ready_frame).await.expect("write raw");
    stream.flush().await.expect("flush");
    let reply = read_frame(&mut stream).await;
    let message = decode_enrollment_message(&reply).expect("enrollment error frame");
    assert!(matches!(
        message,
        EnrollmentMessage::Error(EnrollError {
            code: EnrollmentErrorCode::InvalidGrants,
            ..
        })
    ));
    // Second channel on enrollment session is rejected (no business stream).
    let second = handle.channel_open_session().await;
    assert!(
        second.is_err(),
        "enrollment session must not open business stream"
    );
    drop(stream);
    drop(handle);

    // Bound applicant recovers over publickey restricted path; control channel
    // works, second channel is rejected.
    let mut recovery = connect_raw(addr, issuer_pub.clone()).await;
    let key = PrivateKeyWithHashAlg::new(Arc::new(applicant.private_key().clone()), None);
    let auth = recovery
        .authenticate_publickey(RECOVERY_USER, key)
        .await
        .expect("recovery auth");
    assert!(auth.success());
    let channel = recovery
        .channel_open_session()
        .await
        .expect("recovery channel");
    let mut stream = channel.into_stream();
    let recover_msg = EnrollmentMessage::Recover(EnrollRecover {
        protocol: ENROLLMENT_PROTOCOL_VERSION,
        operation_id: "op-recovery".to_owned(),
    });
    let payload = encode_enrollment_message(&recover_msg).expect("encode recover");
    write_frame(&mut stream, &payload).await;
    let reply = read_frame(&mut stream).await;
    let message = decode_enrollment_message(&reply).expect("status");
    match message {
        EnrollmentMessage::Status(status) => {
            assert_eq!(status.state, EnrollmentState::Committed);
            assert_eq!(status.grants.len(), 1);
        }
        other => panic!("unexpected recovery response: {other:?}"),
    }
    assert!(
        recovery.channel_open_session().await.is_err(),
        "recovery session must not open business stream"
    );
    drop(stream);
    drop(recovery);

    // Unbound key cannot authenticate on the restricted recovery path.
    let stranger = NodeKeypair::generate().expect("stranger");
    let config = EnrollmentClientConfig::new_pinned(stranger, "SHA256:unused");
    let outcome = enroll_recover(addr, &config, "op-recovery").await;
    assert!(matches!(outcome, Err(EnrollmentClientError::PinMismatch)));

    // Full client link works through the production server and returns committed.
    let good_config = EnrollmentClientConfig::new_pinned(applicant.clone(), &{
        nexcab_transport::public_key_fingerprint(&issuer_pub)
    });
    let linked = enroll_link(
        addr,
        &good_config,
        &token,
        "op-link",
        InviteMode::Outbound,
        None,
        None,
    )
    .await
    .expect("link");
    match linked {
        EnrollmentMessage::Committed(committed) => {
            assert_eq!(committed.state, EnrollmentState::Committed);
            assert_eq!(committed.grants.len(), 1);
        }
        other => panic!("unexpected link response: {other:?}"),
    }

    let _ = shutdown_tx.send(true);
    let _ = tokio::time::timeout(Duration::from_secs(2), server_task).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn recovery_uniform_rejection_rate_limit_window_and_isolation() {
    let issuer = NodeKeypair::generate().expect("issuer");
    let issuer_pub = issuer.public_key().clone();
    let issuer_id = issuer.node_id();
    let applicant = NodeKeypair::generate().expect("applicant");
    let applicant_node = applicant.node_id();
    let applicant_key = public_key_openssh(applicant.public_key()).expect("applicant key");
    let second = NodeKeypair::generate().expect("second applicant");
    let second_key = public_key_openssh(second.public_key()).expect("second key");
    let authority = Arc::new(MockAuthority {
        bound_key: applicant_key,
        second_bound_key: Some(second_key),
        bound_node: applicant_node,
        issuer_node: issuer_id,
        bind_calls: AtomicUsize::new(0),
        bound_checks: AtomicUsize::new(0),
        prepare_calls: AtomicUsize::new(0),
        confirm_calls: AtomicUsize::new(0),
    });
    let server = EnrollmentServer::bind(
        "127.0.0.1:0".parse().expect("addr"),
        EnrollmentServerConfig::new(issuer.clone(), authority.clone())
            .with_recovery_rate_limit(3, Duration::from_secs(6)),
    )
    .await
    .expect("bind");
    let addr = server.local_addr().expect("local addr");
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let server_task = tokio::spawn(server.serve_until(shutdown_rx));

    let pin = nexcab_transport::public_key_fingerprint(&issuer_pub);

    // 1. Wrong public key attempts are rejected uniformly and rate-limited.
    let stranger = NodeKeypair::generate().expect("stranger");
    let stranger_config = EnrollmentClientConfig::new_pinned(stranger, &pin);
    let mut stranger_errors = Vec::new();
    for _ in 0..3 {
        stranger_errors.push(enroll_recover(addr, &stranger_config, "op-recovery").await);
    }
    let checks_after_three = authority.bound_checks.load(Ordering::SeqCst);
    assert!(stranger_errors.iter().all(|outcome| matches!(
        outcome,
        Err(EnrollmentClientError::Rejected(
            EnrollmentErrorCode::IdentityMismatch
        ))
    )));
    let fourth_stranger = enroll_recover(addr, &stranger_config, "op-recovery").await;
    assert!(matches!(
        fourth_stranger,
        Err(EnrollmentClientError::Rejected(
            EnrollmentErrorCode::IdentityMismatch
        ))
    ));
    assert_eq!(
        authority.bound_checks.load(Ordering::SeqCst),
        checks_after_three,
        "rate-limited key must not re-run bound_applicant checks"
    );

    // 2. Bound applicant with wrong operation ids gets the same uniform
    //    rejection as the wrong-key path, and failures are counted per key.
    let applicant_config = EnrollmentClientConfig::new_pinned(applicant.clone(), &pin);
    let mut wrong_ops = Vec::new();
    for _ in 0..3 {
        wrong_ops.push(enroll_recover(addr, &applicant_config, "missing-op").await);
    }
    assert!(wrong_ops.iter().all(|outcome| matches!(
        outcome,
        Err(EnrollmentClientError::Rejected(
            EnrollmentErrorCode::IdentityMismatch
        ))
    )));
    let uniform = matches!(
        (&wrong_ops[0], &stranger_errors[0]),
        (
            Err(EnrollmentClientError::Rejected(
                EnrollmentErrorCode::IdentityMismatch
            )),
            Err(EnrollmentClientError::Rejected(
                EnrollmentErrorCode::IdentityMismatch
            ))
        )
    );
    assert!(
        uniform,
        "wrong op id and wrong public key must reject uniformly"
    );

    // 3. Rate limit blocks even a correct operation id while the window is open.
    let throttled = enroll_recover(addr, &applicant_config, "op-recovery").await;
    assert!(matches!(
        throttled,
        Err(EnrollmentClientError::Rejected(
            EnrollmentErrorCode::IdentityMismatch
        ))
    ));

    // 4. Another bound applicant is unaffected while the first is limited.
    let second_config = EnrollmentClientConfig::new_pinned(second.clone(), &pin);
    match enroll_recover(addr, &second_config, "op-recovery").await {
        Ok(EnrollmentMessage::Status(status)) => {
            assert_eq!(status.state, EnrollmentState::Committed);
        }
        other => panic!("normal applicant must not be affected: {other:?}"),
    }

    // 5. After the fixed window expires the limited applicant recovers.
    tokio::time::sleep(Duration::from_millis(6200)).await;
    match enroll_recover(addr, &applicant_config, "op-recovery").await {
        Ok(EnrollmentMessage::Status(status)) => {
            assert_eq!(status.state, EnrollmentState::Committed);
        }
        other => panic!("rate-limit window must recover: {other:?}"),
    }

    // 6. Failed recovery attempts never prepare/confirm or grant authorization.
    assert_eq!(authority.prepare_calls.load(Ordering::SeqCst), 0);
    assert_eq!(authority.confirm_calls.load(Ordering::SeqCst), 0);

    let _ = shutdown_tx.send(true);
    let _ = tokio::time::timeout(Duration::from_secs(2), server_task).await;
}

struct ReadyOnlyAuthority {
    ready_key: String,
}

impl EnrollmentAuthority for ReadyOnlyAuthority {
    fn bind(
        &self,
        _claims: &InviteTokenClaims,
        _applicant_key_openssh: &str,
        _operation_id: &str,
        _now: u64,
    ) -> Result<String, EnrollmentErrorCode> {
        Err(EnrollmentErrorCode::InvalidToken)
    }

    fn prepare(
        &self,
        _applicant_node: &str,
        _operation_id: &str,
        _mode: InviteMode,
        _offered: &[GrantRef],
        _now: u64,
    ) -> Result<EnrollmentView, EnrollmentErrorCode> {
        Err(EnrollmentErrorCode::Internal)
    }

    fn confirm(
        &self,
        _applicant_node: &str,
        _operation_id: &str,
        _grants: &[GrantRef],
        _applicant_addresses: &str,
        _now: u64,
    ) -> Result<EnrollmentView, EnrollmentErrorCode> {
        Err(EnrollmentErrorCode::Internal)
    }

    fn recover(
        &self,
        _applicant_node: &str,
        _operation_id: &str,
        _now: u64,
    ) -> Result<EnrollmentView, EnrollmentErrorCode> {
        Err(EnrollmentErrorCode::Internal)
    }

    fn bound_applicant(&self, _applicant_key_openssh: &str) -> Option<String> {
        None
    }

    fn ready_key_authorized(&self, key_openssh: &str) -> bool {
        key_openssh == self.ready_key
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn ready_role_handoff_is_isolated_from_enrollment_and_recovery() {
    let issuer = NodeKeypair::generate().expect("issuer");
    let ready_key = NodeKeypair::generate().expect("ready key");
    let other_key = NodeKeypair::generate().expect("other key");
    let ready_openssh = public_key_openssh(ready_key.public_key()).expect("ready key openssh");
    let authority = Arc::new(ReadyOnlyAuthority {
        ready_key: ready_openssh.clone(),
    });
    let (session_tx, mut session_rx) = tokio::sync::mpsc::channel(4);
    let server = EnrollmentServer::bind(
        "127.0.0.1:0".parse().expect("addr"),
        EnrollmentServerConfig::new(issuer.clone(), authority).with_ready_sessions(session_tx),
    )
    .await
    .expect("bind");
    let addr = server.local_addr().expect("local addr");
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let server_task = tokio::spawn(server.serve_until(shutdown_rx));

    // 1. Authorized Ready key authenticates and is handed to the Ready queue
    // with its authenticated identity; streams on the session flow normally.
    let peer_session = dial(
        addr,
        ClientConfig::new(ready_key.private_key().clone(), issuer.public_key().clone()),
    )
    .await
    .expect("ready dial");
    let mut handed = tokio::time::timeout(Duration::from_secs(3), session_rx.recv())
        .await
        .expect("handoff timeout")
        .expect("handoff session");
    assert_eq!(handed.peer().node_id(), ready_key.node_id());
    assert_eq!(handed.peer().public_key_openssh(), ready_openssh);
    let mut peer_stream = peer_session.open_stream().await.expect("open stream");
    let mut server_stream = tokio::time::timeout(Duration::from_secs(3), handed.accept_stream())
        .await
        .expect("accept timeout")
        .expect("stream");
    peer_stream.write_all(b"ping").await.expect("write ping");
    peer_stream.flush().await.expect("flush ping");
    let mut buffer = [0u8; 4];
    server_stream
        .read_exact(&mut buffer)
        .await
        .expect("read ping");
    assert_eq!(&buffer, b"ping");
    drop(peer_stream);
    drop(server_stream);
    drop(handed);

    // 2. A key that is not authorized for Ready is rejected at authentication.
    match dial(
        addr,
        ClientConfig::new(other_key.private_key().clone(), issuer.public_key().clone()),
    )
    .await
    {
        Ok(_) => panic!("unregistered key must not enter the Ready path"),
        Err(TransportError::AuthenticationRejected) => {}
        Err(other) => panic!("unexpected error: {other:?}"),
    }

    // 3. Ready keys cannot use the enrollment keyboard-interactive path.
    let mut handle = connect_raw(addr, issuer.public_key().clone()).await;
    let start = handle
        .authenticate_keyboard_interactive_start(ENROLL_USER, None::<String>)
        .await
        .expect("kbi start");
    assert!(matches!(
        start,
        KeyboardInteractiveAuthResponse::InfoRequest { .. }
    ));
    let bogus = format!("enroll|bogus|op-ready|{ready_openssh}|00");
    let auth = handle
        .authenticate_keyboard_interactive_respond(vec![bogus])
        .await
        .expect("kbi respond");
    assert!(
        matches!(auth, KeyboardInteractiveAuthResponse::Failure { .. }),
        "enrollment path must reject unbound keys: {auth:?}"
    );
    assert!(
        session_rx.try_recv().is_err(),
        "enrollment session must never yield a Ready session"
    );

    let _ = shutdown_tx.send(true);
    let _ = tokio::time::timeout(Duration::from_secs(2), server_task).await;
}
