//! CAB-010 session handshake, protocol negotiation, heartbeat dispatch and
//! business stream classification tests over real SSH sessions.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use nexcab_daemon::session::{
    CloseReason, HandshakeConfig, SessionDispatcher, SessionError, SessionEvent, SessionHub,
};
use nexcab_protocol::enrollment::{EnrollmentErrorCode, GrantRef, InviteMode};
use nexcab_protocol::framing::encode_frame;
use nexcab_protocol::message::{
    DirectorySync, Hello, NodeMessage, RelationRevoke, ServiceInvoke, SessionHeartbeat,
    SessionReady, UnlinkNotify, UpgradeKind, decode_message, encode_message,
};
use nexcab_protocol::version::{CapabilityMap, NegotiatedCapabilities, ProtocolVersion};
use nexcab_transport::enrollment::{
    EnrollmentAuthority, EnrollmentServer, EnrollmentServerConfig, EnrollmentView,
};
use nexcab_transport::{
    ClientConfig, InviteTokenClaims, NodeKeypair, TransportError, TransportSession,
    TransportStream, dial, public_key_openssh,
};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::{mpsc, watch};

const BOUND: Duration = Duration::from_secs(5);

macro_rules! sample {
    ($name:literal) => {
        include_str!(concat!("../../../docs/protocols/samples/", $name))
    };
}

fn sample_hex(text: &str) -> Vec<u8> {
    let digits: Vec<u8> = text
        .bytes()
        .filter(|byte| !byte.is_ascii_whitespace())
        .collect();
    digits
        .chunks(2)
        .map(|pair| {
            let pair = std::str::from_utf8(pair).expect("ascii hex");
            u8::from_str_radix(pair, 16).expect("hex digit")
        })
        .collect()
}

struct ReadyAuthority {
    authorized_key: String,
}

impl EnrollmentAuthority for ReadyAuthority {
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
        key_openssh == self.authorized_key
    }
}

struct ReadyListener {
    addr: SocketAddr,
    sessions: mpsc::Receiver<TransportSession>,
    shutdown: watch::Sender<bool>,
    task: tokio::task::JoinHandle<()>,
}

impl ReadyListener {
    async fn start(server_key: &NodeKeypair, authorized_key_openssh: &str) -> Self {
        let authority = Arc::new(ReadyAuthority {
            authorized_key: authorized_key_openssh.to_owned(),
        });
        let (session_tx, sessions) = mpsc::channel(8);
        let server = EnrollmentServer::bind(
            "127.0.0.1:0".parse().expect("addr"),
            EnrollmentServerConfig::new(server_key.clone(), authority)
                .with_ready_sessions(session_tx),
        )
        .await
        .expect("bind enrollment server");
        let addr = server.local_addr().expect("local addr");
        let (shutdown, shutdown_rx) = watch::channel(false);
        let task = tokio::spawn(server.serve_until(shutdown_rx));
        Self {
            addr,
            sessions,
            shutdown,
            task,
        }
    }

    async fn next_session(&mut self) -> TransportSession {
        tokio::time::timeout(BOUND, self.sessions.recv())
            .await
            .expect("server session handoff timed out")
            .expect("ready session channel closed")
    }

    async fn stop(self) {
        let _ = self.shutdown.send(true);
        let _ = tokio::time::timeout(BOUND, self.task).await;
    }
}

fn caps(entries: &[(&str, &[u32])]) -> CapabilityMap {
    entries
        .iter()
        .map(|(name, versions)| ((*name).to_string(), versions.to_vec()))
        .collect()
}

fn negotiated(entries: &[(&str, u32)]) -> NegotiatedCapabilities {
    entries
        .iter()
        .map(|(name, version)| ((*name).to_string(), *version))
        .collect()
}

async fn write_message<W: AsyncWrite + Unpin>(writer: &mut W, message: &NodeMessage) {
    let payload = encode_message(message).expect("encode message");
    let frame = encode_frame(&payload).expect("encode frame");
    writer.write_all(&frame).await.expect("write frame");
    writer.flush().await.expect("flush frame");
}

enum RawFrame {
    Message(NodeMessage),
    Invalid(String),
    Eof,
    Error(String),
}

async fn read_message<R: AsyncRead + Unpin>(reader: &mut R, bound: Duration) -> RawFrame {
    let frame = tokio::time::timeout(bound, async {
        let mut header = [0u8; 4];
        let mut filled = 0;
        while filled < 4 {
            match reader.read(&mut header[filled..]).await {
                Ok(0) if filled == 0 => return Ok(None),
                Ok(0) => return Err("truncated header".to_string()),
                Ok(read) => filled += read,
                Err(error) => return Err(format!("read error: {error}")),
            }
        }
        let length = u32::from_be_bytes(header) as usize;
        if length == 0 || length > 1024 * 1024 {
            return Err(format!("invalid frame length {length}"));
        }
        let mut payload = vec![0u8; length];
        reader
            .read_exact(&mut payload)
            .await
            .map_err(|error| format!("truncated payload: {error}"))?;
        Ok(Some(payload))
    })
    .await;
    match frame {
        Err(_) => RawFrame::Error("timeout".to_string()),
        Ok(Err(error)) => RawFrame::Error(error),
        Ok(Ok(None)) => RawFrame::Eof,
        Ok(Ok(Some(payload))) => match decode_message(&payload) {
            Ok(message) => RawFrame::Message(message),
            Err(error) => RawFrame::Invalid(error.to_string()),
        },
    }
}

fn raw_desc(frame: RawFrame) -> String {
    match frame {
        RawFrame::Message(message) => format!("message {}", message.kind()),
        RawFrame::Invalid(error) => format!("invalid message: {error}"),
        RawFrame::Eof => "eof".to_string(),
        RawFrame::Error(error) => format!("error: {error}"),
    }
}

async fn collect_until_close(stream: &mut TransportStream, bound: Duration) -> Vec<String> {
    let deadline = tokio::time::Instant::now() + bound;
    let mut kinds = Vec::new();
    loop {
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        if remaining.is_zero() {
            kinds.push("timeout".to_string());
            break;
        }
        match read_message(stream, remaining).await {
            RawFrame::Message(message) => kinds.push(message.kind().to_string()),
            RawFrame::Invalid(error) => kinds.push(format!("invalid:{error}")),
            RawFrame::Eof => break,
            RawFrame::Error(error) => {
                if error == "timeout" {
                    kinds.push("timeout".to_string());
                }
                break;
            }
        }
    }
    kinds
}

async fn wait_until<F: Fn() -> bool>(bound: Duration, condition: F) {
    let deadline = tokio::time::Instant::now() + bound;
    loop {
        if condition() {
            return;
        }
        if tokio::time::Instant::now() >= deadline {
            panic!("condition not reached within {bound:?}");
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

async fn raw_connect(
    addr: SocketAddr,
    client_key: &NodeKeypair,
    server_key: &NodeKeypair,
) -> TransportSession {
    dial(
        addr,
        ClientConfig::new(
            client_key.private_key().clone(),
            server_key.public_key().clone(),
        ),
    )
    .await
    .expect("raw dial")
}

fn hello_message(
    node_id: &str,
    protocol: ProtocolVersion,
    capabilities: CapabilityMap,
) -> NodeMessage {
    NodeMessage::Hello(Hello {
        node_id: node_id.to_owned(),
        addresses: Vec::new(),
        protocol,
        capabilities,
    })
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn handshake_negotiates_1_0_dispatches_heartbeats_and_closes() {
    let server_key = NodeKeypair::generate().expect("server key");
    let client_key = NodeKeypair::generate().expect("client key");
    let client_key_openssh = public_key_openssh(client_key.public_key()).expect("client key");
    let mut listener = ReadyListener::start(&server_key, &client_key_openssh).await;

    let server_config = HandshakeConfig::new(server_key.node_id())
        .with_addresses(vec!["127.0.0.1:5022".to_string()])
        .with_capabilities(caps(&[("tcp", &[1, 2]), ("file.transfer", &[1])]));
    let client_config = HandshakeConfig::new(client_key.node_id())
        .with_capabilities(caps(&[("tcp", &[2, 3]), ("file.transfer", &[2])]));
    let server_dispatcher = Arc::new(SessionDispatcher::new(server_config));
    let client_dispatcher = Arc::new(SessionDispatcher::new(client_config));

    let addr = listener.addr;
    let client_task = {
        let client_key = client_key.clone();
        let server_key = server_key.clone();
        let dispatcher = Arc::clone(&client_dispatcher);
        tokio::spawn(async move {
            let session = dial(
                addr,
                ClientConfig::new(
                    client_key.private_key().clone(),
                    server_key.public_key().clone(),
                ),
            )
            .await
            .expect("dial");
            dispatcher.dial(session).await
        })
    };
    let server_session = listener.next_session().await;
    let mut server = server_dispatcher
        .accept(server_session)
        .await
        .expect("server handshake");
    let mut client = client_task.await.expect("join").expect("client handshake");

    let expected_caps = negotiated(&[("tcp", 2)]);
    for ready in [client.ready(), server.ready()] {
        assert_eq!(ready.negotiated.protocol, ProtocolVersion::new(1, 0));
        assert_eq!(ready.negotiated.capabilities, expected_caps);
        assert_eq!(ready.generation, 1);
    }
    assert_eq!(server.ready().peer.node_id(), client_key.node_id());
    assert_eq!(client.ready().peer.node_id(), server_key.node_id());

    client.send_heartbeat(1).await.expect("send heartbeat 1");
    match server.next_event().await {
        SessionEvent::Heartbeat {
            generation,
            peer_node_id,
            seq,
        } => {
            assert_eq!(generation, 1);
            assert_eq!(peer_node_id, client_key.node_id());
            assert_eq!(seq, 1);
        }
        other => panic!("expected heartbeat, got {other:?}"),
    }

    // Duplicate and out-of-order heartbeats are dropped without events.
    client.send_heartbeat(2).await.expect("send heartbeat 2");
    client
        .send_heartbeat(2)
        .await
        .expect("duplicate heartbeat 2");
    client.send_heartbeat(1).await.expect("stale heartbeat 1");
    client.send_heartbeat(7).await.expect("send heartbeat 7");
    match server.next_event().await {
        SessionEvent::Heartbeat { seq: 2, .. } => {}
        other => panic!("expected heartbeat seq 2, got {other:?}"),
    }
    match server.next_event().await {
        SessionEvent::Heartbeat { seq: 7, .. } => {}
        other => panic!("expected heartbeat seq 7, got {other:?}"),
    }

    // The passive side sends heartbeats with its own independent sequence.
    server.send_heartbeat(1).await.expect("server heartbeat 1");
    match client.next_event().await {
        SessionEvent::Heartbeat {
            generation,
            peer_node_id,
            seq,
        } => {
            assert_eq!(generation, 1);
            assert_eq!(peer_node_id, server_key.node_id());
            assert_eq!(seq, 1);
        }
        other => panic!("expected heartbeat, got {other:?}"),
    }

    let error = client
        .send_heartbeat(0)
        .await
        .expect_err("seq=0 must be rejected");
    assert!(
        matches!(error, SessionError::Message(_)),
        "unexpected error: {error:?}"
    );

    client.close().await.expect("client close");
    match server.next_event().await {
        SessionEvent::Closed {
            generation,
            peer_node_id,
            reason,
        } => {
            assert_eq!(generation, 1);
            assert_eq!(peer_node_id, client_key.node_id());
            assert_eq!(reason, CloseReason::PeerClosed);
        }
        other => panic!("expected closed, got {other:?}"),
    }
    assert!(matches!(
        server.next_event().await,
        SessionEvent::Closed {
            reason: CloseReason::PeerClosed,
            ..
        }
    ));

    listener.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn handshake_rejects_protocol_downgrade_major_mismatch_and_identity_mismatch() {
    let server_key = NodeKeypair::generate().expect("server key");
    let client_key = NodeKeypair::generate().expect("client key");
    let client_key_openssh = public_key_openssh(client_key.public_key()).expect("client key");
    let mut listener = ReadyListener::start(&server_key, &client_key_openssh).await;
    let addr = listener.addr;
    let hub = Arc::new(SessionHub::new(
        HandshakeConfig::new(server_key.node_id()).with_capabilities(caps(&[("tcp", &[1, 2])])),
    ));

    // Case 1: negotiated 1.0 is the baseline and completes the handshake.
    {
        let dial_task = {
            let client_key = client_key.clone();
            let server_key = server_key.clone();
            tokio::spawn(async move {
                let session = raw_connect(addr, &client_key, &server_key).await;
                let mut control = session.open_stream().await.expect("control");
                write_message(
                    &mut control,
                    &hello_message(
                        &client_key.node_id(),
                        ProtocolVersion::new(1, 0),
                        CapabilityMap::new(),
                    ),
                )
                .await;
                let reply = read_message(&mut control, BOUND).await;
                (reply, session)
            })
        };
        let server_session = listener.next_session().await;
        let dispatch = {
            let hub = Arc::clone(&hub);
            tokio::spawn(async move { hub.serve_session(server_session).await })
        };
        let (reply, session) = dial_task.await.expect("dial task");
        assert!(
            raw_desc(reply).starts_with("message hello"),
            "server must send hello"
        );
        drop(session);
        let _ = tokio::time::timeout(BOUND, dispatch).await;
    }

    // Case 2: different major version is rejected with an explicit error.
    {
        let dial_task = {
            let client_key = client_key.clone();
            let server_key = server_key.clone();
            tokio::spawn(async move {
                let session = raw_connect(addr, &client_key, &server_key).await;
                let mut control = session.open_stream().await.expect("control");
                write_message(
                    &mut control,
                    &hello_message(
                        &client_key.node_id(),
                        ProtocolVersion::new(2, 0),
                        CapabilityMap::new(),
                    ),
                )
                .await;
                let kinds = collect_until_close(&mut control, BOUND).await;
                (kinds, session)
            })
        };
        let server_session = listener.next_session().await;
        let serve = {
            let hub = Arc::clone(&hub);
            tokio::spawn(async move { hub.serve_session(server_session).await })
        };
        let (kinds, session) = dial_task.await.expect("dial task");
        assert_eq!(kinds, vec!["hello".to_string()]);
        let error = serve
            .await
            .expect("join")
            .expect_err("2.0 must be rejected");
        assert!(
            matches!(error, SessionError::Version(_)),
            "error: {error:?}"
        );
        assert!(error.to_string().contains("incompatible protocol major"));
        drop(session);
    }

    // Case 3: hello node id not matching the authenticated key is rejected.
    {
        let dial_task = {
            let client_key = client_key.clone();
            let server_key = server_key.clone();
            tokio::spawn(async move {
                let session = raw_connect(addr, &client_key, &server_key).await;
                let mut control = session.open_stream().await.expect("control");
                let claimed = "a".repeat(64);
                write_message(
                    &mut control,
                    &hello_message(&claimed, ProtocolVersion::new(1, 0), CapabilityMap::new()),
                )
                .await;
                let kinds = collect_until_close(&mut control, BOUND).await;
                (kinds, session)
            })
        };
        let server_session = listener.next_session().await;
        let serve = {
            let hub = Arc::clone(&hub);
            tokio::spawn(async move { hub.serve_session(server_session).await })
        };
        let (kinds, session) = dial_task.await.expect("dial task");
        assert_eq!(kinds, vec!["hello".to_string()]);
        let error = serve
            .await
            .expect("join")
            .expect_err("identity mismatch must fail");
        assert!(
            matches!(error, SessionError::IdentityMismatch { .. }),
            "error: {error:?}"
        );
        assert!(
            error
                .to_string()
                .contains("does not match authenticated peer")
        );
        drop(session);
    }

    // Case 4: an unauthorized key is rejected at SSH authentication.
    {
        let outsider = NodeKeypair::generate().expect("outsider key");
        let error = match dial(
            addr,
            ClientConfig::new(
                outsider.private_key().clone(),
                server_key.public_key().clone(),
            ),
        )
        .await
        {
            Ok(_) => panic!("unauthorized key must fail authentication"),
            Err(error) => error,
        };
        assert!(
            matches!(error, TransportError::AuthenticationRejected),
            "unexpected error: {error:?}"
        );
    }

    listener.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn handshake_rejects_out_of_order_duplicate_and_mismatched_ready() {
    let server_key = NodeKeypair::generate().expect("server key");
    let client_key = NodeKeypair::generate().expect("client key");
    let client_key_openssh = public_key_openssh(client_key.public_key()).expect("client key");
    let mut listener = ReadyListener::start(&server_key, &client_key_openssh).await;
    let addr = listener.addr;
    let server_dispatcher = Arc::new(SessionDispatcher::new(
        HandshakeConfig::new(server_key.node_id())
            .with_capabilities(caps(&[("tcp", &[1, 2])]))
            .with_handshake_timeout(BOUND),
    ));

    // Case 1: duplicate hello instead of session.ready.
    {
        let dial_task = {
            let client_key = client_key.clone();
            let server_key = server_key.clone();
            tokio::spawn(async move {
                let session = raw_connect(addr, &client_key, &server_key).await;
                let mut control = session.open_stream().await.expect("control");
                let hello = hello_message(
                    &client_key.node_id(),
                    ProtocolVersion::new(1, 0),
                    CapabilityMap::new(),
                );
                write_message(&mut control, &hello).await;
                let _server_hello = read_message(&mut control, BOUND).await;
                let _server_ready = read_message(&mut control, BOUND).await;
                write_message(&mut control, &hello).await;
                let kinds = collect_until_close(&mut control, BOUND).await;
                (kinds, session)
            })
        };
        let server_session = listener.next_session().await;
        let serve = {
            let dispatcher = Arc::clone(&server_dispatcher);
            tokio::spawn(async move { dispatcher.accept(server_session).await })
        };
        let (kinds, session) = dial_task.await.expect("dial task");
        assert!(kinds.is_empty(), "unexpected server frames: {kinds:?}");
        let error = serve
            .await
            .expect("join")
            .expect_err("duplicate hello must fail");
        assert!(
            matches!(
                error,
                SessionError::UnexpectedMessage {
                    expected: "session.ready",
                    actual: "hello"
                }
            ),
            "unexpected error: {error:?}"
        );
        drop(session);
    }

    // Case 2: session.ready before hello.
    {
        let dial_task = {
            let client_key = client_key.clone();
            let server_key = server_key.clone();
            tokio::spawn(async move {
                let session = raw_connect(addr, &client_key, &server_key).await;
                let mut control = session.open_stream().await.expect("control");
                write_message(
                    &mut control,
                    &NodeMessage::SessionReady(SessionReady {
                        protocol: ProtocolVersion::new(1, 0),
                        capabilities: negotiated(&[("tcp", 2)]),
                    }),
                )
                .await;
                let kinds = collect_until_close(&mut control, BOUND).await;
                (kinds, session)
            })
        };
        let server_session = listener.next_session().await;
        let serve = {
            let dispatcher = Arc::clone(&server_dispatcher);
            tokio::spawn(async move { dispatcher.accept(server_session).await })
        };
        let (_kinds, session) = dial_task.await.expect("dial task");
        let error = serve
            .await
            .expect("join")
            .expect_err("ready before hello must fail");
        assert!(
            matches!(
                error,
                SessionError::UnexpectedMessage {
                    expected: "hello",
                    actual: "session.ready"
                }
            ),
            "unexpected error: {error:?}"
        );
        drop(session);
    }

    // Case 3: ready selecting a different protocol major is rejected.
    {
        let dial_task = {
            let client_key = client_key.clone();
            let server_key = server_key.clone();
            tokio::spawn(async move {
                let session = raw_connect(addr, &client_key, &server_key).await;
                let mut control = session.open_stream().await.expect("control");
                write_message(
                    &mut control,
                    &hello_message(
                        &client_key.node_id(),
                        ProtocolVersion::new(1, 0),
                        caps(&[("tcp", &[2])]),
                    ),
                )
                .await;
                let _server_hello = read_message(&mut control, BOUND).await;
                let _server_ready = read_message(&mut control, BOUND).await;
                let frame = sample_hex(sample!("reject_session_ready_protocol_2_0.frame.hex"));
                control.write_all(&frame).await.expect("write raw");
                control.flush().await.expect("flush raw");
                let kinds = collect_until_close(&mut control, BOUND).await;
                (kinds, session)
            })
        };
        let server_session = listener.next_session().await;
        let serve = {
            let dispatcher = Arc::clone(&server_dispatcher);
            tokio::spawn(async move { dispatcher.accept(server_session).await })
        };
        let (_kinds, session) = dial_task.await.expect("dial task");
        let error = serve.await.expect("join").expect_err("ready 2.0 must fail");
        assert!(
            matches!(error, SessionError::Message(_)),
            "unexpected error: {error:?}"
        );
        drop(session);
    }

    // Case 4: ready content disagrees with the negotiated result.
    {
        let dial_task = {
            let client_key = client_key.clone();
            let server_key = server_key.clone();
            tokio::spawn(async move {
                let session = raw_connect(addr, &client_key, &server_key).await;
                let mut control = session.open_stream().await.expect("control");
                write_message(
                    &mut control,
                    &hello_message(
                        &client_key.node_id(),
                        ProtocolVersion::new(1, 0),
                        caps(&[("tcp", &[2])]),
                    ),
                )
                .await;
                let _server_hello = read_message(&mut control, BOUND).await;
                let _server_ready = read_message(&mut control, BOUND).await;
                write_message(
                    &mut control,
                    &NodeMessage::SessionReady(SessionReady {
                        protocol: ProtocolVersion::new(1, 0),
                        capabilities: negotiated(&[]),
                    }),
                )
                .await;
                let kinds = collect_until_close(&mut control, BOUND).await;
                (kinds, session)
            })
        };
        let server_session = listener.next_session().await;
        let serve = {
            let dispatcher = Arc::clone(&server_dispatcher);
            tokio::spawn(async move { dispatcher.accept(server_session).await })
        };
        let (_kinds, session) = dial_task.await.expect("dial task");
        let error = serve
            .await
            .expect("join")
            .expect_err("ready mismatch must fail");
        match error {
            SessionError::ReadyMismatch {
                local_protocol,
                peer_protocol,
                capabilities_match,
            } => {
                assert_eq!(local_protocol, ProtocolVersion::new(1, 0));
                assert_eq!(peer_protocol, ProtocolVersion::new(1, 0));
                assert!(!capabilities_match);
            }
            other => panic!("unexpected error: {other:?}"),
        }
        drop(session);
    }

    listener.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn handshake_timeouts_and_mid_handshake_disconnects_recycle_bounded() {
    let server_key = NodeKeypair::generate().expect("server key");
    let client_key = NodeKeypair::generate().expect("client key");
    let client_key_openssh = public_key_openssh(client_key.public_key()).expect("client key");
    let mut listener = ReadyListener::start(&server_key, &client_key_openssh).await;
    let addr = listener.addr;
    let dispatcher = Arc::new(SessionDispatcher::new(
        HandshakeConfig::new(server_key.node_id())
            .with_handshake_timeout(Duration::from_millis(150)),
    ));

    // Case 1: stalled peer after control stream open hits the handshake deadline.
    {
        let dial_task = {
            let client_key = client_key.clone();
            let server_key = server_key.clone();
            tokio::spawn(async move {
                let session = raw_connect(addr, &client_key, &server_key).await;
                let mut control = session.open_stream().await.expect("control");
                let kinds = collect_until_close(&mut control, BOUND).await;
                (kinds, session)
            })
        };
        let server_session = listener.next_session().await;
        let serve = {
            let dispatcher = Arc::clone(&dispatcher);
            tokio::spawn(async move { dispatcher.accept(server_session).await })
        };
        let (_kinds, session) = dial_task.await.expect("dial task");
        let started = tokio::time::Instant::now();
        let error = serve
            .await
            .expect("join")
            .expect_err("stalled handshake must time out");
        assert!(
            matches!(error, SessionError::HandshakeTimeout),
            "error: {error:?}"
        );
        assert!(started.elapsed() < Duration::from_secs(2));
        drop(session);
    }

    // Case 2: truncated hello frame then disconnect is bounded and reported.
    {
        let dial_task = {
            let client_key = client_key.clone();
            let server_key = server_key.clone();
            tokio::spawn(async move {
                let session = raw_connect(addr, &client_key, &server_key).await;
                let mut control = session.open_stream().await.expect("control");
                control
                    .write_all(&[0u8, 0, 0, 64, 0x82, 0xa4, 0x74])
                    .await
                    .expect("write partial frame");
                control.flush().await.expect("flush");
                tokio::time::sleep(Duration::from_millis(100)).await;
                drop(control);
                drop(session);
            })
        };
        let server_session = listener.next_session().await;
        let serve = {
            let dispatcher = Arc::clone(&dispatcher);
            tokio::spawn(async move { dispatcher.accept(server_session).await })
        };
        dial_task.await.expect("dial task");
        let error = serve
            .await
            .expect("join")
            .expect_err("truncated hello must fail");
        assert!(matches!(error, SessionError::Frame(_)), "error: {error:?}");
    }

    // Case 3: peer drops the connection before opening a control stream.
    {
        let dial_task = {
            let client_key = client_key.clone();
            let server_key = server_key.clone();
            tokio::spawn(async move {
                let session = raw_connect(addr, &client_key, &server_key).await;
                drop(session);
            })
        };
        let server_session = listener.next_session().await;
        let serve = {
            let dispatcher = Arc::clone(&dispatcher);
            tokio::spawn(async move { dispatcher.accept(server_session).await })
        };
        dial_task.await.expect("dial task");
        let error = serve
            .await
            .expect("join")
            .expect_err("dropped session must fail handshake");
        assert!(
            matches!(
                error,
                SessionError::StreamClosed | SessionError::HandshakeTimeout
            ),
            "error: {error:?}"
        );
    }

    listener.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn pre_ready_business_stream_is_closed_and_post_ready_streams_are_classified() {
    let server_key = NodeKeypair::generate().expect("server key");
    let client_key = NodeKeypair::generate().expect("client key");
    let client_key_openssh = public_key_openssh(client_key.public_key()).expect("client key");
    let mut listener = ReadyListener::start(&server_key, &client_key_openssh).await;
    let addr = listener.addr;
    let dispatcher = Arc::new(SessionDispatcher::new(
        HandshakeConfig::new(server_key.node_id())
            .with_capabilities(caps(&[("tcp", &[1, 2])]))
            .with_handshake_timeout(BOUND),
    ));

    let dial_task = {
        let client_key = client_key.clone();
        let server_key = server_key.clone();
        tokio::spawn(async move {
            let session = raw_connect(addr, &client_key, &server_key).await;
            let mut control = session.open_stream().await.expect("control");
            write_message(
                &mut control,
                &hello_message(
                    &client_key.node_id(),
                    ProtocolVersion::new(1, 0),
                    caps(&[("tcp", &[2])]),
                ),
            )
            .await;
            // Violating stream opened before session.ready.
            let mut early = session.open_stream().await.expect("early stream");
            write_message(
                &mut early,
                &NodeMessage::ServiceInvoke(ServiceInvoke {
                    service_path: "/early/".to_string(),
                    grant_id: None,
                    upgrade: None,
                }),
            )
            .await;
            let _server_hello = read_message(&mut control, BOUND).await;
            let _server_ready = read_message(&mut control, BOUND).await;
            write_message(
                &mut control,
                &NodeMessage::SessionReady(SessionReady {
                    protocol: ProtocolVersion::new(1, 0),
                    capabilities: negotiated(&[("tcp", 2)]),
                }),
            )
            .await;
            let early_closed = tokio::time::timeout(BOUND, async {
                let mut buffer = [0u8; 8];
                loop {
                    match early.read(&mut buffer).await {
                        Ok(0) | Err(_) => return true,
                        Ok(_) => continue,
                    }
                }
            })
            .await
            .unwrap_or(false);
            (session, control, early_closed)
        })
    };
    let server_session = listener.next_session().await;
    let mut server = {
        let dispatcher = Arc::clone(&dispatcher);
        tokio::time::timeout(BOUND, dispatcher.accept(server_session))
            .await
            .expect("accept within bound")
            .expect("server accept")
    };
    let (session, mut control, early_closed) = dial_task.await.expect("dial task");
    assert!(early_closed, "pre-ready business stream must be closed");

    // Heartbeat on the control stream is still delivered and no business event
    // is produced for the closed pre-ready stream.
    write_message(
        &mut control,
        &NodeMessage::SessionHeartbeat(SessionHeartbeat { seq: 1 }),
    )
    .await;
    match tokio::time::timeout(BOUND, server.next_event())
        .await
        .expect("heartbeat bound")
    {
        SessionEvent::Heartbeat { seq, .. } => assert_eq!(seq, 1),
        other => panic!("expected heartbeat, got {other:?}"),
    }

    // A post-ready business stream is classified; bytes after the invoke frame
    // flow as a raw byte stream.
    let mut business = session.open_stream().await.expect("open business stream");
    write_message(
        &mut business,
        &NodeMessage::ServiceInvoke(ServiceInvoke {
            service_path: "/api/".to_string(),
            grant_id: None,
            upgrade: None,
        }),
    )
    .await;
    match tokio::time::timeout(BOUND, server.next_event())
        .await
        .expect("business bound")
    {
        SessionEvent::BusinessStream {
            generation,
            peer_node_id,
            invoke,
            stream,
        } => {
            let mut stream = *stream;
            assert_eq!(generation, 1);
            assert_eq!(peer_node_id, client_key.node_id());
            assert_eq!(invoke.service_path, "/api/");
            stream
                .write_all(b"HTTP/1.1 200 OK\r\n\r\nhello")
                .await
                .expect("write http bytes");
            stream.flush().await.expect("flush http bytes");
            let mut buffer = [0u8; 24];
            business
                .read_exact(&mut buffer)
                .await
                .expect("read http bytes");
            assert_eq!(&buffer, b"HTTP/1.1 200 OK\r\n\r\nhello");
        }
        other => panic!("expected business stream, got {other:?}"),
    }
    drop(session);
    listener.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn post_ready_invalid_control_messages_and_eof_close_session() {
    let server_key = NodeKeypair::generate().expect("server key");
    let client_key = NodeKeypair::generate().expect("client key");
    let client_key_openssh = public_key_openssh(client_key.public_key()).expect("client key");
    let mut listener = ReadyListener::start(&server_key, &client_key_openssh).await;
    let addr = listener.addr;
    let dispatcher = Arc::new(SessionDispatcher::new(
        HandshakeConfig::new(server_key.node_id())
            .with_capabilities(caps(&[("tcp", &[1, 2])]))
            .with_handshake_timeout(BOUND),
    ));

    // Case 1: control-plane directory message on the control stream.
    {
        let dial_task = {
            let client_key = client_key.clone();
            let server_key = server_key.clone();
            tokio::spawn(async move {
                let session = raw_connect(addr, &client_key, &server_key).await;
                let mut control = session.open_stream().await.expect("control");
                write_message(
                    &mut control,
                    &hello_message(
                        &client_key.node_id(),
                        ProtocolVersion::new(1, 0),
                        caps(&[("tcp", &[2])]),
                    ),
                )
                .await;
                let _server_hello = read_message(&mut control, BOUND).await;
                let _server_ready = read_message(&mut control, BOUND).await;
                write_message(
                    &mut control,
                    &NodeMessage::SessionReady(SessionReady {
                        protocol: ProtocolVersion::new(1, 0),
                        capabilities: negotiated(&[("tcp", 2)]),
                    }),
                )
                .await;
                write_message(
                    &mut control,
                    &NodeMessage::DirectorySync(DirectorySync::default()),
                )
                .await;
                let _ = collect_until_close(&mut control, BOUND).await;
                session
            })
        };
        let server_session = listener.next_session().await;
        let mut server = dispatcher
            .accept(server_session)
            .await
            .expect("server accept");
        let event = tokio::time::timeout(BOUND, server.next_event())
            .await
            .expect("closed bound");
        let session = dial_task.await.expect("dial task");
        match event {
            SessionEvent::Closed { reason, .. } => match reason {
                CloseReason::ProtocolError(message) => {
                    assert!(message.contains("directory.sync"), "message: {message}")
                }
                other => panic!("unexpected reason: {other:?}"),
            },
            other => panic!("expected closed, got {other:?}"),
        }
        drop(session);
    }

    // Case 2: invalid heartbeat seq=0 frame closes the session.
    {
        let dial_task = {
            let client_key = client_key.clone();
            let server_key = server_key.clone();
            tokio::spawn(async move {
                let session = raw_connect(addr, &client_key, &server_key).await;
                let mut control = session.open_stream().await.expect("control");
                write_message(
                    &mut control,
                    &hello_message(
                        &client_key.node_id(),
                        ProtocolVersion::new(1, 0),
                        caps(&[("tcp", &[2])]),
                    ),
                )
                .await;
                let _server_hello = read_message(&mut control, BOUND).await;
                let _server_ready = read_message(&mut control, BOUND).await;
                write_message(
                    &mut control,
                    &NodeMessage::SessionReady(SessionReady {
                        protocol: ProtocolVersion::new(1, 0),
                        capabilities: negotiated(&[("tcp", 2)]),
                    }),
                )
                .await;
                let frame = sample_hex(sample!("reject_session_heartbeat_zero_seq.frame.hex"));
                control.write_all(&frame).await.expect("write raw");
                control.flush().await.expect("flush raw");
                let _ = collect_until_close(&mut control, BOUND).await;
                session
            })
        };
        let server_session = listener.next_session().await;
        let mut server = dispatcher
            .accept(server_session)
            .await
            .expect("server accept");
        let event = tokio::time::timeout(BOUND, server.next_event())
            .await
            .expect("closed bound");
        let session = dial_task.await.expect("dial task");
        match event {
            SessionEvent::Closed { reason, .. } => match reason {
                CloseReason::ProtocolError(message) => assert!(
                    message.contains("positive integer"),
                    "message should name the heartbeat constraint: {message}"
                ),
                other => panic!("unexpected reason: {other:?}"),
            },
            other => panic!("expected closed, got {other:?}"),
        }
        drop(session);
    }

    // Case 3: control stream EOF closes the session as PeerClosed.
    {
        let dial_task = {
            let client_key = client_key.clone();
            let server_key = server_key.clone();
            tokio::spawn(async move {
                let session = raw_connect(addr, &client_key, &server_key).await;
                let mut control = session.open_stream().await.expect("control");
                write_message(
                    &mut control,
                    &hello_message(
                        &client_key.node_id(),
                        ProtocolVersion::new(1, 0),
                        caps(&[("tcp", &[2])]),
                    ),
                )
                .await;
                let _server_hello = read_message(&mut control, BOUND).await;
                let _server_ready = read_message(&mut control, BOUND).await;
                write_message(
                    &mut control,
                    &NodeMessage::SessionReady(SessionReady {
                        protocol: ProtocolVersion::new(1, 0),
                        capabilities: negotiated(&[("tcp", 2)]),
                    }),
                )
                .await;
                // Give the server time to finish the handshake, then drop the
                // control stream while keeping the SSH session alive briefly.
                tokio::time::sleep(Duration::from_millis(50)).await;
                drop(control);
                tokio::time::sleep(Duration::from_millis(200)).await;
                session
            })
        };
        let server_session = listener.next_session().await;
        let mut server = dispatcher
            .accept(server_session)
            .await
            .expect("server accept");
        let event = tokio::time::timeout(BOUND, server.next_event())
            .await
            .expect("closed bound");
        let session = dial_task.await.expect("dial task");
        match event {
            SessionEvent::Closed {
                reason: CloseReason::PeerClosed,
                ..
            } => {}
            other => panic!("expected peer closed, got {other:?}"),
        }
        drop(session);
    }

    listener.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn business_streams_flow_both_directions_and_violating_streams_are_closed() {
    let server_key = NodeKeypair::generate().expect("server key");
    let client_key = NodeKeypair::generate().expect("client key");
    let client_key_openssh = public_key_openssh(client_key.public_key()).expect("client key");
    let mut listener = ReadyListener::start(&server_key, &client_key_openssh).await;
    let addr = listener.addr;

    // Normal pair: both sides can open business streams in Ready.
    let client_dispatcher = Arc::new(SessionDispatcher::new(
        HandshakeConfig::new(client_key.node_id())
            .with_handshake_timeout(BOUND)
            .with_classify_timeout(Duration::from_millis(300)),
    ));
    let server_dispatcher = Arc::new(SessionDispatcher::new(
        HandshakeConfig::new(server_key.node_id())
            .with_handshake_timeout(BOUND)
            .with_classify_timeout(Duration::from_millis(300)),
    ));
    let client_task = {
        let client_key = client_key.clone();
        let server_key = server_key.clone();
        let dispatcher = Arc::clone(&client_dispatcher);
        tokio::spawn(async move {
            let session = dial(
                addr,
                ClientConfig::new(
                    client_key.private_key().clone(),
                    server_key.public_key().clone(),
                ),
            )
            .await
            .expect("dial");
            dispatcher.dial(session).await
        })
    };
    let server_session = listener.next_session().await;
    let mut server = server_dispatcher
        .accept(server_session)
        .await
        .expect("server handshake");
    let mut client = client_task.await.expect("join").expect("client handshake");

    // Client -> server business stream with an echo of HTTP bytes.
    let mut client_stream = client
        .open_business_stream(&ServiceInvoke {
            service_path: "/api/".to_string(),
            grant_id: None,
            upgrade: None,
        })
        .await
        .expect("client opens business stream");
    match tokio::time::timeout(BOUND, server.next_event())
        .await
        .expect("server business event")
    {
        SessionEvent::BusinessStream {
            generation,
            peer_node_id,
            invoke,
            stream,
        } => {
            let mut stream = *stream;
            assert_eq!(generation, 1);
            assert_eq!(peer_node_id, client_key.node_id());
            assert_eq!(invoke.service_path, "/api/");
            let request_bytes = b"GET /api/x HTTP/1.1\r\n\r\n";
            client_stream
                .write_all(request_bytes)
                .await
                .expect("client request bytes");
            client_stream.flush().await.expect("flush request bytes");
            let mut request = vec![0u8; request_bytes.len()];
            stream
                .read_exact(&mut request)
                .await
                .expect("server read request");
            assert_eq!(&request, request_bytes);
            let response_bytes = b"HTTP/1.1 200 OK\r\n\r\nok";
            stream
                .write_all(response_bytes)
                .await
                .expect("server response bytes");
            stream.flush().await.expect("flush response bytes");
            let mut response = vec![0u8; response_bytes.len()];
            client_stream
                .read_exact(&mut response)
                .await
                .expect("client read response");
            assert_eq!(&response, response_bytes);
        }
        other => panic!("expected business stream, got {other:?}"),
    }

    // Server -> client business stream works on the same authenticated session.
    let mut server_stream = server
        .open_business_stream(&ServiceInvoke {
            service_path: "/v2/".to_string(),
            grant_id: None,
            upgrade: None,
        })
        .await
        .expect("server opens business stream");
    match tokio::time::timeout(BOUND, client.next_event())
        .await
        .expect("client business event")
    {
        SessionEvent::BusinessStream {
            generation,
            peer_node_id,
            invoke,
            ..
        } => {
            assert_eq!(generation, 1);
            assert_eq!(peer_node_id, server_key.node_id());
            assert_eq!(invoke.service_path, "/v2/");
        }
        other => panic!("expected business stream, got {other:?}"),
    }
    let _ = &mut server_stream;

    client.close().await.expect("client close");
    let _ = tokio::time::timeout(BOUND, server.next_event()).await;
    listener.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn raw_peer_violating_and_silent_business_streams_do_not_close_the_session() {
    let server_key = NodeKeypair::generate().expect("server key");
    let client_key = NodeKeypair::generate().expect("client key");
    let client_key_openssh = public_key_openssh(client_key.public_key()).expect("client key");
    let mut listener = ReadyListener::start(&server_key, &client_key_openssh).await;
    let addr = listener.addr;
    let dispatcher = Arc::new(SessionDispatcher::new(
        HandshakeConfig::new(server_key.node_id())
            .with_capabilities(caps(&[("tcp", &[1, 2])]))
            .with_handshake_timeout(BOUND)
            .with_classify_timeout(Duration::from_millis(200)),
    ));

    let dial_task = {
        let client_key = client_key.clone();
        let server_key = server_key.clone();
        tokio::spawn(async move {
            let session = raw_connect(addr, &client_key, &server_key).await;
            let mut control = session.open_stream().await.expect("control");
            write_message(
                &mut control,
                &hello_message(
                    &client_key.node_id(),
                    ProtocolVersion::new(1, 0),
                    caps(&[("tcp", &[2])]),
                ),
            )
            .await;
            let _server_hello = read_message(&mut control, BOUND).await;
            let _server_ready = read_message(&mut control, BOUND).await;
            write_message(
                &mut control,
                &NodeMessage::SessionReady(SessionReady {
                    protocol: ProtocolVersion::new(1, 0),
                    capabilities: negotiated(&[("tcp", 2)]),
                }),
            )
            .await;

            // Violating business stream: directory message as first frame.
            let mut bad = session.open_stream().await.expect("bad stream");
            write_message(
                &mut bad,
                &NodeMessage::DirectorySync(DirectorySync::default()),
            )
            .await;
            let bad_closed = tokio::time::timeout(BOUND, async {
                let mut buffer = [0u8; 8];
                loop {
                    match bad.read(&mut buffer).await {
                        Ok(0) | Err(_) => return true,
                        Ok(_) => continue,
                    }
                }
            })
            .await
            .unwrap_or(false);
            write_message(
                &mut control,
                &NodeMessage::SessionHeartbeat(SessionHeartbeat { seq: 1 }),
            )
            .await;

            // Silent business stream: no invoke frame within classify timeout.
            let mut silent = session.open_stream().await.expect("silent stream");
            let silent_closed = tokio::time::timeout(BOUND, async {
                let mut buffer = [0u8; 8];
                loop {
                    match silent.read(&mut buffer).await {
                        Ok(0) | Err(_) => return true,
                        Ok(_) => continue,
                    }
                }
            })
            .await
            .unwrap_or(false);
            write_message(
                &mut control,
                &NodeMessage::SessionHeartbeat(SessionHeartbeat { seq: 2 }),
            )
            .await;

            // A well-formed business stream after the violations still works.
            let mut good = session.open_stream().await.expect("good stream");
            write_message(
                &mut good,
                &NodeMessage::ServiceInvoke(ServiceInvoke {
                    service_path: "/ok/".to_string(),
                    grant_id: None,
                    upgrade: None,
                }),
            )
            .await;
            (session, control, bad_closed, silent_closed)
        })
    };
    let server_session = listener.next_session().await;
    let mut server = {
        let dispatcher = Arc::clone(&dispatcher);
        tokio::time::timeout(BOUND, dispatcher.accept(server_session))
            .await
            .expect("accept bound")
            .expect("server accept")
    };

    let mut heartbeats = Vec::new();
    let mut business_paths = Vec::new();
    let deadline = tokio::time::Instant::now() + BOUND;
    while heartbeats.len() < 2 || business_paths.is_empty() {
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        assert!(!remaining.is_zero(), "session events timed out");
        match tokio::time::timeout(remaining, server.next_event())
            .await
            .expect("event bound")
        {
            SessionEvent::Heartbeat { seq, .. } => heartbeats.push(seq),
            SessionEvent::BusinessStream { invoke, .. } => business_paths.push(invoke.service_path),
            SessionEvent::RelationRevoke { .. } => {}
            SessionEvent::DirectorySyncStream { stream, .. }
            | SessionEvent::DirectoryUpdateStream { stream, .. }
            | SessionEvent::HealthReportStream { stream, .. }
            | SessionEvent::TcpStream { stream, .. } => drop(stream),
            SessionEvent::Closed { reason, .. } => {
                panic!("session closed unexpectedly: {reason:?}")
            }
        }
    }
    assert_eq!(heartbeats, vec![1, 2]);
    assert_eq!(business_paths, vec!["/ok/".to_string()]);

    let (session, _control, bad_closed, silent_closed) = dial_task.await.expect("dial task");
    assert!(bad_closed, "violating business stream must be closed");
    assert!(
        silent_closed,
        "silent business stream must be closed by classify bound"
    );
    drop(session);
    listener.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn queue_overflow_isolates_excess_channels_and_control_stays_alive() {
    let server_key = NodeKeypair::generate().expect("server key");
    let client_key = NodeKeypair::generate().expect("client key");
    let client_key_openssh = public_key_openssh(client_key.public_key()).expect("client key");
    let mut listener = ReadyListener::start(&server_key, &client_key_openssh).await;
    let addr = listener.addr;
    let dispatcher = Arc::new(SessionDispatcher::new(
        HandshakeConfig::new(server_key.node_id())
            .with_capabilities(caps(&[("tcp", &[1, 2])]))
            .with_handshake_timeout(BOUND)
            .with_classify_timeout(Duration::from_millis(100)),
    ));

    let dial_task = {
        let client_key = client_key.clone();
        let server_key = server_key.clone();
        tokio::spawn(async move {
            let session = raw_connect(addr, &client_key, &server_key).await;
            let mut control = session.open_stream().await.expect("control");
            write_message(
                &mut control,
                &hello_message(
                    &client_key.node_id(),
                    ProtocolVersion::new(1, 0),
                    caps(&[("tcp", &[2])]),
                ),
            )
            .await;
            let _server_hello = read_message(&mut control, BOUND).await;
            let _server_ready = read_message(&mut control, BOUND).await;
            write_message(
                &mut control,
                &NodeMessage::SessionReady(SessionReady {
                    protocol: ProtocolVersion::new(1, 0),
                    capabilities: negotiated(&[("tcp", 2)]),
                }),
            )
            .await;
            tokio::time::sleep(Duration::from_millis(50)).await;
            let mut opened = Vec::new();
            let mut rejected = 0usize;
            for _ in 0..70 {
                match session.open_stream().await {
                    Ok(stream) => opened.push(stream),
                    Err(_) => rejected += 1,
                }
            }
            write_message(
                &mut control,
                &NodeMessage::SessionHeartbeat(SessionHeartbeat { seq: 1 }),
            )
            .await;
            (session, control, opened, rejected)
        })
    };
    let server_session = listener.next_session().await;
    let mut server = {
        let dispatcher = Arc::clone(&dispatcher);
        tokio::time::timeout(BOUND, dispatcher.accept(server_session))
            .await
            .expect("accept bound")
            .expect("server accept")
    };
    let (session, _control, opened, rejected) = dial_task.await.expect("dial task");
    assert!(!opened.is_empty(), "some business channels must open");
    assert!(
        rejected >= 1,
        "queue overflow must reject excess channels (opened={}, rejected={rejected})",
        opened.len()
    );

    // The control stream keeps delivering heartbeats while the incoming queue
    // holds pending business channels.
    let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    let mut heartbeat = None;
    while heartbeat.is_none() {
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        assert!(
            !remaining.is_zero(),
            "heartbeat blocked behind business channels"
        );
        if let SessionEvent::Heartbeat { seq, .. } =
            tokio::time::timeout(remaining, server.next_event())
                .await
                .expect("event bound")
        {
            heartbeat = Some(seq);
        }
    }
    assert_eq!(heartbeat, Some(1));
    drop(opened);
    drop(session);
    listener.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn session_hub_tracks_ready_heartbeat_and_generation_fence() {
    let server_key = NodeKeypair::generate().expect("server key");
    let client_key = NodeKeypair::generate().expect("client key");
    let client_key_openssh = public_key_openssh(client_key.public_key()).expect("client key");
    let mut listener = ReadyListener::start(&server_key, &client_key_openssh).await;
    let addr = listener.addr;
    let hub = Arc::new(SessionHub::new(
        HandshakeConfig::new(server_key.node_id()).with_handshake_timeout(BOUND),
    ));
    let client_dispatcher = Arc::new(SessionDispatcher::new(
        HandshakeConfig::new(client_key.node_id()).with_handshake_timeout(BOUND),
    ));

    let connect = |dispatcher: Arc<SessionDispatcher>,
                   client_key: NodeKeypair,
                   server_key: NodeKeypair| async move {
        let session = dial(
            addr,
            ClientConfig::new(
                client_key.private_key().clone(),
                server_key.public_key().clone(),
            ),
        )
        .await
        .expect("dial");
        dispatcher.dial(session).await.expect("client handshake")
    };

    // Session 1.
    let client_task1 = {
        let dispatcher = Arc::clone(&client_dispatcher);
        let client_key = client_key.clone();
        let server_key = server_key.clone();
        tokio::spawn(connect(dispatcher, client_key, server_key))
    };
    let server_session1 = listener.next_session().await;
    let hub_task1 = {
        let hub = Arc::clone(&hub);
        tokio::spawn(async move { hub.serve_session(server_session1).await })
    };
    let mut client1 = client_task1.await.expect("join");
    wait_until(BOUND, || {
        hub.ready_sessions()
            .iter()
            .any(|ready| ready.generation == 1 && ready.peer.node_id() == client_key.node_id())
    })
    .await;
    client1.send_heartbeat(1).await.expect("hb1");
    client1.send_heartbeat(2).await.expect("hb2");
    wait_until(BOUND, || {
        hub.last_heartbeat(&client_key.node_id()) == Some((1, 2))
    })
    .await;

    // Session 2 from the same peer replaces the Ready entry with generation 2.
    let client_task2 = {
        let dispatcher = Arc::clone(&client_dispatcher);
        let client_key = client_key.clone();
        let server_key = server_key.clone();
        tokio::spawn(connect(dispatcher, client_key, server_key))
    };
    let server_session2 = listener.next_session().await;
    let hub_task2 = {
        let hub = Arc::clone(&hub);
        tokio::spawn(async move { hub.serve_session(server_session2).await })
    };
    let mut client2 = client_task2.await.expect("join");
    wait_until(BOUND, || {
        hub.ready_sessions()
            .iter()
            .any(|ready| ready.generation == 2 && ready.peer.node_id() == client_key.node_id())
    })
    .await;

    // Closing the old generation must not remove the current generation entry.
    client1.close().await.expect("close client1");
    let _ = hub_task1.await.expect("hub task 1");
    tokio::time::sleep(Duration::from_millis(100)).await;
    let current = hub.ready_sessions();
    assert_eq!(current.len(), 1);
    assert_eq!(current[0].generation, 2);

    client2.send_heartbeat(1).await.expect("hb gen2");
    wait_until(BOUND, || {
        hub.last_heartbeat(&client_key.node_id()) == Some((2, 1))
    })
    .await;
    client2.close().await.expect("close client2");
    let _ = hub_task2.await.expect("hub task 2");
    wait_until(BOUND, || hub.ready_sessions().is_empty()).await;

    listener.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn dialer_closes_pre_ready_streams_and_keeps_immediate_ready_streams() {
    let server_key = NodeKeypair::generate().expect("server key");
    let client_key = NodeKeypair::generate().expect("client key");
    let client_key_openssh = public_key_openssh(client_key.public_key()).expect("client key");
    let mut listener = ReadyListener::start(&server_key, &client_key_openssh).await;
    let addr = listener.addr;
    let client_dispatcher = Arc::new(SessionDispatcher::new(
        HandshakeConfig::new(client_key.node_id())
            .with_handshake_timeout(BOUND)
            .with_classify_timeout(BOUND),
    ));

    let client_task = {
        let client_key = client_key.clone();
        let server_key = server_key.clone();
        tokio::spawn(async move {
            let session = dial(
                addr,
                ClientConfig::new(
                    client_key.private_key().clone(),
                    server_key.public_key().clone(),
                ),
            )
            .await
            .expect("client dial");
            let mut dispatched = client_dispatcher
                .dial(session)
                .await
                .expect("dialer handshake");
            dispatched
                .send_heartbeat(1)
                .await
                .expect("client heartbeat 1");
            let mut paths = Vec::new();
            let mut heartbeat5 = false;
            let deadline = tokio::time::Instant::now() + BOUND;
            while paths.is_empty() || !heartbeat5 {
                let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
                assert!(!remaining.is_zero(), "dialer events timed out");
                match tokio::time::timeout(remaining, dispatched.next_event())
                    .await
                    .expect("dialer event bound")
                {
                    SessionEvent::Heartbeat { seq: 5, .. } => heartbeat5 = true,
                    SessionEvent::Heartbeat { .. } => {}
                    SessionEvent::BusinessStream { invoke, stream, .. } => {
                        paths.push(invoke.service_path);
                        let mut stream = *stream;
                        stream.write_all(b"LATE-ACK").await.expect("write ack");
                        stream.flush().await.expect("flush ack");
                    }
                    SessionEvent::RelationRevoke { .. } => {}
                    SessionEvent::DirectorySyncStream { stream, .. }
                    | SessionEvent::DirectoryUpdateStream { stream, .. }
                    | SessionEvent::HealthReportStream { stream, .. }
                    | SessionEvent::TcpStream { stream, .. } => drop(stream),
                    SessionEvent::Closed { reason, .. } => {
                        panic!("dialer session closed early: {reason:?}")
                    }
                }
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
            assert_eq!(
                paths,
                vec!["/late/".to_string()],
                "pre-ready peer stream must not be delivered as business"
            );
            assert!(heartbeat5, "control stream heartbeat must keep working");
            dispatched.close().await.expect("client close");
        })
    };

    // Scripted passive peer: opens one stream before its own session.ready and
    // one legitimate stream immediately after its handshake completes.
    let mut server_session = listener.next_session().await;
    let mut control = server_session
        .accept_stream()
        .await
        .expect("passive control stream");
    match read_message(&mut control, BOUND).await {
        RawFrame::Message(NodeMessage::Hello(_)) => {}
        other => panic!("expected client hello, got {}", raw_desc(other)),
    }
    write_message(
        &mut control,
        &hello_message(
            &server_key.node_id(),
            ProtocolVersion::new(1, 0),
            CapabilityMap::new(),
        ),
    )
    .await;
    let mut early = server_session.open_stream().await.expect("early stream");
    write_message(
        &mut early,
        &NodeMessage::ServiceInvoke(ServiceInvoke {
            service_path: "/early/".to_string(),
            grant_id: None,
            upgrade: None,
        }),
    )
    .await;
    write_message(
        &mut control,
        &NodeMessage::SessionReady(SessionReady {
            protocol: ProtocolVersion::new(1, 0),
            capabilities: negotiated(&[]),
        }),
    )
    .await;
    match read_message(&mut control, BOUND).await {
        RawFrame::Message(NodeMessage::SessionReady(_)) => {}
        other => panic!("expected client session.ready, got {}", raw_desc(other)),
    }
    // Legitimate stream opened immediately after the passive side became Ready.
    let mut legit = server_session.open_stream().await.expect("legit stream");
    write_message(
        &mut legit,
        &NodeMessage::ServiceInvoke(ServiceInvoke {
            service_path: "/late/".to_string(),
            grant_id: None,
            upgrade: None,
        }),
    )
    .await;
    let ack = tokio::time::timeout(BOUND, async {
        let mut buf = [0u8; 8];
        legit.read_exact(&mut buf).await.expect("read late ack");
        buf
    })
    .await
    .expect("late stream ack bound");
    assert_eq!(&ack, b"LATE-ACK");
    write_message(
        &mut control,
        &NodeMessage::SessionHeartbeat(SessionHeartbeat { seq: 5 }),
    )
    .await;
    match read_message(&mut control, BOUND).await {
        RawFrame::Message(NodeMessage::SessionHeartbeat(heartbeat)) => assert_eq!(heartbeat.seq, 1),
        other => panic!("expected client heartbeat, got {}", raw_desc(other)),
    }
    let early_closed = tokio::time::timeout(BOUND, async {
        let mut buffer = [0u8; 8];
        loop {
            match early.read(&mut buffer).await {
                Ok(0) | Err(_) => return true,
                Ok(_) => continue,
            }
        }
    })
    .await
    .unwrap_or(false);
    tokio::time::timeout(BOUND, client_task)
        .await
        .expect("client task bound")
        .expect("client join");
    assert!(
        early_closed,
        "dialer must close peer stream opened before passive session.ready"
    );
    drop(control);
    drop(legit);
    drop(server_session);
    listener.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn passive_side_closes_pre_ready_streams_and_keeps_immediate_ready_streams() {
    let server_key = NodeKeypair::generate().expect("server key");
    let client_key = NodeKeypair::generate().expect("client key");
    let client_key_openssh = public_key_openssh(client_key.public_key()).expect("client key");
    let mut listener = ReadyListener::start(&server_key, &client_key_openssh).await;
    let addr = listener.addr;
    let server_dispatcher = Arc::new(SessionDispatcher::new(
        HandshakeConfig::new(server_key.node_id())
            .with_capabilities(caps(&[("tcp", &[1, 2])]))
            .with_handshake_timeout(BOUND)
            .with_classify_timeout(BOUND),
    ));

    let client_task = {
        let client_key = client_key.clone();
        let server_key = server_key.clone();
        tokio::spawn(async move {
            let session = raw_connect(addr, &client_key, &server_key).await;
            let mut control = session.open_stream().await.expect("control stream");
            write_message(
                &mut control,
                &hello_message(
                    &client_key.node_id(),
                    ProtocolVersion::new(1, 0),
                    caps(&[("tcp", &[2])]),
                ),
            )
            .await;
            // Violating stream opened before the dialer sends session.ready.
            let mut early = session.open_stream().await.expect("early stream");
            write_message(
                &mut early,
                &NodeMessage::ServiceInvoke(ServiceInvoke {
                    service_path: "/early-passive/".to_string(),
                    grant_id: None,
                    upgrade: None,
                }),
            )
            .await;
            match read_message(&mut control, BOUND).await {
                RawFrame::Message(NodeMessage::Hello(_)) => {}
                other => panic!("expected server hello, got {}", raw_desc(other)),
            }
            match read_message(&mut control, BOUND).await {
                RawFrame::Message(NodeMessage::SessionReady(ready)) => {
                    assert_eq!(ready.protocol, ProtocolVersion::new(1, 0));
                    assert_eq!(ready.capabilities, negotiated(&[("tcp", 2)]));
                }
                other => panic!("expected server session.ready, got {}", raw_desc(other)),
            }
            write_message(
                &mut control,
                &NodeMessage::SessionReady(SessionReady {
                    protocol: ProtocolVersion::new(1, 0),
                    capabilities: negotiated(&[("tcp", 2)]),
                }),
            )
            .await;
            // Legitimate stream opened immediately after sending client ready.
            let mut late = session.open_stream().await.expect("late stream");
            write_message(
                &mut late,
                &NodeMessage::ServiceInvoke(ServiceInvoke {
                    service_path: "/late-passive/".to_string(),
                    grant_id: None,
                    upgrade: None,
                }),
            )
            .await;
            // Control stream remains usable in both directions.
            match read_message(&mut control, BOUND).await {
                RawFrame::Message(NodeMessage::SessionHeartbeat(heartbeat)) => {
                    assert_eq!(heartbeat.seq, 1)
                }
                other => panic!("expected server heartbeat, got {}", raw_desc(other)),
            }
            write_message(
                &mut control,
                &NodeMessage::SessionHeartbeat(SessionHeartbeat { seq: 2 }),
            )
            .await;
            let early_closed = tokio::time::timeout(BOUND, async {
                let mut buffer = [0u8; 8];
                loop {
                    match early.read(&mut buffer).await {
                        Ok(0) | Err(_) => return true,
                        Ok(_) => continue,
                    }
                }
            })
            .await
            .unwrap_or(false);
            let expected = b"LATE-P-ACK";
            let mut ack = vec![0u8; expected.len()];
            late.read_exact(&mut ack).await.expect("read late ack");
            assert_eq!(&ack, expected);
            // Let the control-stream heartbeat frame flush before the session
            // is dropped by the task ending.
            tokio::time::sleep(Duration::from_millis(100)).await;
            early_closed
        })
    };

    let server_session = listener.next_session().await;
    let mut server = {
        let dispatcher = Arc::clone(&server_dispatcher);
        tokio::time::timeout(BOUND, dispatcher.accept(server_session))
            .await
            .expect("accept bound")
            .expect("server accept")
    };
    server.send_heartbeat(1).await.expect("server heartbeat 1");

    let mut paths = Vec::new();
    let mut heartbeat2 = false;
    let deadline = tokio::time::Instant::now() + BOUND;
    while !heartbeat2 || paths.is_empty() {
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        assert!(!remaining.is_zero(), "passive events timed out");
        match tokio::time::timeout(remaining, server.next_event())
            .await
            .expect("passive event bound")
        {
            SessionEvent::Heartbeat { seq: 2, .. } => heartbeat2 = true,
            SessionEvent::Heartbeat { .. } => {}
            SessionEvent::BusinessStream { invoke, stream, .. } => {
                paths.push(invoke.service_path);
                let mut stream = *stream;
                stream
                    .write_all(b"LATE-P-ACK")
                    .await
                    .expect("write late ack");
                stream.flush().await.expect("flush late ack");
            }
            SessionEvent::RelationRevoke { .. } => {}
            SessionEvent::DirectorySyncStream { stream, .. }
            | SessionEvent::DirectoryUpdateStream { stream, .. }
            | SessionEvent::HealthReportStream { stream, .. }
            | SessionEvent::TcpStream { stream, .. } => drop(stream),
            SessionEvent::Closed { reason, .. } => {
                panic!("passive session closed early: {reason:?}")
            }
        }
    }
    let early_closed = tokio::time::timeout(BOUND, client_task)
        .await
        .expect("client task bound")
        .expect("client join");
    assert_eq!(
        paths,
        vec!["/late-passive/".to_string()],
        "pre-ready dialer stream must not be delivered as business"
    );
    assert!(heartbeat2, "control stream heartbeat must keep working");
    assert!(
        early_closed,
        "passive side must close dialer stream opened before its session.ready"
    );
    // Bounded close after the dialer session ends.
    match tokio::time::timeout(BOUND, server.next_event())
        .await
        .expect("passive close bound")
    {
        SessionEvent::Closed { .. } => {}
        other => panic!("expected closed, got {other:?}"),
    }
    listener.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn session_hub_filters_heartbeats_by_current_generation() {
    let server_key = NodeKeypair::generate().expect("server key");
    let client_key = NodeKeypair::generate().expect("client key");
    let client_key_openssh = public_key_openssh(client_key.public_key()).expect("client key");
    let mut listener = ReadyListener::start(&server_key, &client_key_openssh).await;
    let addr = listener.addr;
    let hub = Arc::new(SessionHub::new(
        HandshakeConfig::new(server_key.node_id()).with_handshake_timeout(BOUND),
    ));
    let client_dispatcher = Arc::new(SessionDispatcher::new(
        HandshakeConfig::new(client_key.node_id()).with_handshake_timeout(BOUND),
    ));

    let connect = |dispatcher: Arc<SessionDispatcher>,
                   client_key: NodeKeypair,
                   server_key: NodeKeypair| async move {
        let session = dial(
            addr,
            ClientConfig::new(
                client_key.private_key().clone(),
                server_key.public_key().clone(),
            ),
        )
        .await
        .expect("dial");
        dispatcher.dial(session).await.expect("client handshake")
    };

    // Generation 1 becomes Ready and reports heartbeat 1.
    let client_task1 = {
        let dispatcher = Arc::clone(&client_dispatcher);
        let client_key = client_key.clone();
        let server_key = server_key.clone();
        tokio::spawn(connect(dispatcher, client_key, server_key))
    };
    let server_session1 = listener.next_session().await;
    let hub_task1 = {
        let hub = Arc::clone(&hub);
        tokio::spawn(async move { hub.serve_session(server_session1).await })
    };
    let mut client1 = client_task1.await.expect("join");
    wait_until(BOUND, || {
        hub.ready_sessions()
            .iter()
            .any(|ready| ready.generation == 1 && ready.peer.node_id() == client_key.node_id())
    })
    .await;
    client1.send_heartbeat(1).await.expect("gb1 heartbeat 1");
    wait_until(BOUND, || {
        hub.last_heartbeat(&client_key.node_id()) == Some((1, 1))
    })
    .await;

    // Generation 2 replaces the Ready entry before the old connection closes.
    let client_task2 = {
        let dispatcher = Arc::clone(&client_dispatcher);
        let client_key = client_key.clone();
        let server_key = server_key.clone();
        tokio::spawn(connect(dispatcher, client_key, server_key))
    };
    let server_session2 = listener.next_session().await;
    let hub_task2 = {
        let hub = Arc::clone(&hub);
        tokio::spawn(async move { hub.serve_session(server_session2).await })
    };
    let mut client2 = client_task2.await.expect("join");
    wait_until(BOUND, || {
        hub.ready_sessions()
            .iter()
            .any(|ready| ready.generation == 2 && ready.peer.node_id() == client_key.node_id())
    })
    .await;
    assert_eq!(
        hub.last_heartbeat(&client_key.node_id()),
        None,
        "new Ready clears the stale heartbeat"
    );

    // Old generation heartbeat arrives first: it must be ignored.
    client1
        .send_heartbeat(3)
        .await
        .expect("old generation heartbeat 3");
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(
        hub.last_heartbeat(&client_key.node_id()),
        None,
        "old generation heartbeat must be rejected after new Ready"
    );

    // New generation heartbeat can still be written.
    client2
        .send_heartbeat(1)
        .await
        .expect("new generation heartbeat 1");
    wait_until(BOUND, || {
        hub.last_heartbeat(&client_key.node_id()) == Some((2, 1))
    })
    .await;
    client2
        .send_heartbeat(2)
        .await
        .expect("new generation heartbeat 2");
    wait_until(BOUND, || {
        hub.last_heartbeat(&client_key.node_id()) == Some((2, 2))
    })
    .await;

    // A late old-generation heartbeat must not overwrite the new generation.
    client1
        .send_heartbeat(4)
        .await
        .expect("late old generation heartbeat 4");
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(
        hub.last_heartbeat(&client_key.node_id()),
        Some((2, 2)),
        "late old generation heartbeat must not overwrite current generation"
    );

    // Closing the old generation does not remove or disturb generation 2.
    client1.close().await.expect("close client1");
    let _ = hub_task1.await.expect("hub task 1");
    tokio::time::sleep(Duration::from_millis(100)).await;
    let current = hub.ready_sessions();
    assert_eq!(current.len(), 1);
    assert_eq!(current[0].generation, 2);
    assert_eq!(hub.last_heartbeat(&client_key.node_id()), Some((2, 2)));

    // Closing the current generation releases the Ready entry bounded.
    client2.close().await.expect("close client2");
    let _ = hub_task2.await.expect("hub task 2");
    wait_until(BOUND, || hub.ready_sessions().is_empty()).await;
    listener.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn post_ready_relation_revoke_notification_and_legacy_unlink_notify_rules() {
    let server_key = NodeKeypair::generate().expect("server key");
    let client_key = NodeKeypair::generate().expect("client key");
    let client_key_openssh = public_key_openssh(client_key.public_key()).expect("client key");
    let mut listener = ReadyListener::start(&server_key, &client_key_openssh).await;
    let addr = listener.addr;
    let dispatcher = Arc::new(SessionDispatcher::new(
        HandshakeConfig::new(server_key.node_id())
            .with_capabilities(caps(&[("tcp", &[1, 2])]))
            .with_handshake_timeout(BOUND),
    ));

    // Positive: a valid relation.revoke from the authenticated peer is
    // surfaced as a session event carrying the validated message.
    {
        let dial_task = {
            let client_key = client_key.clone();
            let server_key = server_key.clone();
            tokio::spawn(async move {
                let session = raw_connect(addr, &client_key, &server_key).await;
                let mut control = session.open_stream().await.expect("control");
                write_message(
                    &mut control,
                    &hello_message(
                        &client_key.node_id(),
                        ProtocolVersion::new(1, 0),
                        caps(&[("tcp", &[2])]),
                    ),
                )
                .await;
                let _server_hello = read_message(&mut control, BOUND).await;
                let _server_ready = read_message(&mut control, BOUND).await;
                write_message(
                    &mut control,
                    &NodeMessage::SessionReady(SessionReady {
                        protocol: ProtocolVersion::new(1, 0),
                        capabilities: negotiated(&[("tcp", 2)]),
                    }),
                )
                .await;
                let grant_id = "c".repeat(64);
                write_message(
                    &mut control,
                    &NodeMessage::RelationRevoke(RelationRevoke {
                        node_id: client_key.node_id().to_string(),
                        grants: vec![GrantRef {
                            caller: client_key.node_id().to_string(),
                            owner: server_key.node_id().to_string(),
                            grant_id: grant_id.clone(),
                        }],
                    }),
                )
                .await;
                tokio::time::sleep(Duration::from_millis(50)).await;
                let _ = collect_until_close(&mut control, Duration::from_millis(100)).await;
                session
            })
        };
        let server_session = listener.next_session().await;
        let mut server = dispatcher
            .accept(server_session)
            .await
            .expect("server accept");
        let event = tokio::time::timeout(BOUND, server.next_event())
            .await
            .expect("revoke event bound");
        match event {
            SessionEvent::RelationRevoke {
                peer_node_id,
                revoke,
                ..
            } => {
                assert_eq!(peer_node_id, client_key.node_id());
                assert_eq!(revoke.grants.len(), 1);
                assert_eq!(revoke.grants[0].caller, client_key.node_id());
                assert_eq!(revoke.grants[0].owner, server_key.node_id());
            }
            other => panic!("expected RelationRevoke, got {other:?}"),
        }
        let session = dial_task.await.expect("dial task");
        drop(server);
        drop(session);
    }

    // Negative: legacy unlink.notify does not execute revocation; it closes
    // the control session as an unsupported P2 session message.
    {
        let dial_task = {
            let client_key = client_key.clone();
            let server_key = server_key.clone();
            tokio::spawn(async move {
                let session = raw_connect(addr, &client_key, &server_key).await;
                let mut control = session.open_stream().await.expect("control");
                write_message(
                    &mut control,
                    &hello_message(
                        &client_key.node_id(),
                        ProtocolVersion::new(1, 0),
                        caps(&[("tcp", &[2])]),
                    ),
                )
                .await;
                let _server_hello = read_message(&mut control, BOUND).await;
                let _server_ready = read_message(&mut control, BOUND).await;
                write_message(
                    &mut control,
                    &NodeMessage::SessionReady(SessionReady {
                        protocol: ProtocolVersion::new(1, 0),
                        capabilities: negotiated(&[("tcp", 2)]),
                    }),
                )
                .await;
                write_message(
                    &mut control,
                    &NodeMessage::UnlinkNotify(UnlinkNotify {
                        node_id: client_key.node_id().to_string(),
                    }),
                )
                .await;
                let _ = collect_until_close(&mut control, BOUND).await;
                session
            })
        };
        let server_session = listener.next_session().await;
        let mut server = dispatcher
            .accept(server_session)
            .await
            .expect("server accept");
        let event = tokio::time::timeout(BOUND, server.next_event())
            .await
            .expect("unlink.notify close bound");
        let session = dial_task.await.expect("dial task");
        match event {
            SessionEvent::Closed { reason, .. } => match reason {
                CloseReason::ProtocolError(message) => {
                    assert!(message.contains("unlink.notify"), "message: {message}")
                }
                other => panic!("unexpected reason: {other:?}"),
            },
            other => panic!("expected closed, got {other:?}"),
        }
        drop(session);
    }

    // Negative: relation.revoke whose sender differs from the authenticated
    // peer closes the control session as a protocol error.
    {
        let dial_task = {
            let client_key = client_key.clone();
            let server_key = server_key.clone();
            tokio::spawn(async move {
                let session = raw_connect(addr, &client_key, &server_key).await;
                let mut control = session.open_stream().await.expect("control");
                write_message(
                    &mut control,
                    &hello_message(
                        &client_key.node_id(),
                        ProtocolVersion::new(1, 0),
                        caps(&[("tcp", &[2])]),
                    ),
                )
                .await;
                let _server_hello = read_message(&mut control, BOUND).await;
                let _server_ready = read_message(&mut control, BOUND).await;
                write_message(
                    &mut control,
                    &NodeMessage::SessionReady(SessionReady {
                        protocol: ProtocolVersion::new(1, 0),
                        capabilities: negotiated(&[("tcp", 2)]),
                    }),
                )
                .await;
                write_message(
                    &mut control,
                    &NodeMessage::RelationRevoke(RelationRevoke {
                        node_id: "a".repeat(64),
                        grants: vec![GrantRef {
                            caller: "a".repeat(64),
                            owner: server_key.node_id().to_string(),
                            grant_id: "c".repeat(64),
                        }],
                    }),
                )
                .await;
                let _ = collect_until_close(&mut control, BOUND).await;
                session
            })
        };
        let server_session = listener.next_session().await;
        let mut server = dispatcher
            .accept(server_session)
            .await
            .expect("server accept");
        let event = tokio::time::timeout(BOUND, server.next_event())
            .await
            .expect("sender mismatch close bound");
        let session = dial_task.await.expect("dial task");
        match event {
            SessionEvent::Closed { reason, .. } => match reason {
                CloseReason::ProtocolError(message) => {
                    assert!(message.contains("relation.revoke"), "message: {message}")
                }
                other => panic!("unexpected reason: {other:?}"),
            },
            other => panic!("expected closed, got {other:?}"),
        }
        drop(session);
    }
}

// ===== P5 WebSocket business stream classification gate =====

/// A WS-form `service.invoke` (`ws:` path prefix + explicit upgrade intent)
/// on a session that did not negotiate `websocket:1` shuts the business
/// stream down without any reply frame (frozen contract #6, matching the
/// `tcp.open` gate); the session and its other streams continue.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn websocket_form_on_unnegotiated_session_closes_without_reply() {
    let server_key = NodeKeypair::generate().expect("server key");
    let client_key = NodeKeypair::generate().expect("client key");
    let client_key_openssh = public_key_openssh(client_key.public_key()).expect("client key");
    let mut listener = ReadyListener::start(&server_key, &client_key_openssh).await;
    let addr = listener.addr;

    // The server declares websocket:[1]; the client hello does not, so the
    // negotiated map stays empty and the session must not enable WS.
    let server_dispatcher = Arc::new(SessionDispatcher::new(
        HandshakeConfig::new(server_key.node_id()).with_capabilities(caps(&[("websocket", &[1])])),
    ));

    let dial_task = {
        let client_key = client_key.clone();
        let server_key = server_key.clone();
        tokio::spawn(async move {
            let session = raw_connect(addr, &client_key, &server_key).await;
            let mut control = session.open_stream().await.expect("control");
            write_message(
                &mut control,
                &hello_message(&client_key.node_id(), ProtocolVersion::new(1, 0), caps(&[])),
            )
            .await;
            let _server_hello = read_message(&mut control, BOUND).await;
            let _server_ready = read_message(&mut control, BOUND).await;
            write_message(
                &mut control,
                &NodeMessage::SessionReady(SessionReady {
                    protocol: ProtocolVersion::new(1, 0),
                    capabilities: negotiated(&[]),
                }),
            )
            .await;
            // WS-form invoke on a business stream.
            let mut business = session.open_stream().await.expect("business");
            write_message(
                &mut business,
                &NodeMessage::ServiceInvoke(ServiceInvoke {
                    service_path: "ws:/rt/".to_string(),
                    grant_id: None,
                    upgrade: Some(UpgradeKind::WebSocket),
                }),
            )
            .await;
            let kinds = collect_until_close(&mut business, BOUND).await;
            (session, control, kinds)
        })
    };

    let server_session = listener.next_session().await;
    let mut server = {
        let server_dispatcher = Arc::clone(&server_dispatcher);
        tokio::time::timeout(BOUND, server_dispatcher.accept(server_session))
            .await
            .expect("accept bound")
            .expect("server accept")
    };
    // The dispatcher classifies incoming business streams only while
    // `next_event` is polled, so pump the server session concurrently with
    // the client task (which blocks reading the violating stream).
    let (events_tx, mut events_rx) = mpsc::channel(8);
    tokio::spawn(async move {
        loop {
            match tokio::time::timeout(Duration::from_secs(30), server.next_event()).await {
                Ok(SessionEvent::Closed { .. }) | Err(_) => break,
                Ok(event) => {
                    if events_tx.send(event).await.is_err() {
                        break;
                    }
                }
            }
        }
    });
    let (session, mut control, kinds) = dial_task.await.expect("dial task");
    assert!(
        kinds.is_empty(),
        "a WS form on an unnegotiated session must not receive any frame, got {kinds:?}"
    );

    // The session survives the violating stream: a heartbeat on the control
    // stream is still delivered and classified.
    write_message(
        &mut control,
        &NodeMessage::SessionHeartbeat(SessionHeartbeat { seq: 1 }),
    )
    .await;
    match tokio::time::timeout(BOUND, events_rx.recv())
        .await
        .expect("heartbeat bound")
        .expect("event channel")
    {
        SessionEvent::Heartbeat { seq, .. } => assert_eq!(seq, 1),
        other => panic!("expected heartbeat, got {other:?}"),
    }
    drop(session);
    listener.stop().await;
}

/// A WS-form `service.invoke` on a session that negotiated `websocket:1`
/// (both sides declare the capability) is classified as a business stream
/// with the form intact and never treated as a plain path; a plain invoke
/// on the same session keeps its existing classification.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn websocket_form_on_negotiated_session_is_classified() {
    let server_key = NodeKeypair::generate().expect("server key");
    let client_key = NodeKeypair::generate().expect("client key");
    let client_key_openssh = public_key_openssh(client_key.public_key()).expect("client key");
    let mut listener = ReadyListener::start(&server_key, &client_key_openssh).await;
    let addr = listener.addr;
    let grant_id = "c".repeat(64);

    let server_dispatcher = Arc::new(SessionDispatcher::new(
        HandshakeConfig::new(server_key.node_id()).with_capabilities(caps(&[("websocket", &[1])])),
    ));

    let dial_task = {
        let client_key = client_key.clone();
        let server_key = server_key.clone();
        let grant_id = grant_id.clone();
        tokio::spawn(async move {
            let session = raw_connect(addr, &client_key, &server_key).await;
            let mut control = session.open_stream().await.expect("control");
            write_message(
                &mut control,
                &hello_message(
                    &client_key.node_id(),
                    ProtocolVersion::new(1, 0),
                    caps(&[("websocket", &[1])]),
                ),
            )
            .await;
            let _server_hello = read_message(&mut control, BOUND).await;
            let _server_ready = read_message(&mut control, BOUND).await;
            write_message(
                &mut control,
                &NodeMessage::SessionReady(SessionReady {
                    protocol: ProtocolVersion::new(1, 0),
                    capabilities: negotiated(&[("websocket", 1)]),
                }),
            )
            .await;
            // WS-form invoke.
            let mut business = session.open_stream().await.expect("business");
            write_message(
                &mut business,
                &NodeMessage::ServiceInvoke(ServiceInvoke {
                    service_path: "ws:/rt/".to_string(),
                    grant_id: Some(grant_id.clone()),
                    upgrade: Some(UpgradeKind::WebSocket),
                }),
            )
            .await;
            // Plain invoke on a second stream: unchanged classification.
            let mut plain = session.open_stream().await.expect("plain stream");
            write_message(
                &mut plain,
                &NodeMessage::ServiceInvoke(ServiceInvoke {
                    service_path: "/api/".to_string(),
                    grant_id: Some(grant_id),
                    upgrade: None,
                }),
            )
            .await;
            (session, control)
        })
    };

    let server_session = listener.next_session().await;
    let mut server = {
        let server_dispatcher = Arc::clone(&server_dispatcher);
        tokio::time::timeout(BOUND, server_dispatcher.accept(server_session))
            .await
            .expect("accept bound")
            .expect("server accept")
    };
    let (_session, _control) = dial_task.await.expect("dial task");

    // Both business streams are classified independently; concurrent stream
    // open order is not guaranteed, so collect both and match by form.
    let mut invokes = Vec::new();
    for _ in 0..2 {
        match tokio::time::timeout(BOUND, server.next_event())
            .await
            .expect("business bound")
        {
            SessionEvent::BusinessStream { invoke, .. } => invokes.push(invoke),
            other => panic!("expected business stream, got {other:?}"),
        }
    }
    let ws = invokes
        .iter()
        .find(|invoke| invoke.service_path == "ws:/rt/")
        .expect("WS form stream");
    assert!(
        ws.is_websocket_form(),
        "WS form must survive classification: {ws:?}"
    );
    assert_eq!(ws.upgrade, Some(UpgradeKind::WebSocket));
    assert_eq!(ws.websocket_registered_path(), Some("/rt/"));
    let plain = invokes
        .iter()
        .find(|invoke| invoke.service_path == "/api/")
        .expect("plain stream");
    assert!(!plain.is_websocket_form());
    assert_eq!(plain.upgrade, None);
    listener.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn handshake_rejects_legacy_flat_control_frame_without_ready() {
    let server_key = NodeKeypair::generate().expect("server key");
    let client_key = NodeKeypair::generate().expect("client key");
    let client_key_openssh = public_key_openssh(client_key.public_key()).expect("client key");
    let mut listener = ReadyListener::start(&server_key, &client_key_openssh).await;
    let addr = listener.addr;
    let dispatcher = Arc::new(SessionDispatcher::new(HandshakeConfig::new(
        server_key.node_id(),
    )));

    let dial_task = {
        let client_key = client_key.clone();
        let server_key = server_key.clone();
        tokio::spawn(async move {
            let session = raw_connect(addr, &client_key, &server_key).await;
            let mut control = session.open_stream().await.expect("control");
            // Legacy flat hello frame (no explicit outer envelope).
            let frame = sample_hex(sample!("legacy_hello_v1_0.frame.hex"));
            control.write_all(&frame).await.expect("write legacy frame");
            control.flush().await.expect("flush legacy frame");
            let kinds = collect_until_close(&mut control, BOUND).await;
            (kinds, session)
        })
    };
    let server_session = listener.next_session().await;
    let serve = {
        let dispatcher = Arc::clone(&dispatcher);
        tokio::spawn(async move { dispatcher.accept(server_session).await })
    };
    let (_kinds, session) = dial_task.await.expect("dial task");
    let error = serve
        .await
        .expect("join")
        .expect_err("legacy flat frame must be rejected");
    assert!(
        matches!(error, SessionError::Message(_)),
        "unexpected error: {error:?}"
    );
    assert!(
        error
            .to_string()
            .contains("unsupported node message envelope"),
        "error must name outer envelope rejection: {error}"
    );
    drop(session);
    listener.stop().await;
}
