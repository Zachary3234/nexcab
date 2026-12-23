//! CAB-010 cross-machine Ready-session validation harness.
//!
//! This test is gated on environment variables so ordinary local runs skip it:
//!
//! - `NEXCAB_XMACHINE_ROLE` = `server` or `client`
//! - `NEXCAB_XMACHINE_ADDR` = LAN `IP:port` in 39200-39299 (server binds it)
//! - `NEXCAB_XMACHINE_SERVER_KEY_FILE` = server Ed25519 OpenSSH private key PEM
//! - `NEXCAB_XMACHINE_CLIENT_KEY_FILE` = client Ed25519 OpenSSH private key PEM
//! - `NEXCAB_XMACHINE_CLIENT_PUBKEY_FILE` = client OpenSSH public key line
//! - `NEXCAB_XMACHINE_SERVER_PUBKEY_FILE` = server OpenSSH public key line
//!
//! The server accepts two sequential Ready sessions: a full handshake,
//! heartbeat filter, business stream echo and graceful close; then a session
//! that is dropped abruptly after Ready so bounded cleanup is verified across
//! hosts. The client also checks that an unrelated key is rejected.

use std::net::SocketAddr;
use std::time::Duration;

use nexcab_daemon::session::{CloseReason, HandshakeConfig, SessionDispatcher, SessionEvent};
use nexcab_protocol::enrollment::{EnrollmentErrorCode, GrantRef, InviteMode};
use nexcab_protocol::node_message::ServiceInvoke;
use nexcab_protocol::version::{CapabilityMap, ProtocolVersion};
use nexcab_transport::enrollment::{
    EnrollmentAuthority, EnrollmentServer, EnrollmentServerConfig, EnrollmentView,
};
use nexcab_transport::{
    ClientConfig, InviteTokenClaims, NodeKeypair, dial, parse_public_key, public_key_openssh,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::{mpsc, watch};

const BOUND: Duration = Duration::from_secs(15);

struct XAuthority {
    client_key: String,
}

impl EnrollmentAuthority for XAuthority {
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
        let Ok(key) = parse_public_key(key_openssh) else {
            return false;
        };
        let Ok(canonical) = public_key_openssh(&key) else {
            return false;
        };
        canonical
            .split_whitespace()
            .take(2)
            .collect::<Vec<_>>()
            .join(" ")
            == self.client_key
    }
}

fn env(name: &str) -> Option<String> {
    std::env::var(name).ok().filter(|value| !value.is_empty())
}

fn read_text(path: &str) -> String {
    std::fs::read_to_string(path).unwrap_or_else(|error| panic!("read {path}: {error}"))
}

fn load_keypair(path: &str) -> NodeKeypair {
    NodeKeypair::from_openssh(read_text(path)).expect("load ed25519 node key")
}

fn canonical_pubkey(line: &str) -> String {
    line.split_whitespace()
        .take(2)
        .collect::<Vec<_>>()
        .join(" ")
}

fn handshake_config(node_id: String) -> HandshakeConfig {
    HandshakeConfig::new(node_id)
        .with_capabilities(CapabilityMap::new())
        .with_handshake_timeout(BOUND)
        .with_classify_timeout(Duration::from_secs(5))
}

async fn run_server(addr: SocketAddr, server_key: NodeKeypair, client_pubkey: String) {
    let expected_peer_key =
        parse_public_key(&canonical_pubkey(&client_pubkey)).expect("client pubkey");
    let canonical_client_key = public_key_openssh(&expected_peer_key)
        .expect("canonical client pubkey")
        .split_whitespace()
        .take(2)
        .collect::<Vec<_>>()
        .join(" ");
    let expected_peer_id = nexcab_transport::node_id_for_public_key(&expected_peer_key);
    let authority = std::sync::Arc::new(XAuthority {
        client_key: canonical_client_key,
    });
    let (session_tx, mut session_rx) = mpsc::channel(4);
    let server = EnrollmentServer::bind(
        addr,
        EnrollmentServerConfig::new(server_key.clone(), authority).with_ready_sessions(session_tx),
    )
    .await
    .expect("bind ready listener on LAN address");
    let bound = server.local_addr().expect("local addr");
    println!("SERVER_BOUND={bound}");
    let (shutdown, shutdown_rx) = watch::channel(false);
    let server_task = tokio::spawn(server.serve_until(shutdown_rx));
    let dispatcher = SessionDispatcher::new(handshake_config(server_key.node_id()));

    // Session 1: full handshake, heartbeat filter, business echo, graceful close.
    {
        let session = tokio::time::timeout(BOUND, session_rx.recv())
            .await
            .expect("session 1 handoff timeout")
            .expect("session 1 channel");
        let mut dispatched = dispatcher.accept(session).await.expect("accept session 1");
        assert_eq!(dispatched.ready().peer.node_id(), expected_peer_id);
        assert_eq!(
            dispatched.ready().negotiated.protocol,
            ProtocolVersion::new(1, 1)
        );
        let mut heartbeats = Vec::new();
        let mut echoed = false;
        let mut reverse_done = false;
        let deadline = tokio::time::Instant::now() + BOUND;
        loop {
            let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
            assert!(!remaining.is_zero(), "session 1 timed out");
            match tokio::time::timeout(remaining, dispatched.next_event())
                .await
                .expect("session 1 event bound")
            {
                SessionEvent::Heartbeat { seq, .. } => heartbeats.push(seq),
                SessionEvent::RelationRevoke { .. } => {}
                SessionEvent::DirectorySyncStream { stream, .. }
                | SessionEvent::DirectoryUpdateStream { stream, .. }
                | SessionEvent::HealthReportStream { stream, .. }
                | SessionEvent::TcpStream { stream, .. } => drop(stream),
                SessionEvent::BusinessStream {
                    invoke,
                    stream,
                    peer_node_id,
                    ..
                } => {
                    assert_eq!(peer_node_id, expected_peer_id);
                    assert_eq!(invoke.service_path, "/xm/");
                    let mut stream = *stream;
                    let expected = b"PING-XMACHINE";
                    let mut request = vec![0u8; expected.len()];
                    stream
                        .read_exact(&mut request)
                        .await
                        .expect("read cross-machine request");
                    assert_eq!(&request, expected);
                    stream
                        .write_all(b"PONG-XMACHINE")
                        .await
                        .expect("write cross-machine response");
                    stream.flush().await.expect("flush cross-machine response");
                    echoed = true;

                    // Reverse direction: server heartbeat and a server-opened
                    // business stream are received and answered by the client.
                    dispatched
                        .send_heartbeat(1)
                        .await
                        .expect("server heartbeat");
                    let mut reverse = dispatched
                        .open_business_stream(&ServiceInvoke {
                            service_path: "/xm-rev/".to_string(),
                            grant_id: None,
                            upgrade: None,
                        })
                        .await
                        .expect("server opens reverse business stream");
                    reverse
                        .write_all(b"SRV-PING")
                        .await
                        .expect("write reverse request");
                    reverse.flush().await.expect("flush reverse request");
                    let mut reverse_reply = vec![0u8; 8];
                    reverse
                        .read_exact(&mut reverse_reply)
                        .await
                        .expect("read reverse reply");
                    assert_eq!(&reverse_reply, b"SRV-PONG");
                    reverse_done = true;
                }
                SessionEvent::Closed { reason, .. } => {
                    assert_eq!(reason, CloseReason::PeerClosed);
                    break;
                }
            }
        }
        assert_eq!(
            heartbeats,
            vec![1, 2, 3],
            "duplicates/stale must be dropped"
        );
        assert!(echoed, "business stream must be classified and echoed");
        assert!(reverse_done, "server-opened business stream must echo");
    }

    // Session 2: abrupt client drop after Ready closes bounded and recycles.
    {
        let session = tokio::time::timeout(BOUND, session_rx.recv())
            .await
            .expect("session 2 handoff timeout")
            .expect("session 2 channel");
        let mut dispatched = dispatcher.accept(session).await.expect("accept session 2");
        let mut saw_heartbeat = false;
        let deadline = tokio::time::Instant::now() + BOUND;
        loop {
            let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
            assert!(
                !remaining.is_zero(),
                "session 2 timed out waiting for close"
            );
            match tokio::time::timeout(remaining, dispatched.next_event())
                .await
                .expect("session 2 event bound")
            {
                SessionEvent::Heartbeat { seq: 1, .. } => saw_heartbeat = true,
                SessionEvent::Closed { .. } => break,
                SessionEvent::Heartbeat { .. }
                | SessionEvent::RelationRevoke { .. }
                | SessionEvent::BusinessStream { .. }
                | SessionEvent::DirectorySyncStream { .. }
                | SessionEvent::DirectoryUpdateStream { .. }
                | SessionEvent::HealthReportStream { .. }
                | SessionEvent::TcpStream { .. } => {}
            }
        }
        assert!(saw_heartbeat, "session 2 heartbeat before abrupt drop");
    }

    let _ = shutdown.send(true);
    let _ = tokio::time::timeout(Duration::from_secs(2), server_task).await;
    println!("CROSS_MACHINE_SERVER_PASS");
}

async fn run_client(addr: SocketAddr, client_key: NodeKeypair, server_pubkey: String) {
    let server_key = parse_public_key(&canonical_pubkey(&server_pubkey)).expect("server pubkey");
    let dispatcher = SessionDispatcher::new(handshake_config(client_key.node_id()));

    // Session 1: full handshake and business echo.
    let session = dial(
        addr,
        ClientConfig::new(client_key.private_key().clone(), server_key.clone()),
    )
    .await
    .expect("client dial");
    let mut dispatched = dispatcher.dial(session).await.expect("client handshake");
    assert_eq!(
        dispatched.ready().negotiated.protocol,
        ProtocolVersion::new(1, 1)
    );
    assert_eq!(
        dispatched.ready().peer.node_id(),
        nexcab_transport::node_id_for_public_key(&server_key)
    );
    for seq in [1u64, 2, 2, 1, 3] {
        dispatched
            .send_heartbeat(seq)
            .await
            .expect("send heartbeat sequence");
    }
    let mut business = dispatched
        .open_business_stream(&ServiceInvoke {
            service_path: "/xm/".to_string(),
            grant_id: None,
            upgrade: None,
        })
        .await
        .expect("open cross-machine business stream");
    business
        .write_all(b"PING-XMACHINE")
        .await
        .expect("write cross-machine request");
    business.flush().await.expect("flush cross-machine request");
    let expected = b"PONG-XMACHINE";
    let mut response = vec![0u8; expected.len()];
    business
        .read_exact(&mut response)
        .await
        .expect("read cross-machine response");
    assert_eq!(&response, expected);

    // Reverse direction: server heartbeat and server-opened business stream.
    let mut server_heartbeat = None;
    let mut reverse_echoed = false;
    let deadline = tokio::time::Instant::now() + BOUND;
    while server_heartbeat.is_none() || !reverse_echoed {
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        assert!(!remaining.is_zero(), "reverse events timed out");
        match tokio::time::timeout(remaining, dispatched.next_event())
            .await
            .expect("reverse event bound")
        {
            SessionEvent::Heartbeat {
                seq, peer_node_id, ..
            } => {
                assert_eq!(
                    peer_node_id,
                    nexcab_transport::node_id_for_public_key(&server_key)
                );
                server_heartbeat = Some(seq);
            }
            SessionEvent::BusinessStream { invoke, stream, .. } => {
                assert_eq!(invoke.service_path, "/xm-rev/");
                let mut stream = *stream;
                let mut request = vec![0u8; 8];
                stream
                    .read_exact(&mut request)
                    .await
                    .expect("read reverse request");
                assert_eq!(&request, b"SRV-PING");
                stream
                    .write_all(b"SRV-PONG")
                    .await
                    .expect("write reverse reply");
                stream.flush().await.expect("flush reverse reply");
                reverse_echoed = true;
            }
            SessionEvent::RelationRevoke { .. } => {}
            SessionEvent::DirectorySyncStream { stream, .. }
            | SessionEvent::DirectoryUpdateStream { stream, .. }
            | SessionEvent::HealthReportStream { stream, .. }
            | SessionEvent::TcpStream { stream, .. } => {
                drop(stream);
            }
            SessionEvent::Closed { reason, .. } => {
                panic!("session closed before reverse events: {reason:?}")
            }
        }
    }
    assert_eq!(server_heartbeat, Some(1));
    tokio::time::sleep(Duration::from_millis(150)).await;
    dispatched.close().await.expect("graceful session close");

    // Negative: an unrelated key is rejected during SSH authentication.
    let outsider = NodeKeypair::generate().expect("outsider key");
    match dial(
        addr,
        ClientConfig::new(outsider.private_key().clone(), server_key.clone()),
    )
    .await
    {
        Ok(_) => panic!("unrelated key must be rejected"),
        Err(nexcab_transport::TransportError::AuthenticationRejected) => {}
        Err(other) => panic!("unexpected rejection error: {other:?}"),
    }

    // Session 2: Ready then abrupt drop (no graceful disconnect).
    let session = dial(
        addr,
        ClientConfig::new(client_key.private_key().clone(), server_key.clone()),
    )
    .await
    .expect("client dial session 2");
    let mut dispatched = dispatcher
        .dial(session)
        .await
        .expect("client session 2 handshake");
    dispatched
        .send_heartbeat(1)
        .await
        .expect("send heartbeat before abrupt drop");
    tokio::time::sleep(Duration::from_millis(50)).await;
    drop(dispatched);

    println!("CROSS_MACHINE_CLIENT_PASS");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cross_machine_ready_handshake_heartbeat_business_echo_and_disconnect() {
    let Some(role) = env("NEXCAB_XMACHINE_ROLE") else {
        println!("skipped: NEXCAB_XMACHINE_ROLE is not set");
        return;
    };
    let addr: SocketAddr = env("NEXCAB_XMACHINE_ADDR")
        .expect("NEXCAB_XMACHINE_ADDR")
        .parse()
        .expect("numeric IP:port");
    match role.as_str() {
        "server" => {
            let server_key =
                load_keypair(&env("NEXCAB_XMACHINE_SERVER_KEY_FILE").expect("server key file"));
            let client_pubkey =
                read_text(&env("NEXCAB_XMACHINE_CLIENT_PUBKEY_FILE").expect("client pubkey file"));
            run_server(addr, server_key, client_pubkey.trim().to_string()).await;
        }
        "client" => {
            let client_key =
                load_keypair(&env("NEXCAB_XMACHINE_CLIENT_KEY_FILE").expect("client key file"));
            let server_pubkey =
                read_text(&env("NEXCAB_XMACHINE_SERVER_PUBKEY_FILE").expect("server pubkey file"));
            run_client(addr, client_key, server_pubkey.trim().to_string()).await;
        }
        other => panic!("unknown NEXCAB_XMACHINE_ROLE: {other}"),
    }
}
