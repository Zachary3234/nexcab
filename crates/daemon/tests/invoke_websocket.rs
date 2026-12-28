//! CAB-008/014 P5 W2: owner-side WebSocket admission and the cross-node WS
//! business stream stage, exercised over a duplex channel that stands in for
//! one SSH business stream.
//!
//! The tests drive [`InvocationCoordinator::serve_inbound`] directly with a
//! WS-form `service.invoke` and verify the frozen contract §3.2 owner
//! checks: the negotiation re-check, the `ws:`-stripped admission with the
//! WS intent on the lease, the per-entry WebSocket policy (501 via the new
//! `not_implemented` code), the explicit `service.accept {upgrade:
//! "websocket"}` confirmation, and the post-accept stage (URI re-match,
//! handshake validation, Origin policy, upstream `101`, transparent echo).
//!
//! The WebSocket upstream is a test-only minimal echo server; every listener
//! binds loopback inside 39200-39299.

use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use nexcab_daemon::directory_sync::DirectorySyncCoordinator;
use nexcab_daemon::enrollment::EnrollmentStore;
use nexcab_daemon::invoke::InvocationCoordinator;
use nexcab_daemon::services::ServiceRegistry;
use nexcab_protocol::message::{
    NodeMessage, ServiceAccept, ServiceInvoke, ServiceRejectCode, UpgradeKind, decode_message,
};
use nexcab_protocol::version::{NegotiatedCapabilities, ProtocolVersion};
use rusqlite::{Connection, params};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

const BOUND: Duration = Duration::from_secs(10);
const LOCAL: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const CALLER: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
const GRANT: &str = "c7d8e9f00123456789abcdef0123456789abcdef0123456789abcdef01234567";
/// RFC 6455 §1.3 canonical client key.
const WS_KEY: &str = "dGhlIHNhbXBsZSBub25jZQ==";

/// Group TOML for one HTTP entry; `ws_extra` carries the WebSocket policy
/// lines (empty string disables WebSocket for the entry).
fn group_toml(entry_id: &str, endpoint: &str, upstream: &str, ws_extra: &str) -> String {
    format!(
        "name = \"Group {entry_id}\"\nvisibility = \"shared\"\n[[entries]]\nid = \"{entry_id}\"\nendpoint_type = \"http_path\"\nendpoint = \"{endpoint}\"\nupstream = \"{upstream}\"\n{ws_extra}"
    )
}

fn ws_group_toml(
    entry_id: &str,
    endpoint: &str,
    upstream: &str,
    origins: Option<&[&str]>,
) -> String {
    let mut extra = String::from("websocket = true\n");
    if let Some(origins) = origins {
        extra.push_str("ws_allowed_origins = [");
        for (index, origin) in origins.iter().enumerate() {
            if index > 0 {
                extra.push_str(", ");
            }
            extra.push_str(&format!("\"{origin}\""));
        }
        extra.push_str("]\n");
    } else {
        extra.push_str("ws_allow_missing_origin = true\n");
    }
    group_toml(entry_id, endpoint, upstream, &extra)
}

fn plain_session() -> nexcab_daemon::session::NegotiatedSession {
    nexcab_daemon::session::NegotiatedSession {
        protocol: ProtocolVersion::new(1, 0),
        capabilities: NegotiatedCapabilities::new(),
    }
}

fn websocket_session() -> nexcab_daemon::session::NegotiatedSession {
    let mut capabilities = NegotiatedCapabilities::new();
    capabilities.insert("websocket".to_owned(), 1);
    nexcab_daemon::session::NegotiatedSession {
        protocol: ProtocolVersion::new(1, 0),
        capabilities,
    }
}

struct Setup {
    _temp: tempfile::TempDir,
    /// Kept alive for the enrollment store connection over the same db.
    _store: Arc<Mutex<EnrollmentStore>>,
    coordinator: Arc<InvocationCoordinator>,
}

fn setup(ws_upstream: &str, origin_upstream: Option<&str>) -> Setup {
    let temp = tempfile::tempdir().expect("temp");
    let db = temp.path().join("ws.sqlite");
    let services = temp.path().join("services");
    std::fs::create_dir(&services).expect("services dir");
    let (registry, _rx) = ServiceRegistry::open(&services, 8).expect("registry");
    registry
        .add_group("ws", &ws_group_toml("rt", "/rt/", ws_upstream, None))
        .expect("add ws group");
    if let Some(origin_upstream) = origin_upstream {
        registry
            .add_group(
                "wso",
                &ws_group_toml(
                    "rto",
                    "/rto/",
                    origin_upstream,
                    Some(&["https://ok.example"]),
                ),
            )
            .expect("add ws-origin group");
    }
    registry
        .add_group("plain", &group_toml("api", "/v1/", ws_upstream, ""))
        .expect("add plain group");
    registry
        .add_group(
            "protected",
            &format!(
                "name = \"Protected\"\nvisibility = \"local\"\n[[entries]]\nid = \"prot\"\nendpoint_type = \"http_path\"\nendpoint = \"/prot/\"\nupstream = \"{ws_upstream}\"\nwebsocket = true\nws_allow_missing_origin = true\n"
            ),
        )
        .expect("add protected group");
    nexcab_daemon::storage::create_database(&db, LOCAL).expect("create database fixture");
    let directory = Arc::new(DirectorySyncCoordinator::open(&db, LOCAL).expect("directory"));
    let store = Arc::new(Mutex::new(EnrollmentStore::open(&db).expect("store")));
    let connection = Connection::open(&db).expect("open db");
    connection
        .execute(
            "INSERT INTO relations (peer, direction, state, epoch, grant_id, operation_id) \
             VALUES (?1, 'inbound', 'active', 1, ?2, 'op-ws')",
            params![CALLER, GRANT],
        )
        .expect("seed relation");
    drop(connection);
    let coordinator = Arc::new(InvocationCoordinator::new(
        LOCAL,
        directory,
        Arc::new(registry),
    ));
    Setup {
        _temp: temp,
        _store: store,
        coordinator,
    }
}

// ===== test-only minimal WebSocket upstream =====

/// A loopback WebSocket echo upstream: completes one RFC 6455 handshake and
/// echoes every client frame back unmasked. Counts completed handshakes.
struct TestWsUpstream {
    addr: SocketAddr,
    handshakes: Arc<AtomicUsize>,
}

impl TestWsUpstream {
    async fn start() -> Self {
        let (port, listener) = bind_loopback();
        let handshakes = Arc::new(AtomicUsize::new(0));
        let counter = Arc::clone(&handshakes);
        tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = listener.accept().await else {
                    break;
                };
                let counter = Arc::clone(&counter);
                tokio::spawn(async move {
                    echo_upstream_connection(stream, &counter).await;
                });
            }
        });
        Self {
            addr: SocketAddr::from(([127, 0, 0, 1], port)),
            handshakes,
        }
    }

    fn url(&self) -> String {
        format!("http://127.0.0.1:{}/", self.addr.port())
    }

    fn handshake_count(&self) -> usize {
        self.handshakes.load(Ordering::SeqCst)
    }
}

/// Binds a loopback listener on a free port inside 39200-39299.
fn bind_loopback() -> (u16, TcpListener) {
    static NEXT: AtomicUsize = AtomicUsize::new(0);
    for _ in 0..200 {
        let index = NEXT.fetch_add(1, Ordering::Relaxed) % 100;
        let port = 39200u16 + index as u16;
        let Ok(std_listener) = std::net::TcpListener::bind(("127.0.0.1", port)) else {
            continue;
        };
        std_listener
            .set_nonblocking(true)
            .expect("set listener nonblocking");
        let listener = TcpListener::from_std(std_listener).expect("convert listener");
        return (port, listener);
    }
    panic!("no free loopback port in 39200-39299");
}

/// Reads up to and including the first `\r\n\r\n`, bounded at 64 KiB.
async fn read_head(stream: &mut TcpStream) -> Option<Vec<u8>> {
    let mut head = Vec::new();
    let mut temp = [0u8; 1024];
    loop {
        if let Some(position) = head.windows(4).position(|window| window == b"\r\n\r\n") {
            head.truncate(position + 4);
            return Some(head);
        }
        if head.len() > 64 * 1024 {
            return None;
        }
        match stream.read(&mut temp).await {
            Ok(0) | Err(_) => return None,
            Ok(read) => head.extend_from_slice(&temp[..read]),
        }
    }
}

fn header_value(head: &[u8], name: &str) -> Option<String> {
    let text = String::from_utf8_lossy(head);
    for line in text.lines() {
        if let Some((key, value)) = line.split_once(':')
            && key.trim().eq_ignore_ascii_case(name)
        {
            return Some(value.trim().to_owned());
        }
    }
    None
}

/// Completes one handshake (counting it) and echoes frames until the
/// connection closes.
async fn echo_upstream_connection(mut stream: TcpStream, handshakes: &AtomicUsize) {
    let Some(head) = read_head(&mut stream).await else {
        return;
    };
    let Some(key) = header_value(&head, "sec-websocket-key") else {
        return;
    };
    // Count the dial when the handshake request is fully received: this
    // happens-before the 101 write, the owner validation and the owner's
    // own 101, so a test that observed the owner 101 always sees the count.
    handshakes.fetch_add(1, Ordering::SeqCst);
    let accept = nexcab_gateway::websocket_accept(&key);
    let response = format!(
        "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {accept}\r\n\r\n"
    );
    if stream.write_all(response.as_bytes()).await.is_err() {
        return;
    }
    let _ = stream.flush().await;
    // Echo loop: client frames are masked; server frames go back unmasked.
    loop {
        let Some((opcode, payload)) = read_ws_frame(&mut stream).await else {
            return;
        };
        let frame = encode_ws_frame(opcode, &payload, None);
        if stream.write_all(&frame).await.is_err() {
            return;
        }
        let _ = stream.flush().await;
    }
}

/// Reads one client WebSocket frame (masked), returning opcode + payload.
async fn read_ws_frame(stream: &mut TcpStream) -> Option<(u8, Vec<u8>)> {
    let mut header = [0u8; 2];
    stream.read_exact(&mut header).await.ok()?;
    let opcode = header[0] & 0x0f;
    let masked = header[1] & 0x80 != 0;
    let mut length = (header[1] & 0x7f) as usize;
    if length == 126 {
        let mut extended = [0u8; 2];
        stream.read_exact(&mut extended).await.ok()?;
        length = u16::from_be_bytes(extended) as usize;
    } else if length == 127 {
        return None; // 64-bit lengths are out of scope for the test codec.
    }
    let mut mask = [0u8; 4];
    if masked {
        stream.read_exact(&mut mask).await.ok()?;
    }
    let mut payload = vec![0u8; length];
    stream.read_exact(&mut payload).await.ok()?;
    if masked {
        for (index, byte) in payload.iter_mut().enumerate() {
            *byte ^= mask[index % 4];
        }
    }
    Some((opcode, payload))
}

/// Encodes one WebSocket frame; `mask_key` `Some` produces a masked
/// client-to-server frame, `None` an unmasked server-to-client frame.
fn encode_ws_frame(opcode: u8, payload: &[u8], mask_key: Option<[u8; 4]>) -> Vec<u8> {
    let len = payload.len();
    assert!(len <= 0xffff, "test frame codec caps at 65535");
    let mut out = Vec::with_capacity(14 + len);
    out.push(0x80 | opcode);
    match mask_key {
        Some(key) => {
            if len < 126 {
                out.push(0x80 | len as u8);
            } else {
                out.push(0x80 | 126);
                out.extend_from_slice(&(len as u16).to_be_bytes());
            }
            out.extend_from_slice(&key);
            for (index, byte) in payload.iter().enumerate() {
                out.push(byte ^ key[index % 4]);
            }
        }
        None => {
            if len < 126 {
                out.push(len as u8);
            } else {
                out.push(126);
                out.extend_from_slice(&(len as u16).to_be_bytes());
            }
            out.extend_from_slice(payload);
        }
    }
    out
}

// ===== node frame helpers over the duplex channel =====

/// Reads one node frame from the duplex channel (4-byte big-endian length +
/// MessagePack payload), returning the decoded message or `None` on EOF.
async fn read_node_frame(
    stream: &mut tokio::io::DuplexStream,
    bound: Duration,
) -> Option<Result<NodeMessage, String>> {
    tokio::time::timeout(bound, async {
        let mut header = [0u8; 4];
        if stream.read_exact(&mut header).await.is_err() {
            return None;
        }
        let length = u32::from_be_bytes(header) as usize;
        if length == 0 || length > 1024 * 1024 {
            return Some(Err(format!("invalid frame length {length}")));
        }
        let mut payload = vec![0u8; length];
        if stream.read_exact(&mut payload).await.is_err() {
            return Some(Err("truncated payload".to_owned()));
        }
        Some(decode_message(&payload).map_err(|error| error.to_string()))
    })
    .await
    .unwrap_or_default()
}

fn ws_invoke(path: &str, grant: Option<&str>) -> ServiceInvoke {
    ServiceInvoke {
        service_path: format!("ws:{path}"),
        grant_id: grant.map(str::to_owned),
        upgrade: Some(UpgradeKind::WebSocket),
    }
}

/// Writes one client WebSocket handshake GET over the duplex channel.
async fn write_ws_handshake(
    stream: &mut tokio::io::DuplexStream,
    target: &str,
    origin: Option<&str>,
) {
    let mut request = format!(
        "GET {target} HTTP/1.1\r\nHost: owner.test\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: {WS_KEY}\r\n"
    );
    if let Some(origin) = origin {
        request.push_str(&format!("Origin: {origin}\r\n"));
    }
    request.push_str("\r\n");
    stream
        .write_all(request.as_bytes())
        .await
        .expect("write handshake");
    stream.flush().await.expect("flush handshake");
}

/// Writes one plain GET (no upgrade headers) over the duplex channel.
async fn write_plain_get(stream: &mut tokio::io::DuplexStream, target: &str) {
    let request = format!("GET {target} HTTP/1.1\r\nHost: owner.test\r\nConnection: close\r\n\r\n");
    stream
        .write_all(request.as_bytes())
        .await
        .expect("write GET");
    stream.flush().await.expect("flush GET");
}

/// Reads the status line of one HTTP response head over the duplex channel.
async fn read_response_status(stream: &mut tokio::io::DuplexStream) -> String {
    let mut head = Vec::new();
    let mut temp = [0u8; 1024];
    let deadline = tokio::time::Instant::now() + BOUND;
    loop {
        if head.windows(4).any(|window| window == b"\r\n\r\n") {
            break;
        }
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        assert!(!remaining.is_zero(), "response head never completed");
        let read = tokio::time::timeout(remaining, stream.read(&mut temp))
            .await
            .expect("read bound")
            .expect("read error");
        assert_ne!(read, 0, "stream closed before response head");
        head.extend_from_slice(&temp[..read]);
    }
    let text = String::from_utf8_lossy(&head);
    text.lines().next().unwrap_or_default().to_owned()
}

/// Reads one unmasked server WebSocket frame from the duplex channel.
async fn read_server_frame(stream: &mut tokio::io::DuplexStream) -> (u8, Vec<u8>) {
    let mut header = [0u8; 2];
    tokio::time::timeout(BOUND, stream.read_exact(&mut header))
        .await
        .expect("frame header bound")
        .expect("frame header read");
    let opcode = header[0] & 0x0f;
    assert_eq!(header[1] & 0x80, 0, "server frames are unmasked");
    let length = (header[1] & 0x7f) as usize;
    let mut payload = vec![0u8; length];
    tokio::time::timeout(BOUND, stream.read_exact(&mut payload))
        .await
        .expect("frame payload bound")
        .expect("frame payload read");
    (opcode, payload)
}

/// Spawns `serve_inbound` on the owner side of a duplex pair and returns the
/// entry-side handle.
fn spawn_serve(
    coordinator: Arc<InvocationCoordinator>,
    negotiated: nexcab_daemon::session::NegotiatedSession,
    invoke: ServiceInvoke,
    owner_side: tokio::io::DuplexStream,
    generation: u64,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        coordinator
            .serve_inbound(
                CALLER.to_owned(),
                generation,
                negotiated,
                invoke,
                owner_side,
            )
            .await;
    })
}

async fn wait_no_leases(coordinator: &InvocationCoordinator) {
    let deadline = tokio::time::Instant::now() + BOUND;
    while coordinator.in_flight() != 0 {
        assert!(
            tokio::time::Instant::now() < deadline,
            "leases were never released"
        );
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
}

// ===== admission tests =====

/// The happy path on a WS-enabled session: the explicit upgrade accept, the
/// post-accept handshake re-match, the upstream `101` and the transparent
/// echo relay all behave per the frozen contract.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn websocket_admission_accepts_confirms_and_relays() {
    let upstream = TestWsUpstream::start().await;
    let setup = setup(&upstream.url(), None);
    setup
        .coordinator
        .on_session_ready(CALLER, 1, &websocket_session());

    let (mut client, owner) = tokio::io::duplex(64 * 1024);
    let task = spawn_serve(
        Arc::clone(&setup.coordinator),
        websocket_session(),
        ws_invoke("/rt/", Some(GRANT)),
        owner,
        1,
    );

    // 1. The one-time confirmation carries the explicit upgrade intent.
    let frame = read_node_frame(&mut client, BOUND)
        .await
        .expect("reply within bound")
        .expect("reply decodes");
    match frame {
        NodeMessage::ServiceAccept(accept) => {
            assert_eq!(
                accept,
                ServiceAccept {
                    upgrade: Some(UpgradeKind::WebSocket)
                },
                "WS admission must confirm the upgrade explicitly"
            );
        }
        other => panic!("expected service.accept {{upgrade}}, got {}", other.kind()),
    }

    // 2. The client handshake is forwarded to the upstream; the owner
    // validates the upstream 101 and commits its own 101 on the channel.
    write_ws_handshake(&mut client, "/rt/", None).await;
    let status = read_response_status(&mut client).await;
    assert_eq!(status, "HTTP/1.1 101 Switching Protocols");
    assert_eq!(
        upstream.handshake_count(),
        1,
        "upstream dialed exactly once"
    );

    // 3. Transparent echo: a masked client frame comes back unmasked and
    // byte-exact (fragmented/binary/Ping/Close all pass through).
    let payload = b"hello cross-node websocket".to_vec();
    let mask = [0x01, 0x02, 0x03, 0x04];
    let frame = encode_ws_frame(0x2, &payload, Some(mask));
    client.write_all(&frame).await.expect("write frame");
    client.flush().await.expect("flush frame");
    let (opcode, echoed) = read_server_frame(&mut client).await;
    assert_eq!(opcode, 0x2);
    assert_eq!(echoed, payload, "relay must be byte-exact");

    // 4. Closing the entry side tears the session down and releases the
    // lease (budget permits and in-flight record).
    client.shutdown().await.expect("shutdown client side");
    tokio::time::timeout(BOUND, task)
        .await
        .expect("serve task bound")
        .expect("serve task panic");
    wait_no_leases(&setup.coordinator).await;
    assert_eq!(upstream.handshake_count(), 1, "no second upstream dial");
}

/// An entry without an explicit WebSocket policy rejects the WS form with
/// the new `not_implemented` code (HTTP 501 mapping); no lease is held.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn websocket_admission_rejects_entry_without_policy() {
    let upstream = TestWsUpstream::start().await;
    let setup = setup(&upstream.url(), None);
    setup
        .coordinator
        .on_session_ready(CALLER, 1, &websocket_session());

    let (mut client, owner) = tokio::io::duplex(64 * 1024);
    let task = spawn_serve(
        Arc::clone(&setup.coordinator),
        websocket_session(),
        ws_invoke("/v1/", Some(GRANT)),
        owner,
        1,
    );

    let frame = read_node_frame(&mut client, BOUND)
        .await
        .expect("reply within bound")
        .expect("reply decodes");
    match frame {
        NodeMessage::ServiceReject(reject) => {
            assert_eq!(
                reject.code,
                ServiceRejectCode::NotImplemented,
                "a WS-disabled entry must map to the new 501 code"
            );
        }
        other => panic!("expected service.reject, got {}", other.kind()),
    }
    assert_eq!(
        ServiceRejectCode::NotImplemented.as_str(),
        "not_implemented"
    );
    drop(client);
    tokio::time::timeout(BOUND, task)
        .await
        .expect("serve task bound")
        .expect("serve task panic");
    wait_no_leases(&setup.coordinator).await;
    assert_eq!(upstream.handshake_count(), 0, "never dialed the upstream");
}

/// A WS form on a session that did not negotiate `websocket:1` shuts the
/// business stream down without any reply frame (frozen contract #6); the
/// owner re-checks independently of the session classifier.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn websocket_form_on_unnegotiated_session_closes_without_reply() {
    let upstream = TestWsUpstream::start().await;
    let setup = setup(&upstream.url(), None);
    setup
        .coordinator
        .on_session_ready(CALLER, 1, &plain_session());

    let (mut client, owner) = tokio::io::duplex(64 * 1024);
    let task = spawn_serve(
        Arc::clone(&setup.coordinator),
        plain_session(),
        ws_invoke("/rt/", Some(GRANT)),
        owner,
        1,
    );

    // No frame at all: the stream shuts down (EOF) without accept/reject.
    let frame = read_node_frame(&mut client, BOUND).await;
    assert!(frame.is_none(), "no reply frame may be sent, got {frame:?}");
    tokio::time::timeout(BOUND, task)
        .await
        .expect("serve task bound")
        .expect("serve task panic");
    wait_no_leases(&setup.coordinator).await;
    assert_eq!(upstream.handshake_count(), 0, "never dialed the upstream");
}

/// A WS form without a valid grant binding is rejected as unauthorized (the
/// existing code); it is never treated as a plain call.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn websocket_admission_invalid_grant_rejects_unauthorized() {
    let upstream = TestWsUpstream::start().await;
    let setup = setup(&upstream.url(), None);
    setup
        .coordinator
        .on_session_ready(CALLER, 1, &websocket_session());

    let (mut client, owner) = tokio::io::duplex(64 * 1024);
    let task = spawn_serve(
        Arc::clone(&setup.coordinator),
        websocket_session(),
        ws_invoke("/rt/", Some("abcd")),
        owner,
        1,
    );

    let frame = read_node_frame(&mut client, BOUND)
        .await
        .expect("reply within bound")
        .expect("reply decodes");
    match frame {
        NodeMessage::ServiceReject(reject) => {
            assert_eq!(reject.code, ServiceRejectCode::Unauthorized);
        }
        other => panic!("expected service.reject, got {}", other.kind()),
    }
    drop(client);
    tokio::time::timeout(BOUND, task)
        .await
        .expect("serve task bound")
        .expect("serve task panic");
    wait_no_leases(&setup.coordinator).await;
}

/// The generation fence applies to WS forms too: a stale generation is
/// rejected as unavailable even when the negotiated map carries
/// `websocket:1`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn websocket_admission_stale_generation_rejects_unavailable() {
    let upstream = TestWsUpstream::start().await;
    let setup = setup(&upstream.url(), None);
    setup
        .coordinator
        .on_session_ready(CALLER, 1, &websocket_session());

    let (mut client, owner) = tokio::io::duplex(64 * 1024);
    // Generation 2 is not the current Ready generation (fence at 1).
    let task = spawn_serve(
        Arc::clone(&setup.coordinator),
        websocket_session(),
        ws_invoke("/rt/", Some(GRANT)),
        owner,
        2,
    );

    let frame = read_node_frame(&mut client, BOUND)
        .await
        .expect("reply within bound")
        .expect("reply decodes");
    match frame {
        NodeMessage::ServiceReject(reject) => {
            assert_eq!(reject.code, ServiceRejectCode::Unavailable);
        }
        other => panic!("expected service.reject, got {}", other.kind()),
    }
    drop(client);
    tokio::time::timeout(BOUND, task)
        .await
        .expect("serve task bound")
        .expect("serve task panic");
    wait_no_leases(&setup.coordinator).await;
    assert_eq!(upstream.handshake_count(), 0, "never dialed the upstream");
}

/// Post-accept re-verification: a plain GET on a WS-form channel is a 400
/// and never dials the upstream (no downgrade to a plain forward).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn websocket_post_accept_plain_get_is_400_and_never_dials() {
    let upstream = TestWsUpstream::start().await;
    let setup = setup(&upstream.url(), None);
    setup
        .coordinator
        .on_session_ready(CALLER, 1, &websocket_session());

    let (mut client, owner) = tokio::io::duplex(64 * 1024);
    let task = spawn_serve(
        Arc::clone(&setup.coordinator),
        websocket_session(),
        ws_invoke("/rt/", Some(GRANT)),
        owner,
        1,
    );

    let frame = read_node_frame(&mut client, BOUND)
        .await
        .expect("reply within bound")
        .expect("reply decodes");
    assert!(
        matches!(frame, NodeMessage::ServiceAccept(_)),
        "expected the WS accept first, got {frame:?}"
    );

    write_plain_get(&mut client, "/rt/").await;
    let status = read_response_status(&mut client).await;
    assert_eq!(status, "HTTP/1.1 400 Bad Request");
    assert_eq!(upstream.handshake_count(), 0, "never dialed the upstream");

    client.shutdown().await.expect("shutdown client side");
    tokio::time::timeout(BOUND, task)
        .await
        .expect("serve task bound")
        .expect("serve task panic");
    wait_no_leases(&setup.coordinator).await;
}

/// Post-accept policy check: an Origin outside the entry allow list is a
/// 403 and never dials the upstream.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn websocket_post_accept_origin_denied_is_403() {
    let upstream = TestWsUpstream::start().await;
    let setup = setup(&upstream.url(), Some(&upstream.url()));
    setup
        .coordinator
        .on_session_ready(CALLER, 1, &websocket_session());

    let (mut client, owner) = tokio::io::duplex(64 * 1024);
    let task = spawn_serve(
        Arc::clone(&setup.coordinator),
        websocket_session(),
        ws_invoke("/rto/", Some(GRANT)),
        owner,
        1,
    );

    let frame = read_node_frame(&mut client, BOUND)
        .await
        .expect("reply within bound")
        .expect("reply decodes");
    assert!(
        matches!(frame, NodeMessage::ServiceAccept(_)),
        "expected the WS accept first, got {frame:?}"
    );

    write_ws_handshake(&mut client, "/rto/", Some("https://evil.example")).await;
    let status = read_response_status(&mut client).await;
    assert_eq!(status, "HTTP/1.1 403 Forbidden");
    assert_eq!(upstream.handshake_count(), 0, "never dialed the upstream");

    client.shutdown().await.expect("shutdown client side");
    tokio::time::timeout(BOUND, task)
        .await
        .expect("serve task bound")
        .expect("serve task panic");
    wait_no_leases(&setup.coordinator).await;
}

/// Post-accept re-match: a target that does not re-match the admitted entry
/// is a 400 and never dials the upstream (TOCTOU protection).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn websocket_post_accept_target_mismatch_is_400() {
    let upstream = TestWsUpstream::start().await;
    let setup = setup(&upstream.url(), None);
    setup
        .coordinator
        .on_session_ready(CALLER, 1, &websocket_session());

    let (mut client, owner) = tokio::io::duplex(64 * 1024);
    let task = spawn_serve(
        Arc::clone(&setup.coordinator),
        websocket_session(),
        ws_invoke("/rt/", Some(GRANT)),
        owner,
        1,
    );

    let frame = read_node_frame(&mut client, BOUND)
        .await
        .expect("reply within bound")
        .expect("reply decodes");
    assert!(
        matches!(frame, NodeMessage::ServiceAccept(_)),
        "expected the WS accept first, got {frame:?}"
    );

    // The admitted entry is /rt/; a handshake for /v1/ must not re-match.
    write_ws_handshake(&mut client, "/v1/", None).await;
    let status = read_response_status(&mut client).await;
    assert_eq!(status, "HTTP/1.1 400 Bad Request");
    assert_eq!(upstream.handshake_count(), 0, "never dialed the upstream");

    client.shutdown().await.expect("shutdown client side");
    tokio::time::timeout(BOUND, task)
        .await
        .expect("serve task bound")
        .expect("serve task panic");
    wait_no_leases(&setup.coordinator).await;
}

/// A protected (non-shared) entry is rejected as unauthorized for a
/// negotiated WS session without accepting or dialing the upstream.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn websocket_protected_entry_rejects_unauthorized_without_upstream() {
    let upstream = TestWsUpstream::start().await;
    let setup = setup(&upstream.url(), None);
    setup
        .coordinator
        .on_session_ready(CALLER, 1, &websocket_session());

    let (mut client, owner) = tokio::io::duplex(64 * 1024);
    let task = spawn_serve(
        Arc::clone(&setup.coordinator),
        websocket_session(),
        ws_invoke("/prot/", Some(GRANT)),
        owner,
        1,
    );

    let frame = read_node_frame(&mut client, BOUND)
        .await
        .expect("reply within bound")
        .expect("reply decodes");
    match frame {
        NodeMessage::ServiceReject(reject) => {
            assert_eq!(reject.code, ServiceRejectCode::Unauthorized);
        }
        other => panic!("expected unauthorized service.reject, got {}", other.kind()),
    }
    drop(client);
    tokio::time::timeout(BOUND, task)
        .await
        .expect("serve task bound")
        .expect("serve task panic");
    wait_no_leases(&setup.coordinator).await;
    assert_eq!(upstream.handshake_count(), 0, "never dialed the upstream");
}
