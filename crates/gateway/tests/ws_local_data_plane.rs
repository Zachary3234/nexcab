//! Integration tests for the local WebSocket data plane (CAB-008/CAB-014,
//! P5 W1): the gateway's controlled HTTP/1.1 upgrade handling for locally
//! registered `http_path` services, the `101` handoff, and bounded
//! transparent bidirectional forwarding.
//!
//! Every listener binds loopback inside 39200-39299 (the W0 prototype
//! range). The WebSocket frame codec and the buffered reader below are
//! test-only minimal implementations; the production gateway never parses
//! frames (transparent bounded byte forwarding per the frozen contract).

use std::io;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use nexcab_core::{
    EndpointType, RouteSnapshot, ServiceEntry, ServiceGroup, Upstream, Visibility, WebSocketPolicy,
};
use nexcab_gateway::{
    GatewayServer, SnapshotProvider, WS_CLOSE_BUDGET, WS_NO_PROGRESS_TIMEOUT,
    WS_RELAY_BUFFER_BYTES, WS_UPSTREAM_HANDSHAKE_TIMEOUT, WsLimits, websocket_accept,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;
use tokio::time::{sleep, timeout};

const STEP_TIMEOUT: Duration = Duration::from_secs(10);
const RFC_KEY: &str = "dGhlIHNhbXBsZSBub25jZQ==";
const RFC_ACCEPT: &str = "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=";

const OP_BINARY: u8 = 0x2;
const OP_CLOSE: u8 = 0x8;
const OP_PING: u8 = 0x9;
const OP_PONG: u8 = 0xa;

/// True when `bytes` is a well-formed courtesy Close frame emitted by the
/// relay to the client on a stop/no-progress teardown: FIN + Close opcode
/// (byte 0x88), unmasked because the gateway sends it to the client (byte 1
/// mask bit clear), payload length 2, and status code 1001 (Going Away) —
/// never the reserved code 1006.
fn is_courtesy_close(bytes: &[u8]) -> bool {
    bytes.len() == 4
        && bytes[0] == 0x88
        && bytes[1] & 0x80 == 0
        && bytes[1] & 0x7F == 2
        && u16::from_be_bytes([bytes[2], bytes[3]]) == 1001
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

/// Deterministic byte pattern for stream integrity checks.
fn pattern(seed: u8, len: usize) -> Vec<u8> {
    (0..len)
        .map(|i| (((i as u32) * 131 + seed as u32 * 7919) % 251) as u8)
        .collect()
}

// ===== minimal test-only WebSocket frame codec =====

/// Encodes one frame. `mask_key` `Some` produces a client-to-server masked
/// frame; `None` produces an unmasked server-to-client frame. Payloads are
/// capped at 65535 bytes (16-bit extended length), enough for these tests.
fn encode_frame(opcode: u8, payload: &[u8], mask_key: Option<[u8; 4]>) -> Vec<u8> {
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
            for (i, byte) in payload.iter().enumerate() {
                out.push(byte ^ key[i % 4]);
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

// ===== buffered stream (head + frames + writes) =====

/// A TCP stream with a read buffer that preserves bytes beyond a consumed
/// head (pre-read frame handoff) and a write path over the same stream, so
/// test endpoints never lose buffered bytes by switching between reads and
/// writes.
struct Buffered {
    stream: TcpStream,
    buf: Vec<u8>,
    pos: usize,
}

impl Buffered {
    fn new(stream: TcpStream) -> Self {
        Self {
            stream,
            buf: Vec::new(),
            pos: 0,
        }
    }

    async fn fill(&mut self) -> io::Result<usize> {
        self.buf.resize(self.buf.len() + 8192, 0);
        let start = self.buf.len() - 8192;
        let n = self.stream.read(&mut self.buf[start..]).await?;
        self.buf.truncate(start + n);
        Ok(n)
    }

    /// Reads up to and including the first `\r\n\r\n`, bounded at 64 KiB.
    /// Bytes beyond the head stay buffered for frame reads.
    async fn read_head(&mut self) -> io::Result<Vec<u8>> {
        loop {
            if let Some(position) = self.buf[self.pos..]
                .windows(4)
                .position(|w| w == b"\r\n\r\n")
            {
                let end = self.pos + position + 4;
                let head = self.buf[self.pos..end].to_vec();
                self.buf = self.buf[end..].to_vec();
                self.pos = 0;
                return Ok(head);
            }
            if self.buf.len() > 64 * 1024 {
                return Err(io::Error::new(io::ErrorKind::InvalidData, "head too large"));
            }
            if self.fill().await? == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "closed before head complete",
                ));
            }
        }
    }

    async fn read_exact(&mut self, count: usize) -> io::Result<Vec<u8>> {
        let mut out = Vec::with_capacity(count);
        while out.len() < count {
            if self.pos == self.buf.len() && self.fill().await? == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "closed before read complete",
                ));
            }
            let take = (self.buf.len() - self.pos).min(count - out.len());
            out.extend_from_slice(&self.buf[self.pos..self.pos + take]);
            self.pos += take;
            if self.pos == self.buf.len() {
                self.buf.clear();
                self.pos = 0;
            }
        }
        Ok(out)
    }

    /// Streams up to `buf.len()` bytes; 0 signals EOF.
    async fn read_into(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.pos == self.buf.len() && self.fill().await? == 0 {
            return Ok(0);
        }
        let take = (self.buf.len() - self.pos).min(buf.len());
        buf[..take].copy_from_slice(&self.buf[self.pos..self.pos + take]);
        self.pos += take;
        if self.pos == self.buf.len() {
            self.buf.clear();
            self.pos = 0;
        }
        Ok(take)
    }

    /// Reads one frame (masked client frames are unmasked by the reader).
    async fn read_frame(&mut self) -> io::Result<(u8, Vec<u8>)> {
        let head = self.read_exact(2).await?;
        let opcode = head[0] & 0x0f;
        let masked = head[1] & 0x80 != 0;
        let mut len = (head[1] & 0x7f) as usize;
        if len == 126 {
            let ext = self.read_exact(2).await?;
            len = u16::from_be_bytes([ext[0], ext[1]]) as usize;
        } else if len == 127 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "test frame codec caps at 65535",
            ));
        }
        let mut mask_key = [0u8; 4];
        if masked {
            mask_key = self.read_exact(4).await?.try_into().unwrap();
        }
        let mut payload = self.read_exact(len).await?;
        if masked {
            for (i, byte) in payload.iter_mut().enumerate() {
                *byte ^= mask_key[i % 4];
            }
        }
        Ok((opcode, payload))
    }

    async fn write_all(&mut self, data: &[u8]) -> io::Result<()> {
        self.stream.write_all(data).await
    }

    async fn flush(&mut self) -> io::Result<()> {
        self.stream.flush().await
    }
}

// ===== handshake head building (client side) =====

struct HandshakeOptions<'a> {
    target: &'a str,
    key: &'a str,
    host: &'a str,
    protocols: &'a [&'a str],
    origin: Option<&'a str>,
    extensions: Option<&'a str>,
    method: &'a str,
    version: &'a str,
    connection_upgrade: bool,
    web_socket_version: &'a str,
}

impl Default for HandshakeOptions<'_> {
    fn default() -> Self {
        Self {
            // The gateway's public path is `/api` + the registered service
            // path; the upstream receives the mapped service path `/rt/`.
            target: "/api/rt/",
            key: RFC_KEY,
            host: "127.0.0.1",
            protocols: &[],
            origin: None,
            extensions: None,
            method: "GET",
            version: "HTTP/1.1",
            connection_upgrade: true,
            web_socket_version: "13",
        }
    }
}

fn ws_request_head(options: &HandshakeOptions<'_>) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(
        format!(
            "{} {} {}\r\n",
            options.method, options.target, options.version
        )
        .as_bytes(),
    );
    out.extend_from_slice(format!("Host: {}\r\n", options.host).as_bytes());
    if options.connection_upgrade {
        out.extend_from_slice(b"Connection: Upgrade\r\n");
    }
    out.extend_from_slice(b"Upgrade: websocket\r\n");
    out.extend_from_slice(format!("Sec-WebSocket-Key: {}\r\n", options.key).as_bytes());
    out.extend_from_slice(
        format!("Sec-WebSocket-Version: {}\r\n", options.web_socket_version).as_bytes(),
    );
    if !options.protocols.is_empty() {
        out.extend_from_slice(
            format!(
                "Sec-WebSocket-Protocol: {}\r\n",
                options.protocols.join(", ")
            )
            .as_bytes(),
        );
    }
    if let Some(origin) = options.origin {
        out.extend_from_slice(format!("Origin: {}\r\n", origin).as_bytes());
    }
    if let Some(extensions) = options.extensions {
        out.extend_from_slice(format!("Sec-WebSocket-Extensions: {}\r\n", extensions).as_bytes());
    }
    out.extend_from_slice(b"\r\n");
    out
}

/// Parses a response head into the status line and lowercased header names.
fn parse_response_head(head: &[u8]) -> (String, Vec<(String, String)>) {
    let text = String::from_utf8_lossy(head).into_owned();
    let mut lines = text.split("\r\n");
    let status = lines.next().unwrap_or("").to_owned();
    let mut headers = Vec::new();
    for line in lines {
        if line.is_empty() {
            continue;
        }
        if let Some((name, value)) = line.split_once(':') {
            headers.push((name.to_ascii_lowercase(), value.trim().to_owned()));
        }
    }
    (status, headers)
}

fn header<'a>(headers: &'a [(String, String)], name: &str) -> Option<&'a str> {
    headers
        .iter()
        .find(|(header_name, _)| header_name == name)
        .map(|(_, value)| value.as_str())
}

/// Parses a recorded request head into lowercased header name/value pairs
/// (the gateway's Hyper client title-cases header names on the wire, and
/// HTTP header names are case-insensitive).
fn recorded_headers(head: &[u8]) -> Vec<(String, String)> {
    let text = String::from_utf8_lossy(head).into_owned();
    let mut headers = Vec::new();
    for line in text.split("\r\n").skip(1) {
        if line.is_empty() {
            continue;
        }
        if let Some((name, value)) = line.split_once(':') {
            headers.push((name.to_ascii_lowercase(), value.trim().to_owned()));
        }
    }
    headers
}

/// Builds a canonical upstream `101` head for the recorded client key.
fn upstream_101(key: &str, protocol: Option<&str>) -> Vec<u8> {
    let accept = websocket_accept(key);
    let mut out = Vec::new();
    out.extend_from_slice(b"HTTP/1.1 101 Switching Protocols\r\n");
    out.extend_from_slice(b"Upgrade: websocket\r\n");
    out.extend_from_slice(b"Connection: Upgrade\r\n");
    out.extend_from_slice(format!("Sec-WebSocket-Accept: {accept}\r\n").as_bytes());
    if let Some(protocol) = protocol {
        out.extend_from_slice(format!("Sec-WebSocket-Protocol: {protocol}\r\n").as_bytes());
    }
    out.extend_from_slice(b"\r\n");
    out
}

/// Extracts the `Sec-WebSocket-Key` from a recorded request head.
fn recorded_key(head: &[u8]) -> String {
    let text = String::from_utf8_lossy(head).into_owned();
    text.lines()
        .find(|line| line.to_ascii_lowercase().starts_with("sec-websocket-key:"))
        .and_then(|line| {
            line.split_once(':')
                .map(|(_, value)| value.trim().to_owned())
        })
        .expect("upstream request carries Sec-WebSocket-Key")
}

// ===== gateway harness =====

struct StaticSource {
    snapshot: Arc<RouteSnapshot>,
}

impl SnapshotProvider for StaticSource {
    fn snapshot(&self) -> Arc<RouteSnapshot> {
        Arc::clone(&self.snapshot)
    }
}

struct WsGuard {
    addr: SocketAddr,
    shutdown: watch::Sender<bool>,
    server: Arc<GatewayServer>,
}

impl WsGuard {
    fn addr(&self) -> SocketAddr {
        self.addr
    }

    fn active_ws_sessions(&self) -> usize {
        self.server.active_ws_sessions()
    }
}

impl Drop for WsGuard {
    fn drop(&mut self) {
        let _ = self.shutdown.send(true);
    }
}

fn ws_policy(origins: &[&str], allow_missing: bool, subprotocols: &[&str]) -> WebSocketPolicy {
    WebSocketPolicy {
        allowed_origins: origins.iter().map(|s| (*s).to_owned()).collect(),
        allow_missing_origin: allow_missing,
        subprotocols: subprotocols.iter().map(|s| (*s).to_owned()).collect(),
    }
}

fn ws_snapshot(upstream: &str, policy: Option<WebSocketPolicy>) -> RouteSnapshot {
    let entries = vec![ServiceEntry {
        ws: policy,
        entry_id: "ws-entry".to_owned(),
        name: "WS Entry".to_owned(),
        endpoint_type: EndpointType::HttpPath,
        endpoint: Some("/rt/".to_owned()),
        upstream: Upstream::parse(upstream, EndpointType::HttpPath, "ws-entry")
            .expect("valid upstream"),
        visibility: None,
        auth: false,
        health_check: None,
    }];
    let groups = vec![ServiceGroup {
        group_id: "ws-group".to_owned(),
        name: "WS Group".to_owned(),
        visibility: Visibility::Local,
        enabled: true,
        health_check: None,
        entries,
    }];
    RouteSnapshot::build(1, groups).expect("valid snapshot")
}

async fn start_ws_gateway(
    upstream: &str,
    policy: Option<WebSocketPolicy>,
    limits: Option<WsLimits>,
) -> WsGuard {
    let (port, listener) = bind_loopback();
    let snapshot = ws_snapshot(upstream, policy);
    let source = Arc::new(StaticSource {
        snapshot: Arc::new(snapshot),
    });
    let mut server = GatewayServer::new(source);
    if let Some(limits) = limits {
        server = server.with_ws_limits(limits);
    }
    let server = Arc::new(server);
    let addr = SocketAddr::from(([127, 0, 0, 1], port));
    let (shutdown, shutdown_rx) = watch::channel(false);
    let server_handle = Arc::clone(&server);
    tokio::spawn(async move {
        let _ = server_handle.serve_listener(listener, shutdown_rx).await;
    });
    WsGuard {
        addr,
        shutdown,
        server,
    }
}

/// Connects a client to the gateway and completes the raw handshake write,
/// returning the session buffer positioned after the validated `101` head.
async fn ws_client_session(gateway: &WsGuard, request: Vec<u8>) -> Buffered {
    let stream = TcpStream::connect(gateway.addr())
        .await
        .expect("connect gateway");
    let mut session = Buffered::new(stream);
    session.write_all(&request).await.expect("handshake write");
    let head = timeout(STEP_TIMEOUT, session.read_head())
        .await
        .expect("101 head timeout")
        .expect("101 head read");
    let (status, headers) = parse_response_head(&head);
    assert!(
        status.starts_with("HTTP/1.1 101"),
        "expected committed 101, got {status}"
    );
    assert_eq!(
        header(&headers, "sec-websocket-accept"),
        Some(RFC_ACCEPT),
        "accept must be base64(sha1(key||GUID)) RFC 6455 known answer"
    );
    session
}

/// Upstream side helper: reads the request head with a timeout.
async fn upstream_read_head(reader: &mut Buffered) -> Vec<u8> {
    timeout(STEP_TIMEOUT, reader.read_head())
        .await
        .expect("upstream head timeout")
        .expect("upstream head read")
}

// ===== tests =====

/// Full WS handshake through the gateway with the RFC 6455 known-answer
/// accept value, `101` handoff, and bidirectional byte relay; plus
/// verification that the upstream receives the forwarded handshake headers
/// (subprotocol offer order preserved).
#[tokio::test(flavor = "multi_thread")]
async fn ws_handshake_commit_and_bidirectional_relay() {
    let (up_port, up_listener) = bind_loopback();
    let recorded = Arc::new(Mutex::new(Vec::<Vec<u8>>::new()));
    let recorded_upstream = Arc::clone(&recorded);
    let upstream_task = tokio::spawn(async move {
        let (stream, _) = up_listener.accept().await.expect("upstream accept");
        let mut reader = Buffered::new(stream);
        let head = upstream_read_head(&mut reader).await;
        recorded_upstream.lock().unwrap().push(head.clone());
        let key = recorded_key(&head);
        let head = upstream_101(&key, None);
        reader.write_all(&head).await.expect("101 write");
        reader.flush().await.expect("101 flush");
        // Echo everything back until the client closes.
        let mut buf = [0u8; 4096];
        loop {
            match timeout(STEP_TIMEOUT, reader.read_into(&mut buf)).await {
                Ok(Ok(0)) | Err(_) => break,
                Ok(Ok(n)) => {
                    if reader.write_all(&buf[..n]).await.is_err() {
                        break;
                    }
                }
                Ok(Err(_)) => break,
            }
        }
    });

    let gateway = start_ws_gateway(
        &format!("127.0.0.1:{up_port}"),
        Some(ws_policy(&["https://app.example"], false, &[])),
        None,
    )
    .await;

    let mut session = ws_client_session(
        &gateway,
        ws_request_head(&HandshakeOptions {
            origin: Some("https://app.example"),
            protocols: &["chat", "superchat"],
            ..Default::default()
        }),
    )
    .await;

    // Bidirectional relay: client -> upstream -> client echo.
    let payload = pattern(0x42, 512);
    session.write_all(&payload).await.expect("relay write");
    let echoed = timeout(STEP_TIMEOUT, session.read_exact(payload.len()))
        .await
        .expect("echo read timeout")
        .expect("echo read");
    assert_eq!(echoed, payload, "relay must be byte-transparent");

    // Upstream received the forwarded handshake headers, order preserved.
    // Header names are compared case-insensitively: the gateway's Hyper
    // client title-cases header names on the wire.
    let headers = {
        let heads = recorded.lock().unwrap();
        assert!(!heads.is_empty());
        recorded_headers(&heads[0])
    };
    assert_eq!(header(&headers, "upgrade"), Some("websocket"));
    assert_eq!(header(&headers, "connection"), Some("Upgrade"));
    assert_eq!(header(&headers, "sec-websocket-key"), Some(RFC_KEY));
    assert_eq!(header(&headers, "sec-websocket-version"), Some("13"));
    assert_eq!(
        header(&headers, "sec-websocket-protocol"),
        Some("chat, superchat"),
        "subprotocol offer order must be preserved"
    );
    assert_eq!(header(&headers, "origin"), Some("https://app.example"));

    gateway.shutdown.send(true).expect("stop gateway");
    let _ = timeout(STEP_TIMEOUT, upstream_task).await;
}

/// Pre-read frame handoff (client -> server): the client writes the handshake
/// head and the first masked Ping frame in one TCP write; the gateway must
/// deliver the frame to the upstream (no loss, no skew) and the upstream's
/// Pong must arrive byte-exact.
#[tokio::test(flavor = "multi_thread")]
async fn ws_client_pread_frame_handoff() {
    let (up_port, up_listener) = bind_loopback();
    let upstream_task = tokio::spawn(async move {
        let (stream, _) = up_listener.accept().await.expect("upstream accept");
        let mut reader = Buffered::new(stream);
        let head = upstream_read_head(&mut reader).await;
        let head_text = String::from_utf8_lossy(&head).into_owned();
        assert!(head_text.contains("Upgrade: websocket"), "{head_text}");
        let key = recorded_key(&head);
        // The gateway waits for the upstream 101 before committing the
        // client 101; answer it, then read the pre-read Ping frame.
        let head = upstream_101(&key, None);
        reader.write_all(&head).await.expect("101 write");
        reader.flush().await.ok();
        // The first frame shared the handshake segment: read it as a frame.
        let (opcode, payload) = timeout(STEP_TIMEOUT, reader.read_frame())
            .await
            .expect("frame read timeout")
            .expect("frame read");
        assert_eq!(opcode, OP_PING, "pre-read frame must arrive as Ping");
        assert_eq!(payload, b"ping0", "pre-read frame payload mismatch");
        let pong = encode_frame(OP_PONG, b"ping0", None);
        reader.write_all(&pong).await.expect("pong write");
        reader.flush().await.ok();
        sleep(Duration::from_millis(200)).await;
    });

    let gateway = start_ws_gateway(
        &format!("127.0.0.1:{up_port}"),
        Some(ws_policy(&[], true, &[])),
        None,
    )
    .await;

    let mut stream = TcpStream::connect(gateway.addr())
        .await
        .expect("connect gateway");
    let ping = encode_frame(OP_PING, b"ping0", Some([0x01, 0x02, 0x03, 0x04]));
    let mut combined = ws_request_head(&HandshakeOptions::default());
    combined.extend_from_slice(&ping);
    stream.write_all(&combined).await.expect("combined write");

    let mut session = Buffered::new(stream);
    let head = timeout(STEP_TIMEOUT, session.read_head())
        .await
        .expect("101 timeout: pre-read frame lost means no Pong")
        .expect("101 read");
    let (status, _) = parse_response_head(&head);
    assert!(status.starts_with("HTTP/1.1 101"), "{status}");
    let expected_pong = encode_frame(OP_PONG, b"ping0", None);
    let pong = timeout(STEP_TIMEOUT, session.read_exact(expected_pong.len()))
        .await
        .expect("pong read timeout: pre-read frame was lost")
        .expect("pong read");
    assert_eq!(
        pong, expected_pong,
        "Pong bytes must be exact (no skew after upgrade)"
    );

    gateway.shutdown.send(true).expect("stop gateway");
    let _ = timeout(STEP_TIMEOUT, upstream_task).await;
}

/// Pre-read frame handoff (upstream -> client): the upstream writes the 101
/// head and the first frame in one TCP write; the client must receive the
/// frame byte-exact through the gateway relay.
#[tokio::test(flavor = "multi_thread")]
async fn ws_upstream_pread_frame_handoff() {
    let (up_port, up_listener) = bind_loopback();
    let upstream_task = tokio::spawn(async move {
        let (stream, _) = up_listener.accept().await.expect("upstream accept");
        let mut reader = Buffered::new(stream);
        let head = upstream_read_head(&mut reader).await;
        let key = recorded_key(&head);
        // One single write: 101 head + first frame in the same segment.
        let pong = encode_frame(OP_PONG, b"up0", None);
        let mut combined = upstream_101(&key, None);
        combined.extend_from_slice(&pong);
        reader.write_all(&combined).await.expect("combined write");
        reader.flush().await.ok();
        sleep(Duration::from_millis(300)).await;
    });

    let gateway = start_ws_gateway(
        &format!("127.0.0.1:{up_port}"),
        Some(ws_policy(&[], true, &[])),
        None,
    )
    .await;

    let mut session =
        ws_client_session(&gateway, ws_request_head(&HandshakeOptions::default())).await;
    let expected = encode_frame(OP_PONG, b"up0", None);
    let received = timeout(STEP_TIMEOUT, session.read_exact(expected.len()))
        .await
        .expect("pre-read frame timeout: upstream pre-read bytes were lost")
        .expect("frame read");
    assert_eq!(received, expected, "frame delivery must be exact");

    gateway.shutdown.send(true).expect("stop gateway");
    let _ = timeout(STEP_TIMEOUT, upstream_task).await;
}

/// A 1 MiB message fragmented into 64 binary frames is forwarded
/// byte-transparently and reassembles byte-identical at the upstream; the
/// relay never accumulates whole messages.
#[tokio::test(flavor = "multi_thread")]
async fn ws_fragmented_large_message_transparent() {
    let payload = pattern(0x3c, 1024 * 1024);
    let payload_len = payload.len();
    let received = Arc::new(Mutex::new(Vec::<u8>::new()));
    let received_upstream = Arc::clone(&received);
    let (up_port, up_listener) = bind_loopback();
    let upstream_task = tokio::spawn(async move {
        let (stream, _) = up_listener.accept().await.expect("upstream accept");
        let mut reader = Buffered::new(stream);
        let head = upstream_read_head(&mut reader).await;
        let key = recorded_key(&head);
        let head = upstream_101(&key, None);
        reader.write_all(&head).await.expect("101 write");
        reader.flush().await.ok();
        let mut acc = Vec::with_capacity(payload_len);
        while acc.len() < payload_len {
            let (opcode, chunk) = timeout(STEP_TIMEOUT, reader.read_frame())
                .await
                .expect("fragment frame timeout")
                .expect("fragment frame read");
            assert_eq!(opcode, OP_BINARY, "fragments must stay binary");
            acc.extend_from_slice(&chunk);
        }
        *received_upstream.lock().unwrap() = acc;
    });

    let gateway = start_ws_gateway(
        &format!("127.0.0.1:{up_port}"),
        Some(ws_policy(&[], true, &[])),
        None,
    )
    .await;

    let mut session =
        ws_client_session(&gateway, ws_request_head(&HandshakeOptions::default())).await;

    // Write the 1 MiB payload as 64 masked binary frames in bounded chunks.
    let mask = [0x09, 0x08, 0x07, 0x06];
    let chunk = payload_len / 64;
    let mut wire = Vec::with_capacity(payload_len + 64 * 14);
    for index in 0..64 {
        let start = index * chunk;
        let end = if index == 63 {
            payload_len
        } else {
            start + chunk
        };
        wire.extend_from_slice(&encode_frame(OP_BINARY, &payload[start..end], Some(mask)));
    }
    let mut offset = 0;
    while offset < wire.len() {
        let end = (offset + 64 * 1024).min(wire.len());
        session
            .write_all(&wire[offset..end])
            .await
            .expect("fragment write");
        offset = end;
    }

    timeout(STEP_TIMEOUT, upstream_task)
        .await
        .expect("upstream reassembly timeout")
        .expect("upstream task panicked");
    let reassembled = received.lock().unwrap().clone();
    assert_eq!(
        reassembled, payload,
        "1 MiB fragmented message must reassemble byte-identical"
    );

    gateway.shutdown.send(true).expect("stop gateway");
}

/// Ping/Pong and Close frames pass through the relay untouched: the client's
/// masked Ping reaches the upstream frame-exact, the Pong returns, and a
/// Close frame (status 1000) is forwarded byte-exactly; the upstream's reply
/// Close arrives byte-exact at the client.
#[tokio::test(flavor = "multi_thread")]
async fn ws_ping_pong_and_close_transparent() {
    let (up_port, up_listener) = bind_loopback();
    let upstream_task = tokio::spawn(async move {
        let (stream, _) = up_listener.accept().await.expect("upstream accept");
        let mut reader = Buffered::new(stream);
        let head = upstream_read_head(&mut reader).await;
        let key = recorded_key(&head);
        let head = upstream_101(&key, None);
        reader.write_all(&head).await.expect("101 write");
        reader.flush().await.ok();
        // Ping -> Pong with the same payload.
        let (opcode, payload) = timeout(STEP_TIMEOUT, reader.read_frame())
            .await
            .expect("ping frame timeout")
            .expect("ping frame read");
        assert_eq!(opcode, OP_PING);
        assert_eq!(payload, b"ping0");
        let pong = encode_frame(OP_PONG, b"ping0", None);
        reader.write_all(&pong).await.expect("pong write");
        reader.flush().await.ok();
        // Close frame: read it, then echo an identical Close back.
        let (opcode, payload) = timeout(STEP_TIMEOUT, reader.read_frame())
            .await
            .expect("close frame timeout")
            .expect("close frame read");
        assert_eq!(opcode, OP_CLOSE, "close frame must arrive at upstream");
        assert_eq!(payload, (1000u16).to_be_bytes(), "close code must survive");
        let close = encode_frame(OP_CLOSE, &(1000u16).to_be_bytes(), None);
        reader.write_all(&close).await.expect("close reply write");
        reader.flush().await.ok();
        sleep(Duration::from_millis(200)).await;
    });

    let gateway = start_ws_gateway(
        &format!("127.0.0.1:{up_port}"),
        Some(ws_policy(&[], true, &[])),
        None,
    )
    .await;
    let mut session =
        ws_client_session(&gateway, ws_request_head(&HandshakeOptions::default())).await;

    // Ping -> Pong.
    let ping = encode_frame(OP_PING, b"ping0", Some([0x01, 0x02, 0x03, 0x04]));
    session.write_all(&ping).await.expect("ping write");
    let expected_pong = encode_frame(OP_PONG, b"ping0", None);
    let pong = timeout(STEP_TIMEOUT, session.read_exact(expected_pong.len()))
        .await
        .expect("pong timeout")
        .expect("pong read");
    assert_eq!(pong, expected_pong, "Pong must match the Ping payload");

    // Close -> forwarded transparently, upstream echoes an identical Close.
    let close = encode_frame(
        OP_CLOSE,
        &(1000u16).to_be_bytes(),
        Some([0x0a, 0x0b, 0x0c, 0x0d]),
    );
    session.write_all(&close).await.expect("close write");
    let expected_close = encode_frame(OP_CLOSE, &(1000u16).to_be_bytes(), None);
    let received_close = timeout(STEP_TIMEOUT, session.read_exact(expected_close.len()))
        .await
        .expect("close reply timeout")
        .expect("close reply read");
    assert_eq!(
        received_close, expected_close,
        "close frame must arrive byte-exact (transparent, no rewrite)"
    );

    gateway.shutdown.send(true).expect("stop gateway");
    let _ = timeout(STEP_TIMEOUT, upstream_task).await;
}

/// Backpressure stays bounded: a stalled upstream reader blocks the client
/// source mid-payload (the gateway relay does not run ahead unboundedly),
/// and after the stall releases the whole payload arrives byte-identical.
///
/// The gateway's own buffering is the fixed 16 KiB per-direction relay
/// buffer (`WS_RELAY_BUFFER_BYTES`, allocated once per session, never grown
/// with payload size; boundedness evidenced by the W0 prototype and by the
/// copy implementation). Kernel socket buffers are outside gateway control
/// (inherent to any TCP proxy, shared with the existing HTTP streaming
/// path), so the assertion is that the source cannot finish writing a
/// payload far larger than any plausible buffer total while the reader is
/// stalled.
#[tokio::test(flavor = "multi_thread")]
async fn ws_backpressure_stays_bounded() {
    const PAYLOAD_LEN: usize = 8 * 1024 * 1024;
    const STALL_WINDOW: Duration = Duration::from_millis(600);

    let payload = pattern(0x5a, PAYLOAD_LEN);
    let written = Arc::new(AtomicUsize::new(0));
    let released = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let released_upstream = Arc::clone(&released);

    let (up_port, up_listener) = bind_loopback();
    let upstream_task = tokio::spawn(async move {
        let (stream, _) = up_listener.accept().await.expect("upstream accept");
        let mut reader = Buffered::new(stream);
        let head = upstream_read_head(&mut reader).await;
        let key = recorded_key(&head);
        let head = upstream_101(&key, None);
        reader.write_all(&head).await.expect("101 write");
        reader.flush().await.ok();
        // Stall: read nothing for the whole window.
        while !released_upstream.load(Ordering::SeqCst) {
            sleep(Duration::from_millis(25)).await;
        }
        // Drain exactly the payload and verify integrity.
        let mut acc = Vec::with_capacity(PAYLOAD_LEN);
        let mut buf = [0u8; 64 * 1024];
        while acc.len() < PAYLOAD_LEN {
            let n = timeout(STEP_TIMEOUT, reader.read_into(&mut buf))
                .await
                .expect("drain read timeout")
                .expect("drain read");
            assert_ne!(n, 0, "chain closed before payload complete");
            acc.extend_from_slice(&buf[..n]);
        }
        acc
    });

    let gateway = start_ws_gateway(
        &format!("127.0.0.1:{up_port}"),
        Some(ws_policy(&[], true, &[])),
        None,
    )
    .await;
    let stream = TcpStream::connect(gateway.addr())
        .await
        .expect("connect gateway");
    let mut handshake = Buffered::new(stream);
    handshake
        .write_all(&ws_request_head(&HandshakeOptions::default()))
        .await
        .expect("handshake write");
    let head = timeout(STEP_TIMEOUT, handshake.read_head())
        .await
        .expect("101 timeout")
        .expect("101 read");
    assert!(parse_response_head(&head).0.starts_with("HTTP/1.1 101"));
    let session = handshake;

    // Source writes the payload in bounded chunks while the upstream stalls.
    let written_source = Arc::clone(&written);
    let payload_source = payload.clone();
    let writer = tokio::spawn(async move {
        let mut stream = session;
        let mut offset = 0;
        while offset < payload_source.len() {
            let end = (offset + 64 * 1024).min(payload_source.len());
            if stream
                .write_all(&payload_source[offset..end])
                .await
                .is_err()
            {
                break;
            }
            written_source.fetch_add(end - offset, Ordering::SeqCst);
            offset = end;
        }
    });

    // During the stall the source must remain blocked: it cannot finish
    // writing a payload far larger than any plausible buffer total.
    let stall_start = tokio::time::Instant::now();
    while stall_start.elapsed() < STALL_WINDOW {
        sleep(Duration::from_millis(25)).await;
    }
    assert!(
        !writer.is_finished(),
        "source must still be blocked while the reader is stalled"
    );
    let written_during_stall = written.load(Ordering::SeqCst);
    assert!(
        written_during_stall < PAYLOAD_LEN,
        "source pushed {written_during_stall} bytes during the stall: buffering is unbounded"
    );
    assert!(
        written_during_stall >= 64 * 1024,
        "in-flight probe sanity: the source should have made progress (got {written_during_stall})"
    );

    // Release and verify the whole payload arrives byte-identical.
    released.store(true, Ordering::SeqCst);
    let received = timeout(STEP_TIMEOUT, upstream_task)
        .await
        .expect("drain timeout")
        .expect("upstream task panicked");
    assert_eq!(
        received.len(),
        PAYLOAD_LEN,
        "upstream must receive all bytes"
    );
    // The writer must complete once the stall releases.
    timeout(STEP_TIMEOUT, writer)
        .await
        .expect("writer did not finish after release")
        .expect("writer task panicked");
    assert_eq!(
        written.load(Ordering::SeqCst),
        PAYLOAD_LEN,
        "source must have written the whole payload"
    );
    // Sanity: the relay buffer constant is the bounded per-direction bound.
    const {
        assert!(WS_RELAY_BUFFER_BYTES > 0 && WS_RELAY_BUFFER_BYTES <= 64 * 1024);
    }

    gateway.shutdown.send(true).expect("stop gateway");
}

/// Gateway shutdown (connection stop) closes an established session: the
/// client observes the best-effort courtesy Close frame (status 1001, never
/// reserved 1006) and teardown within the close budget, and the independent
/// WS admission counter returns to zero.
#[tokio::test(flavor = "multi_thread")]
async fn ws_stop_closes_session_and_releases_admission() {
    let (up_port, up_listener) = bind_loopback();
    let upstream_task = tokio::spawn(async move {
        let (stream, _) = up_listener.accept().await.expect("upstream accept");
        let mut reader = Buffered::new(stream);
        let head = upstream_read_head(&mut reader).await;
        let key = recorded_key(&head);
        let head = upstream_101(&key, None);
        reader.write_all(&head).await.ok();
        reader.flush().await.ok();
        // Keep the session alive: echo until closed.
        let mut buf = [0u8; 1024];
        loop {
            match reader.read_into(&mut buf).await {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    if reader.write_all(&buf[..n]).await.is_err() {
                        break;
                    }
                }
            }
        }
    });

    let gateway = start_ws_gateway(
        &format!("127.0.0.1:{up_port}"),
        Some(ws_policy(&[], true, &[])),
        None,
    )
    .await;
    let mut session =
        ws_client_session(&gateway, ws_request_head(&HandshakeOptions::default())).await;
    assert_eq!(gateway.active_ws_sessions(), 1, "session must be admitted");

    // Stop the gateway: the relay cancels via the connection stop watch.
    gateway.shutdown.send(true).expect("stop gateway");

    // The client must observe the courtesy Close frame then teardown within
    // the close budget plus margin.
    let deadline = tokio::time::Instant::now() + WS_CLOSE_BUDGET + Duration::from_secs(3);
    let mut received_close = false;
    loop {
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        if remaining.is_zero() {
            panic!("client did not observe session teardown after gateway stop");
        }
        match timeout(remaining, session.read_exact(4)).await {
            Ok(Ok(bytes)) => {
                if is_courtesy_close(&bytes) {
                    received_close = true;
                    break;
                }
                // Unexpected bytes: keep draining toward the deadline.
            }
            Ok(Err(_)) => break, // EOF/RST teardown observed.
            Err(_) => panic!("teardown exceeded the close budget"),
        }
    }
    assert!(
        received_close,
        "gateway stop must emit the best-effort courtesy Close (1001)"
    );
    // The admission counter must return to zero once the relay task ends.
    let mut sessions = gateway.active_ws_sessions();
    for _ in 0..100 {
        if sessions == 0 {
            break;
        }
        sleep(Duration::from_millis(25)).await;
        sessions = gateway.active_ws_sessions();
    }
    assert_eq!(
        sessions, 0,
        "WS admission slot must be released after teardown"
    );
    let _ = timeout(STEP_TIMEOUT, upstream_task).await;
}

/// An entry without an explicit WebSocket policy rejects upgrade candidates
/// with 501 (frozen contract: local service not enabled -> 501) and never
/// dials the upstream.
#[tokio::test(flavor = "multi_thread")]
async fn ws_not_enabled_returns_501() {
    let (up_port, up_listener) = bind_loopback();
    let upstream_task = tokio::spawn(async move {
        if timeout(Duration::from_millis(500), up_listener.accept())
            .await
            .is_ok()
        {
            panic!("gateway must not dial a non-enabled entry");
        }
    });

    let gateway = start_ws_gateway(&format!("127.0.0.1:{up_port}"), None, None).await;
    let stream = TcpStream::connect(gateway.addr())
        .await
        .expect("connect gateway");
    let mut reader = Buffered::new(stream);
    reader
        .write_all(&ws_request_head(&HandshakeOptions::default()))
        .await
        .expect("handshake write");
    let head = timeout(STEP_TIMEOUT, reader.read_head())
        .await
        .expect("501 head timeout")
        .expect("501 head read");
    let (status, _) = parse_response_head(&head);
    assert!(
        status.starts_with("HTTP/1.1 501"),
        "expected 501, got {status}"
    );

    gateway.shutdown.send(true).expect("stop gateway");
    let _ = timeout(STEP_TIMEOUT, upstream_task).await;
}

/// Origin policy branches: exact allow-list match passes; cross-origin and
/// `null` are denied (403); missing Origin is denied by default (403) and
/// passes only with the explicit `allow_missing_origin` policy; duplicate
/// Origin headers are a malformed candidate (400).
#[tokio::test(flavor = "multi_thread")]
async fn ws_origin_policy_branches() {
    let (up_port, up_listener) = bind_loopback();
    // The origin policy cases dial the upstream more than once (allowed
    // Origin and allow-missing Origin), so accept in a loop.
    let upstream_task = tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = up_listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let mut reader = Buffered::new(stream);
                let head = match timeout(STEP_TIMEOUT, reader.read_head()).await {
                    Ok(Ok(head)) => head,
                    _ => return,
                };
                let key = recorded_key(&head);
                let head = upstream_101(&key, None);
                let _ = reader.write_all(&head).await;
                let _ = reader.flush().await;
                let mut buf = [0u8; 1024];
                loop {
                    match reader.read_into(&mut buf).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            if reader.write_all(&buf[..n]).await.is_err() {
                                break;
                            }
                        }
                    }
                }
            });
        }
    });

    let gateway = start_ws_gateway(
        &format!("127.0.0.1:{up_port}"),
        Some(ws_policy(&["https://ok.example"], false, &[])),
        None,
    )
    .await;

    async fn head_status(gateway: &WsGuard, request: Vec<u8>) -> String {
        let stream = TcpStream::connect(gateway.addr())
            .await
            .expect("connect gateway");
        let mut reader = Buffered::new(stream);
        reader.write_all(&request).await.expect("handshake write");
        let head = timeout(STEP_TIMEOUT, reader.read_head())
            .await
            .expect("response head timeout")
            .expect("response head read");
        parse_response_head(&head).0
    }

    // Allowed exact Origin.
    let status = head_status(
        &gateway,
        ws_request_head(&HandshakeOptions {
            origin: Some("https://ok.example"),
            ..Default::default()
        }),
    )
    .await;
    assert!(
        status.starts_with("HTTP/1.1 101"),
        "allowed origin: {status}"
    );

    // Cross-origin denied.
    let status = head_status(
        &gateway,
        ws_request_head(&HandshakeOptions {
            origin: Some("https://evil.example"),
            ..Default::default()
        }),
    )
    .await;
    assert!(status.starts_with("HTTP/1.1 403"), "cross-origin: {status}");

    // `null` Origin denied.
    let status = head_status(
        &gateway,
        ws_request_head(&HandshakeOptions {
            origin: Some("null"),
            ..Default::default()
        }),
    )
    .await;
    assert!(status.starts_with("HTTP/1.1 403"), "null origin: {status}");

    // Missing Origin denied by default.
    let status = head_status(&gateway, ws_request_head(&HandshakeOptions::default())).await;
    assert!(
        status.starts_with("HTTP/1.1 403"),
        "missing origin: {status}"
    );

    // Duplicate Origin headers: malformed candidate (400). Hand-build so
    // both Origin lines precede the head terminator.
    let duplicate = b"GET /api/rt/ HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\nOrigin: https://a.example\r\nOrigin: https://b.example\r\n\r\n".to_vec();
    let status = head_status(&gateway, duplicate).await;
    assert!(
        status.starts_with("HTTP/1.1 400"),
        "duplicate origin: {status}"
    );

    // Missing Origin passes with the explicit allow-missing policy.
    let gateway_missing = start_ws_gateway(
        &format!("127.0.0.1:{up_port}"),
        Some(ws_policy(&[], true, &[])),
        None,
    )
    .await;
    let status = head_status(
        &gateway_missing,
        ws_request_head(&HandshakeOptions::default()),
    )
    .await;
    assert!(
        status.starts_with("HTTP/1.1 101"),
        "allow_missing_origin must pass: {status}"
    );

    gateway.shutdown.send(true).expect("stop gateway");
    gateway_missing.shutdown.send(true).expect("stop gateway 2");
    let _ = timeout(STEP_TIMEOUT, upstream_task).await;
}

/// Malformed handshake candidates map to 400 without dialing the upstream:
/// bad key, bad `Sec-WebSocket-Version`, offered extension, non-GET method,
/// HTTP/1.0, and a missing `Connection: Upgrade` token.
#[tokio::test(flavor = "multi_thread")]
async fn ws_malformed_candidates_return_400() {
    let (up_port, up_listener) = bind_loopback();
    let upstream_task = tokio::spawn(async move {
        if timeout(Duration::from_millis(500), up_listener.accept())
            .await
            .is_ok()
        {
            panic!("gateway must not dial for a malformed candidate");
        }
    });

    let gateway = start_ws_gateway(
        &format!("127.0.0.1:{up_port}"),
        Some(ws_policy(&[], true, &[])),
        None,
    )
    .await;

    async fn head_status(gateway: &WsGuard, request: Vec<u8>) -> String {
        let stream = TcpStream::connect(gateway.addr())
            .await
            .expect("connect gateway");
        let mut reader = Buffered::new(stream);
        reader.write_all(&request).await.expect("handshake write");
        let head = timeout(STEP_TIMEOUT, reader.read_head())
            .await
            .expect("response head timeout")
            .expect("response head read");
        parse_response_head(&head).0
    }

    let cases: Vec<HandshakeOptions<'_>> = vec![
        HandshakeOptions {
            key: "short",
            ..Default::default()
        },
        HandshakeOptions {
            web_socket_version: "8",
            ..Default::default()
        },
        HandshakeOptions {
            extensions: Some("permessage-deflate"),
            ..Default::default()
        },
        HandshakeOptions {
            method: "POST",
            ..Default::default()
        },
        HandshakeOptions {
            version: "HTTP/1.0",
            ..Default::default()
        },
        HandshakeOptions {
            connection_upgrade: false,
            ..Default::default()
        },
    ];
    for (index, options) in cases.iter().enumerate() {
        let status = head_status(&gateway, ws_request_head(options)).await;
        assert!(
            status.starts_with("HTTP/1.1 400"),
            "case {index} must be 400, got {status}"
        );
    }

    gateway.shutdown.send(true).expect("stop gateway");
    let _ = timeout(STEP_TIMEOUT, upstream_task).await;
}

/// Subprotocol handling: the upstream may select only one client-offered
/// token that is also within the service allow list (the offer order is
/// preserved toward the upstream); a selection outside offer ∩ allow maps to
/// 502.
#[tokio::test(flavor = "multi_thread")]
async fn ws_subprotocol_selection_rules() {
    // Allowed selection: upstream picks "superchat" (offered and allowed).
    let (up_port, up_listener) = bind_loopback();
    let recorded = Arc::new(Mutex::new(Vec::<Vec<u8>>::new()));
    let recorded_upstream = Arc::clone(&recorded);
    let upstream_task = tokio::spawn(async move {
        let (stream, _) = up_listener.accept().await.expect("upstream accept");
        let mut reader = Buffered::new(stream);
        let head = upstream_read_head(&mut reader).await;
        recorded_upstream.lock().unwrap().push(head.clone());
        let key = recorded_key(&head);
        let head = upstream_101(&key, Some("superchat"));
        reader.write_all(&head).await.ok();
        reader.flush().await.ok();
        sleep(Duration::from_millis(200)).await;
    });

    let gateway = start_ws_gateway(
        &format!("127.0.0.1:{up_port}"),
        Some(ws_policy(&[], true, &["chat", "superchat"])),
        None,
    )
    .await;
    let stream = TcpStream::connect(gateway.addr())
        .await
        .expect("connect gateway");
    let mut session = Buffered::new(stream);
    session
        .write_all(&ws_request_head(&HandshakeOptions {
            protocols: &["chat", "superchat"],
            ..Default::default()
        }))
        .await
        .expect("handshake write");
    let head = timeout(STEP_TIMEOUT, session.read_head())
        .await
        .expect("101 timeout")
        .expect("101 read");
    let (status, headers) = parse_response_head(&head);
    assert!(status.starts_with("HTTP/1.1 101"), "{status}");
    assert_eq!(
        header(&headers, "sec-websocket-protocol"),
        Some("superchat"),
        "upstream selection must reach the client"
    );
    let recorded_headers = recorded_headers(&recorded.lock().unwrap()[0]);
    assert_eq!(
        header(&recorded_headers, "sec-websocket-protocol"),
        Some("chat, superchat"),
        "offer order must be preserved toward upstream"
    );

    gateway.shutdown.send(true).expect("stop gateway");
    let _ = timeout(STEP_TIMEOUT, upstream_task).await;

    // Denied selection: upstream picks a protocol outside the allow list.
    let (up_port2, up_listener2) = bind_loopback();
    let upstream_task2 = tokio::spawn(async move {
        let (stream, _) = up_listener2.accept().await.expect("upstream accept 2");
        let mut reader = Buffered::new(stream);
        let head = upstream_read_head(&mut reader).await;
        let key = recorded_key(&head);
        let head = upstream_101(&key, Some("notallowed"));
        reader.write_all(&head).await.ok();
        reader.flush().await.ok();
        sleep(Duration::from_millis(200)).await;
    });

    let gateway2 = start_ws_gateway(
        &format!("127.0.0.1:{up_port2}"),
        Some(ws_policy(&[], true, &["chat"])),
        None,
    )
    .await;
    let stream2 = TcpStream::connect(gateway2.addr())
        .await
        .expect("connect gateway 2");
    let mut session2 = Buffered::new(stream2);
    session2
        .write_all(&ws_request_head(&HandshakeOptions {
            protocols: &["chat"],
            ..Default::default()
        }))
        .await
        .expect("handshake write 2");
    let head2 = timeout(STEP_TIMEOUT, session2.read_head())
        .await
        .expect("502 head timeout")
        .expect("502 head read");
    let (status2, _) = parse_response_head(&head2);
    assert!(
        status2.starts_with("HTTP/1.1 502"),
        "unallowed subprotocol selection must be 502, got {status2}"
    );

    gateway2.shutdown.send(true).expect("stop gateway 2");
    let _ = timeout(STEP_TIMEOUT, upstream_task2).await;
}

/// A bad or mismatched upstream `101` maps to 502: wrong accept value and a
/// plain (non-101) response.
#[tokio::test(flavor = "multi_thread")]
async fn ws_bad_upstream_101_returns_502() {
    // Wrong accept value.
    let (up_port, up_listener) = bind_loopback();
    let upstream_task = tokio::spawn(async move {
        let (stream, _) = up_listener.accept().await.expect("upstream accept");
        let mut reader = Buffered::new(stream);
        let _head = upstream_read_head(&mut reader).await;
        let head = "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: WRONG\r\n\r\n";
        reader.write_all(head.as_bytes()).await.ok();
        reader.flush().await.ok();
        sleep(Duration::from_millis(200)).await;
    });
    let gateway = start_ws_gateway(
        &format!("127.0.0.1:{up_port}"),
        Some(ws_policy(&[], true, &[])),
        None,
    )
    .await;
    let stream = TcpStream::connect(gateway.addr())
        .await
        .expect("connect gateway");
    let mut reader = Buffered::new(stream);
    reader
        .write_all(&ws_request_head(&HandshakeOptions::default()))
        .await
        .expect("handshake write");
    let head = timeout(STEP_TIMEOUT, reader.read_head())
        .await
        .expect("502 head timeout")
        .expect("502 head read");
    let (status, _) = parse_response_head(&head);
    assert!(status.starts_with("HTTP/1.1 502"), "wrong accept: {status}");
    gateway.shutdown.send(true).expect("stop gateway");
    let _ = timeout(STEP_TIMEOUT, upstream_task).await;

    // Plain non-101 response.
    let (up_port2, up_listener2) = bind_loopback();
    let upstream_task2 = tokio::spawn(async move {
        let (stream, _) = up_listener2.accept().await.expect("upstream accept 2");
        let mut reader = Buffered::new(stream);
        let _head = upstream_read_head(&mut reader).await;
        let head = "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n";
        reader.write_all(head.as_bytes()).await.ok();
        reader.flush().await.ok();
        sleep(Duration::from_millis(200)).await;
    });
    let gateway2 = start_ws_gateway(
        &format!("127.0.0.1:{up_port2}"),
        Some(ws_policy(&[], true, &[])),
        None,
    )
    .await;
    let stream2 = TcpStream::connect(gateway2.addr())
        .await
        .expect("connect gateway 2");
    let mut session2 = Buffered::new(stream2);
    session2
        .write_all(&ws_request_head(&HandshakeOptions::default()))
        .await
        .expect("handshake write 2");
    let head2 = timeout(STEP_TIMEOUT, session2.read_head())
        .await
        .expect("502 head timeout 2")
        .expect("502 head read 2");
    let (status2, _) = parse_response_head(&head2);
    assert!(
        status2.starts_with("HTTP/1.1 502"),
        "non-101 response: {status2}"
    );
    gateway2.shutdown.send(true).expect("stop gateway 2");
    let _ = timeout(STEP_TIMEOUT, upstream_task2).await;
}

/// An upstream that never answers the upgrade request hits the handshake
/// deadline and maps to 504.
#[tokio::test(flavor = "multi_thread")]
async fn ws_upstream_handshake_timeout_returns_504() {
    let (up_port, up_listener) = bind_loopback();
    let upstream_task = tokio::spawn(async move {
        let (stream, _) = up_listener.accept().await.expect("upstream accept");
        // Accept and read the request, then stay silent forever.
        let mut reader = Buffered::new(stream);
        let _head = upstream_read_head(&mut reader).await;
        sleep(Duration::from_secs(30)).await;
    });

    let gateway = start_ws_gateway(
        &format!("127.0.0.1:{up_port}"),
        Some(ws_policy(&[], true, &[])),
        Some(WsLimits {
            handshake_timeout: Duration::from_millis(300),
            ..WsLimits::default()
        }),
    )
    .await;
    let stream = TcpStream::connect(gateway.addr())
        .await
        .expect("connect gateway");
    let mut reader = Buffered::new(stream);
    reader
        .write_all(&ws_request_head(&HandshakeOptions::default()))
        .await
        .expect("handshake write");
    let started = tokio::time::Instant::now();
    let head = timeout(STEP_TIMEOUT, reader.read_head())
        .await
        .expect("504 head timeout")
        .expect("504 head read");
    let (status, _) = parse_response_head(&head);
    assert!(
        status.starts_with("HTTP/1.1 504"),
        "expected 504, got {status}"
    );
    assert!(
        started.elapsed() < Duration::from_secs(5),
        "504 must arrive near the handshake deadline"
    );

    gateway.shutdown.send(true).expect("stop gateway");
    drop(upstream_task);
}

/// A registry commit that withdraws the route entry while the handshake is
/// in flight cancels the handshake (裁决 D race hardening): no `101` is
/// committed and the client receives a plain HTTP 503 instead; the session
/// is deregistered and the admission slot released.
#[tokio::test(flavor = "multi_thread")]
async fn ws_entry_withdrawn_during_handshake_returns_503() {
    let (up_port, up_listener) = bind_loopback();
    let upstream_task = tokio::spawn(async move {
        let (stream, _) = up_listener.accept().await.expect("upstream accept");
        // Accept and read the request, then delay the 101 far past the
        // point where the entry is withdrawn.
        let mut reader = Buffered::new(stream);
        let _head = upstream_read_head(&mut reader).await;
        sleep(Duration::from_secs(30)).await;
    });

    let gateway = start_ws_gateway(
        &format!("127.0.0.1:{up_port}"),
        Some(ws_policy(&[], true, &[])),
        // A generous handshake deadline: the cancellation must win, not
        // the deadline.
        Some(WsLimits {
            handshake_timeout: Duration::from_secs(10),
            ..WsLimits::default()
        }),
    )
    .await;
    let stream = TcpStream::connect(gateway.addr())
        .await
        .expect("connect gateway");
    let mut reader = Buffered::new(stream);
    reader
        .write_all(&ws_request_head(&HandshakeOptions::default()))
        .await
        .expect("handshake write");
    // Let the gateway register the session and start waiting for the
    // upstream 101, then withdraw the entry (as a registry commit would).
    sleep(Duration::from_millis(200)).await;
    gateway
        .server
        .ws_entry_sessions()
        .close_entry("ws-group", "ws-entry");
    let head = timeout(STEP_TIMEOUT, reader.read_head())
        .await
        .expect("503 head timeout")
        .expect("503 head read");
    let (status, _) = parse_response_head(&head);
    assert!(
        status.starts_with("HTTP/1.1 503"),
        "expected 503 (entry withdrawn mid-handshake), got {status}"
    );
    // The session was deregistered and the admission slot released.
    assert_eq!(gateway.active_ws_sessions(), 0);
    assert!(
        gateway
            .server
            .ws_entry_sessions()
            .active_entries()
            .is_empty()
    );

    gateway.shutdown.send(true).expect("stop gateway");
    drop(upstream_task);
}

/// After a committed `101` only WebSocket bytes travel on the connection: a
/// second HTTP request written by the client is relayed as raw session bytes
/// (the upstream echoes them back), and the gateway appends no HTTP response.
#[tokio::test(flavor = "multi_thread")]
async fn ws_no_second_http_response_after_101() {
    let (up_port, up_listener) = bind_loopback();
    let upstream_task = tokio::spawn(async move {
        let (stream, _) = up_listener.accept().await.expect("upstream accept");
        let mut reader = Buffered::new(stream);
        let head = upstream_read_head(&mut reader).await;
        let key = recorded_key(&head);
        let head = upstream_101(&key, None);
        reader.write_all(&head).await.ok();
        reader.flush().await.ok();
        // Echo raw session bytes back verbatim.
        let mut buf = [0u8; 4096];
        loop {
            match timeout(STEP_TIMEOUT, reader.read_into(&mut buf)).await {
                Ok(Ok(0)) | Err(_) => break,
                Ok(Ok(n)) => {
                    if reader.write_all(&buf[..n]).await.is_err() {
                        break;
                    }
                }
                Ok(Err(_)) => break,
            }
        }
    });

    let gateway = start_ws_gateway(
        &format!("127.0.0.1:{up_port}"),
        Some(ws_policy(&[], true, &[])),
        None,
    )
    .await;
    let mut session =
        ws_client_session(&gateway, ws_request_head(&HandshakeOptions::default())).await;

    // A second HTTP request written after the 101 must be relayed as raw
    // session bytes and echoed back unchanged (no gateway HTTP response).
    let second = b"GET /evil HTTP/1.1\r\nHost: x\r\n\r\n";
    session.write_all(second).await.expect("second write");
    let echoed = timeout(STEP_TIMEOUT, session.read_exact(second.len()))
        .await
        .expect("echo timeout")
        .expect("echo read");
    assert_eq!(
        echoed, second,
        "post-101 bytes must be transparent session bytes (no second HTTP response)"
    );

    gateway.shutdown.send(true).expect("stop gateway");
    let _ = timeout(STEP_TIMEOUT, upstream_task).await;
}

/// Plain HTTP through the same gateway keeps its original behavior (zero
/// regression for the local data plane's non-WS path).
#[tokio::test(flavor = "multi_thread")]
async fn ws_plain_http_zero_regression() {
    let (up_port, up_listener) = bind_loopback();
    let upstream_task = tokio::spawn(async move {
        let (stream, _) = up_listener.accept().await.expect("upstream accept");
        let mut reader = Buffered::new(stream);
        let head = upstream_read_head(&mut reader).await;
        let head_text = String::from_utf8_lossy(&head).into_owned();
        // The gateway maps the public path to the registered service path.
        assert!(head_text.starts_with("GET /rt/ HTTP/1.1"), "{head_text}");
        let body = b"plain http ok";
        let response = format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nContent-Type: text/plain\r\nConnection: close\r\n\r\n",
            body.len()
        );
        reader.write_all(response.as_bytes()).await.unwrap();
        reader.write_all(body).await.unwrap();
        reader.flush().await.unwrap();
    });

    let gateway = start_ws_gateway(
        &format!("127.0.0.1:{up_port}"),
        Some(ws_policy(&[], true, &[])),
        None,
    )
    .await;
    let stream = TcpStream::connect(gateway.addr())
        .await
        .expect("connect gateway");
    let mut reader = Buffered::new(stream);
    reader
        .write_all(b"GET /api/rt/ HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n")
        .await
        .expect("plain request");
    let head = timeout(STEP_TIMEOUT, reader.read_head())
        .await
        .expect("response head")
        .expect("read head");
    let (status, headers) = parse_response_head(&head);
    assert!(status.starts_with("HTTP/1.1 200"), "{status}");
    let length: usize = header(&headers, "content-length")
        .unwrap()
        .parse()
        .expect("content-length");
    let body = timeout(STEP_TIMEOUT, reader.read_exact(length))
        .await
        .expect("body")
        .expect("read body");
    assert_eq!(body, b"plain http ok");

    gateway.shutdown.send(true).expect("stop gateway");
    let _ = timeout(STEP_TIMEOUT, upstream_task).await;
}

/// The independent WS admission bound rejects excess concurrent sessions
/// with 503 without dialing the upstream (WS flows never enter the pool).
#[tokio::test(flavor = "multi_thread")]
async fn ws_session_admission_bound_returns_503() {
    let (up_port, up_listener) = bind_loopback();
    let upstream_task = tokio::spawn(async move {
        // Only the first session dials; the second must be rejected locally.
        let (stream, _) = up_listener.accept().await.expect("first accept");
        let mut reader = Buffered::new(stream);
        let head = upstream_read_head(&mut reader).await;
        let key = recorded_key(&head);
        let head = upstream_101(&key, None);
        reader.write_all(&head).await.ok();
        reader.flush().await.ok();
        let mut buf = [0u8; 1024];
        loop {
            match reader.read_into(&mut buf).await {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    if reader.write_all(&buf[..n]).await.is_err() {
                        break;
                    }
                }
            }
        }
    });

    let gateway = start_ws_gateway(
        &format!("127.0.0.1:{up_port}"),
        Some(ws_policy(&[], true, &[])),
        Some(WsLimits {
            max_concurrent_sessions: 1,
            ..WsLimits::default()
        }),
    )
    .await;

    // Session A: established and held open.
    let session_a =
        ws_client_session(&gateway, ws_request_head(&HandshakeOptions::default())).await;
    assert_eq!(gateway.active_ws_sessions(), 1);

    // Session B: over the bound -> 503 without dialing.
    let stream_b = TcpStream::connect(gateway.addr())
        .await
        .expect("connect gateway B");
    let mut session_b = Buffered::new(stream_b);
    session_b
        .write_all(&ws_request_head(&HandshakeOptions::default()))
        .await
        .expect("handshake B");
    let head_b = timeout(STEP_TIMEOUT, session_b.read_head())
        .await
        .expect("503 head")
        .expect("read B");
    let (status_b, _) = parse_response_head(&head_b);
    assert!(
        status_b.starts_with("HTTP/1.1 503"),
        "over-bound session must be 503, got {status_b}"
    );
    assert_eq!(gateway.active_ws_sessions(), 1, "B must not hold a slot");

    gateway.shutdown.send(true).expect("stop gateway");
    let _ = timeout(STEP_TIMEOUT, upstream_task).await;
    let _ = session_a;
}

/// The default limits expose the bounded first-version values.
#[test]
fn ws_limits_defaults_are_bounded() {
    let limits = WsLimits::default();
    assert_eq!(limits.max_concurrent_sessions, 64);
    assert_eq!(limits.handshake_timeout, WS_UPSTREAM_HANDSHAKE_TIMEOUT);
    assert_eq!(limits.no_progress_timeout, WS_NO_PROGRESS_TIMEOUT);
    assert_eq!(limits.close_budget, WS_CLOSE_BUDGET);
    const {
        assert!(WS_RELAY_BUFFER_BYTES > 0);
        assert!(!RFC_ACCEPT.is_empty());
    }
}
