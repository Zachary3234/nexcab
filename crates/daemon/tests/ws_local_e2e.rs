//! Local WebSocket end-to-end tests through the real daemon assembly
//! (P5 W3, CAB-008/CAB-014).
//!
//! Each test boots the real `nexcabd` startup path (`run_daemon`) in a child
//! test process: the real service registry, the real gateway thread with the
//! W1 local data plane, and the real administration server. Readiness is the
//! administration status RPC over the per-user IPC endpoint plus the gateway
//! PID log line — never a bare socket-exists check or a fixed wait. All
//! listeners bind loopback ports inside 39200-39299 only; client-side
//! ephemeral ports are OS-assigned on connect and are not listening ports.
//!
//! The upstream is a real in-test WebSocket echo server (RFC 6455 handshake
//! with mask handling, verbatim frame echo with FIN preservation, Ping to
//! Pong, Close echo). The client is a minimal RFC 6455 client (masked
//! frames, 126/127 length forms). Service registration, policy changes, and
//! the 裁决 D close triggers (remove/disable/privatize/policy withdrawal)
//! travel through the real administration protocol.

#![cfg(unix)]

use std::io;
use std::net::{SocketAddr, TcpListener};
use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use nexcab_client::AdminClient;
use nexcab_platform::AdminEndpoint;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

/// RFC 6455 §1.3 canonical sample key and its known accept value.
const RFC_KEY: &str = "dGhlIHNhbXBsZSBub25jZQ==";
const RFC_ACCEPT: &str = "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=";

/// Loopback port band reserved for these tests (workspace rule). The TCP
/// mapping pool occupies 39290-39299 in the test config; the allocator
/// scans the remainder.
const PORT_BAND_START: u16 = 39200;
const PORT_BAND_END: u16 = 39289;

/// Fixed client frame mask (client-to-server frames must be masked).
const CLIENT_MASK: [u8; 4] = [0x01, 0x02, 0x03, 0x04];

/// Courtesy Close frame payload the gateway emits on gateway-initiated
/// teardowns: status 1001 (Going Away), never reserved code 1006.
const COURTESY_CLOSE_PAYLOAD: [u8; 2] = [0x03, 0xE9];

/// Allocates free loopback ports inside the reserved band, reserved
/// process-wide so parallel tests never pick the same port.
fn alloc_ports(count: usize) -> Vec<u16> {
    static TAKEN: Mutex<Vec<u16>> = Mutex::new(Vec::new());
    let mut taken = TAKEN
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    let mut ports = Vec::with_capacity(count);
    // Allocate loopback ephemeral ports outside the shared 39200-39299 test
    // band so concurrent integration test binaries cannot claim the same port.
    for _ in 0..(count * 64 + 128) {
        if ports.len() == count {
            break;
        }
        let probe = TcpListener::bind(("127.0.0.1", 0)).expect("probe ephemeral loopback port");
        let port = probe.local_addr().expect("ephemeral port address").port();
        if (PORT_BAND_START..=39299).contains(&port) || taken.contains(&port) {
            continue;
        }
        drop(probe);
        taken.push(port);
        ports.push(port);
    }
    assert_eq!(
        ports.len(),
        count,
        "not enough free loopback ports in {PORT_BAND_START}-{PORT_BAND_END}"
    );
    ports
}

// ===== frame codec (RFC 6455) =====

/// Encodes one WebSocket frame. `mask` applies the client mask (client-to-
/// server frames must be masked); server-to-client frames pass `None`.
/// Length forms: 7-bit, 16-bit (126), and 64-bit (127).
fn encode_frame(opcode: u8, fin: bool, payload: &[u8], mask: Option<[u8; 4]>) -> Vec<u8> {
    let len = payload.len();
    let mut out = Vec::with_capacity(payload.len() + 15);
    out.push((fin as u8) << 7 | opcode);
    match mask {
        Some(key) => {
            if len < 126 {
                out.push(0x80 | len as u8);
            } else if len <= 0xFFFF {
                out.push(0x80 | 126);
                out.extend_from_slice(&(len as u16).to_be_bytes());
            } else {
                out.push(0x80 | 127);
                out.extend_from_slice(&(len as u64).to_be_bytes());
            }
            out.extend_from_slice(&key);
            for (index, byte) in payload.iter().enumerate() {
                out.push(byte ^ key[index % 4]);
            }
        }
        None => {
            if len < 126 {
                out.push(len as u8);
            } else if len <= 0xFFFF {
                out.push(126);
                out.extend_from_slice(&(len as u16).to_be_bytes());
            } else {
                out.push(127);
                out.extend_from_slice(&(len as u64).to_be_bytes());
            }
            out.extend_from_slice(payload);
        }
    }
    out
}

// ===== buffered stream (head + frames, pre-read preserving) =====

/// A TCP stream with a read buffer that preserves bytes beyond a consumed
/// head (pre-read frame handoff) and a write path over the same stream.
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
        let count = self.stream.read(&mut self.buf[start..]).await?;
        self.buf.truncate(start + count);
        Ok(count)
    }

    /// Reads up to and including the first `\r\n\r\n`, bounded at 64 KiB.
    /// Bytes beyond the head stay buffered for frame reads.
    async fn read_head(&mut self) -> io::Result<Vec<u8>> {
        loop {
            if let Some(position) = self.buf[self.pos..]
                .windows(4)
                .position(|window| window == b"\r\n\r\n")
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

    /// Reads one frame; masked client frames are unmasked by the reader.
    /// Returns (opcode, fin, payload).
    async fn read_frame(&mut self) -> io::Result<(u8, bool, Vec<u8>)> {
        let head = self.read_exact(2).await?;
        let opcode = head[0] & 0x0f;
        let fin = head[0] & 0x80 != 0;
        let masked = head[1] & 0x80 != 0;
        let mut len = (head[1] & 0x7f) as usize;
        if len == 126 {
            let extended = self.read_exact(2).await?;
            len = u16::from_be_bytes([extended[0], extended[1]]) as usize;
        } else if len == 127 {
            let extended = self.read_exact(8).await?;
            len = u64::from_be_bytes([
                extended[0],
                extended[1],
                extended[2],
                extended[3],
                extended[4],
                extended[5],
                extended[6],
                extended[7],
            ]) as usize;
            if len > 64 * 1024 * 1024 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "test frame codec caps at 64 MiB",
                ));
            }
        }
        let mut mask_key = [0u8; 4];
        if masked {
            mask_key = self.read_exact(4).await?.try_into().unwrap();
        }
        let mut payload = self.read_exact(len).await?;
        if masked {
            for (index, byte) in payload.iter_mut().enumerate() {
                *byte ^= mask_key[index % 4];
            }
        }
        Ok((opcode, fin, payload))
    }

    async fn write_all(&mut self, data: &[u8]) -> io::Result<()> {
        self.stream.write_all(data).await
    }

    async fn flush(&mut self) -> io::Result<()> {
        self.stream.flush().await
    }
}

// ===== handshake head building (client side) =====

/// One client WebSocket upgrade request head, with knobs for the malformed
/// candidate and policy branches.
struct HandshakeOptions<'a> {
    target: &'a str,
    key: &'a str,
    /// `Origin` header values: empty means no Origin header at all; two or
    /// more values produce duplicate Origin headers (malformed).
    origins: &'a [&'a str],
    protocols: &'a [&'a str],
    extensions: Option<&'a str>,
    method: &'a str,
    version: &'a str,
    web_socket_version: &'a str,
    connection_upgrade: bool,
    omit_key: bool,
}

impl Default for HandshakeOptions<'_> {
    fn default() -> Self {
        Self {
            target: "/api/rt/",
            key: RFC_KEY,
            origins: &[],
            protocols: &[],
            extensions: None,
            method: "GET",
            version: "HTTP/1.1",
            web_socket_version: "13",
            connection_upgrade: true,
            omit_key: false,
        }
    }
}

impl<'a> HandshakeOptions<'a> {
    fn with_target(mut self, target: &'a str) -> Self {
        self.target = target;
        self
    }
}

fn build_handshake_head(options: &HandshakeOptions<'_>) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(
        format!(
            "{} {} {}\r\n",
            options.method, options.target, options.version
        )
        .as_bytes(),
    );
    out.extend_from_slice(b"Host: 127.0.0.1\r\n");
    if options.connection_upgrade {
        out.extend_from_slice(b"Connection: Upgrade\r\n");
    }
    out.extend_from_slice(b"Upgrade: websocket\r\n");
    if !options.omit_key {
        out.extend_from_slice(format!("Sec-WebSocket-Key: {}\r\n", options.key).as_bytes());
    }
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
    for origin in options.origins {
        out.extend_from_slice(format!("Origin: {origin}\r\n").as_bytes());
    }
    if let Some(extensions) = options.extensions {
        out.extend_from_slice(format!("Sec-WebSocket-Extensions: {extensions}\r\n").as_bytes());
    }
    out.extend_from_slice(b"\r\n");
    out
}

/// A parsed response head: status line plus lowercased header name/value
/// pairs.
struct Head {
    status_line: String,
    headers: Vec<(String, String)>,
}

impl Head {
    fn status(&self) -> u16 {
        self.status_line
            .split_whitespace()
            .nth(1)
            .and_then(|code| code.parse().ok())
            .unwrap_or(0)
    }

    fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(header_name, _)| header_name == name)
            .map(|(_, value)| value.as_str())
    }
}

fn parse_response_head(head: &[u8]) -> Head {
    let text = String::from_utf8_lossy(head).into_owned();
    let mut lines = text.split("\r\n");
    let status_line = lines.next().unwrap_or("").to_owned();
    let mut headers = Vec::new();
    for line in lines {
        if line.is_empty() {
            continue;
        }
        if let Some((name, value)) = line.split_once(':') {
            headers.push((name.to_ascii_lowercase(), value.trim().to_owned()));
        }
    }
    Head {
        status_line,
        headers,
    }
}

/// Extracts one header value from a raw request head (case-insensitive).
fn header_value<'head>(head: &'head [u8], name: &str) -> Option<&'head str> {
    let text = std::str::from_utf8(head).ok()?;
    for line in text.lines() {
        if let Some((key, value)) = line.split_once(':')
            && key.trim().eq_ignore_ascii_case(name)
        {
            return Some(value.trim());
        }
    }
    None
}

/// Extracts the origin-form path (without query) from a lowercased head.
fn request_path(head_lower: &str) -> &str {
    head_lower
        .lines()
        .next()
        .and_then(|line| line.split_whitespace().nth(1))
        .map(|target| target.split(['?', '#']).next().unwrap_or(target))
        .unwrap_or("")
}

// ===== upstream WebSocket echo server (real, in-test) =====

/// Per-fixture upstream behavior.
#[derive(Clone, Default)]
struct UpstreamConfig {
    /// When set and offered by the client, the upstream selects this
    /// subprotocol in the `101`.
    select_protocol: Option<String>,
    /// When true, the upstream writes the `101` head and one fixed frame in
    /// a single write (upstream-side pre-read handoff).
    pread_first_frame: bool,
    /// Payload of the pre-read first frame.
    pread_payload: Vec<u8>,
    /// When true, the upstream drops the connection right after the `101`.
    abrupt_close_after_handshake: bool,
}

#[derive(Default)]
struct UpstreamState {
    /// Number of WebSocket handshakes completed (also the next WS seq).
    ws_next: AtomicUsize,
    /// WebSocket connection seq numbers whose handler has ended.
    ws_closed: Mutex<Vec<u64>>,
}

/// The real in-test upstream: a loopback WebSocket echo server.
struct Upstream {
    addr: SocketAddr,
    state: Arc<UpstreamState>,
}

impl Upstream {
    fn start(config: UpstreamConfig) -> Self {
        let mut last_error = None;
        let std_listener = loop {
            let port = alloc_ports(1).remove(0);
            match std::net::TcpListener::bind(("127.0.0.1", port)) {
                Ok(listener) => break listener,
                Err(error) => last_error = Some(format!("bind upstream {port}: {error}")),
            }
        };
        if let Some(error) = last_error {
            eprintln!("retried upstream bind after {error}");
        }
        std_listener
            .set_nonblocking(true)
            .expect("set listener nonblocking");
        let listener = tokio::net::TcpListener::from_std(std_listener).expect("convert listener");
        let addr = listener.local_addr().expect("upstream addr");
        let state = Arc::new(UpstreamState::default());
        let task_state = Arc::clone(&state);
        tokio::spawn(async move {
            let mut seq = 0u64;
            loop {
                match listener.accept().await {
                    Ok((stream, _peer)) => {
                        let _ = stream.set_nodelay(true);
                        tokio::spawn(handle_upstream_connection(
                            stream,
                            seq,
                            config.clone(),
                            Arc::clone(&task_state),
                        ));
                        seq += 1;
                    }
                    Err(_) => {
                        tokio::time::sleep(Duration::from_millis(5)).await;
                    }
                }
            }
        });
        Self { addr, state }
    }

    fn ws_handshake_count(&self) -> usize {
        self.state.ws_next.load(Ordering::SeqCst)
    }

    /// Waits until the WebSocket connection with this seq has been closed
    /// on the upstream side (the handler observed EOF or a write error).
    async fn wait_ws_closed(&self, seq: u64) {
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            if self
                .state
                .ws_closed
                .lock()
                .expect("upstream closed lock")
                .contains(&seq)
            {
                return;
            }
            assert!(
                Instant::now() < deadline,
                "upstream WebSocket connection {seq} was not closed within 10s"
            );
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }
}

/// Serves one upstream connection: WebSocket handshake plus verbatim echo,
/// plain HTTP `200 ok` (health probes), or the full-duplex streaming
/// response on `/echo-stream`.
async fn handle_upstream_connection(
    stream: TcpStream,
    _seq: u64,
    config: UpstreamConfig,
    state: Arc<UpstreamState>,
) {
    let mut io = Buffered::new(stream);
    let head = match io.read_head().await {
        Ok(head) => head,
        Err(_) => return,
    };
    let head_lower = String::from_utf8_lossy(&head).to_lowercase();
    let is_ws =
        head_lower.contains("upgrade: websocket") && head_lower.contains("sec-websocket-key:");
    if !is_ws {
        if request_path(&head_lower) == "/echo-stream" {
            // Full-duplex streaming proof: the first chunk is flushed
            // before the handler consumes the (still incomplete) request
            // body token. A gateway that buffered the response to
            // end-of-body would deadlock here.
            let _ = io
                .write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nConnection: close\r\n\r\nchunk-1;",
                )
                .await;
            let _ = io.flush().await;
            let _token = io.read_exact(2).await;
            let _ = io.write_all(b"chunk-2;").await;
            let _ = io.flush().await;
            return;
        }
        let _ = io
            .write_all(
                b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
            )
            .await;
        let _ = io.flush().await;
        return;
    }
    let ws_seq = state.ws_next.fetch_add(1, Ordering::SeqCst) as u64;
    let Some(key) = header_value(&head, "sec-websocket-key") else {
        state
            .ws_closed
            .lock()
            .expect("upstream closed lock")
            .push(ws_seq);
        return;
    };
    let accept = nexcab_gateway::websocket_accept(key);
    let offered: Vec<String> = header_value(&head, "sec-websocket-protocol")
        .map(|value| {
            value
                .split(',')
                .map(|token| token.trim().to_owned())
                .collect()
        })
        .unwrap_or_default();
    let selected = config
        .select_protocol
        .as_deref()
        .filter(|candidate| offered.iter().any(|token| token.as_str() == *candidate));
    let mut head_out = format!(
        "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {accept}\r\n"
    )
    .into_bytes();
    if let Some(protocol) = selected {
        head_out.extend_from_slice(format!("Sec-WebSocket-Protocol: {protocol}\r\n").as_bytes());
    }
    head_out.extend_from_slice(b"\r\n");
    if config.abrupt_close_after_handshake {
        let _ = io.write_all(&head_out).await;
        let _ = io.flush().await;
        state
            .ws_closed
            .lock()
            .expect("upstream closed lock")
            .push(ws_seq);
        return;
    }
    if config.pread_first_frame {
        let frame = encode_frame(0x1, true, &config.pread_payload, None);
        head_out.extend_from_slice(&frame);
    }
    let _ = io.write_all(&head_out).await;
    let _ = io.flush().await;
    // Echo loop: data and continuation frames are echoed verbatim (same
    // opcode and FIN, unmasked server framing); Ping becomes Pong; Close is
    // echoed verbatim and ends the connection.
    loop {
        let (opcode, fin, payload) = match io.read_frame().await {
            Ok(frame) => frame,
            Err(_) => break,
        };
        let response = match opcode {
            0x8 => {
                let frame = encode_frame(0x8, true, &payload, None);
                let _ = io.write_all(&frame).await;
                let _ = io.flush().await;
                break;
            }
            0x9 => encode_frame(0xA, true, &payload, None),
            0xA => continue,
            other => encode_frame(other, fin, &payload, None),
        };
        if io.write_all(&response).await.is_err() || io.flush().await.is_err() {
            break;
        }
    }
    state
        .ws_closed
        .lock()
        .expect("upstream closed lock")
        .push(ws_seq);
}

// ===== minimal client =====

/// A minimal RFC 6455 client over one gateway connection.
struct WsClient {
    io: Buffered,
}

impl WsClient {
    async fn connect(addr: SocketAddr) -> io::Result<Self> {
        let stream = TcpStream::connect(addr).await?;
        let _ = stream.set_nodelay(true);
        Ok(Self {
            io: Buffered::new(stream),
        })
    }

    async fn handshake(&mut self, options: &HandshakeOptions<'_>) -> io::Result<Head> {
        let head = build_handshake_head(options);
        self.io.write_all(&head).await?;
        self.io.flush().await?;
        let head = self.io.read_head().await?;
        Ok(parse_response_head(&head))
    }

    /// Writes the handshake head and one first frame in a single write
    /// (client-side pre-read handoff).
    async fn handshake_with_payload(
        &mut self,
        options: &HandshakeOptions<'_>,
        payload: Vec<u8>,
    ) -> io::Result<Head> {
        let mut combined = build_handshake_head(options);
        combined.extend_from_slice(&payload);
        self.io.write_all(&combined).await?;
        self.io.flush().await?;
        let head = self.io.read_head().await?;
        Ok(parse_response_head(&head))
    }

    async fn write_frame(&mut self, opcode: u8, fin: bool, payload: &[u8]) -> io::Result<()> {
        let frame = encode_frame(opcode, fin, payload, Some(CLIENT_MASK));
        self.io.write_all(&frame).await?;
        self.io.flush().await
    }

    async fn read_frame(&mut self) -> io::Result<(u8, bool, Vec<u8>)> {
        self.io.read_frame().await
    }

    fn raw(&mut self) -> &mut Buffered {
        &mut self.io
    }
}

/// Reads to EOF under an overall deadline.
async fn read_to_eof(io: &mut Buffered, timeout: Duration) -> io::Result<Vec<u8>> {
    let deadline = Instant::now() + timeout;
    let mut out = Vec::new();
    let mut chunk = vec![0u8; 4096];
    loop {
        assert!(
            Instant::now() < deadline,
            "read-to-EOF deadline exceeded after {} bytes",
            out.len()
        );
        let count = tokio::time::timeout(Duration::from_secs(5), io.read_into(&mut chunk))
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "stall"))??;
        if count == 0 {
            return Ok(out);
        }
        out.extend_from_slice(&chunk[..count]);
    }
}

// ===== service registration documents =====

fn plain_group_toml(upstream_port: u16) -> String {
    format!(
        "name = \"Plain Group\"\nvisibility = \"shared\"\n[[entries]]\nid = \"api\"\nendpoint_type = \"http_path\"\nendpoint = \"/plain/\"\nupstream = \"http://127.0.0.1:{upstream_port}/\"\n"
    )
}

fn rt_group_toml(upstream_port: u16) -> String {
    format!(
        "name = \"WebSocket Group\"\nvisibility = \"shared\"\n[[entries]]\nid = \"rt\"\nendpoint_type = \"http_path\"\nendpoint = \"/rt/\"\nupstream = \"http://127.0.0.1:{upstream_port}/\"\nwebsocket = true\nws_allow_missing_origin = true\n"
    )
}

fn lc_group_toml(upstream_port: u16, visibility: &str, websocket: bool) -> String {
    let mut out = format!(
        "name = \"Lifecycle Group\"\nvisibility = \"{visibility}\"\n[[entries]]\nid = \"lc\"\nendpoint_type = \"http_path\"\nendpoint = \"/lc/\"\nupstream = \"http://127.0.0.1:{upstream_port}/\"\n"
    );
    if websocket {
        out.push_str("websocket = true\nws_allow_missing_origin = true\n");
    }
    out
}

fn origins_group_toml(upstream_port: u16) -> String {
    format!(
        "name = \"Origins Group\"\nvisibility = \"shared\"\n[[entries]]\nid = \"orig\"\nendpoint_type = \"http_path\"\nendpoint = \"/orig/\"\nupstream = \"http://127.0.0.1:{upstream_port}/\"\nwebsocket = true\nws_allowed_origins = [\"http://allowed.example\", \"https://allowed.example\"]\n"
    )
}

fn missing_ok_group_toml(upstream_port: u16) -> String {
    format!(
        "name = \"Missing Origin Group\"\nvisibility = \"shared\"\n[[entries]]\nid = \"missing\"\nendpoint_type = \"http_path\"\nendpoint = \"/missing/\"\nupstream = \"http://127.0.0.1:{upstream_port}/\"\nwebsocket = true\nws_allow_missing_origin = true\n"
    )
}

fn proto_group_toml(upstream_port: u16, group_id: &str, subprotocols: Option<&[&str]>) -> String {
    let mut out = format!(
        "name = \"{group_id}\"\nvisibility = \"shared\"\n[[entries]]\nid = \"{group_id}\"\nendpoint_type = \"http_path\"\nendpoint = \"/{group_id}/\"\nupstream = \"http://127.0.0.1:{upstream_port}/\"\nwebsocket = true\nws_allow_missing_origin = true\n"
    );
    if let Some(list) = subprotocols {
        let quoted: Vec<String> = list.iter().map(|token| format!("\"{token}\"")).collect();
        out.push_str(&format!("ws_subprotocols = [{}]\n", quoted.join(", ")));
    }
    out
}

// ===== daemon fixture =====

/// Builder for one extra service document from the fixture's upstream port.
type ExtraServiceBuilder = (String, fn(u16) -> String);

/// Per-test daemon inputs. Extra service documents are builders from the
/// fixture's upstream port (allocated inside `Fixture::start`).
struct FixtureSpec {
    upstream: UpstreamConfig,
    extra_services: Vec<ExtraServiceBuilder>,
}

impl FixtureSpec {
    fn standard() -> Self {
        Self {
            upstream: UpstreamConfig::default(),
            extra_services: Vec::new(),
        }
    }
}

fn write_private_dir(path: &Path) {
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(path)
        .expect("private dir");
}

fn write_private_file(path: &Path, content: &str) {
    std::fs::write(path, content).expect("write file");
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).expect("file perms");
}

/// A real daemon child process with its gateway, registry, admin server,
/// and in-test upstream.
struct Fixture {
    /// Owns the temporary home directory; kept alive for the fixture's
    /// whole life and only read through the filesystem.
    #[allow(dead_code)]
    temp: tempfile::TempDir,
    child: Child,
    gateway_addr: SocketAddr,
    admin: AdminClient,
    upstream: Upstream,
}

impl Fixture {
    async fn start(spec: FixtureSpec) -> Self {
        let temp = tempfile::tempdir().expect("temp dir");
        let home = temp.path().join("home");
        write_private_dir(&home);
        let services_dir = home.join("services");
        write_private_dir(&services_dir);
        let runtime_dir = temp.path().join("run");
        write_private_dir(&runtime_dir);

        let ports = alloc_ports(2);
        let gateway_port = ports[0];
        let node_port = ports[1];
        let upstream = Upstream::start(spec.upstream.clone());
        let upstream_port = upstream.addr.port();

        write_private_file(
            &home.join("config.toml"),
            &format!(
                "[daemon]\nname = \"ws-e2e\"\nport = {node_port}\nlisten = [\"127.0.0.1\"]\nmode = \"passive\"\ngateway = \"127.0.0.1:{gateway_port}\"\ntcp_pool = [39290, 39299]\n"
            ),
        );
        write_private_file(
            &services_dir.join("plain.toml"),
            &plain_group_toml(upstream_port),
        );
        write_private_file(&services_dir.join("rt.toml"), &rt_group_toml(upstream_port));
        for (group_id, builder) in &spec.extra_services {
            write_private_file(
                &services_dir.join(format!("{group_id}.toml")),
                &builder(upstream_port),
            );
        }

        let gateway_addr = SocketAddr::from(([127, 0, 0, 1], gateway_port));
        let admin_socket = runtime_dir.join("nexcab").join("admin.sock");
        let log_path = home.join("logs").join("nexcabd.log");

        let mut child = Command::new(std::env::current_exe().expect("current exe"))
            .arg("--exact")
            .arg("ws_local_e2e_child_driver")
            .env("XDG_RUNTIME_DIR", &runtime_dir)
            .env("CAB_WS_E2E_HOME", &home)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn daemon child");
        let pid = child.id();

        // Readiness: the administration status RPC must succeed (never a
        // bare socket-exists check) and the gateway PID log line must be
        // present; both within the deadline, with child-exit detection.
        let endpoint = AdminEndpoint::from_path(&admin_socket);
        let deadline = Instant::now() + Duration::from_secs(30);
        let mut status_ready = false;
        let mut gateway_logged = false;
        loop {
            if let Ok(Some(status)) = child.try_wait() {
                panic!(
                    "daemon child exited before ready: {status}; log:\n{}",
                    std::fs::read_to_string(&log_path).unwrap_or_default()
                );
            }
            if !status_ready
                && let Ok(mut client) = AdminClient::connect(&endpoint)
                && client.status().is_ok()
            {
                status_ready = true;
            }
            if !gateway_logged && let Ok(log) = std::fs::read_to_string(&log_path) {
                gateway_logged = log.contains(&format!(
                    "gateway listening: http://{gateway_addr} pid={pid}"
                ));
            }
            if status_ready && gateway_logged {
                break;
            }
            assert!(
                Instant::now() < deadline,
                "daemon readiness timeout (status_rpc={status_ready}, gateway_log={gateway_logged})"
            );
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        let mut admin = AdminClient::connect(&endpoint).expect("admin client after ready");
        admin.ping().expect("admin ping after ready");
        Self {
            temp,
            child,
            gateway_addr,
            admin,
            upstream,
        }
    }

    /// Opens one WebSocket session against the `rt`-style target and
    /// returns the client plus the upstream WebSocket seq of the session.
    async fn open_session(&self, target: &str) -> (WsClient, u64) {
        let mut client = WsClient::connect(self.gateway_addr)
            .await
            .expect("connect gateway");
        let head = client
            .handshake(&HandshakeOptions::default().with_target(target))
            .await
            .expect("read handshake head");
        assert_eq!(head.status(), 101, "target {target} must commit 101");
        assert_eq!(
            head.header("sec-websocket-accept"),
            Some(RFC_ACCEPT),
            "target {target} accept value"
        );
        let seq = (self.upstream.ws_handshake_count() - 1) as u64;
        (client, seq)
    }

    /// Sends one WebSocket handshake candidate on a fresh connection and
    /// returns the response status.
    async fn ws_candidate_status(&self, target: &str) -> u16 {
        let mut client = WsClient::connect(self.gateway_addr)
            .await
            .expect("connect gateway");
        let head = client
            .handshake(&HandshakeOptions::default().with_target(target))
            .await
            .expect("read response head");
        head.status()
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// The child driver: boots the real daemon for one e2e test. Guarded by the
/// environment so the regular test run skips it.
#[test]
fn ws_local_e2e_child_driver() {
    let Ok(home) = std::env::var("CAB_WS_E2E_HOME") else {
        return;
    };
    let _ = nexcab_daemon::app::run_daemon(Some(PathBuf::from(home)));
    std::process::exit(0);
}

// ===== tests =====

/// RFC 6455 known-answer handshake plus committed-101 bidirectional relay.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ws_e2e_handshake_known_answer_and_relay() {
    let fixture = Fixture::start(FixtureSpec::standard()).await;
    let mut client = WsClient::connect(fixture.gateway_addr)
        .await
        .expect("connect");
    let head = client
        .handshake(&HandshakeOptions::default())
        .await
        .expect("handshake");
    assert_eq!(head.status(), 101);
    assert_eq!(head.header("upgrade"), Some("websocket"));
    assert!(
        head.header("connection")
            .map(|value| value.to_ascii_lowercase().contains("upgrade"))
            .unwrap_or(false)
    );
    // RFC 6455 §1.3 known answer for the canonical sample key.
    assert_eq!(head.header("sec-websocket-accept"), Some(RFC_ACCEPT));

    // Text and binary payloads relay through in both directions.
    client
        .write_frame(0x1, true, b"hello ws")
        .await
        .expect("write text");
    let (opcode, fin, payload) = client.read_frame().await.expect("read text echo");
    assert_eq!((opcode, fin), (0x1, true));
    assert_eq!(payload, b"hello ws");

    let binary: Vec<u8> = (0..512u32).map(|index| (index % 251) as u8).collect();
    client
        .write_frame(0x2, true, &binary)
        .await
        .expect("write binary");
    let (opcode, fin, payload) = client.read_frame().await.expect("read binary echo");
    assert_eq!((opcode, fin), (0x2, true));
    assert_eq!(payload, binary);
    assert_eq!(fixture.upstream.ws_handshake_count(), 1);
}

/// A fragmented 210 KiB message (three fragments, each above the 16 KiB
/// relay buffer) plus one unfragmented 100 KiB frame relay transparently:
/// every frame keeps its opcode and FIN and the reassembled bytes are
/// identical.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ws_e2e_fragmented_large_message_transparent() {
    let fixture = Fixture::start(FixtureSpec::standard()).await;
    let mut client = WsClient::connect(fixture.gateway_addr)
        .await
        .expect("connect");
    let head = client
        .handshake(&HandshakeOptions::default().with_target("/api/rt/frag"))
        .await
        .expect("handshake");
    assert_eq!(head.status(), 101);

    let fragment_size = 70 * 1024;
    let total = fragment_size * 3;
    let original: Vec<u8> = (0..total as u32)
        .map(|index| (index.wrapping_mul(977) % 251) as u8)
        .collect();
    // Fragment 1: text opcode, not FIN; fragments 2-3: continuations.
    let frames = [
        (0x1u8, false, &original[0..fragment_size]),
        (0x0, false, &original[fragment_size..fragment_size * 2]),
        (0x0, true, &original[fragment_size * 2..total]),
    ];
    for (opcode, fin, payload) in frames {
        client
            .write_frame(opcode, fin, payload)
            .await
            .expect("write fragment");
    }
    // The echo preserves each fragment's opcode and FIN exactly.
    let expected_frames = [(0x1u8, false), (0x0, false), (0x0, true)];
    let mut reassembled = Vec::with_capacity(total);
    for (index, (expected_opcode, expected_fin)) in expected_frames.into_iter().enumerate() {
        let (opcode, fin, payload) = client.read_frame().await.expect("read echoed fragment");
        assert_eq!(opcode, expected_opcode, "fragment {index} opcode");
        assert_eq!(fin, expected_fin, "fragment {index} FIN");
        assert_eq!(payload.len(), fragment_size, "fragment {index} size");
        reassembled.extend_from_slice(&payload);
    }
    assert_eq!(reassembled, original, "reassembled message bytes");

    // One unfragmented 100 KiB binary frame (64-bit length form).
    let single: Vec<u8> = (0..100 * 1024u32)
        .map(|index| (index.wrapping_mul(31) % 251) as u8)
        .collect();
    client
        .write_frame(0x2, true, &single)
        .await
        .expect("write single frame");
    let (opcode, fin, payload) = client.read_frame().await.expect("read single echo");
    assert_eq!((opcode, fin), (0x2, true));
    assert_eq!(payload, single);
}

/// Ping becomes Pong with the payload intact; a Close frame is echoed
/// verbatim and the upstream-side connection then closes (peer EOF path).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ws_e2e_ping_pong_and_close_transparent() {
    let fixture = Fixture::start(FixtureSpec::standard()).await;
    let (mut client, seq) = fixture.open_session("/api/rt/ppc").await;

    client
        .write_frame(0x9, true, b"ping!")
        .await
        .expect("write ping");
    let (opcode, fin, payload) = client.read_frame().await.expect("read pong");
    assert_eq!((opcode, fin), (0xA, true));
    assert_eq!(payload, b"ping!");

    let mut close_payload = vec![0x03, 0xE8u8]; // status 1000
    close_payload.extend_from_slice(b"bye");
    client
        .write_frame(0x8, true, &close_payload)
        .await
        .expect("write close");
    let (opcode, fin, payload) = client.read_frame().await.expect("read close echo");
    assert_eq!((opcode, fin), (0x8, true));
    assert_eq!(payload, close_payload);

    // The upstream ends the connection after the Close echo: the client
    // sees EOF and the upstream side records the close.
    let read = client.read_frame().await;
    assert!(read.is_err(), "expected EOF after Close echo, got {read:?}");
    fixture.upstream.wait_ws_closed(seq).await;
}

/// Pre-read frame handoff in both directions on one session: the client
/// writes the handshake head plus its first frame in one write, and the
/// upstream writes its `101` head plus one frame in one write; the gateway
/// must preserve and relay the bytes beyond both heads.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ws_e2e_pread_frame_handoff() {
    let fixture = Fixture::start(FixtureSpec {
        upstream: UpstreamConfig {
            pread_first_frame: true,
            pread_payload: b"early".to_vec(),
            ..UpstreamConfig::default()
        },
        extra_services: Vec::new(),
    })
    .await;
    let mut client = WsClient::connect(fixture.gateway_addr)
        .await
        .expect("connect");
    let first_frame = encode_frame(0x1, true, b"deferred", Some(CLIENT_MASK));
    let head = client
        .handshake_with_payload(
            &HandshakeOptions::default().with_target("/api/rt/pread"),
            first_frame,
        )
        .await
        .expect("handshake");
    assert_eq!(head.status(), 101);

    // Upstream-side pre-read: the 101 head and the first frame were one
    // upstream write; both must reach the client.
    let (opcode, fin, payload) = client.read_frame().await.expect("read early frame");
    assert_eq!((opcode, fin), (0x1, true));
    assert_eq!(payload, b"early");
    // Client-side pre-read: the frame that traveled with the handshake
    // head must reach the upstream and echo back.
    let (opcode, fin, payload) = client.read_frame().await.expect("read deferred echo");
    assert_eq!((opcode, fin), (0x1, true));
    assert_eq!(payload, b"deferred");
}

/// A 1 MiB transfer (32 x 32 KiB binary frames, strict write/read
/// alternation so kernel buffers cannot deadlock it) completes with
/// byte-exact integrity through the real daemon. The bounded-relay
/// property itself (fixed 16 KiB per-direction buffers, stalled-writer
/// abort) is proven in the gateway unit tests.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ws_e2e_large_transfer_integrity() {
    let fixture = Fixture::start(FixtureSpec::standard()).await;
    let (mut client, _seq) = fixture.open_session("/api/rt/big").await;

    const CHUNK: usize = 32 * 1024;
    const CHUNKS: usize = 32;
    let expected = |chunk: usize| -> Vec<u8> {
        (0..CHUNK as u32)
            .map(|index| (chunk as u32 * 31 + index) as u8)
            .collect()
    };
    // Strict alternation: each echoed chunk is read before the next write,
    // so the transfer cannot deadlock on kernel buffers.
    let mut received = Vec::with_capacity(CHUNK * CHUNKS);
    for chunk in 0..CHUNKS {
        let payload = expected(chunk);
        client
            .write_frame(0x2, true, &payload)
            .await
            .expect("write chunk");
        let (opcode, fin, echoed) = client.read_frame().await.expect("read chunk echo");
        assert_eq!((opcode, fin), (0x2, true), "chunk {chunk}");
        assert_eq!(echoed, payload, "chunk {chunk} integrity");
        received.extend_from_slice(&echoed);
    }
    let mut want = Vec::with_capacity(CHUNK * CHUNKS);
    for chunk in 0..CHUNKS {
        want.extend_from_slice(&expected(chunk));
    }
    assert_eq!(received, want);
}

/// An abrupt client disconnect (socket drop without a Close frame) closes
/// the upstream side and releases the admission slot: a fresh session
/// commits `101` again afterwards.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ws_e2e_client_disconnect_closes_upstream_and_releases_slot() {
    let fixture = Fixture::start(FixtureSpec::standard()).await;
    let (mut client, seq) = fixture.open_session("/api/rt/disc").await;
    client
        .write_frame(0x1, true, b"alive")
        .await
        .expect("write");
    let (_opcode, _fin, payload) = client.read_frame().await.expect("read echo");
    assert_eq!(payload, b"alive");

    // Abrupt disconnect: drop the socket without a Close frame.
    drop(client);
    fixture.upstream.wait_ws_closed(seq).await;

    // The slot was released (zero borrow, zero return): a fresh session
    // commits 101 again.
    let (mut recovered, _seq2) = fixture.open_session("/api/rt/disc2").await;
    recovered
        .write_frame(0x1, true, b"recovered")
        .await
        .expect("write recovered");
    let (_opcode, _fin, payload) = recovered.read_frame().await.expect("read recovered echo");
    assert_eq!(payload, b"recovered");
}

/// An upstream-side EOF right after the `101` (opposite-end EOF) tears the
/// session down: the client keeps the committed `101` head and then sees
/// EOF; the gateway sends no second HTTP response and no reserved-code
/// Close on this path.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ws_e2e_upstream_eof_closes_client_side() {
    let fixture = Fixture::start(FixtureSpec {
        upstream: UpstreamConfig {
            abrupt_close_after_handshake: true,
            ..UpstreamConfig::default()
        },
        extra_services: Vec::new(),
    })
    .await;
    let mut client = WsClient::connect(fixture.gateway_addr)
        .await
        .expect("connect");
    let head = client
        .handshake(&HandshakeOptions::default().with_target("/api/rt/eof"))
        .await
        .expect("handshake");
    assert_eq!(head.status(), 101);
    // The relay observes the upstream-side EOF and drops both sockets;
    // the client sees EOF (no Close frame on the peer-EOF path).
    let read = tokio::time::timeout(Duration::from_secs(5), client.read_frame())
        .await
        .expect("client read stalled")
        .expect_err("expected EOF after upstream abrupt close");
    assert_eq!(read.kind(), io::ErrorKind::UnexpectedEof);
    fixture.upstream.wait_ws_closed(0).await;
}

/// Origin policy branches on the real daemon: exact configured matches
/// pass; other origins, `null`, suffix tricks, and (where not allowed) a
/// missing Origin are denied with 403 before any upstream dial.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ws_e2e_origin_policy() {
    let fixture = Fixture::start(FixtureSpec {
        upstream: UpstreamConfig::default(),
        extra_services: vec![
            ("origins".to_owned(), origins_group_toml),
            ("missing-ok".to_owned(), missing_ok_group_toml),
        ],
    })
    .await;
    let cases: [(&str, Vec<&str>, u16); 8] = [
        ("/api/orig/x", vec!["http://allowed.example"], 101),
        ("/api/orig/x", vec!["https://allowed.example"], 101),
        ("/api/orig/x", vec!["http://evil.example"], 403),
        ("/api/orig/x", vec!["null"], 403),
        // Missing Origin is denied where the service forbids it.
        ("/api/orig/x", vec![], 403),
        // Exact match only: a suffix extension of an allowed host is not
        // the allowed origin.
        (
            "/api/orig/x",
            vec!["http://allowed.example.evil.example"],
            403,
        ),
        // Missing Origin is allowed where the service permits it.
        ("/api/missing/x", vec![], 101),
        // Any Origin still needs an exact allow-list match.
        ("/api/missing/x", vec!["http://anywhere.example"], 403),
    ];
    for (target, origins, expected) in cases {
        let mut client = WsClient::connect(fixture.gateway_addr)
            .await
            .expect("connect");
        let options = HandshakeOptions {
            origins: origins.as_slice(),
            ..HandshakeOptions::default()
        }
        .with_target(target);
        let head = client
            .handshake(&options)
            .await
            .unwrap_or_else(|error| panic!("handshake {target} {origins:?}: {error}"));
        assert_eq!(
            head.status(),
            expected,
            "target {target} origins {origins:?}"
        );
        if expected == 101 {
            assert_eq!(
                head.header("sec-websocket-accept"),
                Some(RFC_ACCEPT),
                "target {target} origins {origins:?} accept"
            );
        }
    }
    // Only the three admitted handshakes reached the upstream; the 403
    // branches never dialed.
    assert_eq!(fixture.upstream.ws_handshake_count(), 3);
}

/// Subprotocol selection: the upstream may select exactly one client-
/// offered token that is within the service allow list; a selection
/// outside the allow list is a bad `101` (502), and no selection is valid.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ws_e2e_subprotocol_selection() {
    let fixture = Fixture::start(FixtureSpec {
        upstream: UpstreamConfig {
            select_protocol: Some("chat".to_owned()),
            ..UpstreamConfig::default()
        },
        extra_services: vec![
            ("proto-ok".to_owned(), |port| {
                proto_group_toml(port, "proto-ok", Some(&["chat", "other"]))
            }),
            ("proto-bad".to_owned(), |port| {
                proto_group_toml(port, "proto-bad", Some(&["superchat"]))
            }),
            ("proto-none".to_owned(), |port| {
                proto_group_toml(port, "proto-none", None)
            }),
        ],
    })
    .await;

    // Happy path: the client offers ["voice", "chat"]; the upstream
    // selects "chat", which is offered and allowed; the 101 echoes it.
    let mut client = WsClient::connect(fixture.gateway_addr)
        .await
        .expect("connect");
    let options = HandshakeOptions {
        protocols: &["voice", "chat"],
        ..HandshakeOptions::default()
    }
    .with_target("/api/proto-ok/x");
    let head = client.handshake(&options).await.expect("handshake");
    assert_eq!(head.status(), 101);
    assert_eq!(head.header("sec-websocket-protocol"), Some("chat"));

    // Mismatch: the policy allows only "superchat"; the upstream selects
    // the offered-but-not-allowed "chat" -> bad 101 -> 502, never a
    // downgrade.
    let mut mismatch = WsClient::connect(fixture.gateway_addr)
        .await
        .expect("connect");
    let options = HandshakeOptions {
        protocols: &["chat"],
        ..HandshakeOptions::default()
    }
    .with_target("/api/proto-bad/x");
    let head = mismatch.handshake(&options).await.expect("handshake");
    assert_eq!(head.status(), 502);

    // No selection: nothing was offered, so no selection is valid and the
    // 101 carries no subprotocol header.
    let mut none = WsClient::connect(fixture.gateway_addr)
        .await
        .expect("connect");
    let options = HandshakeOptions::default().with_target("/api/proto-none/x");
    let head = none.handshake(&options).await.expect("handshake");
    assert_eq!(head.status(), 101);
    assert_eq!(head.header("sec-websocket-protocol"), None);
    // proto-ok, proto-bad, and proto-none each dialed the upstream once
    // (the mismatched 101 is rejected after the upstream handshake).
    assert_eq!(fixture.upstream.ws_handshake_count(), 3);
}

/// A WebSocket candidate on a service without `websocket = true` gets 501
/// without dialing; the same service still serves plain HTTP and the
/// directory control route unchanged (zero regression).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ws_e2e_not_enabled_501_and_plain_http_regression() {
    let fixture = Fixture::start(FixtureSpec::standard()).await;

    // WebSocket candidate on the non-WebSocket service: 501, no dial.
    assert_eq!(fixture.ws_candidate_status("/api/plain/x").await, 501);
    assert_eq!(fixture.upstream.ws_handshake_count(), 0);

    // Plain HTTP on the same service: 200 with the upstream body intact.
    let mut client = WsClient::connect(fixture.gateway_addr)
        .await
        .expect("connect");
    client
        .raw()
        .write_all(b"GET /api/plain/hello HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n")
        .await
        .expect("write plain request");
    let head = client.raw().read_head().await.expect("read plain head");
    let head = parse_response_head(&head);
    assert_eq!(head.status(), 200);
    let body = client.raw().read_exact(2).await.expect("read plain body");
    assert_eq!(body, b"ok");

    // The reserved local directory control route still works.
    let mut directory = WsClient::connect(fixture.gateway_addr)
        .await
        .expect("connect");
    directory
        .raw()
        .write_all(b"GET /api/directory HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n")
        .await
        .expect("write directory request");
    let head = directory
        .raw()
        .read_head()
        .await
        .expect("read directory head");
    let head = parse_response_head(&head);
    assert_eq!(head.status(), 200);
    let body = read_to_eof(directory.raw(), Duration::from_secs(5))
        .await
        .expect("read directory body");
    let text = String::from_utf8_lossy(&body).into_owned();
    assert!(text.contains("\"plain\""), "directory JSON: {text}");
    assert!(text.contains("\"rt\""), "directory JSON: {text}");
}

/// Plain-HTTP full-duplex streaming through the real daemon: the first
/// response chunk reaches the client while the request body is still
/// incomplete (a response buffered to end-of-body would deadlock here).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ws_e2e_plain_http_streaming_zero_regression() {
    let fixture = Fixture::start(FixtureSpec::standard()).await;
    let mut client = WsClient::connect(fixture.gateway_addr)
        .await
        .expect("connect");
    // POST with a 2-byte body: only "g" is sent before reading the first
    // response chunk; "o" completes the body afterwards.
    client
        .raw()
        .write_all(
            b"POST /api/plain/echo-stream HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 2\r\nConnection: close\r\n\r\ng",
        )
        .await
        .expect("write streaming request");
    let head = client.raw().read_head().await.expect("read response head");
    let head = parse_response_head(&head);
    assert_eq!(head.status(), 200);
    // The first chunk must arrive while the request body is incomplete.
    let first = tokio::time::timeout(Duration::from_secs(10), client.raw().read_exact(8))
        .await
        .expect("first chunk stalled: the gateway must stream, not buffer")
        .expect("read first chunk");
    assert_eq!(first, b"chunk-1;");
    // Complete the request body; the upstream then finishes the response.
    client.raw().write_all(b"o").await.expect("write body tail");
    let rest = read_to_eof(client.raw(), Duration::from_secs(10))
        .await
        .expect("read response tail");
    assert_eq!(rest, b"chunk-2;");
}

/// Malformed handshake candidates get 400 before policy and dial.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ws_e2e_malformed_candidates_return_400() {
    let fixture = Fixture::start(FixtureSpec::standard()).await;
    let cases: [(&str, HandshakeOptions<'static>); 6] = [
        (
            "missing key",
            HandshakeOptions {
                omit_key: true,
                ..HandshakeOptions::default()
            },
        ),
        (
            "old version",
            HandshakeOptions {
                web_socket_version: "8",
                ..HandshakeOptions::default()
            },
        ),
        (
            "bad key",
            HandshakeOptions {
                key: "not-a-valid-16-byte-key",
                ..HandshakeOptions::default()
            },
        ),
        (
            "POST method",
            HandshakeOptions {
                method: "POST",
                ..HandshakeOptions::default()
            },
        ),
        (
            "extensions offered",
            HandshakeOptions {
                extensions: Some("deflate"),
                ..HandshakeOptions::default()
            },
        ),
        (
            "duplicate origin",
            HandshakeOptions {
                origins: &["http://a.example", "http://a.example"],
                ..HandshakeOptions::default()
            },
        ),
    ];
    for (name, options) in cases {
        let mut client = WsClient::connect(fixture.gateway_addr)
            .await
            .expect("connect");
        let head = client
            .handshake(&options)
            .await
            .unwrap_or_else(|error| panic!("{name}: {error}"));
        assert_eq!(head.status(), 400, "candidate {name}");
    }
    // Malformed candidates are rejected before policy and dial.
    assert_eq!(fixture.upstream.ws_handshake_count(), 0);
}

/// The concurrent-session bound: 64 live sessions are admitted, the 65th
/// handshake gets 503 without dialing, and releasing one slot lets a fresh
/// session commit `101` again.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ws_e2e_concurrent_session_bound_503_and_recovery() {
    let fixture = Fixture::start(FixtureSpec::standard()).await;
    // WsLimits::default().max_concurrent_sessions is 64.
    const BOUND: usize = 64;
    let mut clients = Vec::with_capacity(BOUND);
    for index in 0..BOUND {
        let target = format!("/api/rt/s{index}");
        let mut client = WsClient::connect(fixture.gateway_addr)
            .await
            .expect("connect");
        let head = client
            .handshake(&HandshakeOptions::default().with_target(&target))
            .await
            .expect("handshake");
        assert_eq!(head.status(), 101, "session {index}");
        clients.push(client);
    }
    assert_eq!(fixture.upstream.ws_handshake_count(), BOUND);

    // The bound is reached: the next handshake is rejected with 503
    // without dialing.
    let mut over = WsClient::connect(fixture.gateway_addr)
        .await
        .expect("connect");
    let head = over
        .handshake(&HandshakeOptions::default().with_target("/api/rt/over"))
        .await
        .expect("handshake");
    assert_eq!(head.status(), 503);
    assert_eq!(fixture.upstream.ws_handshake_count(), BOUND);

    // Release one slot: drop the first client and wait for its upstream
    // side to close.
    drop(clients.remove(0));
    fixture.upstream.wait_ws_closed(0).await;

    // A fresh session commits 101 again (slot released; zero borrow, zero
    // return: the session never touched the upstream connection pool).
    let (mut recovered, _seq) = fixture.open_session("/api/rt/recovery").await;
    recovered
        .write_frame(0x1, true, b"recovered")
        .await
        .expect("write recovered");
    let (_opcode, _fin, payload) = recovered.read_frame().await.expect("read recovered echo");
    assert_eq!(payload, b"recovered");
}

/// 裁决 D on the real daemon: removing, disabling, changing a group to
/// local (no longer shared) visibility, or withdrawing the WebSocket
/// policy of a registered entry closes the corresponding sessions on both
/// ends; later handshakes follow the new registration state.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ws_e2e_service_lifecycle_closes_sessions() {
    let mut fixture = Fixture::start(FixtureSpec {
        upstream: UpstreamConfig::default(),
        extra_services: vec![("lc".to_owned(), |port| lc_group_toml(port, "shared", true))],
    })
    .await;

    // Phase A: disabling the group closes the live session on both ends.
    let (mut client, seq) = fixture.open_session("/api/lc/a").await;
    client
        .write_frame(0x1, true, b"before")
        .await
        .expect("write");
    let (_opcode, _fin, payload) = client.read_frame().await.expect("read echo");
    assert_eq!(payload, b"before");
    fixture.admin.service_disable("lc").expect("disable lc");
    let (opcode, fin, payload) = client
        .read_frame()
        .await
        .expect("courtesy close after disable");
    assert_eq!((opcode, fin), (0x8, true));
    assert_eq!(payload, COURTESY_CLOSE_PAYLOAD, "status 1001, never 1006");
    fixture.upstream.wait_ws_closed(seq).await;
    // A disabled group is not routed: 404.
    assert_eq!(fixture.ws_candidate_status("/api/lc/b").await, 404);
    // Re-enabling restores service (the slot was released).
    fixture.admin.service_enable("lc").expect("enable lc");
    let (mut reenabled, _seq) = fixture.open_session("/api/lc/r").await;
    reenabled
        .write_frame(0x1, true, b"back")
        .await
        .expect("write reenabled");
    let (_opcode, _fin, payload) = reenabled.read_frame().await.expect("read reenabled echo");
    assert_eq!(payload, b"back");

    let upstream_port = fixture.upstream.addr.port();

    // Phase B: changing the group visibility to local (no longer shared)
    // closes the live session on both ends. (The local gateway keeps
    // routing local-visibility entries for local clients, the same
    // semantics plain HTTP has; cross-node exposure is governed by the
    // directory projection and owner admission, not here.)
    let (mut client_b, seq) = fixture.open_session("/api/lc/p1").await;
    fixture
        .admin
        .service_update("lc", &lc_group_toml(upstream_port, "local", true))
        .expect("set lc visibility local");
    let (opcode, fin, payload) =
        tokio::time::timeout(Duration::from_secs(10), client_b.read_frame())
            .await
            .expect("close after visibility change stalled")
            .expect("courtesy close after visibility change");
    assert_eq!((opcode, fin), (0x8, true));
    assert_eq!(payload, COURTESY_CLOSE_PAYLOAD);
    fixture.upstream.wait_ws_closed(seq).await;

    // Phase C: withdrawing the WebSocket policy closes the live session;
    // the entry stays registered, so a later candidate gets 501.
    let (mut client_c, seq) = fixture.open_session("/api/lc/p2").await;
    fixture
        .admin
        .service_update("lc", &lc_group_toml(upstream_port, "shared", false))
        .expect("withdraw websocket policy");
    let (opcode, fin, payload) =
        tokio::time::timeout(Duration::from_secs(10), client_c.read_frame())
            .await
            .expect("close after withdrawal stalled")
            .expect("courtesy close after withdrawal");
    assert_eq!((opcode, fin), (0x8, true));
    assert_eq!(payload, COURTESY_CLOSE_PAYLOAD);
    fixture.upstream.wait_ws_closed(seq).await;
    assert_eq!(fixture.ws_candidate_status("/api/lc/p3").await, 501);

    // Phase D: removing the group closes the live session; re-adding it
    // restores the service fully (permit/FD reclamation).
    fixture
        .admin
        .service_update("lc", &lc_group_toml(upstream_port, "shared", true))
        .expect("restore websocket policy");
    let (mut client_d, seq) = fixture.open_session("/api/lc/d1").await;
    fixture.admin.service_remove("lc").expect("remove lc");
    let (opcode, fin, payload) =
        tokio::time::timeout(Duration::from_secs(10), client_d.read_frame())
            .await
            .expect("close after remove stalled")
            .expect("courtesy close after remove");
    assert_eq!((opcode, fin), (0x8, true));
    assert_eq!(payload, COURTESY_CLOSE_PAYLOAD);
    fixture.upstream.wait_ws_closed(seq).await;
    assert_eq!(fixture.ws_candidate_status("/api/lc/d2").await, 404);
    fixture
        .admin
        .service_add("lc", &lc_group_toml(upstream_port, "shared", true))
        .expect("re-add lc");
    let (mut added, _seq) = fixture.open_session("/api/lc/d3").await;
    added
        .write_frame(0x1, true, b"fresh")
        .await
        .expect("write fresh");
    let (_opcode, _fin, payload) = added.read_frame().await.expect("read fresh echo");
    assert_eq!(payload, b"fresh");
}
