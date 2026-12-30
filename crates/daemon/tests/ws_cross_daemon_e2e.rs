//! P5 WebSocket cross-node end-to-end over real `nexcabd` daemons (CAB-008 /
//! CAB-014, W4).
//!
//! Each test starts two real daemon processes (an owner in passive mode and
//! an entry in active mode) linked over the production SSH (russh) node
//! transport on loopback. Readiness is gated on the admin IPC `status` RPC
//! (never socket existence or a fixed wait) plus a functional plain-invoke
//! probe through the entry gateway. The cross-node WebSocket path is then
//! exercised end to end: capability negotiation, the `ws:`-form
//! `service.invoke`, owner admission with the explicit
//! `service.accept {upgrade:"websocket"}` confirmation, handshake forwarding,
//! owner upstream `101` validation, the `101` commit to the client, and the
//! bounded transparent bidirectional relay over the SSH channel.
//!
//! The frozen mixed-version matrix cells that require a non-declaring peer
//! (one-sided, version mismatch, generation change) cannot be produced with
//! two production daemons — both unconditionally declare `websocket:[1]`
//! (frozen contract #7) — so they are covered cell by cell in
//! `invoke_gateway.rs` over the same real SSH transport with per-node
//! capability declarations. This file covers the new→new cell, the failure
//! mappings, disconnect/revocation teardown, and the 裁决 D registry-close
//! behaviour on real daemons over the real russh channel.

#![cfg(unix)]

use std::io;
use std::net::SocketAddr;
use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use nexcab_client::AdminClient;
use nexcab_daemon::identity::Identity;
use nexcab_gateway::websocket_accept;
use nexcab_platform::AdminEndpoint;
use nexcab_transport::public_key_fingerprint;
use rcgen::{
    BasicConstraints, CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair,
    KeyUsagePurpose, SanType, date_time_ymd,
};
use rustls::crypto::aws_lc_rs;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::server::ServerConfig;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::TlsAcceptor;

const STARTUP_TIMEOUT: Duration = Duration::from_secs(20);
const READY_TIMEOUT: Duration = Duration::from_secs(30);
/// RFC 6455 §1.3 canonical client key.
const WS_KEY: &str = "dGhlIHNhbXBsZSBub25jZQ==";

// ===== daemon process =====

fn endpoint_for(runtime_dir: &Path) -> AdminEndpoint {
    AdminEndpoint::from_path(runtime_dir.join("nexcab").join("admin.sock"))
}

fn write_config(home: &Path, node_port: u16, mode: &str) {
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(home)
        .expect("create home");
    let path = home.join("config.toml");
    std::fs::write(
        &path,
        format!(
            "[daemon]\nport = {node_port}\nlisten = [\"127.0.0.1\"]\nmode = \"{mode}\"\ngateway = \"127.0.0.1:0\"\n"
        ),
    )
    .expect("write config");
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).expect("chmod config");
}

struct Daemon {
    child: Option<Child>,
    runtime_dir: PathBuf,
    home: PathBuf,
}

impl Daemon {
    fn spawn(runtime_dir: PathBuf, home: PathBuf) -> Self {
        Self::spawn_with_ssl_cert_file(runtime_dir, home, None)
    }

    /// Spawns a daemon with an optional `SSL_CERT_FILE` trust bundle in its
    /// environment. The production trust path (`rustls-native-certs` via the
    /// gateway/owner trust pools) reads that variable per dial, so the
    /// bundle shapes the OS-trust source of exactly this daemon process.
    fn spawn_with_ssl_cert_file(
        runtime_dir: PathBuf,
        home: PathBuf,
        ssl_cert_file: Option<&Path>,
    ) -> Self {
        std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(&runtime_dir)
            .expect("create runtime dir");
        let mut command = Command::new(env!("CARGO_BIN_EXE_nexcabd"));
        command.env("XDG_RUNTIME_DIR", &runtime_dir);
        if let Some(bundle) = ssl_cert_file {
            command.env("SSL_CERT_FILE", bundle);
        }
        let child = command
            .arg("--home")
            .arg(&home)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn nexcabd");
        Self {
            child: Some(child),
            runtime_dir,
            home,
        }
    }

    fn endpoint(&self) -> AdminEndpoint {
        endpoint_for(&self.runtime_dir)
    }

    /// Waits for the admin socket, then gates readiness on the `status` RPC
    /// (the task requires the admin IPC handshake, not socket existence).
    fn wait_ready(&mut self) -> String {
        let endpoint = self.endpoint();
        let socket_deadline = Instant::now() + STARTUP_TIMEOUT;
        loop {
            if endpoint.as_path().exists() {
                break;
            }
            if let Some(status) = self
                .child
                .as_mut()
                .expect("child")
                .try_wait()
                .expect("poll")
            {
                panic!("nexcabd exited before admin bind: {status}: {}", self.log());
            }
            assert!(
                Instant::now() < socket_deadline,
                "nexcabd admin socket timeout: {}",
                self.log()
            );
            std::thread::sleep(Duration::from_millis(10));
        }
        // Readiness gate: the admin IPC status RPC must succeed.
        let mut client = self.client();
        let status = client
            .status()
            .expect("daemon status RPC (admin IPC readiness)");
        status.node_id
    }

    /// The gateway address parsed from the daemon log (ephemeral bind).
    fn gateway_addr(&self) -> SocketAddr {
        let text = self.log();
        let line = text
            .lines()
            .rev()
            .find(|line| line.contains("gateway listening: http://"))
            .unwrap_or_else(|| panic!("gateway listening log line missing; log:\n{text}"));
        let start = line.find("http://").unwrap() + "http://".len();
        let end = start + line[start..].find(' ').unwrap_or(line[start..].len());
        line[start..end].parse().expect("gateway address")
    }

    fn log(&self) -> String {
        std::fs::read_to_string(self.home.join("logs/nexcabd.log")).unwrap_or_default()
    }

    fn client(&mut self) -> AdminClient {
        AdminClient::connect(&self.endpoint()).expect("connect admin client")
    }
}

impl Drop for Daemon {
    fn drop(&mut self) {
        if let Some(mut child) = self.child.take() {
            if child.try_wait().ok().flatten().is_none() {
                let _ = child.kill();
            }
            let _ = child.wait();
        }
    }
}

fn identity_for(home: &Path) -> Identity {
    Identity::load_or_create(&home.join("identity")).expect("local identity")
}

fn free_port() -> u16 {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind ephemeral port");
    listener.local_addr().expect("local addr").port()
}

// ===== test upstream (HTTP echo + WebSocket echo, loopback) =====

struct TestUpstream {
    addr: SocketAddr,
    ws_handshakes: Arc<AtomicUsize>,
    plain_requests: Arc<AtomicUsize>,
    closed: Arc<AtomicUsize>,
}

impl TestUpstream {
    fn ws_handshake_count(&self) -> usize {
        self.ws_handshakes.load(Ordering::SeqCst)
    }
    fn plain_request_count(&self) -> usize {
        self.plain_requests.load(Ordering::SeqCst)
    }
    fn closed_count(&self) -> usize {
        self.closed.load(Ordering::SeqCst)
    }
}

const WS_TARGETS: &[&str] = &[
    "/ws/",
    "/wso/",
    "/wssp/",
    "/wseof/",
    "/bad101/",
    "/slow101/",
];

async fn start_upstream() -> TestUpstream {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind upstream");
    let addr = listener.local_addr().expect("upstream addr");
    let ws = Arc::new(AtomicUsize::new(0));
    let plain = Arc::new(AtomicUsize::new(0));
    let closed = Arc::new(AtomicUsize::new(0));
    let (ws_c, plain_c, closed_c) = (Arc::clone(&ws), Arc::clone(&plain), Arc::clone(&closed));
    tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                break;
            };
            let ws = Arc::clone(&ws_c);
            let plain = Arc::clone(&plain_c);
            let closed = Arc::clone(&closed_c);
            tokio::spawn(async move {
                handle_upstream(stream, ws, plain, closed).await;
            });
        }
    });
    TestUpstream {
        addr,
        ws_handshakes: ws,
        plain_requests: plain,
        closed,
    }
}

async fn handle_upstream(
    mut stream: TcpStream,
    ws: Arc<AtomicUsize>,
    plain: Arc<AtomicUsize>,
    closed: Arc<AtomicUsize>,
) {
    let mut head = Vec::new();
    let mut temp = [0u8; 1024];
    let pending_body;
    loop {
        if let Some(position) = head.windows(4).position(|window| window == b"\r\n\r\n") {
            pending_body = head[position + 4..].to_vec();
            head.truncate(position);
            break;
        }
        match stream.read(&mut temp).await {
            Ok(0) | Err(_) => return,
            Ok(count) => head.extend_from_slice(&temp[..count]),
        }
        if head.len() > 64 * 1024 {
            return;
        }
    }
    let text = String::from_utf8_lossy(&head).into_owned();
    let mut lines = text.lines();
    let first = lines.next().unwrap_or("");
    let target = first.split(' ').nth(1).unwrap_or("").to_owned();
    let mut ws_key = String::new();
    let mut ws_upgrade = false;
    let mut offered: Vec<String> = Vec::new();
    for line in lines {
        if let Some((name, value)) = line.split_once(':') {
            let name = name.trim().to_ascii_lowercase();
            let value = value.trim();
            if name == "sec-websocket-key" {
                ws_key = value.to_owned();
            } else if name == "upgrade" && value.eq_ignore_ascii_case("websocket") {
                ws_upgrade = true;
            } else if name == "sec-websocket-protocol" {
                for token in value.split(',') {
                    offered.push(token.trim().to_owned());
                }
            }
        }
    }

    if WS_TARGETS.contains(&target.as_str()) && ws_upgrade && !ws_key.is_empty() {
        if target == "/slow101/" {
            // Never respond: the owner handshake deadline (10 s) fires first.
            for _ in 0..120 {
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
            return;
        }
        if target == "/bad101/" {
            // A 101 whose accept value does not match the client key.
            let accept = websocket_accept(&ws_key);
            let wrong = format!("{accept}X");
            let _ = stream
                .write_all(
                    format!(
                        "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n\
                         Connection: Upgrade\r\nSec-WebSocket-Accept: {wrong}\r\n\r\n"
                    )
                    .as_bytes(),
                )
                .await;
            let _ = stream.flush().await;
            return;
        }
        // Good 101 for /ws/, /wso/, /wssp/, /wseof/.
        let mut response = format!(
            "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n\
             Connection: Upgrade\r\nSec-WebSocket-Accept: {}\r\n",
            websocket_accept(&ws_key)
        );
        if target == "/wssp/" && offered.iter().any(|token| token == "chat") {
            response.push_str("Sec-WebSocket-Protocol: chat\r\n");
        }
        response.push_str("\r\n");
        if stream.write_all(response.as_bytes()).await.is_err() {
            closed.fetch_add(1, Ordering::SeqCst);
            return;
        }
        let _ = stream.flush().await;
        ws.fetch_add(1, Ordering::SeqCst);
        if target == "/wseof/" {
            // One frame then an upstream-initiated close (backward teardown).
            let frame = encode_test_frame(true, 0x1, b"bye-upstream", None);
            let _ = stream.write_all(&frame).await;
            let _ = stream.flush().await;
            let _ = stream.shutdown().await;
            return;
        }
        // Transparent echo: every frame is echoed byte-exact (FIN/opcode
        // preserved, server-to-client unmasked).
        loop {
            let Some((fin, opcode, payload)) = read_test_frame(&mut stream).await else {
                closed.fetch_add(1, Ordering::SeqCst);
                return;
            };
            let frame = encode_test_frame(fin, opcode, &payload, None);
            if stream.write_all(&frame).await.is_err() {
                closed.fetch_add(1, Ordering::SeqCst);
                return;
            }
            let _ = stream.flush().await;
        }
    }

    // Plain HTTP echo.
    let body = format!("echo:{}:{}", target, pending_body.len());
    let response = format!(
        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        body.len(),
        body
    );
    let _ = stream.write_all(response.as_bytes()).await;
    let _ = stream.flush().await;
    plain.fetch_add(1, Ordering::SeqCst);
}

// ===== test-only WebSocket frame codec (masked client / unmasked server) =====

fn encode_test_frame(fin: bool, opcode: u8, payload: &[u8], mask: Option<&[u8; 4]>) -> Vec<u8> {
    let len = payload.len();
    let mut out = Vec::with_capacity(14 + len);
    out.push((fin as u8) << 7 | opcode);
    match mask {
        Some(key) => {
            if len < 126 {
                out.push(0x80 | len as u8);
            } else if len <= 0xffff {
                out.push(0x80 | 126);
                out.extend_from_slice(&(len as u16).to_be_bytes());
            } else {
                out.push(0x80 | 127);
                out.extend_from_slice(&(len as u64).to_be_bytes());
            }
            out.extend_from_slice(key);
            for (index, byte) in payload.iter().enumerate() {
                out.push(byte ^ key[index % 4]);
            }
        }
        None => {
            if len < 126 {
                out.push(len as u8);
            } else if len <= 0xffff {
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

async fn read_exact(stream: &mut TcpStream, buf: &mut [u8]) -> io::Result<()> {
    let mut filled = 0;
    while filled < buf.len() {
        match stream.read(&mut buf[filled..]).await? {
            0 => return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "eof")),
            count => filled += count,
        }
    }
    Ok(())
}

async fn read_test_frame(stream: &mut TcpStream) -> Option<(bool, u8, Vec<u8>)> {
    let mut header = [0u8; 2];
    read_exact(stream, &mut header).await.ok()?;
    let fin = header[0] & 0x80 != 0;
    let opcode = header[0] & 0x0f;
    let masked = header[1] & 0x80 != 0;
    let mut length = (header[1] & 0x7f) as usize;
    if length == 126 {
        let mut extended = [0u8; 2];
        read_exact(stream, &mut extended).await.ok()?;
        length = u16::from_be_bytes(extended) as usize;
    } else if length == 127 {
        let mut extended = [0u8; 8];
        read_exact(stream, &mut extended).await.ok()?;
        let full = u64::from_be_bytes(extended);
        if full > 16 * 1024 * 1024 {
            return None;
        }
        length = full as usize;
    }
    let mut mask = [0u8; 4];
    if masked {
        read_exact(stream, &mut mask).await.ok()?;
    }
    let mut payload = vec![0u8; length];
    read_exact(stream, &mut payload).await.ok()?;
    if masked {
        for (index, byte) in payload.iter_mut().enumerate() {
            *byte ^= mask[index % 4];
        }
    }
    Some((fin, opcode, payload))
}

// ===== buffered WS client (head + frames, pre-read preserving) =====

struct WsClient {
    stream: TcpStream,
    buf: Vec<u8>,
    pos: usize,
}

impl WsClient {
    async fn connect(gateway: SocketAddr, handshake: Vec<u8>) -> io::Result<Self> {
        let mut stream = TcpStream::connect(gateway).await?;
        stream.write_all(&handshake).await?;
        stream.flush().await?;
        Ok(Self {
            stream,
            buf: Vec::new(),
            pos: 0,
        })
    }

    async fn fill(&mut self) -> io::Result<usize> {
        self.buf.resize(self.buf.len() + 8192, 0);
        let start = self.buf.len() - 8192;
        let count = self.stream.read(&mut self.buf[start..]).await?;
        self.buf.truncate(start + count);
        Ok(count)
    }

    /// Reads up to and including the first `\r\n\r\n`, bounded at 64 KiB;
    /// bytes beyond the head stay buffered for frame reads (pre-read handoff).
    async fn read_head(&mut self) -> io::Result<String> {
        loop {
            if let Some(position) = self.buf[self.pos..]
                .windows(4)
                .position(|window| window == b"\r\n\r\n")
            {
                let end = self.pos + position + 4;
                let head = self.buf[self.pos..end].to_vec();
                self.buf = self.buf[end..].to_vec();
                self.pos = 0;
                return Ok(String::from_utf8_lossy(&head).into_owned());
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

    async fn read_frame(&mut self) -> Option<(bool, u8, Vec<u8>)> {
        let mut header = [0u8; 2];
        header.copy_from_slice(&self.read_exact(2).await.ok()?);
        let fin = header[0] & 0x80 != 0;
        let opcode = header[0] & 0x0f;
        let masked = header[1] & 0x80 != 0;
        let mut length = (header[1] & 0x7f) as usize;
        if length == 126 {
            let extended = self.read_exact(2).await.ok()?;
            length = u16::from_be_bytes([extended[0], extended[1]]) as usize;
        } else if length == 127 {
            let extended = self.read_exact(8).await.ok()?;
            let mut bytes = [0u8; 8];
            bytes.copy_from_slice(&extended);
            let full = u64::from_be_bytes(bytes);
            if full > 16 * 1024 * 1024 {
                return None;
            }
            length = full as usize;
        }
        let mut mask = [0u8; 4];
        if masked {
            mask.copy_from_slice(&self.read_exact(4).await.ok()?);
        }
        let mut payload = self.read_exact(length).await.ok()?;
        if masked {
            for (index, byte) in payload.iter_mut().enumerate() {
                *byte ^= mask[index % 4];
            }
        }
        Some((fin, opcode, payload))
    }

    async fn write_frame(&mut self, fin: bool, opcode: u8, payload: &[u8]) -> io::Result<()> {
        let mask = [0x11, 0x22, 0x33, 0x44];
        let frame = encode_test_frame(fin, opcode, payload, Some(&mask));
        self.stream.write_all(&frame).await?;
        self.stream.flush().await
    }

    /// Drains the connection until EOF or the first byte arrives; returns
    /// `Some(true)` on a clean EOF, `Some(false)` once any byte arrives, or
    /// `None` on timeout.
    async fn wait_closed(&mut self, timeout: Duration) -> Option<bool> {
        let deadline = Instant::now() + timeout;
        loop {
            match tokio::time::timeout(Duration::from_millis(50), self.fill()).await {
                Ok(Ok(0)) => return Some(true),
                Ok(Ok(_)) => return Some(false),
                Ok(Err(_)) => return Some(true),
                Err(_) => {
                    if Instant::now() >= deadline {
                        return None;
                    }
                }
            }
        }
    }
}

fn ws_handshake(target: &str, key: &str, origin: Option<&str>, protocols: &[&str]) -> Vec<u8> {
    let mut request = format!(
        "GET {target} HTTP/1.1\r\nHost: gateway.test\r\nUpgrade: websocket\r\n\
         Connection: Upgrade\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: {key}\r\n"
    );
    if let Some(origin) = origin {
        request.push_str(&format!("Origin: {origin}\r\n"));
    }
    if !protocols.is_empty() {
        request.push_str(&format!(
            "Sec-WebSocket-Protocol: {}\r\n",
            protocols.join(", ")
        ));
    }
    request.push_str("\r\n");
    request.into_bytes()
}

// ===== two-daemon harness =====

struct Nodes {
    owner: Daemon,
    entry: Daemon,
    upstream: TestUpstream,
    owner_id: String,
    entry_id: String,
    _temp: tempfile::TempDir,
}

impl Nodes {
    async fn start() -> Self {
        let temp = tempfile::tempdir().expect("tempdir");
        let owner_home = temp.path().join("owner");
        let entry_home = temp.path().join("entry");
        let owner_port = free_port();
        let entry_port = free_port();
        write_config(&owner_home, owner_port, "passive");
        write_config(&entry_home, entry_port, "active");

        let upstream = start_upstream().await;
        let mut owner = Daemon::spawn(temp.path().join("run-owner"), owner_home.clone());
        let mut entry = Daemon::spawn(temp.path().join("run-entry"), entry_home.clone());
        let owner_id = owner.wait_ready();
        let entry_id = entry.wait_ready();

        // Readiness cross-check: the status RPC node_id matches the on-disk
        // identity (the admin IPC gate is meaningful, not just a live socket).
        let owner_identity = identity_for(&owner_home);
        let entry_identity = identity_for(&entry_home);
        assert_eq!(owner_id, owner_identity.node_id(), "owner status node_id");
        assert_eq!(entry_id, entry_identity.node_id(), "entry status node_id");

        // The owner registers the WebSocket-enabled service group (shared,
        // visible across nodes) backed by the loopback test upstream.
        let toml = format!(
            "name = \"WebSocket Cross-Node\"\nvisibility = \"shared\"\n\
             [[entries]]\nid = \"rt\"\nendpoint_type = \"http_path\"\nendpoint = \"/ws/\"\n\
             upstream = \"http://{up}\"\nwebsocket = true\nws_allow_missing_origin = true\n\
             [[entries]]\nid = \"origin\"\nendpoint_type = \"http_path\"\nendpoint = \"/wso/\"\n\
             upstream = \"http://{up}\"\nwebsocket = true\n\
             ws_allowed_origins = [\"https://ok.example\"]\n\
             [[entries]]\nid = \"subproto\"\nendpoint_type = \"http_path\"\nendpoint = \"/wssp/\"\n\
             upstream = \"http://{up}\"\nwebsocket = true\nws_allow_missing_origin = true\n\
             ws_subprotocols = [\"chat\"]\n\
             [[entries]]\nid = \"eof\"\nendpoint_type = \"http_path\"\nendpoint = \"/wseof/\"\n\
             upstream = \"http://{up}\"\nwebsocket = true\nws_allow_missing_origin = true\n\
             [[entries]]\nid = \"plain\"\nendpoint_type = \"http_path\"\nendpoint = \"/v1/\"\n\
             upstream = \"http://{up}\"\n\
             [[entries]]\nid = \"bad101\"\nendpoint_type = \"http_path\"\nendpoint = \"/bad101/\"\n\
             upstream = \"http://{up}\"\nwebsocket = true\nws_allow_missing_origin = true\n\
             [[entries]]\nid = \"slow101\"\nendpoint_type = \"http_path\"\nendpoint = \"/slow101/\"\n\
             upstream = \"http://{up}\"\nwebsocket = true\nws_allow_missing_origin = true\n",
            up = upstream.addr
        );
        owner
            .client()
            .service_add("ws", &toml)
            .expect("service_add");

        // Mutual link: the owner invites, the entry links over SSH.
        let owner_identity = identity_for(&owner_home);
        let pin = public_key_fingerprint(owner_identity.keypair().public_key());
        let invite = owner.client().invite("mutual", 120).expect("invite");
        let linked = entry
            .client()
            .link(&format!("127.0.0.1:{owner_port}"), &invite.token, &pin)
            .expect("link");
        assert_eq!(linked.state, "committed", "link committed");

        let gateway = entry.gateway_addr();
        // Functional readiness: a plain cross-node invoke through the entry
        // gateway must reach the owner upstream (session Ready + directory
        // projection synced), never a fixed wait.
        wait_functional_ready(gateway, &owner_id, &upstream).await;

        Self {
            owner,
            entry,
            upstream,
            owner_id,
            entry_id,
            _temp: temp,
        }
    }

    fn gateway(&self) -> SocketAddr {
        self.entry.gateway_addr()
    }
}

impl Drop for Nodes {
    fn drop(&mut self) {
        if std::thread::panicking() {
            eprintln!("owner daemon log:\n{}", self.owner.log());
            eprintln!("entry daemon log:\n{}", self.entry.log());
        }
    }
}

async fn wait_functional_ready(gateway: SocketAddr, owner_id: &str, upstream: &TestUpstream) {
    let target = format!("/node:{owner_id}/api/ws/");
    let deadline = Instant::now() + READY_TIMEOUT;
    loop {
        let (status, body) = plain_get(gateway, &target).await;
        if status == 200 {
            return;
        }
        assert!(
            Instant::now() < deadline,
            "functional readiness probe timed out (last status {status} {body}, plain requests {})",
            upstream.plain_request_count()
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

async fn plain_get(gateway: SocketAddr, target: &str) -> (u16, String) {
    let raw = format!("GET {target} HTTP/1.1\r\nHost: gateway.test\r\nConnection: close\r\n\r\n");
    let Ok(mut stream) = TcpStream::connect(gateway).await else {
        return (0, String::new());
    };
    if stream.write_all(raw.as_bytes()).await.is_err() {
        return (0, String::new());
    }
    let _ = stream.flush().await;
    let mut response = Vec::new();
    let _ = stream.read_to_end(&mut response).await;
    let text = String::from_utf8_lossy(&response).into_owned();
    let (head, body) = text.split_once("\r\n\r\n").unwrap_or((text.as_str(), ""));
    let status = head
        .lines()
        .next()
        .and_then(|line| line.split(' ').nth(1))
        .and_then(|value| value.parse().ok())
        .unwrap_or(0);
    (status, body.to_owned())
}

// ===== tests =====

/// The new→new cell over real daemons and the real russh SSH channel: the
/// entry session negotiates `websocket:1`, the entry sends the `ws:`-form
/// `service.invoke`, the owner admits it with the explicit upgrade
/// confirmation, the client handshake is forwarded, the owner validates the
/// upstream `101`, commits its `101` to the entry, the entry re-validates and
/// commits to the client, and a bounded transparent relay carries fragmented,
/// large, and ping payloads byte-exactly. The plain path on the same pair
/// keeps its old semantics.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn ws_cross_node_full_path_and_relay() {
    let mut nodes = Nodes::start().await;
    let gateway = nodes.gateway();
    nodes
        .entry
        .client()
        .node_alias_set(&nodes.owner_id, "Ws-Owner")
        .expect("assign WebSocket owner alias");
    let target = "/node:ws-owner/api/ws/";

    // Pre-read frame handoff: the handshake and the first frame are written
    // in one segment so the entry hyper server pre-reads the frame beyond the
    // request head and hands it to the relay.
    let mut client = WsClient::connect(gateway, {
        let mut head = ws_handshake(target, WS_KEY, None, &[]);
        head.extend_from_slice(&encode_test_frame(
            true,
            0x1,
            b"pre-read-handoff",
            Some(&[0x55, 0x66, 0x77, 0x88]),
        ));
        head
    })
    .await
    .expect("connect gateway");
    let head = client.read_head().await.expect("101 head");
    assert!(
        head.starts_with("HTTP/1.1 101"),
        "expected the committed 101, got: {head}"
    );
    assert!(
        head.to_ascii_lowercase()
            .contains(&websocket_accept(WS_KEY).to_lowercase()),
        "accept value must match the client key: {head}"
    );
    let (_fin, opcode, payload) = client.read_frame().await.expect("echo frame");
    assert_eq!(opcode, 0x1);
    assert_eq!(payload, b"pre-read-handoff", "pre-read frame must relay");
    assert_eq!(
        nodes.upstream.ws_handshake_count(),
        1,
        "upstream dialed once"
    );

    // Large single frame (128 KiB > the 16 KiB per-direction relay buffer):
    // bounded relay, byte-exact.
    let large: Vec<u8> = (0..128 * 1024).map(|index| (index % 251) as u8).collect();
    client
        .write_frame(true, 0x2, &large)
        .await
        .expect("write large frame");
    let (_fin, opcode, echoed) = client.read_frame().await.expect("large echo");
    assert_eq!(opcode, 0x2);
    assert_eq!(echoed.len(), large.len());
    assert_eq!(echoed, large, "large frame must relay byte-exact");

    // Fragmented message (FIN/continuation transparency across the channel).
    let fragment_size = 32 * 1024;
    let message: Vec<u8> = (0..fragment_size * 4)
        .map(|index| (index % 199) as u8)
        .collect();
    let chunks: Vec<&[u8]> = message.chunks(fragment_size).collect();
    for (index, chunk) in chunks.iter().enumerate() {
        let fin = index == chunks.len() - 1;
        let opcode = if index == 0 { 0x1 } else { 0x0 };
        client
            .write_frame(fin, opcode, chunk)
            .await
            .expect("write fragment");
    }
    let mut reassembled = Vec::new();
    let mut finished = false;
    while !finished {
        let (fin, _opcode, payload) = client.read_frame().await.expect("fragment echo");
        reassembled.extend_from_slice(&payload);
        finished = fin;
    }
    assert_eq!(reassembled, message, "fragmented message must reassemble");

    // Ping transparency (the upstream echoes the ping frame verbatim).
    client
        .write_frame(true, 0x9, b"pg")
        .await
        .expect("write ping");
    let (_fin, opcode, payload) = client.read_frame().await.expect("ping echo");
    assert_eq!(opcode, 0x9);
    assert_eq!(payload, b"pg", "ping must relay transparently");

    // Plain path zero regression on the same WS-capable session pair.
    let (status, body) = plain_get(gateway, target).await;
    assert_eq!(status, 200, "plain path regression: {body}");
    assert!(body.starts_with("echo:/ws/:"), "body: {body}");
    let (status, body) = plain_get(gateway, &format!("/node:{}/api/v1/", nodes.owner_id)).await;
    assert_eq!(status, 200, "plain /v1/ regression: {body}");
    assert!(body.starts_with("echo:/v1/:"), "body: {body}");
}

/// Disconnect and upstream-EOF teardown across the channel: a client
/// disconnect closes the owner-side upstream connection (both ends), and an
/// upstream-initiated close reaches the client as a frame followed by EOF.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn ws_cross_node_disconnect_closes_both_ends() {
    let nodes = Nodes::start().await;
    let gateway = nodes.gateway();
    let target = format!("/node:{}/api/ws/", nodes.owner_id);

    // Client disconnect: after a live echo, dropping the client socket must
    // tear down the owner-side upstream connection (the upstream echo loop
    // observes the peer close).
    let closed_before = nodes.upstream.closed_count();
    {
        let mut client = WsClient::connect(gateway, ws_handshake(&target, WS_KEY, None, &[]))
            .await
            .expect("connect");
        let head = client.read_head().await.expect("101 head");
        assert!(head.starts_with("HTTP/1.1 101"), "101: {head}");
        client
            .write_frame(true, 0x1, b"alive")
            .await
            .expect("write frame");
        let (_fin, _opcode, payload) = client.read_frame().await.expect("echo");
        assert_eq!(payload, b"alive");
        // Drop the client: the relay chain must close the upstream connection.
    }
    let deadline = Instant::now() + Duration::from_secs(8);
    while nodes.upstream.closed_count() == closed_before {
        assert!(
            Instant::now() < deadline,
            "client disconnect did not close the upstream"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    // The admission slot and the service are live again: a new session works.
    let mut client = WsClient::connect(gateway, ws_handshake(&target, WS_KEY, None, &[]))
        .await
        .expect("reconnect");
    let head = client.read_head().await.expect("101 head after disconnect");
    assert!(
        head.starts_with("HTTP/1.1 101"),
        "101 after disconnect: {head}"
    );

    // Upstream-initiated close: the client receives the upstream frame and
    // then EOF (backward teardown across the SSH channel).
    let eof_target = format!("/node:{}/api/wseof/", nodes.owner_id);
    let mut client = WsClient::connect(gateway, ws_handshake(&eof_target, WS_KEY, None, &[]))
        .await
        .expect("connect wseof");
    let head = client.read_head().await.expect("101 head wseof");
    assert!(head.starts_with("HTTP/1.1 101"), "101 wseof: {head}");
    let (_fin, opcode, payload) = client.read_frame().await.expect("upstream frame");
    assert_eq!(opcode, 0x1);
    assert_eq!(payload, b"bye-upstream");
    // The next read must reach EOF (the relay chain tears down on upstream EOF).
    let closed = client.wait_closed(Duration::from_secs(8)).await;
    assert_eq!(
        closed,
        Some(true),
        "upstream EOF must close the client side"
    );
}

/// Owner-side Origin/subprotocol policy enforced before the upstream dial: a
/// denied Origin, a missing Origin, and a `null` Origin are 403 without
/// dialing; the allowed Origin is admitted.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn ws_cross_node_origin_policy() {
    let nodes = Nodes::start().await;
    let gateway = nodes.gateway();
    let target = format!("/node:{}/api/wso/", nodes.owner_id);

    // Denied Origin: 403, never dialed.
    let ws_before = nodes.upstream.ws_handshake_count();
    let mut client = WsClient::connect(
        gateway,
        ws_handshake(&target, WS_KEY, Some("https://evil.example"), &[]),
    )
    .await
    .expect("connect evil");
    let head = client.read_head().await.expect("head evil");
    assert!(
        head.starts_with("HTTP/1.1 403"),
        "denied origin must be 403: {head}"
    );
    assert_eq!(
        nodes.upstream.ws_handshake_count(),
        ws_before,
        "no dial on denial"
    );

    // Missing Origin (the entry forbids it): 403, never dialed.
    let mut client = WsClient::connect(gateway, ws_handshake(&target, WS_KEY, None, &[]))
        .await
        .expect("connect missing origin");
    let head = client.read_head().await.expect("head missing");
    assert!(
        head.starts_with("HTTP/1.1 403"),
        "missing origin must be 403: {head}"
    );

    // `null` Origin: 403, never dialed.
    let mut client = WsClient::connect(gateway, ws_handshake(&target, WS_KEY, Some("null"), &[]))
        .await
        .expect("connect null origin");
    let head = client.read_head().await.expect("head null");
    assert!(
        head.starts_with("HTTP/1.1 403"),
        "null origin must be 403: {head}"
    );
    assert_eq!(
        nodes.upstream.ws_handshake_count(),
        ws_before,
        "no dial on denial"
    );

    // Allowed Origin: 101 and a transparent echo.
    let mut client = WsClient::connect(
        gateway,
        ws_handshake(&target, WS_KEY, Some("https://ok.example"), &[]),
    )
    .await
    .expect("connect allowed");
    let head = client.read_head().await.expect("head allowed");
    assert!(
        head.starts_with("HTTP/1.1 101"),
        "allowed origin must be 101: {head}"
    );
    assert_eq!(
        nodes.upstream.ws_handshake_count(),
        ws_before + 1,
        "dialed once"
    );
    client
        .write_frame(true, 0x1, b"origin-ok")
        .await
        .expect("write frame");
    let (_fin, _opcode, payload) = client.read_frame().await.expect("echo");
    assert_eq!(payload, b"origin-ok");
}

/// Failure mappings over the real channel: an owner entry without a WebSocket
/// policy maps to 501 (the new `not_implemented` reject code), a malformed
/// handshake candidate maps to 400, and a bad upstream `101` maps to 502. None
/// of them degrades to a plain forward or dials the upstream for the failed
/// case.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn ws_cross_node_failure_mappings() {
    let nodes = Nodes::start().await;
    let gateway = nodes.gateway();

    // Owner entry without a WebSocket policy: 501, upstream never dialed.
    let plain_target = format!("/node:{}/api/v1/", nodes.owner_id);
    let mut client = WsClient::connect(gateway, ws_handshake(&plain_target, WS_KEY, None, &[]))
        .await
        .expect("connect no-policy");
    let head = client.read_head().await.expect("head no-policy");
    assert!(
        head.starts_with("HTTP/1.1 501"),
        "owner entry without policy must map to 501: {head}"
    );

    // Malformed handshake candidate (invalid key): 400, no upstream WS dial.
    let ws_target = format!("/node:{}/api/ws/", nodes.owner_id);
    let ws_before = nodes.upstream.ws_handshake_count();
    let mut client = WsClient::connect(
        gateway,
        ws_handshake(&ws_target, "not-a-valid-key!!!", None, &[]),
    )
    .await
    .expect("connect malformed");
    let head = client.read_head().await.expect("head malformed");
    assert!(
        head.starts_with("HTTP/1.1 400"),
        "malformed handshake must be 400: {head}"
    );
    assert_eq!(
        nodes.upstream.ws_handshake_count(),
        ws_before,
        "malformed candidate never dials the upstream"
    );

    // Bad upstream 101 (accept mismatch): 502, never a commit.
    let bad_target = format!("/node:{}/api/bad101/", nodes.owner_id);
    let mut client = WsClient::connect(gateway, ws_handshake(&bad_target, WS_KEY, None, &[]))
        .await
        .expect("connect bad101");
    let head = client.read_head().await.expect("head bad101");
    assert!(
        head.starts_with("HTTP/1.1 502"),
        "bad upstream 101 must map to 502: {head}"
    );
}

/// The owner upstream handshake deadline maps to 504 end to end (the owner's
/// 10 s deadline, re-mapped by the entry). The silent upstream never responds.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn ws_cross_node_upstream_timeout_is_504() {
    let nodes = Nodes::start().await;
    let gateway = nodes.gateway();
    let target = format!("/node:{}/api/slow101/", nodes.owner_id);
    let mut client = WsClient::connect(gateway, ws_handshake(&target, WS_KEY, None, &[]))
        .await
        .expect("connect slow101");
    // The owner handshake deadline is 10 s; allow generous headroom.
    let head = tokio::time::timeout(Duration::from_secs(20), client.read_head())
        .await
        .expect("read head within deadline")
        .expect("head");
    assert!(
        head.starts_with("HTTP/1.1 504"),
        "upstream handshake timeout must map to 504: {head}"
    );
}

/// Revocation closes a live cross-node WebSocket session (裁决 D / lease
/// cancellation): after the owner unlinks the entry and the revocation grace
/// expires, the owner-side session tears down, the client connection closes,
/// and the owner upstream connection is observed closed.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn ws_cross_node_revocation_closes_session() {
    let mut nodes = Nodes::start().await;
    let gateway = nodes.gateway();
    let target = format!("/node:{}/api/ws/", nodes.owner_id);

    let mut client = WsClient::connect(gateway, ws_handshake(&target, WS_KEY, None, &[]))
        .await
        .expect("connect");
    let head = client.read_head().await.expect("101 head");
    assert!(head.starts_with("HTTP/1.1 101"), "101: {head}");
    client
        .write_frame(true, 0x1, b"live")
        .await
        .expect("write frame");
    let (_fin, _opcode, payload) = client.read_frame().await.expect("echo");
    assert_eq!(payload, b"live");

    let closed_before = nodes.upstream.closed_count();
    // The owner unlinks the entry; the revocation grace (default 5 s) then
    // cancels the in-flight WS lease and tears the session down.
    nodes
        .owner
        .client()
        .unlink(&nodes.entry_id, None)
        .expect("unlink");

    // The client connection must close (best-effort Close frame or EOF) and
    // the owner upstream connection must be observed closed.
    let client_closed = client.wait_closed(Duration::from_secs(12)).await;
    assert!(
        client_closed.is_some(),
        "revocation must close the client connection within the grace"
    );
    let deadline = Instant::now() + Duration::from_secs(5);
    while nodes.upstream.closed_count() == closed_before {
        assert!(
            Instant::now() < deadline,
            "revocation did not close the upstream"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

/// Single-direction revocation (reverse edge stays active): the owner revokes
/// only the entry's inbound grant. The live cross-node WebSocket must still be
/// captured by the revocation grace and torn down; the lease cannot be dropped
/// at the 101 handoff just because the reverse relation keeps the session up.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn ws_cross_node_single_direction_revocation_closes_session() {
    let mut nodes = Nodes::start().await;
    let gateway = nodes.gateway();
    let target = format!("/node:{}/api/ws/", nodes.owner_id);

    let mut client = WsClient::connect(gateway, ws_handshake(&target, WS_KEY, None, &[]))
        .await
        .expect("connect");
    let head = client.read_head().await.expect("101 head");
    assert!(head.starts_with("HTTP/1.1 101"), "101: {head}");
    client
        .write_frame(true, 0x1, b"live")
        .await
        .expect("write frame");
    let (_fin, _opcode, payload) = client.read_frame().await.expect("echo");
    assert_eq!(payload, b"live");

    let closed_before = nodes.upstream.closed_count();
    // Revoke only the entry -> owner inbound grant; the owner -> entry reverse
    // edge stays active so the SSH session itself remains up.
    nodes
        .owner
        .client()
        .unlink(&nodes.entry_id, Some("inbound"))
        .expect("unlink inbound");

    let client_closed = client.wait_closed(Duration::from_secs(12)).await;
    assert!(
        client_closed.is_some(),
        "single-direction revocation must close the client within the grace"
    );
    let deadline = Instant::now() + Duration::from_secs(5);
    while nodes.upstream.closed_count() == closed_before {
        assert!(
            Instant::now() < deadline,
            "single-direction revocation did not close the upstream"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

/// 裁决 D (cross-node): a registry commit that disables the service group
/// closes a live cross-node WebSocket session through the shared session
/// table — the client connection closes promptly and the owner upstream
/// connection is observed closed.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn ws_cross_node_service_disable_closes_session() {
    let mut nodes = Nodes::start().await;
    let gateway = nodes.gateway();
    let target = format!("/node:{}/api/ws/", nodes.owner_id);

    let mut client = WsClient::connect(gateway, ws_handshake(&target, WS_KEY, None, &[]))
        .await
        .expect("connect");
    let head = client.read_head().await.expect("101 head");
    assert!(head.starts_with("HTTP/1.1 101"), "101: {head}");
    client
        .write_frame(true, 0x1, b"live")
        .await
        .expect("write frame");
    let (_fin, _opcode, payload) = client.read_frame().await.expect("echo");
    assert_eq!(payload, b"live");

    let closed_before = nodes.upstream.closed_count();
    // Disabling the group is a registry commit: the shared session table
    // closes the live session (no revocation grace involved).
    nodes
        .owner
        .client()
        .service_disable("ws")
        .expect("service_disable");

    // The client must see teardown (best-effort Close frame or EOF) promptly.
    let client_closed = client.wait_closed(Duration::from_secs(8)).await;
    assert!(
        client_closed.is_some(),
        "service disable must close the client connection (裁决 D)"
    );
    let deadline = Instant::now() + Duration::from_secs(5);
    while nodes.upstream.closed_count() == closed_before {
        assert!(
            Instant::now() < deadline,
            "service disable did not close the upstream"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

// ===== https upstream WebSocket fixture (P5 M1 remediation, W0 §6) =====

/// Generates the test trust material for the WS-over-HTTPS cross-node
/// scenario: a self-signed CA (its PEM becomes the owner daemon's
/// `SSL_CERT_FILE` bundle) and a leaf certificate with SAN dns=localhost
/// signed by that CA. The leaf key/chain feed the in-process TLS server.
fn generate_ws_https_material() -> (String, Vec<CertificateDer<'static>>, PrivateKeyDer<'static>) {
    let mut ca_params =
        CertificateParams::new(Vec::<String>::default()).expect("empty SAN list is valid");
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca_params
        .distinguished_name
        .push(DnType::CommonName, "nexcab-ws-https-test-ca");
    ca_params.key_usages.push(KeyUsagePurpose::DigitalSignature);
    ca_params.key_usages.push(KeyUsagePurpose::KeyCertSign);
    ca_params.key_usages.push(KeyUsagePurpose::CrlSign);
    ca_params.not_before = date_time_ymd(2020, 1, 1);
    ca_params.not_after = date_time_ymd(4096, 1, 1);
    let ca_key = KeyPair::generate().expect("CA key generation");
    let ca_cert = ca_params.self_signed(&ca_key).expect("CA self-sign");
    let ca_issuer: Issuer<'static, KeyPair> = Issuer::new(ca_params, ca_key);

    let mut leaf_params =
        CertificateParams::new(Vec::<String>::default()).expect("valid leaf params");
    leaf_params
        .distinguished_name
        .push(DnType::CommonName, "nexcab-ws-https-leaf");
    leaf_params.use_authority_key_identifier_extension = true;
    leaf_params
        .key_usages
        .push(KeyUsagePurpose::DigitalSignature);
    leaf_params
        .extended_key_usages
        .push(ExtendedKeyUsagePurpose::ServerAuth);
    leaf_params
        .subject_alt_names
        .push(SanType::DnsName("localhost".try_into().unwrap()));
    leaf_params.not_before = date_time_ymd(2020, 1, 1);
    leaf_params.not_after = date_time_ymd(4096, 1, 1);
    let leaf_key = KeyPair::generate().expect("leaf key");
    let leaf_cert = leaf_params
        .signed_by(&leaf_key, &ca_issuer)
        .expect("leaf signing");

    (
        ca_cert.pem(),
        vec![CertificateDer::from(leaf_cert.der().to_vec())],
        PrivateKeyDer::try_from(leaf_key.serialize_der()).expect("pkcs8 der"),
    )
}

/// A TLS WebSocket echo upstream on loopback: completes the WebSocket
/// handshake over TLS (standard ALPN `http/1.1` only, like the production
/// https dial) and echoes raw bytes back. Test-only minimal codec; the
/// production owner gateway never parses frames (transparent bounded
/// forwarding).
struct TlsWsUpstream {
    addr: SocketAddr,
    handshakes: Arc<AtomicUsize>,
    shutdown: tokio::sync::watch::Sender<bool>,
    handle: Option<tokio::task::JoinHandle<()>>,
}

impl TlsWsUpstream {
    fn handshakes(&self) -> usize {
        self.handshakes.load(Ordering::SeqCst)
    }

    async fn start(chain: Vec<CertificateDer<'static>>, key: PrivateKeyDer<'static>) -> Self {
        let provider = Arc::new(aws_lc_rs::default_provider());
        let mut server = ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .expect("safe protocol versions")
            .with_no_client_auth()
            .with_single_cert(chain, key)
            .expect("server config");
        server.alpn_protocols = vec![b"http/1.1".to_vec()];
        let acceptor = TlsAcceptor::from(Arc::new(server));
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind TLS ws upstream");
        let addr = listener.local_addr().expect("TLS ws addr");
        let handshakes = Arc::new(AtomicUsize::new(0));
        let (shutdown, mut shutdown_rx) = tokio::sync::watch::channel(false);
        let counter = Arc::clone(&handshakes);
        let handle = tokio::spawn(async move {
            loop {
                if *shutdown_rx.borrow() {
                    break;
                }
                let incoming = tokio::select! {
                    biased;
                    changed = shutdown_rx.changed() => {
                        if changed.is_err() || *shutdown_rx.borrow() {
                            break;
                        }
                        continue;
                    }
                    accepted = listener.accept() => match accepted {
                        Ok((stream, _)) => stream,
                        Err(_) => break,
                    },
                };
                let Ok(mut tls) = acceptor.accept(incoming).await else {
                    continue;
                };
                let counter = Arc::clone(&counter);
                tokio::spawn(async move {
                    // Read the upgrade request head.
                    let mut head = Vec::new();
                    let mut byte = [0u8; 1];
                    while !head.ends_with(b"\r\n\r\n") && head.len() < 64 * 1024 {
                        match tls.read(&mut byte).await {
                            Ok(0) | Err(_) => return,
                            Ok(_) => head.push(byte[0]),
                        }
                    }
                    let text = String::from_utf8_lossy(&head).into_owned();
                    let mut key = None;
                    for line in text.lines() {
                        if let Some((name, value)) = line.split_once(':')
                            && name.trim().eq_ignore_ascii_case("sec-websocket-key")
                        {
                            key = Some(value.trim().to_owned());
                        }
                    }
                    let Some(key) = key else {
                        let _ = tls
                            .write_all(
                                b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                            )
                            .await;
                        let _ = tls.shutdown().await;
                        return;
                    };
                    counter.fetch_add(1, Ordering::SeqCst);
                    let response = format!(
                        "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {}\r\n\r\n",
                        websocket_accept(&key)
                    );
                    if tls.write_all(response.as_bytes()).await.is_err() {
                        return;
                    }
                    let _ = tls.flush().await;
                    // Echo every byte back until the peer closes.
                    let mut buf = [0u8; 4096];
                    loop {
                        match tls.read(&mut buf).await {
                            Ok(0) | Err(_) => break,
                            Ok(count) => {
                                if tls.write_all(&buf[..count]).await.is_err() {
                                    break;
                                }
                                let _ = tls.flush().await;
                            }
                        }
                    }
                    let _ = tls.shutdown().await;
                });
            }
        });
        Self {
            addr,
            handshakes,
            shutdown,
            handle: Some(handle),
        }
    }
}

impl Drop for TlsWsUpstream {
    fn drop(&mut self) {
        let _ = self.shutdown.send(true);
        if let Some(handle) = self.handle.take() {
            handle.abort();
        }
    }
}

/// The cross-node WebSocket upstream on an owner registered with an
/// `https://` upstream dials through the https OS-trust TLS semantics (the
/// owner coordinator's trust pool reads the `SSL_CERT_FILE` bundle the test
/// provisions for the owner daemon process), validates the upstream `101`,
/// and relays bytes transparently over the TLS connection. A plaintext
/// WebSocket upstream on the same daemon pair keeps its old behavior.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn ws_cross_node_https_upstream_uses_os_trust_tls_dial() {
    // 1. Trust material: the CA PEM bundle for the owner daemon plus the
    //    leaf certificate chain/key for the in-process TLS upstream.
    let temp = tempfile::tempdir().expect("tempdir");
    let bundle = temp.path().join("ca.pem");
    let (ca_pem, chain, key) = generate_ws_https_material();
    std::fs::write(&bundle, ca_pem).expect("write trust bundle");
    std::fs::set_permissions(&bundle, std::fs::Permissions::from_mode(0o600))
        .expect("chmod trust bundle");

    // 2. Upstreams: the TLS WebSocket echo upstream (https) and the plain
    //    test upstream (http) on the owner.
    let tls = TlsWsUpstream::start(chain, key).await;
    let plain = start_upstream().await;

    // 3. Two daemons; only the owner gets the trust bundle in its
    //    environment (the entry never dials a WS upstream).
    let owner_home = temp.path().join("owner");
    let entry_home = temp.path().join("entry");
    let owner_port = free_port();
    let entry_port = free_port();
    write_config(&owner_home, owner_port, "passive");
    write_config(&entry_home, entry_port, "active");
    let mut owner = Daemon::spawn_with_ssl_cert_file(
        temp.path().join("run-owner"),
        owner_home.clone(),
        Some(&bundle),
    );
    let mut entry =
        Daemon::spawn_with_ssl_cert_file(temp.path().join("run-entry"), entry_home.clone(), None);
    let owner_id = owner.wait_ready();
    let entry_id = entry.wait_ready();
    assert_eq!(
        owner_id,
        identity_for(&owner_home).node_id(),
        "owner node id"
    );
    assert_eq!(
        entry_id,
        identity_for(&entry_home).node_id(),
        "entry node id"
    );

    // 4. The owner registers a WebSocket-enabled https entry and a
    //    WebSocket-enabled plaintext entry.
    let toml = format!(
        "name = \"WS HTTPS Cross-Node\"\nvisibility = \"shared\"\n\
         [[entries]]\nid = \"tlsws\"\nendpoint_type = \"http_path\"\nendpoint = \"/wstls/\"\n\
         upstream = \"https://localhost:{tls_port}\"\nwebsocket = true\nws_allow_missing_origin = true\n\
         [[entries]]\nid = \"plainws\"\nendpoint_type = \"http_path\"\nendpoint = \"/ws/\"\n\
         upstream = \"http://{plain}\"\nwebsocket = true\nws_allow_missing_origin = true\n",
        tls_port = tls.addr.port(),
        plain = plain.addr,
    );
    owner
        .client()
        .service_add("ws-https", &toml)
        .expect("service_add");

    // 5. Mutual link and functional readiness through the plaintext entry.
    let owner_identity = identity_for(&owner_home);
    let pin = public_key_fingerprint(owner_identity.keypair().public_key());
    let invite = owner.client().invite("mutual", 120).expect("invite");
    let linked = entry
        .client()
        .link(&format!("127.0.0.1:{owner_port}"), &invite.token, &pin)
        .expect("link");
    assert_eq!(linked.state, "committed", "link committed");
    let gateway = entry.gateway_addr();
    wait_functional_ready(gateway, &owner_id, &plain).await;

    // 6. The https WebSocket upstream works end to end over the owner's
    //    OS-trust TLS dial.
    let target = format!("/node:{owner_id}/api/wstls/");
    let mut client = WsClient::connect(gateway, ws_handshake(&target, WS_KEY, None, &[]))
        .await
        .expect("connect gateway");
    let head = client.read_head().await.expect("101 head");
    assert!(
        head.starts_with("HTTP/1.1 101"),
        "expected the committed 101 over the https upstream, got: {head}"
    );
    assert!(
        head.to_ascii_lowercase()
            .contains(&websocket_accept(WS_KEY).to_lowercase()),
        "accept value must match the client key: {head}"
    );
    assert_eq!(tls.handshakes(), 1, "TLS upstream dialed exactly once");
    client
        .write_frame(true, 0x1, b"tls-relay")
        .await
        .expect("write frame");
    let (_fin, opcode, payload) = client.read_frame().await.expect("echo frame");
    assert_eq!(opcode, 0x1);
    assert_eq!(
        payload, b"tls-relay",
        "https upstream relay must be byte-transparent"
    );

    // 7. The plaintext WebSocket upstream on the same pair keeps working.
    let plain_target = format!("/node:{owner_id}/api/ws/");
    let mut plain_client =
        WsClient::connect(gateway, ws_handshake(&plain_target, WS_KEY, None, &[]))
            .await
            .expect("connect gateway (plain)");
    let head = plain_client.read_head().await.expect("101 head (plain)");
    assert!(head.starts_with("HTTP/1.1 101"), "plain 101: {head}");
    plain_client
        .write_frame(true, 0x1, b"plain-relay")
        .await
        .expect("write frame");
    let (_fin, _opcode, payload) = plain_client.read_frame().await.expect("echo (plain)");
    assert_eq!(payload, b"plain-relay");
    assert_eq!(plain.ws_handshake_count(), 1, "plain upstream dialed once");
}
