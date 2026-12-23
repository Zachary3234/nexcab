//! Integration tests for `https://` upstreams (P5 contract group C).
//!
//! The gateway dials HTTPS upstreams with the operating-system trust store
//! only. Trust-sensitive cases shape the trust source through the documented
//! `SSL_CERT_FILE` mechanism (read by `rustls-native-certs`), but never from
//! inside the multithreaded test process: mutating the environment there
//! would race other tests that read `TMPDIR` at the libc level. Instead the
//! parent harness prepares a `tempfile::TempDir` trust bundle and re-execs
//! this test binary as an isolated child that sets `SSL_CERT_FILE` (and
//! clears any inherited `SSL_CERT_DIR`) in its own process before running
//! the real production TLS dial path. The parent owns the temporary
//! directory lifecycle; the child is bounded and its exit status plus a
//! completion marker are asserted.
//!
//! Every case asserts the frozen contract: no plaintext downgrade,
//! registered-authority certificate identity, standard ALPN `http/1.1`
//! only, fail-closed trust handling and the existing error mappings.

use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

use nexcab_core::{
    EndpointType, RouteSnapshot, ServiceEntry, ServiceGroup, Upstream, Visibility, WebSocketPolicy,
};
use nexcab_gateway::{GatewayServer, SnapshotProvider, TrustLoader, websocket_accept};
use rcgen::{
    BasicConstraints, Certificate, CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa,
    Issuer, KeyPair, KeyUsagePurpose, SanType, date_time_ymd,
};
use rustls::crypto::aws_lc_rs;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::server::ServerConfig;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;
use tokio_rustls::TlsAcceptor;

/// A generated test CA and its PEM bundle form.
struct TlsTrust {
    ca: Certificate,
    issuer: Issuer<'static, KeyPair>,
}

fn new_ca(label: &str) -> TlsTrust {
    let mut params =
        CertificateParams::new(Vec::<String>::default()).expect("empty SAN list is valid");
    params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    params.distinguished_name.push(DnType::CommonName, label);
    params.key_usages.push(KeyUsagePurpose::DigitalSignature);
    params.key_usages.push(KeyUsagePurpose::KeyCertSign);
    params.key_usages.push(KeyUsagePurpose::CrlSign);
    params.not_before = date_time_ymd(2020, 1, 1);
    params.not_after = date_time_ymd(4096, 1, 1);
    let key = KeyPair::generate().expect("CA key generation");
    let cert = params.self_signed(&key).expect("CA self-sign");
    TlsTrust {
        issuer: Issuer::new(params, key),
        ca: cert,
    }
}

/// Server leaf certificate variants.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Leaf {
    /// SAN dns=localhost, valid, signed by the shared test CA.
    TrustedDns,
    /// SAN ip=127.0.0.1, valid, signed by the shared test CA.
    TrustedIp,
    /// SAN ip=::1, valid, signed by the shared test CA.
    TrustedIpv6,
    /// SAN dns=wrong.test while the route dials `localhost`.
    WrongName,
    /// SAN dns=localhost but expired in 2021.
    Expired,
    /// SAN dns=localhost, valid, but signed by a second CA that is not in
    /// the trust bundle.
    OtherCa,
}

fn sign_leaf(
    leaf: Leaf,
    trust: &TlsTrust,
    other: Option<&TlsTrust>,
) -> (Vec<CertificateDer<'static>>, PrivateKeyDer<'static>) {
    let mut params = CertificateParams::new(Vec::<String>::default()).expect("valid params");
    params
        .distinguished_name
        .push(DnType::CommonName, "nexcab-https-test");
    params.use_authority_key_identifier_extension = true;
    params.key_usages.push(KeyUsagePurpose::DigitalSignature);
    params
        .extended_key_usages
        .push(ExtendedKeyUsagePurpose::ServerAuth);
    match leaf {
        Leaf::TrustedDns | Leaf::Expired | Leaf::OtherCa => {
            params
                .subject_alt_names
                .push(SanType::DnsName("localhost".try_into().unwrap()));
        }
        Leaf::TrustedIp => {
            params
                .subject_alt_names
                .push(SanType::IpAddress(IpAddr::from([127, 0, 0, 1])));
        }
        Leaf::TrustedIpv6 => {
            params
                .subject_alt_names
                .push(SanType::IpAddress(IpAddr::from([
                    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1,
                ])));
        }
        Leaf::WrongName => {
            params
                .subject_alt_names
                .push(SanType::DnsName("wrong.test".try_into().unwrap()));
        }
    }
    match leaf {
        Leaf::Expired => {
            params.not_before = date_time_ymd(2020, 1, 1);
            params.not_after = date_time_ymd(2021, 1, 1);
        }
        _ => {
            params.not_before = date_time_ymd(2020, 1, 1);
            params.not_after = date_time_ymd(4096, 1, 1);
        }
    }
    let key = KeyPair::generate().expect("leaf key");
    let issuer = match leaf {
        Leaf::OtherCa => &other.expect("second CA for OtherCa leaf").issuer,
        _ => &trust.issuer,
    };
    let cert = params.signed_by(&key, issuer).expect("leaf signing");
    (
        vec![CertificateDer::from(cert.der().to_vec())],
        PrivateKeyDer::try_from(key.serialize_der()).expect("pkcs8 der"),
    )
}

/// Response plans, including abnormal termination variants for the
/// truncation and framing-boundary contract cases.
#[derive(Clone)]
enum Plan {
    /// A fixed framing-valid response, closed with TLS close_notify.
    Fixed { status: u16, body: Vec<u8> },
    /// A chunked response emitted chunk by chunk with delays.
    Chunked {
        chunks: Vec<Vec<u8>>,
        delay: Duration,
    },
    /// A complete Content-Length response followed by a bare TCP close
    /// without TLS close_notify: the message is complete but the connection
    /// is not reusable.
    CompleteThenClose { status: u16, body: Vec<u8> },
    /// A head declaring `declared` body bytes while only `written` are
    /// sent, then a bare close: truncated body.
    TruncatedBody {
        status: u16,
        declared: u64,
        written: Vec<u8>,
    },
    /// A chunked head declaring a size larger than the data actually sent,
    /// then a bare close without the terminating chunk: truncated body that
    /// must never be completed by fabrication.
    TruncatedChunked { size: usize, written: Vec<u8> },
    /// The handshake completes and the stream is closed before any response
    /// head is written: the request never reaches a committed response.
    CloseBeforeHead,
}

#[derive(Clone, Debug)]
struct RecordedRequest {
    target: String,
    host: Option<String>,
}

/// A TLS upstream fixture on a loopback address.
struct TlsUpstream {
    addr: SocketAddr,
    requests: Arc<Mutex<Vec<RecordedRequest>>>,
    /// `Some(inner)` after one connection: `inner` is the SNI the client
    /// sent (`None` means no SNI extension).
    last_sni: Arc<Mutex<Option<Option<String>>>>,
    /// The ALPN protocol the server side negotiated for the last
    /// connection (`None` means no negotiation).
    last_alpn: Arc<Mutex<Option<Option<String>>>>,
    shutdown: watch::Sender<bool>,
    handle: Option<tokio::task::JoinHandle<()>>,
}

impl TlsUpstream {
    async fn start(leaf: Leaf, plan: Plan) -> Self {
        Self::start_with(leaf, plan, https_trust(), None, "127.0.0.1").await
    }

    async fn start_with(
        leaf: Leaf,
        plan: Plan,
        trust: &TlsTrust,
        other: Option<&TlsTrust>,
        bind_host: &str,
    ) -> Self {
        let (chain, key) = sign_leaf(leaf, trust, other);
        let provider = Arc::new(aws_lc_rs::default_provider());
        let mut server = ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .expect("safe protocol versions")
            .with_no_client_auth()
            .with_single_cert(chain, key)
            .expect("server config");
        // Offer the standard HTTP/1.1 ALPN protocol identifier only.
        server.alpn_protocols = vec![b"http/1.1".to_vec()];
        let acceptor = TlsAcceptor::from(Arc::new(server));
        let listener = TcpListener::bind((bind_host, 0))
            .await
            .expect("bind TLS upstream");
        let addr = listener.local_addr().expect("TLS upstream addr");
        let requests = Arc::new(Mutex::new(Vec::new()));
        let last_sni = Arc::new(Mutex::new(None));
        let last_alpn = Arc::new(Mutex::new(None));
        let (shutdown, mut shutdown_rx) = watch::channel(false);
        let requests_slot = Arc::clone(&requests);
        let sni_slot = Arc::clone(&last_sni);
        let alpn_slot = Arc::clone(&last_alpn);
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
                let session = tls.get_ref().1;
                *sni_slot.lock().expect("sni slot") =
                    Some(session.server_name().map(str::to_owned));
                *alpn_slot.lock().expect("alpn slot") = Some(
                    session
                        .alpn_protocol()
                        .map(|protocol| String::from_utf8_lossy(protocol).into_owned()),
                );
                if let Plan::CloseBeforeHead = plan {
                    // Close immediately: no request head is read and no
                    // response head is written.
                    drop(tls);
                    continue;
                }
                let Some(recorded) = read_request(&mut tls).await else {
                    continue;
                };
                requests_slot.lock().expect("requests").push(recorded);
                write_plan(&mut tls, &plan).await;
                // The TLS stream drops at the end of this iteration: plans
                // that must not send close_notify simply skip `shutdown`.
            }
        });
        Self {
            addr,
            requests,
            last_sni,
            last_alpn,
            shutdown,
            handle: Some(handle),
        }
    }

    fn port(&self) -> u16 {
        self.addr.port()
    }

    fn request_count(&self) -> usize {
        self.requests.lock().expect("requests").len()
    }

    fn last_request(&self) -> Option<RecordedRequest> {
        self.requests.lock().expect("requests").last().cloned()
    }

    fn last_sni(&self) -> Option<Option<String>> {
        self.last_sni.lock().expect("sni").clone()
    }

    fn last_alpn(&self) -> Option<Option<String>> {
        self.last_alpn.lock().expect("alpn").clone()
    }
}

impl Drop for TlsUpstream {
    fn drop(&mut self) {
        let _ = self.shutdown.send(true);
        if let Some(handle) = self.handle.take() {
            handle.abort();
        }
    }
}

async fn read_request(
    tls: &mut tokio_rustls::server::TlsStream<TcpStream>,
) -> Option<RecordedRequest> {
    let mut head = Vec::new();
    let mut byte = [0u8; 1];
    while !head.ends_with(b"\r\n\r\n") && head.len() < 64 * 1024 {
        match tls.read(&mut byte).await {
            Ok(0) | Err(_) => return None,
            Ok(_) => head.push(byte[0]),
        }
    }
    let text = String::from_utf8_lossy(&head).into_owned();
    let mut lines = text.lines();
    let first = lines.next().unwrap_or_default();
    let target = first.split(' ').nth(1).unwrap_or("").to_owned();
    let mut host = None;
    let mut content_length = 0usize;
    for line in lines {
        if let Some((name, value)) = line.split_once(':') {
            let name = name.trim().to_ascii_lowercase();
            if name == "host" {
                host = Some(value.trim().to_owned());
            } else if name == "content-length" {
                content_length = value.trim().parse().unwrap_or(0);
            }
        }
    }
    if content_length > 0 {
        let mut body = vec![0u8; content_length];
        if tls.read_exact(&mut body).await.is_err() {
            return None;
        }
    }
    Some(RecordedRequest { target, host })
}

async fn write_plan(tls: &mut tokio_rustls::server::TlsStream<TcpStream>, plan: &Plan) {
    match plan {
        Plan::Fixed { status, body } => {
            let head = format!(
                "HTTP/1.1 {status} X\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            );
            let _ = tls.write_all(head.as_bytes()).await;
            let _ = tls.write_all(body).await;
            let _ = tls.flush().await;
            let _ = tls.shutdown().await;
        }
        Plan::Chunked { chunks, delay } => {
            let _ = tls
                .write_all(
                    b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n",
                )
                .await;
            for chunk in chunks {
                let _ = tls
                    .write_all(format!("{:x}\r\n", chunk.len()).as_bytes())
                    .await;
                let _ = tls.write_all(chunk).await;
                let _ = tls.write_all(b"\r\n").await;
                let _ = tls.flush().await;
                if !delay.is_zero() {
                    tokio::time::sleep(*delay).await;
                }
            }
            let _ = tls.write_all(b"0\r\n\r\n").await;
            let _ = tls.shutdown().await;
        }
        Plan::CompleteThenClose { status, body } => {
            // Complete Content-Length message, then a bare TCP close without
            // TLS close_notify: the message stays complete, the connection
            // is simply not reusable.
            let head = format!(
                "HTTP/1.1 {status} X\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            );
            let _ = tls.write_all(head.as_bytes()).await;
            let _ = tls.write_all(body).await;
            let _ = tls.flush().await;
        }
        Plan::TruncatedBody {
            status,
            declared,
            written,
        } => {
            let head = format!(
                "HTTP/1.1 {status} X\r\nContent-Type: text/plain\r\nContent-Length: {declared}\r\nConnection: close\r\n\r\n",
            );
            let _ = tls.write_all(head.as_bytes()).await;
            let _ = tls.write_all(written).await;
            let _ = tls.flush().await;
            // Bare close: the declared body length is never met.
        }
        Plan::TruncatedChunked { size, written } => {
            let _ = tls
                .write_all(
                    b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n",
                )
                .await;
            let _ = tls.write_all(format!("{size:x}\r\n").as_bytes()).await;
            let _ = tls.write_all(written).await;
            let _ = tls.flush().await;
            // Bare close without the terminating chunk: truncated.
        }
        Plan::CloseBeforeHead => {}
    }
}

struct StaticSource {
    snapshot: Arc<RouteSnapshot>,
}

impl SnapshotProvider for StaticSource {
    fn snapshot(&self) -> Arc<RouteSnapshot> {
        Arc::clone(&self.snapshot)
    }
}

/// A snapshot source that can be replaced between requests: new connections
/// must observe the replaced service registration, never a cached identity.
struct MutableSource {
    snapshot: Mutex<Arc<RouteSnapshot>>,
}

impl MutableSource {
    fn new(snapshot: RouteSnapshot) -> Self {
        Self {
            snapshot: Mutex::new(Arc::new(snapshot)),
        }
    }

    fn replace(&self, snapshot: RouteSnapshot) {
        *self.snapshot.lock().expect("snapshot") = Arc::new(snapshot);
    }
}

impl SnapshotProvider for MutableSource {
    fn snapshot(&self) -> Arc<RouteSnapshot> {
        Arc::clone(&self.snapshot.lock().expect("snapshot"))
    }
}

struct GatewayGuard {
    addr: SocketAddr,
    shutdown: watch::Sender<bool>,
}

impl Drop for GatewayGuard {
    fn drop(&mut self) {
        let _ = self.shutdown.send(true);
    }
}

async fn start_gateway(snapshot: RouteSnapshot) -> GatewayGuard {
    start_gateway_with_source(StaticSource {
        snapshot: Arc::new(snapshot),
    })
    .await
}

async fn start_gateway_with_source(source: impl SnapshotProvider + 'static) -> GatewayGuard {
    let server = Arc::new(GatewayServer::new(Arc::new(source)));
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind gateway");
    let addr = listener.local_addr().expect("gateway addr");
    let (shutdown, shutdown_rx) = watch::channel(false);
    tokio::spawn(async move {
        let _ = server.serve_listener(listener, shutdown_rx).await;
    });
    GatewayGuard { addr, shutdown }
}

fn https_snapshot(entry_id: &str, endpoint: &str, upstream: &str) -> RouteSnapshot {
    let groups = vec![ServiceGroup {
        group_id: "https-group".to_owned(),
        name: "HTTPS Group".to_owned(),
        visibility: Visibility::Local,
        enabled: true,
        health_check: None,
        entries: vec![ServiceEntry {
            entry_id: entry_id.to_owned(),
            name: format!("Entry {entry_id}"),
            endpoint_type: EndpointType::HttpPath,
            endpoint: Some(endpoint.to_owned()),
            upstream: Upstream::parse(upstream, EndpointType::HttpPath, entry_id)
                .expect("valid upstream"),
            visibility: None,
            auth: false,
            health_check: None,
            ws: None,
        }],
    }];
    RouteSnapshot::build(1, groups).expect("valid snapshot")
}

/// Sends one raw HTTP/1.1 request and returns status, decoded body and the
/// complete raw response bytes (for message-boundary assertions).
async fn http_get_raw(addr: SocketAddr, target: &str) -> (u16, Vec<u8>, Vec<u8>) {
    let mut stream = TcpStream::connect(addr).await.expect("connect gateway");
    let request =
        format!("GET {target} HTTP/1.1\r\nHost: gateway.test\r\nConnection: close\r\n\r\n");
    stream
        .write_all(request.as_bytes())
        .await
        .expect("write request");
    let mut response = Vec::new();
    stream
        .read_to_end(&mut response)
        .await
        .expect("read response");
    let (head, body) = match response.windows(4).position(|window| window == b"\r\n\r\n") {
        Some(position) => (
            response[..position + 4].to_vec(),
            response[position + 4..].to_vec(),
        ),
        None => (response.clone(), Vec::new()),
    };
    let head_text = String::from_utf8_lossy(&head).into_owned();
    let status = head_text
        .lines()
        .next()
        .and_then(|line| line.split(' ').nth(1))
        .and_then(|code| code.parse().ok())
        .unwrap_or(0);
    let chunked = head_text.lines().any(|line| {
        line.to_ascii_lowercase().starts_with("transfer-encoding:") && line.contains("chunked")
    });
    let body = if chunked { dechunk(&body) } else { body };
    (status, body, response)
}

async fn http_get(addr: SocketAddr, target: &str) -> (u16, Vec<u8>) {
    let (status, body, _) = http_get_raw(addr, target).await;
    (status, body)
}

/// Counts how many HTTP status lines the raw response carries.
fn status_line_count(raw: &[u8]) -> usize {
    raw.windows(8)
        .filter(|window| *window == b"HTTP/1.1")
        .count()
}

/// Decodes a chunked transfer body for assertions.
fn dechunk(body: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut rest = body;
    while let Some(position) = rest.windows(2).position(|window| window == b"\r\n") {
        let size_line = String::from_utf8_lossy(&rest[..position]).into_owned();
        let Ok(size) = usize::from_str_radix(size_line.trim(), 16) else {
            break;
        };
        if size == 0 {
            break;
        }
        let data = &rest[position + 2..];
        let take = data.len().min(size);
        out.extend_from_slice(&data[..take]);
        rest = &data[take..];
        // Skip the chunk-delimiting CRLF.
        if rest.starts_with(b"\r\n") {
            rest = &rest[2..];
        }
    }
    out
}

// ---------------------------------------------------------------------------
// Child-process trust harness (P0-2).
// ---------------------------------------------------------------------------

const CHILD_ENV: &str = "NEXCAB_P5_HTTPS_CHILD";
const SCENARIO_ENV: &str = "NEXCAB_P5_HTTPS_SCENARIO";
const SCENARIO_OK_PREFIX: &str = "NEXCAB_P5_HTTPS_SCENARIO_OK ";
const CHILD_TIMEOUT: Duration = Duration::from_secs(120);

/// The shared test CA for child scenarios: generated once per process that
/// needs it (the `OnceLock` is per-process). Each child generates its own
/// CA and writes its PEM bundle into the parent-provisioned
/// `SSL_CERT_FILE` path; parent and child never share CA key material and
/// each child is self-contained. The parent-side cases (owner pipeline,
/// slow trust) likewise generate their own test CA in the parent process.
fn https_trust() -> &'static TlsTrust {
    static TRUST: OnceLock<TlsTrust> = OnceLock::new();
    TRUST.get_or_init(|| new_ca("nexcab-gateway-https-test-ca"))
}

/// Runs one trust-sensitive scenario in an isolated child process of this
/// test binary.
///
/// The parent creates a temporary directory (removed on drop), points
/// `SSL_CERT_FILE` at a bundle path inside it, clears any inherited
/// `SSL_CERT_DIR` and re-execs this binary with `--exact` on the child
/// scenario entry. The child sets up its own environment before any TLS
/// dial, runs the real production trust path and prints a completion
/// marker; any assertion failure inside the child fails the child process
/// and therefore this parent test.
fn run_https_child(scenario: &str) {
    let temp = tempfile::Builder::new()
        .prefix("nexcab-p5-https-")
        .tempdir()
        .expect("child trust temp dir");
    let bundle = temp.path().join("ca.pem");
    let exe = std::env::current_exe().expect("current exe");
    let mut child: Child = Command::new(exe)
        .args([
            "--exact",
            "--nocapture",
            "--test-threads=1",
            "https_child_scenario",
        ])
        .env(CHILD_ENV, "1")
        .env(SCENARIO_ENV, scenario)
        .env("SSL_CERT_FILE", &bundle)
        .env_remove("SSL_CERT_DIR")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn https child");
    // Drain both pipes on a dedicated thread so a chatty child can never
    // deadlock the bounded wait; the pipes close when the child exits.
    use std::io::Read;
    let stdout_pipe = child.stdout.take().expect("child stdout pipe");
    let stderr_pipe = child.stderr.take().expect("child stderr pipe");
    let reader = std::thread::spawn(move || {
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        let _ = stdout_pipe.take(1 << 20).read_to_end(&mut stdout);
        let _ = stderr_pipe.take(1 << 20).read_to_end(&mut stderr);
        (stdout, stderr)
    });
    let status = wait_child_bounded(&mut child, CHILD_TIMEOUT);
    let (stdout, stderr) = reader.join().expect("child pipe reader thread");
    // The temp directory (and the CA bundle inside it) is reclaimed here.
    drop(temp);
    let stdout = String::from_utf8_lossy(&stdout);
    let stderr = String::from_utf8_lossy(&stderr);
    assert!(
        status.success(),
        "https child scenario {scenario} failed (exit {:?}):\n--- stderr ---\n{stderr}",
        status.code()
    );
    assert!(
        stdout.contains(&format!("{SCENARIO_OK_PREFIX}{scenario}")),
        "https child scenario {scenario} did not run to completion:\n{stdout}\n{stderr}"
    );
}

/// Waits for a child process without hanging the harness: polls with a
/// bounded wall-clock budget and kills the child on expiry.
fn wait_child_bounded(child: &mut Child, timeout: Duration) -> std::process::ExitStatus {
    let started = Instant::now();
    loop {
        match child.try_wait() {
            Ok(Some(status)) => return status,
            Ok(None) => {}
            Err(error) => panic!("failed to poll https child: {error}"),
        }
        if started.elapsed() >= timeout {
            let _ = child.kill();
            let _ = child.wait();
            panic!("https child exceeded the {timeout:?} bounded wait");
        }
        std::thread::sleep(Duration::from_millis(20));
    }
}

/// The child scenario entry: runs only inside the isolated child process
/// (marker environment set by the parent) and prints a completion marker.
/// In the parent harness run this test is inert.
#[tokio::test]
async fn https_child_scenario() {
    let Some(scenario) = std::env::var(SCENARIO_ENV).ok() else {
        // Parent harness process: the real cases run in isolated children.
        return;
    };
    assert_eq!(
        std::env::var(CHILD_ENV).as_deref(),
        Ok("1"),
        "scenario environment must only be seen by the child"
    );
    run_child_scenario(&scenario).await;
    println!("{SCENARIO_OK_PREFIX}{scenario}");
}

// ---------------------------------------------------------------------------
// Parent-side cases: each runs its scenario in an isolated child process.
// ---------------------------------------------------------------------------

/// A trusted DNS upstream forwards with the registered authority as Host and
/// preserves the mapped target and query; SNI is the registered DNS name.
#[tokio::test]
async fn https_upstream_trusted_dns_forwards_with_registered_identity() {
    run_https_child("trusted-dns");
}

/// A trusted IP-literal upstream verifies the IP SAN and sends no SNI.
#[tokio::test]
async fn https_upstream_trusted_ip_sends_no_sni() {
    run_https_child("trusted-ip");
}

/// An IPv6 literal upstream verifies the IP SAN, sends no SNI and uses the
/// bracketed authority in the Host header.
#[tokio::test]
async fn https_upstream_ipv6_literal_verifies_ip_san_without_sni() {
    run_https_child("ipv6-literal");
}

/// A certificate whose SAN does not match the registered name fails with
/// 502; identity comes from the registration only.
#[tokio::test]
async fn https_upstream_wrong_name_fails_502() {
    run_https_child("wrong-name");
}

/// An expired certificate fails with 502 and never degrades to plaintext.
#[tokio::test]
async fn https_upstream_expired_certificate_fails_502() {
    run_https_child("expired");
}

/// A certificate from a CA outside the trust store fails with 502.
#[tokio::test]
async fn https_upstream_unknown_ca_fails_502() {
    run_https_child("unknown-ca");
}

/// An `https://` entry pointed at a plaintext HTTP server never falls back
/// to plaintext.
#[tokio::test]
async fn https_upstream_never_falls_back_to_plaintext() {
    run_https_child("no-plaintext-fallback");
}

/// Streaming responses and raw queries survive the TLS upstream unchanged.
#[tokio::test]
async fn https_upstream_streams_chunked_response_and_preserves_query() {
    run_https_child("chunked-stream");
}

/// The local directory never exposes upstream addresses.
#[tokio::test]
async fn https_upstream_is_hidden_from_directory() {
    run_https_child("directory-hidden");
}

/// Plain and HTTPS entries coexist without regression.
#[tokio::test]
async fn https_and_http_entries_coexist_without_regression() {
    run_https_child("mixed-coexist");
}

/// Interoperability with an independently configured standard server that
/// offers the standard `http/1.1` ALPN protocol.
#[tokio::test]
async fn https_upstream_alpn_interoperates_with_standard_server() {
    run_https_child("alpn-interop-standard");
}

/// A complete response followed by a bare close stays complete and is not
/// reused; exactly one status line reaches the wire.
#[tokio::test]
async fn https_upstream_complete_response_without_close_notify_stays_complete() {
    run_https_child("close-after-complete");
}

/// A Content-Length body that is never fully sent is truncated, never
/// fabricated and never followed by a second status line.
#[tokio::test]
async fn https_upstream_truncated_content_length_is_not_completed() {
    run_https_child("truncated-content-length");
}

/// A chunked body missing its terminating chunk is truncated, never
/// fabricated.
#[tokio::test]
async fn https_upstream_truncated_chunked_is_not_completed() {
    run_https_child("truncated-chunked");
}

/// An upstream that closes before committing a response head produces the
/// generic 502 without leaking upstream details.
#[tokio::test]
async fn https_upstream_close_before_head_is_generic_502() {
    run_https_child("close-before-head");
}

/// An empty trust bundle fails closed on the next connection.
#[tokio::test]
async fn https_upstream_empty_trust_root_fails_closed() {
    run_https_child("root-empty");
}

/// An unreadable trust source (missing bundle) fails closed.
#[tokio::test]
async fn https_upstream_missing_trust_source_fails_closed() {
    run_https_child("root-missing");
}

/// Trust-root rotation, corruption and restoration are observed by the very
/// next connection.
#[tokio::test]
async fn https_upstream_trust_root_rotation_is_observed_by_next_dial() {
    run_https_child("root-rotation");
}

/// New connections use the replaced service registration identity.
#[tokio::test]
async fn https_upstream_replaced_registration_is_used_by_new_connections() {
    run_https_child("replaced-config");
}

/// The bundle path the parent provisioned for this child.
fn child_bundle_path() -> PathBuf {
    std::env::var("SSL_CERT_FILE")
        .expect("child SSL_CERT_FILE")
        .into()
}

fn write_bundle(contents: &str) {
    std::fs::write(child_bundle_path(), contents).expect("write trust bundle");
}

async fn run_child_scenario(scenario: &str) {
    match scenario {
        "trusted-dns" => scenario_trusted_dns().await,
        "trusted-ip" => scenario_trusted_ip().await,
        "ipv6-literal" => scenario_ipv6_literal().await,
        "wrong-name" => scenario_wrong_name().await,
        "expired" => scenario_expired().await,
        "unknown-ca" => scenario_unknown_ca().await,
        "no-plaintext-fallback" => scenario_no_plaintext_fallback().await,
        "chunked-stream" => scenario_chunked_stream().await,
        "directory-hidden" => scenario_directory_hidden().await,
        "mixed-coexist" => scenario_mixed_coexist().await,
        "alpn-interop-standard" => scenario_alpn_interop_standard().await,
        "close-after-complete" => scenario_close_after_complete().await,
        "truncated-content-length" => scenario_truncated_content_length().await,
        "truncated-chunked" => scenario_truncated_chunked().await,
        "close-before-head" => scenario_close_before_head().await,
        "root-empty" => scenario_root_empty().await,
        "root-missing" => scenario_root_missing().await,
        "root-rotation" => scenario_root_rotation().await,
        "replaced-config" => scenario_replaced_config().await,
        "ws-https-upstream" => scenario_ws_https_upstream().await,
        "ws-https-untrusted-fails-502" => scenario_ws_https_untrusted().await,
        other => panic!("unknown https child scenario: {other}"),
    }
}

// ---------------------------------------------------------------------------
// WebSocket over an `https://` upstream (P5 M1 remediation, W0 §6).
//
// The WebSocket upstream dial reuses the https dial semantics: an entry
// registered with an `https://` upstream dials through the same
// `connect_https_upstream` OS-trust TLS path (fresh trust snapshot per dial,
// registered-authority identity, ALPN `http/1.1` only, never a plaintext
// downgrade). These scenarios run in isolated children so the trust bundle
// is the real `SSL_CERT_FILE` source the production dial reads.
// ---------------------------------------------------------------------------

/// A TLS upstream that completes the WebSocket handshake and echoes raw
/// bytes back. Test-only minimal codec: it reads the request head, answers
/// `101` with `base64(sha1(key||GUID))` and relays bytes verbatim; the
/// production gateway never parses frames here (transparent forwarding).
struct WsTlsUpstream {
    addr: SocketAddr,
    handshakes: Arc<AtomicUsize>,
    shutdown: watch::Sender<bool>,
    handle: Option<tokio::task::JoinHandle<()>>,
}

impl WsTlsUpstream {
    async fn start(leaf: Leaf, trust: &TlsTrust, other: Option<&TlsTrust>) -> Self {
        let (chain, key) = sign_leaf(leaf, trust, other);
        let provider = Arc::new(aws_lc_rs::default_provider());
        let mut server = ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .expect("safe protocol versions")
            .with_no_client_auth()
            .with_single_cert(chain, key)
            .expect("server config");
        // Offer the standard HTTP/1.1 ALPN protocol identifier only, like
        // the plain forwarding upstreams.
        server.alpn_protocols = vec![b"http/1.1".to_vec()];
        let acceptor = TlsAcceptor::from(Arc::new(server));
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind ws tls upstream");
        let addr = listener.local_addr().expect("ws tls addr");
        let handshakes = Arc::new(AtomicUsize::new(0));
        let (shutdown, mut shutdown_rx) = watch::channel(false);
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

impl Drop for WsTlsUpstream {
    fn drop(&mut self) {
        let _ = self.shutdown.send(true);
        if let Some(handle) = self.handle.take() {
            handle.abort();
        }
    }
}

/// A snapshot with one WebSocket-enabled entry (missing Origin allowed; the
/// scenario client sends no Origin).
fn ws_https_snapshot(entry_id: &str, endpoint: &str, upstream: &str) -> RouteSnapshot {
    let groups = vec![ServiceGroup {
        group_id: "ws-https-group".to_owned(),
        name: "WS HTTPS Group".to_owned(),
        visibility: Visibility::Local,
        enabled: true,
        health_check: None,
        entries: vec![ServiceEntry {
            entry_id: entry_id.to_owned(),
            name: format!("Entry {entry_id}"),
            endpoint_type: EndpointType::HttpPath,
            endpoint: Some(endpoint.to_owned()),
            upstream: Upstream::parse(upstream, EndpointType::HttpPath, entry_id)
                .expect("valid upstream"),
            visibility: None,
            auth: false,
            health_check: None,
            ws: Some(WebSocketPolicy {
                allowed_origins: Vec::new(),
                allow_missing_origin: true,
                subprotocols: Vec::new(),
            }),
        }],
    }];
    RouteSnapshot::build(1, groups).expect("valid snapshot")
}

/// Sends one raw WebSocket upgrade request through the gateway and returns
/// the response head plus the live stream (positioned after the head).
async fn ws_upgrade_head(addr: SocketAddr, target: &str) -> (String, TcpStream) {
    let mut stream = TcpStream::connect(addr).await.expect("connect gateway");
    let request = format!(
        "GET {target} HTTP/1.1\r\nHost: gateway.test\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: {RFC_KEY}\r\n\r\n"
    );
    stream
        .write_all(request.as_bytes())
        .await
        .expect("write ws handshake");
    let mut head = Vec::new();
    let mut byte = [0u8; 1];
    while !head.ends_with(b"\r\n\r\n") && head.len() < 64 * 1024 {
        match stream.read(&mut byte).await {
            Ok(0) | Err(_) => break,
            Ok(_) => head.push(byte[0]),
        }
    }
    (String::from_utf8_lossy(&head).into_owned(), stream)
}

/// RFC 6455 §1.3 canonical client key for the WS scenarios.
const RFC_KEY: &str = "dGhlIHNhbXBsZSBub25jZQ==";

/// An `https://` WebSocket upstream works end to end through the OS-trust
/// TLS dial: the gateway dials with the https semantics (fresh trust
/// snapshot from the `SSL_CERT_FILE` bundle, registered-authority identity,
/// ALPN `http/1.1`), validates the upstream `101`, commits its own `101` and
/// relays bytes transparently over the TLS connection.
async fn scenario_ws_https_upstream() {
    let trust = https_trust();
    write_bundle(&trust.ca.pem());
    let upstream = WsTlsUpstream::start(Leaf::TrustedDns, trust, None).await;
    let gateway = start_gateway(ws_https_snapshot(
        "rt",
        "/ws/",
        &format!("https://localhost:{}", upstream.addr.port()),
    ))
    .await;

    let (head, mut stream) = ws_upgrade_head(gateway.addr, "/api/ws/").await;
    assert!(
        head.starts_with("HTTP/1.1 101"),
        "expected the committed 101 over the TLS upstream, got: {head}"
    );
    assert!(
        head.to_ascii_lowercase()
            .contains(&websocket_accept(RFC_KEY).to_lowercase()),
        "accept value must match the client key: {head}"
    );
    // Transparent relay over the TLS connection.
    let payload = b"ws-https-relay-payload";
    stream.write_all(payload).await.expect("relay write");
    let mut echoed = vec![0u8; payload.len()];
    stream
        .read_exact(&mut echoed)
        .await
        .expect("relay echo read");
    assert_eq!(echoed, payload, "relay must be byte-transparent");
    assert_eq!(
        upstream.handshakes.load(Ordering::SeqCst),
        1,
        "upstream dialed exactly once"
    );
    drop(stream);
}

/// An `https://` WebSocket upstream whose certificate is outside the trust
/// bundle fails closed with 502: no plaintext downgrade, no handshake bytes
/// ever reach the (wrong-CA) upstream.
async fn scenario_ws_https_untrusted() {
    let trust = https_trust();
    let other = new_ca("nexcab-gateway-https-test-ca-other");
    // The bundle carries only the primary CA; the upstream leaf is signed
    // by the second CA, so the OS-trust verification must fail.
    write_bundle(&trust.ca.pem());
    let upstream = WsTlsUpstream::start(Leaf::OtherCa, trust, Some(&other)).await;
    let gateway = start_gateway(ws_https_snapshot(
        "rt",
        "/ws/",
        &format!("https://localhost:{}", upstream.addr.port()),
    ))
    .await;

    let (head, stream) = ws_upgrade_head(gateway.addr, "/api/ws/").await;
    assert!(
        head.starts_with("HTTP/1.1 502"),
        "untrusted TLS upstream must fail closed with 502, got: {head}"
    );
    assert_eq!(
        upstream.handshakes.load(Ordering::SeqCst),
        0,
        "the untrusted upstream must never receive a handshake"
    );
    drop(stream);
}

// Parent cases: each runs in an isolated child with `SSL_CERT_FILE`.

/// The local WebSocket data plane over an `https://` upstream reuses the
/// https OS-trust TLS dial semantics (W0 §6).
#[tokio::test]
async fn ws_upstream_https_reuses_os_trust_tls_dial() {
    run_https_child("ws-https-upstream");
}

/// An untrusted-certificate `https://` WebSocket upstream fails closed
/// (502); the WS path never downgrades to plaintext.
#[tokio::test]
async fn ws_upstream_https_untrusted_certificate_fails_502() {
    run_https_child("ws-https-untrusted-fails-502");
}

/// A trusted DNS upstream forwards with the registered authority as Host and
/// preserves the mapped target and query; SNI is the registered DNS name.
async fn scenario_trusted_dns() {
    let trust = https_trust();
    write_bundle(&trust.ca.pem());
    let upstream = TlsUpstream::start(
        Leaf::TrustedDns,
        Plan::Fixed {
            status: 200,
            body: b"trusted-dns-ok\n".to_vec(),
        },
    )
    .await;
    let gateway = start_gateway(https_snapshot(
        "api",
        "/https/",
        &format!("https://localhost:{}/v1/", upstream.port()),
    ))
    .await;
    let (status, body) = http_get(gateway.addr, "/api/https/models?k=2&k=1").await;
    assert_eq!(status, 200);
    assert_eq!(body, b"trusted-dns-ok\n");
    let recorded = upstream.last_request().expect("upstream request");
    // Prefix mapping: upstream path `/v1/` + suffix `models` with the raw
    // query appended verbatim.
    assert_eq!(recorded.target, "/v1/models?k=2&k=1");
    // Host is the registered authority, never the initiator's Host header.
    assert_eq!(
        recorded.host.as_deref(),
        Some(format!("localhost:{}", upstream.port()).as_str())
    );
    // SNI carries the registered DNS name.
    assert_eq!(upstream.last_sni(), Some(Some("localhost".to_owned())));
    // The standard ALPN protocol negotiated.
    assert_eq!(upstream.last_alpn(), Some(Some("http/1.1".to_owned())));
}

/// A trusted IP-literal upstream verifies the IP SAN and sends no SNI.
async fn scenario_trusted_ip() {
    let trust = https_trust();
    write_bundle(&trust.ca.pem());
    let upstream = TlsUpstream::start(
        Leaf::TrustedIp,
        Plan::Fixed {
            status: 200,
            body: b"trusted-ip-ok\n".to_vec(),
        },
    )
    .await;
    let gateway = start_gateway(https_snapshot(
        "api",
        "/https/",
        &format!("https://127.0.0.1:{}/", upstream.port()),
    ))
    .await;
    let (status, body) = http_get(gateway.addr, "/api/https/ping").await;
    assert_eq!(status, 200);
    assert_eq!(body, b"trusted-ip-ok\n");
    let recorded = upstream.last_request().expect("upstream request");
    assert_eq!(recorded.target, "/ping");
    assert_eq!(
        recorded.host.as_deref(),
        Some(format!("127.0.0.1:{}", upstream.port()).as_str())
    );
    // IP literals must not send SNI.
    assert_eq!(
        upstream.last_sni(),
        Some(None),
        "IP literal upstream must not send SNI"
    );
}

/// An IPv6 literal upstream verifies the IP SAN, sends no SNI and uses the
/// bracketed authority in the Host header.
async fn scenario_ipv6_literal() {
    let trust = https_trust();
    write_bundle(&trust.ca.pem());
    let upstream = TlsUpstream::start_with(
        Leaf::TrustedIpv6,
        Plan::Fixed {
            status: 200,
            body: b"trusted-ipv6-ok\n".to_vec(),
        },
        https_trust(),
        None,
        "::1",
    )
    .await;
    let gateway = start_gateway(https_snapshot(
        "api",
        "/https/",
        &format!("https://[::1]:{}/", upstream.port()),
    ))
    .await;
    let (status, body) = http_get(gateway.addr, "/api/https/ping").await;
    assert_eq!(status, 200);
    assert_eq!(body, b"trusted-ipv6-ok\n");
    let recorded = upstream.last_request().expect("upstream request");
    assert_eq!(recorded.target, "/ping");
    // Host carries the bracketed IPv6 authority.
    assert_eq!(
        recorded.host.as_deref(),
        Some(format!("[::1]:{}", upstream.port()).as_str())
    );
    assert_eq!(
        upstream.last_sni(),
        Some(None),
        "IPv6 literal upstream must not send SNI"
    );
}

/// A certificate whose SAN does not match the registered name fails with
/// 502; identity comes from the registration only.
async fn scenario_wrong_name() {
    let trust = https_trust();
    write_bundle(&trust.ca.pem());
    let upstream = TlsUpstream::start(
        Leaf::WrongName,
        Plan::Fixed {
            status: 200,
            body: b"wrong-name-must-not-succeed\n".to_vec(),
        },
    )
    .await;
    let gateway = start_gateway(https_snapshot(
        "api",
        "/https/",
        &format!("https://localhost:{}/", upstream.port()),
    ))
    .await;
    let (status, body) = http_get(gateway.addr, "/api/https/ping").await;
    assert_eq!(status, 502);
    assert_eq!(body, b"bad gateway\n");
    assert_eq!(upstream.request_count(), 0);
}

/// An expired certificate fails with 502 and never degrades to plaintext.
async fn scenario_expired() {
    let trust = https_trust();
    write_bundle(&trust.ca.pem());
    let upstream = TlsUpstream::start(
        Leaf::Expired,
        Plan::Fixed {
            status: 200,
            body: b"expired-must-not-succeed\n".to_vec(),
        },
    )
    .await;
    let gateway = start_gateway(https_snapshot(
        "api",
        "/https/",
        &format!("https://localhost:{}/", upstream.port()),
    ))
    .await;
    let (status, body) = http_get(gateway.addr, "/api/https/ping").await;
    assert_eq!(status, 502);
    assert_eq!(body, b"bad gateway\n");
    // The TLS handshake failed before any HTTP request reached the fixture.
    assert_eq!(upstream.request_count(), 0);
}

/// A certificate from a CA outside the trust store fails with 502.
async fn scenario_unknown_ca() {
    let trust = https_trust();
    write_bundle(&trust.ca.pem());
    let other = new_ca("nexcab-gateway-https-test-ca-b");
    let upstream = TlsUpstream::start_with(
        Leaf::OtherCa,
        Plan::Fixed {
            status: 200,
            body: b"unknown-ca-must-not-succeed\n".to_vec(),
        },
        https_trust(),
        Some(&other),
        "127.0.0.1",
    )
    .await;
    let gateway = start_gateway(https_snapshot(
        "api",
        "/https/",
        &format!("https://localhost:{}/", upstream.port()),
    ))
    .await;
    let (status, body) = http_get(gateway.addr, "/api/https/ping").await;
    assert_eq!(status, 502);
    assert_eq!(body, b"bad gateway\n");
    assert_eq!(upstream.request_count(), 0);
}

/// An `https://` entry pointed at a plaintext HTTP server never falls back
/// to plaintext: the TLS handshake fails and the plaintext server sees no
/// valid HTTP request.
async fn scenario_no_plaintext_fallback() {
    let plaintext = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind plaintext server");
    let plaintext_addr = plaintext.local_addr().expect("plaintext addr");
    let plaintext_requests = Arc::new(AtomicUsize::new(0));
    let counter = Arc::clone(&plaintext_requests);
    let plaintext_handle = tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = plaintext.accept().await else {
                break;
            };
            // Count anything that looks like a completed HTTP request, then
            // close so a TLS ClientHello fails the handshake immediately.
            let mut buffer = [0u8; 512];
            if let Ok(read) = stream.read(&mut buffer).await
                && read >= 5
                && (buffer[..5] == *b"GET /" || buffer[..5] == *b"POST /")
            {
                counter.fetch_add(1, Ordering::SeqCst);
            }
            let _ = stream.shutdown().await;
        }
    });
    let gateway = start_gateway(https_snapshot(
        "api",
        "/https/",
        &format!("https://127.0.0.1:{}/", plaintext_addr.port()),
    ))
    .await;
    let (status, body) = http_get(gateway.addr, "/api/https/ping").await;
    assert_eq!(status, 502);
    assert_eq!(body, b"bad gateway\n");
    assert_eq!(
        plaintext_requests.load(Ordering::SeqCst),
        0,
        "no plaintext HTTP request may reach the server"
    );
    plaintext_handle.abort();
}

/// Streaming responses and raw queries survive the TLS upstream unchanged.
async fn scenario_chunked_stream() {
    let trust = https_trust();
    write_bundle(&trust.ca.pem());
    let upstream = TlsUpstream::start(
        Leaf::TrustedDns,
        Plan::Chunked {
            chunks: vec![b"data: one\n".to_vec(), b"data: two\n".to_vec()],
            delay: Duration::from_millis(60),
        },
    )
    .await;
    let gateway = start_gateway(https_snapshot(
        "api",
        "/https/",
        &format!("https://localhost:{}/", upstream.port()),
    ))
    .await;
    let (status, body) = http_get(gateway.addr, "/api/https/events?stream=1&raw=%2Fx").await;
    assert_eq!(status, 200);
    // The gateway streams the de-chunked payload; the upstream chunks are
    // forwarded as chunked framing and decoded here for the assertion.
    assert_eq!(body, b"data: one\ndata: two\n");
    let recorded = upstream.last_request().expect("upstream request");
    // No-path upstream passes the service path through with the raw query.
    assert_eq!(recorded.target, "/events?stream=1&raw=%2Fx");
}

/// The local directory never exposes upstream addresses, including for
/// `https://` entries.
async fn scenario_directory_hidden() {
    let trust = https_trust();
    write_bundle(&trust.ca.pem());
    let upstream = TlsUpstream::start(
        Leaf::TrustedDns,
        Plan::Fixed {
            status: 200,
            body: b"ok\n".to_vec(),
        },
    )
    .await;
    let gateway = start_gateway(https_snapshot(
        "api",
        "/https/",
        &format!("https://localhost:{}/", upstream.port()),
    ))
    .await;
    let (status, body) = http_get(gateway.addr, "/api/directory").await;
    assert_eq!(status, 200);
    let text = String::from_utf8_lossy(&body).into_owned();
    assert!(
        !text.contains("upstream"),
        "directory must not expose upstream"
    );
    assert!(
        !text.contains("localhost"),
        "directory must not expose the upstream host"
    );
    assert!(
        !text.contains(&format!(":{}", upstream.port())),
        "directory must not expose the upstream port"
    );
}

/// Plain `http://` and `https://` entries coexist in one snapshot; the
/// legacy plaintext forwarding is unchanged.
async fn scenario_mixed_coexist() {
    let trust = https_trust();
    write_bundle(&trust.ca.pem());
    let tls_upstream = TlsUpstream::start(
        Leaf::TrustedDns,
        Plan::Fixed {
            status: 200,
            body: b"tls-ok\n".to_vec(),
        },
    )
    .await;
    let plain_listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind plaintext upstream");
    let plain_addr = plain_listener.local_addr().expect("plaintext addr");
    tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = plain_listener.accept().await else {
                break;
            };
            let mut head = Vec::new();
            let mut byte = [0u8; 1];
            while !head.ends_with(b"\r\n\r\n") && head.len() < 8192 {
                match stream.read(&mut byte).await {
                    Ok(0) | Err(_) => break,
                    Ok(_) => head.push(byte[0]),
                }
            }
            let _ = stream
                .write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Length: 8\r\nConnection: close\r\n\r\nplain-ok",
                )
                .await;
            let _ = stream.shutdown().await;
        }
    });
    let groups = vec![ServiceGroup {
        group_id: "mixed".to_owned(),
        name: "Mixed".to_owned(),
        visibility: Visibility::Local,
        enabled: true,
        health_check: None,
        entries: vec![
            ServiceEntry {
                entry_id: "plain".to_owned(),
                name: "Plain".to_owned(),
                endpoint_type: EndpointType::HttpPath,
                endpoint: Some("/plain/".to_owned()),
                upstream: Upstream::parse(
                    &format!("http://127.0.0.1:{}/", plain_addr.port()),
                    EndpointType::HttpPath,
                    "plain",
                )
                .expect("valid plaintext upstream"),
                visibility: None,
                auth: false,
                health_check: None,
                ws: None,
            },
            ServiceEntry {
                entry_id: "secure".to_owned(),
                name: "Secure".to_owned(),
                endpoint_type: EndpointType::HttpPath,
                endpoint: Some("/secure/".to_owned()),
                upstream: Upstream::parse(
                    &format!("https://localhost:{}/", tls_upstream.port()),
                    EndpointType::HttpPath,
                    "secure",
                )
                .expect("valid https upstream"),
                visibility: None,
                auth: false,
                health_check: None,
                ws: None,
            },
        ],
    }];
    let snapshot = RouteSnapshot::build(1, groups).expect("valid snapshot");
    let gateway = start_gateway(snapshot).await;
    let (plain_status, plain_body) = http_get(gateway.addr, "/api/plain/ping").await;
    assert_eq!(plain_status, 200);
    assert_eq!(plain_body, b"plain-ok");
    let (tls_status, tls_body) = http_get(gateway.addr, "/api/secure/ping").await;
    assert_eq!(tls_status, 200);
    assert_eq!(tls_body, b"tls-ok\n");
}

/// Interoperability with an independently configured standard server: the
/// fixture offers only the standard `http/1.1` ALPN protocol and records
/// what the TLS session actually negotiated. The gateway must negotiate
/// `http/1.1` and serve the response.
async fn scenario_alpn_interop_standard() {
    let trust = https_trust();
    write_bundle(&trust.ca.pem());
    let (chain, key) = sign_leaf(Leaf::TrustedDns, https_trust(), None);
    let provider = Arc::new(aws_lc_rs::default_provider());
    let mut server = ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .expect("safe protocol versions")
        .with_no_client_auth()
        .with_single_cert(chain, key)
        .expect("interop server config");
    // Independent standard configuration: the IANA HTTP/1.1 identifier.
    server.alpn_protocols = vec![b"http/1.1".to_vec()];
    let acceptor = TlsAcceptor::from(Arc::new(server));
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind interop server");
    let addr = listener.local_addr().expect("interop addr");
    let negotiated = Arc::new(Mutex::new(None::<String>));
    let negotiated_slot = Arc::clone(&negotiated);
    let handle = tokio::spawn(async move {
        let Ok((stream, _)) = listener.accept().await else {
            return;
        };
        let Ok(mut tls) = acceptor.accept(stream).await else {
            return;
        };
        *negotiated_slot.lock().expect("negotiated") = tls
            .get_ref()
            .1
            .alpn_protocol()
            .map(|protocol| String::from_utf8_lossy(protocol).into_owned());
        let _ = tls
            .write_all(
                b"HTTP/1.1 200 OK\r\nContent-Length: 11\r\nConnection: close\r\n\r\ninterop-ok!",
            )
            .await;
        let _ = tls.shutdown().await;
    });
    let gateway = start_gateway(https_snapshot(
        "api",
        "/https/",
        &format!("https://localhost:{}/", addr.port()),
    ))
    .await;
    let (status, body) = http_get(gateway.addr, "/api/https/ping").await;
    assert_eq!(status, 200);
    assert_eq!(body, b"interop-ok!");
    assert_eq!(
        negotiated.lock().expect("negotiated").as_deref(),
        Some("http/1.1"),
        "the standard ALPN identifier must be the negotiated protocol"
    );
    handle.abort();
}

/// A complete Content-Length response followed by a bare TCP close (no TLS
/// close_notify): the response stays complete and the connection is not
/// reused; exactly one status line is on the wire.
async fn scenario_close_after_complete() {
    let trust = https_trust();
    write_bundle(&trust.ca.pem());
    let upstream = TlsUpstream::start(
        Leaf::TrustedDns,
        Plan::CompleteThenClose {
            status: 200,
            body: b"complete-before-close\n".to_vec(),
        },
    )
    .await;
    let gateway = start_gateway(https_snapshot(
        "api",
        "/https/",
        &format!("https://localhost:{}/", upstream.port()),
    ))
    .await;
    let (status, body, raw) = http_get_raw(gateway.addr, "/api/https/ping").await;
    assert_eq!(status, 200);
    assert_eq!(body, b"complete-before-close\n");
    assert_eq!(
        status_line_count(&raw),
        1,
        "exactly one response status line may exist"
    );
}

/// A head declaring more body bytes than the upstream sends before closing
/// is truncated: the gateway delivers the partial body and closes; it never
/// fabricates the missing bytes and never appends a second status line.
async fn scenario_truncated_content_length() {
    let trust = https_trust();
    write_bundle(&trust.ca.pem());
    let written = b"partial-bytes".to_vec();
    let declared = 40u64;
    let upstream = TlsUpstream::start(
        Leaf::TrustedDns,
        Plan::TruncatedBody {
            status: 200,
            declared,
            written: written.clone(),
        },
    )
    .await;
    let gateway = start_gateway(https_snapshot(
        "api",
        "/https/",
        &format!("https://localhost:{}/", upstream.port()),
    ))
    .await;
    let (status, body, raw) = http_get_raw(gateway.addr, "/api/https/ping").await;
    assert_eq!(status, 200);
    assert!(
        body.len() < declared as usize,
        "truncated body must stay truncated, got {} bytes",
        body.len()
    );
    assert_eq!(body, written, "only the delivered bytes may surface");
    assert_eq!(
        status_line_count(&raw),
        1,
        "no second status line may be appended after truncation"
    );
}

/// A chunked body whose declared chunk is never completed and whose
/// terminating chunk is missing is truncated: the gateway must not complete
/// the message by fabrication.
async fn scenario_truncated_chunked() {
    let trust = https_trust();
    write_bundle(&trust.ca.pem());
    let written = b"half-a-chunk".to_vec();
    let declared_size = 40usize;
    let upstream = TlsUpstream::start(
        Leaf::TrustedDns,
        Plan::TruncatedChunked {
            size: declared_size,
            written: written.clone(),
        },
    )
    .await;
    let gateway = start_gateway(https_snapshot(
        "api",
        "/https/",
        &format!("https://localhost:{}/", upstream.port()),
    ))
    .await;
    let (status, body, raw) = http_get_raw(gateway.addr, "/api/https/ping").await;
    assert_eq!(status, 200);
    assert!(
        body.len() < declared_size,
        "an incomplete chunk must never be delivered as a complete one, got {} bytes",
        body.len()
    );
    assert_eq!(
        status_line_count(&raw),
        1,
        "no second status line may be appended after truncation"
    );
}

/// An upstream that closes before committing any response head produces the
/// generic 502; no upstream address, certificate or internal detail leaks.
async fn scenario_close_before_head() {
    let trust = https_trust();
    write_bundle(&trust.ca.pem());
    let upstream = TlsUpstream::start(Leaf::TrustedDns, Plan::CloseBeforeHead).await;
    let gateway = start_gateway(https_snapshot(
        "api",
        "/https/",
        &format!("https://localhost:{}/", upstream.port()),
    ))
    .await;
    let (status, body, raw) = http_get_raw(gateway.addr, "/api/https/ping").await;
    // The TLS handshake succeeds but no response head is ever committed:
    // the response-validation path answers the generic 502.
    assert_eq!(status, 502);
    assert_eq!(body, b"bad upstream response\n");
    assert_eq!(status_line_count(&raw), 1);
    let text = String::from_utf8_lossy(&raw).into_owned();
    assert!(
        !text.contains("localhost") && !text.contains(&format!(":{}", upstream.port())),
        "the generic error must not leak upstream details"
    );
}

/// An empty trust bundle (no certificates at all) fails closed: the dial is
/// invalid, no HTTP request reaches the upstream and the error stays generic.
async fn scenario_root_empty() {
    // The parent-provisioned bundle path exists but stays empty.
    write_bundle("");
    let trust = https_trust();
    let upstream = TlsUpstream::start(
        Leaf::TrustedDns,
        Plan::Fixed {
            status: 200,
            body: b"must-not-succeed\n".to_vec(),
        },
    )
    .await;
    let gateway = start_gateway(https_snapshot(
        "api",
        "/https/",
        &format!("https://localhost:{}/", upstream.port()),
    ))
    .await;
    let (status, body) = http_get(gateway.addr, "/api/https/ping").await;
    assert_eq!(status, 502);
    assert_eq!(body, b"bad gateway\n");
    assert_eq!(upstream.request_count(), 0);
    // The unused CA reference keeps the fixture honest about signing.
    let _unused = trust;
}

/// A trust bundle path that does not exist (unreadable trust source) fails
/// closed: the dial is invalid and the error stays generic.
async fn scenario_root_missing() {
    // The bundle path was never created by the parent or this child.
    let trust = https_trust();
    let upstream = TlsUpstream::start(
        Leaf::TrustedDns,
        Plan::Fixed {
            status: 200,
            body: b"must-not-succeed\n".to_vec(),
        },
    )
    .await;
    let gateway = start_gateway(https_snapshot(
        "api",
        "/https/",
        &format!("https://localhost:{}/", upstream.port()),
    ))
    .await;
    let (status, body) = http_get(gateway.addr, "/api/https/ping").await;
    assert_eq!(status, 502);
    assert_eq!(body, b"bad gateway\n");
    assert_eq!(upstream.request_count(), 0);
    let _unused = trust;
}

/// Trust-root rotation, corruption and restoration: each change is observed
/// by the very next connection (fresh snapshot per dial), fail-closed while
/// the roots are invalid, and normal service resumes when the usable root
/// set returns.
async fn scenario_root_rotation() {
    let trust = https_trust();
    write_bundle(&trust.ca.pem());
    let upstream = TlsUpstream::start(
        Leaf::TrustedDns,
        Plan::Fixed {
            status: 200,
            body: b"rotation-ok\n".to_vec(),
        },
    )
    .await;
    let gateway = start_gateway(https_snapshot(
        "api",
        "/https/",
        &format!("https://localhost:{}/", upstream.port()),
    ))
    .await;
    // Baseline: the installed CA is trusted.
    let (status, body) = http_get(gateway.addr, "/api/https/ping").await;
    assert_eq!(status, 200);
    assert_eq!(body, b"rotation-ok\n");
    // Rotation to an unrelated CA: the leaf is no longer trusted.
    let other = new_ca("nexcab-gateway-https-rotated-ca");
    write_bundle(&other.ca.pem());
    let (status, body) = http_get(gateway.addr, "/api/https/ping").await;
    assert_eq!(status, 502);
    assert_eq!(body, b"bad gateway\n");
    // Corruption: garbage in the bundle is not a usable root set.
    write_bundle("this is not a PEM bundle\n");
    let (status, body) = http_get(gateway.addr, "/api/https/ping").await;
    assert_eq!(status, 502);
    assert_eq!(body, b"bad gateway\n");
    // Deletion of the bundle file: the trust source is unreadable.
    std::fs::remove_file(child_bundle_path()).expect("remove bundle");
    let (status, body) = http_get(gateway.addr, "/api/https/ping").await;
    assert_eq!(status, 502);
    assert_eq!(body, b"bad gateway\n");
    // Restoration: the next connection succeeds again.
    write_bundle(&trust.ca.pem());
    let (status, body) = http_get(gateway.addr, "/api/https/ping").await;
    assert_eq!(status, 200);
    assert_eq!(body, b"rotation-ok\n");
}

/// New connections use the replaced service registration: the registered
/// identity (Host authority, SNI, upstream target) is never cached across
/// snapshot replacements (non-pool semantics).
async fn scenario_replaced_config() {
    let trust = https_trust();
    write_bundle(&trust.ca.pem());
    let first = TlsUpstream::start(
        Leaf::TrustedDns,
        Plan::Fixed {
            status: 200,
            body: b"first-registration\n".to_vec(),
        },
    )
    .await;
    let second = TlsUpstream::start(
        Leaf::TrustedDns,
        Plan::Fixed {
            status: 200,
            body: b"second-registration\n".to_vec(),
        },
    )
    .await;
    let source = Arc::new(MutableSource::new(https_snapshot(
        "api",
        "/https/",
        &format!("https://localhost:{}/v1/", first.port()),
    )));
    let gateway = start_gateway_with_source(Arc::clone(&source)).await;
    let (status, body) = http_get(gateway.addr, "/api/https/models").await;
    assert_eq!(status, 200);
    assert_eq!(body, b"first-registration\n");
    assert_eq!(
        first.last_request().expect("first request").host.as_deref(),
        Some(format!("localhost:{}", first.port()).as_str())
    );
    // Replace the registration: a new upstream and a different mapped path.
    source.replace(https_snapshot(
        "api",
        "/https/",
        &format!("https://localhost:{}/v2/", second.port()),
    ));
    let (status, body) = http_get(gateway.addr, "/api/https/models").await;
    assert_eq!(status, 200);
    assert_eq!(body, b"second-registration\n");
    let recorded = second.last_request().expect("second request");
    assert_eq!(recorded.target, "/v2/models");
    assert_eq!(
        recorded.host.as_deref(),
        Some(format!("localhost:{}", second.port()).as_str()),
        "the replaced registration identity must be used, not a cached one"
    );
    assert_eq!(
        first.request_count(),
        1,
        "the old registration must not serve new connections"
    );
}

// ---------------------------------------------------------------------------
// In-process regressions (no trust-source shaping required).
// ---------------------------------------------------------------------------

/// Drives one owner-path request through the real
/// `serve_authorized_stream` pipeline (the same pipeline the daemon owner
/// admission uses) and returns the response status.
async fn owner_pipeline_status(
    route: nexcab_gateway::mapping::ServiceRoute,
    policy: nexcab_gateway::OwnerForwardPolicy,
    trust: Arc<TrustLoader>,
) -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind owner channel");
    let addr = listener.local_addr().expect("owner channel addr");
    // Connect the client first: the loopback accept backlog completes the
    // connection even before the server accepts, so the single-threaded
    // runtime never waits for an accept that nothing would trigger.
    let mut client = TcpStream::connect(addr)
        .await
        .expect("owner client connect");
    let (stream, _) = listener.accept().await.expect("owner channel accept");
    let (_stop_tx, stop_rx) = watch::channel(false);
    let handler = move |request: hyper::Request<hyper::body::Incoming>| {
        let route = route.clone();
        let trust = Arc::clone(&trust);
        async move {
            let response =
                nexcab_gateway::forward_owner_request_with_policy(request, route, policy, &trust)
                    .await;
            Ok(response)
        }
    };
    let serving = tokio::spawn(nexcab_gateway::serve_authorized_stream(
        stream, handler, stop_rx,
    ));
    client
        .write_all(b"GET /health HTTP/1.1\r\nHost: owner.test\r\nConnection: close\r\n\r\n")
        .await
        .expect("owner client write");
    let mut raw = Vec::new();
    client
        .read_to_end(&mut raw)
        .await
        .expect("owner client read");
    let head = String::from_utf8_lossy(&raw).into_owned();
    let status = head
        .lines()
        .next()
        .and_then(|line| line.split(' ').nth(1))
        .and_then(|code| code.parse().ok())
        .unwrap_or(0);
    let _ = serving.await;
    status
}

/// The owner path keeps the real cross-node mapping through the production
/// forwarding pipeline: a stalled TLS upstream exhausts the connect deadline
/// and maps to 504, a certificate failure maps to 502.
#[tokio::test]
async fn owner_path_real_tls_failures_map_per_path() {
    let trust = Arc::new(TrustLoader::new());
    let policy = nexcab_gateway::OwnerForwardPolicy {
        connect_timeout: Duration::from_millis(300),
        no_progress_timeout: Duration::from_secs(60),
    };

    // (1) Stalled TLS handshake: TCP connects, no TLS byte ever arrives.
    let stall_listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind stall listener");
    let stall_addr = stall_listener.local_addr().expect("stall addr");
    let held = Arc::new(Mutex::new(Vec::<TcpStream>::new()));
    let held_slot = Arc::clone(&held);
    let acceptor = tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = stall_listener.accept().await else {
                return;
            };
            held_slot.lock().expect("held streams").push(stream);
        }
    });
    let stall_route = nexcab_gateway::mapping::ServiceRoute {
        group_id: "g".to_owned(),
        entry_id: "api".to_owned(),
        entry_name: "API".to_owned(),
        host: "127.0.0.1".to_owned(),
        port: stall_addr.port(),
        authority: format!("127.0.0.1:{}", stall_addr.port()),
        target: "/".to_owned(),
        tls: true,
        ws: None,
    };
    let status = owner_pipeline_status(stall_route, policy, Arc::clone(&trust)).await;
    assert_eq!(
        status, 504,
        "owner path must map the real connect-deadline expiry to 504"
    );
    acceptor.abort();

    // (2) Certificate failure on the real owner forwarding path: the leaf
    // is expired, so verification fails and the owner path maps it to 502.
    let upstream = TlsUpstream::start(
        Leaf::Expired,
        Plan::Fixed {
            status: 200,
            body: b"must-not-succeed\n".to_vec(),
        },
    )
    .await;
    let cert_route = nexcab_gateway::mapping::ServiceRoute {
        group_id: "g".to_owned(),
        entry_id: "api".to_owned(),
        entry_name: "API".to_owned(),
        host: "localhost".to_owned(),
        port: upstream.port(),
        authority: format!("localhost:{}", upstream.port()),
        target: "/".to_owned(),
        tls: true,
        ws: None,
    };
    let status = owner_pipeline_status(
        cert_route,
        nexcab_gateway::OwnerForwardPolicy::default(),
        Arc::clone(&trust),
    )
    .await;
    assert_eq!(
        status, 502,
        "owner path must map a certificate failure to 502"
    );
    assert_eq!(upstream.request_count(), 0);
}

/// Slow trust-loading fixture regressions: the bounded blocking pool keeps
/// the current-thread runtime progressing, consecutive deadline expiries
/// never grow the live load set, late results never handshake or serve a
/// request, and a recovered trust loader restores normal connections.
#[tokio::test(flavor = "current_thread")]
async fn slow_trust_load_is_bounded_and_does_not_block_the_runtime() {
    use nexcab_core::{EndpointType, ServiceEntry, ServiceGroup, Upstream, Visibility};

    let trust_ca = new_ca("nexcab-slow-trust-test-ca");
    let ca_der = trust_ca.ca.der().to_vec();
    let good_config: Arc<rustls::ClientConfig> = Arc::new(build_config_trusting(&ca_der));

    // Trusted TLS upstream plus a plain HTTP upstream on one snapshot. The
    // leaf is signed by the test's own CA, which the injected loaders trust.
    let tls_upstream = TlsUpstream::start_with(
        Leaf::TrustedDns,
        Plan::Fixed {
            status: 200,
            body: b"slow-ok\n".to_vec(),
        },
        &trust_ca,
        None,
        "127.0.0.1",
    )
    .await;
    let plain_listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind plain upstream");
    let plain_addr = plain_listener.local_addr().expect("plain addr");
    tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = plain_listener.accept().await else {
                break;
            };
            let mut head = Vec::new();
            let mut byte = [0u8; 1];
            while !head.ends_with(b"\r\n\r\n") && head.len() < 8192 {
                match stream.read(&mut byte).await {
                    Ok(0) | Err(_) => break,
                    Ok(_) => head.push(byte[0]),
                }
            }
            let _ = stream
                .write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Length: 8\r\nConnection: close\r\n\r\nplain-ok",
                )
                .await;
            let _ = stream.shutdown().await;
        }
    });
    let groups = vec![ServiceGroup {
        group_id: "slow".to_owned(),
        name: "Slow".to_owned(),
        visibility: Visibility::Local,
        enabled: true,
        health_check: None,
        entries: vec![
            ServiceEntry {
                entry_id: "plain".to_owned(),
                name: "Plain".to_owned(),
                endpoint_type: EndpointType::HttpPath,
                endpoint: Some("/plain/".to_owned()),
                upstream: Upstream::parse(
                    &format!("http://127.0.0.1:{}/", plain_addr.port()),
                    EndpointType::HttpPath,
                    "plain",
                )
                .expect("valid plaintext upstream"),
                visibility: None,
                auth: false,
                health_check: None,
                ws: None,
            },
            ServiceEntry {
                entry_id: "secure".to_owned(),
                name: "Secure".to_owned(),
                endpoint_type: EndpointType::HttpPath,
                endpoint: Some("/secure/".to_owned()),
                upstream: Upstream::parse(
                    &format!("https://localhost:{}/", tls_upstream.port()),
                    EndpointType::HttpPath,
                    "secure",
                )
                .expect("valid https upstream"),
                visibility: None,
                auth: false,
                health_check: None,
                ws: None,
            },
        ],
    }];
    let snapshot = RouteSnapshot::build(1, groups).expect("valid snapshot");

    // Shared live/peak counters across the injected loaders.
    let live = Arc::new(AtomicUsize::new(0));
    let peak = Arc::new(AtomicUsize::new(0));

    // Loader A: slow (500 ms) but successful.
    let config_a = Arc::clone(&good_config);
    let live_a = Arc::clone(&live);
    let peak_a = Arc::clone(&peak);
    let loader_a = Arc::new(TrustLoader::with_load_fn(
        2,
        2,
        Arc::new(move || {
            let now_live = live_a.fetch_add(1, Ordering::SeqCst) + 1;
            peak_a.fetch_max(now_live, Ordering::SeqCst);
            std::thread::sleep(Duration::from_millis(500));
            live_a.fetch_sub(1, Ordering::SeqCst);
            Ok(Arc::clone(&config_a))
        }),
    ));
    let server = Arc::new(
        GatewayServer::new(Arc::new(StaticSource {
            snapshot: Arc::new(snapshot),
        }))
        .with_trust_loader(Arc::clone(&loader_a)),
    );
    let gateway_listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind slow gateway");
    let gateway_addr = gateway_listener.local_addr().expect("slow gateway addr");
    let (shutdown, shutdown_rx) = watch::channel(false);
    let serve_task = tokio::spawn(async move {
        let _ = server.serve_listener(gateway_listener, shutdown_rx).await;
    });

    // Timer fixture: ticks keep firing while trust loads block workers.
    let ticks = Arc::new(AtomicUsize::new(0));
    let tick_slot = Arc::clone(&ticks);
    let tick_task = tokio::spawn(async move {
        for _ in 0..100 {
            tokio::time::sleep(Duration::from_millis(10)).await;
            tick_slot.fetch_add(1, Ordering::SeqCst);
        }
    });

    // (a) While a slow HTTPS dial is pending on this runtime, a plain HTTP
    // request still completes and the timer still ticks.
    let pending = {
        let addr = gateway_addr;
        tokio::spawn(async move { http_get(addr, "/api/secure/ping").await })
    };
    tokio::time::sleep(Duration::from_millis(60)).await;
    let (plain_status, plain_body) = http_get(gateway_addr, "/api/plain/ping").await;
    assert_eq!(plain_status, 200);
    assert_eq!(plain_body, b"plain-ok");
    assert!(
        ticks.load(Ordering::SeqCst) > 0,
        "timers must keep running while trust loads block worker slots"
    );
    // Cancellation still executes while a trust load blocks a worker slot:
    // aborting a second pending dial completes the task promptly.
    let cancel_dial = {
        let addr = gateway_addr;
        tokio::spawn(async move { http_get(addr, "/api/secure/ping").await })
    };
    tokio::time::sleep(Duration::from_millis(40)).await;
    cancel_dial.abort();
    let cancel_result = cancel_dial.await;
    let join_error = cancel_result.expect_err("an aborted dial must not complete normally");
    assert!(
        join_error.is_cancelled(),
        "aborting a dial during a slow trust load must complete as cancelled"
    );
    // The local path has a 10 s connect budget; the 500 ms injected load
    // stays inside it, so the dial succeeds.
    let (https_status, https_body) = pending.await.expect("pending dial join");
    assert_eq!(https_status, 200);
    assert_eq!(https_body, b"slow-ok\n");

    // (b) Consecutive deadline expiries against an always-failing slow
    // loader: the owner path maps every expiry to 504, the live load set
    // stays within the pool bound and late results never handshake.
    // Dedicated counters for loader B so the bound assertion measures this
    // pool alone (1 worker slot + 1 queue slot = 2 live jobs maximum).
    let live_b = Arc::new(AtomicUsize::new(0));
    let peak_b = Arc::new(AtomicUsize::new(0));
    let live_b_slot = Arc::clone(&live_b);
    let peak_b_slot = Arc::clone(&peak_b);
    let loader_b = Arc::new(TrustLoader::with_load_fn(
        1,
        1,
        Arc::new(move || {
            let now_live = live_b_slot.fetch_add(1, Ordering::SeqCst) + 1;
            peak_b_slot.fetch_max(now_live, Ordering::SeqCst);
            std::thread::sleep(Duration::from_millis(300));
            live_b_slot.fetch_sub(1, Ordering::SeqCst);
            Err(std::io::Error::other("injected trust load failure"))
        }),
    ));
    let stall_listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind stall listener");
    let stall_addr = stall_listener.local_addr().expect("stall addr");
    let held = Arc::new(Mutex::new(Vec::<TcpStream>::new()));
    let held_slot = Arc::clone(&held);
    let acceptor = tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = stall_listener.accept().await else {
                return;
            };
            held_slot.lock().expect("held streams").push(stream);
        }
    });
    let mut statuses = Vec::new();
    for _ in 0..4 {
        let route = nexcab_gateway::mapping::ServiceRoute {
            group_id: "g".to_owned(),
            entry_id: "api".to_owned(),
            entry_name: "API".to_owned(),
            host: "127.0.0.1".to_owned(),
            port: stall_addr.port(),
            authority: format!("127.0.0.1:{}", stall_addr.port()),
            target: "/".to_owned(),
            tls: true,
            ws: None,
        };
        let status = owner_pipeline_status(
            route,
            nexcab_gateway::OwnerForwardPolicy {
                connect_timeout: Duration::from_millis(120),
                no_progress_timeout: Duration::from_secs(60),
            },
            Arc::clone(&loader_b),
        )
        .await;
        statuses.push(status);
    }
    assert!(
        statuses.iter().all(|status| *status == 504),
        "deadline-bound dials must map to 504 on the owner path: {statuses:?}"
    );
    assert!(
        peak_b.load(Ordering::SeqCst) <= 2,
        "the live load set must stay within the pool bound, peak {}",
        peak_b.load(Ordering::SeqCst)
    );
    // No TLS handshake may have reached the stalled fixture: the held
    // connections carry zero bytes (no ClientHello) because the late trust
    // results are discarded, never used to handshake or send a request.
    let held_streams = std::mem::take(&mut *held.lock().expect("held streams"));
    for mut stream in held_streams {
        let mut probe = [0u8; 1];
        match tokio::time::timeout(Duration::from_millis(150), stream.read(&mut probe)).await {
            // EOF: the failed dial dropped its TCP connection. No TLS byte
            // ever arrived, so a late trust result never drove a handshake.
            Ok(Ok(0)) => {}
            // A ClientHello or any TLS record would mean the late result
            // drove a handshake: that must never happen.
            Ok(Ok(n)) => panic!(
                "a late trust result must never drive a TLS handshake: {n} TLS byte(s) received"
            ),
            // Read error or idle timeout: the connection carried no bytes.
            Ok(Err(_)) | Err(_) => {}
        }
    }
    // Only the part (a) dial reached the trusted fixture.
    assert_eq!(tls_upstream.request_count(), 1);
    acceptor.abort();

    // (c) Recovery: a loader that fails the first two calls and succeeds
    // afterwards restores normal owner-path connections.
    let calls_c = Arc::new(AtomicUsize::new(0));
    let config_c = Arc::clone(&good_config);
    let loader_c = Arc::new(TrustLoader::with_load_fn(
        1,
        1,
        Arc::new(move || {
            let call = calls_c.fetch_add(1, Ordering::SeqCst);
            if call < 2 {
                Err(std::io::Error::other("injected trust load failure"))
            } else {
                Ok(Arc::clone(&config_c))
            }
        }),
    ));
    let recovery_upstream = TlsUpstream::start_with(
        Leaf::TrustedDns,
        Plan::Fixed {
            status: 200,
            body: b"recovered-ok\n".to_vec(),
        },
        &trust_ca,
        None,
        "127.0.0.1",
    )
    .await;
    let recovery_route = nexcab_gateway::mapping::ServiceRoute {
        group_id: "g".to_owned(),
        entry_id: "api".to_owned(),
        entry_name: "API".to_owned(),
        host: "localhost".to_owned(),
        port: recovery_upstream.port(),
        authority: format!("localhost:{}", recovery_upstream.port()),
        target: "/".to_owned(),
        tls: true,
        ws: None,
    };
    let default_policy = nexcab_gateway::OwnerForwardPolicy::default();
    let first = owner_pipeline_status(
        recovery_route.clone(),
        default_policy,
        Arc::clone(&loader_c),
    )
    .await;
    let second = owner_pipeline_status(
        recovery_route.clone(),
        default_policy,
        Arc::clone(&loader_c),
    )
    .await;
    let third = owner_pipeline_status(
        recovery_route.clone(),
        default_policy,
        Arc::clone(&loader_c),
    )
    .await;
    assert_eq!(
        first, 502,
        "a trust load failure (not a deadline) maps to 502"
    );
    assert_eq!(second, 502);
    assert_eq!(
        third, 200,
        "a recovered trust loader must restore normal connections"
    );
    assert_eq!(recovery_upstream.request_count(), 1);

    tick_task.abort();
    shutdown.send(true).ok();
    let _ = serve_task.await;
}

/// Builds a client config trusting exactly one CA DER certificate, used by
/// the injected slow-loader fixture.
fn build_config_trusting(ca_der: &[u8]) -> rustls::ClientConfig {
    let mut roots = rustls::RootCertStore::empty();
    roots
        .add(CertificateDer::from(ca_der.to_vec()))
        .expect("test CA must be parsable");
    let provider = Arc::new(aws_lc_rs::default_provider());
    let mut config = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .expect("safe protocol versions")
        .with_root_certificates(roots)
        .with_no_client_auth();
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    config
}

/// Plain-HTTP paths never enter the trust loader.
#[tokio::test]
async fn plain_upstream_never_enters_the_trust_loader() {
    let calls = Arc::new(AtomicUsize::new(0));
    let counter = Arc::clone(&calls);
    let loader = TrustLoader::with_load_fn(
        1,
        1,
        Arc::new(move || {
            counter.fetch_add(1, Ordering::SeqCst);
            Err(std::io::Error::other("must never run"))
        }),
    );
    let plain_listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind plain upstream");
    let plain_addr = plain_listener.local_addr().expect("plain addr");
    tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = plain_listener.accept().await else {
                break;
            };
            let mut head = Vec::new();
            let mut byte = [0u8; 1];
            while !head.ends_with(b"\r\n\r\n") && head.len() < 8192 {
                match stream.read(&mut byte).await {
                    Ok(0) | Err(_) => break,
                    Ok(_) => head.push(byte[0]),
                }
            }
            let _ = stream
                .write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\nConnection: close\r\n\r\nOK!\n",
                )
                .await;
            let _ = stream.shutdown().await;
        }
    });
    // The counting loader is attached to the serving server; any use of it
    // by a plain-HTTP path would fail the assertion below.
    let server = Arc::new(
        GatewayServer::new(Arc::new(StaticSource {
            snapshot: Arc::new(https_snapshot(
                "api",
                "/plain/",
                &format!("http://127.0.0.1:{}/", plain_addr.port()),
            )),
        }))
        .with_trust_loader(Arc::new(loader)),
    );
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind counting gateway");
    let addr = listener.local_addr().expect("counting gateway addr");
    let (shutdown, shutdown_rx) = watch::channel(false);
    tokio::spawn(async move {
        let _ = server.serve_listener(listener, shutdown_rx).await;
    });
    let (status, body) = http_get(addr, "/api/plain/ping").await;
    assert_eq!(status, 200);
    assert_eq!(body, b"OK!\n");
    assert_eq!(
        calls.load(Ordering::SeqCst),
        0,
        "plain-HTTP dials must never enter the trust loader"
    );
    shutdown.send(true).ok();
}
