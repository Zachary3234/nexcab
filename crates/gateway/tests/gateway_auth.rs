//! Integration tests for the shared entry decision and inbound credential
//! authentication (P5 CAB-008/014 access authentication).
//!
//! The frozen contract defaults to no inbound validation on a trusted
//! network; these tests enable the injected credential validator and verify
//! missing/invalid/valid/withdrawn credentials, keep-alive re-validation, the
//! token-to-cookie flow and that credential material never reaches local
//! upstreams, the cross-node channel or error bodies.

use std::io;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use nexcab_core::{EndpointType, RouteSnapshot, ServiceEntry, ServiceGroup, Upstream, Visibility};
use nexcab_gateway::remote::RemoteOpenFuture;
use nexcab_gateway::{
    CredentialOutcome, CredentialValidator, GatewayServer, RemoteNodeRouter, RemoteRouteError,
    RemoteStream, SnapshotProvider,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;
use tokio::time::{Duration as TokioDuration, timeout};

const GOOD_TOKEN: &str = "tok-good-0123456789abcdef";
const WRONG_TOKEN: &str = "tok-wrong";

struct StaticSource {
    snapshot: Arc<RouteSnapshot>,
}

impl SnapshotProvider for StaticSource {
    fn snapshot(&self) -> Arc<RouteSnapshot> {
        Arc::clone(&self.snapshot)
    }
}

/// Config-style credential store; withdrawal removes a token from the active
/// set, mirroring configuration-based credential management.
#[derive(Debug)]
struct TestStore {
    tokens: Mutex<Vec<String>>,
    validations: AtomicUsize,
}

impl TestStore {
    fn new(tokens: &[&str]) -> Self {
        Self {
            tokens: Mutex::new(tokens.iter().map(|token| (*token).to_owned()).collect()),
            validations: AtomicUsize::new(0),
        }
    }

    /// Removes a token from the active set, mirroring removal from config.
    fn withdraw(&self, token: &str) {
        self.tokens
            .lock()
            .expect("tokens lock")
            .retain(|item| item != token);
    }

    fn validations(&self) -> usize {
        self.validations.load(Ordering::SeqCst)
    }
}

impl CredentialValidator for TestStore {
    fn validate(&self, credential: &str) -> CredentialOutcome {
        self.validations.fetch_add(1, Ordering::SeqCst);
        if self
            .tokens
            .lock()
            .expect("tokens lock")
            .iter()
            .any(|token| token == credential)
        {
            CredentialOutcome::Valid
        } else {
            CredentialOutcome::Invalid
        }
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

async fn start_gateway_with_auth(snapshot: RouteSnapshot, store: Arc<TestStore>) -> GatewayGuard {
    start_gateway(snapshot, Some(store)).await
}

async fn start_gateway(snapshot: RouteSnapshot, store: Option<Arc<TestStore>>) -> GatewayGuard {
    let source = Arc::new(StaticSource {
        snapshot: Arc::new(snapshot),
    });
    let mut server = GatewayServer::new(source);
    if let Some(store) = store {
        server = server.with_gateway_auth(store);
    }
    let server = Arc::new(server);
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

fn http_snapshot(upstream: &str) -> RouteSnapshot {
    let groups = vec![ServiceGroup {
        group_id: "group-0".to_owned(),
        name: "Group 0".to_owned(),
        visibility: Visibility::Local,
        enabled: true,
        health_check: None,
        entries: vec![ServiceEntry {
            entry_id: "api".to_owned(),
            name: "Entry api".to_owned(),
            endpoint_type: EndpointType::HttpPath,
            endpoint: Some("/web/".to_owned()),
            upstream: Upstream::parse(upstream, EndpointType::HttpPath, "api")
                .expect("valid upstream"),
            visibility: None,
            auth: false,
            health_check: None,
            ws: None,
        }],
    }];
    RouteSnapshot::build(1, groups).expect("valid snapshot")
}

fn tcp_snapshot(upstream: &str) -> RouteSnapshot {
    let groups = vec![ServiceGroup {
        group_id: "group-0".to_owned(),
        name: "Group 0".to_owned(),
        visibility: Visibility::Local,
        enabled: true,
        health_check: None,
        entries: vec![ServiceEntry {
            entry_id: "tcp-entry".to_owned(),
            name: "Entry tcp".to_owned(),
            endpoint_type: EndpointType::TcpPort,
            endpoint: None,
            upstream: Upstream::parse(upstream, EndpointType::TcpPort, "tcp-entry")
                .expect("valid tcp upstream"),
            visibility: None,
            auth: false,
            health_check: None,
            ws: None,
        }],
    }];
    RouteSnapshot::build(1, groups).expect("valid snapshot")
}

/// Records the raw request heads an upstream receives, for leak assertions.
#[derive(Clone)]
struct RecordingUpstream {
    addr: SocketAddr,
    heads: Arc<Mutex<Vec<String>>>,
    accepts: Arc<AtomicUsize>,
}

impl RecordingUpstream {
    async fn start(response: Vec<u8>) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind upstream");
        let addr = listener.local_addr().expect("upstream addr");
        let heads = Arc::new(Mutex::new(Vec::new()));
        let accepts = Arc::new(AtomicUsize::new(0));
        let (heads_clone, accepts_clone) = (Arc::clone(&heads), Arc::clone(&accepts));
        tokio::spawn(async move {
            loop {
                let Ok((mut stream, _peer)) = listener.accept().await else {
                    break;
                };
                accepts_clone.fetch_add(1, Ordering::SeqCst);
                let heads = Arc::clone(&heads_clone);
                let response = response.clone();
                tokio::spawn(async move {
                    // Read one request head (up to the blank line) and record
                    // the raw bytes, then answer with the fixed response.
                    let mut buffer = Vec::new();
                    let mut temp = [0u8; 4096];
                    loop {
                        match timeout(TokioDuration::from_secs(5), stream.read(&mut temp)).await {
                            Ok(Ok(0)) | Err(_) => break,
                            Ok(Ok(count)) => {
                                buffer.extend_from_slice(&temp[..count]);
                                if buffer.windows(4).any(|window| window == b"\r\n\r\n") {
                                    break;
                                }
                            }
                            Ok(Err(_)) => break,
                        }
                    }
                    heads
                        .lock()
                        .expect("heads lock")
                        .push(String::from_utf8_lossy(&buffer).into_owned());
                    let _ = stream.write_all(&response).await;
                    let _ = stream.flush().await;
                    let _ = stream.shutdown().await;
                });
            }
        });
        Self {
            addr,
            heads,
            accepts,
        }
    }

    fn accepts(&self) -> usize {
        self.accepts.load(Ordering::SeqCst)
    }

    fn recorded_heads(&self) -> Vec<String> {
        self.heads.lock().expect("heads lock").clone()
    }

    fn authority(&self) -> String {
        format!("127.0.0.1:{}", self.addr.port())
    }
}

fn fixed_response(body: &str) -> Vec<u8> {
    format!(
        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    )
    .into_bytes()
}

/// Minimal keep-alive HTTP/1.1 client over one raw connection.
struct RawClient {
    stream: TcpStream,
    buffer: Vec<u8>,
    pos: usize,
}

struct RawResponse {
    status: u16,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

impl RawResponse {
    fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(key, _)| key.eq_ignore_ascii_case(name))
            .map(|(_, value)| value.as_str())
    }
}

impl RawClient {
    async fn connect(addr: SocketAddr) -> Self {
        let stream = TcpStream::connect(addr).await.expect("connect gateway");
        Self {
            stream,
            buffer: Vec::new(),
            pos: 0,
        }
    }

    async fn fill(&mut self) -> io::Result<usize> {
        let mut temp = [0u8; 4096];
        match timeout(TokioDuration::from_secs(5), self.stream.read(&mut temp)).await {
            Ok(Ok(read)) => {
                self.buffer.extend_from_slice(&temp[..read]);
                Ok(read)
            }
            Ok(Err(error)) => Err(error),
            Err(_) => Err(io::Error::new(io::ErrorKind::TimedOut, "read timeout")),
        }
    }

    async fn read_head(&mut self) -> io::Result<RawResponse> {
        loop {
            if let Some(index) = self.buffer[self.pos..]
                .windows(4)
                .position(|window| window == b"\r\n\r\n")
            {
                let end = self.pos + index + 4;
                let head = String::from_utf8_lossy(&self.buffer[self.pos..end]).into_owned();
                self.pos = end;
                let mut lines = head.split("\r\n");
                let status_line = lines.next().expect("status line");
                let status: u16 = status_line
                    .split(' ')
                    .nth(1)
                    .and_then(|value| value.parse().ok())
                    .expect("status code");
                let mut headers = Vec::new();
                for line in lines {
                    if let Some((name, value)) = line.split_once(':') {
                        headers.push((name.to_owned(), value.trim().to_owned()));
                    }
                }
                let content_length = headers
                    .iter()
                    .find(|(name, _)| name.eq_ignore_ascii_case("content-length"))
                    .and_then(|(_, value)| value.parse::<usize>().ok())
                    .unwrap_or(0);
                let mut body = Vec::new();
                while body.len() < content_length {
                    if self.pos >= self.buffer.len() {
                        // Nothing buffered: read more from the wire. On a
                        // keep-alive connection the head and body may already
                        // share one read, so never block while bytes remain.
                        if self.fill().await? == 0 {
                            break;
                        }
                    }
                    let available = self.buffer.len().saturating_sub(self.pos);
                    let take = available.min(content_length - body.len());
                    body.extend_from_slice(&self.buffer[self.pos..self.pos + take]);
                    self.pos += take;
                }
                return Ok(RawResponse {
                    status,
                    headers,
                    body,
                });
            }
            if self.fill().await? == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "connection closed mid-response",
                ));
            }
        }
    }

    async fn request(
        &mut self,
        method: &str,
        target: &str,
        headers: &[(&str, &str)],
        keep_alive: bool,
    ) -> io::Result<RawResponse> {
        let mut request = format!("{method} {target} HTTP/1.1\r\nHost: gateway.test\r\n");
        if keep_alive {
            request.push_str("Connection: keep-alive\r\n");
        } else {
            request.push_str("Connection: close\r\n");
        }
        for (name, value) in headers {
            request.push_str(&format!("{name}: {value}\r\n"));
        }
        request.push_str("\r\n");
        self.stream.write_all(request.as_bytes()).await?;
        self.stream.flush().await?;
        self.read_head().await
    }

    async fn expect_eof(&mut self) {
        // Drain any pending bytes first, then require a clean EOF.
        loop {
            match timeout(
                TokioDuration::from_secs(5),
                self.stream.read(&mut [0u8; 1024]),
            )
            .await
            {
                Ok(Ok(0)) => return,
                Ok(Ok(_)) => continue,
                Ok(Err(_)) => return,
                Err(_) => panic!("connection did not close after rejection"),
            }
        }
    }
}

fn build_request_bytes(
    method: &str,
    target: &str,
    headers: &[(&str, &str)],
    connection: &str,
) -> Vec<u8> {
    let mut request =
        format!("{method} {target} HTTP/1.1\r\nHost: gateway.test\r\nConnection: {connection}\r\n");
    for (name, value) in headers {
        request.push_str(&format!("{name}: {value}\r\n"));
    }
    request.push_str("\r\n");
    request.into_bytes()
}

async fn send_raw(addr: SocketAddr, raw: &[u8]) -> Vec<u8> {
    let mut stream = TcpStream::connect(addr).await.expect("connect gateway");
    stream.write_all(raw).await.expect("write request");
    stream.flush().await.expect("flush request");
    let mut response = Vec::new();
    timeout(
        TokioDuration::from_secs(5),
        stream.read_to_end(&mut response),
    )
    .await
    .expect("response timeout")
    .expect("read response");
    response
}

fn parse_simple_response(raw: &[u8]) -> (u16, Vec<(String, String)>, Vec<u8>) {
    let header_end = raw
        .windows(4)
        .position(|window| window == b"\r\n\r\n")
        .expect("header terminator");
    let head = String::from_utf8_lossy(&raw[..header_end]).into_owned();
    let mut lines = head.split("\r\n");
    let status_line = lines.next().expect("status line");
    let status: u16 = status_line
        .split(' ')
        .nth(1)
        .and_then(|value| value.parse().ok())
        .expect("status code");
    let mut headers = Vec::new();
    for line in lines {
        if let Some((name, value)) = line.split_once(':') {
            headers.push((name.to_owned(), value.trim().to_owned()));
        }
    }
    (status, headers, raw[header_end + 4..].to_vec())
}

fn find_header<'a>(headers: &'a [(String, String)], name: &str) -> Option<&'a str> {
    headers
        .iter()
        .find(|(key, _)| key.eq_ignore_ascii_case(name))
        .map(|(_, value)| value.as_str())
}

/// The unified rejection shape: 401, fixed body, no-store, close.
fn assert_unauthorized_shape(status: u16, headers: &[(String, String)], body: &[u8]) {
    assert_eq!(status, 401, "entry rejection must be 401");
    assert_eq!(
        body, b"unauthorized\n",
        "rejection body is fixed and shape-uniform"
    );
    assert_eq!(
        find_header(headers, "cache-control"),
        Some("no-store"),
        "rejection responses must not be cached"
    );
    assert_eq!(
        find_header(headers, "connection"),
        Some("close"),
        "rejections close the connection"
    );
    assert!(
        find_header(headers, "www-authenticate").is_none(),
        "no challenge scheme is exposed"
    );
}

#[tokio::test]
async fn disabled_auth_preserves_existing_behavior() {
    let upstream = RecordingUpstream::start(fixed_response("ok")).await;
    let snapshot = http_snapshot(&upstream.authority());
    let gateway = start_gateway(snapshot, None).await;

    let raw = send_raw(
        gateway.addr,
        &build_request_bytes("GET", "/api/web/hello", &[], "close"),
    )
    .await;
    let (status, _, body) = parse_simple_response(&raw);
    assert_eq!(status, 200);
    assert_eq!(body, b"ok");
    assert_eq!(upstream.accepts(), 1);
}

#[tokio::test]
async fn missing_credential_rejected_without_upstream_accept() {
    let upstream = RecordingUpstream::start(fixed_response("ok")).await;
    let snapshot = http_snapshot(&upstream.authority());
    let store = Arc::new(TestStore::new(&[GOOD_TOKEN]));
    let gateway = start_gateway_with_auth(snapshot, Arc::clone(&store)).await;

    let raw = send_raw(
        gateway.addr,
        &build_request_bytes("GET", "/api/web/hello", &[], "close"),
    )
    .await;
    let (status, headers, body) = parse_simple_response(&raw);
    assert_unauthorized_shape(status, &headers, &body);
    assert_eq!(
        upstream.accepts(),
        0,
        "rejected requests never dial upstream"
    );
    assert_eq!(store.validations(), 0, "absent credential skips validation");
}

#[tokio::test]
async fn wrong_token_rejected_without_upstream_accept() {
    let upstream = RecordingUpstream::start(fixed_response("ok")).await;
    let snapshot = http_snapshot(&upstream.authority());
    let store = Arc::new(TestStore::new(&[GOOD_TOKEN]));
    let gateway = start_gateway_with_auth(snapshot, Arc::clone(&store)).await;

    let raw = send_raw(
        gateway.addr,
        &build_request_bytes(
            "GET",
            &format!("/api/web/hello?token={WRONG_TOKEN}"),
            &[],
            "close",
        ),
    )
    .await;
    let (status, headers, body) = parse_simple_response(&raw);
    assert_unauthorized_shape(status, &headers, &body);
    assert_eq!(upstream.accepts(), 0);
    assert_eq!(store.validations(), 1);
}

#[tokio::test]
async fn valid_token_seeds_cookie_and_strips_query_upstream() {
    let upstream = RecordingUpstream::start(fixed_response("ok")).await;
    let snapshot = http_snapshot(&upstream.authority());
    let store = Arc::new(TestStore::new(&[GOOD_TOKEN]));
    let gateway = start_gateway_with_auth(snapshot, Arc::clone(&store)).await;

    let raw = send_raw(
        gateway.addr,
        &build_request_bytes(
            "GET",
            &format!("/api/web/hello?token={GOOD_TOKEN}&k=1&k=2"),
            &[],
            "close",
        ),
    )
    .await;
    let (status, headers, body) = parse_simple_response(&raw);
    assert_eq!(status, 200);
    assert_eq!(body, b"ok");
    let set_cookie = find_header(&headers, "set-cookie").expect("gateway session cookie");
    assert!(
        set_cookie.starts_with("nexcab_gateway_token="),
        "cookie name reserved: {set_cookie}"
    );
    assert!(
        set_cookie.contains(GOOD_TOKEN),
        "cookie seeds the credential"
    );
    assert!(set_cookie.contains("Path=/"), "cookie path attribute");
    assert!(set_cookie.contains("HttpOnly"), "cookie HttpOnly attribute");

    // The credential never reaches the business upstream: neither the token
    // value nor the parameter name survives in the forwarded request.
    let heads = upstream.recorded_heads();
    assert_eq!(heads.len(), 1);
    assert!(
        !heads[0].contains(GOOD_TOKEN),
        "credential leaked to upstream: {}",
        heads[0]
    );
    assert!(
        !heads[0].to_lowercase().contains("token="),
        "token parameter leaked to upstream: {}",
        heads[0]
    );
    assert!(
        heads[0].contains("/web/hello?k=1&k=2"),
        "other query parameters preserved verbatim: {}",
        heads[0]
    );
    assert_eq!(upstream.accepts(), 1);
}

#[tokio::test]
async fn validated_token_seeds_cookie_even_on_unmatched_route() {
    let upstream = RecordingUpstream::start(fixed_response("ok")).await;
    let snapshot = http_snapshot(&upstream.authority());
    let store = Arc::new(TestStore::new(&[GOOD_TOKEN]));
    let gateway = start_gateway_with_auth(snapshot, Arc::clone(&store)).await;

    let raw = send_raw(
        gateway.addr,
        &build_request_bytes(
            "GET",
            &format!("/api/unknown?token={GOOD_TOKEN}"),
            &[],
            "close",
        ),
    )
    .await;
    let (status, headers, _) = parse_simple_response(&raw);
    assert_eq!(status, 404);
    assert!(
        find_header(&headers, "set-cookie").is_some_and(|value| value.contains(GOOD_TOKEN)),
        "a validated credential seeds the cookie regardless of routing outcome"
    );
    assert_eq!(upstream.accepts(), 0);
}

#[tokio::test]
async fn cookie_flow_reuses_connection_and_strips_cookie_upstream() {
    let upstream = RecordingUpstream::start(fixed_response("ok")).await;
    let snapshot = http_snapshot(&upstream.authority());
    let store = Arc::new(TestStore::new(&[GOOD_TOKEN]));
    let gateway = start_gateway_with_auth(snapshot, Arc::clone(&store)).await;

    let mut client = RawClient::connect(gateway.addr).await;
    // First connection: query token login.
    let response = client
        .request(
            "GET",
            &format!("/api/web/hello?token={GOOD_TOKEN}&k=1"),
            &[],
            true,
        )
        .await
        .expect("first response");
    assert_eq!(response.status, 200);
    assert!(
        response
            .header("set-cookie")
            .is_some_and(|value| value.contains(GOOD_TOKEN)),
        "first connection seeds the cookie"
    );

    // Same keep-alive connection: the cookie alone authenticates.
    let response = client
        .request(
            "GET",
            "/api/web/second",
            &[(
                "Cookie",
                &format!("session=abc; nexcab_gateway_token={GOOD_TOKEN}"),
            )],
            true,
        )
        .await
        .expect("second response on reused connection");
    assert_eq!(response.status, 200);
    assert!(
        response.header("set-cookie").is_none(),
        "cookie-present requests do not re-seed"
    );

    let heads = upstream.recorded_heads();
    assert_eq!(heads.len(), 2);
    // The gateway cookie is stripped from forwarded headers; the business
    // cookie passes through untouched.
    assert!(
        !heads[1].contains(GOOD_TOKEN),
        "gateway cookie leaked to upstream: {}",
        heads[1]
    );
    assert!(
        !heads[1].to_lowercase().contains("nexcab_gateway_token"),
        "gateway cookie name leaked to upstream: {}",
        heads[1]
    );
    assert!(
        heads[1].contains("session=abc"),
        "business cookie preserved: {}",
        heads[1]
    );
    assert!(
        heads[1].contains("/web/second"),
        "path forwarded: {}",
        heads[1]
    );
    assert_eq!(upstream.accepts(), 2);
}

#[tokio::test]
async fn invalid_cookie_rejected_on_reused_connection() {
    let upstream = RecordingUpstream::start(fixed_response("ok")).await;
    let snapshot = http_snapshot(&upstream.authority());
    let store = Arc::new(TestStore::new(&[GOOD_TOKEN]));
    let gateway = start_gateway_with_auth(snapshot, Arc::clone(&store)).await;

    let mut client = RawClient::connect(gateway.addr).await;
    let response = client
        .request(
            "GET",
            &format!("/api/web/hello?token={GOOD_TOKEN}"),
            &[],
            true,
        )
        .await
        .expect("first response");
    assert_eq!(response.status, 200);

    // Second request on the same connection presents a wrong cookie: the
    // entry decision re-runs per request and rejects before any upstream.
    let response = client
        .request(
            "GET",
            "/api/web/second",
            &[("Cookie", &format!("nexcab_gateway_token={WRONG_TOKEN}"))],
            true,
        )
        .await
        .expect("second response");
    assert_unauthorized_shape(response.status, &response.headers, &response.body);
    assert_eq!(
        upstream.accepts(),
        1,
        "rejected request never dials upstream"
    );

    // The rejection closes the connection: no further request is parsed.
    client.expect_eof().await;
}

#[tokio::test]
async fn withdrawn_credential_rejected_on_reused_connection() {
    let upstream = RecordingUpstream::start(fixed_response("ok")).await;
    let snapshot = http_snapshot(&upstream.authority());
    let store = Arc::new(TestStore::new(&[GOOD_TOKEN]));
    let gateway = start_gateway_with_auth(snapshot, Arc::clone(&store)).await;

    let mut client = RawClient::connect(gateway.addr).await;
    let response = client
        .request(
            "GET",
            &format!("/api/web/hello?token={GOOD_TOKEN}"),
            &[],
            true,
        )
        .await
        .expect("first response");
    assert_eq!(response.status, 200);

    // Withdraw between the two requests on the same keep-alive connection.
    store.withdraw(GOOD_TOKEN);
    let response = client
        .request(
            "GET",
            "/api/web/second",
            &[("Cookie", &format!("nexcab_gateway_token={GOOD_TOKEN}"))],
            true,
        )
        .await
        .expect("second response");
    assert_unauthorized_shape(response.status, &response.headers, &response.body);
    assert_eq!(upstream.accepts(), 1);
    client.expect_eof().await;
}

#[tokio::test]
async fn withdrawn_credential_rejected_on_new_connection() {
    let upstream = RecordingUpstream::start(fixed_response("ok")).await;
    let snapshot = http_snapshot(&upstream.authority());
    let store = Arc::new(TestStore::new(&[GOOD_TOKEN]));
    store.withdraw(GOOD_TOKEN);
    let gateway = start_gateway_with_auth(snapshot, Arc::clone(&store)).await;

    // Withdrawn token via query parameter.
    let raw = send_raw(
        gateway.addr,
        &build_request_bytes(
            "GET",
            &format!("/api/web/hello?token={GOOD_TOKEN}"),
            &[],
            "close",
        ),
    )
    .await;
    let (status, headers, body) = parse_simple_response(&raw);
    assert_unauthorized_shape(status, &headers, &body);

    // Withdrawn credential via cookie.
    let raw = send_raw(
        gateway.addr,
        &build_request_bytes(
            "GET",
            "/api/web/hello",
            &[("Cookie", &format!("nexcab_gateway_token={GOOD_TOKEN}"))],
            "close",
        ),
    )
    .await;
    let (status, headers, body) = parse_simple_response(&raw);
    assert_unauthorized_shape(status, &headers, &body);
    assert_eq!(upstream.accepts(), 0);
}

#[tokio::test]
async fn tcp_redirect_family_gated_before_path_classification() {
    let upstream = RecordingUpstream::start(fixed_response("ok")).await;
    let snapshot = tcp_snapshot(&upstream.authority());
    let store = Arc::new(TestStore::new(&[GOOD_TOKEN]));
    let gateway = start_gateway_with_auth(snapshot, Arc::clone(&store)).await;

    // Without credentials the /tcp/ family rejects uniformly instead of
    // resolving the redirect (no 302/404 leak about entry existence).
    let raw = send_raw(
        gateway.addr,
        &build_request_bytes("GET", "/tcp/tcp-entry", &[], "close"),
    )
    .await;
    let (status, headers, body) = parse_simple_response(&raw);
    assert_unauthorized_shape(status, &headers, &body);

    // With a valid cookie the existing local redirect behavior is preserved.
    let raw = send_raw(
        gateway.addr,
        &build_request_bytes(
            "GET",
            "/tcp/tcp-entry",
            &[("Cookie", &format!("nexcab_gateway_token={GOOD_TOKEN}"))],
            "close",
        ),
    )
    .await;
    let (status, headers, _) = parse_simple_response(&raw);
    assert_eq!(status, 302);
    assert!(
        find_header(&headers, "location")
            .is_some_and(|value| value.starts_with("http://127.0.0.1:")),
        "local redirect preserved: {headers:?}"
    );
}

#[tokio::test]
async fn business_authorization_preserved_and_token_not_leaked() {
    let upstream = RecordingUpstream::start(fixed_response("ok")).await;
    let snapshot = http_snapshot(&upstream.authority());
    let store = Arc::new(TestStore::new(&[GOOD_TOKEN]));
    let gateway = start_gateway_with_auth(snapshot, Arc::clone(&store)).await;

    let raw = send_raw(
        gateway.addr,
        &build_request_bytes(
            "GET",
            &format!("/api/web/hello?token={GOOD_TOKEN}"),
            &[("Authorization", "Bearer business-secret")],
            "close",
        ),
    )
    .await;
    let (status, _, body) = parse_simple_response(&raw);
    assert_eq!(status, 200);
    assert_eq!(body, b"ok");

    let heads = upstream.recorded_heads();
    assert_eq!(heads.len(), 1);
    assert!(
        heads[0].contains("Authorization: Bearer business-secret"),
        "business authentication preserved: {}",
        heads[0]
    );
    assert!(
        !heads[0].contains(GOOD_TOKEN),
        "entry credential leaked to upstream: {}",
        heads[0]
    );
}

#[tokio::test]
async fn malformed_target_keeps_existing_error_without_credentials() {
    let upstream = RecordingUpstream::start(fixed_response("ok")).await;
    let snapshot = http_snapshot(&upstream.authority());
    let store = Arc::new(TestStore::new(&[GOOD_TOKEN]));
    let gateway = start_gateway_with_auth(snapshot, Arc::clone(&store)).await;

    // Bounded target validation precedes the entry decision: a malformed
    // target keeps its existing 400 treatment even without credentials.
    let raw = send_raw(
        gateway.addr,
        &build_request_bytes("GET", "/api/../secret", &[], "close"),
    )
    .await;
    let (status, _, body) = parse_simple_response(&raw);
    assert_eq!(status, 400);
    assert_eq!(body, b"invalid request target\n");
    assert_eq!(upstream.accepts(), 0);
    assert_eq!(store.validations(), 0);
}

#[tokio::test]
async fn head_request_with_valid_cookie_is_forwarded() {
    let upstream = RecordingUpstream::start(fixed_response("ok")).await;
    let snapshot = http_snapshot(&upstream.authority());
    let store = Arc::new(TestStore::new(&[GOOD_TOKEN]));
    let gateway = start_gateway_with_auth(snapshot, Arc::clone(&store)).await;

    let raw = send_raw(
        gateway.addr,
        &build_request_bytes(
            "HEAD",
            "/api/web/hello",
            &[("Cookie", &format!("nexcab_gateway_token={GOOD_TOKEN}"))],
            "close",
        ),
    )
    .await;
    let (status, _, body) = parse_simple_response(&raw);
    assert_eq!(status, 200);
    assert!(body.is_empty(), "HEAD carries no body");
    assert_eq!(upstream.accepts(), 1);
}

/// Mock cross-node router: opens a loopback stream to the recording owner
/// listener so the test observes exactly what the gateway writes to the node
/// channel after admission.
struct MockNodeRouter {
    address: SocketAddr,
}

impl RemoteNodeRouter for MockNodeRouter {
    fn open_service<'a>(
        &'a self,
        _node_ref: &'a str,
        _service_path: &'a str,
    ) -> RemoteOpenFuture<'a> {
        Box::pin(async move {
            let stream = TcpStream::connect(self.address)
                .await
                .map_err(|_| RemoteRouteError::Unavailable)?;
            Ok(Box::new(stream) as Box<dyn RemoteStream>)
        })
    }

    fn open_service_ws<'a>(
        &'a self,
        _node_ref: &'a str,
        _service_path: &'a str,
    ) -> RemoteOpenFuture<'a> {
        // This mock does not provide cross-node WebSocket routing; the
        // entry maps the failure to HTTP 501 without opening a stream.
        Box::pin(async move {
            let result: Result<Box<dyn RemoteStream>, RemoteRouteError> =
                Err(RemoteRouteError::NotImplemented);
            result
        })
    }
}

#[tokio::test]
async fn node_route_query_strips_credential_before_channel() {
    // The recording "owner" listener answers one fixed response.
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind owner listener");
    let owner_addr = listener.local_addr().expect("owner addr");
    let heads = Arc::new(Mutex::new(Vec::new()));
    let heads_for_task = Arc::clone(&heads);
    tokio::spawn(async move {
        let Ok((mut stream, _peer)) = listener.accept().await else {
            return;
        };
        let mut buffer = Vec::new();
        let mut temp = [0u8; 4096];
        loop {
            match timeout(TokioDuration::from_secs(5), stream.read(&mut temp)).await {
                Ok(Ok(0)) | Err(_) => break,
                Ok(Ok(count)) => {
                    buffer.extend_from_slice(&temp[..count]);
                    if buffer.windows(4).any(|window| window == b"\r\n\r\n") {
                        break;
                    }
                }
                Ok(Err(_)) => break,
            }
        }
        heads_for_task
            .lock()
            .expect("heads lock")
            .push(String::from_utf8_lossy(&buffer).into_owned());
        let _ = stream
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
            .await;
        let _ = stream.flush().await;
        let _ = stream.shutdown().await;
    });

    let router = Arc::new(MockNodeRouter {
        address: owner_addr,
    });

    let source = Arc::new(StaticSource {
        snapshot: Arc::new(RouteSnapshot::build(1, Vec::new()).expect("valid snapshot")),
    });
    let store = Arc::new(TestStore::new(&[GOOD_TOKEN]));
    let server = Arc::new(
        GatewayServer::new(source)
            .with_gateway_auth(Arc::clone(&store) as Arc<dyn CredentialValidator>)
            .with_remote_router(router),
    );
    let gateway_listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind gateway");
    let gateway_addr = gateway_listener.local_addr().expect("gateway addr");
    let (shutdown, shutdown_rx) = watch::channel(false);
    tokio::spawn(async move {
        let _ = server.serve_listener(gateway_listener, shutdown_rx).await;
    });

    let raw = send_raw(
        gateway_addr,
        &build_request_bytes(
            "GET",
            &format!("/api/node:node1/svc?token={GOOD_TOKEN}&k=1"),
            &[(
                "Cookie",
                "session=abc; nexcab_gateway_token=stale-old-value",
            )],
            "close",
        ),
    )
    .await;
    let (status, _, body) = parse_simple_response(&raw);
    assert_eq!(status, 200);
    assert_eq!(body, b"ok");

    let recorded = heads.lock().expect("heads lock").clone();
    assert_eq!(recorded.len(), 1, "node channel received one request");
    assert!(
        !recorded[0].contains(GOOD_TOKEN),
        "credential leaked to node channel: {}",
        recorded[0]
    );
    assert!(
        !recorded[0].contains("stale-old-value"),
        "stale gateway cookie leaked to node channel: {}",
        recorded[0]
    );
    assert!(
        recorded[0].contains("GET /svc?k=1 "),
        "node channel target keeps other parameters: {}",
        recorded[0]
    );
    assert!(
        recorded[0].contains("session=abc"),
        "business cookie preserved to node channel: {}",
        recorded[0]
    );
    let _ = shutdown.send(true);
}
