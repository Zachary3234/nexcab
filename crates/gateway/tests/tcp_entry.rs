//! Integration tests for the reserved `/tcp/` raw path family: local
//! redirects, remote resolver hooks, shape errors, and the unchanged `/api`
//! routing surface.

use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};

use nexcab_core::{EndpointType, RouteSnapshot, ServiceEntry, ServiceGroup, Upstream, Visibility};
use nexcab_gateway::{
    GatewayServer, SnapshotProvider, TcpEntryResolver, TcpRedirectError, TcpRedirectFuture,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;

struct StaticSource {
    snapshot: Arc<RouteSnapshot>,
}

impl SnapshotProvider for StaticSource {
    fn snapshot(&self) -> Arc<RouteSnapshot> {
        Arc::clone(&self.snapshot)
    }
}

/// Configurable outcome for the mock remote resolver.
#[derive(Clone, Copy, Debug)]
enum TcpOutcome {
    Port(u16),
    NodeNotFound,
    AmbiguousNodeReference,
    Unauthorized,
    NotFound,
    Unavailable,
}

/// Records every `resolve_entry` call and answers with a fixed outcome.
#[derive(Clone)]
struct MockResolver {
    outcome: Arc<Mutex<TcpOutcome>>,
    calls: Arc<Mutex<Vec<(String, String)>>>,
}

impl MockResolver {
    fn new(outcome: TcpOutcome) -> Self {
        Self {
            outcome: Arc::new(Mutex::new(outcome)),
            calls: Arc::new(Mutex::new(Vec::new())),
        }
    }

    fn set_outcome(&self, outcome: TcpOutcome) {
        *self.outcome.lock().expect("outcome lock") = outcome;
    }

    fn calls(&self) -> Vec<(String, String)> {
        self.calls.lock().expect("calls lock").clone()
    }
}

impl TcpEntryResolver for MockResolver {
    fn resolve_entry<'a>(
        &'a self,
        node_ref: &'a str,
        service_id: &'a str,
    ) -> TcpRedirectFuture<'a> {
        self.calls
            .lock()
            .expect("calls lock")
            .push((node_ref.to_owned(), service_id.to_owned()));
        let outcome = *self.outcome.lock().expect("outcome lock");
        Box::pin(async move {
            match outcome {
                TcpOutcome::Port(port) => Ok(port),
                TcpOutcome::NodeNotFound => Err(TcpRedirectError::NodeNotFound),
                TcpOutcome::AmbiguousNodeReference => Err(TcpRedirectError::AmbiguousNodeReference),
                TcpOutcome::Unauthorized => Err(TcpRedirectError::Unauthorized),
                TcpOutcome::NotFound => Err(TcpRedirectError::NotFound),
                TcpOutcome::Unavailable => Err(TcpRedirectError::Unavailable),
            }
        })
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

async fn start_gateway(
    snapshot: RouteSnapshot,
    resolver: Option<Arc<dyn TcpEntryResolver>>,
) -> GatewayGuard {
    let source = Arc::new(StaticSource {
        snapshot: Arc::new(snapshot),
    });
    let mut server = GatewayServer::new(source);
    if let Some(resolver) = resolver {
        server = server.with_tcp_entry_resolver(resolver);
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

/// A listener that only counts accepted connections; its port doubles as a
/// declared TCP upstream so tests can prove redirects never connect.
struct UpstreamCounter {
    port: u16,
    accepts: Arc<AtomicUsize>,
}

impl UpstreamCounter {
    async fn start() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind counter");
        let port = listener.local_addr().expect("counter addr").port();
        let accepts = Arc::new(AtomicUsize::new(0));
        let accepts_clone = Arc::clone(&accepts);
        tokio::spawn(async move {
            loop {
                let Ok((stream, _peer)) = listener.accept().await else {
                    break;
                };
                accepts_clone.fetch_add(1, Ordering::SeqCst);
                drop(stream);
            }
        });
        Self { port, accepts }
    }

    fn upstream(&self) -> String {
        format!("127.0.0.1:{}", self.port)
    }

    fn accepts(&self) -> usize {
        self.accepts.load(Ordering::SeqCst)
    }
}

fn tcp_entry(entry_id: &str, upstream: &str) -> ServiceEntry {
    ServiceEntry {
        ws: None,
        entry_id: entry_id.to_owned(),
        name: format!("Entry {entry_id}"),
        endpoint_type: EndpointType::TcpPort,
        endpoint: None,
        upstream: Upstream::parse(upstream, EndpointType::TcpPort, entry_id)
            .expect("valid tcp upstream"),
        visibility: None,
        auth: false,
        health_check: None,
    }
}

fn http_entry(entry_id: &str, endpoint: &str, upstream: &str) -> ServiceEntry {
    ServiceEntry {
        ws: None,
        entry_id: entry_id.to_owned(),
        name: format!("Entry {entry_id}"),
        endpoint_type: EndpointType::HttpPath,
        endpoint: Some(endpoint.to_owned()),
        upstream: Upstream::parse(upstream, EndpointType::HttpPath, entry_id)
            .expect("valid upstream"),
        visibility: None,
        auth: false,
        health_check: None,
    }
}

fn snapshot(groups: Vec<(&str, bool, Vec<ServiceEntry>)>) -> RouteSnapshot {
    let built = groups
        .into_iter()
        .map(|(group_id, enabled, entries)| ServiceGroup {
            group_id: group_id.to_owned(),
            name: format!("Group {group_id}"),
            visibility: Visibility::Local,
            enabled,
            health_check: None,
            entries,
        })
        .collect();
    RouteSnapshot::build(1, built).expect("valid snapshot")
}

struct HttpResponse {
    status: u16,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

impl HttpResponse {
    fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(key, _)| key.eq_ignore_ascii_case(name))
            .map(|(_, value)| value.as_str())
    }
}

fn build_request(method: &str, target: &str, body: Option<&[u8]>) -> Vec<u8> {
    let mut request =
        format!("{method} {target} HTTP/1.1\r\nHost: gateway.test\r\nConnection: close\r\n");
    if let Some(body) = body {
        request.push_str(&format!("Content-Length: {}\r\n", body.len()));
        request.push_str("\r\n");
        let mut bytes = request.into_bytes();
        bytes.extend_from_slice(body);
        return bytes;
    }
    request.push_str("\r\n");
    request.into_bytes()
}

async fn send_raw(addr: SocketAddr, raw: &[u8]) -> Vec<u8> {
    let mut stream = TcpStream::connect(addr).await.expect("connect gateway");
    stream.write_all(raw).await.expect("write request");
    stream.flush().await.expect("flush request");
    let mut response = Vec::new();
    tokio::time::timeout(
        std::time::Duration::from_secs(5),
        stream.read_to_end(&mut response),
    )
    .await
    .expect("response timeout")
    .expect("read response");
    response
}

fn parse_response(raw: &[u8]) -> HttpResponse {
    let Some(header_end) = raw.windows(4).position(|window| window == b"\r\n\r\n") else {
        panic!(
            "response has no header terminator: {:?}",
            String::from_utf8_lossy(raw)
        );
    };
    let head = std::str::from_utf8(&raw[..header_end]).expect("UTF-8 response head");
    let mut lines = head.split("\r\n");
    let status_line = lines.next().expect("status line");
    assert!(status_line.starts_with("HTTP/1.1 "), "{status_line}");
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
    HttpResponse {
        status,
        headers,
        body: raw[header_end + 4..].to_vec(),
    }
}

async fn send_request(addr: SocketAddr, method: &str, target: &str) -> HttpResponse {
    let raw = send_raw(addr, &build_request(method, target, None)).await;
    parse_response(&raw)
}

#[tokio::test]
async fn local_tcp_redirect_returns_302_with_empty_body_and_close() {
    let counter = UpstreamCounter::start().await;
    let gateway = start_gateway(
        snapshot(vec![(
            "web",
            true,
            vec![tcp_entry("web", &counter.upstream())],
        )]),
        None,
    )
    .await;

    // The query string is ignored; the redirect targets the upstream root.
    let response = send_request(gateway.addr, "GET", "/tcp/web?x=1%zz&y=2").await;
    assert_eq!(response.status, 302);
    let expected_location = format!("http://{}/", counter.upstream());
    assert_eq!(
        response.header("location"),
        Some(expected_location.as_str())
    );
    assert_eq!(response.header("connection"), Some("close"));
    assert!(response.body.is_empty(), "302 body must be empty");

    // A plain request without a query behaves identically.
    let plain = send_request(gateway.addr, "GET", "/tcp/web").await;
    assert_eq!(plain.status, 302);
    assert_eq!(plain.header("location"), Some(expected_location.as_str()));

    // Redirects never connect to the upstream or create any listener.
    assert_eq!(counter.accepts(), 0);
}

#[tokio::test]
async fn local_tcp_redirect_404_for_non_tcp_disabled_and_missing() {
    let counter = UpstreamCounter::start().await;
    let other = UpstreamCounter::start().await;
    let gateway = start_gateway(
        snapshot(vec![
            (
                "web",
                true,
                vec![
                    tcp_entry("web", &counter.upstream()),
                    http_entry("http-entry", "/h/", "127.0.0.1:8080"),
                ],
            ),
            ("off", false, vec![tcp_entry("off-tcp", &other.upstream())]),
        ]),
        None,
    )
    .await;

    // An http_path entry with the requested id is not a TCP redirect.
    let http_target = send_request(gateway.addr, "GET", "/tcp/http-entry").await;
    assert_eq!(http_target.status, 404);
    assert_eq!(http_target.body, b"not found\n");
    assert_eq!(
        http_target.header("content-type"),
        Some("text/plain; charset=utf-8")
    );
    assert_eq!(http_target.header("connection"), Some("close"));

    // Disabled groups and unknown ids are plain 404s.
    for target in ["/tcp/off-tcp", "/tcp/missing", "/tcp/", "/tcp"] {
        let response = send_request(gateway.addr, "GET", target).await;
        assert_eq!(response.status, 404, "unexpected status for {target}");
        assert_eq!(response.body, b"not found\n");
    }
    assert_eq!(counter.accepts(), 0);
    assert_eq!(other.accepts(), 0);
}

#[tokio::test]
async fn local_tcp_redirect_non_get_returns_405_allow_get() {
    let counter = UpstreamCounter::start().await;
    let gateway = start_gateway(
        snapshot(vec![(
            "web",
            true,
            vec![tcp_entry("web", &counter.upstream())],
        )]),
        None,
    )
    .await;

    for (method, target) in [
        ("POST", "/tcp/web"),
        ("POST", "/tcp/"),
        ("DELETE", "/tcp/web"),
    ] {
        let response = send_request(gateway.addr, method, target).await;
        assert_eq!(
            response.status, 405,
            "unexpected status for {method} {target}"
        );
        assert_eq!(response.header("allow"), Some("GET"));
        assert_eq!(
            response.header("content-type"),
            Some("application/json"),
            "reserved 405 response is reused"
        );
        assert_eq!(response.body, b"{\"error\":\"method_not_allowed\"}\n");
        assert_eq!(response.header("connection"), Some("close"));
    }
    // HEAD keeps the 405 head; the gateway response layer suppresses the
    // body for HEAD requests as it does for every other route.
    let head = send_request(gateway.addr, "HEAD", "/node:gpu/tcp/x").await;
    assert_eq!(head.status, 405);
    assert_eq!(head.header("allow"), Some("GET"));
    assert!(head.body.is_empty());
    assert_eq!(counter.accepts(), 0);
}

#[tokio::test]
async fn local_tcp_redirect_ipv6_and_hostname_locations() {
    let gateway = start_gateway(
        snapshot(vec![(
            "web",
            true,
            vec![
                tcp_entry("web6", "[::1]:18080"),
                tcp_entry("webh", "localhost:18081"),
            ],
        )]),
        None,
    )
    .await;

    // IPv6 upstreams keep the bracketed authority form.
    let v6 = send_request(gateway.addr, "GET", "/tcp/web6").await;
    assert_eq!(v6.status, 302);
    assert_eq!(v6.header("location"), Some("http://[::1]:18080/"));

    // Declared hostnames are preserved verbatim.
    let named = send_request(gateway.addr, "GET", "/tcp/webh").await;
    assert_eq!(named.status, 302);
    assert_eq!(named.header("location"), Some("http://localhost:18081/"));
}

#[tokio::test]
async fn raw_service_id_with_slashes_matches_exactly() {
    let counter = UpstreamCounter::start().await;
    let gateway = start_gateway(
        snapshot(vec![(
            "slash",
            true,
            vec![tcp_entry("web/ui", &counter.upstream())],
        )]),
        None,
    )
    .await;

    // The raw remainder may contain slashes and is matched exactly.
    let response = send_request(gateway.addr, "GET", "/tcp/web/ui").await;
    assert_eq!(response.status, 302);
    let expected_location = format!("http://{}/", counter.upstream());
    assert_eq!(
        response.header("location"),
        Some(expected_location.as_str())
    );

    // No prefix semantics: the shorter path does not match.
    let shorter = send_request(gateway.addr, "GET", "/tcp/web").await;
    assert_eq!(shorter.status, 404);
    assert_eq!(counter.accepts(), 0);
}

#[tokio::test]
async fn retired_node_prefix_does_not_fall_through_to_local_entry_id() {
    let counter = UpstreamCounter::start().await;
    let gateway = start_gateway(
        snapshot(vec![(
            "web",
            true,
            vec![tcp_entry("node:gpu/x", &counter.upstream())],
        )]),
        None,
    )
    .await;

    let response = send_request(gateway.addr, "GET", "/tcp/node:gpu/x").await;
    assert_eq!(response.status, 404);
    assert!(response.header("location").is_none());
    assert_eq!(counter.accepts(), 0);
}

#[tokio::test]
async fn tcp_family_shape_errors_map_to_400_and_404() {
    let counter = UpstreamCounter::start().await;
    let gateway = start_gateway(
        snapshot(vec![(
            "web",
            true,
            vec![tcp_entry("web", &counter.upstream())],
        )]),
        None,
    )
    .await;

    for target in ["/node:/tcp/x", "/node:%ff/tcp/x", "/node:"] {
        let response = send_request(gateway.addr, "GET", target).await;
        assert_eq!(response.status, 400, "unexpected status for {target}");
        assert_eq!(response.body, b"invalid request target\n");
    }

    // Missing separator or empty service id is a plain 404.
    for target in ["/node:gpu/tcp", "/node:gpu/tcp/"] {
        let response = send_request(gateway.addr, "GET", target).await;
        assert_eq!(response.status, 404, "unexpected status for {target}");
        assert_eq!(response.body, b"not found\n");
    }

    // Fragments stay rejected by the shared target parser.
    let raw = send_raw(
        gateway.addr,
        b"GET /tcp/web#frag HTTP/1.1\r\nHost: gateway.test\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert_eq!(parse_response(&raw).status, 400);

    // Lookalike paths outside the family stay ordinary 404s.
    for target in ["/tcpfoo", "/other", "/"] {
        let response = send_request(gateway.addr, "GET", target).await;
        assert_eq!(response.status, 404, "unexpected status for {target}");
    }
    assert_eq!(counter.accepts(), 0);
}

#[tokio::test]
async fn remote_tcp_redirect_without_resolver_returns_501() {
    let gateway = start_gateway(
        snapshot(vec![(
            "web",
            true,
            vec![tcp_entry("web", "127.0.0.1:18080")],
        )]),
        None,
    )
    .await;

    let response = send_request(gateway.addr, "GET", "/node:gpu/tcp/web").await;
    assert_eq!(response.status, 501);
    assert_eq!(response.body, b"tcp entry is not implemented\n");
    assert_eq!(
        response.header("content-type"),
        Some("text/plain; charset=utf-8")
    );
    assert_eq!(response.header("connection"), Some("close"));
}

#[tokio::test]
async fn remote_tcp_redirect_with_resolver_maps_outcomes() {
    let resolver = MockResolver::new(TcpOutcome::Port(18080));
    let gateway = start_gateway(
        snapshot(vec![(
            "web",
            true,
            vec![tcp_entry("web", "127.0.0.1:18080")],
        )]),
        Some(Arc::new(resolver.clone()) as Arc<dyn TcpEntryResolver>),
    )
    .await;

    // Success: 302 to the loopback mapping root with an empty body.
    let response = send_request(gateway.addr, "GET", "/node:gpu%20pc/tcp/a%2Fb?x=1&y=2").await;
    assert_eq!(response.status, 302);
    assert_eq!(response.header("location"), Some("http://127.0.0.1:18080/"));
    assert_eq!(response.header("connection"), Some("close"));
    assert!(response.body.is_empty(), "302 body must be empty");
    // Only the selector is decoded. The service id keeps its raw escapes.
    assert_eq!(
        resolver.calls(),
        vec![("gpu pc".to_owned(), "a%2Fb".to_owned())]
    );

    // A request body is never forwarded: resolution stays point-in-time.
    let raw = send_raw(
        gateway.addr,
        &build_request("GET", "/node:gpu/tcp/web", Some(b"payload")),
    )
    .await;
    assert_eq!(parse_response(&raw).status, 302);

    let cases: [(TcpOutcome, u16, &'static [u8]); 5] = [
        (TcpOutcome::NodeNotFound, 404, b"node not found\n"),
        (
            TcpOutcome::AmbiguousNodeReference,
            409,
            b"ambiguous node reference\n",
        ),
        (TcpOutcome::Unauthorized, 403, b"forbidden\n"),
        (TcpOutcome::NotFound, 404, b"service not found\n"),
        (TcpOutcome::Unavailable, 503, b"unavailable\n"),
    ];
    for (outcome, status, body) in cases {
        resolver.set_outcome(outcome);
        let response = send_request(gateway.addr, "GET", "/node:gpu/tcp/web").await;
        assert_eq!(response.status, status, "unexpected status for {outcome:?}");
        assert_eq!(response.body, body);
        assert_eq!(
            response.header("content-type"),
            Some("text/plain; charset=utf-8")
        );
        assert_eq!(response.header("connection"), Some("close"));
    }

    // Non-GET methods are rejected before the resolver is consulted.
    let calls_before = resolver.calls().len();
    let method = send_request(gateway.addr, "POST", "/node:gpu/tcp/web").await;
    assert_eq!(method.status, 405);
    assert_eq!(method.header("allow"), Some("GET"));
    assert_eq!(resolver.calls().len(), calls_before);
}

#[tokio::test]
async fn api_and_outside_gateway_surface_is_unchanged() {
    let counter = UpstreamCounter::start().await;
    let gateway = start_gateway(
        snapshot(vec![(
            "web",
            true,
            vec![
                tcp_entry("web", &counter.upstream()),
                http_entry("http-entry", "/h/", "127.0.0.1:8080"),
            ],
        )]),
        None,
    )
    .await;

    // The reserved local directory control route still works.
    let directory = send_request(gateway.addr, "GET", "/api/directory").await;
    assert_eq!(directory.status, 200);
    assert_eq!(directory.header("content-type"), Some("application/json"));
    let text = String::from_utf8(directory.body.clone()).expect("UTF-8 directory");
    assert!(text.contains("\"entry_id\":\"web\""));
    assert!(text.contains("\"endpoint_type\":\"tcp_port\""));

    // Unmatched `/api` paths and non-gateway paths stay 404s.
    for target in ["/api/missing", "/api/directoryfoo"] {
        let response = send_request(gateway.addr, "GET", target).await;
        assert_eq!(response.status, 404, "unexpected status for {target}");
    }
    assert_eq!(counter.accepts(), 0);
}
