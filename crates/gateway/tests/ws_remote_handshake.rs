//! Entry-side cross-node WebSocket handshake bounding tests (P5 M2a
//! remediation, frozen W0 §6).
//!
//! The entry-side remote WS handshake exchange (client handshake, upgrade
//! request send, owner `101` validation, upgraded IO handoff) must be
//! bounded by the independent WS handshake limit and must observe the
//! connection stop watch: a stalled owner is cut off with 504, a gateway
//! shutdown during the handshake aborts instead of hanging, and the owner
//! contract error statuses (400/403/501/502/503/504) keep their
//! pass-through mapping. A mock `RemoteNodeRouter` opens the business
//! stream to a controllable loopback "owner" so each case observes exactly
//! the entry behavior.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use nexcab_core::RouteSnapshot;
use nexcab_gateway::remote::RemoteOpenFuture;
use nexcab_gateway::{
    GatewayServer, RemoteNodeRouter, RemoteRouteError, RemoteStream, SnapshotProvider, WsLimits,
    websocket_accept,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, watch};

/// RFC 6455 §1.3 canonical client key.
const RFC_KEY: &str = "dGhlIHNhbXBsZSBub25jZQ==";
/// Generous bound for every read: far above the configured limits and far
/// below any hang.
const BOUND: Duration = Duration::from_secs(10);
/// The node reference the raw client requests (the mock router ignores it).
const TARGET: &str = "/node:testnode/api/rt/";

/// How the loopback "owner" answers the forwarded upgrade request.
#[derive(Clone, Copy)]
enum OwnerBehavior {
    /// Reads the request head, then never responds (stalled owner).
    Stall,
    /// Replies with an explicit owner contract error status (403).
    Forbidden,
    /// Replies with a `101` whose accept value does not match the key.
    Bad101,
    /// Replies with a valid `101` and echoes raw bytes back.
    Good101,
}

/// Starts a loopback "owner" listener. Each accepted business stream has its
/// upgrade request head read (bounded) and is then handled per `behavior`.
/// The receiver yields each owner-bound request head for inspection.
async fn start_owner(behavior: OwnerBehavior) -> (SocketAddr, mpsc::Receiver<String>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind owner");
    let addr = listener.local_addr().expect("owner addr");
    let (request_seen_tx, request_seen_rx) = mpsc::channel(4);
    tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            let tx = request_seen_tx.clone();
            tokio::spawn(async move {
                // Read the upgrade request head (bounded).
                let mut head = Vec::new();
                let mut temp = [0u8; 4096];
                let mut key = String::new();
                loop {
                    if head.windows(4).any(|window| window == b"\r\n\r\n") {
                        break;
                    }
                    match tokio::time::timeout(Duration::from_secs(5), stream.read(&mut temp)).await
                    {
                        Ok(Ok(0)) | Ok(Err(_)) | Err(_) => return,
                        Ok(Ok(count)) => head.extend_from_slice(&temp[..count]),
                    }
                    if head.len() > 64 * 1024 {
                        return;
                    }
                }
                let text = String::from_utf8_lossy(&head).into_owned();
                for line in text.lines() {
                    if let Some((name, value)) = line.split_once(':')
                        && name.trim().eq_ignore_ascii_case("sec-websocket-key")
                    {
                        key = value.trim().to_owned();
                    }
                }
                let _ = tx.send(text).await;
                match behavior {
                    OwnerBehavior::Stall => {
                        // Never respond: hold the stream open past every
                        // configured limit.
                        loop {
                            tokio::time::sleep(Duration::from_secs(1)).await;
                        }
                    }
                    OwnerBehavior::Forbidden => {
                        let _ = stream
                            .write_all(
                                b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                            )
                            .await;
                        let _ = stream.flush().await;
                        let _ = stream.shutdown().await;
                    }
                    OwnerBehavior::Bad101 => {
                        let wrong = format!("{}X", websocket_accept(&key));
                        let _ = stream
                            .write_all(
                                format!(
                                    "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {wrong}\r\n\r\n"
                                )
                                .as_bytes(),
                            )
                            .await;
                        let _ = stream.flush().await;
                    }
                    OwnerBehavior::Good101 => {
                        let response = format!(
                            "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {}\r\n\r\n",
                            websocket_accept(&key)
                        );
                        if stream.write_all(response.as_bytes()).await.is_err() {
                            return;
                        }
                        let _ = stream.flush().await;
                        // Echo every byte back until the peer closes.
                        let mut buf = [0u8; 4096];
                        loop {
                            match stream.read(&mut buf).await {
                                Ok(0) | Err(_) => break,
                                Ok(count) => {
                                    if stream.write_all(&buf[..count]).await.is_err() {
                                        break;
                                    }
                                    let _ = stream.flush().await;
                                }
                            }
                        }
                    }
                }
            });
        }
    });
    (addr, request_seen_rx)
}

/// Mock cross-node router: opens a loopback stream to the controllable
/// "owner" listener. The plain path is never used by these scenarios.
struct MockRouter {
    address: SocketAddr,
}

impl RemoteNodeRouter for MockRouter {
    fn open_service<'a>(
        &'a self,
        _node_ref: &'a str,
        _service_path: &'a str,
    ) -> RemoteOpenFuture<'a> {
        Box::pin(async move { Err(RemoteRouteError::NotImplemented) })
    }

    fn open_service_ws<'a>(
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
}

struct EmptySource;

impl SnapshotProvider for EmptySource {
    fn snapshot(&self) -> Arc<RouteSnapshot> {
        Arc::new(RouteSnapshot::build(1, Vec::new()).expect("valid snapshot"))
    }
}

struct GatewayHandle {
    addr: SocketAddr,
    shutdown: watch::Sender<bool>,
}

impl Drop for GatewayHandle {
    fn drop(&mut self) {
        let _ = self.shutdown.send(true);
    }
}

async fn start_gateway(
    router: Arc<dyn RemoteNodeRouter>,
    limits: Option<WsLimits>,
) -> GatewayHandle {
    let mut server = GatewayServer::new(Arc::new(EmptySource));
    if let Some(limits) = limits {
        server = server.with_ws_limits(limits);
    }
    let server = Arc::new(server.with_remote_router(router));
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind gateway");
    let addr = listener.local_addr().expect("gateway addr");
    let (shutdown, shutdown_rx) = watch::channel(false);
    // A generous drain budget: the stop-abort case must end its exchange by
    // the stop watch, never by the listener abort path.
    tokio::spawn(async move {
        let _ = server
            .serve_listener_with_policy(
                listener,
                shutdown_rx,
                Duration::from_secs(2),
                Duration::from_secs(3),
            )
            .await;
    });
    GatewayHandle { addr, shutdown }
}

/// The raw WS upgrade request head the test client sends.
fn ws_request_head() -> Vec<u8> {
    format!(
        "GET {TARGET} HTTP/1.1\r\nHost: gateway.test\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: {RFC_KEY}\r\n\r\n"
    )
    .into_bytes()
}

/// Sends the raw WS upgrade request to the entry gateway and reads the full
/// response (the gateway closes the connection after a local error
/// response).
async fn ws_response(addr: SocketAddr) -> String {
    let mut stream = TcpStream::connect(addr).await.expect("connect gateway");
    stream
        .write_all(&ws_request_head())
        .await
        .expect("write handshake");
    stream.flush().await.expect("flush");
    let mut response = Vec::new();
    let _ = tokio::time::timeout(BOUND, stream.read_to_end(&mut response)).await;
    String::from_utf8_lossy(&response).into_owned()
}

/// A stalled owner (never sends the HTTP response) is bounded by the
/// independent WS handshake limit and maps to 504.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn remote_ws_stalled_owner_is_bounded_by_handshake_timeout_504() {
    let (owner_addr, _request_seen) = start_owner(OwnerBehavior::Stall).await;
    let router = Arc::new(MockRouter {
        address: owner_addr,
    });
    let limits = WsLimits {
        handshake_timeout: Duration::from_millis(500),
        ..WsLimits::default()
    };
    let gateway = start_gateway(router, Some(limits)).await;
    let started = Instant::now();
    let response = ws_response(gateway.addr).await;
    let elapsed = started.elapsed();
    assert!(
        response.starts_with("HTTP/1.1 504"),
        "stalled owner must map to 504, got: {response}"
    );
    assert!(
        response.contains("websocket handshake timed out"),
        "body: {response}"
    );
    // Bounded by the configured WS handshake limit, not the default 10 s.
    assert!(
        elapsed < Duration::from_secs(5),
        "504 arrived after {elapsed:?}; the handshake limit must bound the exchange"
    );
}

/// A gateway stop during the handshake aborts the exchange through the stop
/// watch (never a hang): the client receives the shutdown error far below
/// the 10 s handshake limit.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn remote_ws_stop_during_handshake_aborts() {
    let (owner_addr, mut request_seen) = start_owner(OwnerBehavior::Stall).await;
    let router = Arc::new(MockRouter {
        address: owner_addr,
    });
    // Default limits: the 10 s WS handshake limit must NOT be what ends
    // this exchange; the stop watch must abort it far earlier.
    let gateway = start_gateway(router, None).await;

    // The client side runs on its own task so the test can fire the stop
    // watch while the exchange is in flight.
    let addr = gateway.addr;
    let reader = tokio::spawn(async move {
        let mut stream = TcpStream::connect(addr).await.expect("connect gateway");
        stream
            .write_all(&ws_request_head())
            .await
            .expect("write handshake");
        stream.flush().await.expect("flush");
        let mut response = Vec::new();
        let _ = tokio::time::timeout(BOUND, stream.read_to_end(&mut response)).await;
        String::from_utf8_lossy(&response).into_owned()
    });

    // Wait until the owner observed the upgrade request (the exchange is in
    // flight), then fire the gateway stop.
    tokio::time::timeout(BOUND, request_seen.recv())
        .await
        .expect("owner saw the upgrade request")
        .expect("owner signal channel");
    let started = Instant::now();
    gateway.shutdown.send(true).expect("fire stop");
    let response = tokio::time::timeout(BOUND, reader)
        .await
        .expect("reader task bounded")
        .expect("reader task join");
    let elapsed = started.elapsed();
    assert!(
        response.starts_with("HTTP/1.1 503"),
        "stop during the handshake must abort with the gateway shutdown error, got: {response}"
    );
    assert!(
        elapsed < Duration::from_secs(5),
        "abort arrived after {elapsed:?}; far below the 10 s handshake limit"
    );
}

/// The owner contract error status (403) passes through unchanged; the
/// exchange is never collapsed to a generic bad gateway.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn remote_ws_owner_contract_error_passes_through() {
    let (owner_addr, _request_seen) = start_owner(OwnerBehavior::Forbidden).await;
    let router = Arc::new(MockRouter {
        address: owner_addr,
    });
    let gateway = start_gateway(router, None).await;
    let response = ws_response(gateway.addr).await;
    assert!(
        response.starts_with("HTTP/1.1 403"),
        "the owner contract status must pass through, got: {response}"
    );
    assert!(
        response.contains("websocket handshake rejected"),
        "body: {response}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn missing_websocket_host_does_not_forward_the_node_selector() {
    let (address, mut requests) = start_owner(OwnerBehavior::Forbidden).await;
    let gateway = start_gateway(Arc::new(MockRouter { address }), None).await;
    let mut client = TcpStream::connect(gateway.addr)
        .await
        .expect("connect gateway");
    let raw = String::from_utf8(ws_request_head())
        .expect("request head")
        .replace("Host: gateway.test\r\n", "");
    client
        .write_all(raw.as_bytes())
        .await
        .expect("write handshake");

    let head = tokio::time::timeout(BOUND, requests.recv())
        .await
        .expect("owner saw the upgrade request")
        .expect("owner request head");
    assert!(head.starts_with("GET /rt/ HTTP/1.1"), "request: {head}");
    assert!(
        head.lines()
            .any(|line| line.eq_ignore_ascii_case("host: node"))
    );
    assert!(!head.contains("testnode"), "request: {head}");
}

/// A malformed/mismatched owner `101` (wrong accept value) is a bad gateway
/// (502), never a commit.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn remote_ws_mismatched_101_is_502() {
    let (owner_addr, _request_seen) = start_owner(OwnerBehavior::Bad101).await;
    let router = Arc::new(MockRouter {
        address: owner_addr,
    });
    let gateway = start_gateway(router, None).await;
    let response = ws_response(gateway.addr).await;
    assert!(
        response.starts_with("HTTP/1.1 502"),
        "mismatched owner 101 must be 502, got: {response}"
    );
    assert!(response.contains("bad owner response"), "body: {response}");
}

/// The bounded exchange still commits a validated owner `101` and relays
/// bytes transparently (happy path after the bounding change).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn remote_ws_valid_owner_101_commits_and_relays() {
    let (owner_addr, _request_seen) = start_owner(OwnerBehavior::Good101).await;
    let router = Arc::new(MockRouter {
        address: owner_addr,
    });
    let gateway = start_gateway(router, None).await;
    let mut stream = TcpStream::connect(gateway.addr)
        .await
        .expect("connect gateway");
    stream
        .write_all(&ws_request_head())
        .await
        .expect("write handshake");
    // Read the committed 101 head.
    let mut head = Vec::new();
    let mut byte = [0u8; 1];
    while !head.ends_with(b"\r\n\r\n") {
        match tokio::time::timeout(BOUND, stream.read(&mut byte)).await {
            Ok(Ok(0)) | Ok(Err(_)) | Err(_) => panic!("closed before the 101 head"),
            Ok(Ok(_)) => head.push(byte[0]),
        }
    }
    let head_text = String::from_utf8_lossy(&head).into_owned();
    assert!(
        head_text.starts_with("HTTP/1.1 101"),
        "expected the committed 101, got: {head_text}"
    );
    assert!(
        head_text
            .to_ascii_lowercase()
            .contains(&websocket_accept(RFC_KEY).to_lowercase()),
        "accept value must match the client key: {head_text}"
    );
    // Transparent relay through the owner exchange.
    let payload = b"remote-ws-relay-payload";
    stream.write_all(payload).await.expect("relay write");
    let mut echoed = vec![0u8; payload.len()];
    tokio::time::timeout(BOUND, stream.read_exact(&mut echoed))
        .await
        .expect("echo read bounded")
        .expect("echo read");
    assert_eq!(echoed, payload, "relay must be byte-transparent");
}
