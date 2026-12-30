//! Integration tests for the local HTTP gateway (H1, mapping
//! boundaries, streaming, cancellation, and error recovery).

use std::io;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use nexcab_core::{EndpointType, RouteSnapshot, ServiceEntry, ServiceGroup, Upstream, Visibility};
use nexcab_gateway::{GatewayLimits, GatewayServer, SnapshotProvider};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, watch};
use tokio::time::{sleep, timeout};

struct StaticSource {
    snapshot: Arc<RouteSnapshot>,
}

impl SnapshotProvider for StaticSource {
    fn snapshot(&self) -> Arc<RouteSnapshot> {
        Arc::clone(&self.snapshot)
    }
}

struct GatewayGuard {
    addr: SocketAddr,
    shutdown: watch::Sender<bool>,
    server: Arc<GatewayServer>,
}

impl GatewayGuard {
    fn addr(&self) -> SocketAddr {
        self.addr
    }

    fn active_connections(&self) -> usize {
        self.server.active_connections()
    }
}

impl Drop for GatewayGuard {
    fn drop(&mut self) {
        let _ = self.shutdown.send(true);
    }
}

async fn start_gateway(snapshot: RouteSnapshot) -> GatewayGuard {
    start_gateway_with_limits(snapshot, GatewayLimits::default()).await
}

async fn start_gateway_with_limits(snapshot: RouteSnapshot, limits: GatewayLimits) -> GatewayGuard {
    let source = Arc::new(StaticSource {
        snapshot: Arc::new(snapshot),
    });
    let server = Arc::new(GatewayServer::with_limits(source, limits));
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind gateway");
    let addr = listener.local_addr().expect("gateway addr");
    let (shutdown, shutdown_rx) = watch::channel(false);
    let server_handle = Arc::clone(&server);
    tokio::spawn(async move {
        let _ = server.serve_listener(listener, shutdown_rx).await;
    });
    GatewayGuard {
        addr,
        shutdown,
        server: server_handle,
    }
}

fn snapshot_with_entries(
    version: u64,
    entries: &[(&str, &str, &str)],
    enabled: bool,
) -> RouteSnapshot {
    let groups = entries
        .iter()
        .enumerate()
        .map(|(index, (entry_id, endpoint, upstream))| ServiceGroup {
            group_id: format!("group-{index}"),
            name: format!("Group {index}"),
            visibility: Visibility::Local,
            enabled,
            health_check: None,
            entries: vec![ServiceEntry {
                ws: None,
                entry_id: (*entry_id).to_owned(),
                name: format!("Entry {entry_id}"),
                endpoint_type: EndpointType::HttpPath,
                endpoint: Some((*endpoint).to_owned()),
                upstream: Upstream::parse(upstream, EndpointType::HttpPath, entry_id)
                    .expect("valid upstream"),
                visibility: None,
                auth: false,
                health_check: None,
            }],
        })
        .collect();
    RouteSnapshot::build(version, groups).expect("valid snapshot")
}

fn single_route(entry_id: &str, endpoint: &str, upstream: &str) -> RouteSnapshot {
    snapshot_with_entries(1, &[(entry_id, endpoint, upstream)], true)
}

#[derive(Clone, Debug)]
struct RecordedRequest {
    method: String,
    target: String,
    version: String,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
    trailers: Vec<String>,
}

impl RecordedRequest {
    fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(key, _)| key.eq_ignore_ascii_case(name))
            .map(|(_, value)| value.as_str())
    }
}

#[derive(Clone)]
enum Plan {
    Fixed {
        status: u16,
        reason: String,
        headers: Vec<(String, String)>,
        body: Vec<u8>,
    },
    Chunked {
        chunks: Vec<(Vec<u8>, u64)>,
    },
    UntilEof {
        chunks: Vec<(Vec<u8>, u64)>,
    },
    CloseWithoutResponse,
    PartialBody {
        content_length: usize,
        partial: Vec<u8>,
    },
    Raw {
        bytes: Vec<u8>,
    },
}

impl Plan {
    fn ok(body: &str) -> Self {
        Self::Fixed {
            status: 200,
            reason: "OK".to_owned(),
            headers: Vec::new(),
            body: body.as_bytes().to_vec(),
        }
    }
}

struct TestUpstream {
    addr: SocketAddr,
    requests: Arc<Mutex<Vec<RecordedRequest>>>,
    accepts: Arc<AtomicUsize>,
}

impl TestUpstream {
    async fn start(plan: Plan) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind upstream");
        let addr = listener.local_addr().expect("upstream addr");
        let requests = Arc::new(Mutex::new(Vec::new()));
        let requests_clone = Arc::clone(&requests);
        let accepts = Arc::new(AtomicUsize::new(0));
        let accepts_clone = Arc::clone(&accepts);
        tokio::spawn(async move {
            loop {
                let Ok((stream, _peer)) = listener.accept().await else {
                    break;
                };
                accepts_clone.fetch_add(1, Ordering::SeqCst);
                let plan = plan.clone();
                let requests = Arc::clone(&requests_clone);
                tokio::spawn(async move {
                    handle_upstream(stream, plan, requests).await;
                });
            }
        });
        Self {
            addr,
            requests,
            accepts,
        }
    }

    fn accepts(&self) -> usize {
        self.accepts.load(Ordering::SeqCst)
    }

    fn base_url(&self) -> String {
        format!("http://127.0.0.1:{}", self.addr.port())
    }

    fn host_port(&self) -> String {
        format!("127.0.0.1:{}", self.addr.port())
    }

    fn requests(&self) -> Vec<RecordedRequest> {
        self.requests.lock().expect("requests lock").clone()
    }
}

struct TestReader {
    stream: TcpStream,
    buffer: Vec<u8>,
    pos: usize,
}

impl TestReader {
    fn new(stream: TcpStream) -> Self {
        Self {
            stream,
            buffer: Vec::new(),
            pos: 0,
        }
    }

    async fn fill(&mut self) -> io::Result<usize> {
        if self.pos == self.buffer.len() {
            self.buffer.clear();
            self.pos = 0;
        }
        let mut temp = [0u8; 4096];
        let read = self.stream.read(&mut temp).await?;
        self.buffer.extend_from_slice(&temp[..read]);
        Ok(read)
    }

    async fn read_line(&mut self) -> io::Result<Option<Vec<u8>>> {
        loop {
            if let Some(index) = self.buffer[self.pos..]
                .iter()
                .position(|byte| *byte == b'\n')
            {
                let total = index + 1;
                let slice = &self.buffer[self.pos..self.pos + total];
                let line = if index > 0 && slice[index - 1] == b'\r' {
                    slice[..index - 1].to_vec()
                } else {
                    slice[..index].to_vec()
                };
                self.pos += total;
                return Ok(Some(line));
            }
            if self.fill().await? == 0 {
                if self.pos == self.buffer.len() {
                    return Ok(None);
                }
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "truncated line",
                ));
            }
        }
    }

    async fn read_exact(&mut self, count: usize) -> io::Result<Vec<u8>> {
        let mut output = Vec::with_capacity(count);
        while output.len() < count {
            if self.pos == self.buffer.len() && self.fill().await? == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "truncated body",
                ));
            }
            let take = (count - output.len()).min(self.buffer.len() - self.pos);
            output.extend_from_slice(&self.buffer[self.pos..self.pos + take]);
            self.pos += take;
        }
        Ok(output)
    }
}

async fn read_request_head_metadata(
    reader: &mut TestReader,
) -> io::Result<(String, Option<usize>, Vec<(String, String)>)> {
    let request_line = reader
        .read_line()
        .await?
        .ok_or_else(|| io::Error::new(io::ErrorKind::UnexpectedEof, "missing request line"))?;
    let text = String::from_utf8_lossy(&request_line).into_owned();
    let target = text.split(' ').nth(1).unwrap_or("").to_owned();
    let mut headers = Vec::new();
    let mut content_length = None;
    loop {
        let line = reader
            .read_line()
            .await?
            .ok_or_else(|| io::Error::new(io::ErrorKind::UnexpectedEof, "missing headers"))?;
        if line.is_empty() {
            break;
        }
        let text = String::from_utf8_lossy(&line).into_owned();
        if let Some((name, value)) = text.split_once(':') {
            let value = value.trim().to_owned();
            if name.eq_ignore_ascii_case("content-length") {
                content_length = value.parse::<usize>().ok();
            }
            headers.push((name.to_owned(), value));
        }
    }
    Ok((target, content_length, headers))
}

async fn read_upstream_request(reader: &mut TestReader) -> io::Result<RecordedRequest> {
    let request_line = reader
        .read_line()
        .await?
        .ok_or_else(|| io::Error::new(io::ErrorKind::UnexpectedEof, "missing request line"))?;
    let text = String::from_utf8_lossy(&request_line).into_owned();
    let mut parts = text.split(' ');
    let method = parts.next().unwrap_or("").to_owned();
    let target = parts.next().unwrap_or("").to_owned();
    let version = parts.next().unwrap_or("").to_owned();
    let mut headers = Vec::new();
    loop {
        let line = reader
            .read_line()
            .await?
            .ok_or_else(|| io::Error::new(io::ErrorKind::UnexpectedEof, "missing headers"))?;
        if line.is_empty() {
            break;
        }
        let text = String::from_utf8_lossy(&line).into_owned();
        if let Some((name, value)) = text.split_once(':') {
            headers.push((name.to_owned(), value.trim().to_owned()));
        }
    }
    let chunked = headers.iter().any(|(name, value)| {
        name.eq_ignore_ascii_case("transfer-encoding") && value.eq_ignore_ascii_case("chunked")
    });
    let content_length = headers
        .iter()
        .find(|(name, _)| name.eq_ignore_ascii_case("content-length"))
        .and_then(|(_, value)| value.parse::<usize>().ok());
    let mut body = Vec::new();
    let mut trailers = Vec::new();
    if chunked {
        loop {
            let line = reader
                .read_line()
                .await?
                .ok_or_else(|| io::Error::new(io::ErrorKind::UnexpectedEof, "chunk line"))?;
            let text = String::from_utf8_lossy(&line).into_owned();
            let size = usize::from_str_radix(text.split(';').next().unwrap_or("").trim(), 16)
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "bad chunk size"))?;
            if size == 0 {
                loop {
                    let trailer = reader.read_line().await?;
                    match trailer {
                        Some(line) if line.is_empty() => break,
                        Some(line) => trailers.push(String::from_utf8_lossy(&line).into_owned()),
                        None => break,
                    }
                }
                break;
            }
            let data = reader.read_exact(size).await?;
            body.extend_from_slice(&data);
            let crlf = reader.read_exact(2).await?;
            if crlf != b"\r\n" {
                return Err(io::Error::new(io::ErrorKind::InvalidData, "bad chunk CRLF"));
            }
        }
    } else if let Some(length) = content_length {
        body = reader.read_exact(length).await?;
    }
    Ok(RecordedRequest {
        method,
        target,
        version,
        headers,
        body,
        trailers,
    })
}

async fn handle_upstream(
    stream: TcpStream,
    plan: Plan,
    requests: Arc<Mutex<Vec<RecordedRequest>>>,
) {
    let mut reader = TestReader::new(stream);
    let Ok(request) = read_upstream_request(&mut reader).await else {
        return;
    };
    requests.lock().expect("requests lock").push(request);
    let mut stream = reader.stream;
    match plan {
        Plan::Fixed {
            status,
            reason,
            headers,
            body,
        } => {
            let mut head = format!("HTTP/1.1 {status} {reason}\r\n");
            for (name, value) in headers {
                head.push_str(&format!("{name}: {value}\r\n"));
            }
            head.push_str(&format!(
                "Content-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            ));
            let _ = stream.write_all(head.as_bytes()).await;
            let _ = stream.write_all(&body).await;
            let _ = stream.flush().await;
        }
        Plan::Chunked { chunks } => {
            let _ = stream
                .write_all(
                    b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n",
                )
                .await;
            let _ = stream.flush().await;
            for (chunk, delay_ms) in chunks {
                if delay_ms > 0 {
                    sleep(Duration::from_millis(delay_ms)).await;
                }
                let header = format!("{:x}\r\n", chunk.len());
                if stream.write_all(header.as_bytes()).await.is_err()
                    || stream.write_all(&chunk).await.is_err()
                    || stream.write_all(b"\r\n").await.is_err()
                    || stream.flush().await.is_err()
                {
                    return;
                }
            }
            let _ = stream.write_all(b"0\r\n\r\n").await;
            let _ = stream.flush().await;
        }
        Plan::UntilEof { chunks } => {
            let _ = stream
                .write_all(b"HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n")
                .await;
            let _ = stream.flush().await;
            for (chunk, delay_ms) in chunks {
                if delay_ms > 0 {
                    sleep(Duration::from_millis(delay_ms)).await;
                }
                if stream.write_all(&chunk).await.is_err() || stream.flush().await.is_err() {
                    return;
                }
            }
        }
        Plan::CloseWithoutResponse => {}
        Plan::PartialBody {
            content_length,
            partial,
        } => {
            let head = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {content_length}\r\nConnection: close\r\n\r\n"
            );
            let _ = stream.write_all(head.as_bytes()).await;
            let _ = stream.write_all(&partial).await;
            let _ = stream.flush().await;
        }
        Plan::Raw { bytes } => {
            let _ = stream.write_all(&bytes).await;
            let _ = stream.flush().await;
        }
    }
    let _ = stream.shutdown().await;
}

async fn send_raw(addr: SocketAddr, raw: &[u8]) -> Vec<u8> {
    let mut stream = TcpStream::connect(addr).await.expect("connect gateway");
    stream.write_all(raw).await.expect("write request");
    stream.flush().await.expect("flush request");
    let mut response = Vec::new();
    timeout(Duration::from_secs(5), stream.read_to_end(&mut response))
        .await
        .expect("response timeout")
        .expect("read response");
    response
}

async fn send_raw_then_shutdown_write(addr: SocketAddr, raw: &[u8]) -> Vec<u8> {
    let mut stream = TcpStream::connect(addr).await.expect("connect gateway");
    stream.write_all(raw).await.expect("write request");
    stream.flush().await.expect("flush request");
    stream.shutdown().await.expect("shutdown write side");
    let mut response = Vec::new();
    timeout(Duration::from_secs(5), stream.read_to_end(&mut response))
        .await
        .expect("response timeout")
        .expect("read response");
    response
}

fn build_request(
    method: &str,
    target: &str,
    headers: &[(&str, &str)],
    body: Option<&[u8]>,
) -> Vec<u8> {
    let mut request =
        format!("{method} {target} HTTP/1.1\r\nHost: gateway.test\r\nConnection: close\r\n");
    for (name, value) in headers {
        request.push_str(&format!("{name}: {value}\r\n"));
    }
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

async fn send_request(
    addr: SocketAddr,
    method: &str,
    target: &str,
    headers: &[(&str, &str)],
    body: Option<&[u8]>,
) -> HttpResponse {
    let raw = send_raw(addr, &build_request(method, target, headers, body)).await;
    parse_response(&raw)
}

struct HttpResponse {
    status: u16,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
    raw_body: Vec<u8>,
}

impl HttpResponse {
    fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(key, _)| key.eq_ignore_ascii_case(name))
            .map(|(_, value)| value.as_str())
    }

    fn header_values(&self, name: &str) -> Vec<&str> {
        self.headers
            .iter()
            .filter(|(key, _)| key.eq_ignore_ascii_case(name))
            .map(|(_, value)| value.as_str())
            .collect()
    }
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
    let raw_body = raw[header_end + 4..].to_vec();
    let chunked = headers.iter().any(|(name, value)| {
        name.eq_ignore_ascii_case("transfer-encoding") && value.eq_ignore_ascii_case("chunked")
    });
    let body = if chunked {
        decode_chunked(&raw_body)
    } else {
        raw_body.clone()
    };
    HttpResponse {
        status,
        headers,
        body,
        raw_body,
    }
}

fn decode_chunked(bytes: &[u8]) -> Vec<u8> {
    let mut output = Vec::new();
    let mut index = 0usize;
    loop {
        let line_end = bytes[index..]
            .windows(2)
            .position(|window| window == b"\r\n")
            .expect("chunk size line");
        let line = std::str::from_utf8(&bytes[index..index + line_end]).expect("chunk line");
        let size =
            usize::from_str_radix(line.split(';').next().unwrap_or(""), 16).expect("chunk size");
        index += line_end + 2;
        if size == 0 {
            break;
        }
        output.extend_from_slice(&bytes[index..index + size]);
        index += size + 2;
    }
    output
}

fn free_unused_port() -> SocketAddr {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind temp port");
    let addr = listener.local_addr().expect("temp addr");
    drop(listener);
    addr
}

#[tokio::test]
async fn h1_mapping_cases_preserve_target_and_query_and_reject_subpath() {
    let upstream = TestUpstream::start(Plan::ok("ok")).await;

    // Case 1: exact /ollama/v1/models -> upstream /v1/
    let gateway = start_gateway(single_route(
        "m",
        "/ollama/v1/models",
        &format!("{}/v1/", upstream.base_url()),
    ))
    .await;
    let response = send_request(
        gateway.addr(),
        "GET",
        "/api/ollama/v1/models?k=1&k=2",
        &[],
        None,
    )
    .await;
    assert_eq!(response.status, 200);
    assert_eq!(response.body, b"ok");
    assert_eq!(
        upstream.requests().last().expect("recorded").target,
        "/v1/?k=1&k=2"
    );
    let before = upstream.requests().len();
    let missing = send_request(
        gateway.addr(),
        "GET",
        "/api/ollama/v1/models/extra",
        &[],
        None,
    )
    .await;
    assert_eq!(missing.status, 404);
    assert_eq!(upstream.requests().len(), before);

    // Case 2: prefix /ollama/ with upstream without path passes service path.
    let gateway = start_gateway(single_route("m", "/ollama/", &upstream.host_port())).await;
    let response = send_request(
        gateway.addr(),
        "GET",
        "/api/ollama/v1/models?k=1&k=2",
        &[],
        None,
    )
    .await;
    assert_eq!(response.status, 200);
    assert_eq!(
        upstream.requests().last().expect("recorded").target,
        "/ollama/v1/models?k=1&k=2"
    );

    // Case 3: prefix /ollama/ with upstream /.
    let gateway = start_gateway(single_route(
        "m",
        "/ollama/",
        &format!("{}/", upstream.base_url()),
    ))
    .await;
    send_request(
        gateway.addr(),
        "GET",
        "/api/ollama/v1/models?k=1&k=2",
        &[],
        None,
    )
    .await;
    assert_eq!(
        upstream.requests().last().expect("recorded").target,
        "/v1/models?k=1&k=2"
    );

    // Case 4: prefix /ollama/v1/ with upstream /v1/.
    let gateway = start_gateway(single_route(
        "m",
        "/ollama/v1/",
        &format!("{}/v1/", upstream.base_url()),
    ))
    .await;
    send_request(
        gateway.addr(),
        "GET",
        "/api/ollama/v1/models?k=1&k=2",
        &[],
        None,
    )
    .await;
    assert_eq!(
        upstream.requests().last().expect("recorded").target,
        "/v1/models?k=1&k=2"
    );
}

#[tokio::test]
async fn exact_no_path_prefix_missing_slash_and_encoded_paths() {
    let upstream = TestUpstream::start(Plan::ok("ok")).await;

    let gateway = start_gateway(single_route(
        "m",
        "/ollama/v1/models",
        &upstream.host_port(),
    ))
    .await;
    let response = send_request(
        gateway.addr(),
        "POST",
        "/api/ollama/v1/models?k=1&k=2",
        &[],
        Some(b"payload"),
    )
    .await;
    assert_eq!(response.status, 200);
    let recorded = upstream.requests().last().expect("recorded").clone();
    assert_eq!(recorded.method, "POST");
    assert_eq!(recorded.target, "/ollama/v1/models?k=1&k=2");
    assert_eq!(recorded.body, b"payload");

    let gateway = start_gateway(single_route(
        "m",
        "/ollama/",
        &format!("{}/v1", upstream.base_url()),
    ))
    .await;
    send_request(gateway.addr(), "GET", "/api/ollama/v1/models", &[], None).await;
    assert_eq!(
        upstream.requests().last().expect("recorded").target,
        "/v1v1/models"
    );
    send_request(gateway.addr(), "GET", "/api/ollama/", &[], None).await;
    assert_eq!(upstream.requests().last().expect("recorded").target, "/v1");

    let gateway = start_gateway(single_route(
        "m",
        "/ollama/",
        &format!("{}/v1/", upstream.base_url()),
    ))
    .await;
    let response = send_request(
        gateway.addr(),
        "GET",
        "/api/ollama/a%2Fb%20c?x=%2f&y=a+b&y=z",
        &[],
        None,
    )
    .await;
    assert_eq!(response.status, 200);
    assert_eq!(
        upstream.requests().last().expect("recorded").target,
        "/v1/a%2Fb%20c?x=%2f&y=a+b&y=z"
    );
    let before = upstream.requests().len();
    let bad = send_request(gateway.addr(), "GET", "/api/ollama/bad%2", &[], None).await;
    assert_eq!(bad.status, 400);
    let dot = send_request(gateway.addr(), "GET", "/api/ollama/../secret", &[], None).await;
    assert_eq!(dot.status, 400);
    let outside = send_request(gateway.addr(), "GET", "/ollama/v1/models", &[], None).await;
    assert_eq!(outside.status, 404);
    assert_eq!(upstream.requests().len(), before);
}

#[tokio::test]
async fn streaming_response_delivers_first_chunk_before_end() {
    let upstream = TestUpstream::start(Plan::Chunked {
        chunks: vec![(b"first".to_vec(), 0), (b"second".to_vec(), 500)],
    })
    .await;
    let gateway = start_gateway(single_route(
        "m",
        "/stream/",
        &format!("{}/", upstream.base_url()),
    ))
    .await;

    let mut stream = TcpStream::connect(gateway.addr()).await.expect("connect");
    let request = build_request("GET", "/api/stream/events", &[], None);
    stream.write_all(&request).await.expect("write request");
    stream.flush().await.expect("flush request");
    let mut bytes = Vec::new();
    let mut temp = [0u8; 4096];
    let started = Instant::now();
    let first_deadline = timeout(Duration::from_millis(350), async {
        loop {
            let read = stream.read(&mut temp).await.expect("read first chunk");
            assert!(read > 0, "unexpected EOF before first chunk");
            bytes.extend_from_slice(&temp[..read]);
            if bytes.windows(5).any(|window| window == b"first") {
                return;
            }
        }
    })
    .await;
    assert!(
        first_deadline.is_ok(),
        "first chunk did not arrive before response end (elapsed {:?})",
        started.elapsed()
    );
    timeout(Duration::from_secs(5), async {
        loop {
            let read = stream.read(&mut temp).await.expect("read response");
            if read == 0 {
                break;
            }
            bytes.extend_from_slice(&temp[..read]);
        }
    })
    .await
    .expect("response timeout");
    let response = parse_response(&bytes);
    assert_eq!(response.status, 200);
    assert_eq!(response.header("transfer-encoding"), Some("chunked"));
    assert_eq!(response.body, b"firstsecond");
}

#[tokio::test]
async fn streaming_request_body_reaches_upstream_before_client_finishes() {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind upstream");
    let upstream_addr = listener.local_addr().expect("upstream addr");
    let (first_chunk_tx, mut first_chunk_rx) = mpsc::unbounded_channel::<Vec<u8>>();
    let recorded = Arc::new(Mutex::new(Vec::new()));
    let recorded_clone = Arc::clone(&recorded);
    tokio::spawn(async move {
        let (stream, _) = listener.accept().await.expect("accept upstream");
        let mut reader = TestReader::new(stream);
        let request_line = reader
            .read_line()
            .await
            .expect("line")
            .expect("request line");
        let request_text = String::from_utf8_lossy(&request_line).into_owned();
        let target = request_text.split(' ').nth(1).unwrap_or("").to_owned();
        loop {
            let line = reader.read_line().await.expect("header").expect("header");
            if line.is_empty() {
                break;
            }
        }
        let mut body = Vec::new();
        let mut trailers = Vec::new();
        loop {
            let line = reader
                .read_line()
                .await
                .expect("chunk line")
                .expect("chunk line");
            let text = String::from_utf8_lossy(&line).into_owned();
            let size = usize::from_str_radix(text.split(';').next().unwrap_or("").trim(), 16)
                .expect("chunk size");
            if size == 0 {
                loop {
                    let trailer = reader.read_line().await.expect("trailer").expect("trailer");
                    if trailer.is_empty() {
                        break;
                    }
                    trailers.push(
                        String::from_utf8_lossy(&trailer)
                            .trim_end_matches("\r\n")
                            .to_owned(),
                    );
                }
                break;
            }
            let data = reader.read_exact(size).await.expect("chunk data");
            body.extend_from_slice(&data);
            let crlf = reader.read_exact(2).await.expect("crlf");
            assert_eq!(crlf, b"\r\n");
            let _ = first_chunk_tx.send(data);
        }
        recorded_clone
            .lock()
            .expect("lock")
            .push((target, body, trailers));
        let mut stream = reader.stream;
        let response_body = b"done";
        let head = format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            response_body.len()
        );
        let _ = stream.write_all(head.as_bytes()).await;
        let _ = stream.write_all(response_body).await;
        let _ = stream.flush().await;
        let _ = stream.shutdown().await;
    });
    let gateway = start_gateway(single_route(
        "m",
        "/upload/",
        &format!("http://127.0.0.1:{}/", upstream_addr.port()),
    ))
    .await;

    let mut stream = TcpStream::connect(gateway.addr()).await.expect("connect");
    let head = "POST /api/upload/data HTTP/1.1\r\nHost: gateway.test\r\nTransfer-Encoding: chunked\r\nTrailer: X-End\r\nConnection: close\r\n\r\n";
    stream.write_all(head.as_bytes()).await.expect("write head");
    stream
        .write_all(b"5\r\nfirst\r\n")
        .await
        .expect("write first chunk");
    stream.flush().await.expect("flush first chunk");
    let first = timeout(Duration::from_secs(2), first_chunk_rx.recv())
        .await
        .expect("upstream received first chunk in time")
        .expect("first chunk data");
    assert_eq!(first, b"first");
    stream
        .write_all(b"6\r\nsecond\r\n0\r\nX-End: done\r\nX-Second: two\r\n\r\n")
        .await
        .expect("write rest");
    stream.flush().await.expect("flush rest");
    let mut response = Vec::new();
    timeout(Duration::from_secs(5), stream.read_to_end(&mut response))
        .await
        .expect("response timeout")
        .expect("read response");
    let response = parse_response(&response);
    assert_eq!(response.status, 200);
    assert_eq!(response.body, b"done");
    let recorded = recorded.lock().expect("lock").clone();
    assert_eq!(recorded.len(), 1);
    assert_eq!(recorded[0].0, "/data");
    assert_eq!(recorded[0].1, b"firstsecond");
    assert_eq!(
        recorded[0].2,
        vec!["X-End: done".to_owned(), "X-Second: two".to_owned()]
    );
}

#[tokio::test]
async fn client_cancellation_releases_upstream_and_other_streams_continue() {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind stream upstream");
    let stream_addr = listener.local_addr().expect("stream addr");
    let closed = Arc::new(AtomicUsize::new(0));
    let closed_clone = Arc::clone(&closed);
    tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                break;
            };
            let closed = Arc::clone(&closed_clone);
            tokio::spawn(async move {
                let mut reader = TestReader::new(stream);
                let Ok(Some(_line)) = reader.read_line().await else {
                    return;
                };
                loop {
                    match reader.read_line().await {
                        Ok(Some(line)) if line.is_empty() => break,
                        Ok(Some(_)) => {}
                        _ => return,
                    }
                }
                let _ = reader
                    .stream
                    .write_all(
                        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n",
                    )
                    .await;
                let _ = reader.stream.flush().await;
                let payload = vec![b'x'; 4096];
                loop {
                    let header = format!("{:x}\r\n", payload.len());
                    if reader.stream.write_all(header.as_bytes()).await.is_err()
                        || reader.stream.write_all(&payload).await.is_err()
                        || reader.stream.write_all(b"\r\n").await.is_err()
                        || reader.stream.flush().await.is_err()
                    {
                        closed.fetch_add(1, Ordering::SeqCst);
                        return;
                    }
                    sleep(Duration::from_millis(20)).await;
                }
            });
        }
    });
    let diagnostic = TestUpstream::start(Plan::ok("alive")).await;
    let stream_upstream = format!("http://127.0.0.1:{}/", stream_addr.port());
    let diagnostic_upstream = diagnostic.base_url();
    let snapshot = snapshot_with_entries(
        1,
        &[
            ("stream", "/stream/", stream_upstream.as_str()),
            ("diag", "/diag/", diagnostic_upstream.as_str()),
        ],
        true,
    );
    let gateway = start_gateway(snapshot).await;

    // Client A starts a long stream and cancels after the first response bytes.
    let mut client_a = TcpStream::connect(gateway.addr()).await.expect("connect A");
    client_a
        .write_all(&build_request("GET", "/api/stream/a", &[], None))
        .await
        .expect("write A");
    client_a.flush().await.expect("flush A");
    let mut buf = [0u8; 1024];
    let read = timeout(Duration::from_secs(2), client_a.read(&mut buf))
        .await
        .expect("first stream read timeout")
        .expect("first stream read");
    assert!(read > 0, "stream A must deliver first bytes");
    // Client B starts another stream that must keep running after A cancels.
    let mut client_b = TcpStream::connect(gateway.addr()).await.expect("connect B");
    client_b
        .write_all(&build_request("GET", "/api/stream/b", &[], None))
        .await
        .expect("write B");
    client_b.flush().await.expect("flush B");
    let read_b = timeout(Duration::from_secs(2), client_b.read(&mut buf))
        .await
        .expect("stream B first read timeout")
        .expect("stream B first read");
    assert!(read_b > 0);
    drop(client_a);
    let deadline = Instant::now() + Duration::from_secs(3);
    while closed.load(Ordering::SeqCst) == 0 && Instant::now() < deadline {
        sleep(Duration::from_millis(20)).await;
    }
    assert!(
        closed.load(Ordering::SeqCst) >= 1,
        "cancelled client upstream connection was not released"
    );
    // Stream B still delivers chunks after A's cancellation.
    let read_b2 = timeout(Duration::from_secs(2), client_b.read(&mut buf))
        .await
        .expect("stream B continued read timeout")
        .expect("stream B continued read");
    assert!(read_b2 > 0, "stream B must continue after A cancels");
    drop(client_b);

    // The gateway keeps serving other routes after cancellation.
    let response = send_request(gateway.addr(), "GET", "/api/diag/check", &[], None).await;
    assert_eq!(response.status, 200);
    assert_eq!(response.body, b"alive");
}

#[tokio::test]
async fn upstream_and_parse_failures_return_structured_errors_and_recovery() {
    let closed_upstream = TestUpstream::start(Plan::CloseWithoutResponse).await;
    let closed_gateway = start_gateway(single_route(
        "m",
        "/closed/",
        &format!("{}/", closed_upstream.base_url()),
    ))
    .await;
    let response = send_request(closed_gateway.addr(), "GET", "/api/closed/x", &[], None).await;
    assert_eq!(response.status, 502);

    let unused = free_unused_port();
    let refused_gateway = start_gateway(single_route(
        "m",
        "/refused/",
        &format!("http://127.0.0.1:{}/", unused.port()),
    ))
    .await;
    let response = send_request(refused_gateway.addr(), "GET", "/api/refused/x", &[], None).await;
    assert_eq!(response.status, 502);

    let upstream = TestUpstream::start(Plan::ok("recovered")).await;
    let gateway = start_gateway(single_route(
        "m",
        "/ok/",
        &format!("{}/", upstream.base_url()),
    ))
    .await;

    let malformed = send_raw(gateway.addr(), b"NOT A VALID REQUEST\r\n\r\n").await;
    assert_eq!(parse_response(&malformed).status, 400);
    let bare_lf = send_raw(
        gateway.addr(),
        b"GET /api/ok/x HTTP/1.1\nHost: gateway.test\nConnection: close\n\n",
    )
    .await;
    assert_eq!(parse_response(&bare_lf).status, 400);
    let mut oversized = b"GET /api/ok/x HTTP/1.1\r\nHost: gateway.test\r\nX-Big: ".to_vec();
    oversized.extend(vec![b'a'; 9000]);
    oversized.extend_from_slice(b"\r\nConnection: close\r\n\r\n");
    let oversized = send_raw(gateway.addr(), &oversized).await;
    assert_eq!(parse_response(&oversized).status, 431);
    let conflicting = send_raw(
        gateway.addr(),
        b"POST /api/ok/x HTTP/1.1\r\nHost: gateway.test\r\nContent-Length: 3\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n0\r\n\r\n",
    )
    .await;
    assert_eq!(parse_response(&conflicting).status, 400);

    // Valid request still works after malformed request errors.
    let response = send_request(gateway.addr(), "GET", "/api/ok/x", &[], None).await;
    assert_eq!(response.status, 200);
    assert_eq!(response.body, b"recovered");

    // Upstream closes mid-response: client sees truncated stream, no hang.
    let partial = TestUpstream::start(Plan::PartialBody {
        content_length: 10,
        partial: b"abc".to_vec(),
    })
    .await;
    let partial_gateway = start_gateway(single_route(
        "m",
        "/partial/",
        &format!("{}/", partial.base_url()),
    ))
    .await;
    let raw = send_raw(
        partial_gateway.addr(),
        &build_request("GET", "/api/partial/x", &[], None),
    )
    .await;
    let response = parse_response(&raw);
    assert_eq!(response.status, 200);
    assert_eq!(response.header("content-length"), Some("10"));
    assert_eq!(response.raw_body, b"abc");
}

#[tokio::test]
async fn methods_headers_body_and_head_semantics_are_forwarded() {
    let upstream = TestUpstream::start(Plan::Fixed {
        status: 201,
        reason: "Created".to_owned(),
        headers: vec![
            ("X-Test".to_owned(), "yes".to_owned()),
            ("Set-Cookie".to_owned(), "a=1".to_owned()),
            ("Set-Cookie".to_owned(), "b=2".to_owned()),
        ],
        body: b"hello".to_vec(),
    })
    .await;
    let gateway = start_gateway(single_route(
        "m",
        "/echo/",
        &format!("{}/base/", upstream.base_url()),
    ))
    .await;

    let response = send_request(
        gateway.addr(),
        "POST",
        "/api/echo/item?k=1",
        &[
            ("Authorization", "Bearer token"),
            ("Content-Type", "text/plain"),
            ("X-Keep", "kept"),
            ("Connection", "close, x-remove"),
            ("X-Remove", "dropped"),
        ],
        Some(b"req-body"),
    )
    .await;
    assert_eq!(response.status, 201);
    assert_eq!(response.body, b"hello");
    assert_eq!(response.header("x-test"), Some("yes"));
    assert_eq!(response.header_values("set-cookie"), vec!["a=1", "b=2"]);
    let recorded = upstream.requests().last().expect("recorded").clone();
    assert_eq!(recorded.method, "POST");
    assert_eq!(recorded.version, "HTTP/1.1");
    assert_eq!(recorded.target, "/base/item?k=1");
    assert_eq!(recorded.body, b"req-body");
    assert_eq!(recorded.header("authorization"), Some("Bearer token"));
    assert_eq!(recorded.header("content-type"), Some("text/plain"));
    assert_eq!(recorded.header("x-keep"), Some("kept"));
    assert_eq!(recorded.header("x-remove"), None);
    assert_eq!(
        recorded.header("host"),
        Some(format!("127.0.0.1:{}", upstream.addr.port()).as_str())
    );

    let head = send_request(gateway.addr(), "HEAD", "/api/echo/item", &[], None).await;
    assert_eq!(head.status, 201);
    assert_eq!(head.header("content-length"), Some("5"));
    assert!(
        head.raw_body.is_empty(),
        "HEAD response must not carry a body"
    );
}

#[tokio::test]
async fn keep_alive_reuses_one_client_connection_for_sequential_requests() {
    let upstream = TestUpstream::start(Plan::ok("pong")).await;
    let gateway = start_gateway(single_route(
        "m",
        "/ka/",
        &format!("{}/", upstream.base_url()),
    ))
    .await;
    let mut stream = TcpStream::connect(gateway.addr()).await.expect("connect");
    let mut buffered = Vec::new();

    for target in ["/api/ka/one", "/api/ka/two"] {
        let request = format!("GET {target} HTTP/1.1\r\nHost: gateway.test\r\n\r\n");
        stream
            .write_all(request.as_bytes())
            .await
            .expect("write keep-alive request");
        stream.flush().await.expect("flush keep-alive request");
        let response_body = read_response_with_buffer(&mut stream, &mut buffered).await;
        assert_eq!(response_body, b"pong");
    }
    assert_eq!(upstream.requests().len(), 2);
    assert_eq!(upstream.requests()[0].target, "/one");
    assert_eq!(upstream.requests()[1].target, "/two");
}

async fn read_response_with_buffer(stream: &mut TcpStream, buffered: &mut Vec<u8>) -> Vec<u8> {
    let mut header_end = None;
    while header_end.is_none() {
        if let Some(position) = buffered.windows(4).position(|window| window == b"\r\n\r\n") {
            header_end = Some(position);
            break;
        }
        let mut temp = [0u8; 1024];
        let read = timeout(Duration::from_secs(2), stream.read(&mut temp))
            .await
            .expect("read timeout")
            .expect("read response");
        assert!(read > 0, "unexpected EOF before response headers");
        buffered.extend_from_slice(&temp[..read]);
    }
    let header_end = header_end.expect("header terminator");
    let head = std::str::from_utf8(&buffered[..header_end])
        .expect("UTF-8 head")
        .to_owned();
    let mut lines = head.split("\r\n");
    let status_line = lines.next().expect("status");
    assert!(
        status_line.contains(" 200 "),
        "unexpected status line: {status_line}"
    );
    let mut content_length = None;
    for line in lines {
        if let Some((name, value)) = line.split_once(':') {
            if name.eq_ignore_ascii_case("content-length") {
                content_length = value.trim().parse::<usize>().ok();
            }
            if name.eq_ignore_ascii_case("connection") {
                assert_eq!(value.trim(), "keep-alive");
            }
        }
    }
    let length = content_length.expect("content length");
    let body_start = header_end + 4;
    while buffered.len() < body_start + length {
        let mut temp = [0u8; 1024];
        let read = timeout(Duration::from_secs(2), stream.read(&mut temp))
            .await
            .expect("read timeout")
            .expect("read body");
        assert!(read > 0, "unexpected EOF before body");
        buffered.extend_from_slice(&temp[..read]);
    }
    let body = buffered[body_start..body_start + length].to_vec();
    buffered.drain(..body_start + length);
    body
}

#[tokio::test]
async fn directory_reserved_scope_never_forwards_and_returns_local_directory() {
    let upstream = TestUpstream::start(Plan::ok("forwarded")).await;
    let snapshot = snapshot_with_entries(
        9,
        &[("root", "/", &format!("{}/", upstream.base_url()))],
        true,
    );
    let gateway = start_gateway(snapshot).await;

    let directory = send_request(gateway.addr(), "GET", "/api/directory?x=1", &[], None).await;
    assert_eq!(directory.status, 200);
    assert_eq!(directory.header("content-type"), Some("application/json"));
    let text = String::from_utf8(directory.body.clone()).expect("UTF-8 directory");
    assert!(text.contains("\"snapshot_version\":9"));
    assert!(text.contains("\"entry_id\":\"root\""));
    assert!(!text.contains("upstream"));
    assert!(!text.contains("127.0.0.1"));
    assert!(upstream.requests().is_empty());

    let nested = send_request(gateway.addr(), "GET", "/api/directory/node-a", &[], None).await;
    assert_eq!(nested.status, 404);
    assert_eq!(nested.header("content-type"), Some("application/json"));
    let method = send_request(gateway.addr(), "POST", "/api/directory", &[], Some(b"x")).await;
    assert_eq!(method.status, 405);
    assert_eq!(method.header("allow"), Some("GET"));
    let node = send_request(gateway.addr(), "POST", "/node:gpu/api/v1", &[], None).await;
    assert_eq!(node.status, 501);
    let remote_dir = send_request(
        gateway.addr(),
        "GET",
        "/node:gpu/api/directory/?k=1",
        &[],
        None,
    )
    .await;
    assert_eq!(remote_dir.status, 404);
    assert_eq!(remote_dir.header("content-type"), Some("application/json"));
    let remote_method =
        send_request(gateway.addr(), "POST", "/node:gpu/api/directory", &[], None).await;
    assert_eq!(remote_method.status, 405);
    assert_eq!(remote_method.header("allow"), Some("GET"));
    for target in [
        "/api/node:gpu/v1",
        "/node:gpu/node:other/api/v1",
        "/node:gpu/api/node:other/v1",
        "/node:gpu/tcp/node:other/web",
    ] {
        let response = send_request(gateway.addr(), "GET", target, &[], None).await;
        assert_eq!(response.status, 404, "unexpected response for {target}");
    }
    assert!(upstream.requests().is_empty());

    let not_reserved = send_request(gateway.addr(), "GET", "/api/directoryfoo/x", &[], None).await;
    assert_eq!(not_reserved.status, 200);
    assert_eq!(not_reserved.body, b"forwarded");
    assert_eq!(
        upstream.requests().last().expect("recorded").target,
        "/directoryfoo/x"
    );
}

#[tokio::test]
async fn until_eof_response_streams_then_closes_client_connection() {
    let upstream = TestUpstream::start(Plan::UntilEof {
        chunks: vec![(b"part1".to_vec(), 0), (b"part2".to_vec(), 100)],
    })
    .await;
    let gateway = start_gateway(single_route(
        "m",
        "/eof/",
        &format!("{}/", upstream.base_url()),
    ))
    .await;
    let response = send_request(gateway.addr(), "GET", "/api/eof/stream", &[], None).await;
    assert_eq!(response.status, 200);
    assert_eq!(response.body, b"part1part2");
    assert_eq!(response.header("connection"), Some("close"));
    assert_eq!(response.header("transfer-encoding"), None);
    assert_eq!(response.header("content-length"), None);
}

#[tokio::test]
async fn disabled_groups_return_not_found() {
    let upstream = TestUpstream::start(Plan::ok("no")).await;
    let snapshot = snapshot_with_entries(
        1,
        &[("m", "/off/", &format!("{}/", upstream.base_url()))],
        false,
    );
    let gateway = start_gateway(snapshot).await;
    let response = send_request(gateway.addr(), "GET", "/api/off/x", &[], None).await;
    assert_eq!(response.status, 404);
    assert!(upstream.requests().is_empty());
}

#[tokio::test]
async fn invalid_paths_are_rejected_before_any_upstream_tcp_accept() {
    let upstream = TestUpstream::start(Plan::ok("ok")).await;
    let gateway = start_gateway(single_route(
        "m",
        "/ollama/",
        &format!("{}/", upstream.base_url()),
    ))
    .await;

    let invalid_requests = [
        "GET /api/ollama/bad%2 HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n",
        "GET /api/ollama/%ZZ HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n",
        "GET /api/ollama/../secret HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n",
        "GET /api/ollama/a\\b HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n",
        "GET /api/ollama/a#frag HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n",
    ];
    for raw in invalid_requests {
        let response = send_raw(gateway.addr(), raw.as_bytes()).await;
        assert_eq!(
            parse_response(&response).status,
            400,
            "expected 400 for {raw:?}"
        );
    }
    // Reserved directory requests are served locally and never touch upstream.
    let directory = send_request(gateway.addr(), "GET", "/api/directory", &[], None).await;
    assert_eq!(directory.status, 200);
    sleep(Duration::from_millis(50)).await;
    assert_eq!(
        upstream.accepts(),
        0,
        "invalid or reserved requests must not open upstream TCP connections"
    );

    let ok = send_request(gateway.addr(), "GET", "/api/ollama/x", &[], None).await;
    assert_eq!(ok.status, 200);
    sleep(Duration::from_millis(20)).await;
    assert_eq!(upstream.accepts(), 1);
}

#[tokio::test]
async fn request_message_boundaries_reject_ambiguous_framing_before_upstream() {
    let upstream = TestUpstream::start(Plan::ok("ok")).await;
    let gateway = start_gateway(single_route(
        "m",
        "/m/",
        &format!("{}/", upstream.base_url()),
    ))
    .await;

    let invalid_requests: Vec<Vec<u8>> = vec![
        b"POST /api/m/x HTTP/1.1\r\nHost: t\r\nContent-Length: 4\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n4\r\nbody\r\n0\r\n\r\n".to_vec(),
        b"POST /api/m/x HTTP/1.1\r\nHost: t\r\nContent-Length: 4\r\nContent-Length: 4\r\nConnection: close\r\n\r\nbody".to_vec(),
        b"POST /api/m/x HTTP/1.1\r\nHost: t\r\nContent-Length: 4\r\nContent-Length: 5\r\nConnection: close\r\n\r\nbody".to_vec(),
        b"POST /api/m/x HTTP/1.1\r\nHost: t\r\nContent-Length: 4, 4\r\nConnection: close\r\n\r\nbody".to_vec(),
        b"POST /api/m/x HTTP/1.1\r\nHost: t\r\nContent-Length: +4\r\nConnection: close\r\n\r\nbody".to_vec(),
        b"POST /api/m/x HTTP/1.1\r\nHost: t\r\nTransfer-Encoding: gzip\r\nConnection: close\r\n\r\n".to_vec(),
        b"POST /api/m/x HTTP/1.1\r\nHost: t\r\nTransfer-Encoding: chunked\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n0\r\n\r\n".to_vec(),
        b"POST /api/m/x HTTP/1.1\r\nHost: t\r\nTransfer-Encoding: chunked, identity\r\nConnection: close\r\n\r\n0\r\n\r\n".to_vec(),
        b"GET /api/m/x HTTP/1.1\r\nHost: t\r\nX-Test: a\r\n folded\r\nConnection: close\r\n\r\n".to_vec(),
        b"POST /api/m/x HTTP/1.1\r\nHost: t\r\nContent-Length : 4\r\nConnection: close\r\n\r\nbody".to_vec(),
        b"GET /api/m/x HTTP/1.1\r\nHost: t\r\nX-Nul: a\0b\r\nConnection: close\r\n\r\n".to_vec(),
        b"GET /api/m/x HTTP/1.1\r\nHost: t\r\nBad Header: value\r\nConnection: close\r\n\r\n".to_vec(),
    ];
    for raw in invalid_requests {
        let response = send_raw(gateway.addr(), &raw).await;
        assert_eq!(
            parse_response(&response).status,
            400,
            "expected 400 for {:?}",
            String::from_utf8_lossy(&raw)
        );
    }
    sleep(Duration::from_millis(50)).await;
    assert_eq!(upstream.accepts(), 0);

    let version = send_raw(
        gateway.addr(),
        b"GET /api/m/x HTTP/2.0\r\nHost: t\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert_eq!(parse_response(&version).status, 505);
    assert_eq!(upstream.accepts(), 0);

    let ok = send_request(gateway.addr(), "GET", "/api/m/x", &[], None).await;
    assert_eq!(ok.status, 200);
    sleep(Duration::from_millis(20)).await;
    assert_eq!(upstream.accepts(), 1);
}

#[tokio::test]
async fn request_chunked_and_early_eof_boundaries_are_controlled() {
    let upstream = TestUpstream::start(Plan::ok("ok")).await;
    let gateway = start_gateway(single_route(
        "m",
        "/m/",
        &format!("{}/", upstream.base_url()),
    ))
    .await;

    // Invalid chunk size.
    let bad_size = send_raw(
        gateway.addr(),
        b"POST /api/m/x HTTP/1.1\r\nHost: t\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\nZ\r\nabc\r\n",
    )
    .await;
    assert_eq!(parse_response(&bad_size).status, 400);

    // Bad CRLF after a chunk.
    let bad_crlf = send_raw(
        gateway.addr(),
        b"POST /api/m/x HTTP/1.1\r\nHost: t\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n3\r\nabcXX",
    )
    .await;
    assert_eq!(parse_response(&bad_crlf).status, 400);

    // Oversized chunk-size line.
    let mut long_chunk = b"POST /api/m/x HTTP/1.1\r\nHost: t\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n".to_vec();
    long_chunk.extend(vec![b'0'; 1100]);
    long_chunk.extend_from_slice(b"\r\n\r\n");
    let long_chunk = send_raw(gateway.addr(), &long_chunk).await;
    assert_eq!(parse_response(&long_chunk).status, 400);

    // Malformed chunk trailer.
    let bad_trailer = send_raw(
        gateway.addr(),
        b"POST /api/m/x HTTP/1.1\r\nHost: t\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n3\r\nabc\r\n0\r\nbad-trailer\r\n\r\n",
    )
    .await;
    assert_eq!(parse_response(&bad_trailer).status, 400);

    // Oversized trailers.
    let mut huge_trailers = b"POST /api/m/x HTTP/1.1\r\nHost: t\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n0\r\n".to_vec();
    for index in 0..20 {
        huge_trailers.extend_from_slice(format!("X-T{index}: {}\r\n", "a".repeat(500)).as_bytes());
    }
    huge_trailers.extend_from_slice(b"\r\n");
    let huge_trailers = send_raw(gateway.addr(), &huge_trailers).await;
    assert_eq!(parse_response(&huge_trailers).status, 400);

    // Early EOF for Content-Length body.
    let early_cl = send_raw_then_shutdown_write(
        gateway.addr(),
        b"POST /api/m/x HTTP/1.1\r\nHost: t\r\nContent-Length: 10\r\nConnection: close\r\n\r\nabc",
    )
    .await;
    assert_eq!(parse_response(&early_cl).status, 400);

    // Early EOF inside a chunked body without the terminal chunk.
    let early_chunked = send_raw_then_shutdown_write(
        gateway.addr(),
        b"POST /api/m/x HTTP/1.1\r\nHost: t\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n3\r\nabc\r\n",
    )
    .await;
    assert_eq!(parse_response(&early_chunked).status, 400);

    // A well-formed chunked request with a valid trailer still works.
    let valid = send_raw(
        gateway.addr(),
        b"POST /api/m/x HTTP/1.1\r\nHost: t\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n5\r\nhello\r\n0\r\nX-Trailer: yes\r\n\r\n",
    )
    .await;
    let valid = parse_response(&valid);
    assert_eq!(valid.status, 200);
    assert_eq!(upstream.requests().last().expect("recorded").body, b"hello");
}

#[tokio::test]
async fn response_message_boundaries_reject_invalid_framing_and_expose_truncation() {
    let invalid_responses: Vec<Vec<u8>> = vec![
        b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nContent-Length: 5\r\nConnection: close\r\n\r\nhello".to_vec(),
        b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nContent-Length: 6\r\nConnection: close\r\n\r\nhello".to_vec(),
        b"HTTP/1.1 200 OK\r\nContent-Length: 5, 5\r\nConnection: close\r\n\r\nhello".to_vec(),
        b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n0\r\n\r\n".to_vec(),
        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip\r\nConnection: close\r\n\r\nhello".to_vec(),
        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n0\r\n\r\n".to_vec(),
        b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n".to_vec(),
        b"HTTP/1.1 200 OK\r\nBadHeader\r\nConnection: close\r\n\r\n".to_vec(),
        {
            let mut raw = b"HTTP/1.1 200 OK\r\nX-Big: ".to_vec();
            raw.extend(vec![b'a'; 9000]);
            raw.extend_from_slice(b"\r\nConnection: close\r\n\r\n");
            raw
        },
    ];
    for raw in invalid_responses {
        let upstream = TestUpstream::start(Plan::Raw { bytes: raw }).await;
        let gateway = start_gateway(single_route(
            "m",
            "/r/",
            &format!("{}/", upstream.base_url()),
        ))
        .await;
        let response = send_request(gateway.addr(), "GET", "/api/r/x", &[], None).await;
        assert_eq!(
            response.status, 502,
            "invalid upstream framing must map to 502"
        );
    }

    // Upstream chunked response truncated before the terminal chunk: client
    // sees the partial stream and connection close, never a fabricated finish.
    let truncated = TestUpstream::start(Plan::Raw {
        bytes: b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n5\r\nhello\r\n"
            .to_vec(),
    })
    .await;
    let gateway = start_gateway(single_route(
        "m",
        "/r/",
        &format!("{}/", truncated.base_url()),
    ))
    .await;
    let raw = send_raw(gateway.addr(), &build_request("GET", "/api/r/x", &[], None)).await;
    let text = String::from_utf8_lossy(&raw).into_owned();
    assert!(text.starts_with("HTTP/1.1 200 OK\r\n"));
    assert!(text.contains("5\r\nhello\r\n"));
    assert!(!text.contains("0\r\n\r\n"));

    // Upstream sends an invalid chunk size after headers: client connection
    // closes without accepting a complete chunked body.
    let bad_chunk = TestUpstream::start(Plan::Raw {
        bytes: b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\nZ\r\nabc\r\n"
            .to_vec(),
    })
    .await;
    let gateway = start_gateway(single_route(
        "m",
        "/r/",
        &format!("{}/", bad_chunk.base_url()),
    ))
    .await;
    let raw = send_raw(gateway.addr(), &build_request("GET", "/api/r/x", &[], None)).await;
    let text = String::from_utf8_lossy(&raw).into_owned();
    assert!(text.starts_with("HTTP/1.1 200 OK\r\n"));
    assert!(
        text.ends_with("\r\n\r\n"),
        "invalid chunk must not be forwarded"
    );

    // Upstream chunk has bad trailing CRLF: connection closes mid-stream
    // instead of treating the chunk as complete.
    let bad_crlf = TestUpstream::start(Plan::Raw {
        bytes:
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n3\r\nabcXX"
                .to_vec(),
    })
    .await;
    let gateway = start_gateway(single_route(
        "m",
        "/r/",
        &format!("{}/", bad_crlf.base_url()),
    ))
    .await;
    let raw = send_raw(gateway.addr(), &build_request("GET", "/api/r/x", &[], None)).await;
    let text = String::from_utf8_lossy(&raw).into_owned();
    assert!(text.starts_with("HTTP/1.1 200 OK\r\n"));
    assert!(!text.contains("0\r\n\r\n"));
}

#[tokio::test]
async fn full_duplex_forwards_early_upstream_response_while_upload_is_in_progress() {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind upstream");
    let upstream_addr = listener.local_addr().expect("upstream addr");
    let (head_tx, mut head_rx) = mpsc::unbounded_channel::<String>();
    tokio::spawn(async move {
        let (stream, _) = listener.accept().await.expect("accept upstream");
        let mut reader = TestReader::new(stream);
        let (target, _, _) = read_request_head_metadata(&mut reader)
            .await
            .expect("read request head");
        let _ = head_tx.send(target);
        let mut stream = reader.stream;
        let body = b"early-response";
        let head = format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            body.len()
        );
        let _ = stream.write_all(head.as_bytes()).await;
        let _ = stream.write_all(body).await;
        let _ = stream.flush().await;
        // Hold the connection open briefly so the gateway must cancel the
        // upload rather than wait for request-body completion.
        sleep(Duration::from_millis(200)).await;
        let _ = stream.shutdown().await;
    });
    let gateway = start_gateway(single_route(
        "m",
        "/up/",
        &format!("http://127.0.0.1:{}/", upstream_addr.port()),
    ))
    .await;

    let mut client = TcpStream::connect(gateway.addr()).await.expect("connect");
    let head = "POST /api/up/x HTTP/1.1\r\nHost: t\r\nTransfer-Encoding: chunked\r\nTrailer: X-End\r\nConnection: close\r\n\r\n5\r\nparti\r\n";
    client.write_all(head.as_bytes()).await.expect("write head");
    client.flush().await.expect("flush head");
    assert!(
        timeout(Duration::from_secs(2), head_rx.recv())
            .await
            .expect("upstream head timeout")
            .is_some()
    );
    let mut response = Vec::new();
    timeout(Duration::from_secs(3), client.read_to_end(&mut response))
        .await
        .expect("early response timeout")
        .expect("read early response");
    let response = parse_response(&response);
    assert_eq!(response.status, 200);
    assert_eq!(response.body, b"early-response");
}

#[tokio::test]
async fn slow_client_response_consumer_applies_backpressure_without_unbounded_buffering() {
    const TOTAL: usize = 32 * 1024 * 1024;
    const CHUNK: usize = 32 * 1024;
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind upstream");
    let upstream_addr = listener.local_addr().expect("upstream addr");
    let sent = Arc::new(AtomicUsize::new(0));
    let sent_clone = Arc::clone(&sent);
    tokio::spawn(async move {
        let (stream, _) = listener.accept().await.expect("accept upstream");
        let mut reader = TestReader::new(stream);
        let _ = read_request_head_metadata(&mut reader).await;
        let mut stream = reader.stream;
        let head =
            format!("HTTP/1.1 200 OK\r\nContent-Length: {TOTAL}\r\nConnection: close\r\n\r\n");
        if stream.write_all(head.as_bytes()).await.is_err() {
            return;
        }
        let _ = stream.flush().await;
        let chunk = vec![b'x'; CHUNK];
        let mut remaining = TOTAL;
        while remaining > 0 {
            let take = remaining.min(CHUNK);
            if stream.write_all(&chunk[..take]).await.is_err() {
                return;
            }
            let _ = stream.flush().await;
            sent_clone.fetch_add(take, Ordering::SeqCst);
            remaining -= take;
            tokio::task::yield_now().await;
        }
        let _ = stream.shutdown().await;
    });
    let gateway = start_gateway(single_route(
        "m",
        "/bp/",
        &format!("http://127.0.0.1:{}/", upstream_addr.port()),
    ))
    .await;

    let mut client = TcpStream::connect(gateway.addr()).await.expect("connect");
    client
        .write_all(b"GET /api/bp/x HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n")
        .await
        .expect("write request");
    client.flush().await.expect("flush request");
    let mut received = Vec::new();
    let mut temp = [0u8; 8192];
    let mut header_end = None;
    while header_end.is_none() {
        let read = timeout(Duration::from_secs(2), client.read(&mut temp))
            .await
            .expect("header timeout")
            .expect("read header");
        assert!(read > 0, "unexpected EOF before headers");
        received.extend_from_slice(&temp[..read]);
        header_end = received.windows(4).position(|window| window == b"\r\n\r\n");
    }
    let header_end = header_end.expect("header terminator") + 4;
    sleep(Duration::from_millis(300)).await;
    let sent_while_paused = sent.load(Ordering::SeqCst);
    assert!(
        sent_while_paused < TOTAL / 2,
        "upstream was not backpressured while client paused: sent {sent_while_paused} of {TOTAL}"
    );
    loop {
        let read = timeout(Duration::from_secs(10), client.read(&mut temp))
            .await
            .expect("body timeout")
            .expect("read body");
        if read == 0 {
            break;
        }
        received.extend_from_slice(&temp[..read]);
    }
    assert_eq!(received.len() - header_end, TOTAL);
    assert!(received[header_end..].iter().all(|byte| *byte == b'x'));
    assert_eq!(sent.load(Ordering::SeqCst), TOTAL);
}

#[tokio::test]
async fn slow_upstream_request_consumer_applies_backpressure_without_unbounded_buffering() {
    const TOTAL: usize = 32 * 1024 * 1024;
    const CHUNK: usize = 64 * 1024;
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind upstream");
    let upstream_addr = listener.local_addr().expect("upstream addr");
    let (release_tx, mut release_rx) = mpsc::unbounded_channel::<()>();
    let (result_tx, mut result_rx) = mpsc::unbounded_channel::<(usize, u64)>();
    tokio::spawn(async move {
        let (stream, _) = listener.accept().await.expect("accept upstream");
        let mut reader = TestReader::new(stream);
        let (_, content_length, _) = read_request_head_metadata(&mut reader)
            .await
            .expect("read request head");
        let expected = content_length.expect("content length");
        let _ = release_rx.recv().await;
        let mut received = 0usize;
        let mut checksum = 0u64;
        while received < expected {
            let available = reader.buffer.len() - reader.pos;
            if available > 0 {
                let take = (expected - received).min(available);
                let slice = &reader.buffer[reader.pos..reader.pos + take];
                checksum += slice.iter().map(|byte| u64::from(*byte)).sum::<u64>();
                reader.pos += take;
                received += take;
                continue;
            }
            reader.fill().await.expect("upstream read");
            if reader.buffer.len() == reader.pos {
                break;
            }
        }
        let mut stream = reader.stream;
        let _ = result_tx.send((received, checksum));
        let _ = stream
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
            .await;
        let _ = stream.flush().await;
        let _ = stream.shutdown().await;
    });
    let gateway = start_gateway(single_route(
        "m",
        "/upbp/",
        &format!("http://127.0.0.1:{}/", upstream_addr.port()),
    ))
    .await;

    let written = Arc::new(AtomicUsize::new(0));
    let written_client = Arc::clone(&written);
    let gateway_addr = gateway.addr();
    let client_task = tokio::spawn(async move {
        let mut stream = TcpStream::connect(gateway_addr).await.expect("connect");
        let head = format!(
            "POST /api/upbp/x HTTP/1.1\r\nHost: t\r\nContent-Length: {TOTAL}\r\nConnection: close\r\n\r\n"
        );
        stream.write_all(head.as_bytes()).await.expect("write head");
        stream.flush().await.expect("flush head");
        let chunk = vec![b'y'; CHUNK];
        let mut written_now = 0usize;
        while written_now < TOTAL {
            let take = (TOTAL - written_now).min(CHUNK);
            stream
                .write_all(&chunk[..take])
                .await
                .expect("write body chunk");
            stream.flush().await.expect("flush body chunk");
            written_now += take;
            written_client.store(written_now, Ordering::SeqCst);
            tokio::task::yield_now().await;
        }
        let mut response = Vec::new();
        stream
            .read_to_end(&mut response)
            .await
            .expect("read response");
        (written_now, response)
    });

    sleep(Duration::from_millis(300)).await;
    let written_while_blocked = written.load(Ordering::SeqCst);
    assert!(
        written_while_blocked < TOTAL / 2,
        "client upload was not backpressured: wrote {written_while_blocked} of {TOTAL}"
    );
    let _ = release_tx.send(());
    let (written_total, response) = timeout(Duration::from_secs(10), client_task)
        .await
        .expect("client timeout")
        .expect("client task");
    assert_eq!(written_total, TOTAL);
    let response = parse_response(&response);
    assert_eq!(response.status, 200);
    assert_eq!(response.body, b"ok");
    let (received, checksum) = timeout(Duration::from_secs(2), result_rx.recv())
        .await
        .expect("upstream result timeout")
        .expect("upstream result");
    assert_eq!(received, TOTAL);
    assert_eq!(checksum, TOTAL as u64 * u64::from(b'y'));
}

#[tokio::test]
async fn client_cancel_while_upstream_is_silent_releases_upstream_connection() {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind silent upstream");
    let upstream_addr = listener.local_addr().expect("upstream addr");
    let (accepted_tx, mut accepted_rx) = mpsc::unbounded_channel::<()>();
    let (closed_tx, mut closed_rx) = mpsc::unbounded_channel::<()>();
    let accepted_clone = accepted_tx.clone();
    let closed_clone = closed_tx.clone();
    tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                break;
            };
            let accepted = accepted_clone.clone();
            let closed = closed_clone.clone();
            tokio::spawn(async move {
                let mut reader = TestReader::new(stream);
                let Ok((_, content_length, _)) = read_request_head_metadata(&mut reader).await
                else {
                    let _ = closed.send(());
                    return;
                };
                if let Some(length) = content_length
                    && length > 0
                    && reader.read_exact(length).await.is_err()
                {
                    let _ = closed.send(());
                    return;
                }
                let _ = accepted.send(());
                let mut probe = [0u8; 1];
                loop {
                    match reader.stream.read(&mut probe).await {
                        Ok(0) | Err(_) => {
                            let _ = closed.send(());
                            break;
                        }
                        Ok(_) => {}
                    }
                }
            });
        }
    });
    let gateway = start_gateway(single_route(
        "m",
        "/silent/",
        &format!("http://127.0.0.1:{}/", upstream_addr.port()),
    ))
    .await;

    let mut get_client = TcpStream::connect(gateway.addr()).await.expect("connect");
    get_client
        .write_all(b"GET /api/silent/a HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n")
        .await
        .expect("write GET");
    get_client.flush().await.expect("flush GET");
    timeout(Duration::from_secs(2), accepted_rx.recv())
        .await
        .expect("upstream accept timeout")
        .expect("accepted");
    drop(get_client);
    timeout(Duration::from_secs(2), closed_rx.recv())
        .await
        .expect("GET cancel did not release upstream in time")
        .expect("closed");

    let mut post_client = TcpStream::connect(gateway.addr()).await.expect("connect");
    post_client
        .write_all(b"POST /api/silent/b HTTP/1.1\r\nHost: t\r\nContent-Length: 3\r\nConnection: close\r\n\r\nabc")
        .await
        .expect("write POST");
    post_client.flush().await.expect("flush POST");
    timeout(Duration::from_secs(2), accepted_rx.recv())
        .await
        .expect("second upstream accept timeout")
        .expect("accepted");
    drop(post_client);
    timeout(Duration::from_secs(2), closed_rx.recv())
        .await
        .expect("POST cancel did not release upstream in time")
        .expect("closed");

    let mut chunked_client = TcpStream::connect(gateway.addr()).await.expect("connect");
    chunked_client
        .write_all(b"POST /api/silent/c HTTP/1.1\r\nHost: t\r\nTransfer-Encoding: chunked\r\nTrailer: X-End\r\nConnection: close\r\n\r\n3\r\nabc\r\n")
        .await
        .expect("write chunked POST");
    chunked_client.flush().await.expect("flush chunked POST");
    timeout(Duration::from_secs(2), accepted_rx.recv())
        .await
        .expect("third upstream accept timeout")
        .expect("accepted");
    drop(chunked_client);
    timeout(Duration::from_secs(2), closed_rx.recv())
        .await
        .expect("chunked POST cancel did not release upstream in time")
        .expect("closed");

    let directory = send_request(gateway.addr(), "GET", "/api/directory", &[], None).await;
    assert_eq!(directory.status, 200);
}

#[tokio::test]
async fn same_gateway_instance_recovers_after_upstream_interruption() {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind flaky upstream");
    let upstream_addr = listener.local_addr().expect("upstream addr");
    let connection_index = Arc::new(AtomicUsize::new(0));
    let index_clone = Arc::clone(&connection_index);
    tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                break;
            };
            let index = index_clone.fetch_add(1, Ordering::SeqCst) + 1;
            tokio::spawn(async move {
                let mut reader = TestReader::new(stream);
                if read_request_head_metadata(&mut reader).await.is_err() {
                    return;
                }
                let mut stream = reader.stream;
                match index {
                    1 => {
                        // Close before any response bytes.
                    }
                    2 => {
                        let _ = stream
                            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 9\r\nConnection: close\r\n\r\nrecovered")
                            .await;
                    }
                    3 => {
                        let _ = stream
                            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\nConnection: close\r\n\r\nabc")
                            .await;
                    }
                    _ => {
                        let _ = stream
                            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\nConnection: close\r\n\r\nok2")
                            .await;
                    }
                }
                let _ = stream.flush().await;
                let _ = stream.shutdown().await;
            });
        }
    });
    let gateway = start_gateway(single_route(
        "m",
        "/flaky/",
        &format!("http://127.0.0.1:{}/", upstream_addr.port()),
    ))
    .await;

    let first = send_request(gateway.addr(), "GET", "/api/flaky/1", &[], None).await;
    assert_eq!(first.status, 502);
    let second = send_request(gateway.addr(), "GET", "/api/flaky/2", &[], None).await;
    assert_eq!(second.status, 200);
    assert_eq!(second.body, b"recovered");
    let third_raw = send_raw(
        gateway.addr(),
        &build_request("GET", "/api/flaky/3", &[], None),
    )
    .await;
    let third = parse_response(&third_raw);
    assert_eq!(third.status, 200);
    assert_eq!(third.header("content-length"), Some("10"));
    assert_eq!(third.raw_body, b"abc");
    let fourth = send_request(gateway.addr(), "GET", "/api/flaky/4", &[], None).await;
    assert_eq!(fourth.status, 200);
    assert_eq!(fourth.body, b"ok2");
    assert!(connection_index.load(Ordering::SeqCst) >= 4);
}

#[tokio::test]
async fn connection_budget_limits_concurrency_and_releases_after_completion() {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind slow upstream");
    let upstream_addr = listener.local_addr().expect("upstream addr");
    let accepts = Arc::new(AtomicUsize::new(0));
    let accepts_clone = Arc::clone(&accepts);
    tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                break;
            };
            accepts_clone.fetch_add(1, Ordering::SeqCst);
            tokio::spawn(async move {
                let mut reader = TestReader::new(stream);
                let _ = read_request_head_metadata(&mut reader).await;
                sleep(Duration::from_millis(250)).await;
                let mut stream = reader.stream;
                let _ = stream
                    .write_all(
                        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
                    )
                    .await;
                let _ = stream.flush().await;
                let _ = stream.shutdown().await;
            });
        }
    });
    let gateway = start_gateway_with_limits(
        single_route(
            "m",
            "/slow/",
            &format!("http://127.0.0.1:{}/", upstream_addr.port()),
        ),
        GatewayLimits {
            max_concurrent_connections: 2,
            ..GatewayLimits::default()
        },
    )
    .await;
    assert_eq!(gateway.server.limits().max_concurrent_connections, 2);

    let gateway_addr = gateway.addr();
    let first =
        tokio::spawn(
            async move { send_request(gateway_addr, "GET", "/api/slow/1", &[], None).await },
        );
    let second =
        tokio::spawn(
            async move { send_request(gateway_addr, "GET", "/api/slow/2", &[], None).await },
        );
    let deadline = Instant::now() + Duration::from_secs(2);
    while accepts.load(Ordering::SeqCst) < 2 && Instant::now() < deadline {
        sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(accepts.load(Ordering::SeqCst), 2);

    let mut overloaded = TcpStream::connect(gateway.addr()).await.expect("connect");
    overloaded
        .write_all(b"GET /api/slow/3 HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n")
        .await
        .expect("write overloaded");
    overloaded.flush().await.expect("flush overloaded");
    let mut overloaded_response = Vec::new();
    let _ = timeout(
        Duration::from_secs(1),
        overloaded.read_to_end(&mut overloaded_response),
    )
    .await
    .expect("overloaded connection must close promptly");
    assert!(
        overloaded_response.is_empty(),
        "overloaded connection must not receive a response"
    );
    assert_eq!(accepts.load(Ordering::SeqCst), 2);

    let first_response = first.await.expect("first task");
    let second_response = second.await.expect("second task");
    assert_eq!(first_response.status, 200);
    assert_eq!(second_response.status, 200);
    let deadline = Instant::now() + Duration::from_secs(2);
    while gateway.active_connections() != 0 && Instant::now() < deadline {
        sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(gateway.active_connections(), 0);

    let fourth = send_request(gateway.addr(), "GET", "/api/slow/4", &[], None).await;
    assert_eq!(fourth.status, 200);
    assert_eq!(accepts.load(Ordering::SeqCst), 3);
}

#[tokio::test]
async fn connection_buffer_budget_bounds_buffered_header_bytes_before_upstream() {
    let upstream = TestUpstream::start(Plan::ok("ok")).await;
    let gateway = start_gateway_with_limits(
        single_route("m", "/buf/", &format!("{}/", upstream.base_url())),
        GatewayLimits {
            max_concurrent_connections: 8,
            max_connection_buffer_bytes: 2048,
        },
    )
    .await;

    let mut raw = b"GET /api/buf/x HTTP/1.1\r\nHost: t\r\nX-Big: ".to_vec();
    raw.extend(vec![b'a'; 3000]);
    raw.extend_from_slice(b"\r\nConnection: close\r\n\r\n");
    let response = send_raw(gateway.addr(), &raw).await;
    assert_eq!(parse_response(&response).status, 431);
    sleep(Duration::from_millis(30)).await;
    assert_eq!(upstream.accepts(), 0);

    let mut many_headers = b"GET /api/buf/x HTTP/1.1\r\nHost: t\r\nConnection: close\r\n".to_vec();
    for index in 0..140 {
        many_headers.extend_from_slice(format!("X-H{index}: v\r\n").as_bytes());
    }
    many_headers.extend_from_slice(b"\r\n");
    let response = send_raw(gateway.addr(), &many_headers).await;
    assert_eq!(parse_response(&response).status, 431);
    assert_eq!(upstream.accepts(), 0);

    let ok = send_request(gateway.addr(), "GET", "/api/buf/x", &[], None).await;
    assert_eq!(ok.status, 200);
    assert_eq!(upstream.accepts(), 1);
}

#[tokio::test]
async fn errors_close_connections_without_parsing_trailing_request_bytes() {
    let upstream = TestUpstream::start(Plan::ok("ok")).await;
    let gateway = start_gateway(single_route(
        "m",
        "/m/",
        &format!("{}/", upstream.base_url()),
    ))
    .await;

    // Header error followed by valid request bytes in the same connection:
    // only one 400 is written and the connection closes.
    let raw = b"GET /api/m/x HTTP/1.1\r\nHost: t\r\nContent-Length: 4\r\nTransfer-Encoding: chunked\r\nConnection: keep-alive\r\n\r\nGET /api/m/next HTTP/1.1\r\nHost: t\r\n\r\n";
    let response = send_raw(gateway.addr(), raw).await;
    let text = String::from_utf8_lossy(&response).into_owned();
    assert_eq!(parse_response(&response).status, 400);
    assert_eq!(text.matches("HTTP/1.1 ").count(), 1);
    sleep(Duration::from_millis(30)).await;
    assert_eq!(upstream.accepts(), 0);

    // 404 followed by a valid request on the same connection: closes after
    // the single error response.
    let raw = b"GET /api/not-registered HTTP/1.1\r\nHost: t\r\nConnection: keep-alive\r\n\r\nGET /api/m/next HTTP/1.1\r\nHost: t\r\n\r\n";
    let response = send_raw(gateway.addr(), raw).await;
    let text = String::from_utf8_lossy(&response).into_owned();
    assert_eq!(parse_response(&response).status, 404);
    assert_eq!(text.matches("HTTP/1.1 ").count(), 1);
    sleep(Duration::from_millis(30)).await;
    assert_eq!(upstream.accepts(), 0);

    // Body parse error on a routed request: upstream sees one connection (the
    // failed request), the trailing request line is not parsed as a second
    // request, and the client sees only one 400.
    let raw = b"POST /api/m/x HTTP/1.1\r\nHost: t\r\nTransfer-Encoding: chunked\r\nConnection: keep-alive\r\n\r\nZ\r\nGET /api/m/next HTTP/1.1\r\nHost: t\r\n\r\n";
    let response = send_raw(gateway.addr(), raw).await;
    let text = String::from_utf8_lossy(&response).into_owned();
    assert_eq!(parse_response(&response).status, 400);
    assert_eq!(text.matches("HTTP/1.1 ").count(), 1);
    sleep(Duration::from_millis(50)).await;
    assert_eq!(upstream.accepts(), 1);

    // A fresh connection works after all error paths.
    let ok = send_request(gateway.addr(), "GET", "/api/m/next", &[], None).await;
    assert_eq!(ok.status, 200);
    sleep(Duration::from_millis(30)).await;
    assert_eq!(upstream.accepts(), 2);
}

#[tokio::test]
async fn chunked_trailers_are_forwarded_verbatim_and_trailer_header_is_hop_by_hop() {
    let upstream = TestUpstream::start(Plan::ok("ok")).await;
    let gateway = start_gateway(single_route(
        "m",
        "/m/",
        &format!("{}/", upstream.base_url()),
    ))
    .await;
    let raw = b"POST /api/m/x HTTP/1.1\r\nHost: t\r\nTransfer-Encoding: chunked\r\nTrailer: X-Req-Trailer\r\nConnection: close\r\n\r\n5\r\nhello\r\n0\r\nX-Req-Trailer: yes\r\nX-Second: two\r\n\r\n";
    let response = send_raw(gateway.addr(), raw).await;
    assert_eq!(parse_response(&response).status, 200);
    let recorded = upstream.requests().last().expect("recorded").clone();
    assert_eq!(recorded.body, b"hello");
    assert_eq!(recorded.header("trailer"), None);
    assert_eq!(
        recorded.trailers,
        vec!["X-Req-Trailer: yes".to_owned(), "X-Second: two".to_owned()]
    );

    let response_upstream = TestUpstream::start(Plan::Raw {
        bytes: b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nTrailer: X-Resp-Trailer\r\nConnection: close\r\n\r\n2\r\nok\r\n0\r\nX-Resp-Trailer: done\r\nX-Second: two\r\n\r\n"
            .to_vec(),
    })
    .await;
    let gateway = start_gateway(single_route(
        "m",
        "/r/",
        &format!("{}/", response_upstream.base_url()),
    ))
    .await;
    let raw = send_raw(gateway.addr(), &build_request("GET", "/api/r/x", &[], None)).await;
    let text = String::from_utf8_lossy(&raw).into_owned();
    assert!(text.starts_with("HTTP/1.1 200 OK\r\n"));
    assert!(!text.contains("Trailer: X-Resp-Trailer"));
    assert!(text.ends_with("2\r\nok\r\n0\r\nX-Resp-Trailer: done\r\nX-Second: two\r\n\r\n"));
    let response = parse_response(&raw);
    assert_eq!(response.body, b"ok");
}

#[tokio::test]
async fn upload_failure_and_early_response_race_writes_exactly_one_response_head() {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind upstream");
    let upstream_addr = listener.local_addr().expect("upstream addr");
    tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let mut reader = TestReader::new(stream);
                if read_request_head_metadata(&mut reader).await.is_err() {
                    return;
                }
                let mut stream = reader.stream;
                let _ = stream
                    .write_all(
                        b"HTTP/1.1 200 OK\r\nContent-Length: 13\r\nConnection: close\r\n\r\nearly-response",
                    )
                    .await;
                let _ = stream.flush().await;
                let _ = stream.shutdown().await;
            });
        }
    });
    let gateway = start_gateway(single_route(
        "m",
        "/race/",
        &format!("http://127.0.0.1:{}/", upstream_addr.port()),
    ))
    .await;

    for iteration in 0..20 {
        let mut client = TcpStream::connect(gateway.addr())
            .await
            .expect("connect gateway");
        let head = "POST /api/race/x HTTP/1.1\r\nHost: t\r\nContent-Length: 65536\r\nConnection: close\r\n\r\n";
        client.write_all(head.as_bytes()).await.expect("write head");
        if iteration % 2 == 0 {
            let _ = client.write_all(b"partial").await;
        }
        client.flush().await.expect("flush partial");
        // Trigger an upload read failure (EOF before Content-Length) while the
        // upstream is concurrently producing an early response.
        client.shutdown().await.expect("shutdown write");
        let mut response = Vec::new();
        timeout(Duration::from_secs(3), client.read_to_end(&mut response))
            .await
            .expect("response timeout")
            .expect("read response");
        let text = String::from_utf8_lossy(&response).into_owned();
        assert_eq!(
            text.matches("HTTP/1.1 ").count(),
            1,
            "iteration {iteration}: expected exactly one response head, got {text:?}"
        );
        if text.starts_with("HTTP/1.1 400") {
            assert!(text.contains("invalid request body"));
        } else {
            assert!(text.starts_with("HTTP/1.1 200"));
            assert!(text.ends_with("early-response"));
        }
    }
}

#[tokio::test]
async fn mixed_public_and_listener_entries_share_connection_budget_and_release() {
    let silent_listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind silent upstream");
    let silent_addr = silent_listener.local_addr().expect("silent addr");
    let silent_accepts = Arc::new(AtomicUsize::new(0));
    let silent_accepts_clone = Arc::clone(&silent_accepts);
    tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = silent_listener.accept().await else {
                break;
            };
            silent_accepts_clone.fetch_add(1, Ordering::SeqCst);
            tokio::spawn(async move {
                let mut reader = TestReader::new(stream);
                let _ = read_request_head_metadata(&mut reader).await;
                let mut probe = [0u8; 1];
                loop {
                    match reader.stream.read(&mut probe).await {
                        Ok(0) | Err(_) => break,
                        Ok(_) => {}
                    }
                }
            });
        }
    });
    let ok_upstream = TestUpstream::start(Plan::ok("ok")).await;
    let silent_url = format!("http://127.0.0.1:{}/", silent_addr.port());
    let ok_url = ok_upstream.base_url();
    let snapshot = snapshot_with_entries(
        1,
        &[
            ("silent", "/silent/", silent_url.as_str()),
            ("ok", "/ok/", ok_url.as_str()),
        ],
        true,
    );
    let source = Arc::new(StaticSource {
        snapshot: Arc::new(snapshot),
    });
    let server = Arc::new(GatewayServer::with_limits(
        source,
        GatewayLimits {
            max_concurrent_connections: 2,
            ..GatewayLimits::default()
        },
    ));
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind gateway");
    let gateway_addr = listener.local_addr().expect("gateway addr");
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let server_task = Arc::clone(&server);
    let serve_handle = tokio::spawn(async move {
        server_task
            .serve_listener_with_policy(
                listener,
                shutdown_rx,
                Duration::from_millis(100),
                Duration::from_millis(120),
            )
            .await
    });

    // Two listener connections occupy both permits.
    let mut first = TcpStream::connect(gateway_addr).await.expect("connect 1");
    first
        .write_all(b"GET /api/silent/1 HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n")
        .await
        .expect("write 1");
    first.flush().await.expect("flush 1");
    let mut second = TcpStream::connect(gateway_addr).await.expect("connect 2");
    second
        .write_all(b"GET /api/silent/2 HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n")
        .await
        .expect("write 2");
    second.flush().await.expect("flush 2");
    let deadline = Instant::now() + Duration::from_secs(2);
    while silent_accepts.load(Ordering::SeqCst) < 2 && Instant::now() < deadline {
        sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(silent_accepts.load(Ordering::SeqCst), 2);
    assert_eq!(server.active_connections(), 2);

    // A third connection via the public single-stream entry is rejected by the
    // same shared permit budget and never reaches upstream.
    let pair_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind pair");
    let pair_addr = pair_listener.local_addr().expect("pair addr");
    let client_connect =
        tokio::spawn(async move { TcpStream::connect(pair_addr).await.expect("connect pair") });
    let (server_stream, _) = pair_listener.accept().await.expect("accept pair");
    let mut rejected_client = client_connect.await.expect("join connect");
    let rejected_task = {
        let server = Arc::clone(&server);
        tokio::spawn(async move {
            server.serve_connection(server_stream).await;
        })
    };
    let mut rejected_bytes = [0u8; 16];
    let read = timeout(
        Duration::from_secs(1),
        rejected_client.read(&mut rejected_bytes),
    )
    .await
    .expect("rejected connection closes promptly")
    .expect("read rejected connection");
    assert_eq!(read, 0, "public entry over budget must close immediately");
    rejected_task.await.expect("rejected task");
    assert_eq!(server.active_connections(), 2);
    assert_eq!(ok_upstream.accepts(), 0);

    // Cancel the listener clients; permits and upstream connections release.
    drop(first);
    drop(second);
    let deadline = Instant::now() + Duration::from_secs(2);
    while server.active_connections() != 0 && Instant::now() < deadline {
        sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(server.active_connections(), 0);

    // The public entry now works through the same permit budget.
    let pair_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind pair 2");
    let pair_addr = pair_listener.local_addr().expect("pair addr 2");
    let client_connect =
        tokio::spawn(async move { TcpStream::connect(pair_addr).await.expect("connect pair 2") });
    let (server_stream, _) = pair_listener.accept().await.expect("accept pair 2");
    let mut accepted_client = client_connect.await.expect("join connect 2");
    let served_task = {
        let server = Arc::clone(&server);
        tokio::spawn(async move {
            server.serve_connection(server_stream).await;
        })
    };
    accepted_client
        .write_all(b"GET /api/ok/x HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n")
        .await
        .expect("write public request");
    accepted_client.flush().await.expect("flush public request");
    let mut response = Vec::new();
    timeout(
        Duration::from_secs(2),
        accepted_client.read_to_end(&mut response),
    )
    .await
    .expect("public response timeout")
    .expect("read public response");
    assert_eq!(parse_response(&response).status, 200);
    served_task.await.expect("served task");
    assert_eq!(server.active_connections(), 0);
    assert_eq!(ok_upstream.accepts(), 1);

    let _ = shutdown_tx.send(true);
    let outcome = timeout(Duration::from_secs(2), serve_handle)
        .await
        .expect("gateway stop timeout")
        .expect("join gateway task");
    assert!(outcome.listener_error.is_none());
    assert!(!outcome.join_timed_out);
}

#[tokio::test]
async fn slow_upstream_request_consumer_with_trailer_header_still_applies_backpressure() {
    const TOTAL: usize = 32 * 1024 * 1024;
    const CHUNK: usize = 64 * 1024;
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind upstream");
    let upstream_addr = listener.local_addr().expect("upstream addr");
    let (release_tx, mut release_rx) = mpsc::unbounded_channel::<()>();
    let (result_tx, mut result_rx) = mpsc::unbounded_channel::<(usize, u64, Vec<String>)>();
    tokio::spawn(async move {
        let (stream, _) = listener.accept().await.expect("accept upstream");
        let mut reader = TestReader::new(stream);
        let _ = read_request_head_metadata(&mut reader)
            .await
            .expect("read request head");
        let _ = release_rx.recv().await;
        let mut received = 0usize;
        let mut checksum = 0u64;
        let mut trailers = Vec::new();
        loop {
            let line = reader
                .read_line()
                .await
                .expect("chunk line")
                .expect("chunk line");
            let text = String::from_utf8_lossy(&line);
            let size = usize::from_str_radix(text.split(';').next().unwrap_or("").trim(), 16)
                .expect("chunk size");
            if size == 0 {
                loop {
                    let trailer = reader.read_line().await.expect("trailer").expect("trailer");
                    if trailer.is_empty() {
                        break;
                    }
                    trailers.push(
                        String::from_utf8_lossy(&trailer)
                            .trim_end_matches("\r\n")
                            .to_owned(),
                    );
                }
                break;
            }
            let data = reader.read_exact(size).await.expect("chunk data");
            checksum += data.iter().map(|byte| u64::from(*byte)).sum::<u64>();
            received += data.len();
            let crlf = reader.read_exact(2).await.expect("crlf");
            assert_eq!(crlf, b"\r\n");
        }
        let mut stream = reader.stream;
        let _ = result_tx.send((received, checksum, trailers));
        let _ = stream
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
            .await;
        let _ = stream.flush().await;
        let _ = stream.shutdown().await;
    });
    let gateway = start_gateway(single_route(
        "m",
        "/upbpt/",
        &format!("http://127.0.0.1:{}/", upstream_addr.port()),
    ))
    .await;

    let written = Arc::new(AtomicUsize::new(0));
    let written_client = Arc::clone(&written);
    let gateway_addr = gateway.addr();
    let client_task = tokio::spawn(async move {
        let mut stream = TcpStream::connect(gateway_addr).await.expect("connect");
        let head = "POST /api/upbpt/x HTTP/1.1\r\nHost: t\r\nTransfer-Encoding: chunked\r\nTrailer: X-End\r\nConnection: close\r\n\r\n";
        stream.write_all(head.as_bytes()).await.expect("write head");
        stream.flush().await.expect("flush head");
        let chunk = vec![b'z'; CHUNK];
        let mut sent = 0usize;
        while sent < TOTAL {
            let take = (TOTAL - sent).min(CHUNK);
            stream
                .write_all(format!("{take:x}\r\n").as_bytes())
                .await
                .expect("write chunk size");
            stream
                .write_all(&chunk[..take])
                .await
                .expect("write body chunk");
            stream.write_all(b"\r\n").await.expect("write chunk crlf");
            stream.flush().await.expect("flush body chunk");
            sent += take;
            written_client.store(sent, Ordering::SeqCst);
            tokio::task::yield_now().await;
        }
        stream
            .write_all(b"0\r\nX-End: done\r\nX-Undeclared: two\r\n\r\n")
            .await
            .expect("write trailers");
        stream.flush().await.expect("flush trailers");
        let mut response = Vec::new();
        stream
            .read_to_end(&mut response)
            .await
            .expect("read response");
        (sent, response)
    });

    sleep(Duration::from_millis(300)).await;
    let written_while_blocked = written.load(Ordering::SeqCst);
    assert!(
        written_while_blocked < TOTAL / 2,
        "trailer streaming upload was not backpressured: wrote {written_while_blocked} of {TOTAL}"
    );
    let _ = release_tx.send(());
    let (written_total, response) = timeout(Duration::from_secs(10), client_task)
        .await
        .expect("client timeout")
        .expect("client task");
    assert_eq!(written_total, TOTAL);
    let response = parse_response(&response);
    assert_eq!(response.status, 200);
    assert_eq!(response.body, b"ok");
    let (received, checksum, trailers) = timeout(Duration::from_secs(2), result_rx.recv())
        .await
        .expect("upstream result timeout")
        .expect("upstream result");
    assert_eq!(received, TOTAL);
    assert_eq!(checksum, TOTAL as u64 * u64::from(b'z'));
    assert_eq!(
        trailers,
        vec!["X-End: done".to_owned(), "X-Undeclared: two".to_owned()]
    );
}

#[tokio::test]
async fn stop_during_trailer_streaming_closes_bounded_without_extra_error() {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind silent upstream");
    let upstream_addr = listener.local_addr().expect("upstream addr");
    let (accepted_tx, mut accepted_rx) = mpsc::unbounded_channel::<()>();
    let (closed_tx, mut closed_rx) = mpsc::unbounded_channel::<()>();
    tokio::spawn(async move {
        let (stream, _) = listener.accept().await.expect("accept upstream");
        let mut reader = TestReader::new(stream);
        let _ = read_request_head_metadata(&mut reader)
            .await
            .expect("read request head");
        let _ = accepted_tx.send(());
        let mut probe = [0u8; 1];
        loop {
            match reader.stream.read(&mut probe).await {
                Ok(0) | Err(_) => {
                    let _ = closed_tx.send(());
                    break;
                }
                Ok(_) => {}
            }
        }
    });
    let gateway = start_gateway(single_route(
        "m",
        "/stop-trailer/",
        &format!("http://127.0.0.1:{}/", upstream_addr.port()),
    ))
    .await;
    let mut client = TcpStream::connect(gateway.addr()).await.expect("connect");
    client
        .write_all(b"POST /api/stop-trailer/x HTTP/1.1\r\nHost: t\r\nTransfer-Encoding: chunked\r\nTrailer: X-End\r\nConnection: close\r\n\r\n5\r\nfirst\r\n")
        .await
        .expect("write partial chunked request");
    client.flush().await.expect("flush partial request");
    timeout(Duration::from_secs(2), accepted_rx.recv())
        .await
        .expect("upstream accept timeout")
        .expect("accepted");
    let started = Instant::now();
    let _ = gateway.shutdown.send(true);
    let mut response = Vec::new();
    timeout(Duration::from_secs(2), client.read_to_end(&mut response))
        .await
        .expect("client close timeout")
        .expect("read shutdown close");
    assert!(started.elapsed() <= Duration::from_secs(2));
    let text = String::from_utf8_lossy(&response);
    assert!(
        !text.contains("HTTP/1.1 400"),
        "stop during trailer streaming must not emit an extra error: {text}"
    );
    timeout(Duration::from_secs(2), closed_rx.recv())
        .await
        .expect("upstream close timeout")
        .expect("closed");
    let deadline = Instant::now() + Duration::from_secs(2);
    while gateway.active_connections() != 0 && Instant::now() < deadline {
        sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(gateway.active_connections(), 0);
}

#[tokio::test]
async fn header_count_boundary_and_internal_te_trailer_flags_do_not_leak() {
    let upstream = TestUpstream::start(Plan::ok("ok")).await;
    let gateway = start_gateway(single_route(
        "m",
        "/limits/",
        &format!("{}/", upstream.base_url()),
    ))
    .await;

    let mut request =
        b"GET /api/limits/x HTTP/1.1\r\nHost: t\r\nConnection: close\r\nTE: trailers\r\n".to_vec();
    for index in 0..125 {
        request.extend_from_slice(format!("X-H{index}: v\r\n").as_bytes());
    }
    request.extend_from_slice(b"\r\n");
    let response = send_raw(gateway.addr(), &request).await;
    assert_eq!(parse_response(&response).status, 200);
    let recorded = upstream.requests().last().expect("recorded").clone();
    assert_eq!(recorded.header("te"), None);
    assert_eq!(recorded.header("trailer"), None);

    let mut oversized = b"GET /api/limits/x HTTP/1.1\r\nHost: t\r\nConnection: close\r\n".to_vec();
    for index in 0..127 {
        oversized.extend_from_slice(format!("X-H{index}: v\r\n").as_bytes());
    }
    oversized.extend_from_slice(b"\r\n");
    let response = send_raw(gateway.addr(), &oversized).await;
    assert_eq!(parse_response(&response).status, 431);
    assert_eq!(upstream.accepts(), 1);
}

#[tokio::test]
async fn response_trailers_preserve_undeclared_duplicates_case_order_and_limits() {
    // No Trailer declaration at all, duplicate fields, mixed case and order
    // must be forwarded verbatim on the client wire.
    let upstream = TestUpstream::start(Plan::Raw {
        bytes: b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n2\r\nok\r\n0\r\nX-First: one\r\nx-Case: V\r\nX-Dup: a\r\nX-Dup: b\r\n\r\n".to_vec(),
    })
    .await;
    let gateway = start_gateway(single_route(
        "m",
        "/rt/",
        &format!("{}/", upstream.base_url()),
    ))
    .await;
    let raw = send_raw(
        gateway.addr(),
        &build_request("GET", "/api/rt/x", &[], None),
    )
    .await;
    let text = String::from_utf8_lossy(&raw).into_owned();
    assert!(text.starts_with("HTTP/1.1 200 OK\r\n"));
    assert!(!text.to_ascii_lowercase().contains("\r\ntrailer:"));
    assert!(
        text.ends_with("2\r\nok\r\n0\r\nX-First: one\r\nx-Case: V\r\nX-Dup: a\r\nX-Dup: b\r\n\r\n")
    );
    assert_eq!(parse_response(&raw).body, b"ok");

    // Exactly 8192 bytes of trailer block are accepted verbatim.
    let value_len = 8192 - "X-Big: ".len() - 4;
    let line = format!("X-Big: {}\r\n", "a".repeat(value_len));
    let exact_block = format!("{line}\r\n");
    assert_eq!(exact_block.len(), 8192);
    let mut exact = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n2\r\nok\r\n0\r\n".to_vec();
    exact.extend_from_slice(exact_block.as_bytes());
    let upstream = TestUpstream::start(Plan::Raw { bytes: exact }).await;
    let gateway = start_gateway(single_route(
        "m",
        "/rt/",
        &format!("{}/", upstream.base_url()),
    ))
    .await;
    let raw = send_raw(
        gateway.addr(),
        &build_request("GET", "/api/rt/x", &[], None),
    )
    .await;
    let text = String::from_utf8_lossy(&raw).into_owned();
    assert!(text.starts_with("HTTP/1.1 200 OK\r\n"));
    assert!(text.ends_with(&format!("2\r\nok\r\n0\r\n{exact_block}")));
    assert_eq!(parse_response(&raw).body, b"ok");

    // One byte over the 8 KiB trailer budget closes after the response head/
    // body without forwarding a trailer or a fabricated terminal chunk.
    let over_len = 8193 - "X-Over: ".len() - 4;
    let over_line = format!("X-Over: {}\r\n", "b".repeat(over_len));
    let over_block = format!("{over_line}\r\n");
    assert_eq!(over_block.len(), 8193);
    let mut oversized = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n2\r\nok\r\n0\r\n".to_vec();
    oversized.extend_from_slice(over_block.as_bytes());
    let upstream = TestUpstream::start(Plan::Raw { bytes: oversized }).await;
    let gateway = start_gateway(single_route(
        "m",
        "/rt/",
        &format!("{}/", upstream.base_url()),
    ))
    .await;
    let raw = send_raw(
        gateway.addr(),
        &build_request("GET", "/api/rt/x", &[], None),
    )
    .await;
    let text = String::from_utf8_lossy(&raw).into_owned();
    assert!(text.starts_with("HTTP/1.1 200 OK\r\n"));
    assert!(text.contains("ok"));
    assert!(!text.contains("X-Over"));
    assert!(!text.ends_with("0\r\n\r\n"));

    // Illegal trailer line: response head/body may already be on the wire but
    // the connection closes without forwarding the invalid trailer.
    let upstream = TestUpstream::start(Plan::Raw {
        bytes: b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n2\r\nok\r\n0\r\nbad-trailer\r\n\r\n".to_vec(),
    })
    .await;
    let gateway = start_gateway(single_route(
        "m",
        "/rt/",
        &format!("{}/", upstream.base_url()),
    ))
    .await;
    let raw = send_raw(
        gateway.addr(),
        &build_request("GET", "/api/rt/x", &[], None),
    )
    .await;
    let text = String::from_utf8_lossy(&raw).into_owned();
    assert!(text.starts_with("HTTP/1.1 200 OK\r\n"));
    assert!(text.contains("ok"));
    assert!(!text.contains("bad-trailer"));
}

#[tokio::test]
async fn response_count_review() {
    for count in [126usize, 127, 128] {
        let bytes = format!(
            "HTTP/1.1 200 OK\r\n{}Content-Length: 2\r\n\r\nok",
            "X-Test: a\r\n".repeat(count - 1)
        )
        .into_bytes();
        let upstream = TestUpstream::start(Plan::Raw { bytes }).await;
        let gateway = start_gateway(single_route(
            "m",
            "/rt/",
            &format!("{}/", upstream.base_url()),
        ))
        .await;
        let raw = send_raw(
            gateway.addr(),
            &build_request("GET", "/api/rt/x", &[], None),
        )
        .await;
        eprintln!("count={count} bytes={}", raw.len());
        assert!(raw.starts_with(b"HTTP/1.1 200 OK") && raw.ends_with(b"ok"));
        assert_eq!(parse_response(&raw).body, b"ok");
    }

    // 129 upstream response fields must still be rejected by the preserved
    // 128-field input limit before reaching the client wire.
    let over = format!(
        "HTTP/1.1 200 OK\r\n{}Content-Length: 2\r\n\r\nok",
        "X-Test: a\r\n".repeat(128)
    )
    .into_bytes();
    let upstream = TestUpstream::start(Plan::Raw { bytes: over }).await;
    let gateway = start_gateway(single_route(
        "m",
        "/rt/",
        &format!("{}/", upstream.base_url()),
    ))
    .await;
    let response = send_request(gateway.addr(), "GET", "/api/rt/x", &[], None).await;
    assert_eq!(response.status, 502);
    assert_eq!(response.body, b"bad upstream response\n");
}

#[tokio::test]
async fn response_output_header_capacity_covers_chunked_and_trailers() {
    // 126-128 upstream fields with chunked framing and undeclared trailers:
    // gateway output adds Server/Connection/Transfer-Encoding and must still
    // fit its output head capacity while forwarding trailers verbatim.
    for count in [126usize, 127, 128] {
        let bytes = format!(
            "HTTP/1.1 200 OK\r\n{}Transfer-Encoding: chunked\r\n\r\n2\r\nok\r\n0\r\nX-Resp-Trailer: done\r\nX-Second: two\r\n\r\n",
            "X-Test: a\r\n".repeat(count - 1)
        )
        .into_bytes();
        let upstream = TestUpstream::start(Plan::Raw { bytes }).await;
        let gateway = start_gateway(single_route(
            "m",
            "/rtc/",
            &format!("{}/", upstream.base_url()),
        ))
        .await;
        let raw = send_raw(
            gateway.addr(),
            &build_request("GET", "/api/rtc/x", &[], None),
        )
        .await;
        let text = String::from_utf8_lossy(&raw).into_owned();
        assert!(
            text.starts_with("HTTP/1.1 200 OK\r\n"),
            "count={count} raw={text:?}"
        );
        assert!(!text.to_ascii_lowercase().contains("\r\ntrailer:"));
        assert!(
            text.ends_with("2\r\nok\r\n0\r\nX-Resp-Trailer: done\r\nX-Second: two\r\n\r\n"),
            "count={count} raw={text:?}"
        );
        assert_eq!(parse_response(&raw).body, b"ok");
    }

    // 128 upstream fields including a declared Trailer header: declaration is
    // stripped while both declared and undeclared trailers reach the client.
    let bytes = format!(
        "HTTP/1.1 200 OK\r\n{}Transfer-Encoding: chunked\r\nTrailer: X-Resp-Trailer\r\n\r\n2\r\nok\r\n0\r\nX-Resp-Trailer: done\r\nX-Second: two\r\n\r\n",
        "X-Test: a\r\n".repeat(126)
    )
    .into_bytes();
    let upstream = TestUpstream::start(Plan::Raw { bytes }).await;
    let gateway = start_gateway(single_route(
        "m",
        "/rtc/",
        &format!("{}/", upstream.base_url()),
    ))
    .await;
    let raw = send_raw(
        gateway.addr(),
        &build_request("GET", "/api/rtc/x", &[], None),
    )
    .await;
    let text = String::from_utf8_lossy(&raw).into_owned();
    assert!(text.starts_with("HTTP/1.1 200 OK\r\n"));
    assert!(!text.to_ascii_lowercase().contains("\r\ntrailer:"));
    assert!(text.ends_with("2\r\nok\r\n0\r\nX-Resp-Trailer: done\r\nX-Second: two\r\n\r\n"));
    assert_eq!(parse_response(&raw).body, b"ok");

    // 129 upstream fields with chunked framing also remain rejected by the
    // input header-count limit.
    let over = format!(
        "HTTP/1.1 200 OK\r\n{}Transfer-Encoding: chunked\r\n\r\n0\r\n\r\n",
        "X-Test: a\r\n".repeat(128)
    )
    .into_bytes();
    let upstream = TestUpstream::start(Plan::Raw { bytes: over }).await;
    let gateway = start_gateway(single_route(
        "m",
        "/rtc/",
        &format!("{}/", upstream.base_url()),
    ))
    .await;
    let response = send_request(gateway.addr(), "GET", "/api/rtc/x", &[], None).await;
    assert_eq!(response.status, 502);
    assert_eq!(response.body, b"bad upstream response\n");
}

#[tokio::test]
async fn response_output_head_bytes_allow_gateway_added_headers_within_input_limit() {
    let value = "a".repeat(8176);
    let mut head = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n".to_string();
    for index in 0..8 {
        head.push_str(&format!("X-Pad{index}: {value}\r\n"));
    }
    head.push_str("\r\n");
    let head_len = head.len();
    assert!(head_len <= 64 * 1024, "input head {head_len}");
    assert!(
        head_len + 64 > 64 * 1024,
        "test must exceed 64 KiB after added headers"
    );
    let mut bytes = head.into_bytes();
    bytes.extend_from_slice(b"ok");
    let upstream = TestUpstream::start(Plan::Raw { bytes }).await;
    let gateway = start_gateway(single_route(
        "m",
        "/rbytes/",
        &format!("{}/", upstream.base_url()),
    ))
    .await;
    let raw = send_raw(
        gateway.addr(),
        &build_request("GET", "/api/rbytes/x", &[], None),
    )
    .await;
    assert!(raw.starts_with(b"HTTP/1.1 200 OK"), "raw_len={}", raw.len());
    assert_eq!(parse_response(&raw).body, b"ok");

    // An upstream head over the 64 KiB input limit is still rejected.
    let mut over = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n".to_vec();
    let value = "b".repeat(8178);
    for index in 0..8 {
        over.extend_from_slice(format!("X-Over{index}: {value}\r\n").as_bytes());
    }
    over.extend_from_slice(b"\r\nok");
    assert!(over.len() > 64 * 1024 + 2);
    let upstream = TestUpstream::start(Plan::Raw { bytes: over }).await;
    let gateway = start_gateway(single_route(
        "m",
        "/rbytes/",
        &format!("{}/", upstream.base_url()),
    ))
    .await;
    let response = send_request(gateway.addr(), "GET", "/api/rbytes/x", &[], None).await;
    assert_eq!(response.status, 502);
    assert_eq!(response.body, b"bad upstream response\n");
}
