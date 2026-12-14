//! Integration tests for the CAB-008 local HTTP gateway (H1, mapping
//! boundaries, streaming, cancellation, and error recovery).

use std::io;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use nexcab_core::{EndpointType, RouteSnapshot, ServiceEntry, ServiceGroup, Upstream, Visibility};
use nexcab_gateway::{GatewayServer, SnapshotProvider};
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
}

impl GatewayGuard {
    fn addr(&self) -> SocketAddr {
        self.addr
    }
}

impl Drop for GatewayGuard {
    fn drop(&mut self) {
        let _ = self.shutdown.send(true);
    }
}

async fn start_gateway(snapshot: RouteSnapshot) -> GatewayGuard {
    let source = Arc::new(StaticSource {
        snapshot: Arc::new(snapshot),
    });
    let server = Arc::new(GatewayServer::new(source));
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
}

impl TestUpstream {
    async fn start(plan: Plan) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind upstream");
        let addr = listener.local_addr().expect("upstream addr");
        let requests = Arc::new(Mutex::new(Vec::new()));
        let requests_clone = Arc::clone(&requests);
        tokio::spawn(async move {
            loop {
                let Ok((stream, _peer)) = listener.accept().await else {
                    break;
                };
                let plan = plan.clone();
                let requests = Arc::clone(&requests_clone);
                tokio::spawn(async move {
                    handle_upstream(stream, plan, requests).await;
                });
            }
        });
        Self { addr, requests }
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
                        Some(_) => {}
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
                }
                break;
            }
            let data = reader.read_exact(size).await.expect("chunk data");
            body.extend_from_slice(&data);
            let crlf = reader.read_exact(2).await.expect("crlf");
            assert_eq!(crlf, b"\r\n");
            let _ = first_chunk_tx.send(data);
        }
        recorded_clone.lock().expect("lock").push((target, body));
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
    let head = "POST /api/upload/data HTTP/1.1\r\nHost: gateway.test\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n";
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
        .write_all(b"6\r\nsecond\r\n0\r\n\r\n")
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
    let node = send_request(gateway.addr(), "POST", "/api/node:gpu/v1", &[], None).await;
    assert_eq!(node.status, 501);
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
