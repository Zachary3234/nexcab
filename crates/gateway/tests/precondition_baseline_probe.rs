//! Isolated production baseline probes for gateway protocol prerequisites.
//!
//! These tests only use the public `GatewayServer` API and do not modify any
//! production source or manifest. They measure current observable behavior for
//! P-02 (early response Connection header and close) and H-08 (HTTP/1.0 with
//! chunked request body) before any Hyper production migration.

use std::io;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use nexcab_core::{EndpointType, RouteSnapshot, ServiceEntry, ServiceGroup, Upstream, Visibility};
use nexcab_gateway::{
    DEFAULT_MAX_CONCURRENT_CONNECTIONS, DEFAULT_MAX_CONNECTION_BUFFER_BYTES, GatewayLimits,
    GatewayServer, SnapshotProvider,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;
use tokio::time::timeout;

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

impl Drop for GatewayGuard {
    fn drop(&mut self) {
        let _ = self.shutdown.send(true);
    }
}

async fn start_gateway(upstream_port: u16) -> GatewayGuard {
    let groups = vec![ServiceGroup {
        group_id: "g".to_owned(),
        name: "Group".to_owned(),
        visibility: Visibility::Local,
        enabled: true,
        health_check: None,
        entries: vec![ServiceEntry {
            ws: None,
            entry_id: "m".to_owned(),
            name: "Entry".to_owned(),
            endpoint_type: EndpointType::HttpPath,
            endpoint: Some("/up/".to_owned()),
            upstream: Upstream::parse(
                &format!("http://127.0.0.1:{upstream_port}/"),
                EndpointType::HttpPath,
                "m",
            )
            .expect("valid upstream"),
            visibility: None,
            auth: false,
            health_check: None,
        }],
    }];
    let snapshot = Arc::new(RouteSnapshot::build(1, groups).expect("valid snapshot"));
    let source = Arc::new(StaticSource { snapshot });
    let server = Arc::new(GatewayServer::with_limits(source, GatewayLimits::default()));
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

fn parse_head(raw: &[u8]) -> (u16, Vec<(String, String)>) {
    let end = raw
        .windows(4)
        .position(|window| window == b"\r\n\r\n")
        .expect("response head terminator");
    let head = std::str::from_utf8(&raw[..end]).expect("UTF-8 head");
    let mut lines = head.split("\r\n");
    let status: u16 = lines
        .next()
        .expect("status line")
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
    (status, headers)
}

fn header_value<'a>(headers: &'a [(String, String)], name: &str) -> Option<&'a str> {
    headers
        .iter()
        .find(|(key, _)| key.eq_ignore_ascii_case(name))
        .map(|(_, value)| value.as_str())
}

#[derive(Clone)]
struct RecordedRequest {
    method: String,
    target: String,
    version: String,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

async fn read_request(stream: &mut TcpStream) -> io::Result<RecordedRequest> {
    let mut buffer = Vec::new();
    let mut temp = [0u8; 1024];
    while !buffer.windows(4).any(|window| window == b"\r\n\r\n") {
        let count = stream.read(&mut temp).await?;
        if count == 0 {
            return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "request head"));
        }
        buffer.extend_from_slice(&temp[..count]);
    }
    let head_end = buffer
        .windows(4)
        .position(|window| window == b"\r\n\r\n")
        .expect("head end")
        + 4;
    let head_text = String::from_utf8_lossy(&buffer[..head_end - 4]).into_owned();
    let mut lines = head_text.split("\r\n");
    let request_line = lines.next().expect("request line");
    let mut parts = request_line.split(' ');
    let method = parts.next().unwrap_or("").to_owned();
    let target = parts.next().unwrap_or("").to_owned();
    let version = parts.next().unwrap_or("").to_owned();
    let mut headers = Vec::new();
    for line in lines {
        if let Some((name, value)) = line.split_once(':') {
            headers.push((name.to_owned(), value.trim().to_owned()));
        }
    }
    let mut body = buffer[head_end..].to_vec();
    let chunked = header_value(&headers, "transfer-encoding")
        .is_some_and(|value| value.eq_ignore_ascii_case("chunked"));
    if chunked {
        let mut raw = body;
        loop {
            if let Some(decoded) = decode_complete_chunked(&raw) {
                body = decoded;
                break;
            }
            let count = stream.read(&mut temp).await?;
            if count == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "chunked request body",
                ));
            }
            raw.extend_from_slice(&temp[..count]);
        }
    } else if let Some(length) =
        header_value(&headers, "content-length").and_then(|value| value.parse::<usize>().ok())
    {
        while body.len() < length {
            let count = stream.read(&mut temp).await?;
            if count == 0 {
                return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "request body"));
            }
            body.extend_from_slice(&temp[..count]);
        }
        body.truncate(length);
    }
    Ok(RecordedRequest {
        method,
        target,
        version,
        headers,
        body,
    })
}

fn decode_complete_chunked(raw: &[u8]) -> Option<Vec<u8>> {
    let mut output = Vec::new();
    let mut index = 0usize;
    loop {
        let line_end = raw.get(index..)?.windows(2).position(|w| w == b"\r\n")?;
        let line = std::str::from_utf8(&raw[index..index + line_end]).ok()?;
        let size = usize::from_str_radix(line.split(';').next().unwrap_or(""), 16).ok()?;
        index += line_end + 2;
        if size == 0 {
            return Some(output);
        }
        if raw.len() < index + size + 2 {
            return None;
        }
        output.extend_from_slice(&raw[index..index + size]);
        index += size;
        if raw.get(index..index + 2)? != b"\r\n" {
            return None;
        }
        index += 2;
    }
}

async fn start_early_upstream() -> (u16, u16) {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind upstream");
    let addr = listener.local_addr().expect("upstream addr");
    tokio::spawn(async move {
        let Ok((stream, _)) = listener.accept().await else {
            return;
        };
        let mut stream = stream;
        let mut head = Vec::new();
        let mut temp = [0u8; 1024];
        while !head.windows(4).any(|window| window == b"\r\n\r\n") {
            match stream.read(&mut temp).await {
                Ok(0) | Err(_) => return,
                Ok(count) => head.extend_from_slice(&temp[..count]),
            }
        }
        let body = b"early-response";
        let head = format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            body.len()
        );
        let _ = stream.write_all(head.as_bytes()).await;
        let _ = stream.write_all(body).await;
        let _ = stream.flush().await;
        tokio::time::sleep(Duration::from_millis(200)).await;
        let _ = stream.shutdown().await;
    });
    (addr.port(), addr.port())
}

async fn early_response_case(connection_header: Option<&str>, label: &str) {
    let (port, _) = start_early_upstream().await;
    let gateway = start_gateway(port).await;
    let mut client = TcpStream::connect(gateway.addr).await.expect("connect");
    let connection_line = match connection_header {
        Some(value) => format!("Connection: {value}\r\n"),
        None => String::new(),
    };
    let request = format!(
        "POST /api/up/x HTTP/1.1\r\nHost: t\r\nContent-Length: 1048576\r\n{connection_line}\r\npartial"
    );
    client.write_all(request.as_bytes()).await.expect("write");
    client.flush().await.expect("flush");
    let mut response = Vec::new();
    timeout(Duration::from_secs(3), client.read_to_end(&mut response))
        .await
        .expect("early response read timeout")
        .expect("read early response");
    let (status, headers) = parse_head(&response);
    let header_end = response
        .windows(4)
        .position(|window| window == b"\r\n\r\n")
        .expect("header end")
        + 4;
    let body = String::from_utf8_lossy(&response[header_end..]).into_owned();
    let connection = header_value(&headers, "connection").unwrap_or("<absent>");
    let second_write = client
        .write_all(b"GET /api/up/x HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n")
        .await;
    let mut second = Vec::new();
    let second_read = timeout(Duration::from_millis(300), client.read(&mut [0u8; 64])).await;
    let second_bytes = match &second_read {
        Ok(Ok(count)) => {
            second.extend_from_slice(&vec![0u8; *count]);
            *count
        }
        _ => 0,
    };
    println!(
        "PRECONDITION_BASELINE label={label} status={status} connection_header={connection} body={body:?} actual_close=true second_write_err={} second_response_bytes={second_bytes}",
        second_write.is_err()
    );
    assert_eq!(status, 200);
    assert_eq!(body, "early-response");
    assert_eq!(
        second_bytes, 0,
        "early response connection must not be reusable"
    );
}

#[tokio::test]
async fn p02_production_early_response_default_keepalive_header_and_close() {
    early_response_case(None, "p02_default_http11_keepalive").await;
}

#[tokio::test]
async fn p02_production_early_response_explicit_close_header_and_close() {
    early_response_case(Some("close"), "p02_explicit_close").await;
}

async fn read_one_response(
    stream: &mut TcpStream,
    buffer: &mut Vec<u8>,
) -> (u16, Vec<(String, String)>, Vec<u8>) {
    let mut temp = [0u8; 1024];
    loop {
        if let Some(pos) = buffer.windows(4).position(|w| w == b"\r\n\r\n") {
            let head_end = pos + 4;
            let head = buffer[..head_end].to_vec();
            let (status, headers) = parse_head(&head);
            let length = header_value(&headers, "content-length")
                .and_then(|value| value.parse::<usize>().ok())
                .unwrap_or(0);
            while buffer.len() < head_end + length {
                let count = timeout(Duration::from_secs(3), stream.read(&mut temp))
                    .await
                    .expect("response read timeout")
                    .expect("read response");
                if count == 0 {
                    break;
                }
                buffer.extend_from_slice(&temp[..count]);
            }
            let body = buffer[head_end..head_end + length].to_vec();
            buffer.drain(..head_end + length);
            return (status, headers, body);
        }
        let count = timeout(Duration::from_secs(3), stream.read(&mut temp))
            .await
            .expect("response head timeout")
            .expect("read response head");
        assert!(count > 0, "EOF before response head");
        buffer.extend_from_slice(&temp[..count]);
    }
}

async fn start_recording_upstream() -> (u16, Arc<Mutex<Vec<RecordedRequest>>>) {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind upstream");
    let addr = listener.local_addr().expect("upstream addr");
    let recorded = Arc::new(Mutex::new(Vec::new()));
    let recorded_clone = Arc::clone(&recorded);
    tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                return;
            };
            let record = match read_request(&mut stream).await {
                Ok(record) => record,
                Err(_) => continue,
            };
            recorded_clone.lock().expect("records").push(record);
            let body = b"ok";
            let head = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            );
            let _ = stream.write_all(head.as_bytes()).await;
            let _ = stream.write_all(body).await;
            let _ = stream.flush().await;
            let _ = stream.shutdown().await;
        }
    });
    (addr.port(), recorded)
}

#[tokio::test]
async fn h08_production_http10_chunked_accepts_forwards_and_closes() {
    let (port, recorded) = start_recording_upstream().await;
    let gateway = start_gateway(port).await;
    let mut client = TcpStream::connect(gateway.addr).await.expect("connect");
    let request = b"POST /api/up/x HTTP/1.0\r\nHost: t\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n5\r\nhello\r\n0\r\n\r\n";
    client.write_all(request).await.expect("write");
    client.flush().await.expect("flush");
    let mut buffer = Vec::new();
    let (status, headers, body) = read_one_response(&mut client, &mut buffer).await;
    let connection = header_value(&headers, "connection").unwrap_or("<absent>");
    let recorded = recorded.lock().expect("records").clone();
    let upstream = recorded.first().expect("upstream request");
    let upstream_te = header_value(&upstream.headers, "transfer-encoding").unwrap_or("<absent>");
    println!(
        "PRECONDITION_BASELINE label=h08_http10_chunked_close status={status} response_connection={connection} response_body={:?} upstream_method={} upstream_target={} upstream_version={} upstream_te={upstream_te} upstream_body={:?}",
        String::from_utf8_lossy(&body),
        upstream.method,
        upstream.target,
        upstream.version,
        String::from_utf8_lossy(&upstream.body)
    );
    assert_eq!(status, 200);
    assert_eq!(body, b"ok");
    assert_eq!(upstream.version, "HTTP/1.1");
    assert_eq!(upstream_te, "chunked");
    assert_eq!(upstream.body, b"hello");

    let mut eof = [0u8; 16];
    let count = timeout(Duration::from_secs(1), client.read(&mut eof))
        .await
        .expect("close timeout")
        .expect("read close");
    assert_eq!(
        count, 0,
        "Connection: close HTTP/1.0 request must close client"
    );
}

#[tokio::test]
async fn h08_production_http10_chunked_keepalive_reuses_connection() {
    let (port, recorded) = start_recording_upstream().await;
    let gateway = start_gateway(port).await;
    let mut client = TcpStream::connect(gateway.addr).await.expect("connect");
    let first = b"POST /api/up/x HTTP/1.0\r\nHost: t\r\nTransfer-Encoding: chunked\r\nConnection: keep-alive\r\n\r\n5\r\nhello\r\n0\r\n\r\n";
    client.write_all(first).await.expect("write first");
    client.flush().await.expect("flush first");
    let mut buffer = Vec::new();
    let (status1, headers1, body1) = read_one_response(&mut client, &mut buffer).await;
    let connection1 = header_value(&headers1, "connection").unwrap_or("<absent>");
    let second = b"POST /api/up/x HTTP/1.0\r\nHost: t\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n5\r\nworld\r\n0\r\n\r\n";
    client.write_all(second).await.expect("write second");
    client.flush().await.expect("flush second");
    let (status2, headers2, body2) = read_one_response(&mut client, &mut buffer).await;
    let connection2 = header_value(&headers2, "connection").unwrap_or("<absent>");
    let recorded = recorded.lock().expect("records").clone();
    println!(
        "PRECONDITION_BASELINE label=h08_http10_chunked_keepalive status1={status1} connection1={connection1} body1={:?} status2={status2} connection2={connection2} body2={:?} upstream_requests={} upstream_bodies={:?}",
        String::from_utf8_lossy(&body1),
        String::from_utf8_lossy(&body2),
        recorded.len(),
        recorded
            .iter()
            .map(|record| String::from_utf8_lossy(&record.body).into_owned())
            .collect::<Vec<_>>()
    );
    assert_eq!(status1, 200);
    assert_eq!(status2, 200);
    assert_eq!(body1, b"ok");
    assert_eq!(body2, b"ok");
    assert_eq!(recorded.len(), 2);
    assert_eq!(recorded[0].body, b"hello");
    assert_eq!(recorded[1].body, b"world");
    assert_eq!(recorded[0].version, "HTTP/1.1");
    assert_eq!(recorded[1].version, "HTTP/1.1");
}

// Status code, response headers, response body, and the unread remainder.
type NextResponse<'a> = (u16, Vec<(String, String)>, Vec<u8>, &'a [u8]);

fn next_response(raw: &[u8]) -> NextResponse<'_> {
    let head_end = raw
        .windows(4)
        .position(|window| window == b"\r\n\r\n")
        .expect("response head terminator")
        + 4;
    let (status, headers) = parse_head(&raw[..head_end]);
    let length = header_value(&headers, "content-length")
        .and_then(|value| value.parse::<usize>().ok())
        .unwrap_or(0);
    let body = raw[head_end..head_end + length].to_vec();
    (status, headers, body, &raw[head_end + length..])
}

#[tokio::test]
async fn h11_pipelined_invalid_second_production_response_order() {
    let (port, recorded) = start_recording_upstream().await;
    let gateway = start_gateway(port).await;
    let mut client = TcpStream::connect(gateway.addr).await.expect("connect");
    let request = b"GET /api/up/one HTTP/1.1\r\nHost: t\r\nConnection: keep-alive\r\n\r\nPOST /api/up/two HTTP/1.1\r\nHost: t\r\nContent-Length: 1\r\nContent-Length: 1\r\nConnection: keep-alive\r\n\r\nx";
    client.write_all(request).await.expect("write pipelined");
    client.flush().await.expect("flush pipelined");
    let mut raw = Vec::new();
    timeout(Duration::from_secs(3), client.read_to_end(&mut raw))
        .await
        .expect("pipelined response timeout")
        .expect("read pipelined responses");
    let (status1, headers1, body1, remainder) = next_response(&raw);
    let connection1 = header_value(&headers1, "connection").unwrap_or("<absent>");
    let (status2, headers2, body2, trailing) = next_response(remainder);
    let connection2 = header_value(&headers2, "connection").unwrap_or("<absent>");
    let recorded = recorded.lock().expect("records").len();
    println!(
        "PRECONDITION_BASELINE label=h11_pipelined_invalid_second first_status={status1} first_connection={connection1} first_body={:?} second_status={status2} second_connection={connection2} second_body={:?} trailing_bytes={} upstream_requests={recorded} first_complete_before_second={}",
        String::from_utf8_lossy(&body1),
        String::from_utf8_lossy(&body2),
        trailing.len(),
        status1 == 200 && body1 == b"ok" && status2 == 400 && body2 == b"bad request\n"
    );
    assert_eq!(status1, 200);
    assert_eq!(connection1, "keep-alive");
    assert_eq!(body1, b"ok");
    assert_eq!(status2, 400);
    assert_eq!(connection2, "close");
    assert_eq!(body2, b"bad request\n");
    assert!(
        trailing.is_empty(),
        "connection must close after error response"
    );
    assert_eq!(
        recorded, 1,
        "invalid second request must not reach upstream"
    );
}

#[tokio::test]
async fn l02_production_24k_head_accepted_with_16k_reader_budget() {
    let (port, recorded) = start_recording_upstream().await;
    let gateway = start_gateway(port).await;
    let mut raw = b"GET /api/up/x HTTP/1.1\r\nHost: t\r\nConnection: close\r\n".to_vec();
    let mut remaining = 24 * 1024 - raw.len() - 2;
    let mut index = 0usize;
    while remaining > 0 {
        let line_total = remaining.min(4096);
        let name = format!("X-P{index}: ");
        let pad = line_total - name.len() - 2;
        raw.extend_from_slice(name.as_bytes());
        raw.extend(std::iter::repeat_n(b'a', pad));
        raw.extend_from_slice(b"\r\n");
        remaining -= line_total;
        index += 1;
    }
    raw.extend_from_slice(b"\r\n");
    assert_eq!(raw.len(), 24 * 1024);
    let mut client = TcpStream::connect(gateway.addr).await.expect("connect");
    client.write_all(&raw).await.expect("write 24k head");
    client.flush().await.expect("flush 24k head");
    let mut response = Vec::new();
    timeout(Duration::from_secs(3), client.read_to_end(&mut response))
        .await
        .expect("24k response timeout")
        .expect("read 24k response");
    let (status, headers, body, trailing) = next_response(&response);
    let connection = header_value(&headers, "connection").unwrap_or("<absent>");
    let recorded = recorded.lock().expect("records").len();
    println!(
        "PRECONDITION_BASELINE label=l02_production_24k_head head_bytes=24576 status={status} connection={connection} body={:?} trailing_bytes={} upstream_requests={recorded} reader_buffer_bytes={DEFAULT_MAX_CONNECTION_BUFFER_BYTES} max_concurrent_connections={DEFAULT_MAX_CONCURRENT_CONNECTIONS} concurrency_reader_16k={}",
        String::from_utf8_lossy(&body),
        trailing.len(),
        DEFAULT_MAX_CONCURRENT_CONNECTIONS * DEFAULT_MAX_CONNECTION_BUFFER_BYTES
    );
    assert_eq!(status, 200);
    assert_eq!(body, b"ok");
    assert!(trailing.is_empty());
    assert_eq!(recorded, 1);
}

async fn start_fixed_response_upstream(response: &'static [u8]) -> (u16, Arc<AtomicUsize>) {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind upstream");
    let addr = listener.local_addr().expect("upstream addr");
    let accepts = Arc::new(AtomicUsize::new(0));
    let accepts_clone = Arc::clone(&accepts);
    tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                return;
            };
            accepts_clone.fetch_add(1, Ordering::SeqCst);
            let mut head = Vec::new();
            let mut temp = [0u8; 1024];
            while !head.windows(4).any(|window| window == b"\r\n\r\n") {
                match timeout(Duration::from_secs(2), stream.read(&mut temp)).await {
                    Ok(Ok(0)) | Ok(Err(_)) | Err(_) => break,
                    Ok(Ok(count)) => head.extend_from_slice(&temp[..count]),
                }
            }
            let _ = stream.write_all(response).await;
            let _ = stream.flush().await;
            let _ = stream.shutdown().await;
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    });
    (addr.port(), accepts)
}

#[tokio::test]
async fn h11_empty_head_204_304_production_first_response_before_400() {
    let cases: [(&str, &'static [u8], &'static [u8]); 4] = [
        (
            "empty_200",
            b"GET /api/up/one HTTP/1.1\r\nHost: t\r\nConnection: keep-alive\r\n\r\nPOST /api/up/two HTTP/1.1\r\nHost: t\r\nContent-Length: 1\r\nContent-Length: 1\r\n\r\nx",
            b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
        ),
        (
            "head_200",
            b"HEAD /api/up/one HTTP/1.1\r\nHost: t\r\nConnection: keep-alive\r\n\r\nPOST /api/up/two HTTP/1.1\r\nHost: t\r\nContent-Length: 1\r\nContent-Length: 1\r\n\r\nx",
            b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
        ),
        (
            "204",
            b"GET /api/up/one HTTP/1.1\r\nHost: t\r\nConnection: keep-alive\r\n\r\nPOST /api/up/two HTTP/1.1\r\nHost: t\r\nContent-Length: 1\r\nContent-Length: 1\r\n\r\nx",
            b"HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n",
        ),
        (
            "304",
            b"GET /api/up/one HTTP/1.1\r\nHost: t\r\nConnection: keep-alive\r\n\r\nPOST /api/up/two HTTP/1.1\r\nHost: t\r\nContent-Length: 1\r\nContent-Length: 1\r\n\r\nx",
            b"HTTP/1.1 304 Not Modified\r\nConnection: close\r\n\r\n",
        ),
    ];
    for (label, request, response) in cases {
        let (port, accepts) = start_fixed_response_upstream(response).await;
        let gateway = start_gateway(port).await;
        let mut client = TcpStream::connect(gateway.addr).await.expect("connect");
        client.write_all(request).await.expect("write pipeline");
        client.flush().await.expect("flush pipeline");
        let mut raw = Vec::new();
        timeout(Duration::from_secs(3), client.read_to_end(&mut raw))
            .await
            .expect("pipeline response timeout")
            .expect("read pipeline responses");
        let (status1, headers1, body1, remainder) = next_response(&raw);
        let connection1 = header_value(&headers1, "connection").unwrap_or("<absent>");
        let (status2, headers2, body2, trailing) = next_response(remainder);
        let connection2 = header_value(&headers2, "connection").unwrap_or("<absent>");
        let expected1 = match label {
            "204" => 204,
            "304" => 304,
            _ => 200,
        };
        println!(
            "PRECONDITION_BASELINE label=h11_{label}_first first_status={status1} first_connection={connection1} first_body={:?} second_status={status2} second_connection={connection2} second_body={:?} trailing_bytes={} upstream_requests={} first_complete_before_second={}",
            String::from_utf8_lossy(&body1),
            String::from_utf8_lossy(&body2),
            trailing.len(),
            accepts.load(Ordering::SeqCst),
            status1 == expected1
                && status2 == 400
                && connection2 == "close"
                && body2 == b"bad request\n"
                && trailing.is_empty()
        );
        assert_eq!(status1, expected1, "{label}");
        assert!(body1.is_empty(), "{label} first body empty");
        assert_eq!(status2, 400, "{label}");
        assert_eq!(connection2, "close", "{label}");
        assert_eq!(body2, b"bad request\n", "{label}");
        assert!(trailing.is_empty(), "{label}");
        assert_eq!(accepts.load(Ordering::SeqCst), 1, "{label} upstream once");
    }
}

#[tokio::test]
async fn h11_streaming_production_first_complete_before_400() {
    let response = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n2\r\nok\r\n0\r\n\r\n";
    let (port, accepts) = start_fixed_response_upstream(response).await;
    let gateway = start_gateway(port).await;
    let mut client = TcpStream::connect(gateway.addr).await.expect("connect");
    let request = b"GET /api/up/one HTTP/1.1\r\nHost: t\r\nConnection: keep-alive\r\n\r\nPOST /api/up/two HTTP/1.1\r\nHost: t\r\nContent-Length: 1\r\nContent-Length: 1\r\n\r\nx";
    client.write_all(request).await.expect("write pipeline");
    client.flush().await.expect("flush pipeline");
    let mut raw = Vec::new();
    timeout(Duration::from_secs(3), client.read_to_end(&mut raw))
        .await
        .expect("streaming pipeline timeout")
        .expect("read streaming pipeline");
    let text = String::from_utf8_lossy(&raw).into_owned();
    let first_head_end = raw
        .windows(4)
        .position(|window| window == b"\r\n\r\n")
        .expect("first head")
        + 4;
    let (status1, _) = parse_head(&raw[..first_head_end]);
    let terminal = raw
        .windows(5)
        .position(|window| window == b"0\r\n\r\n")
        .expect("first response terminal chunk");
    assert!(
        raw[terminal + 5..].starts_with(b"HTTP/1.1 400 Bad Request"),
        "production must finish first chunked response before second 400"
    );
    let (status2, headers2, body2, trailing) = next_response(&raw[terminal + 5..]);
    let connection2 = header_value(&headers2, "connection").unwrap_or("<absent>");
    println!(
        "PRECONDITION_BASELINE label=h11_streaming_first first_status={status1} terminal_before_400=true second_status={status2} second_connection={connection2} second_body={:?} trailing_bytes={} upstream_requests={}",
        String::from_utf8_lossy(&body2),
        trailing.len(),
        accepts.load(Ordering::SeqCst)
    );
    assert_eq!(status1, 200);
    assert_eq!(status2, 400);
    assert_eq!(connection2, "close");
    assert_eq!(body2, b"bad request\n");
    assert!(trailing.is_empty());
    assert_eq!(accepts.load(Ordering::SeqCst), 1);
    assert!(text.contains("2\r\nok\r\n"));
}

#[tokio::test]
async fn h11_body_error_production_closes_without_extra_400() {
    let response =
        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\nZ\r\nabc\r\n";
    let (port, accepts) = start_fixed_response_upstream(response).await;
    let gateway = start_gateway(port).await;
    let mut client = TcpStream::connect(gateway.addr).await.expect("connect");
    let request = b"GET /api/up/one HTTP/1.1\r\nHost: t\r\nConnection: keep-alive\r\n\r\nPOST /api/up/two HTTP/1.1\r\nHost: t\r\nContent-Length: 1\r\nContent-Length: 1\r\n\r\nx";
    client.write_all(request).await.expect("write pipeline");
    client.flush().await.expect("flush pipeline");
    let mut raw = Vec::new();
    timeout(Duration::from_secs(3), client.read_to_end(&mut raw))
        .await
        .expect("body error pipeline timeout")
        .expect("read body error pipeline");
    let text = String::from_utf8_lossy(&raw).into_owned();
    println!(
        "PRECONDITION_BASELINE label=h11_body_error_first bounded_close=true extra_400_appended={} upstream_requests={} bytes={}",
        text.contains("400 Bad Request"),
        accepts.load(Ordering::SeqCst),
        raw.len()
    );
    assert!(text.starts_with("HTTP/1.1 200 OK\r\n"));
    assert!(
        !text.contains("400 Bad Request"),
        "production must not append second-request 400 after first body error"
    );
    assert_eq!(accepts.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn h11_short_upstream_body_production_closes_without_extra_400() {
    let response = b"HTTP/1.1 200 OK\r\nContent-Length: 100\r\nConnection: close\r\n\r\nok";
    let (port, accepts) = start_fixed_response_upstream(response).await;
    let gateway = start_gateway(port).await;
    let mut client = TcpStream::connect(gateway.addr).await.expect("connect");
    let request = b"GET /api/up/one HTTP/1.1\r\nHost: t\r\nConnection: keep-alive\r\n\r\nPOST /api/up/two HTTP/1.1\r\nHost: t\r\nContent-Length: 1\r\nContent-Length: 1\r\n\r\nx";
    client.write_all(request).await.expect("write pipeline");
    client.flush().await.expect("flush pipeline");
    let mut raw = Vec::new();
    timeout(Duration::from_secs(3), client.read_to_end(&mut raw))
        .await
        .expect("short upstream body timeout")
        .expect("read short upstream body");
    let text = String::from_utf8_lossy(&raw).into_owned();
    println!(
        "PRECONDITION_BASELINE label=h11_short_upstream_body bounded_close=true extra_400_appended={} upstream_requests={} bytes={}",
        text.contains("400 Bad Request"),
        accepts.load(Ordering::SeqCst),
        raw.len()
    );
    assert!(text.starts_with("HTTP/1.1 200 OK\r\n"));
    assert!(
        text.ends_with("ok"),
        "only two upstream bytes forwarded: {text:?}"
    );
    assert!(!text.contains("400 Bad Request"));
    assert_eq!(accepts.load(Ordering::SeqCst), 1);
}
