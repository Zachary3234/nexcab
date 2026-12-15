use std::convert::Infallible;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use http_body_util::BodyExt;
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper::{Request, Response, StatusCode};
use hyper_util::rt::TokioIo;
use nexcab_hyper_adapter::{
    BoxBody, Endpoint, RawConn, TransportKind, channel_body, evidence, full_body, http_client,
    pattern_chunk, serve_one,
};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::{Notify, mpsc, oneshot};

const CHUNK_BYTES: usize = 16 * 1024;

fn expected_byte(absolute_offset: usize, chunk_bytes: usize) -> u8 {
    let index = absolute_offset / chunk_bytes;
    let position = absolute_offset % chunk_bytes;
    ((index * 31 + position * 17 + 7) % 251) as u8
}

async fn streaming_echo(request: Request<Incoming>) -> Result<Response<BoxBody>, Infallible> {
    let (sender, body) = channel_body(4);
    let mut incoming = request.into_body();
    tokio::spawn(async move {
        while let Some(frame) = incoming.frame().await {
            let Ok(frame) = frame else { break };
            if let Ok(data) = frame.into_data() {
                if sender.send(data).await.is_err() {
                    break;
                }
            }
        }
    });
    Ok(Response::builder()
        .status(StatusCode::OK)
        .body(body)
        .expect("valid response"))
}

async fn collect_echo(request: Request<Incoming>) -> Result<Response<BoxBody>, Infallible> {
    match request.into_body().collect().await {
        Ok(collected) => {
            let bytes = collected.to_bytes();
            Ok(Response::builder()
                .status(StatusCode::OK)
                .body(full_body(bytes))
                .expect("valid response"))
        }
        Err(error) => Ok(Response::builder()
            .status(StatusCode::BAD_REQUEST)
            .body(full_body(error.to_string()))
            .expect("valid response")),
    }
}

async fn run_streaming_case(kind: TransportKind, timeout: Duration) {
    let started = Instant::now();
    let outcome = tokio::time::timeout(timeout, async move {
        let endpoint = Arc::new(Endpoint::bind(kind).await.expect("bind prototype endpoint"));
        let accept_endpoint = endpoint.clone();
        let accept_task = tokio::spawn(async move {
            let stream = accept_endpoint
                .accept()
                .await
                .expect("accept prototype stream");
            serve_one(stream, streaming_echo)
                .await
                .expect("serve one HTTP connection");
        });
        let client_stream = endpoint.connect().await.expect("connect prototype stream");
        let mut http = http_client(client_stream)
            .await
            .expect("Hyper client handshake");

        const TOTAL_CHUNKS: usize = 256;
        const FIRST_STAGE_CHUNKS: usize = 32;
        let total_bytes = TOTAL_CHUNKS * CHUNK_BYTES;
        let (sender, body) = channel_body(4);
        let (first_response_sender, first_response_receiver) = oneshot::channel::<()>();
        let mut first_response_receiver = Some(first_response_receiver);
        let producer = tokio::spawn(async move {
            for index in 0..TOTAL_CHUNKS {
                if index == FIRST_STAGE_CHUNKS {
                    first_response_receiver
                        .take()
                        .expect("single wait for first echoed frame")
                        .await
                        .expect("receiver waits for first echoed frame");
                }
                if sender
                    .send(pattern_chunk(index, CHUNK_BYTES))
                    .await
                    .is_err()
                {
                    return Err("request body channel closed early");
                }
            }
            Ok::<(), &'static str>(())
        });

        let request = Request::builder()
            .method("POST")
            .uri("/echo")
            .header("host", "prototype")
            .body(body)
            .expect("valid request");
        let mut response = http
            .sender
            .send_request(request)
            .await
            .expect("send streaming request");
        assert_eq!(response.status(), StatusCode::OK);

        let first_frame = response
            .body_mut()
            .frame()
            .await
            .expect("first response frame")
            .expect("first response frame ok");
        let first_data = first_frame.into_data().expect("first frame is data");
        assert!(!first_data.is_empty());
        let first_response_ms = started.elapsed().as_millis();
        first_response_sender
            .send(())
            .expect("allow producer to continue");

        let mut received = 0usize;
        let mut hash = 0xcbf29ce484222325u64;
        let check = |data: &[u8], offset: usize, hash: &mut u64| {
            for (index, byte) in data.iter().enumerate() {
                assert_eq!(
                    *byte,
                    expected_byte(offset + index, CHUNK_BYTES),
                    "stream content mismatch at byte {}",
                    offset + index
                );
                *hash ^= *byte as u64;
                *hash = hash.wrapping_mul(0x100000001b3);
            }
        };
        check(&first_data, received, &mut hash);
        received += first_data.len();

        while let Some(frame) = response.body_mut().frame().await {
            let frame = frame.expect("response frame");
            if let Ok(data) = frame.into_data() {
                check(&data, received, &mut hash);
                received += data.len();
            }
        }
        producer
            .await
            .expect("producer join")
            .expect("producer completed");
        assert_eq!(received, total_bytes, "streamed byte count");
        let mut expected_hash = 0xcbf29ce484222325u64;
        for index in 0..TOTAL_CHUNKS {
            for byte in pattern_chunk(index, CHUNK_BYTES) {
                expected_hash ^= byte as u64;
                expected_hash = expected_hash.wrapping_mul(0x100000001b3);
            }
        }
        assert_eq!(hash, expected_hash, "stream content checksum");
        let elapsed_ms = started.elapsed().as_millis();
        evidence(
            "streaming_large_payload",
            kind,
            &[
                ("total_bytes", total_bytes.to_string()),
                ("first_frame_ms", first_response_ms.to_string()),
                ("full_duplex_first_before_upload_done", "true".to_string()),
                ("checksum", format!("{hash:016x}")),
                ("elapsed_ms", elapsed_ms.to_string()),
                ("timeout_cap_ms", timeout.as_millis().to_string()),
            ],
        );
        drop(http);
        accept_task.await.expect("accept task join");
        drop(endpoint);
    })
    .await;
    if outcome.is_err() {
        panic!(
            "streaming case timed out after {} ms (cap {} ms)",
            started.elapsed().as_millis(),
            timeout.as_millis()
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn streaming_large_payload_tcp() {
    run_streaming_case(TransportKind::Tcp, Duration::from_secs(20)).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn streaming_large_payload_ssh() {
    run_streaming_case(TransportKind::Ssh, Duration::from_secs(20)).await;
}

async fn run_expect_continue_case(kind: TransportKind, timeout: Duration) {
    let started = Instant::now();
    let outcome = tokio::time::timeout(timeout, async move {
        let endpoint = Arc::new(
            Endpoint::bind(kind)
                .await
                .expect("bind prototype endpoint"),
        );
        let accept_endpoint = endpoint.clone();
        let accept_task = tokio::spawn(async move {
            let stream = accept_endpoint
                .accept()
                .await
                .expect("accept prototype stream");
            serve_one(stream, collect_echo)
                .await
                .expect("serve one HTTP connection");
        });
        let client_stream = endpoint.connect().await.expect("connect prototype stream");
        let mut raw = RawConn::new(client_stream);
        let deadline = tokio::time::Instant::now() + Duration::from_secs(8);
        let headers = b"POST /upload HTTP/1.1\r\nHost: prototype\r\nContent-Length: 5\r\nExpect: 100-continue\r\n\r\n";
        raw.write_all(headers, deadline)
            .await
            .expect("write request headers");
        let interim = raw.read_response(deadline).await.expect("read interim response");
        assert_eq!(interim.status, 100, "interim response status");
        assert!(
            interim.head.starts_with("HTTP/1.1 100 Continue"),
            "unexpected interim head: {:?}",
            interim.head
        );
        let interim_ms = started.elapsed().as_millis();
        raw.write_all(b"hello", deadline)
            .await
            .expect("write request body after 100 Continue");
        let final_response = raw
            .read_response(deadline)
            .await
            .expect("read final response");
        assert_eq!(final_response.status, 200, "final response status");
        assert_eq!(final_response.body, b"hello", "echoed request body");
        let elapsed_ms = started.elapsed().as_millis();
        evidence(
            "expect_100_continue",
            kind,
            &[
                ("interim_status", interim.status.to_string()),
                ("interim_ms", interim_ms.to_string()),
                ("final_status", final_response.status.to_string()),
                ("final_body_len", final_response.body.len().to_string()),
                ("elapsed_ms", elapsed_ms.to_string()),
                ("timeout_cap_ms", timeout.as_millis().to_string()),
            ],
        );
        drop(raw);
        accept_task.await.expect("accept task join");
        drop(endpoint);
    })
    .await;
    if outcome.is_err() {
        panic!(
            "100-continue case timed out after {} ms (cap {} ms)",
            started.elapsed().as_millis(),
            timeout.as_millis()
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn expect_100_continue_tcp() {
    run_expect_continue_case(TransportKind::Tcp, Duration::from_secs(10)).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn expect_100_continue_ssh() {
    run_expect_continue_case(TransportKind::Ssh, Duration::from_secs(10)).await;
}

async fn upstream_early_handler(
    request: Request<Incoming>,
) -> Result<Response<BoxBody>, Infallible> {
    match request.uri().path() {
        "/early" => {
            // Return an early response without polling the request body.
            Ok(Response::builder()
                .status(StatusCode::PAYLOAD_TOO_LARGE)
                .body(full_body("too large"))
                .expect("valid response"))
        }
        "/ok" => collect_echo(request).await,
        _ => Ok(Response::builder()
            .status(StatusCode::NOT_FOUND)
            .body(full_body("not found"))
            .expect("valid response")),
    }
}

async fn proxy_forward(
    request: Request<Incoming>,
    upstream: Arc<Endpoint>,
) -> Result<Response<BoxBody>, Infallible> {
    let result = async {
        let upstream_stream = upstream.connect().await?;
        let mut client = http_client(upstream_stream)
            .await
            .map_err(std::io::Error::other)?;
        let (parts, body) = request.into_parts();
        let outgoing = Request::from_parts(parts, nexcab_hyper_adapter::incoming_body(body));
        let response = client
            .sender
            .send_request(outgoing)
            .await
            .map_err(std::io::Error::other)?;
        let (parts, body) = response.into_parts();
        Ok::<Response<BoxBody>, std::io::Error>(Response::from_parts(
            parts,
            nexcab_hyper_adapter::incoming_body(body),
        ))
    }
    .await;
    match result {
        Ok(response) => Ok(response),
        Err(error) => Ok(Response::builder()
            .status(StatusCode::BAD_GATEWAY)
            .body(full_body(error.to_string()))
            .expect("valid response")),
    }
}

async fn run_early_response_case(kind: TransportKind, timeout: Duration) {
    let started = Instant::now();
    let outcome = tokio::time::timeout(timeout, async move {
        let upstream = Arc::new(Endpoint::bind(kind).await.expect("bind upstream endpoint"));
        let upstream_accept = upstream.clone();
        let upstream_task = tokio::spawn(async move {
            let mut connections = tokio::task::JoinSet::new();
            loop {
                tokio::select! {
                    accepted = upstream_accept.accept() => match accepted {
                        Ok(stream) => {
                            connections.spawn(async move {
                                let _ = serve_one(stream, upstream_early_handler).await;
                            });
                        }
                        Err(_) => break,
                    },
                    Some(_) = connections.join_next(), if !connections.is_empty() => {}
                }
            }
            connections.abort_all();
            while connections.join_next().await.is_some() {}
        });

        let proxy = Arc::new(Endpoint::bind(kind).await.expect("bind proxy endpoint"));
        let proxy_accept = proxy.clone();
        let upstream_for_proxy = upstream.clone();
        let proxy_task = tokio::spawn(async move {
            let mut connections = tokio::task::JoinSet::new();
            loop {
                tokio::select! {
                    accepted = proxy_accept.accept() => match accepted {
                        Ok(stream) => {
                            let upstream = upstream_for_proxy.clone();
                            connections.spawn(async move {
                                let handler = move |request: Request<Incoming>| {
                                    let upstream = upstream.clone();
                                    async move { proxy_forward(request, upstream).await }
                                };
                                let _ = serve_one(stream, handler).await;
                            });
                        }
                        Err(_) => break,
                    },
                    Some(_) = connections.join_next(), if !connections.is_empty() => {}
                }
            }
            connections.abort_all();
            while connections.join_next().await.is_some() {}
        });

        const TOTAL_BODY: usize = 4 * 1024 * 1024;
        const INITIAL_SENT: usize = 16 * 1024;
        let client_stream = proxy.connect().await.expect("connect proxy");
        let mut raw = RawConn::new(client_stream);
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        let mut request = format!(
            "POST /early HTTP/1.1\r\nHost: prototype\r\nContent-Length: {TOTAL_BODY}\r\n\r\n"
        )
        .into_bytes();
        request.extend_from_slice(&pattern_chunk(0, INITIAL_SENT));
        raw.write_all(&request, deadline)
            .await
            .expect("write headers and partial body");
        let response = raw
            .read_response(deadline)
            .await
            .expect("early response before body completion");
        assert_eq!(response.status, 413, "early response status");
        assert_eq!(response.body, b"too large", "early response body");
        let early_response_ms = started.elapsed().as_millis();
        let connection_close = response
            .head
            .to_ascii_lowercase()
            .contains("connection: close");

        // The remaining upload was never sent; the connection must close in bounded time.
        let _ = raw
            .write_all(
                &pattern_chunk(1, 64 * 1024),
                tokio::time::Instant::now() + Duration::from_millis(800),
            )
            .await;
        let closed = raw
            .wait_closed(tokio::time::Instant::now() + Duration::from_secs(2))
            .await
            .expect("wait for early-response close");
        assert!(closed, "client connection closed after early response");
        drop(raw);

        // A fresh connection must still be forwarded normally.
        let recovery_stream = proxy.connect().await.expect("connect proxy recovery");
        let mut recovery = RawConn::new(recovery_stream);
        let recovery_deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        recovery
            .write_all(
                b"POST /ok HTTP/1.1\r\nHost: prototype\r\nContent-Length: 4\r\n\r\nfine",
                recovery_deadline,
            )
            .await
            .expect("write recovery request");
        let recovery_response = recovery
            .read_response(recovery_deadline)
            .await
            .expect("read recovery response");
        assert_eq!(recovery_response.status, 200);
        assert_eq!(recovery_response.body, b"fine");
        drop(recovery);
        let elapsed_ms = started.elapsed().as_millis();
        evidence(
            "early_response",
            kind,
            &[
                ("sent_before_response_bytes", INITIAL_SENT.to_string()),
                ("total_declared_bytes", TOTAL_BODY.to_string()),
                ("early_status", response.status.to_string()),
                ("early_body_len", response.body.len().to_string()),
                ("response_before_upload_complete", "true".to_string()),
                ("connection_close_header", connection_close.to_string()),
                ("closed_bounded", closed.to_string()),
                ("recovery_status", recovery_response.status.to_string()),
                ("early_response_ms", early_response_ms.to_string()),
                ("elapsed_ms", elapsed_ms.to_string()),
                ("timeout_cap_ms", timeout.as_millis().to_string()),
            ],
        );
        drop(proxy);
        proxy_task.abort();
        let _ = proxy_task.await;
        drop(upstream);
        upstream_task.abort();
        let _ = upstream_task.await;
    })
    .await;
    if outcome.is_err() {
        panic!(
            "early response case timed out after {} ms (cap {} ms)",
            started.elapsed().as_millis(),
            timeout.as_millis()
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn early_response_tcp() {
    run_early_response_case(TransportKind::Tcp, Duration::from_secs(15)).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn early_response_ssh() {
    run_early_response_case(TransportKind::Ssh, Duration::from_secs(20)).await;
}

fn backpressure_total_mib() -> usize {
    std::env::var("NEXCAB_PROTOTYPE_BP_MIB")
        .ok()
        .and_then(|value| value.parse::<usize>().ok())
        .filter(|value| (8..=128).contains(value))
        .unwrap_or(32)
}

async fn large_response_handler(
    _request: Request<Incoming>,
    total_chunks: usize,
    sent_chunks: Arc<AtomicUsize>,
) -> Result<Response<BoxBody>, Infallible> {
    let (sender, body) = channel_body(4);
    tokio::spawn(async move {
        for index in 0..total_chunks {
            let chunk = pattern_chunk(index, CHUNK_BYTES);
            if sender.send(chunk).await.is_err() {
                return;
            }
            sent_chunks.fetch_add(1, Ordering::SeqCst);
        }
    });
    Ok(Response::builder()
        .status(StatusCode::OK)
        .body(body)
        .expect("valid response"))
}

async fn gated_upload_handler(
    request: Request<Incoming>,
    gate: Arc<Notify>,
) -> Result<Response<BoxBody>, Infallible> {
    gate.notified().await;
    let mut incoming = request.into_body();
    let mut total = 0usize;
    while let Some(frame) = incoming.frame().await {
        let Ok(frame) = frame else { break };
        if let Ok(data) = frame.into_data() {
            total += data.len();
        }
    }
    Ok(Response::builder()
        .status(StatusCode::OK)
        .body(full_body(total.to_string()))
        .expect("valid response"))
}

async fn run_backpressure_case(kind: TransportKind, timeout: Duration) {
    let started = Instant::now();
    let total_mib = backpressure_total_mib();
    let outcome = tokio::time::timeout(timeout, async move {
        // Part 1: slow response consumer pauses the producer.
        let total_chunks = total_mib * 1024 * 1024 / CHUNK_BYTES;
        let sent_chunks = Arc::new(AtomicUsize::new(0));
        let endpoint = Arc::new(Endpoint::bind(kind).await.expect("bind download endpoint"));
        let accept_endpoint = endpoint.clone();
        let sent_for_handler = sent_chunks.clone();
        let accept_task = tokio::spawn(async move {
            let stream = accept_endpoint
                .accept()
                .await
                .expect("accept download stream");
            let handler = move |request: Request<Incoming>| {
                let sent = sent_for_handler.clone();
                async move { large_response_handler(request, total_chunks, sent).await }
            };
            let _ = serve_one(stream, handler).await;
        });
        let client_stream = endpoint.connect().await.expect("connect download");
        let mut http = http_client(client_stream)
            .await
            .expect("download Hyper handshake");
        let request = Request::builder()
            .uri("/download")
            .header("host", "prototype")
            .body(full_body(""))
            .expect("valid request");
        let mut response = http
            .sender
            .send_request(request)
            .await
            .expect("download response headers");
        assert_eq!(response.status(), StatusCode::OK);

        // Do not poll the response body while observing producer progress.
        tokio::time::sleep(Duration::from_millis(350)).await;
        let mut stalled_chunks = sent_chunks.load(Ordering::SeqCst);
        let mut stable_samples = 0usize;
        for _ in 0..20 {
            tokio::time::sleep(Duration::from_millis(100)).await;
            let now = sent_chunks.load(Ordering::SeqCst);
            if now == stalled_chunks {
                stable_samples += 1;
                if stable_samples >= 2 {
                    break;
                }
            } else {
                stalled_chunks = now;
                stable_samples = 0;
            }
            if now >= total_chunks {
                break;
            }
        }
        let paused_produced_bytes = sent_chunks.load(Ordering::SeqCst) * CHUNK_BYTES;
        assert!(
            sent_chunks.load(Ordering::SeqCst) < total_chunks,
            "response producer completed without backpressure ({} bytes)",
            total_mib * 1024 * 1024
        );
        assert!(stable_samples >= 2, "response producer did not stall");

        let mut received = 0usize;
        let check = |data: &[u8], offset: usize| {
            for (index, byte) in data.iter().enumerate() {
                assert_eq!(
                    *byte,
                    expected_byte(offset + index, CHUNK_BYTES),
                    "backpressure content mismatch at byte {}",
                    offset + index
                );
            }
        };
        while let Some(frame) = response.body_mut().frame().await {
            let frame = frame.expect("download frame");
            if let Ok(data) = frame.into_data() {
                check(&data, received);
                received += data.len();
            }
        }
        let expected_total = total_chunks * CHUNK_BYTES;
        assert_eq!(received, expected_total, "download total bytes");
        assert_eq!(
            sent_chunks.load(Ordering::SeqCst),
            total_chunks,
            "producer resumed after client drain"
        );
        let download_ms = started.elapsed().as_millis();
        drop(http);
        accept_task.await.expect("download accept task join");
        drop(endpoint);

        // Part 2: upstream handler delays polling the request body, bounding client writes.
        let upload_bytes = total_mib * 1024 * 1024;
        let upload_chunks = upload_bytes / CHUNK_BYTES;
        let gate = Arc::new(Notify::new());
        let upload_endpoint = Arc::new(Endpoint::bind(kind).await.expect("bind upload endpoint"));
        let upload_accept = upload_endpoint.clone();
        let gate_for_handler = gate.clone();
        let upload_accept_task = tokio::spawn(async move {
            let stream = upload_accept.accept().await.expect("accept upload stream");
            let handler = move |request: Request<Incoming>| {
                let gate = gate_for_handler.clone();
                async move { gated_upload_handler(request, gate).await }
            };
            let _ = serve_one(stream, handler).await;
        });
        let upload_stream = upload_endpoint.connect().await.expect("connect upload");
        let mut raw = RawConn::new(upload_stream);
        let header_deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        raw.write_all(
            format!(
                "POST /upload HTTP/1.1\r\nHost: prototype\r\nContent-Length: {upload_bytes}\r\n\r\n"
            )
            .as_bytes(),
            header_deadline,
        )
        .await
        .expect("write upload headers");
        let written = Arc::new(AtomicUsize::new(0));
        let written_for_writer = written.clone();
        let writer = tokio::spawn(async move {
            let mut result = Ok(());
            for index in 0..upload_chunks {
                let chunk = pattern_chunk(index, CHUNK_BYTES);
                if let Err(error) = raw.stream.write_all(&chunk).await {
                    result = Err(error);
                    break;
                }
                written_for_writer.fetch_add(chunk.len(), Ordering::SeqCst);
            }
            if result.is_ok() {
                if let Err(error) = raw.stream.flush().await {
                    result = Err(error);
                }
            }
            (raw, result)
        });
        tokio::time::sleep(Duration::from_millis(400)).await;
        let mut stalled_written = written.load(Ordering::SeqCst);
        let mut upload_stable = 0usize;
        for _ in 0..20 {
            tokio::time::sleep(Duration::from_millis(100)).await;
            let now = written.load(Ordering::SeqCst);
            if now == stalled_written {
                upload_stable += 1;
                if upload_stable >= 2 {
                    break;
                }
            } else {
                stalled_written = now;
                upload_stable = 0;
            }
            if now >= upload_bytes {
                break;
            }
        }
        let paused_written_bytes = written.load(Ordering::SeqCst);
        assert!(
            paused_written_bytes < upload_bytes,
            "upload writer completed without backpressure"
        );
        gate.notify_one();
        let (mut raw, write_result) = writer.await.expect("upload writer join");
        write_result.expect("upload writer write result");
        let upload_deadline = tokio::time::Instant::now() + Duration::from_secs(10);
        let upload_response = raw
            .read_response(upload_deadline)
            .await
            .expect("upload response");
        assert_eq!(upload_response.status, 200);
        assert_eq!(
            upload_response.body,
            upload_bytes.to_string().into_bytes(),
            "uploaded byte count response"
        );
        drop(raw);
        upload_accept_task.await.expect("upload accept task join");
        drop(upload_endpoint);

        let elapsed_ms = started.elapsed().as_millis();
        evidence(
            "backpressure",
            kind,
            &[
                ("total_mib", total_mib.to_string()),
                (
                    "download_paused_produced_bytes",
                    paused_produced_bytes.to_string(),
                ),
                ("download_resumed_total_bytes", received.to_string()),
                (
                    "upload_paused_written_bytes",
                    paused_written_bytes.to_string(),
                ),
                ("upload_resumed_total_bytes", upload_bytes.to_string()),
                ("download_ms", download_ms.to_string()),
                ("elapsed_ms", elapsed_ms.to_string()),
                ("timeout_cap_ms", timeout.as_millis().to_string()),
            ],
        );
    })
    .await;
    if outcome.is_err() {
        panic!(
            "backpressure case timed out after {} ms (cap {} ms)",
            started.elapsed().as_millis(),
            timeout.as_millis()
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn backpressure_tcp() {
    run_backpressure_case(TransportKind::Tcp, Duration::from_secs(60)).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn backpressure_ssh() {
    run_backpressure_case(TransportKind::Ssh, Duration::from_secs(90)).await;
}

struct CancelState {
    producer_dropped: Arc<AtomicBool>,
}

struct DropFlag(Arc<AtomicBool>);

impl Drop for DropFlag {
    fn drop(&mut self) {
        self.0.store(true, Ordering::SeqCst);
    }
}

async fn cancel_handler(
    request: Request<Incoming>,
    state: Arc<CancelState>,
) -> Result<Response<BoxBody>, Infallible> {
    if request.uri().path() == "/ok" {
        return Ok(Response::builder()
            .status(StatusCode::OK)
            .body(full_body("ok"))
            .expect("valid response"));
    }
    let (sender, body) = channel_body(4);
    let dropped = state.producer_dropped.clone();
    tokio::spawn(async move {
        let _guard = DropFlag(dropped);
        let mut index = 0usize;
        while sender
            .send(pattern_chunk(index % 256, CHUNK_BYTES))
            .await
            .is_ok()
        {
            index += 1;
            if index % 8 == 0 {
                tokio::task::yield_now().await;
            }
        }
    });
    Ok(Response::builder()
        .status(StatusCode::OK)
        .body(body)
        .expect("valid response"))
}

async fn run_cancellation_case(kind: TransportKind, timeout: Duration) {
    let started = Instant::now();
    let outcome = tokio::time::timeout(timeout, async move {
        let state = Arc::new(CancelState {
            producer_dropped: Arc::new(AtomicBool::new(false)),
        });
        let endpoint = Arc::new(
            Endpoint::bind(kind)
                .await
                .expect("bind cancellation endpoint"),
        );
        let accept_endpoint = endpoint.clone();
        let state_for_accept = state.clone();
        let active = Arc::new(AtomicUsize::new(0));
        let active_for_accept = active.clone();
        let accept_task = tokio::spawn(async move {
            let mut connections = tokio::task::JoinSet::new();
            loop {
                tokio::select! {
                    accepted = accept_endpoint.accept() => match accepted {
                        Ok(stream) => {
                            let state = state_for_accept.clone();
                            let active = active_for_accept.clone();
                            connections.spawn(async move {
                                active.fetch_add(1, Ordering::SeqCst);
                                struct ActiveGuard(Arc<AtomicUsize>);
                                impl Drop for ActiveGuard {
                                    fn drop(&mut self) {
                                        self.0.fetch_sub(1, Ordering::SeqCst);
                                    }
                                }
                                let _guard = ActiveGuard(active);
                                let handler = move |request: Request<Incoming>| {
                                    let state = state.clone();
                                    async move { cancel_handler(request, state).await }
                                };
                                let _ = serve_one(stream, handler).await;
                            });
                        }
                        Err(_) => break,
                    },
                    Some(_) = connections.join_next(), if !connections.is_empty() => {}
                }
            }
            connections.abort_all();
            while connections.join_next().await.is_some() {}
        });

        let client_stream = endpoint
            .connect()
            .await
            .expect("connect cancellation client");
        let mut http = http_client(client_stream)
            .await
            .expect("cancellation Hyper handshake");
        let request = Request::builder()
            .uri("/stream")
            .header("host", "prototype")
            .body(full_body(""))
            .expect("valid request");
        let mut response = http
            .sender
            .send_request(request)
            .await
            .expect("stream response headers");
        assert_eq!(response.status(), StatusCode::OK);
        let first = response
            .body_mut()
            .frame()
            .await
            .expect("first stream frame")
            .expect("first stream frame ok");
        let first_data = first.into_data().expect("first frame data");
        assert!(!first_data.is_empty(), "first stream frame is non-empty");

        // Drop/cancel the client mid-stream: the connection task owns the stream.
        let cancel_at = Instant::now();
        drop(response);
        drop(http.sender);
        http.task.abort();
        let _ = http.task.await;

        let drop_deadline = tokio::time::Instant::now() + Duration::from_secs(2);
        while !state.producer_dropped.load(Ordering::SeqCst) {
            if tokio::time::Instant::now() >= drop_deadline {
                break;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        let producer_dropped = state.producer_dropped.load(Ordering::SeqCst);
        let producer_drop_ms = cancel_at.elapsed().as_millis();
        assert!(
            producer_dropped,
            "server producer dropped after cancellation"
        );

        let active_deadline = tokio::time::Instant::now() + Duration::from_secs(2);
        while active.load(Ordering::SeqCst) != 0 {
            if tokio::time::Instant::now() >= active_deadline {
                break;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        let active_after_cancel = active.load(Ordering::SeqCst);
        assert_eq!(active_after_cancel, 0, "server connection task released");
        let cleanup_ms = cancel_at.elapsed().as_millis();

        // Recovery on a fresh connection.
        let recovery_stream = endpoint.connect().await.expect("connect recovery");
        let mut recovery = http_client(recovery_stream)
            .await
            .expect("recovery Hyper handshake");
        let request = Request::builder()
            .uri("/ok")
            .header("host", "prototype")
            .body(full_body(""))
            .expect("valid request");
        let recovery_response = recovery
            .sender
            .send_request(request)
            .await
            .expect("recovery response");
        assert_eq!(recovery_response.status(), StatusCode::OK);
        let recovery_body = recovery_response
            .into_body()
            .collect()
            .await
            .expect("recovery body")
            .to_bytes();
        assert_eq!(&recovery_body[..], b"ok");
        drop(recovery.sender);
        recovery.task.abort();
        let _ = recovery.task.await;

        let elapsed_ms = started.elapsed().as_millis();
        evidence(
            "cancellation",
            kind,
            &[
                ("first_frame_bytes", first_data.len().to_string()),
                ("producer_dropped", producer_dropped.to_string()),
                ("producer_drop_ms", producer_drop_ms.to_string()),
                ("active_after_cancel", active_after_cancel.to_string()),
                ("cleanup_ms", cleanup_ms.to_string()),
                ("recovery_body_len", recovery_body.len().to_string()),
                ("elapsed_ms", elapsed_ms.to_string()),
                ("timeout_cap_ms", timeout.as_millis().to_string()),
            ],
        );
        drop(endpoint);
        accept_task.abort();
        let _ = accept_task.await;
    })
    .await;
    if outcome.is_err() {
        panic!(
            "cancellation case timed out after {} ms (cap {} ms)",
            started.elapsed().as_millis(),
            timeout.as_millis()
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cancellation_tcp() {
    run_cancellation_case(TransportKind::Tcp, Duration::from_secs(15)).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cancellation_ssh() {
    run_cancellation_case(TransportKind::Ssh, Duration::from_secs(20)).await;
}

type BoxFutureResponse = std::pin::Pin<
    Box<dyn std::future::Future<Output = Result<Response<BoxBody>, Infallible>> + Send + 'static>,
>;

fn shutdown_handler(
    events: mpsc::UnboundedSender<&'static str>,
) -> impl Fn(Request<Incoming>) -> BoxFutureResponse + Send + 'static {
    move |request| {
        let events = events.clone();
        Box::pin(async move {
            match request.uri().path() {
                "/fast" => Ok(Response::builder()
                    .status(StatusCode::OK)
                    .body(full_body("fast"))
                    .expect("valid response")),
                "/slow" => {
                    let _ = events.send("slow_started");
                    tokio::time::sleep(Duration::from_millis(25)).await;
                    let _ = events.send("slow_done");
                    Ok(Response::builder()
                        .status(StatusCode::OK)
                        .body(full_body("slow"))
                        .expect("valid response"))
                }
                "/hang" => {
                    let _ = events.send("hang_started");
                    std::future::pending::<()>().await;
                    unreachable!("pending never resolves")
                }
                _ => Ok(Response::builder()
                    .status(StatusCode::NOT_FOUND)
                    .body(full_body("not found"))
                    .expect("valid response")),
            }
        })
    }
}

fn spawn_graceful_connection<S, F, Fut>(
    stream: S,
    handler: F,
) -> (
    oneshot::Sender<()>,
    tokio::task::JoinHandle<Result<(), hyper::Error>>,
)
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    F: Fn(Request<Incoming>) -> Fut + Send + 'static,
    Fut: Future<Output = Result<Response<BoxBody>, Infallible>> + Send + 'static,
{
    let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();
    let task = tokio::spawn(async move {
        let service = service_fn(handler);
        let connection =
            nexcab_hyper_adapter::server_builder().serve_connection(TokioIo::new(stream), service);
        tokio::pin!(connection);
        tokio::select! {
            result = connection.as_mut() => result,
            _ = shutdown_rx => {
                connection.as_mut().graceful_shutdown();
                connection.await
            }
        }
    });
    (shutdown_tx, task)
}

async fn run_graceful_shutdown_case(kind: TransportKind, timeout: Duration) {
    let started = Instant::now();
    let outcome = tokio::time::timeout(timeout, async move {
        // Case A: idle keep-alive connection closes immediately after graceful_shutdown.
        let endpoint = Arc::new(Endpoint::bind(kind).await.expect("bind idle endpoint"));
        let accept_endpoint = endpoint.clone();
        let accept_task =
            tokio::spawn(
                async move { accept_endpoint.accept().await.expect("accept idle stream") },
            );
        let client_stream = endpoint.connect().await.expect("connect idle client");
        let server_stream = accept_task.await.expect("idle accept join");
        let (events_tx, _events_rx) = mpsc::unbounded_channel::<&'static str>();
        let (shutdown_tx, server_task) =
            spawn_graceful_connection(server_stream, shutdown_handler(events_tx));
        let mut raw = RawConn::new(client_stream);
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        raw.write_all(
            b"GET /fast HTTP/1.1\r\nHost: prototype\r\nConnection: keep-alive\r\n\r\n",
            deadline,
        )
        .await
        .expect("write idle request");
        let response = raw.read_response(deadline).await.expect("idle response");
        assert_eq!(response.status, 200);
        assert_eq!(response.body, b"fast");
        let shutdown_at = Instant::now();
        let _ = shutdown_tx.send(());
        let join_result = tokio::time::timeout(Duration::from_millis(500), server_task)
            .await
            .expect("idle server task timeout")
            .expect("idle server task join");
        assert!(
            join_result.is_ok(),
            "idle connection graceful result: {join_result:?}"
        );
        let idle_shutdown_ms = shutdown_at.elapsed().as_millis();
        assert!(
            idle_shutdown_ms <= 200,
            "idle graceful shutdown exceeded 200 ms budget: {idle_shutdown_ms} ms"
        );
        let closed = raw
            .wait_closed(tokio::time::Instant::now() + Duration::from_millis(200))
            .await
            .unwrap_or(false);
        assert!(closed, "idle client observes close within budget");
        drop(raw);
        drop(endpoint);

        // Case B: in-flight short request completes within the drain budget.
        let endpoint = Arc::new(Endpoint::bind(kind).await.expect("bind slow endpoint"));
        let accept_endpoint = endpoint.clone();
        let accept_task =
            tokio::spawn(
                async move { accept_endpoint.accept().await.expect("accept slow stream") },
            );
        let client_stream = endpoint.connect().await.expect("connect slow client");
        let server_stream = accept_task.await.expect("slow accept join");
        let (events_tx, mut events_rx) = mpsc::unbounded_channel::<&'static str>();
        let (shutdown_tx, server_task) =
            spawn_graceful_connection(server_stream, shutdown_handler(events_tx));
        let mut raw = RawConn::new(client_stream);
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        raw.write_all(
            b"GET /slow HTTP/1.1\r\nHost: prototype\r\nConnection: keep-alive\r\n\r\n",
            deadline,
        )
        .await
        .expect("write slow request");
        let event = tokio::time::timeout(Duration::from_secs(2), events_rx.recv())
            .await
            .expect("slow_started timeout")
            .expect("slow_started event");
        assert_eq!(event, "slow_started");
        let shutdown_at = Instant::now();
        let _ = shutdown_tx.send(());
        let response_deadline = tokio::time::Instant::now() + Duration::from_secs(2);
        let (response_result, join_result) = tokio::join!(
            raw.read_response(response_deadline),
            tokio::time::timeout(Duration::from_millis(500), server_task)
        );
        let response = response_result.expect("in-flight response during graceful shutdown");
        assert_eq!(response.status, 200);
        assert_eq!(response.body, b"slow");
        let join_result = join_result
            .expect("in-flight server task timeout")
            .expect("in-flight server task join");
        assert!(
            join_result.is_ok(),
            "in-flight connection graceful result: {join_result:?}"
        );
        let in_flight_shutdown_ms = shutdown_at.elapsed().as_millis();
        assert!(
            in_flight_shutdown_ms <= 200,
            "in-flight graceful shutdown exceeded 200 ms budget: {in_flight_shutdown_ms} ms"
        );
        let closed = raw
            .wait_closed(tokio::time::Instant::now() + Duration::from_millis(200))
            .await
            .unwrap_or(false);
        assert!(closed, "in-flight client observes close within budget");
        drop(raw);
        drop(endpoint);

        // Case C: hung request is aborted after the 100 ms drain budget and collected.
        let endpoint = Arc::new(Endpoint::bind(kind).await.expect("bind hang endpoint"));
        let accept_endpoint = endpoint.clone();
        let accept_task =
            tokio::spawn(
                async move { accept_endpoint.accept().await.expect("accept hang stream") },
            );
        let client_stream = endpoint.connect().await.expect("connect hang client");
        let server_stream = accept_task.await.expect("hang accept join");
        let (events_tx, mut events_rx) = mpsc::unbounded_channel::<&'static str>();
        let (shutdown_tx, mut server_task) =
            spawn_graceful_connection(server_stream, shutdown_handler(events_tx));
        let mut raw = RawConn::new(client_stream);
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        raw.write_all(
            b"GET /hang HTTP/1.1\r\nHost: prototype\r\nConnection: keep-alive\r\n\r\n",
            deadline,
        )
        .await
        .expect("write hang request");
        let event = tokio::time::timeout(Duration::from_secs(2), events_rx.recv())
            .await
            .expect("hang_started timeout")
            .expect("hang_started event");
        assert_eq!(event, "hang_started");
        let shutdown_at = Instant::now();
        let _ = shutdown_tx.send(());
        let drain_budget = Duration::from_millis(100);
        let natural = tokio::time::timeout(drain_budget, &mut server_task).await;
        assert!(
            natural.is_err(),
            "hung connection completed naturally before drain deadline"
        );
        let drain_deadline_ms = shutdown_at.elapsed().as_millis();
        server_task.abort();
        let _ = server_task.await;
        let forced_join_ms = shutdown_at.elapsed().as_millis();
        assert!(
            forced_join_ms <= 200,
            "forced shutdown exceeded 200 ms budget: {forced_join_ms} ms"
        );
        let close_deadline = tokio::time::Instant::now() + Duration::from_millis(200);
        let closed = raw.wait_closed(close_deadline).await.unwrap_or(false);
        assert!(closed, "hung client observes close after abort");
        let close_ms = shutdown_at.elapsed().as_millis();
        drop(raw);
        drop(endpoint);

        let elapsed_ms = started.elapsed().as_millis();
        evidence(
            "graceful_shutdown_budget",
            kind,
            &[
                ("idle_shutdown_ms", idle_shutdown_ms.to_string()),
                ("in_flight_shutdown_ms", in_flight_shutdown_ms.to_string()),
                ("in_flight_response", "200".to_string()),
                ("drain_deadline_ms", drain_deadline_ms.to_string()),
                ("forced_join_ms", forced_join_ms.to_string()),
                ("client_close_after_abort_ms", close_ms.to_string()),
                ("budget_ms", "200".to_string()),
                ("elapsed_ms", elapsed_ms.to_string()),
                ("timeout_cap_ms", timeout.as_millis().to_string()),
            ],
        );
    })
    .await;
    if outcome.is_err() {
        panic!(
            "graceful shutdown case timed out after {} ms (cap {} ms)",
            started.elapsed().as_millis(),
            timeout.as_millis()
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn graceful_shutdown_budget_tcp() {
    run_graceful_shutdown_case(TransportKind::Tcp, Duration::from_secs(15)).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn graceful_shutdown_budget_ssh() {
    run_graceful_shutdown_case(TransportKind::Ssh, Duration::from_secs(20)).await;
}

fn pipelined_requests() -> Vec<u8> {
    b"POST /one HTTP/1.1\r\nHost: prototype\r\nContent-Length: 5\r\nConnection: keep-alive\r\n\r\nAAAAAGET /two HTTP/1.1\r\nHost: prototype\r\nConnection: keep-alive\r\n\r\n".to_vec()
}

async fn echo_path_handler(request: Request<Incoming>) -> Result<Response<BoxBody>, Infallible> {
    let path = request.uri().path().to_owned();
    match request.into_body().collect().await {
        Ok(collected) => {
            let body = collected.to_bytes();
            let mut output = Vec::new();
            output.extend_from_slice(path.as_bytes());
            output.push(b':');
            output.extend_from_slice(&body);
            Ok(Response::builder()
                .status(StatusCode::OK)
                .body(full_body(output))
                .expect("valid response"))
        }
        Err(error) => Ok(Response::builder()
            .status(StatusCode::BAD_REQUEST)
            .body(full_body(error.to_string()))
            .expect("valid response")),
    }
}

async fn run_readahead_case(kind: TransportKind, timeout: Duration) {
    let started = Instant::now();
    let outcome = tokio::time::timeout(timeout, async move {
        let request_bytes = pipelined_requests();

        // Part A: Hyper parses two pipelined requests delivered in one write.
        let endpoint = Arc::new(Endpoint::bind(kind).await.expect("bind pipeline endpoint"));
        let accept_endpoint = endpoint.clone();
        let accept_task = tokio::spawn(async move {
            let stream = accept_endpoint
                .accept()
                .await
                .expect("accept pipelined stream");
            let _ = serve_one(stream, echo_path_handler).await;
        });
        let client_stream = endpoint.connect().await.expect("connect pipelined client");
        let mut raw = RawConn::new(client_stream);
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        raw.write_all(&request_bytes, deadline)
            .await
            .expect("write pipelined requests");
        let first = raw
            .read_response(deadline)
            .await
            .expect("read first pipelined response");
        let second = raw
            .read_response(deadline)
            .await
            .expect("read second pipelined response");
        assert_eq!(first.status, 200);
        assert_eq!(second.status, 200);
        assert_eq!(first.body, b"/one:AAAAA");
        assert_eq!(second.body, b"/two:");
        drop(raw);
        accept_task.await.expect("pipeline accept task join");
        drop(endpoint);
        let pipeline_ms = started.elapsed().as_millis();

        // Part B: Hyper starts after a prefix of both requests was already read.
        let expected_len = request_bytes.len();
        let endpoint = Arc::new(Endpoint::bind(kind).await.expect("bind prefixed endpoint"));
        let accept_endpoint = endpoint.clone();
        let ready = Arc::new(Notify::new());
        let ready_for_accept = ready.clone();
        let (prefix_tx, prefix_rx) = oneshot::channel::<usize>();
        let accept_task = tokio::spawn(async move {
            let mut stream = accept_endpoint
                .accept()
                .await
                .expect("accept prefixed stream");
            ready_for_accept.notified().await;
            let mut prefix = Vec::new();
            let mut buffer = [0u8; 4096];
            let read_deadline = tokio::time::Instant::now() + Duration::from_millis(500);
            while prefix.len() < expected_len {
                match tokio::time::timeout_at(read_deadline, stream.read(&mut buffer)).await {
                    Ok(Ok(0)) => break,
                    Ok(Ok(count)) => prefix.extend_from_slice(&buffer[..count]),
                    Ok(Err(_)) | Err(_) => break,
                }
            }
            let _ = prefix_tx.send(prefix.len());
            let prefixed = nexcab_hyper_adapter::PrefixedStream::new(prefix, stream);
            let _ = serve_one(prefixed, echo_path_handler).await;
        });
        let client_stream = endpoint.connect().await.expect("connect prefixed client");
        let mut raw = RawConn::new(client_stream);
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        raw.write_all(&request_bytes, deadline)
            .await
            .expect("write prefixed requests");
        tokio::time::sleep(Duration::from_millis(30)).await;
        ready.notify_one();
        let first = raw
            .read_response(deadline)
            .await
            .expect("read first prefixed response");
        let second = raw
            .read_response(deadline)
            .await
            .expect("read second prefixed response");
        assert_eq!(first.status, 200);
        assert_eq!(second.status, 200);
        assert_eq!(first.body, b"/one:AAAAA");
        assert_eq!(second.body, b"/two:");
        drop(raw);
        let prefix_len = tokio::time::timeout(Duration::from_secs(2), prefix_rx)
            .await
            .expect("prefix length timeout")
            .expect("prefix length result");
        assert_eq!(
            prefix_len, expected_len,
            "all pipelined request bytes prefetched before Hyper attach"
        );
        accept_task.await.expect("prefixed accept task join");
        drop(endpoint);
        let elapsed_ms = started.elapsed().as_millis();
        evidence(
            "readahead_preserved",
            kind,
            &[
                ("pipeline_request_bytes", request_bytes.len().to_string()),
                ("pipeline_statuses", "200,200".to_string()),
                ("prefix_prefetched_bytes", prefix_len.to_string()),
                ("prefixed_statuses", "200,200".to_string()),
                ("pipeline_ms", pipeline_ms.to_string()),
                ("elapsed_ms", elapsed_ms.to_string()),
                ("timeout_cap_ms", timeout.as_millis().to_string()),
            ],
        );
    })
    .await;
    if outcome.is_err() {
        panic!(
            "read-ahead case timed out after {} ms (cap {} ms)",
            started.elapsed().as_millis(),
            timeout.as_millis()
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn readahead_preserved_tcp() {
    run_readahead_case(TransportKind::Tcp, Duration::from_secs(10)).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn readahead_preserved_ssh() {
    run_readahead_case(TransportKind::Ssh, Duration::from_secs(15)).await;
}

async fn probe_request(kind: TransportKind, request: &[u8]) -> Option<u16> {
    let endpoint = Arc::new(Endpoint::bind(kind).await.expect("bind probe endpoint"));
    let accept_endpoint = endpoint.clone();
    let accept_task = tokio::spawn(async move {
        let stream = accept_endpoint.accept().await.expect("accept probe stream");
        let _ = serve_one(stream, echo_path_handler).await;
    });
    let client_stream = endpoint.connect().await.expect("connect probe client");
    let mut raw = RawConn::new(client_stream);
    let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    let _ = raw.write_all(request, deadline).await;
    let status = match raw.read_response(deadline).await {
        Ok(response) => Some(response.status),
        Err(_) => None,
    };
    drop(raw);
    accept_task.abort();
    let _ = accept_task.await;
    drop(endpoint);
    status
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn contract_divergence_probe_tcp() {
    let outcome = tokio::time::timeout(Duration::from_secs(15), async {
        let long_value = "a".repeat(9000);
        let long_line = format!(
            "GET / HTTP/1.1\r\nHost: prototype\r\nX-Long: {long_value}\r\nConnection: close\r\n\r\n"
        );
        let long_line_status = probe_request(TransportKind::Tcp, long_line.as_bytes()).await;
        assert_eq!(long_line_status, Some(200), "Hyper accepts a 9 KiB single header line within a 32 KiB total header budget");

        let mut headers_101 = String::from("GET / HTTP/1.1\r\nHost: prototype\r\n");
        for index in 0..101 {
            headers_101.push_str(&format!("X-H{index}: v\r\n"));
        }
        headers_101.push_str("Connection: close\r\n\r\n");
        let count_101_status = probe_request(TransportKind::Tcp, headers_101.as_bytes()).await;
        assert_eq!(count_101_status, Some(200), "configured max_headers(128) accepts 101 headers");

        let mut headers_129 = String::from("GET / HTTP/1.1\r\nHost: prototype\r\n");
        for index in 0..129 {
            headers_129.push_str(&format!("X-H{index}: v\r\n"));
        }
        headers_129.push_str("Connection: close\r\n\r\n");
        let count_129_status = probe_request(TransportKind::Tcp, headers_129.as_bytes()).await;
        assert_eq!(count_129_status, Some(431), "configured max_headers(128) rejects 129+ headers with 431");

        let duplicate_cl = b"POST / HTTP/1.1\r\nHost: prototype\r\nContent-Length: 0\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
        let duplicate_cl_status = probe_request(TransportKind::Tcp, duplicate_cl).await;
        assert_eq!(duplicate_cl_status, Some(200), "Hyper accepts duplicate identical Content-Length");

        let cl_and_te = b"POST / HTTP/1.1\r\nHost: prototype\r\nContent-Length: 0\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n0\r\n\r\n";
        let cl_and_te_status = probe_request(TransportKind::Tcp, cl_and_te).await;
        assert_eq!(cl_and_te_status, Some(200), "Hyper accepts Content-Length with chunked Transfer-Encoding");

        evidence(
            "contract_divergence_probe",
            TransportKind::Tcp,
            &[
                ("single_header_line_9kib_status", format!("{long_line_status:?}")),
                ("headers_101_status", format!("{count_101_status:?}")),
                ("headers_129_status", format!("{count_129_status:?}")),
                ("duplicate_content_length_status", format!("{duplicate_cl_status:?}")),
                ("duplicate_content_length_contract_expected", "400".to_string()),
                ("content_length_and_te_status", format!("{cl_and_te_status:?}")),
                ("content_length_and_te_contract_expected", "400".to_string()),
            ],
        );
    })
    .await;
    assert!(outcome.is_ok(), "contract probe timed out");
}
