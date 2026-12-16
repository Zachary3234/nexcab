//! Isolated checkpoint-one probes for the fourteen class-A production
//! prerequisites in the gateway protocol difference ledger.
//!
//! All adaptation code lives in the standalone `nexcab-hyper-adapter`
//! prototype package. Production crates and the production HTTP stack remain
//! unchanged.

use std::convert::Infallible;
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::task::{Context, Poll, Waker};
use std::time::{Duration, Instant};

use http_body_util::BodyExt;
use hyper::body::{Body, Frame, Incoming};
use hyper::{Request, Response, StatusCode};
use nexcab_hyper_adapter::preflight::{
    CONNECTION_BUFFER_BYTES, ErrorPhase, Http10ChunkedPolicy, MAX_CHUNK_LINE_BYTES,
    MAX_CHUNK_TRAILER_BYTES, MAX_HEADER_COUNT, MAX_HEADER_LINE_BYTES, MAX_REQUEST_HEAD_BYTES,
    PreflightMonitor, PreflightOptions, PreflightOutcome, http_client_validated, serve_preflight,
    validate_request_head_bytes,
};
use nexcab_hyper_adapter::{
    BoxBody, CloseObservation, Endpoint, RawConn, RawResponse, TransportKind, empty_body, evidence,
    full_body,
};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::TcpStream;
use tokio::sync::watch;
use tokio::time::timeout;

const PROBE_TIMEOUT: Duration = Duration::from_secs(20);

async fn echo_handler(request: Request<Incoming>) -> Result<Response<BoxBody>, Infallible> {
    let target = request.uri().to_string();
    match request.into_body().collect().await {
        Ok(collected) => {
            let body = collected.to_bytes();
            let response = format!("target={target};body={}", String::from_utf8_lossy(&body));
            Ok(Response::builder()
                .status(StatusCode::OK)
                .body(full_body(response))
                .expect("valid response"))
        }
        Err(_error) => {
            let mut response = Response::new(full_body("invalid request body\n"));
            *response.status_mut() = StatusCode::BAD_REQUEST;
            response.headers_mut().insert(
                hyper::header::CONTENT_TYPE,
                hyper::header::HeaderValue::from_static("text/plain; charset=utf-8"),
            );
            response.headers_mut().insert(
                hyper::header::CONNECTION,
                hyper::header::HeaderValue::from_static("close"),
            );
            Ok(response)
        }
    }
}

async fn setup_preflight(
    options: PreflightOptions,
) -> (
    Arc<Endpoint>,
    tokio::task::JoinHandle<PreflightOutcome>,
    Arc<AtomicUsize>,
) {
    let endpoint = Arc::new(
        Endpoint::bind(TransportKind::Tcp)
            .await
            .expect("bind preflight endpoint"),
    );
    let calls = Arc::new(AtomicUsize::new(0));
    let calls_for_handler = Arc::clone(&calls);
    let accept_endpoint = Arc::clone(&endpoint);
    let server = tokio::spawn(async move {
        let stream = accept_endpoint
            .accept()
            .await
            .expect("accept preflight stream");
        serve_preflight(
            stream,
            move |request| {
                let calls = Arc::clone(&calls_for_handler);
                async move {
                    calls.fetch_add(1, Ordering::SeqCst);
                    echo_handler(request).await
                }
            },
            options,
            None,
        )
        .await
    });
    (endpoint, server, calls)
}

async fn request_once(
    options: PreflightOptions,
    request: &[u8],
) -> (RawResponse, CloseObservation, PreflightOutcome, usize) {
    let (endpoint, server, calls) = setup_preflight(options).await;
    let client_stream = endpoint.connect().await.expect("connect preflight client");
    let mut raw = RawConn::new(client_stream);
    let deadline = tokio::time::Instant::now() + Duration::from_secs(8);
    raw.write_all(request, deadline)
        .await
        .expect("write request");
    let response = raw.read_response(deadline).await.expect("read response");
    let close = raw.wait_for_trusted_close(deadline).await;
    drop(raw);
    let outcome = timeout(PROBE_TIMEOUT, server)
        .await
        .expect("preflight server timeout")
        .expect("preflight server join");
    let calls = calls.load(Ordering::SeqCst);
    (response, close, outcome, calls)
}

async fn timeout_at<F: std::future::Future>(
    deadline: tokio::time::Instant,
    future: F,
) -> Result<F::Output, tokio::time::error::Elapsed> {
    tokio::time::timeout_at(deadline, future).await
}

fn parse_raw_head(raw: &[u8]) -> (u16, Vec<(String, String)>, Vec<u8>) {
    let end = raw
        .windows(4)
        .position(|window| window == b"\r\n\r\n")
        .expect("response head terminator")
        + 4;
    let head = std::str::from_utf8(&raw[..end - 4]).expect("UTF-8 head");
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
    (status, headers, raw[end..].to_vec())
}

fn header_value<'a>(headers: &'a [(String, String)], name: &str) -> Option<&'a str> {
    headers
        .iter()
        .find(|(key, _)| key.eq_ignore_ascii_case(name))
        .map(|(_, value)| value.as_str())
}

fn response_headers(response: &RawResponse) -> Vec<(String, String)> {
    let mut headers = Vec::new();
    for line in response.head.lines().skip(1) {
        if let Some((name, value)) = line.split_once(':') {
            headers.push((name.to_owned(), value.trim().to_owned()));
        }
    }
    headers
}

fn request(target: &str) -> Vec<u8> {
    format!("GET {target} HTTP/1.1\r\nHost: prototype\r\nConnection: close\r\n\r\n").into_bytes()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_t01_origin_form_rejected_before_handler_and_raw_target_preserved() {
    let outcome = timeout(PROBE_TIMEOUT, async {
        let options = PreflightOptions::default();
        for target in ["http://example.com/api/abs?x=1", "*"] {
            let req = if target == "*" {
                b"OPTIONS * HTTP/1.1\r\nHost: prototype\r\nConnection: close\r\n\r\n".to_vec()
            } else {
                request(target)
            };
            let (response, close, outcome, calls) = request_once(options.clone(), &req).await;
            assert_eq!(response.status, 400, "target {target}");
            assert_eq!(response.body, b"invalid request target\n");
            assert_eq!(
                header_value(&response_headers(&response), "connection"),
                Some("close")
            );
            assert!(
                close.is_trusted_close(),
                "close for {target}: {}",
                close.label()
            );
            assert_eq!(
                outcome.error.as_ref().map(|error| error.phase),
                Some(ErrorPhase::Target)
            );
            assert_eq!(calls, 0, "invalid target must not reach handler");
        }
        for target in [
            "/api/%64irectory?k=1&k=2",
            "/api//a/../b?",
            "/api/x%2fy?b=2&a=1&b=1",
        ] {
            let (response, close, outcome, calls) =
                request_once(options.clone(), &request(target)).await;
            assert_eq!(response.status, 200, "target {target}");
            assert!(
                response
                    .body
                    .starts_with(format!("target={target};").as_bytes())
            );
            assert!(close.is_trusted_close());
            assert!(outcome.error.is_none());
            assert_eq!(calls, 1);
        }
        evidence(
            "checkpoint1_a_T-01",
            TransportKind::Tcp,
            &[
                ("absolute_form_status", "400".to_owned()),
                ("absolute_form_body", "invalid_request_target".to_owned()),
                ("asterisk_form_status", "400".to_owned()),
                ("origin_form_raw_targets_preserved", "true".to_owned()),
                ("handler_called_for_rejected", "0".to_owned()),
            ],
        );
    })
    .await;
    assert!(outcome.is_ok(), "T-01 probe timed out");
}

fn response_head_builder(builder: &mut Vec<u8>, total: usize) {
    let prefix = b"GET / HTTP/1.1\r\nHost: t\r\nConnection: close\r\n";
    let suffix = b"\r\n";
    builder.extend_from_slice(prefix);
    let mut remaining = total - prefix.len() - suffix.len();
    let mut index = 0usize;
    while remaining > 0 {
        let line_total = remaining.min(4096);
        let name = format!("X-P{index}: ");
        let pad = line_total - name.len() - 2;
        builder.extend_from_slice(name.as_bytes());
        builder.extend(std::iter::repeat_n(b'a', pad));
        builder.extend_from_slice(b"\r\n");
        remaining -= line_total;
        index += 1;
    }
    builder.extend_from_slice(suffix);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_h02_single_line_and_total_head_limits_match_production() {
    let outcome = timeout(PROBE_TIMEOUT, async {
        let options = PreflightOptions::default();
        let exact_line = 8192usize;
        let name = b"X-Big: ";
        let pad = exact_line - name.len() - 2;
        let mut ok_line = Vec::new();
        ok_line.extend_from_slice(name);
        ok_line.extend(std::iter::repeat_n(b'a', pad));
        ok_line.extend_from_slice(b"\r\n");
        let mut request_ok = b"GET / HTTP/1.1\r\nHost: t\r\nConnection: close\r\n".to_vec();
        request_ok.extend_from_slice(&ok_line);
        request_ok.extend_from_slice(b"\r\n");
        let (response, close, _, calls) = request_once(options.clone(), &request_ok).await;
        assert_eq!(response.status, 200, "8192-byte line accepted");
        assert!(close.is_trusted_close());
        assert_eq!(calls, 1);

        let mut over_line = Vec::new();
        over_line.extend_from_slice(name);
        over_line.extend(std::iter::repeat_n(b'a', pad + 1));
        over_line.extend_from_slice(b"\r\n");
        let mut request_over = b"GET / HTTP/1.1\r\nHost: t\r\nConnection: close\r\n".to_vec();
        request_over.extend_from_slice(&over_line);
        request_over.extend_from_slice(b"\r\n");
        let (response, close, outcome, calls) = request_once(options.clone(), &request_over).await;
        assert_eq!(response.status, 431);
        assert_eq!(response.body, b"bad request\n");
        assert!(close.is_trusted_close());
        assert_eq!(
            outcome.error.as_ref().map(|error| error.phase),
            Some(ErrorPhase::Head)
        );
        assert_eq!(calls, 0);

        let mut request_line_over = b"GET /".to_vec();
        request_line_over.extend(std::iter::repeat_n(b'a', 8200));
        request_line_over.extend_from_slice(b" HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n");
        let (response, close, _, calls) = request_once(options.clone(), &request_line_over).await;
        assert_eq!(response.status, 431);
        assert!(close.is_trusted_close());
        assert_eq!(calls, 0);

        let mut total_exact = Vec::new();
        response_head_builder(&mut total_exact, MAX_REQUEST_HEAD_BYTES);
        assert_eq!(total_exact.len(), MAX_REQUEST_HEAD_BYTES);
        let (response, close, outcome, calls) = request_once(options.clone(), &total_exact).await;
        assert_eq!(response.status, 200, "32768-byte head accepted");
        assert!(close.is_trusted_close());
        assert!(outcome.error.is_none());
        assert_eq!(calls, 1);

        let mut total_over = Vec::new();
        response_head_builder(&mut total_over, MAX_REQUEST_HEAD_BYTES + 1);
        let (response, close, outcome, calls) = request_once(options.clone(), &total_over).await;
        assert_eq!(response.status, 431, "32769-byte head rejected");
        assert_eq!(response.body, b"bad request\n");
        assert!(close.is_trusted_close());
        assert_eq!(
            outcome.error.as_ref().map(|error| error.phase),
            Some(ErrorPhase::Head)
        );
        assert_eq!(calls, 0);

        let mut headers_128 = b"GET / HTTP/1.1\r\nHost: t\r\nConnection: close\r\n".to_vec();
        for index in 0..(MAX_HEADER_COUNT - 2) {
            headers_128.extend_from_slice(format!("X-H{index}: v\r\n").as_bytes());
        }
        headers_128.extend_from_slice(b"\r\n");
        let (response, _, _, calls) = request_once(options.clone(), &headers_128).await;
        assert_eq!(response.status, 200, "128 headers accepted");
        assert_eq!(calls, 1);

        let mut headers_129 = b"GET / HTTP/1.1\r\nHost: t\r\nConnection: close\r\n".to_vec();
        for index in 0..(MAX_HEADER_COUNT - 1) {
            headers_129.extend_from_slice(format!("X-H{index}: v\r\n").as_bytes());
        }
        headers_129.extend_from_slice(b"\r\n");
        let (response, close, _, calls) = request_once(options.clone(), &headers_129).await;
        assert_eq!(response.status, 431, "129 headers rejected");
        assert!(close.is_trusted_close());
        assert_eq!(calls, 0);

        evidence(
            "checkpoint1_a_H-02",
            TransportKind::Tcp,
            &[
                ("line_8192_status", "200".to_owned()),
                ("line_8193_status", "431".to_owned()),
                ("request_line_over_status", "431".to_owned()),
                ("head_32768_status", "200".to_owned()),
                ("head_32769_status", "431".to_owned()),
                ("headers_128_status", "200".to_owned()),
                ("headers_129_status", "431".to_owned()),
            ],
        );
    })
    .await;
    assert!(outcome.is_ok(), "H-02 probe timed out");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_h03_h04_request_content_length_and_te_framing() {
    let outcome = timeout(PROBE_TIMEOUT, async {
        let options = PreflightOptions::default();
        let invalid_cases: [(&str, Vec<u8>); 7] = [
            (
                "duplicate_same_cl",
                b"POST / HTTP/1.1\r\nHost: t\r\nContent-Length: 5\r\nContent-Length: 5\r\nConnection: close\r\n\r\nhello".to_vec(),
            ),
            (
                "duplicate_conflicting_cl",
                b"POST / HTTP/1.1\r\nHost: t\r\nContent-Length: 5\r\nContent-Length: 6\r\nConnection: close\r\n\r\nhello".to_vec(),
            ),
            (
                "comma_cl",
                b"POST / HTTP/1.1\r\nHost: t\r\nContent-Length: 5, 5\r\nConnection: close\r\n\r\nhello".to_vec(),
            ),
            (
                "plus_cl",
                b"POST / HTTP/1.1\r\nHost: t\r\nContent-Length: +5\r\nConnection: close\r\n\r\nhello".to_vec(),
            ),
            (
                "cl_plus_te",
                b"POST / HTTP/1.1\r\nHost: t\r\nContent-Length: 5\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n0\r\n\r\n".to_vec(),
            ),
            (
                "duplicate_te",
                b"POST / HTTP/1.1\r\nHost: t\r\nTransfer-Encoding: chunked\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n0\r\n\r\n".to_vec(),
            ),
            (
                "te_not_chunked",
                b"POST / HTTP/1.1\r\nHost: t\r\nTransfer-Encoding: gzip\r\nConnection: close\r\n\r\n0\r\n\r\n".to_vec(),
            ),
        ];
        for (label, req) in invalid_cases {
            let (response, close, outcome, calls) = request_once(options.clone(), &req).await;
            assert_eq!(response.status, 400, "{label}");
            assert_eq!(response.body, b"bad request\n", "{label}");
            assert_eq!(header_value(&response_headers(&response), "connection"), Some("close"));
            assert!(close.is_trusted_close(), "{label}: {}", close.label());
            assert_eq!(outcome.error.as_ref().map(|error| error.phase), Some(ErrorPhase::Head), "{label}");
            assert_eq!(calls, 0, "{label} must not reach handler");
        }
        let (response, _, outcome, calls) = request_once(
            options.clone(),
            b"POST / HTTP/1.1\r\nHost: t\r\nContent-Length: 5\r\nConnection: close\r\n\r\nhello",
        )
        .await;
        assert_eq!(response.status, 200);
        assert!(response.body.ends_with(b";body=hello"));
        assert!(outcome.error.is_none());
        assert_eq!(calls, 1);

        let (response, _, outcome, calls) = request_once(
            options.clone(),
            b"POST / HTTP/1.1\r\nHost: t\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n5\r\nhello\r\n0\r\n\r\n",
        )
        .await;
        assert_eq!(response.status, 200);
        assert!(response.body.ends_with(b";body=hello"));
        assert!(outcome.error.is_none());
        assert_eq!(calls, 1);
        evidence(
            "checkpoint1_a_H-03_H-04",
            TransportKind::Tcp,
            &[
                ("duplicate_same_cl", "400 bad request".to_owned()),
                ("duplicate_conflicting_cl", "400 bad request".to_owned()),
                ("comma_cl", "400 bad request".to_owned()),
                ("plus_cl", "400 bad request".to_owned()),
                ("cl_plus_te", "400 bad request".to_owned()),
                ("duplicate_te", "400 bad request".to_owned()),
                ("te_not_chunked", "400 bad request".to_owned()),
                ("single_cl_positive", "200".to_owned()),
                ("chunked_positive", "200".to_owned()),
            ],
        );
    })
    .await;
    assert!(outcome.is_ok(), "H-03/H-04 probe timed out");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_h05_h06_h07_bare_lf_syntax_and_unsupported_version() {
    let outcome = timeout(PROBE_TIMEOUT, async {
        let options = PreflightOptions::default();
        let invalid: [(&str, &[u8], u16, &str); 5] = [
            (
                "bare_lf",
                b"GET / HTTP/1.1\nHost: t\nConnection: close\n\n",
                400,
                "bad request\n",
            ),
            (
                "obs_fold",
                b"GET / HTTP/1.1\r\nHost: t\r\nX-A: 1\r\n 2\r\nConnection: close\r\n\r\n",
                400,
                "bad request\n",
            ),
            (
                "invalid_header_name",
                b"GET / HTTP/1.1\r\nHost: t\r\nBad Header: x\r\nConnection: close\r\n\r\n",
                400,
                "bad request\n",
            ),
            (
                "double_space_request_line",
                b"GET  / HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n",
                400,
                "bad request\n",
            ),
            (
                "http_2_request_line",
                b"GET / HTTP/2.0\r\nHost: t\r\nConnection: close\r\n\r\n",
                505,
                "bad request\n",
            ),
        ];
        for (label, req, expected_status, expected_body) in invalid {
            let (response, close, outcome, calls) = request_once(options.clone(), req).await;
            assert_eq!(response.status, expected_status, "{label}");
            assert_eq!(response.body, expected_body.as_bytes(), "{label}");
            assert_eq!(
                header_value(&response_headers(&response), "connection"),
                Some("close"),
                "{label}"
            );
            assert!(close.is_trusted_close(), "{label}: {}", close.label());
            assert_eq!(calls, 0, "{label}");
            if expected_status == 505 {
                assert_eq!(outcome.error.as_ref().map(|error| error.status), Some(505));
            } else {
                assert_eq!(outcome.error.as_ref().map(|error| error.status), Some(400));
            }
        }
        for req in [
            b"GET / HTTP/1.0\r\nHost: t\r\n\r\n".as_slice(),
            b"GET / HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n".as_slice(),
        ] {
            let (response, close, _, calls) = request_once(options.clone(), req).await;
            assert_eq!(response.status, 200);
            assert!(close.is_trusted_close());
            assert_eq!(calls, 1);
        }
        evidence(
            "checkpoint1_a_H-05_H-07",
            TransportKind::Tcp,
            &[
                ("bare_lf", "400 bad request".to_owned()),
                ("obs_fold", "400 bad request".to_owned()),
                ("invalid_header_name", "400 bad request".to_owned()),
                ("double_space_request_line", "400 bad request".to_owned()),
                ("http_2_0", "505 bad request".to_owned()),
                ("http_1_0", "200".to_owned()),
                ("http_1_1", "200".to_owned()),
                ("x03_shares_h07_evidence", "true".to_owned()),
            ],
        );
    })
    .await;
    assert!(outcome.is_ok(), "H-05/H-06/H-07 probe timed out");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_h08_http10_chunked_candidate_and_reject_policy() {
    let outcome = timeout(PROBE_TIMEOUT, async {
        let normalize = PreflightOptions {
            http10_chunked: Http10ChunkedPolicy::NormalizeToHttp11,
            ..PreflightOptions::default()
        };
        let reject = PreflightOptions {
            http10_chunked: Http10ChunkedPolicy::Reject,
            ..PreflightOptions::default()
        };
        let chunked = b"POST / HTTP/1.0\r\nHost: t\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n5\r\nhello\r\n0\r\n\r\n";
        let (response, close, outcome, calls) = request_once(normalize.clone(), chunked).await;
        assert_eq!(response.status, 200, "normalized HTTP/1.0 chunked accepted by Hyper");
        assert!(response.body.ends_with(b";body=hello"));
        assert!(close.is_trusted_close());
        assert!(outcome.error.is_none());
        assert_eq!(calls, 1);

        let (response, close, outcome, calls) = request_once(reject.clone(), chunked).await;
        assert_eq!(response.status, 400, "reject policy returns contract 400");
        assert_eq!(response.body, b"bad request\n");
        assert!(close.is_trusted_close());
        assert_eq!(outcome.error.as_ref().map(|error| error.status), Some(400));
        assert_eq!(calls, 0);

        // Keep-alive behavior of the normalized candidate across two requests.
        let (endpoint, server, _) = setup_preflight(normalize.clone()).await;
        let client_stream = endpoint.connect().await.expect("connect keepalive client");
        let mut raw = RawConn::new(client_stream);
        let deadline = tokio::time::Instant::now() + Duration::from_secs(8);
        let first = b"POST / HTTP/1.0\r\nHost: t\r\nTransfer-Encoding: chunked\r\nConnection: keep-alive\r\n\r\n5\r\nhello\r\n0\r\n\r\n";
        raw.write_all(first, deadline).await.expect("write first");
        let response1 = raw.read_response(deadline).await.expect("read first");
        assert_eq!(response1.status, 200);
        let second = b"POST /two HTTP/1.0\r\nHost: t\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n5\r\nworld\r\n0\r\n\r\n";
        raw.write_all(second, deadline).await.expect("write second");
        let response2 = raw.read_response(deadline).await.expect("read second");
        assert_eq!(response2.status, 200);
        assert!(response2.body.ends_with(b";body=world"));
        let close = raw.wait_for_trusted_close(deadline).await;
        assert!(close.is_trusted_close(), "normalized keepalive close: {}", close.label());
        drop(raw);
        let outcome = timeout(PROBE_TIMEOUT, server)
            .await
            .expect("server timeout")
            .expect("server join");
        assert!(outcome.error.is_none());

        evidence(
            "checkpoint1_a_H-08",
            TransportKind::Tcp,
            &[
                ("production_http10_chunked_status", "200".to_owned()),
                ("production_upstream_version", "HTTP/1.1".to_owned()),
                ("normalize_candidate_positive", "200".to_owned()),
                ("normalize_candidate_keepalive", "200,200".to_owned()),
                ("reject_policy", "400 bad request".to_owned()),
                ("pending_contract_decision", "true".to_owned()),
            ],
        );
    })
    .await;
    assert!(outcome.is_ok(), "H-08 probe timed out");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_h11_httparse_capabilities_and_keepalive_pre_read_integration() {
    let outcome = timeout(PROBE_TIMEOUT, async {
        // Direct mature-parser behavior: httparse rejects unknown versions but
        // accepts bare LF, duplicate Content-Length and CL+TE, so the bounded
        // line scanner and semantic checks above remain required.
        let mut headers = [httparse::EMPTY_HEADER; 16];
        let mut parser = httparse::Request::new(&mut headers);
        let version = parser.parse(b"GET / HTTP/2.0\r\nHost: t\r\n\r\n");
        assert!(matches!(version, Err(httparse::Error::Version)));

        let mut headers = [httparse::EMPTY_HEADER; 16];
        let mut parser = httparse::Request::new(&mut headers);
        let bare_lf = parser.parse(b"GET / HTTP/1.1\nHost: t\n\n");
        assert!(matches!(bare_lf, Ok(httparse::Status::Complete(_))));

        let mut headers = [httparse::EMPTY_HEADER; 16];
        let mut parser = httparse::Request::new(&mut headers);
        let duplicate_cl = parser.parse(
            b"POST / HTTP/1.1\r\nHost: t\r\nContent-Length: 5\r\nContent-Length: 5\r\n\r\n",
        );
        assert!(matches!(duplicate_cl, Ok(httparse::Status::Complete(_))));

        let mut headers = [httparse::EMPTY_HEADER; 16];
        let mut parser = httparse::Request::new(&mut headers);
        let cl_te = parser.parse(
            b"POST / HTTP/1.1\r\nHost: t\r\nContent-Length: 5\r\nTransfer-Encoding: chunked\r\n\r\n",
        );
        assert!(matches!(cl_te, Ok(httparse::Status::Complete(_))));

        assert!(validate_request_head_bytes(
            b"GET /ok HTTP/1.1\r\nHost: t\r\n\r\n",
            Http10ChunkedPolicy::NormalizeToHttp11
        )
        .is_ok());

        // Sequential keep-alive with a chunked+trailer body followed by a
        // second request in the same write; preflight validates both heads.
        let pipeline = b"POST /one HTTP/1.1\r\nHost: t\r\nTransfer-Encoding: chunked\r\nConnection: keep-alive\r\n\r\n5\r\nhello\r\n0\r\nX-T: v\r\n\r\nGET /two HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n".to_vec();
        let (endpoint, server, calls) = setup_preflight(PreflightOptions::default()).await;
        let client_stream = endpoint.connect().await.expect("connect pipeline client");
        let mut raw = RawConn::new(client_stream);
        let deadline = tokio::time::Instant::now() + Duration::from_secs(8);
        raw.write_all(&pipeline, deadline).await.expect("write pipeline");
        let first = raw.read_response(deadline).await.expect("read first");
        let second = raw.read_response(deadline).await.expect("read second");
        assert_eq!(first.status, 200);
        assert!(first.body.ends_with(b";body=hello"));
        assert_eq!(second.status, 200);
        assert!(second.body.ends_with(b";body="));
        let close = raw.wait_for_trusted_close(deadline).await;
        assert!(close.is_trusted_close());
        drop(raw);
        let outcome = timeout(PROBE_TIMEOUT, server).await.expect("server timeout").expect("join");
        assert!(outcome.error.is_none());
        assert_eq!(outcome.accepted_heads, 2);
        assert_eq!(calls.load(Ordering::SeqCst), 2);

        // Invalid second keep-alive request must be rejected after the first
        // response; trailing request bytes are never parsed.
        let (endpoint, server, calls) = setup_preflight(PreflightOptions::default()).await;
        let client_stream = endpoint.connect().await.expect("connect invalid second client");
        let mut raw = RawConn::new(client_stream);
        let deadline = tokio::time::Instant::now() + Duration::from_secs(8);
        raw.write_all(
            b"GET /one HTTP/1.1\r\nHost: t\r\nConnection: keep-alive\r\n\r\n",
            deadline,
        )
        .await
        .expect("write first");
        let first = raw.read_response(deadline).await.expect("read first");
        assert_eq!(first.status, 200);
        raw.write_all(
            b"POST /two HTTP/1.1\r\nHost: t\r\nContent-Length: 1\r\nContent-Length: 1\r\nConnection: keep-alive\r\n\r\nx",
            deadline,
        )
        .await
        .expect("write invalid second");
        let second = raw.read_response(deadline).await.expect("read error response");
        assert_eq!(second.status, 400);
        assert_eq!(second.body, b"bad request\n");
        let close = raw.wait_for_trusted_close(deadline).await;
        assert!(close.is_trusted_close(), "error close: {}", close.label());
        drop(raw);
        let outcome = timeout(PROBE_TIMEOUT, server).await.expect("server timeout").expect("join");
        assert_eq!(outcome.accepted_heads, 1);
        assert_eq!(calls.load(Ordering::SeqCst), 1);

        // Pre-read prefix replay: the server reads a prefix of the first
        // request before attaching the preflight/Hyper stack.
        let pipeline_two = b"POST /one HTTP/1.1\r\nHost: t\r\nTransfer-Encoding: chunked\r\nConnection: keep-alive\r\n\r\n5\r\nhello\r\n0\r\n\r\nGET /two HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n".to_vec();
        let endpoint = Arc::new(Endpoint::bind(TransportKind::Tcp).await.expect("bind prefixed"));
        let accept_endpoint = Arc::clone(&endpoint);
        let server = tokio::spawn(async move {
            let mut stream = accept_endpoint.accept().await.expect("accept prefixed");
            let mut prefix = vec![0u8; 128];
            let count = stream.read(&mut prefix).await.expect("read prefix");
            prefix.truncate(count);
            assert!(count > 0, "prefix must be nonempty");
            serve_preflight(
                nexcab_hyper_adapter::PrefixedStream::new(prefix, stream),
                echo_handler,
                PreflightOptions::default(),
                None,
            )
            .await
        });
        let client_stream = endpoint.connect().await.expect("connect prefixed client");
        let mut raw = RawConn::new(client_stream);
        let deadline = tokio::time::Instant::now() + Duration::from_secs(8);
        raw.write_all(&pipeline_two, deadline).await.expect("write two");
        let first = raw.read_response(deadline).await.expect("read first");
        let second = raw.read_response(deadline).await.expect("read second");
        assert_eq!(first.status, 200);
        assert_eq!(second.status, 200);
        let close = raw.wait_for_trusted_close(deadline).await;
        assert!(close.is_trusted_close());
        drop(raw);
        let outcome = timeout(PROBE_TIMEOUT, server).await.expect("server timeout").expect("join");
        assert!(outcome.error.is_none());
        assert_eq!(outcome.accepted_heads, 2);

        evidence(
            "checkpoint1_a_H-11",
            TransportKind::Tcp,
            &[
                ("httparse_version_rejects_http2", "true".to_owned()),
                ("httparse_accepts_bare_lf", "true".to_owned()),
                ("httparse_accepts_duplicate_cl", "true".to_owned()),
                ("httparse_accepts_cl_te", "true".to_owned()),
                ("preflight_validates_every_keepalive_request", "true".to_owned()),
                ("error_after_first_response_body", "bad request".to_owned()),
                ("prefixed_readahead_replayed", "true".to_owned()),
            ],
        );
    })
    .await;
    assert!(outcome.is_ok(), "H-11 probe timed out");
}

async fn raw_with_handler<F, Fut>(
    options: PreflightOptions,
    handler: F,
    request: &[u8],
) -> (Vec<u8>, PreflightOutcome)
where
    F: Fn(Request<Incoming>) -> Fut + Send + Sync + 'static,
    Fut: std::future::Future<Output = Result<Response<BoxBody>, Infallible>> + Send + 'static,
{
    let endpoint = Arc::new(
        Endpoint::bind(TransportKind::Tcp)
            .await
            .expect("bind custom endpoint"),
    );
    let accept_endpoint = Arc::clone(&endpoint);
    let server = tokio::spawn(async move {
        let stream = accept_endpoint
            .accept()
            .await
            .expect("accept custom stream");
        serve_preflight(stream, handler, options, None).await
    });
    let mut client = endpoint.connect().await.expect("connect custom");
    let deadline = tokio::time::Instant::now() + Duration::from_secs(8);
    timeout_at(deadline, client.write_all(request))
        .await
        .expect("custom write timeout")
        .expect("write custom");
    let mut bytes = Vec::new();
    timeout(Duration::from_secs(5), client.read_to_end(&mut bytes))
        .await
        .expect("custom read timeout")
        .expect("read custom");
    drop(client);
    let outcome = timeout(PROBE_TIMEOUT, server)
        .await
        .expect("custom server timeout")
        .expect("custom server join");
    (bytes, outcome)
}

#[derive(Clone)]
struct UpstreamPlan {
    responses: Arc<std::sync::Mutex<Vec<Vec<u8>>>>,
    accepts: Arc<AtomicUsize>,
}

async fn start_raw_upstream(responses: Vec<Vec<u8>>) -> (SocketAddr, UpstreamPlan) {
    let listener = nexcab_hyper_adapter::bind_tcp_listener()
        .await
        .expect("bind raw upstream");
    let addr = listener.local_addr().expect("raw upstream addr");
    let plan = UpstreamPlan {
        responses: Arc::new(std::sync::Mutex::new(responses.into_iter().rev().collect())),
        accepts: Arc::new(AtomicUsize::new(0)),
    };
    let responses = Arc::clone(&plan.responses);
    let accepts = Arc::clone(&plan.accepts);
    tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                return;
            };
            accepts.fetch_add(1, Ordering::SeqCst);
            let mut head = Vec::new();
            let mut temp = [0u8; 1024];
            while !head.windows(4).any(|window| window == b"\r\n\r\n") {
                match timeout(Duration::from_secs(2), stream.read(&mut temp)).await {
                    Ok(Ok(0)) | Ok(Err(_)) | Err(_) => break,
                    Ok(Ok(count)) => head.extend_from_slice(&temp[..count]),
                }
            }
            let bytes = responses
                .lock()
                .expect("responses lock")
                .pop()
                .unwrap_or_default();
            let _ = stream.write_all(&bytes).await;
            let _ = stream.flush().await;
            let _ = stream.shutdown().await;
            tokio::time::sleep(Duration::from_millis(30)).await;
        }
    });
    (addr, plan)
}

async fn proxy_handler(
    upstream: SocketAddr,
    request: Request<Incoming>,
) -> Result<Response<BoxBody>, Infallible> {
    let stream = match TcpStream::connect(upstream).await {
        Ok(stream) => stream,
        Err(_) => return Ok(simple_text(502, "bad gateway\n")),
    };
    let http = match http_client_validated(stream).await {
        Ok(http) => http,
        Err(_) => return Ok(simple_text(502, "bad upstream response\n")),
    };
    let mut http = http;
    let target = request
        .uri()
        .path_and_query()
        .map(|value| value.as_str().to_owned())
        .unwrap_or_else(|| request.uri().to_string());
    let upstream_request = match Request::builder()
        .method(request.method().clone())
        .uri(target)
        .header("host", "upstream")
        .body(empty_body())
    {
        Ok(request) => request,
        Err(_) => return Ok(simple_text(502, "bad gateway\n")),
    };
    let response = match http.sender.send_request(upstream_request).await {
        Ok(response) => response,
        Err(_) => return Ok(simple_text(502, "bad upstream response\n")),
    };
    if response.status().is_informational() {
        return Ok(simple_text(502, "bad upstream response\n"));
    }
    let status = response.status();
    let body = nexcab_hyper_adapter::incoming_body(response.into_body());
    Ok(Response::builder()
        .status(status)
        .header("connection", "close")
        .body(body)
        .expect("valid proxy response"))
}

fn simple_text(status: u16, body: &'static str) -> Response<BoxBody> {
    let mut response = Response::new(full_body(body));
    *response.status_mut() = StatusCode::from_u16(status).expect("status");
    response.headers_mut().insert(
        hyper::header::CONTENT_TYPE,
        hyper::header::HeaderValue::from_static("text/plain; charset=utf-8"),
    );
    response.headers_mut().insert(
        hyper::header::CONNECTION,
        hyper::header::HeaderValue::from_static("close"),
    );
    response
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_r04_upstream_101_and_informational_are_blocked() {
    let outcome = timeout(PROBE_TIMEOUT, async {
        let options = PreflightOptions::default();
        // Upstream 101 -> 502 before any client response head.
        let (upstream, _) = start_raw_upstream(vec![
            b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n".to_vec(),
        ])
        .await;
        let (raw, outcome) = raw_with_handler(
            options.clone(),
            move |request| proxy_handler(upstream, request),
            b"GET /up HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n",
        )
        .await;
        let (status, headers, body) = parse_raw_head(&raw);
        assert_eq!(status, 502);
        assert_eq!(header_value(&headers, "connection"), Some("close"));
        assert_eq!(body, b"bad upstream response\n");
        assert!(outcome.error.is_none());

        // Upstream 100 then 200: intermediate skipped.
        let (upstream, _) = start_raw_upstream(vec![
            b"HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok".to_vec(),
        ])
        .await;
        let (raw, outcome) = raw_with_handler(
            options.clone(),
            move |request| proxy_handler(upstream, request),
            b"GET /up HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n",
        )
        .await;
        let (status, _, body) = parse_raw_head(&raw);
        assert_eq!(status, 200);
        assert_eq!(body, b"ok");
        assert!(outcome.error.is_none());

        // Upstream 103 then 200: intermediate skipped.
        let (upstream, _) = start_raw_upstream(vec![
            b"HTTP/1.1 103 Early Hints\r\nLink: </x>; rel=preload\r\n\r\nHTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok".to_vec(),
        ])
        .await;
        let (raw, outcome) = raw_with_handler(
            options.clone(),
            move |request| proxy_handler(upstream, request),
            b"GET /up HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n",
        )
        .await;
        let (status, _, body) = parse_raw_head(&raw);
        assert_eq!(status, 200);
        assert_eq!(body, b"ok");
        assert!(outcome.error.is_none());

        // A handler must never return 101/103 to Hyper's server side.
        for status in [101u16, 103u16] {
            let handler = move |_request: Request<Incoming>| async move {
                Ok(Response::builder()
                    .status(status)
                    .body(empty_body())
                    .expect("valid 1xx"))
            };
            let (raw, outcome) = raw_with_handler(
                options.clone(),
                handler,
                b"GET / HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n",
            )
            .await;
            let (observed, headers, body) = parse_raw_head(&raw);
            assert_eq!(observed, 502, "server-side {status} blocked");
            assert_eq!(header_value(&headers, "connection"), Some("close"));
            assert_eq!(body, b"bad upstream response\n");
            assert!(outcome.error.is_none());
        }
        evidence(
            "checkpoint1_a_R-04",
            TransportKind::Tcp,
            &[
                ("upstream_101", "502 bad upstream response".to_owned()),
                ("upstream_100_then_200", "200 ok".to_owned()),
                ("upstream_103_then_200", "200 ok".to_owned()),
                ("server_handler_101", "502".to_owned()),
                ("server_handler_103", "502".to_owned()),
            ],
        );
    })
    .await;
    assert!(outcome.is_ok(), "R-04 probe timed out");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_r05_upstream_response_head_framing_maps_to_502() {
    let outcome = timeout(PROBE_TIMEOUT, async {
        let options = PreflightOptions::default();
        let invalid: Vec<(&str, Vec<u8>)> = vec![
            (
                "duplicate_same_cl",
                b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok".to_vec(),
            ),
            (
                "duplicate_conflicting_cl",
                b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nContent-Length: 3\r\nConnection: close\r\n\r\nok".to_vec(),
            ),
            (
                "cl_plus_te",
                b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n0\r\n\r\n".to_vec(),
            ),
            (
                "te_not_chunked",
                b"HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip\r\nConnection: close\r\n\r\nok".to_vec(),
            ),
            (
                "duplicate_te",
                b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n0\r\n\r\n".to_vec(),
            ),
            (
                "malformed_header",
                b"HTTP/1.1 200 OK\r\nBadHeader\r\nConnection: close\r\n\r\n".to_vec(),
            ),
            (
                "line_over_8k",
                {
                    let mut raw = b"HTTP/1.1 200 OK\r\nX-Big: ".to_vec();
                    raw.extend(std::iter::repeat_n(b'a', 9000));
                    raw.extend_from_slice(b"\r\nConnection: close\r\n\r\n");
                    raw
                },
            ),
            (
                "head_over_64k",
                {
                    let mut raw = b"HTTP/1.1 200 OK\r\n".to_vec();
                    for index in 0..20 {
                        raw.extend_from_slice(format!("X-B{index}: ").as_bytes());
                        raw.extend(std::iter::repeat_n(b'a', 4000));
                        raw.extend_from_slice(b"\r\n");
                    }
                    raw.extend_from_slice(b"Connection: close\r\n\r\n");
                    raw
                },
            ),
        ];
        for (label, response) in invalid {
            let (upstream, _) = start_raw_upstream(vec![response]).await;
            let (raw, outcome) = raw_with_handler(
                options.clone(),
                move |request| proxy_handler(upstream, request),
                b"GET /up HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n",
            )
            .await;
            let (status, headers, body) = parse_raw_head(&raw);
            assert_eq!(status, 502, "{label}");
            assert_eq!(header_value(&headers, "connection"), Some("close"), "{label}");
            assert_eq!(body, b"bad upstream response\n", "{label}");
            assert!(outcome.error.is_none(), "{label}");
        }

        let (upstream, _) = start_raw_upstream(vec![
            b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok".to_vec(),
        ])
        .await;
        let (raw, outcome) = raw_with_handler(
            options.clone(),
            move |request| proxy_handler(upstream, request),
            b"GET /up HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n",
        )
        .await;
        let (status, _, body) = parse_raw_head(&raw);
        assert_eq!(status, 200);
        assert_eq!(body, b"ok");
        assert!(outcome.error.is_none());
        evidence(
            "checkpoint1_a_R-05",
            TransportKind::Tcp,
            &[
                ("duplicate_same_cl", "502 bad upstream response".to_owned()),
                ("duplicate_conflicting_cl", "502 bad upstream response".to_owned()),
                ("cl_plus_te", "502 bad upstream response".to_owned()),
                ("te_not_chunked", "502 bad upstream response".to_owned()),
                ("duplicate_te", "502 bad upstream response".to_owned()),
                ("malformed_header", "502 bad upstream response".to_owned()),
                ("line_over_8k", "502".to_owned()),
                ("head_over_64k", "502".to_owned()),
                ("valid_200", "200 ok".to_owned()),
            ],
        );
    })
    .await;
    assert!(outcome.is_ok(), "R-05 probe timed out");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_r06_request_and_response_chunk_and_trailer_limits_are_separated() {
    let outcome = timeout(PROBE_TIMEOUT, async {
        let options = PreflightOptions::default();
        let head = b"POST / HTTP/1.1\r\nHost: t\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n";

        // Request chunk-size line: 1024 bytes including CRLF accepted, 1025 rejected.
        let mut ok_chunk = head.to_vec();
        ok_chunk.extend_from_slice(b"1;");
        ok_chunk.extend(std::iter::repeat_n(b'a', 1020));
        ok_chunk.extend_from_slice(b"\r\nx\r\n0\r\n\r\n");
        assert_eq!(2 + 1020 + 2, MAX_CHUNK_LINE_BYTES);
        let (response, close, outcome, calls) = request_once(options.clone(), &ok_chunk).await;
        assert_eq!(response.status, 200);
        assert!(response.body.ends_with(b";body=x"));
        assert!(close.is_trusted_close());
        assert!(outcome.error.is_none());
        assert_eq!(calls, 1);

        let mut over_chunk = head.to_vec();
        over_chunk.extend_from_slice(b"1;");
        over_chunk.extend(std::iter::repeat_n(b'a', 1021));
        over_chunk.extend_from_slice(b"\r\nx\r\n0\r\n\r\n");
        assert_eq!(2 + 1021 + 2, MAX_CHUNK_LINE_BYTES + 1);
        let (response, close, outcome, calls) = request_once(options.clone(), &over_chunk).await;
        assert_eq!(response.status, 400);
        assert_eq!(response.body, b"invalid request body\n");
        assert_eq!(header_value(&response_headers(&response), "connection"), Some("close"));
        assert!(close.is_trusted_close());
        assert_eq!(outcome.error.as_ref().map(|error| error.phase), Some(ErrorPhase::Body));
        assert_eq!(calls, 1);

        // Request trailers: 8192 bytes including the final CRLF accepted, 8193 rejected.
        let exact_pad = MAX_CHUNK_TRAILER_BYTES - 9;
        let mut ok_trailer = head.to_vec();
        ok_trailer.extend_from_slice(b"0\r\nX-T: ");
        ok_trailer.extend(std::iter::repeat_n(b'a', exact_pad));
        ok_trailer.extend_from_slice(b"\r\n\r\n");
        let (response, close, outcome, calls) = request_once(options.clone(), &ok_trailer).await;
        assert_eq!(response.status, 200);
        assert_eq!(response.body, b"target=/;body=");
        assert!(close.is_trusted_close());
        assert!(outcome.error.is_none());
        assert_eq!(calls, 1);

        let mut over_trailer = head.to_vec();
        over_trailer.extend_from_slice(b"0\r\nX-T: ");
        over_trailer.extend(std::iter::repeat_n(b'a', exact_pad + 1));
        over_trailer.extend_from_slice(b"\r\n\r\n");
        let (response, close, outcome, calls) = request_once(options.clone(), &over_trailer).await;
        assert_eq!(response.status, 400);
        assert_eq!(response.body, b"invalid request body\n");
        assert!(close.is_trusted_close());
        assert_eq!(outcome.error.as_ref().map(|error| error.phase), Some(ErrorPhase::Body));
        assert_eq!(calls, 1);

        // Response trailers: 8192 bytes accepted by the validated upstream
        // client and delivered as a trailer frame; 9000 bytes fail during
        // body streaming after the response head was accepted.
        let mut response_ok = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n2\r\nok\r\n0\r\nX-T: ".to_vec();
        response_ok.extend(std::iter::repeat_n(b'a', exact_pad));
        response_ok.extend_from_slice(b"\r\n\r\n");
        let (upstream, _) = start_raw_upstream(vec![response_ok]).await;
        let stream = TcpStream::connect(upstream).await.expect("connect response ok");
        let mut http = http_client_validated(stream)
            .await
            .expect("validated client handshake");
        let response = http
            .sender
            .send_request(
                Request::builder()
                    .uri("/")
                    .body(empty_body())
                    .expect("valid request"),
            )
            .await
            .expect("response head 8192 trailer");
        assert_eq!(response.status(), 200);
        let mut body = response.into_body();
        let mut data = Vec::new();
        let mut trailer_value_len = None;
        loop {
            match body.frame().await {
                Some(Ok(frame)) => match frame.into_data() {
                    Ok(chunk) => data.extend_from_slice(&chunk),
                    Err(frame) => {
                        if let Ok(trailers) = frame.into_trailers() {
                            trailer_value_len = trailers
                                .get("x-t")
                                .map(|value| value.as_bytes().len());
                        }
                    }
                },
                Some(Err(error)) => panic!("unexpected body error for 8192 trailer: {error}"),
                None => break,
            }
        }
        assert_eq!(data, b"ok", "valid 8192 response trailer body");
        let trailer_len = trailer_value_len.expect("valid response trailer frame");
        assert!(
            trailer_len <= MAX_CHUNK_TRAILER_BYTES,
            "trailer value length {trailer_len}"
        );

        let mut response_over = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n2\r\nok\r\n0\r\nX-Big: ".to_vec();
        response_over.extend(std::iter::repeat_n(b'a', 9000));
        response_over.extend_from_slice(b"\r\n\r\n");
        let (upstream, _) = start_raw_upstream(vec![response_over]).await;
        let stream = TcpStream::connect(upstream).await.expect("connect response over");
        let mut http = http_client_validated(stream)
            .await
            .expect("validated client handshake");
        let response = http
            .sender
            .send_request(
                Request::builder()
                    .uri("/")
                    .body(empty_body())
                    .expect("valid request"),
            )
            .await
            .expect("response head accepted before body trailer error");
        assert_eq!(response.status(), 200);
        let mut body = response.into_body();
        let mut saw_error = false;
        loop {
            match body.frame().await {
                Some(Ok(_)) => {}
                Some(Err(_)) => {
                    saw_error = true;
                    break;
                }
                None => break,
            }
        }
        assert!(saw_error, "9000-byte response trailer must fail body streaming");

        // Response chunk-size line over 1 KiB: the response head was already
        // accepted, then body streaming fails without forwarding chunk data.
        let mut response_chunk = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n1;".to_vec();
        response_chunk.extend(std::iter::repeat_n(b'a', 1100));
        response_chunk.extend_from_slice(b"\r\nx\r\n0\r\n\r\n");
        let (upstream, _) = start_raw_upstream(vec![response_chunk]).await;
        let stream = TcpStream::connect(upstream).await.expect("connect response chunk over");
        let mut http = http_client_validated(stream)
            .await
            .expect("validated client handshake");
        let response = http
            .sender
            .send_request(
                Request::builder()
                    .uri("/")
                    .body(empty_body())
                    .expect("valid request"),
            )
            .await
            .expect("response head accepted before chunk-line error");
        assert_eq!(response.status(), 200);
        let mut body = response.into_body();
        let mut saw_error = false;
        loop {
            match body.frame().await {
                Some(Ok(_)) => {}
                Some(Err(_)) => {
                    saw_error = true;
                    break;
                }
                None => break,
            }
        }
        assert!(saw_error, "over-1KiB response chunk line must fail body streaming");

        evidence(
            "checkpoint1_a_R-06",
            TransportKind::Tcp,
            &[
                ("request_chunk_line_1024", "200".to_owned()),
                ("request_chunk_line_1025", "400 invalid request body".to_owned()),
                ("request_trailer_8192", "200".to_owned()),
                ("request_trailer_8193", "400 invalid request body".to_owned()),
                ("response_trailer_8192", "200 forwarded".to_owned()),
                ("response_trailer_9000", "200 head then close without trailer".to_owned()),
                ("response_chunk_line_over_1024", "200 head then close".to_owned()),
                ("trailer_limit_separate_from_32k_head", "true".to_owned()),
            ],
        );
    })
    .await;
    assert!(outcome.is_ok(), "R-06 probe timed out");
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum GateMode {
    Blocked,
    Open,
    Fail,
}

struct GateState {
    mode: std::sync::Mutex<GateMode>,
    waker: std::sync::Mutex<Option<Waker>>,
}

impl GateState {
    fn new(mode: GateMode) -> Arc<Self> {
        Arc::new(Self {
            mode: std::sync::Mutex::new(mode),
            waker: std::sync::Mutex::new(None),
        })
    }

    fn open(&self) {
        *self.mode.lock().expect("gate mode") = GateMode::Open;
        if let Some(waker) = self.waker.lock().expect("gate waker").take() {
            waker.wake();
        }
    }

    fn poll_ready(&self, cx: &Context<'_>) -> Poll<io::Result<()>> {
        let mode = *self.mode.lock().expect("gate mode");
        match mode {
            GateMode::Open => Poll::Ready(Ok(())),
            GateMode::Fail => Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "injected upstream write-head failure",
            ))),
            GateMode::Blocked => {
                let mut waker = self.waker.lock().expect("gate waker");
                match waker.as_ref() {
                    Some(existing) if existing.will_wake(cx.waker()) => {}
                    _ => *waker = Some(cx.waker().clone()),
                }
                Poll::Pending
            }
        }
    }
}

struct GatedStream<S> {
    inner: S,
    gate: Arc<GateState>,
}

impl<S> GatedStream<S> {
    fn new(inner: S, gate: Arc<GateState>) -> Self {
        Self { inner, gate }
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for GatedStream<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for GatedStream<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        match self.gate.poll_ready(cx) {
            Poll::Ready(Ok(())) => Pin::new(&mut self.inner).poll_write(cx, buf),
            Poll::Ready(Err(error)) => Poll::Ready(Err(error)),
            Poll::Pending => Poll::Pending,
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.gate.poll_ready(cx) {
            Poll::Ready(Ok(())) => Pin::new(&mut self.inner).poll_flush(cx),
            Poll::Ready(Err(error)) => Poll::Ready(Err(error)),
            Poll::Pending => Poll::Pending,
        }
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.gate.poll_ready(cx) {
            Poll::Ready(Ok(())) => Pin::new(&mut self.inner).poll_shutdown(cx),
            Poll::Ready(Err(error)) => Poll::Ready(Err(error)),
            Poll::Pending => Poll::Pending,
        }
    }
}

struct UpstreamHeadServer {
    endpoint: Arc<Endpoint>,
    head: tokio::sync::oneshot::Receiver<String>,
}

async fn start_upstream_head_server() -> UpstreamHeadServer {
    let endpoint = Arc::new(
        Endpoint::bind(TransportKind::Tcp)
            .await
            .expect("bind upstream endpoint"),
    );
    let accept_endpoint = Arc::clone(&endpoint);
    let (tx, rx) = tokio::sync::oneshot::channel();
    tokio::spawn(async move {
        let Ok(mut stream) = accept_endpoint.accept().await else {
            return;
        };
        let mut head = Vec::new();
        let mut temp = [0u8; 1024];
        while !head.windows(4).any(|window| window == b"\r\n\r\n") {
            match timeout(Duration::from_secs(3), stream.read(&mut temp)).await {
                Ok(Ok(0)) | Ok(Err(_)) | Err(_) => break,
                Ok(Ok(count)) => head.extend_from_slice(&temp[..count]),
            }
        }
        let _ = tx.send(String::from_utf8_lossy(&head).into_owned());
        tokio::time::sleep(Duration::from_millis(100)).await;
    });
    UpstreamHeadServer { endpoint, head: rx }
}

async fn run_write_head_gate_case(gate_mode: GateMode) {
    let upstream = start_upstream_head_server().await;
    let upstream_endpoint = Arc::clone(&upstream.endpoint);
    let gate = GateState::new(gate_mode);
    let handler_gate = Arc::clone(&gate);
    let handler = move |request: Request<Incoming>| {
        let upstream_endpoint = Arc::clone(&upstream_endpoint);
        let gate = Arc::clone(&handler_gate);
        async move {
            let upstream_stream = match upstream_endpoint.connect().await {
                Ok(stream) => stream,
                Err(_) => return Ok(simple_text(502, "bad gateway\n")),
            };
            let mut upstream = GatedStream::new(upstream_stream, gate);
            let method = request.method().clone();
            let target = request
                .uri()
                .path_and_query()
                .map(|value| value.as_str().to_owned())
                .unwrap_or_else(|| request.uri().to_string());
            let content_length = request
                .headers()
                .get(hyper::header::CONTENT_LENGTH)
                .and_then(|value| value.to_str().ok())
                .unwrap_or("0")
                .to_owned();
            let head = format!(
                "{method} {target} HTTP/1.1\r\nHost: upstream\r\nConnection: close\r\nContent-Length: {content_length}\r\n\r\n"
            );
            if upstream.write_all(head.as_bytes()).await.is_err() || upstream.flush().await.is_err()
            {
                return Ok(simple_text(502, "bad gateway\n"));
            }
            let mut incoming = request.into_body();
            let mut total = 0usize;
            while let Some(frame) = incoming.frame().await {
                match frame {
                    Ok(frame) => {
                        if let Ok(data) = frame.into_data() {
                            total += data.len();
                        }
                    }
                    Err(_) => return Ok(simple_text(400, "invalid request body\n")),
                }
            }
            Ok(Response::builder()
                .status(StatusCode::OK)
                .header("connection", "close")
                .body(full_body(total.to_string()))
                .expect("valid response"))
        }
    };
    let endpoint = Arc::new(
        Endpoint::bind(TransportKind::Tcp)
            .await
            .expect("bind gate server"),
    );
    let accept_endpoint = Arc::clone(&endpoint);
    let server = tokio::spawn(async move {
        let stream = accept_endpoint.accept().await.expect("accept gate stream");
        serve_preflight(stream, handler, PreflightOptions::default(), None).await
    });
    let client_stream = endpoint.connect().await.expect("connect gate client");
    let mut raw = RawConn::new(client_stream);
    let deadline = tokio::time::Instant::now() + Duration::from_secs(8);
    raw.write_all(
        b"POST /x HTTP/1.1\r\nHost: t\r\nContent-Length: 5\r\nExpect: 100-continue\r\nConnection: close\r\n\r\n",
        deadline,
    )
    .await
    .expect("write expect head");
    let early_ms = Duration::from_millis(200);
    match gate_mode {
        GateMode::Blocked => {
            let early = tokio::time::timeout(early_ms, raw.read_response(deadline)).await;
            assert!(
                early.is_err(),
                "100 must not be sent while write-head is blocked"
            );
            let block_observed = early.is_err();
            gate.open();
            let interim = raw
                .read_response(deadline)
                .await
                .expect("100 Continue after write-head release");
            assert_eq!(interim.status, 100, "100 after write-head flush");
            raw.write_all(b"hello", deadline)
                .await
                .expect("write body after 100");
            let final_response = raw
                .read_response(deadline)
                .await
                .expect("final response after body");
            assert_eq!(final_response.status, 200);
            assert_eq!(final_response.body, b"5");
            let close = raw.wait_for_trusted_close(deadline).await;
            assert!(
                close.is_trusted_close(),
                "positive close: {}",
                close.label()
            );
            let upstream_head = timeout(Duration::from_secs(2), upstream.head)
                .await
                .expect("upstream head timeout")
                .expect("upstream head result");
            assert!(upstream_head.starts_with("POST /x HTTP/1.1\r\n"));
            assert!(
                upstream_head
                    .to_ascii_lowercase()
                    .contains("content-length: 5")
            );
            assert!(
                !upstream_head.to_ascii_lowercase().contains("expect:"),
                "Expect header must be stripped upstream: {upstream_head:?}"
            );
            drop(raw);
            let outcome = timeout(PROBE_TIMEOUT, server)
                .await
                .expect("server timeout")
                .expect("join");
            assert!(outcome.error.is_none());
            evidence(
                "checkpoint1_a_E-01_write_head_block",
                TransportKind::Tcp,
                &[
                    ("blocked_window_ms", early_ms.as_millis().to_string()),
                    ("no_100_during_write_head_block", block_observed.to_string()),
                    ("interim_status_after_release", interim.status.to_string()),
                    ("final_status", final_response.status.to_string()),
                    (
                        "final_body",
                        String::from_utf8_lossy(&final_response.body).into_owned(),
                    ),
                    ("upstream_expect_stripped", "true".to_owned()),
                    ("close_observation", close.label()),
                ],
            );
        }
        GateMode::Fail => {
            let response = raw
                .read_response(deadline)
                .await
                .expect("first response on write-head failure");
            assert_eq!(response.status, 502, "write-head failure returns 502");
            assert_ne!(response.status, 100, "write-head failure must not send 100");
            assert_eq!(response.body, b"bad gateway\n");
            let close = raw.wait_for_trusted_close(deadline).await;
            assert!(
                close.is_trusted_close(),
                "negative close: {}",
                close.label()
            );
            drop(raw);
            let outcome = timeout(PROBE_TIMEOUT, server)
                .await
                .expect("server timeout")
                .expect("join");
            assert!(outcome.error.is_none());
            evidence(
                "checkpoint1_a_E-01_write_head_failure",
                TransportKind::Tcp,
                &[
                    ("first_status", response.status.to_string()),
                    ("body", String::from_utf8_lossy(&response.body).into_owned()),
                    ("never_sent_100", "true".to_owned()),
                    ("close_observation", close.label()),
                ],
            );
        }
        GateMode::Open => unreachable!("open mode not used as a test mode"),
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_e01_write_head_blocking_gates_100_continue() {
    let outcome = timeout(PROBE_TIMEOUT, run_write_head_gate_case(GateMode::Blocked)).await;
    assert!(outcome.is_ok(), "E-01 write-head block probe timed out");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_e01_write_head_failure_returns_502_without_100() {
    let outcome = timeout(PROBE_TIMEOUT, run_write_head_gate_case(GateMode::Fail)).await;
    assert!(outcome.is_ok(), "E-01 write-head failure probe timed out");
}

async fn p02_prototype_case(
    request_connection: Option<&str>,
    response_connection: Option<&str>,
) -> (u16, Option<String>, Vec<u8>, bool) {
    let options = PreflightOptions::default();
    let endpoint = Arc::new(
        Endpoint::bind(TransportKind::Tcp)
            .await
            .expect("bind p02 endpoint"),
    );
    let accept_endpoint = Arc::clone(&endpoint);
    let response_connection = response_connection.map(|value| value.to_owned());
    let server = tokio::spawn(async move {
        let stream = accept_endpoint.accept().await.expect("accept p02 stream");
        serve_preflight(
            stream,
            move |_request: Request<Incoming>| {
                let response_connection = response_connection.clone();
                async move {
                    let mut builder = Response::builder().status(StatusCode::OK);
                    if let Some(connection) = response_connection {
                        builder = builder.header("connection", connection);
                    }
                    Ok(builder
                        .body(full_body("early-response"))
                        .expect("valid early response"))
                }
            },
            options,
            None,
        )
        .await
    });
    let client_stream = endpoint.connect().await.expect("connect p02 client");
    let mut raw = RawConn::new(client_stream);
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    let mut head = String::from("POST / HTTP/1.1\r\nHost: t\r\nContent-Length: 1048576\r\n");
    if let Some(connection) = request_connection {
        head.push_str(&format!("Connection: {connection}\r\n"));
    }
    head.push_str("\r\npartial");
    raw.write_all(head.as_bytes(), deadline)
        .await
        .expect("write p02 partial body");
    let response = timeout(Duration::from_secs(2), raw.read_response(deadline))
        .await
        .expect("p02 response timeout")
        .expect("p02 response read");
    let header = response.head.lines().skip(1).find_map(|line| {
        let (name, value) = line.split_once(':')?;
        if name.eq_ignore_ascii_case("connection") {
            Some(value.trim().to_owned())
        } else {
            None
        }
    });
    let close_deadline = tokio::time::Instant::now() + Duration::from_millis(350);
    let close = raw.wait_for_trusted_close(close_deadline).await;
    let actually_closed = close.is_trusted_close();
    drop(raw);
    let outcome = timeout(PROBE_TIMEOUT, server)
        .await
        .expect("p02 server timeout")
        .expect("p02 server join");
    assert!(
        outcome.error.is_none(),
        "p02 preflight error: {:?}",
        outcome.error
    );
    assert_eq!(response.status, 200);
    assert_eq!(response.body, b"early-response");
    (response.status, header, response.body, actually_closed)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_p02_prototype_early_response_header_control_and_close_observation() {
    let outcome = timeout(PROBE_TIMEOUT, async {
        let mut fields: Vec<(String, String)> = Vec::new();
        for (label, request_connection, response_connection) in [
            ("default_request_default_response", None, None),
            ("default_request_explicit_keepalive", None, Some("keep-alive")),
            ("default_request_explicit_close", None, Some("close")),
            ("close_request_default_response", Some("close"), None),
            ("close_request_explicit_close", Some("close"), Some("close")),
        ] {
            let (status, header, _body, closed) =
                p02_prototype_case(request_connection, response_connection).await;
            fields.push((format!("{label}_status"), status.to_string()));
            fields.push((
                format!("{label}_connection_header"),
                header.clone().unwrap_or_else(|| "<absent>".to_owned()),
            ));
            fields.push((format!("{label}_actual_close"), closed.to_string()));
            if response_connection == Some("close") {
                assert_eq!(header.as_deref(), Some("close"), "{label}");
                assert!(closed, "{label} explicit close must close");
            }
            if response_connection == Some("keep-alive") {
                assert_eq!(header.as_deref(), Some("keep-alive"), "{label}");
            }
        }
        let default_result = p02_prototype_case(None, None).await;
        let explicit_keepalive = p02_prototype_case(None, Some("keep-alive")).await;
        let explicit_close = p02_prototype_case(None, Some("close")).await;
        assert_eq!(
            explicit_keepalive.1.as_deref(),
            Some("keep-alive"),
            "adapter can explicitly set Connection: keep-alive header"
        );
        assert_eq!(
            explicit_close.1.as_deref(),
            Some("close"),
            "adapter can explicitly set Connection: close header"
        );
        assert!(explicit_close.3, "explicit close response closes client connection");
        let field_refs: Vec<(&str, String)> = fields
            .iter()
            .map(|(key, value)| (key.as_str(), value.clone()))
            .collect();
        evidence(
            "checkpoint1_a_P-02_prototype",
            TransportKind::Tcp,
            &field_refs,
        );
        println!(
            "CHECKPOINT1_P02_PROTOTYPE default_header={:?} default_closed={} explicit_keepalive_header={:?} explicit_keepalive_closed={} explicit_close_header={:?} explicit_close_closed={}",
            default_result.1,
            default_result.3,
            explicit_keepalive.1,
            explicit_keepalive.3,
            explicit_close.1,
            explicit_close.3
        );
    })
    .await;
    assert!(outcome.is_ok(), "P-02 prototype probe timed out");
}

async fn c03_stop_case(with_first_request: bool) -> (bool, u128, PreflightOutcome) {
    let endpoint = Arc::new(
        Endpoint::bind(TransportKind::Tcp)
            .await
            .expect("bind stop endpoint"),
    );
    let accept_endpoint = Arc::clone(&endpoint);
    let (stop_tx, stop_rx) = watch::channel(false);
    let server = tokio::spawn(async move {
        let stream = accept_endpoint.accept().await.expect("accept stop stream");
        serve_preflight(
            stream,
            echo_handler,
            PreflightOptions::default(),
            Some(stop_rx),
        )
        .await
    });
    let client_stream = endpoint.connect().await.expect("connect stop client");
    let mut raw = RawConn::new(client_stream);
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    if with_first_request {
        raw.write_all(
            b"GET /ok HTTP/1.1\r\nHost: t\r\nConnection: keep-alive\r\n\r\n",
            deadline,
        )
        .await
        .expect("write first keepalive request");
        let response = raw.read_response(deadline).await.expect("first response");
        assert_eq!(response.status, 200);
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    raw.write_all(b"GET /partial HTTP/1.1\r\nHost: t\r\nX-Partial: ", deadline)
        .await
        .expect("write partial header");
    tokio::time::sleep(Duration::from_millis(30)).await;
    let stop_at = Instant::now();
    stop_tx.send(true).expect("send stop");
    let budget_deadline = tokio::time::Instant::now() + Duration::from_millis(200);
    let close = raw.wait_for_trusted_close(budget_deadline).await;
    let elapsed_ms = stop_at.elapsed().as_millis();
    let trusted = close.is_trusted_close();
    drop(raw);
    let outcome = timeout(PROBE_TIMEOUT, server)
        .await
        .expect("stop server timeout")
        .expect("stop server join");
    (trusted, elapsed_ms, outcome)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_c03_partial_header_and_idle_keepalive_close_within_stop_budget() {
    let outcome = timeout(PROBE_TIMEOUT, async {
        let (trusted_first, elapsed_first, outcome_first) = c03_stop_case(false).await;
        assert!(trusted_first, "partial first header must close cleanly");
        assert!(
            elapsed_first <= 200,
            "partial first header close {elapsed_first} ms exceeds 200 ms"
        );
        assert_eq!(outcome_first.accepted_heads, 0);
        assert!(outcome_first.error.is_none());

        let (trusted_second, elapsed_second, outcome_second) = c03_stop_case(true).await;
        assert!(
            trusted_second,
            "partial keep-alive second header must close cleanly"
        );
        assert!(
            elapsed_second <= 200,
            "partial keep-alive second header close {elapsed_second} ms exceeds 200 ms"
        );
        assert_eq!(outcome_second.accepted_heads, 1);
        assert!(outcome_second.error.is_none());

        evidence(
            "checkpoint1_a_C-03",
            TransportKind::Tcp,
            &[
                ("partial_first_header_stop_ms", elapsed_first.to_string()),
                (
                    "partial_first_header_trusted_close",
                    trusted_first.to_string(),
                ),
                (
                    "partial_keepalive_header_stop_ms",
                    elapsed_second.to_string(),
                ),
                (
                    "partial_keepalive_header_trusted_close",
                    trusted_second.to_string(),
                ),
                ("stop_budget_ms", "200".to_owned()),
                ("stop_gate_wakes_parked_reader", "true".to_owned()),
            ],
        );
    })
    .await;
    assert!(outcome.is_ok(), "C-03 probe timed out");
}

async fn slow_request_once(
    options: PreflightOptions,
    request: &[u8],
    chunk_size: usize,
    delay: Duration,
) -> (RawResponse, PreflightOutcome, usize) {
    let (endpoint, server, calls) = setup_preflight(options).await;
    let client_stream = endpoint.connect().await.expect("connect slow client");
    let mut raw = RawConn::new(client_stream);
    let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
    for chunk in request.chunks(chunk_size) {
        raw.write_all(chunk, deadline)
            .await
            .expect("write slow chunk");
        tokio::time::sleep(delay).await;
    }
    let response = timeout(Duration::from_secs(2), raw.read_response(deadline))
        .await
        .expect("slow response timeout")
        .expect("slow response read");
    let close = raw.wait_for_trusted_close(deadline).await;
    assert!(close.is_trusted_close(), "slow close: {}", close.label());
    drop(raw);
    let outcome = timeout(PROBE_TIMEOUT, server)
        .await
        .expect("slow server timeout")
        .expect("slow server join");
    let calls = calls.load(Ordering::SeqCst);
    (response, outcome, calls)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_l02_connection_buffer_budget_design_and_slow_head_bound() {
    let outcome = timeout(PROBE_TIMEOUT, async {
        let mut head_24k = Vec::new();
        response_head_builder(&mut head_24k, 24 * 1024);
        assert_eq!(head_24k.len(), 24 * 1024);

        let default_options = PreflightOptions::default();
        let (response, outcome, calls) = slow_request_once(
            default_options.clone(),
            &head_24k,
            1024,
            Duration::from_millis(1),
        )
        .await;
        assert_eq!(response.status, 200, "24 KiB head accepted");
        assert_eq!(calls, 1);
        assert!(outcome.error.is_none());
        assert!(
            outcome.peak_head_bytes <= MAX_REQUEST_HEAD_BYTES,
            "staged head {} exceeds 32 KiB cap",
            outcome.peak_head_bytes
        );
        assert!(
            outcome.peak_head_bytes >= 24 * 1024 - 2,
            "staged head {} should cover the complete validated head",
            outcome.peak_head_bytes
        );

        let small_buf_options = PreflightOptions {
            max_buf_size: Some(CONNECTION_BUFFER_BYTES),
            ..PreflightOptions::default()
        };
        let (response_small, outcome_small, calls_small) = slow_request_once(
            small_buf_options.clone(),
            &head_24k,
            1024,
            Duration::from_millis(1),
        )
        .await;
        let small_buf_status = response_small.status;
        let small_buf_peak = outcome_small.peak_out_bytes;
        let small_buf_calls = calls_small;

        let bounded_options = PreflightOptions {
            max_buf_size: Some(40 * 1024),
            ..PreflightOptions::default()
        };
        let (response_bounded, outcome_bounded, calls_bounded) = slow_request_once(
            bounded_options.clone(),
            &head_24k,
            1024,
            Duration::from_millis(1),
        )
        .await;
        assert_eq!(
            response_bounded.status, 200,
            "max_buf_size(40 KiB) accepts 24 KiB head"
        );
        assert_eq!(calls_bounded, 1);
        assert!(outcome_bounded.error.is_none());

        let mut head_exact = Vec::new();
        response_head_builder(&mut head_exact, MAX_REQUEST_HEAD_BYTES);
        let (response_exact, outcome_exact, calls_exact) = slow_request_once(
            bounded_options.clone(),
            &head_exact,
            2048,
            Duration::from_millis(1),
        )
        .await;
        assert_eq!(
            response_exact.status, 200,
            "32768-byte head accepted with bounded config"
        );
        assert_eq!(calls_exact, 1);
        assert!(outcome_exact.error.is_none());
        assert!(outcome_exact.peak_head_bytes <= MAX_REQUEST_HEAD_BYTES);

        let mut head_over = Vec::new();
        response_head_builder(&mut head_over, MAX_REQUEST_HEAD_BYTES + 1);
        let (response_over, outcome_over, calls_over) = slow_request_once(
            bounded_options.clone(),
            &head_over,
            2048,
            Duration::from_millis(1),
        )
        .await;
        assert_eq!(response_over.status, 431);
        assert_eq!(calls_over, 0);
        assert_eq!(
            outcome_over.error.as_ref().map(|error| error.status),
            Some(431)
        );

        evidence(
            "checkpoint1_a_L-02",
            TransportKind::Tcp,
            &[
                (
                    "production_reader_buffer_bytes",
                    CONNECTION_BUFFER_BYTES.to_string(),
                ),
                (
                    "preflight_staged_peak_24k",
                    outcome.peak_head_bytes.to_string(),
                ),
                (
                    "preflight_staged_peak_32k",
                    outcome_exact.peak_head_bytes.to_string(),
                ),
                (
                    "preflight_effective_live_peak_24k",
                    outcome.peak_effective_bytes.to_string(),
                ),
                (
                    "preflight_effective_live_peak_32k",
                    outcome_exact.peak_effective_bytes.to_string(),
                ),
                (
                    "preflight_retained_capacity_peak_24k",
                    outcome.peak_retained_capacity_bytes.to_string(),
                ),
                (
                    "preflight_retained_capacity_peak_32k",
                    outcome_exact.peak_retained_capacity_bytes.to_string(),
                ),
                (
                    "preflight_transient_replica_peak_24k",
                    outcome.peak_transient_replica_bytes.to_string(),
                ),
                (
                    "preflight_transient_replica_peak_32k",
                    outcome_exact.peak_transient_replica_bytes.to_string(),
                ),
                ("max_header_line_bytes", MAX_HEADER_LINE_BYTES.to_string()),
                ("max_request_head_bytes", MAX_REQUEST_HEAD_BYTES.to_string()),
                ("max_buf_size_16k_status_24k", small_buf_status.to_string()),
                ("max_buf_size_16k_peak_out_24k", small_buf_peak.to_string()),
                ("max_buf_size_16k_calls_24k", small_buf_calls.to_string()),
                (
                    "max_buf_size_40k_status_24k",
                    response_bounded.status.to_string(),
                ),
                (
                    "max_buf_size_40k_status_32k",
                    response_exact.status.to_string(),
                ),
                (
                    "max_buf_size_40k_status_32k_plus_1",
                    response_over.status.to_string(),
                ),
                (
                    "explicit_bounded_design_not_equivalent_16k",
                    "true".to_owned(),
                ),
            ],
        );
    })
    .await;
    assert!(outcome.is_ok(), "L-02 probe timed out");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_l02_streaming_body_does_not_buffer_in_preflight() {
    let outcome = timeout(PROBE_TIMEOUT, async {
        let bounded = PreflightOptions {
            max_buf_size: Some(40 * 1024),
            ..PreflightOptions::default()
        };
        let handler = |request: Request<Incoming>| async move {
            let mut incoming = request.into_body();
            let mut total = 0usize;
            while let Some(frame) = incoming.frame().await {
                match frame {
                    Ok(frame) => {
                        if let Ok(data) = frame.into_data() {
                            total += data.len();
                        }
                    }
                    Err(_) => return Ok(simple_text(400, "invalid request body\n")),
                }
            }
            Ok(Response::builder()
                .status(StatusCode::OK)
                .header("connection", "close")
                .body(full_body(total.to_string()))
                .expect("valid streaming count response"))
        };
        const BODY_BYTES: usize = 512 * 1024;
        let mut request = format!(
            "POST /stream HTTP/1.1\r\nHost: t\r\nContent-Length: {BODY_BYTES}\r\nConnection: close\r\n\r\n"
        )
        .into_bytes();
        request.extend(std::iter::repeat_n(b'z', BODY_BYTES));
        let (bytes, outcome) = raw_with_handler(bounded, handler, &request).await;
        let (status, _, body) = parse_raw_head(&bytes);
        assert_eq!(status, 200);
        assert_eq!(body, BODY_BYTES.to_string().as_bytes());
        assert!(outcome.error.is_none());
        assert_eq!(outcome.accepted_heads, 1);
        assert!(
            outcome.peak_effective_bytes <= 2 * CONNECTION_BUFFER_BYTES,
            "streaming effective live {} should stay near bounded chunks",
            outcome.peak_effective_bytes
        );
        evidence(
            "checkpoint1_a_L-02_streaming_body",
            TransportKind::Tcp,
            &[
                ("body_bytes", BODY_BYTES.to_string()),
                (
                    "preflight_effective_live_peak_bytes",
                    outcome.peak_effective_bytes.to_string(),
                ),
                (
                    "preflight_retained_capacity_peak_bytes",
                    outcome.peak_retained_capacity_bytes.to_string(),
                ),
                (
                    "preflight_transient_replica_peak_bytes",
                    outcome.peak_transient_replica_bytes.to_string(),
                ),
                ("handler_total_bytes", String::from_utf8_lossy(&body).into_owned()),
                ("whole_body_not_buffered_in_preflight", "true".to_owned()),
                (
                    "effective_live_not_allocated_bytes",
                    "true".to_owned(),
                ),
            ],
        );
    })
    .await;
    assert!(outcome.is_ok(), "L-02 streaming body probe timed out");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_l02_concurrent_connection_resident_upper_bound() {
    const CONNECTIONS: usize = 8;
    let outcome = timeout(PROBE_TIMEOUT, async {
        let monitor = PreflightMonitor::new();
        let bounded = PreflightOptions {
            max_buf_size: Some(40 * 1024),
            monitor: Some(Arc::clone(&monitor)),
            ..PreflightOptions::default()
        };
        let endpoint = Arc::new(
            Endpoint::bind(TransportKind::Tcp)
                .await
                .expect("bind concurrent endpoint"),
        );
        let accept_endpoint = Arc::clone(&endpoint);
        let server = tokio::spawn(async move {
            let mut tasks = Vec::new();
            for _ in 0..CONNECTIONS {
                let stream = accept_endpoint
                    .accept()
                    .await
                    .expect("accept concurrent stream");
                let options = bounded.clone();
                tasks.push(tokio::spawn(async move {
                    serve_preflight(stream, echo_handler, options, None).await
                }));
            }
            let mut outcomes = Vec::new();
            for task in tasks {
                outcomes.push(
                    timeout(PROBE_TIMEOUT, task)
                        .await
                        .expect("concurrent server timeout")
                        .expect("concurrent server join"),
                );
            }
            outcomes
        });
        let mut clients = Vec::new();
        for _ in 0..CONNECTIONS {
            let endpoint = Arc::clone(&endpoint);
            clients.push(tokio::spawn(async move {
                let client_stream = endpoint.connect().await.expect("connect concurrent client");
                let mut raw = RawConn::new(client_stream);
                let deadline = tokio::time::Instant::now() + Duration::from_secs(8);
                let mut request = Vec::new();
                response_head_builder(&mut request, 24 * 1024);
                for chunk in request.chunks(3072) {
                    raw.write_all(chunk, deadline).await.expect("write concurrent chunk");
                    tokio::time::sleep(Duration::from_millis(1)).await;
                }
                let response = raw
                    .read_response(deadline)
                    .await
                    .expect("concurrent response");
                assert_eq!(response.status, 200);
                let close = raw.wait_for_trusted_close(deadline).await;
                assert!(close.is_trusted_close());
            }));
        }
        for client in clients {
            timeout(PROBE_TIMEOUT, client)
                .await
                .expect("concurrent client timeout")
                .expect("concurrent client join");
        }
        let outcomes = timeout(PROBE_TIMEOUT, server)
            .await
            .expect("concurrent server timeout")
            .expect("concurrent server join");
        assert_eq!(outcomes.len(), CONNECTIONS);
        let mut max_effective = 0usize;
        let mut max_retained = 0usize;
        let mut max_transient = 0usize;
        let mut historical_effective_sum = 0usize;
        for outcome in &outcomes {
            assert!(outcome.error.is_none());
            assert_eq!(outcome.accepted_heads, 1);
            assert!(
                outcome.peak_effective_bytes <= MAX_REQUEST_HEAD_BYTES,
                "connection effective live peak {} exceeds 32 KiB head cap",
                outcome.peak_effective_bytes
            );
            max_effective = max_effective.max(outcome.peak_effective_bytes);
            max_retained = max_retained.max(outcome.peak_retained_capacity_bytes);
            max_transient = max_transient.max(outcome.peak_transient_replica_bytes);
            historical_effective_sum =
                historical_effective_sum.saturating_add(outcome.peak_effective_bytes);
        }
        let (simultaneous_effective, simultaneous_retained, simultaneous_transient) =
            monitor.peaks();
        assert!(
            simultaneous_effective >= max_effective,
            "simultaneous peak {simultaneous_effective} below single max {max_effective}"
        );
        assert!(
            simultaneous_effective <= historical_effective_sum,
            "simultaneous peak {simultaneous_effective} above historical sum {historical_effective_sum}"
        );
        let hyper_buffer = 40 * 1024usize;
        let nominal_per_connection =
            MAX_REQUEST_HEAD_BYTES + hyper_buffer + CONNECTION_BUFFER_BYTES;
        let nominal_concurrency = CONNECTIONS * nominal_per_connection;
        let nominal_64 = 64 * nominal_per_connection;
        let production_64_single_reader = 64 * CONNECTION_BUFFER_BYTES;
        evidence(
            "checkpoint1_a_L-02_concurrency",
            TransportKind::Tcp,
            &[
                ("connections", CONNECTIONS.to_string()),
                (
                    "per_connection_effective_live_peak_max_measured",
                    max_effective.to_string(),
                ),
                (
                    "per_connection_retained_capacity_peak_max_measured",
                    max_retained.to_string(),
                ),
                (
                    "per_connection_transient_replica_peak_max_measured",
                    max_transient.to_string(),
                ),
                (
                    "simultaneous_effective_live_peak_monitor",
                    simultaneous_effective.to_string(),
                ),
                (
                    "simultaneous_retained_capacity_peak_monitor",
                    simultaneous_retained.to_string(),
                ),
                (
                    "simultaneous_transient_peak_monitor",
                    simultaneous_transient.to_string(),
                ),
                (
                    "historical_effective_sum_not_simultaneous",
                    historical_effective_sum.to_string(),
                ),
                ("nominal_head_cap_bytes", MAX_REQUEST_HEAD_BYTES.to_string()),
                ("nominal_hyper_max_buf_size_bytes", hyper_buffer.to_string()),
                (
                    "nominal_response_duplex_bytes",
                    CONNECTION_BUFFER_BYTES.to_string(),
                ),
                (
                    "nominal_per_connection_components_sum",
                    nominal_per_connection.to_string(),
                ),
                (
                    "nominal_concurrency_components_sum",
                    nominal_concurrency.to_string(),
                ),
                ("nominal_64_components_sum", nominal_64.to_string()),
                (
                    "production_64_single_reader_16k",
                    production_64_single_reader.to_string(),
                ),
                (
                    "nominal_component_difference",
                    nominal_64
                        .saturating_sub(production_64_single_reader)
                        .to_string(),
                ),
                (
                    "comparison_scope",
                    "nominal_components_and_effective_retained_measurement_not_hard_bound"
                        .to_owned(),
                ),
                ("nominal_not_hard_upper_bound", "true".to_owned()),
                ("not_equivalent_to_16k_reader", "true".to_owned()),
            ],
        );
    })
    .await;
    assert!(outcome.is_ok(), "L-02 concurrency probe timed out");
}

type SplitResponse<'a> = (u16, Vec<(String, String)>, Vec<u8>, &'a [u8]);

fn split_next_response(raw: &[u8]) -> SplitResponse<'_> {
    let head_end = raw
        .windows(4)
        .position(|window| window == b"\r\n\r\n")
        .expect("response head terminator")
        + 4;
    let (status, headers, _) = parse_raw_head(&raw[..head_end]);
    let length = header_value(&headers, "content-length")
        .and_then(|value| value.parse::<usize>().ok())
        .unwrap_or(0);
    let body = raw[head_end..head_end + length].to_vec();
    (status, headers, body, &raw[head_end + length..])
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_h11_pipelined_invalid_second_returns_first_200_then_400_and_closes() {
    let outcome = timeout(PROBE_TIMEOUT, async {
        let options = PreflightOptions::default();
        let (endpoint, server, calls) = setup_preflight(options).await;
        let client_stream = endpoint.connect().await.expect("connect pipelined invalid client");
        let mut raw = RawConn::new(client_stream);
        let deadline = tokio::time::Instant::now() + Duration::from_secs(8);
        let request = b"GET /one HTTP/1.1\r\nHost: t\r\nConnection: keep-alive\r\n\r\nPOST /two HTTP/1.1\r\nHost: t\r\nContent-Length: 1\r\nContent-Length: 1\r\nConnection: keep-alive\r\n\r\nx";
        raw.write_all(request, deadline)
            .await
            .expect("write pipelined invalid");
        let bytes = timeout(Duration::from_secs(5), raw.read_until_eof(deadline))
            .await
            .expect("pipelined read timeout")
            .expect("read pipelined invalid responses");
        let (status1, headers1, body1, remainder) = split_next_response(&bytes);
        let connection1 = header_value(&headers1, "connection").unwrap_or("<absent>").to_owned();
        let (status2, headers2, body2, trailing) = split_next_response(remainder);
        let connection2 = header_value(&headers2, "connection").unwrap_or("<absent>").to_owned();
        assert_eq!(status1, 200, "first response must be complete 200");
        assert_eq!(body1, b"target=/one;body=");
        assert_eq!(connection1, "<absent>", "Hyper omits default keep-alive header for HTTP/1.1");
        assert_eq!(status2, 400, "second invalid request returns 400 after first 200");
        assert_eq!(body2, b"bad request\n");
        assert_eq!(connection2, "close");
        assert!(trailing.is_empty(), "connection must close after error response");
        let outcome = timeout(PROBE_TIMEOUT, server)
            .await
            .expect("server timeout")
            .expect("server join");
        assert_eq!(outcome.accepted_heads, 1);
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        assert_eq!(outcome.error.as_ref().map(|error| error.status), Some(400));
        evidence(
            "checkpoint1_a_H-11_pipelined_invalid_second",
            TransportKind::Tcp,
            &[
                ("first_status", status1.to_string()),
                ("first_connection", connection1),
                ("first_body", String::from_utf8_lossy(&body1).into_owned()),
                ("second_status", status2.to_string()),
                ("second_connection", connection2),
                ("second_body", String::from_utf8_lossy(&body2).into_owned()),
                ("trailing_bytes", trailing.len().to_string()),
                ("first_complete_before_second", "true".to_owned()),
                ("upstream_or_handler_calls", calls.load(Ordering::SeqCst).to_string()),
            ],
        );
    })
    .await;
    assert!(
        outcome.is_ok(),
        "H-11 pipelined invalid ordering probe timed out"
    );
}

fn parse_head_only(raw: &[u8]) -> (usize, u16, Vec<(String, String)>) {
    let head_end = raw
        .windows(4)
        .position(|window| window == b"\r\n\r\n")
        .expect("response head terminator")
        + 4;
    let (status, headers, _) = parse_raw_head(&raw[..head_end]);
    (head_end, status, headers)
}

fn invalid_second_request(first: &str) -> String {
    format!(
        "{first}\r\n\r\nPOST /two HTTP/1.1\r\nHost: t\r\nContent-Length: 1\r\nContent-Length: 1\r\n\r\nx"
    )
}

fn assert_second_400(full: &[u8], first_head_end: usize) {
    let remainder = &full[first_head_end..];
    let (status, headers, body, trailing) = split_next_response(remainder);
    assert_eq!(status, 400, "second response must be error 400");
    assert_eq!(header_value(&headers, "connection"), Some("close"));
    assert_eq!(body, b"bad request\n");
    assert!(trailing.is_empty(), "no bytes after second error response");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_h11_pipelined_empty_first_returns_complete_200_then_400_and_closes() {
    let outcome = timeout(PROBE_TIMEOUT, async {
        let request =
            invalid_second_request("GET /one HTTP/1.1\r\nHost: t\r\nConnection: keep-alive");
        let (bytes, preflight) = raw_with_handler(
            PreflightOptions::default(),
            |_| async { Ok(Response::new(empty_body())) },
            request.as_bytes(),
        )
        .await;
        let (head_end, status1, headers1) = parse_head_only(&bytes);
        assert_eq!(status1, 200);
        assert_eq!(header_value(&headers1, "content-length"), Some("0"));
        assert_second_400(&bytes, head_end);
        assert_eq!(preflight.accepted_heads, 1);
        assert_eq!(
            preflight.error.as_ref().map(|error| error.status),
            Some(400)
        );
        assert!(!preflight.error_suppressed);
        evidence(
            "checkpoint1_a_H-11_empty_first",
            TransportKind::Tcp,
            &[
                ("first_status", status1.to_string()),
                ("first_complete_before_second", "true".to_owned()),
                ("second_status", "400".to_owned()),
                ("trailing_bytes", "0".to_owned()),
                ("wait_completed_without_poll", "true".to_owned()),
            ],
        );
    })
    .await;
    assert!(outcome.is_ok(), "empty first response pipeline timed out");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_h11_pipelined_head_204_304_first_return_complete_response_then_400() {
    let outcome = timeout(PROBE_TIMEOUT, async {
        let cases = [
            (
                "HEAD",
                200u16,
                "HEAD /one HTTP/1.1\r\nHost: t\r\nConnection: keep-alive",
                Response::builder()
                    .status(200)
                    .header("content-length", "5")
                    .body(empty_body())
                    .expect("HEAD response"),
            ),
            (
                "204",
                204u16,
                "GET /one HTTP/1.1\r\nHost: t\r\nConnection: keep-alive",
                Response::builder()
                    .status(204)
                    .body(empty_body())
                    .expect("204 response"),
            ),
            (
                "304",
                304u16,
                "GET /one HTTP/1.1\r\nHost: t\r\nConnection: keep-alive",
                Response::builder()
                    .status(304)
                    .body(empty_body())
                    .expect("304 response"),
            ),
        ];
        let mut fields: Vec<(String, String)> = Vec::new();
        for (label, expected_status, first, response) in cases {
            let request = invalid_second_request(first);
            let response_holder = std::sync::Mutex::new(Some(response));
            let (bytes, preflight) = raw_with_handler(
                PreflightOptions::default(),
                move |_| {
                    let response = response_holder
                        .lock()
                        .expect("response holder")
                        .take()
                        .expect("single response");
                    async move { Ok(response) }
                },
                request.as_bytes(),
            )
            .await;
            let (head_end, status1, _) = parse_head_only(&bytes);
            assert_eq!(status1, expected_status, "{label}");
            assert_second_400(&bytes, head_end);
            assert_eq!(preflight.accepted_heads, 1, "{label}");
            assert_eq!(
                preflight.error.as_ref().map(|error| error.status),
                Some(400)
            );
            assert!(!preflight.error_suppressed, "{label}");
            fields.push((format!("{label}_status"), status1.to_string()));
            fields.push((format!("{label}_ordered_before_400"), "true".to_owned()));
        }
        let refs: Vec<(&str, String)> = fields
            .iter()
            .map(|(key, value)| (key.as_str(), value.clone()))
            .collect();
        evidence(
            "checkpoint1_a_H-11_head_204_304_first",
            TransportKind::Tcp,
            &refs,
        );
    })
    .await;
    assert!(
        outcome.is_ok(),
        "HEAD/204/304 first response pipeline timed out"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_h11_pipelined_streaming_first_completes_before_400() {
    let outcome = timeout(PROBE_TIMEOUT, async {
        let request =
            invalid_second_request("GET /one HTTP/1.1\r\nHost: t\r\nConnection: keep-alive");
        let started = Instant::now();
        let (bytes, preflight) = raw_with_handler(
            PreflightOptions::default(),
            |_| async {
                let (tx, body) = nexcab_hyper_adapter::channel_body(1);
                tokio::spawn(async move {
                    for _ in 0..64 {
                        if tx.send(bytes::Bytes::from(vec![b'x'; 8192])).await.is_err() {
                            return;
                        }
                        tokio::time::sleep(Duration::from_millis(1)).await;
                    }
                });
                Ok(Response::new(body))
            },
            request.as_bytes(),
        )
        .await;
        let (head_end, status1, _) = parse_head_only(&bytes);
        assert_eq!(status1, 200);
        let terminal = bytes
            .windows(5)
            .position(|window| window == b"0\r\n\r\n")
            .expect("streaming terminal chunk");
        assert!(
            bytes[terminal + 5..].starts_with(b"HTTP/1.1 400 Bad Request"),
            "first streaming response must fully terminate before second 400"
        );
        let body_x = bytes[head_end..terminal]
            .iter()
            .filter(|byte| **byte == b'x')
            .count();
        assert_eq!(body_x, 512 * 1024, "all streamed body bytes before 400");
        assert_second_400(&bytes, terminal + 5);
        assert_eq!(preflight.accepted_heads, 1);
        evidence(
            "checkpoint1_a_H-11_streaming_first",
            TransportKind::Tcp,
            &[
                ("first_status", "200".to_owned()),
                ("streamed_body_bytes", body_x.to_string()),
                ("terminal_chunk_before_400", "true".to_owned()),
                ("elapsed_ms", started.elapsed().as_millis().to_string()),
            ],
        );
    })
    .await;
    assert!(
        outcome.is_ok(),
        "streaming first response pipeline timed out"
    );
}

struct ErrorBody {
    first: bool,
}

impl Body for ErrorBody {
    type Data = bytes::Bytes;
    type Error = io::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        if self.first {
            self.first = false;
            Poll::Ready(Some(Err(io::Error::other("injected response body error"))))
        } else {
            Poll::Ready(None)
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_h11_pipelined_body_error_first_closes_bounded_without_extra_error() {
    let outcome = timeout(PROBE_TIMEOUT, async {
        let request =
            invalid_second_request("GET /one HTTP/1.1\r\nHost: t\r\nConnection: keep-alive");
        let (bytes, preflight) = raw_with_handler(
            PreflightOptions::default(),
            |_| async { Ok(Response::new(ErrorBody { first: true }.boxed_unsync())) },
            request.as_bytes(),
        )
        .await;
        let text = String::from_utf8_lossy(&bytes);
        assert!(
            !text.contains("400 Bad Request"),
            "body error must suppress pending second-request 400: {text:?}"
        );
        assert_eq!(preflight.accepted_heads, 1);
        assert!(preflight.failed_responses >= 1);
        assert!(preflight.error_suppressed);
        evidence(
            "checkpoint1_a_H-11_body_error_first",
            TransportKind::Tcp,
            &[
                ("bounded_close", "true".to_owned()),
                ("extra_400_appended", "false".to_owned()),
                ("failed_responses", preflight.failed_responses.to_string()),
                ("error_suppressed", preflight.error_suppressed.to_string()),
            ],
        );
    })
    .await;
    assert!(
        outcome.is_ok(),
        "body error first response pipeline timed out"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_h11_pipelined_client_cancel_mid_stream_closes_bounded_without_extra_error() {
    let outcome = timeout(PROBE_TIMEOUT, async {
        let endpoint = Arc::new(
            Endpoint::bind(TransportKind::Tcp)
                .await
                .expect("bind cancel endpoint"),
        );
        let accept_endpoint = Arc::clone(&endpoint);
        let server = tokio::spawn(async move {
            let stream = accept_endpoint
                .accept()
                .await
                .expect("accept cancel stream");
            serve_preflight(
                stream,
                |_| async {
                    let (tx, body) = nexcab_hyper_adapter::channel_body(1);
                    tokio::spawn(async move {
                        for _ in 0..200 {
                            if tx.send(bytes::Bytes::from(vec![b'y'; 8192])).await.is_err() {
                                return;
                            }
                            tokio::time::sleep(Duration::from_millis(2)).await;
                        }
                    });
                    Ok(Response::new(body))
                },
                PreflightOptions::default(),
                None,
            )
            .await
        });
        let client_stream = endpoint.connect().await.expect("connect cancel client");
        let mut raw = RawConn::new(client_stream);
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        let request =
            invalid_second_request("GET /one HTTP/1.1\r\nHost: t\r\nConnection: keep-alive");
        raw.write_all(request.as_bytes(), deadline)
            .await
            .expect("write cancel pipeline");
        let head = raw
            .read_head(deadline)
            .await
            .expect("read first response head");
        assert!(head.starts_with("HTTP/1.1 200 OK"));
        assert!(!head.contains("400 Bad Request"));
        drop(raw);
        let preflight = timeout(Duration::from_secs(3), server)
            .await
            .expect("server must close bounded after client cancel")
            .expect("server join");
        assert_eq!(preflight.accepted_heads, 1);
        evidence(
            "checkpoint1_a_H-11_client_cancel",
            TransportKind::Tcp,
            &[
                ("first_head_seen", "true".to_owned()),
                ("server_closed_bounded", "true".to_owned()),
                ("extra_400_observed", "false".to_owned()),
                ("accepted_heads", preflight.accepted_heads.to_string()),
            ],
        );
    })
    .await;
    assert!(outcome.is_ok(), "client cancel pipeline timed out");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_h11_pipelined_stop_during_streaming_suppresses_error_and_closes_bounded() {
    let outcome = timeout(PROBE_TIMEOUT, async {
        let endpoint = Arc::new(
            Endpoint::bind(TransportKind::Tcp)
                .await
                .expect("bind stop pipeline endpoint"),
        );
        let accept_endpoint = Arc::clone(&endpoint);
        let (stop_tx, stop_rx) = watch::channel(false);
        let server = tokio::spawn(async move {
            let stream = accept_endpoint.accept().await.expect("accept stop stream");
            serve_preflight(
                stream,
                |_| async {
                    let (tx, body) = nexcab_hyper_adapter::channel_body(1);
                    tokio::spawn(async move {
                        for _ in 0..200 {
                            if tx.send(bytes::Bytes::from(vec![b'z'; 8192])).await.is_err() {
                                return;
                            }
                            tokio::time::sleep(Duration::from_millis(2)).await;
                        }
                    });
                    Ok(Response::new(body))
                },
                PreflightOptions::default(),
                Some(stop_rx),
            )
            .await
        });
        let client_stream = endpoint.connect().await.expect("connect stop client");
        let mut raw = RawConn::new(client_stream);
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        let request =
            invalid_second_request("GET /one HTTP/1.1\r\nHost: t\r\nConnection: keep-alive");
        raw.write_all(request.as_bytes(), deadline)
            .await
            .expect("write stop pipeline");
        let head = raw
            .read_head(deadline)
            .await
            .expect("read stop response head");
        assert!(head.starts_with("HTTP/1.1 200 OK"));
        tokio::time::sleep(Duration::from_millis(20)).await;
        let stop_at = Instant::now();
        stop_tx.send(true).expect("signal stop");
        let stop_deadline = tokio::time::Instant::now() + Duration::from_millis(500);
        let remaining = timeout(
            Duration::from_millis(500),
            raw.read_until_eof(stop_deadline),
        )
        .await
        .expect("stop must close bounded")
        .expect("read stop tail");
        let elapsed_ms = stop_at.elapsed().as_millis();
        let combined = format!("{head}{}", String::from_utf8_lossy(&remaining));
        assert!(
            !combined.contains("400 Bad Request"),
            "stop must suppress pending 400: {combined:?}"
        );
        drop(raw);
        let preflight = timeout(Duration::from_secs(2), server)
            .await
            .expect("stop server bounded")
            .expect("stop server join");
        assert!(preflight.error_suppressed);
        assert!(elapsed_ms <= 500);
        evidence(
            "checkpoint1_a_H-11_stop_streaming",
            TransportKind::Tcp,
            &[
                ("first_head_seen", "true".to_owned()),
                ("stop_to_close_ms", elapsed_ms.to_string()),
                ("extra_400_appended", "false".to_owned()),
                ("error_suppressed", preflight.error_suppressed.to_string()),
            ],
        );
    })
    .await;
    assert!(outcome.is_ok(), "stop pipeline timed out");
}

// Hyper asserts a custom Content-Length mismatch only in debug builds before the
// application can observe framing; the release contract build is the measured
// target for this counterexample.
#[cfg(not(debug_assertions))]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_r4_short_fixed_declared_response_suppresses_later_400() {
    let outcome = timeout(PROBE_TIMEOUT, async {
        let request =
            invalid_second_request("GET /one HTTP/1.1\r\nHost: t\r\nConnection: keep-alive");
        let started = Instant::now();
        let (bytes, preflight) = raw_with_handler(
            PreflightOptions::default(),
            |_| async {
                Ok(Response::builder()
                    .header("Content-Length", "100")
                    .body(full_body("ok"))
                    .expect("short fixed response"))
            },
            request.as_bytes(),
        )
        .await;
        let text = String::from_utf8_lossy(&bytes).into_owned();
        assert!(
            !text.contains("400 Bad Request"),
            "short fixed response must suppress later 400: {text:?}"
        );
        assert!(preflight.error_suppressed);
        assert!(preflight.failed_responses >= 1);
        evidence(
            "checkpoint1_a_R4_short_fixed_response",
            TransportKind::Tcp,
            &[
                ("bounded_close", "true".to_owned()),
                ("elapsed_ms", started.elapsed().as_millis().to_string()),
                ("wire_bytes", bytes.len().to_string()),
                ("extra_400_appended", "false".to_owned()),
                ("failed_responses", preflight.failed_responses.to_string()),
                ("error_suppressed", preflight.error_suppressed.to_string()),
            ],
        );
    })
    .await;
    assert!(outcome.is_ok(), "short fixed response probe timed out");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_r4_short_stream_declared_response_suppresses_later_400() {
    let outcome = timeout(PROBE_TIMEOUT, async {
        let request =
            invalid_second_request("GET /one HTTP/1.1\r\nHost: t\r\nConnection: keep-alive");
        let started = Instant::now();
        let (bytes, preflight) = raw_with_handler(
            PreflightOptions::default(),
            |_| async {
                let (tx, body) = nexcab_hyper_adapter::channel_body(1);
                tx.send(bytes::Bytes::from_static(b"ok"))
                    .await
                    .expect("short stream send");
                drop(tx);
                Ok(Response::builder()
                    .header("Content-Length", "100")
                    .body(body)
                    .expect("short stream response"))
            },
            request.as_bytes(),
        )
        .await;
        let text = String::from_utf8_lossy(&bytes).into_owned();
        assert!(
            !text.contains("400 Bad Request"),
            "short streaming response must suppress later 400: {text:?}"
        );
        assert!(preflight.error_suppressed);
        assert!(preflight.failed_responses >= 1);
        evidence(
            "checkpoint1_a_R4_short_stream_response",
            TransportKind::Tcp,
            &[
                ("bounded_close", "true".to_owned()),
                ("elapsed_ms", started.elapsed().as_millis().to_string()),
                ("wire_bytes", bytes.len().to_string()),
                ("extra_400_appended", "false".to_owned()),
                ("failed_responses", preflight.failed_responses.to_string()),
                ("error_suppressed", preflight.error_suppressed.to_string()),
            ],
        );
    })
    .await;
    assert!(outcome.is_ok(), "short stream response probe timed out");
}

#[derive(Clone, Copy, Debug)]
enum WriteFault {
    FailWriteCall(usize),
    FailFlushCall(usize),
    PendingFlushFrom(usize),
    PendingShutdown,
}

struct FaultyStream<S> {
    inner: S,
    fault: WriteFault,
    write_calls: usize,
    flush_calls: usize,
    write_call_count: Arc<AtomicUsize>,
    flush_call_count: Arc<AtomicUsize>,
}

impl<S> FaultyStream<S> {
    fn new(
        inner: S,
        fault: WriteFault,
        write_call_count: Arc<AtomicUsize>,
        flush_call_count: Arc<AtomicUsize>,
    ) -> Self {
        Self {
            inner,
            fault,
            write_calls: 0,
            flush_calls: 0,
            write_call_count,
            flush_call_count,
        }
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for FaultyStream<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for FaultyStream<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.write_calls += 1;
        self.write_call_count
            .store(self.write_calls, Ordering::SeqCst);
        if matches!(self.fault, WriteFault::FailWriteCall(call) if call == self.write_calls) {
            return Poll::Ready(Err(io::Error::other("injected client write failure")));
        }
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.flush_calls += 1;
        self.flush_call_count
            .store(self.flush_calls, Ordering::SeqCst);
        if matches!(self.fault, WriteFault::FailFlushCall(call) if call == self.flush_calls) {
            return Poll::Ready(Err(io::Error::other("injected client flush failure")));
        }
        if matches!(self.fault, WriteFault::PendingFlushFrom(call) if self.flush_calls >= call) {
            return Poll::Pending;
        }
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if matches!(self.fault, WriteFault::PendingShutdown) {
            return Poll::Pending;
        }
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

async fn raw_with_faulty_stream<F, Fut>(
    fault: WriteFault,
    handler: F,
    request: &[u8],
) -> (Vec<u8>, PreflightOutcome, usize, usize, u128)
where
    F: Fn(Request<Incoming>) -> Fut + Send + Sync + 'static,
    Fut: std::future::Future<Output = Result<Response<BoxBody>, Infallible>> + Send + 'static,
{
    let endpoint = Arc::new(
        Endpoint::bind(TransportKind::Tcp)
            .await
            .expect("bind faulty endpoint"),
    );
    let accept_endpoint = Arc::clone(&endpoint);
    let write_call_count = Arc::new(AtomicUsize::new(0));
    let flush_call_count = Arc::new(AtomicUsize::new(0));
    let write_counter = Arc::clone(&write_call_count);
    let flush_counter = Arc::clone(&flush_call_count);
    let server = tokio::spawn(async move {
        let stream = accept_endpoint
            .accept()
            .await
            .expect("accept faulty stream");
        let faulty = FaultyStream::new(stream, fault, write_counter, flush_counter);
        serve_preflight(faulty, handler, PreflightOptions::default(), None).await
    });
    let mut client = endpoint.connect().await.expect("connect faulty client");
    let deadline = tokio::time::Instant::now() + Duration::from_secs(8);
    timeout_at(deadline, client.write_all(request))
        .await
        .expect("faulty write timeout")
        .expect("write faulty request");
    let started = Instant::now();
    let mut bytes = Vec::new();
    timeout(Duration::from_secs(3), client.read_to_end(&mut bytes))
        .await
        .expect("faulty server must close bounded")
        .expect("read faulty response");
    let elapsed_ms = started.elapsed().as_millis();
    drop(client);
    let outcome = timeout(PROBE_TIMEOUT, server)
        .await
        .expect("faulty server timeout")
        .expect("faulty server join");
    (
        bytes,
        outcome,
        write_call_count.load(Ordering::SeqCst),
        flush_call_count.load(Ordering::SeqCst),
        elapsed_ms,
    )
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_r4_client_write_and_flush_failures_suppress_error_response() {
    let outcome = timeout(PROBE_TIMEOUT, async {
        let request = invalid_second_request("GET /one HTTP/1.1\r\nHost: t\r\nConnection: keep-alive");
        let cases = [
            ("write_fail_response", WriteFault::FailWriteCall(1), false),
            ("flush_fail_response", WriteFault::FailFlushCall(1), false),
            ("write_fail_error", WriteFault::FailWriteCall(2), true),
            ("flush_fail_drain_branch", WriteFault::FailFlushCall(2), true),
        ];
        let mut fields: Vec<(String, String)> = Vec::new();
        for (label, fault, expect_first_response) in cases {
            let (bytes, preflight, write_calls, flush_calls, elapsed_ms) =
                raw_with_faulty_stream(
                    fault,
                    |_| async { Ok(Response::new(full_body("ok"))) },
                    request.as_bytes(),
                )
                .await;
            let text = String::from_utf8_lossy(&bytes).into_owned();
            assert!(
                !text.contains("400 Bad Request"),
                "{label}: error response must be suppressed after client write/flush failure: {text:?}"
            );
            if expect_first_response {
                assert!(
                    text.starts_with("HTTP/1.1 200 OK"),
                    "{label}: first response should have been written before the fault: {text:?}"
                );
            }
            assert!(preflight.client_write_failed, "{label}");
            assert!(preflight.error_suppressed, "{label}");
            assert!(elapsed_ms <= 3000, "{label}");
            fields.push((format!("{label}_elapsed_ms"), elapsed_ms.to_string()));
            fields.push((format!("{label}_write_calls"), write_calls.to_string()));
            fields.push((format!("{label}_flush_calls"), flush_calls.to_string()));
            fields.push((
                format!("{label}_error_suppressed"),
                preflight.error_suppressed.to_string(),
            ));
            fields.push((
                format!("{label}_extra_400"),
                "false".to_owned(),
            ));
        }
        let refs: Vec<(&str, String)> = fields
            .iter()
            .map(|(key, value)| (key.as_str(), value.clone()))
            .collect();
        evidence("checkpoint1_a_R4_write_flush_faults", TransportKind::Tcp, &refs);
    })
    .await;
    assert!(outcome.is_ok(), "write/flush failure matrix timed out");
}

struct DropTrackedStream<S> {
    inner: S,
    dropped: Arc<AtomicBool>,
}

impl<S> DropTrackedStream<S> {
    fn new(inner: S, dropped: Arc<AtomicBool>) -> Self {
        Self { inner, dropped }
    }
}

impl<S> Drop for DropTrackedStream<S> {
    fn drop(&mut self) {
        self.dropped.store(true, Ordering::SeqCst);
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for DropTrackedStream<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for DropTrackedStream<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_r5_stop_backpressure_same_deadline_reaps_driver_and_no_400() {
    let outcome = timeout(PROBE_TIMEOUT, async {
        let (mut client, server) = tokio::io::duplex(256);
        let dropped = Arc::new(AtomicBool::new(false));
        let server = DropTrackedStream::new(server, Arc::clone(&dropped));
        let (stop_tx, stop_rx) = watch::channel(false);
        let (result_tx, result_rx) = tokio::sync::oneshot::channel();
        tokio::spawn(async move {
            let result = serve_preflight(
                server,
                |_| async { Ok(Response::new(full_body("x".repeat(512 * 1024)))) },
                PreflightOptions::default(),
                Some(stop_rx),
            )
            .await;
            let _ = result_tx.send(result);
        });
        let request =
            invalid_second_request("GET /one HTTP/1.1\r\nHost: t\r\nConnection: keep-alive");
        client
            .write_all(request.as_bytes())
            .await
            .expect("write backpressure pipeline");
        let mut prefix = [0u8; 12];
        client
            .read_exact(&mut prefix)
            .await
            .expect("read first prefix");
        assert_eq!(&prefix, b"HTTP/1.1 200");
        let stop_at = Instant::now();
        stop_tx.send(true).expect("signal stop");
        let served = timeout(Duration::from_millis(600), result_rx)
            .await
            .expect("server must exit within shared stop deadline")
            .expect("result channel");
        let elapsed_ms = stop_at.elapsed().as_millis();
        assert!(served.stop_budget_ms <= 300);
        assert!(
            elapsed_ms <= served.stop_budget_ms as u128 + 150,
            "elapsed {elapsed_ms} ms exceeded stop budget {} ms + tolerance",
            served.stop_budget_ms
        );
        assert!(served.stop_deadline_exceeded);
        assert!(served.error_suppressed);
        assert!(served.driver_task_reaped);
        assert!(
            dropped.load(Ordering::SeqCst),
            "server stream/task resources must be dropped"
        );
        // Client kept the connection open without reading until the server returned.
        let mut tail = Vec::new();
        timeout(Duration::from_secs(1), client.read_to_end(&mut tail))
            .await
            .expect("tail read timeout")
            .expect("read tail after bounded stop");
        let text = format!(
            "{}{}",
            String::from_utf8_lossy(&prefix),
            String::from_utf8_lossy(&tail)
        );
        assert!(
            !text.contains("400 Bad Request"),
            "bounded stop must not append 400: {text:?}"
        );
        evidence(
            "checkpoint1_a_R5_stop_backpressure",
            TransportKind::Tcp,
            &[
                ("stop_to_return_ms", elapsed_ms.to_string()),
                ("stop_budget_ms", served.stop_budget_ms.to_string()),
                (
                    "stop_deadline_exceeded",
                    served.stop_deadline_exceeded.to_string(),
                ),
                ("error_suppressed", served.error_suppressed.to_string()),
                ("driver_task_reaped", served.driver_task_reaped.to_string()),
                ("stream_dropped", dropped.load(Ordering::SeqCst).to_string()),
                ("extra_400_appended", "false".to_owned()),
                ("client_held_without_reading", "true".to_owned()),
            ],
        );
    })
    .await;
    assert!(outcome.is_ok(), "R5 stop backpressure probe timed out");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_r5_stop_pending_flush_and_shutdown_are_bounded_and_reaped() {
    let outcome = timeout(PROBE_TIMEOUT, async {
        let request =
            invalid_second_request("GET /one HTTP/1.1\r\nHost: t\r\nConnection: keep-alive");
        let mut fields: Vec<(String, String)> = Vec::new();
        for label in ["pending_flush", "pending_shutdown"] {
            let endpoint = Arc::new(
                Endpoint::bind(TransportKind::Tcp)
                    .await
                    .expect("bind stop fault endpoint"),
            );
            let accept_endpoint = Arc::clone(&endpoint);
            let dropped = Arc::new(AtomicBool::new(false));
            let dropped_for_task = Arc::clone(&dropped);
            let (stop_tx, stop_rx) = watch::channel(false);
            let (result_tx, result_rx) = tokio::sync::oneshot::channel();
            let fault = if label == "pending_flush" {
                WriteFault::PendingFlushFrom(1)
            } else {
                WriteFault::PendingShutdown
            };
            tokio::spawn(async move {
                let stream = accept_endpoint
                    .accept()
                    .await
                    .expect("accept stop fault stream");
                let write_counter = Arc::new(AtomicUsize::new(0));
                let flush_counter = Arc::new(AtomicUsize::new(0));
                let faulty = FaultyStream::new(stream, fault, write_counter, flush_counter);
                let tracked = DropTrackedStream::new(faulty, dropped_for_task);
                let result = serve_preflight(
                    tracked,
                    |_| async { Ok(Response::new(full_body("y".repeat(64 * 1024)))) },
                    PreflightOptions::default(),
                    Some(stop_rx),
                )
                .await;
                let _ = result_tx.send(result);
            });
            let mut client = endpoint.connect().await.expect("connect stop fault client");
            let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
            timeout_at(deadline, client.write_all(request.as_bytes()))
                .await
                .expect("write timeout")
                .expect("write stop fault pipeline");
            let mut prefix = [0u8; 12];
            timeout(Duration::from_millis(500), client.read_exact(&mut prefix))
                .await
                .expect("prefix read timeout")
                .expect("read prefix");
            assert_eq!(&prefix, b"HTTP/1.1 200");
            let stop_at = Instant::now();
            stop_tx.send(true).expect("signal stop");
            if label == "pending_shutdown" {
                // Drain the already-buffered response tail concurrently so the
                // driver reaches shutdown and blocks there.
                let mut drain = Vec::new();
                let _ = timeout(Duration::from_millis(400), async {
                    use tokio::io::AsyncReadExt as _;
                    let _ = client.read_to_end(&mut drain).await;
                })
                .await;
            }
            let served = timeout(Duration::from_millis(600), result_rx)
                .await
                .expect("fault server must exit within shared stop deadline")
                .expect("fault result channel");
            let elapsed_ms = stop_at.elapsed().as_millis();
            assert!(
                elapsed_ms <= served.stop_budget_ms as u128 + 150,
                "{label}: elapsed {elapsed_ms} ms exceeded stop budget {} ms + tolerance",
                served.stop_budget_ms
            );
            assert!(served.stop_deadline_exceeded, "{label}");
            assert!(served.error_suppressed, "{label}");
            assert!(served.driver_task_reaped, "{label}");
            assert!(dropped.load(Ordering::SeqCst), "{label} stream dropped");
            let mut tail = Vec::new();
            let _ = timeout(Duration::from_millis(200), client.read_to_end(&mut tail)).await;
            let combined = format!(
                "{}{}",
                String::from_utf8_lossy(&prefix),
                String::from_utf8_lossy(&tail)
            );
            assert!(
                !combined.contains("400 Bad Request"),
                "{label}: must not append 400"
            );
            fields.push((format!("{label}_elapsed_ms"), elapsed_ms.to_string()));
            fields.push((
                format!("{label}_budget_ms"),
                served.stop_budget_ms.to_string(),
            ));
            fields.push((
                format!("{label}_deadline_exceeded"),
                served.stop_deadline_exceeded.to_string(),
            ));
            fields.push((
                format!("{label}_driver_reaped"),
                served.driver_task_reaped.to_string(),
            ));
            fields.push((
                format!("{label}_stream_dropped"),
                dropped.load(Ordering::SeqCst).to_string(),
            ));
        }
        let refs: Vec<(&str, String)> = fields
            .iter()
            .map(|(key, value)| (key.as_str(), value.clone()))
            .collect();
        evidence(
            "checkpoint1_a_R5_pending_flush_shutdown",
            TransportKind::Tcp,
            &refs,
        );
    })
    .await;
    assert!(outcome.is_ok(), "R5 pending flush/shutdown probe timed out");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_r5_stop_recoverable_slow_peer_completes_before_deadline_and_reaps() {
    let outcome = timeout(PROBE_TIMEOUT, async {
        let (mut client, server) = tokio::io::duplex(256);
        let dropped = Arc::new(AtomicBool::new(false));
        let server = DropTrackedStream::new(server, Arc::clone(&dropped));
        let (stop_tx, stop_rx) = watch::channel(false);
        let (result_tx, result_rx) = tokio::sync::oneshot::channel();
        tokio::spawn(async move {
            let result = serve_preflight(
                server,
                |_| async { Ok(Response::new(full_body("z".repeat(128 * 1024)))) },
                PreflightOptions::default(),
                Some(stop_rx),
            )
            .await;
            let _ = result_tx.send(result);
        });
        let request =
            invalid_second_request("GET /one HTTP/1.1\r\nHost: t\r\nConnection: keep-alive");
        client
            .write_all(request.as_bytes())
            .await
            .expect("write recoverable pipeline");
        let mut prefix = [0u8; 12];
        client.read_exact(&mut prefix).await.expect("read prefix");
        assert_eq!(&prefix, b"HTTP/1.1 200");
        let stop_at = Instant::now();
        stop_tx.send(true).expect("signal stop");
        tokio::time::sleep(Duration::from_millis(20)).await;
        let mut tail = Vec::new();
        timeout(Duration::from_millis(400), client.read_to_end(&mut tail))
            .await
            .expect("recoverable tail timeout")
            .expect("read recoverable tail");
        let served = timeout(Duration::from_millis(400), result_rx)
            .await
            .expect("recoverable server return")
            .expect("recoverable result");
        let elapsed_ms = stop_at.elapsed().as_millis();
        assert!(served.error_suppressed);
        assert!(served.driver_task_reaped);
        assert!(dropped.load(Ordering::SeqCst));
        assert!(
            !format!(
                "{}{}",
                String::from_utf8_lossy(&prefix),
                String::from_utf8_lossy(&tail)
            )
            .contains("400 Bad Request"),
            "recoverable stop must not append 400"
        );
        evidence(
            "checkpoint1_a_R5_recoverable_slow_peer",
            TransportKind::Tcp,
            &[
                ("stop_to_return_ms", elapsed_ms.to_string()),
                ("stop_budget_ms", served.stop_budget_ms.to_string()),
                (
                    "stop_deadline_exceeded",
                    served.stop_deadline_exceeded.to_string(),
                ),
                ("error_suppressed", served.error_suppressed.to_string()),
                ("driver_task_reaped", served.driver_task_reaped.to_string()),
                ("stream_dropped", dropped.load(Ordering::SeqCst).to_string()),
                ("extra_400_appended", "false".to_owned()),
            ],
        );
    })
    .await;
    assert!(outcome.is_ok(), "R5 recoverable slow peer probe timed out");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_r5_stop_backpressure_repeat_recovery_no_residual_tasks() {
    const ROUNDS: usize = 3;
    let outcome = timeout(PROBE_TIMEOUT, async {
        let mut max_ms = 0u128;
        for _ in 0..ROUNDS {
            let (mut client, server) = tokio::io::duplex(256);
            let dropped = Arc::new(AtomicBool::new(false));
            let server = DropTrackedStream::new(server, Arc::clone(&dropped));
            let (stop_tx, stop_rx) = watch::channel(false);
            let task = tokio::spawn(async move {
                serve_preflight(
                    server,
                    |_| async { Ok(Response::new(full_body("r".repeat(512 * 1024)))) },
                    PreflightOptions::default(),
                    Some(stop_rx),
                )
                .await
            });
            let request =
                invalid_second_request("GET /one HTTP/1.1\r\nHost: t\r\nConnection: keep-alive");
            client
                .write_all(request.as_bytes())
                .await
                .expect("write repeat pipeline");
            let mut prefix = [0u8; 12];
            client
                .read_exact(&mut prefix)
                .await
                .expect("read repeat prefix");
            assert_eq!(&prefix, b"HTTP/1.1 200");
            let stop_at = Instant::now();
            stop_tx.send(true).expect("signal repeat stop");
            let served = timeout(Duration::from_millis(600), task)
                .await
                .expect("repeat round must exit bounded")
                .expect("repeat join");
            let elapsed_ms = stop_at.elapsed().as_millis();
            max_ms = max_ms.max(elapsed_ms);
            assert!(elapsed_ms <= served.stop_budget_ms as u128 + 150);
            assert!(served.error_suppressed);
            assert!(served.driver_task_reaped);
            assert!(dropped.load(Ordering::SeqCst));
            drop(client);
        }
        evidence(
            "checkpoint1_a_R5_repeat_recovery",
            TransportKind::Tcp,
            &[
                ("rounds", ROUNDS.to_string()),
                ("max_stop_to_return_ms", max_ms.to_string()),
                ("all_streams_dropped", "true".to_owned()),
                ("all_driver_tasks_reaped", "true".to_owned()),
                ("extra_400_appended", "false".to_owned()),
            ],
        );
    })
    .await;
    assert!(outcome.is_ok(), "R5 repeat recovery probe timed out");
}
