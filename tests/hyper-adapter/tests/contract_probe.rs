//! Isolated contract probes for Hyper behavior that the production gateway
//! replacement must preserve or explicitly adapt.
//!
//! These probes do not touch production crates. Each test opens a local
//! loopback listener in the 39200-39299 range, runs one Hyper connection, and
//! prints the measured observation through `evidence`.

use std::convert::Infallible;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use http_body_util::BodyExt;
use hyper::body::Incoming;
use hyper::{Request, Response, StatusCode};
use hyper_util::rt::TokioIo;
use nexcab_hyper_adapter::{
    BoxBody, BoxedStream, Endpoint, RawConn, TransportKind, bind_tcp_listener, evidence, full_body,
    serve_one,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

async fn echo_target_handler(request: Request<Incoming>) -> Result<Response<BoxBody>, Infallible> {
    let uri = request.uri().clone();
    let path = uri.path().to_owned();
    let query = uri.query().map(|value| value.to_owned());
    let scheme = uri.scheme_str().map(|value| value.to_owned());
    let authority = uri.authority().map(|value| value.to_string());
    let body =
        format!("uri={uri};path={path};query={query:?};scheme={scheme:?};authority={authority:?}");
    Ok(Response::builder()
        .status(StatusCode::OK)
        .body(full_body(body))
        .expect("valid response"))
}

async fn probe_request(request: &[u8]) -> Option<(u16, String)> {
    let endpoint = Arc::new(
        Endpoint::bind(TransportKind::Tcp)
            .await
            .expect("bind contract probe endpoint"),
    );
    let accept_endpoint = endpoint.clone();
    let accept_task = tokio::spawn(async move {
        if let Ok(stream) = accept_endpoint.accept().await {
            let _ = serve_one(stream, echo_target_handler).await;
        }
    });
    let client_stream = endpoint
        .connect()
        .await
        .expect("connect contract probe client");
    let mut raw = RawConn::new(client_stream);
    let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    let _ = raw.write_all(request, deadline).await;
    let response = raw.read_response(deadline).await.ok();
    drop(raw);
    accept_task.abort();
    let _ = accept_task.await;
    drop(endpoint);
    response.map(|response| {
        (
            response.status,
            String::from_utf8_lossy(&response.body).into_owned(),
        )
    })
}

fn request_with_target(target: &str) -> Vec<u8> {
    format!("GET {target} HTTP/1.1\r\nHost: prototype\r\nConnection: close\r\n\r\n").into_bytes()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn raw_request_target_probe_tcp() {
    let outcome = tokio::time::timeout(Duration::from_secs(25), async {
        let cases: [&str; 6] = [
            "/api/%64irectory?k=1&k=2",
            "/api//a/../b?",
            "/api/x%2fy?b=2&a=1&b=1",
            "/api/api",
            "http://example.com/api/abs?x=1",
            "*",
        ];
        let names = [
            "case_percent_encoding",
            "case_repeated_slash_dot_query_empty",
            "case_query_order",
            "case_plain_api",
            "case_absolute_form",
            "case_asterisk_form",
        ];
        let mut fields: Vec<(&str, String)> = Vec::new();
        for (index, target) in cases.iter().enumerate() {
            let request = if *target == "*" {
                b"OPTIONS * HTTP/1.1\r\nHost: prototype\r\nConnection: close\r\n\r\n".to_vec()
            } else {
                request_with_target(target)
            };
            let observed = probe_request(&request).await;
            let (status, body) = match observed {
                Some((status, body)) => (Some(status), body),
                None => (None, "no_response".to_string()),
            };
            fields.push((names[index], format!("{status:?} {body}")));
            if target.starts_with('/') {
                assert_eq!(
                    status,
                    Some(200),
                    "origin-form target {target} should reach the handler"
                );
                assert!(
                    body.starts_with(&format!("uri={target};")),
                    "Hyper must preserve raw origin-form target {target}, saw {body}"
                );
            }
        }
        evidence("raw_request_target_probe", TransportKind::Tcp, &fields);
    })
    .await;
    assert!(outcome.is_ok(), "raw request target probe timed out");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn request_version_and_host_probe_tcp() {
    let outcome = tokio::time::timeout(Duration::from_secs(25), async {
        let http2 = probe_request(b"GET / HTTP/2.0\r\nHost: prototype\r\n\r\n").await;
        let http2_status = http2.as_ref().map(|(status, _)| *status);
        assert_eq!(
            http2_status,
            Some(400),
            "Hyper answers 400 for an unsupported HTTP/2.0 request line; the production contract requires 505"
        );

        let http10 = probe_request(b"GET / HTTP/1.0\r\nHost: prototype\r\n\r\n").await;
        let http10_status = http10.as_ref().map(|(status, _)| *status);
        assert_eq!(http10_status, Some(200), "HTTP/1.0 requests are accepted by Hyper");

        let missing_host = probe_request(b"GET / HTTP/1.1\r\nConnection: close\r\n\r\n").await;
        let missing_host_status = missing_host.as_ref().map(|(status, _)| *status);

        let http10_chunked = probe_request(
            b"POST / HTTP/1.0\r\nHost: prototype\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n",
        )
        .await;
        let http10_chunked_status = http10_chunked.as_ref().map(|(status, _)| *status);
        assert_eq!(
            http10_chunked_status,
            Some(400),
            "Hyper rejects Transfer-Encoding on HTTP/1.0; the current gateway accepts chunked framing for HTTP/1.0"
        );

        let http10_cl = probe_request(
            b"POST / HTTP/1.0\r\nHost: prototype\r\nContent-Length: 0\r\n\r\n",
        )
        .await;
        let http10_cl_status = http10_cl.as_ref().map(|(status, _)| *status);
        assert_eq!(http10_cl_status, Some(200));

        evidence(
            "request_version_and_host_probe",
            TransportKind::Tcp,
            &[
                ("http2_request_line_status", format!("{http2_status:?}")),
                ("http2_contract_expected", "505".to_string()),
                ("http10_request_status", format!("{http10_status:?}")),
                ("http11_missing_host_status", format!("{missing_host_status:?}")),
                ("http10_chunked_status", format!("{http10_chunked_status:?}")),
                ("http10_content_length_status", format!("{http10_cl_status:?}")),
            ],
        );
    })
    .await;
    assert!(outcome.is_ok(), "version and host probe timed out");
}

struct ClientProbeObservation {
    status: Option<u16>,
    error: Option<String>,
}

async fn probe_client_with_builder(
    response_bytes: &[u8],
    configured: bool,
) -> ClientProbeObservation {
    let listener = bind_tcp_listener().await.expect("bind raw upstream");
    let addr = SocketAddr::new(
        IpAddr::V4(Ipv4Addr::LOCALHOST),
        listener.local_addr().expect("raw upstream addr").port(),
    );
    let response_bytes = response_bytes.to_vec();
    let server_task = tokio::spawn(async move {
        let Ok((mut stream, _)) = listener.accept().await else {
            return;
        };
        let mut buffer = Vec::new();
        let mut chunk = [0u8; 1024];
        let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
        while !buffer.windows(4).any(|window| window == b"\r\n\r\n") {
            match tokio::time::timeout_at(deadline, stream.read(&mut chunk)).await {
                Ok(Ok(0)) | Err(_) => break,
                Ok(Ok(count)) => buffer.extend_from_slice(&chunk[..count]),
                Ok(Err(_)) => break,
            }
        }
        let _ = stream.write_all(&response_bytes).await;
        let _ = stream.flush().await;
        tokio::time::sleep(Duration::from_millis(100)).await;
    });
    let stream = match TcpStream::connect(addr).await {
        Ok(stream) => stream,
        Err(error) => {
            server_task.abort();
            return ClientProbeObservation {
                status: None,
                error: Some(format!("connect: {error}")),
            };
        }
    };
    let mut builder = hyper::client::conn::http1::Builder::new();
    if configured {
        builder.max_headers(128);
        builder.max_header_size(64 * 1024);
    }
    let handshake = builder
        .handshake(TokioIo::new(BoxedStream::new(stream)))
        .await;
    let (mut sender, connection) = match handshake {
        Ok(parts) => parts,
        Err(error) => {
            server_task.abort();
            return ClientProbeObservation {
                status: None,
                error: Some(format!("handshake: {error}")),
            };
        }
    };
    let connection_task = tokio::spawn(async move {
        let _ = connection.await;
    });
    let request = Request::builder()
        .uri("/")
        .header("host", "prototype")
        .body(full_body(""))
        .expect("valid request");
    let observation =
        match tokio::time::timeout(Duration::from_secs(3), sender.send_request(request)).await {
            Err(_) => ClientProbeObservation {
                status: None,
                error: Some("send timeout".to_string()),
            },
            Ok(Err(error)) => ClientProbeObservation {
                status: None,
                error: Some(format!("send: {error}")),
            },
            Ok(Ok(response)) => {
                let status = response.status().as_u16();
                let _ = response.into_body().collect().await;
                ClientProbeObservation {
                    status: Some(status),
                    error: None,
                }
            }
        };
    connection_task.abort();
    let _ = connection_task.await;
    server_task.abort();
    let _ = server_task.await;
    observation
}

fn response_with_header_count(total_headers: usize) -> Vec<u8> {
    let mut output = String::from("HTTP/1.1 200 OK\r\n");
    for index in 0..total_headers.saturating_sub(1) {
        output.push_str(&format!("X-H{index}: v\r\n"));
    }
    output.push_str("Content-Length: 0\r\n\r\n");
    output.into_bytes()
}

fn response_with_single_header_bytes(value_len: usize) -> Vec<u8> {
    let mut output = String::from("HTTP/1.1 200 OK\r\nX-Huge: ");
    output.push_str(&"a".repeat(value_len));
    output.push_str("\r\nContent-Length: 0\r\n\r\n");
    output.into_bytes()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn upstream_client_header_limit_probe_tcp() {
    let outcome = tokio::time::timeout(Duration::from_secs(30), async {
        let default_101 = probe_client_with_builder(&response_with_header_count(101), false).await;
        assert_eq!(
            default_101.status, None,
            "default Hyper client rejects 101 response headers (default max_headers=100)"
        );
        let configured_101 =
            probe_client_with_builder(&response_with_header_count(101), true).await;
        assert_eq!(
            configured_101.status,
            Some(200),
            "configured max_headers(128) accepts 101 response headers"
        );

        let configured_128 =
            probe_client_with_builder(&response_with_header_count(128), true).await;
        assert_eq!(configured_128.status, Some(200));
        let configured_129 =
            probe_client_with_builder(&response_with_header_count(129), true).await;
        assert_eq!(
            configured_129.status, None,
            "configured max_headers(128) rejects 129 response headers"
        );

        let default_70k =
            probe_client_with_builder(&response_with_single_header_bytes(70 * 1024), false).await;
        assert_eq!(
            default_70k.status,
            Some(200),
            "default Hyper client accepts a 70 KiB response head (contract limit is 64 KiB)"
        );
        let configured_70k =
            probe_client_with_builder(&response_with_single_header_bytes(70 * 1024), true).await;
        assert_eq!(
            configured_70k.status, None,
            "max_header_size(64 KiB) rejects an over-limit upstream response head"
        );

        evidence(
            "upstream_client_header_limit_probe",
            TransportKind::Tcp,
            &[
                (
                    "default_client_101_headers_status",
                    format!("{:?}", default_101.status),
                ),
                (
                    "default_client_101_headers_error",
                    format!("{:?}", default_101.error),
                ),
                (
                    "configured_client_101_headers_status",
                    format!("{:?}", configured_101.status),
                ),
                (
                    "configured_client_128_headers_status",
                    format!("{:?}", configured_128.status),
                ),
                (
                    "configured_client_129_headers_status",
                    format!("{:?}", configured_129.status),
                ),
                (
                    "default_client_70k_head_status",
                    format!("{:?}", default_70k.status),
                ),
                (
                    "configured_client_70k_head_status",
                    format!("{:?}", configured_70k.status),
                ),
                (
                    "configured_client_70k_head_error",
                    format!("{:?}", configured_70k.error),
                ),
            ],
        );
    })
    .await;
    assert!(
        outcome.is_ok(),
        "upstream client header limit probe timed out"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn request_line_and_header_syntax_probe_tcp() {
    let outcome = tokio::time::timeout(Duration::from_secs(25), async {
        let bare_lf = probe_request(b"GET / HTTP/1.1\nHost: prototype\nConnection: close\n\n").await;
        let bare_lf_status = bare_lf.as_ref().map(|(status, _)| *status);

        let obs_fold = probe_request(
            b"GET / HTTP/1.1\r\nHost: prototype\r\nX-A: 1\r\n 2\r\nConnection: close\r\n\r\n",
        )
        .await;
        let obs_fold_status = obs_fold.as_ref().map(|(status, _)| *status);

        let double_space = probe_request(b"GET  / HTTP/1.1\r\nHost: prototype\r\n\r\n").await;
        let double_space_status = double_space.as_ref().map(|(status, _)| *status);

        let fragment = probe_request(&request_with_target("/api/x#frag")).await;
        let fragment_status = fragment.as_ref().map(|(status, _)| *status);

        let backslash = probe_request(&request_with_target("/api/x\\y")).await;
        let backslash_status = backslash.as_ref().map(|(status, _)| *status);

        evidence(
            "request_line_and_header_syntax_probe",
            TransportKind::Tcp,
            &[
                ("bare_lf_request_status", format!("{bare_lf_status:?}")),
                ("obs_fold_header_status", format!("{obs_fold_status:?}")),
                ("double_space_request_line_status", format!("{double_space_status:?}")),
                ("fragment_target_status", format!("{fragment_status:?}")),
                ("backslash_path_status", format!("{backslash_status:?}")),
            ],
        );
        assert_eq!(
            bare_lf_status,
            Some(200),
            "Hyper accepts bare-LF line endings; the production reader requires CRLF and returns 400"
        );
    })
    .await;
    assert!(outcome.is_ok(), "request syntax probe timed out");
}
