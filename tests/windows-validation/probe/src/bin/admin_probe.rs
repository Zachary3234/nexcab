//! Windows named-pipe administration probe.
//!
//! Modes:
//! - `access-denied <pipe>`: expects the current user to be denied access to the
//!   named pipe owned by another user (records the OS error code).
//! - `protocol <pipe>`: drives the real daemon admin pipe with valid, version
//!   incompatible, unknown, malformed, oversized, and truncated requests.

#[cfg(windows)]
mod windows_impl {
    use std::io::{ErrorKind, Write};
    use std::sync::mpsc;
    use std::thread;
    use std::time::Duration;

    use nexcab_platform::{AdminEndpoint, IpcError, IpcStream};
    use nexcab_protocol::admin::{
        ADMIN_PROTOCOL_VERSION, AdminErrorCode, AdminProtocolVersion, AdminRequestBody,
        AdminRequest, AdminResponse, AdminResponseBody, decode_response, encode_request,
    };
    use nexcab_protocol::frame::{read_frame, write_frame};

    const MAX_FRAME: usize = 64 * 1024;

    fn connect(pipe: &str) -> Result<IpcStream, IpcError> {
        let endpoint = AdminEndpoint::from_pipe_name(pipe).expect("pipe name");
        IpcStream::connect(&endpoint)
    }

    /// Connects with a bounded retry so a short teardown race does not get
    /// misreported as a node state.
    fn connect_retry(pipe: &str) -> Result<IpcStream, IpcError> {
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(3);
        loop {
            match connect(pipe) {
                Ok(stream) => return Ok(stream),
                Err(error) => {
                    if std::time::Instant::now() >= deadline {
                        return Err(error);
                    }
                    std::thread::sleep(std::time::Duration::from_millis(100));
                }
            }
        }
    }

    fn raw_str(value: &str) -> Vec<u8> {
        let bytes = value.as_bytes();
        let mut out = Vec::new();
        if bytes.len() < 32 {
            out.push(0xa0 | bytes.len() as u8);
        } else {
            out.push(0xd9);
            out.push(bytes.len() as u8);
        }
        out.extend_from_slice(bytes);
        out
    }

    fn map_header(entries: usize) -> u8 {
        0x80 | entries as u8
    }

    fn uint(value: u8) -> u8 {
        value
    }

    /// Hand-encoded new management outer envelope wrapping an unknown inner type.
    fn unknown_request_payload() -> Vec<u8> {
        let mut out = Vec::new();
        out.push(map_header(2));
        out.extend(raw_str("envelope"));
        out.extend(raw_str("nexcab.admin.v1"));
        out.extend(raw_str("message"));
        out.push(map_header(2));
        out.extend(raw_str("protocol"));
        out.push(map_header(2));
        out.extend(raw_str("major"));
        out.push(uint(1));
        out.extend(raw_str("minor"));
        out.push(uint(0));
        out.extend(raw_str("body"));
        out.push(map_header(1));
        out.extend(raw_str("type"));
        out.extend(raw_str("unknown_request_type"));
        out
    }

    /// Hand-encoded legacy flat management request (no outer envelope).
    fn legacy_flat_payload() -> Vec<u8> {
        let mut out = Vec::new();
        out.push(map_header(2));
        out.extend(raw_str("protocol"));
        out.push(map_header(2));
        out.extend(raw_str("major"));
        out.push(uint(1));
        out.extend(raw_str("minor"));
        out.push(uint(5));
        out.extend(raw_str("body"));
        out.push(map_header(1));
        out.extend(raw_str("type"));
        out.extend(raw_str("ping"));
        out
    }

    fn read_with_deadline(
        mut stream: IpcStream,
        timeout: Duration,
    ) -> Result<Result<Option<Vec<u8>>, IpcError>, ()> {
        let (sender, receiver) = mpsc::channel();
        thread::spawn(move || {
            let result = read_frame(&mut stream);
            let _ = sender.send(result);
        });
        receiver.recv_timeout(timeout).map_err(|_| ())
    }

    /// Accepts only a clean peer close / broken-pipe read within a bounded
    /// deadline; frames, timeouts and unrelated I/O errors are failures.
    fn expect_connection_closed(stream: IpcStream) -> Result<(), String> {
        let read = read_with_deadline(stream, Duration::from_secs(2))
            .map_err(|()| "timed out waiting for connection close".to_owned())?;
        match read {
            Ok(None) => Ok(()),
            Ok(Some(_)) => Err("unexpected response frame on closed connection".to_owned()),
            Err(IpcError::Io(error))
                if matches!(
                    error.kind(),
                    ErrorKind::UnexpectedEof
                        | ErrorKind::BrokenPipe
                        | ErrorKind::ConnectionReset
                        | ErrorKind::ConnectionAborted
                        | ErrorKind::NotConnected
                ) =>
            {
                Ok(())
            }
            Err(error) => Err(format!("unexpected read error instead of close: {error:?}")),
        }
    }

    fn describe(response: &AdminResponse) -> String {
        match &response.body {
            AdminResponseBody::Pong => "pong".to_owned(),
            AdminResponseBody::Status { status } => format!(
                "status software={} node_id_len={} schema={}",
                status.software_version,
                status.node_id.len(),
                status.schema_version
            ),
            AdminResponseBody::ServiceChanged { .. } => "service_changed".to_owned(),
            AdminResponseBody::ServiceList { .. } => "service_list".to_owned(),
            AdminResponseBody::ServiceShow { .. } => "service_show".to_owned(),
            AdminResponseBody::Error { code, message } => format!("error code={code} msg={message}"),
        }
    }

    fn error_code(response: &AdminResponse) -> Option<AdminErrorCode> {
        match &response.body {
            AdminResponseBody::Error { code, .. } => Some(code.clone()),
            _ => None,
        }
    }

    fn roundtrip(stream: &mut IpcStream, payload: &[u8]) -> Result<AdminResponse, String> {
        write_frame(stream, payload).map_err(|error| format!("write_frame: {error}"))?;
        let frame = read_frame(stream)
            .map_err(|error| format!("read_frame: {error}"))?
            .ok_or_else(|| "connection closed with no response".to_owned())?;
        decode_response(&frame).map_err(|error| format!("decode_response: {error}"))
    }

    fn valid_request(body: AdminRequestBody) -> Vec<u8> {
        encode_request(&AdminRequest {
            protocol: ADMIN_PROTOCOL_VERSION,
            body,
        })
        .expect("encode request")
    }

    pub fn run_access_denied(pipe: &str) -> i32 {
        match connect(pipe) {
            Ok(_) => {
                println!("ACCESS denied=false connected=true pipe={pipe}");
                1
            }
            Err(error) => {
                let access_denied = matches!(error, IpcError::AccessDenied);
                let os_code = match &error {
                    IpcError::Io(io) => io.raw_os_error().unwrap_or(0),
                    _ => 0,
                };
                println!(
                    "ACCESS denied={} kind={:?} os_error={} display={} pipe={}",
                    access_denied, error, os_code, error, pipe
                );
                if access_denied { 0 } else { 1 }
            }
        }
    }

    /// Binds a fake daemon endpoint and answers one request with a protocol
    /// major 2.0 error response, to exercise the CLI incompatible-version path.
    pub fn run_fake_version(pipe: &str) -> i32 {
        let endpoint = AdminEndpoint::from_pipe_name(pipe).expect("pipe name");
        let listener = match nexcab_platform::IpcListener::bind(&endpoint) {
            Ok(listener) => listener,
            Err(error) => {
                println!("FAKE_VERSION bind_failed kind={error:?}");
                return 1;
            }
        };
        println!("FAKE_VERSION listening pipe={pipe}");
        let mut stream = match listener.accept() {
            Ok(stream) => stream,
            Err(error) => {
                println!("FAKE_VERSION accept_failed kind={error:?}");
                return 1;
            }
        };
        match read_frame(&mut stream) {
            Ok(Some(_)) => {}
            other => {
                println!("FAKE_VERSION read_failed {other:?}");
                return 1;
            }
        }
        let response = AdminResponse {
            protocol: AdminProtocolVersion::new(2, 0),
            body: AdminResponseBody::Error {
                code: AdminErrorCode::IncompatibleVersion,
                message: "simulated newer daemon protocol 2.0".to_owned(),
            },
        };
        let payload = nexcab_protocol::admin::encode_response(&response).expect("encode response");
        match write_frame(&mut stream, &payload) {
            Ok(()) => {
                let _ = stream.flush();
                println!("FAKE_VERSION responded protocol=2.0 incompatible_version");
                0
            }
            Err(error) => {
                println!("FAKE_VERSION write_failed {error}");
                1
            }
        }
    }

    pub fn run_protocol(pipe: &str) -> i32 {
        let mut failures = 0usize;
        let mut checks = Vec::new();
        let mut check = |name: &str, ok: bool, detail: String| {
            println!("CASE {name} {} {detail}", if ok { "PASS" } else { "FAIL" });
            checks.push((name.to_owned(), ok, detail));
            if !ok {
                failures += 1;
            }
        };

        macro_rules! connect_or_fail {
            ($name:literal) => {
                match connect_retry(pipe) {
                    Ok(stream) => stream,
                    Err(error) => {
                        check($name, false, format!("connect failed: {error:?}"));
                        return 1;
                    }
                }
            };
        }

        // 1. Valid status request round trip.
        match connect(pipe) {
            Err(error) => {
                check("connect", false, format!("{error:?}"));
                return 1;
            }
            Ok(mut stream) => match roundtrip(&mut stream, &valid_request(AdminRequestBody::Status))
            {
                Ok(response) => {
                    let ok = matches!(response.body, AdminResponseBody::Status { .. });
                    check("valid_status_roundtrip", ok, describe(&response));
                }
                Err(error) => check("valid_status_roundtrip", false, error),
            },
        }

        // 2. Incompatible major version.
        {
            let mut stream = connect_or_fail!("incompatible_version_connect");
            let payload = encode_request(&AdminRequest {
                protocol: AdminProtocolVersion::new(2, 0),
                body: AdminRequestBody::Status,
            })
            .expect("encode incompatible");
            match roundtrip(&mut stream, &payload) {
                Ok(response) => {
                    let ok = error_code(&response) == Some(AdminErrorCode::IncompatibleVersion);
                    check("incompatible_version_response", ok, describe(&response));
                }
                Err(error) => check("incompatible_version_response", false, error),
            }
        }

        // 3. Unknown request type, then a valid request on the same connection.
        {
            let mut stream = connect_or_fail!("unknown_request_connect");
            let payload = unknown_request_payload();
            match roundtrip(&mut stream, &payload) {
                Ok(response) => {
                    let ok = error_code(&response) == Some(AdminErrorCode::UnsupportedRequest);
                    check("unknown_request_type", ok, describe(&response));
                }
                Err(error) => check("unknown_request_type", false, error),
            }
            match roundtrip(&mut stream, &valid_request(AdminRequestBody::Ping)) {
                Ok(response) => {
                    let ok = matches!(response.body, AdminResponseBody::Pong);
                    check("same_connection_after_unknown", ok, describe(&response));
                }
                Err(error) => check("same_connection_after_unknown", false, error),
            }
        }

        // 4. Malformed/array outer payload: new-envelope incompatible_version then close.
        {
            let mut stream = connect_or_fail!("malformed_payload_connect");
            match roundtrip(&mut stream, &[0x92, 0xff, 0xff]) {
                Ok(response) => {
                    let ok = error_code(&response) == Some(AdminErrorCode::IncompatibleVersion);
                    check(
                        "malformed_payload_incompatible_version",
                        ok,
                        describe(&response),
                    );
                }
                Err(error) => check("malformed_payload_incompatible_version", false, error),
            }
            match expect_connection_closed(stream) {
                Ok(()) => check(
                    "malformed_payload_closes_connection",
                    true,
                    "closed".to_owned(),
                ),
                Err(error) => check("malformed_payload_closes_connection", false, error),
            }
        }

        // 4b. Legacy flat request: new-envelope incompatible_version then close.
        {
            let mut stream = connect_or_fail!("legacy_flat_connect");
            match roundtrip(&mut stream, &legacy_flat_payload()) {
                Ok(response) => {
                    let ok = error_code(&response) == Some(AdminErrorCode::IncompatibleVersion);
                    check("legacy_flat_incompatible_version", ok, describe(&response));
                }
                Err(error) => check("legacy_flat_incompatible_version", false, error),
            }
            match expect_connection_closed(stream) {
                Ok(()) => check("legacy_flat_closes_connection", true, "closed".to_owned()),
                Err(error) => check("legacy_flat_closes_connection", false, error),
            }
        }

        // 5. Oversized frame (declared length above the 64 KiB limit).
        {
            let mut stream = connect_or_fail!("oversized_frame_connect");
            let mut header = ((MAX_FRAME + 1) as u32).to_be_bytes().to_vec();
            header.extend_from_slice(&[0u8; 16]);
            if let Err(error) = stream.write_all(&header).and_then(|()| stream.flush()) {
                check(
                    "oversized_frame_closes_connection",
                    false,
                    format!("write failed: {error}"),
                );
            } else {
                match expect_connection_closed(stream) {
                    Ok(()) => check(
                        "oversized_frame_closes_connection",
                        true,
                        "closed".to_owned(),
                    ),
                    Err(error) => check("oversized_frame_closes_connection", false, error),
                }
            }
        }

        // 6. Truncated frame (declared 100 bytes, only 5 sent, then half-close).
        {
            let mut stream = connect_or_fail!("truncated_frame_connect");
            let mut bytes = 100u32.to_be_bytes().to_vec();
            bytes.extend_from_slice(&[0u8; 5]);
            if let Err(error) = stream.write_all(&bytes).and_then(|()| stream.flush()) {
                check("truncated_frame_write", false, format!("write failed: {error}"));
            }
            drop(stream);
        }

        // 7. The listener keeps serving new connections after the bad frames.
        std::thread::sleep(std::time::Duration::from_millis(200));
        match connect_retry(pipe) {
            Ok(mut stream) => match roundtrip(&mut stream, &valid_request(AdminRequestBody::Status))
            {
                Ok(response) => {
                    let ok = matches!(response.body, AdminResponseBody::Status { .. });
                    check("new_connection_after_bad_frames", ok, describe(&response));
                }
                Err(error) => check("new_connection_after_bad_frames", false, error),
            },
            Err(error) => check(
                "new_connection_after_bad_frames",
                false,
                format!("connect failed: {error:?}"),
            ),
        }

        println!("FAILED_CASES={failures}");
        if failures == 0 { 0 } else { 1 }
    }
}

#[cfg(windows)]
fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.len() < 2 {
        eprintln!("usage: admin-probe <access-denied|protocol> <pipe-name>");
        std::process::exit(2);
    }
    let pipe = &args[1];
    let code = match args[0].as_str() {
        "access-denied" => windows_impl::run_access_denied(pipe),
        "protocol" => windows_impl::run_protocol(pipe),
        "fake-version" => windows_impl::run_fake_version(pipe),
        other => {
            eprintln!("unknown mode {other}");
            2
        }
    };
    std::process::exit(code);
}

#[cfg(not(windows))]
fn main() {
    eprintln!("admin-probe is Windows only");
    std::process::exit(2);
}
