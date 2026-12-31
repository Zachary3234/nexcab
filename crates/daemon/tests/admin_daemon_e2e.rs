#![cfg(unix)]

use std::io::{self, Read, Write};
use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
use std::os::unix::net::UnixStream;
use std::process::{Child, Command, ExitStatus, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use nexcab_client::{AdminClient, AdminError};
use nexcab_daemon::admin::OVERSIZED_ERROR_FALLBACK_MESSAGE;
use nexcab_platform::{AdminEndpoint, IpcError, IpcStream};
use nexcab_protocol::admin::{
    ADMIN_PROTOCOL_VERSION, AdminErrorCode, AdminProtocolVersion, AdminRequest, AdminRequestBody,
    AdminResponseBody, NotificationStatus, decode_response, encode_request,
};
use nexcab_protocol::frame::{read_frame, write_frame};

#[path = "common/ports.rs"]
mod ports;
use ports::free_port;

const STARTUP_TIMEOUT: Duration = Duration::from_secs(10);
const SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(10);
/// Documented clean-shutdown budget after SIGINT/SIGTERM.
const SHUTDOWN_BUDGET: Duration = Duration::from_millis(200);

fn endpoint_for(runtime_dir: &std::path::Path) -> AdminEndpoint {
    AdminEndpoint::from_path(runtime_dir.join("nexcab").join("admin.sock"))
}

fn create_private_endpoint_directory(endpoint: &AdminEndpoint) {
    let parent = endpoint.as_path().parent().expect("endpoint parent");
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(parent)
        .expect("create private endpoint directory");
}

/// Runs the real `nexcabd` binary and guarantees it is terminated on drop.
struct DaemonProcess {
    child: Option<Child>,
}

impl DaemonProcess {
    fn spawn(runtime_dir: &std::path::Path, home: &std::path::Path) -> Self {
        if !home.exists() {
            std::fs::DirBuilder::new()
                .recursive(true)
                .mode(0o700)
                .create(home)
                .expect("create test home");
        }
        let config_path = home.join("config.toml");
        if !config_path.exists() {
            let node_port = free_port();
            let gateway_port = free_port();
            std::fs::write(
                &config_path,
                format!(
                    "[daemon]\nport = {node_port}\nlisten = [\"127.0.0.1\"]\nmode = \"passive\"\ngateway = \"127.0.0.1:{gateway_port}\"\n"
                ),
            )
            .expect("write test config");
            std::fs::set_permissions(&config_path, std::fs::Permissions::from_mode(0o600))
                .expect("set test config permissions");
        }
        let child = Command::new(env!("CARGO_BIN_EXE_nexcabd"))
            .env("XDG_RUNTIME_DIR", runtime_dir)
            .arg("--home")
            .arg(home)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn nexcabd");
        Self { child: Some(child) }
    }

    fn wait_for_socket(&mut self, endpoint: &AdminEndpoint) {
        let deadline = Instant::now() + STARTUP_TIMEOUT;
        loop {
            if endpoint.as_path().exists() {
                return;
            }
            if let Some(status) = self
                .child
                .as_mut()
                .expect("daemon process running")
                .try_wait()
                .expect("poll daemon process")
            {
                let stderr = self.take_stderr();
                panic!("nexcabd exited before binding the admin endpoint: {status}; {stderr}");
            }
            if Instant::now() >= deadline {
                panic!("nexcabd did not bind the admin endpoint within the timeout");
            }
            thread::sleep(Duration::from_millis(10));
        }
    }

    fn take_stderr(&mut self) -> String {
        let Some(child) = self.child.as_mut() else {
            return String::new();
        };
        let Some(mut stderr) = child.stderr.take() else {
            return String::new();
        };
        let mut text = String::new();
        let _ = stderr.read_to_string(&mut text);
        text
    }

    fn is_running(&mut self) -> bool {
        self.child
            .as_mut()
            .expect("daemon process running")
            .try_wait()
            .expect("poll daemon process")
            .is_none()
    }

    fn shutdown(self) -> ExitStatus {
        self.shutdown_with_signal(libc::SIGTERM).0
    }

    fn shutdown_with_signal(mut self, signal: libc::c_int) -> (ExitStatus, Duration) {
        let child = self.child.as_mut().expect("daemon process running");
        let started = Instant::now();
        // SAFETY: `child.id()` is the exact spawned daemon process and the
        // signal asks for clean shutdown.
        let sent = unsafe { libc::kill(child.id() as i32, signal) };
        assert_eq!(sent, 0, "send signal {signal} to nexcabd");
        let deadline = started + SHUTDOWN_TIMEOUT;
        loop {
            match self
                .child
                .as_mut()
                .expect("daemon process running")
                .try_wait()
                .expect("poll daemon process")
            {
                Some(status) => {
                    let elapsed = started.elapsed();
                    if !status.success() {
                        let stderr = self.take_stderr();
                        eprintln!("shutdown signal={signal} status={status} stderr={stderr}");
                    }
                    self.child = None;
                    return (status, elapsed);
                }
                None if Instant::now() >= deadline => {
                    let stderr = self.take_stderr();
                    panic!(
                        "nexcabd did not exit after signal {signal} within the timeout; {stderr}"
                    );
                }
                None => thread::sleep(Duration::from_millis(1)),
            }
        }
    }
}

impl Drop for DaemonProcess {
    fn drop(&mut self) {
        if let Some(mut child) = self.child.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

fn assert_clean_shutdown_within_budget(
    label: &str,
    status: ExitStatus,
    elapsed: Duration,
    endpoint: &AdminEndpoint,
) {
    eprintln!("{label}: clean shutdown elapsed {elapsed:?}");
    assert_eq!(status.code(), Some(0), "{label}: clean shutdown exit code");
    assert!(
        elapsed <= SHUTDOWN_BUDGET,
        "{label}: shutdown took {elapsed:?}, budget is {SHUTDOWN_BUDGET:?}"
    );
    assert!(
        !endpoint.as_path().exists(),
        "{label}: clean shutdown must remove the admin socket"
    );
}

fn wait_with_timeout(child: &mut Child, timeout: Duration) -> ExitStatus {
    let deadline = Instant::now() + timeout;
    loop {
        match child.try_wait().expect("poll child process") {
            Some(status) => return status,
            None if Instant::now() >= deadline => {
                let _ = child.kill();
                let _ = child.wait();
                panic!("child process did not exit within the timeout");
            }
            None => thread::sleep(Duration::from_millis(10)),
        }
    }
}

#[test]
fn real_daemon_serves_status_reproducibly_and_shuts_down_cleanly() {
    let runtime = tempfile::tempdir().expect("runtime temp dir");
    let home_temp = tempfile::tempdir().expect("home temp dir");
    let home_path = home_temp.path().join("home");
    let endpoint = endpoint_for(runtime.path());
    let mut daemon = DaemonProcess::spawn(runtime.path(), &home_path);
    daemon.wait_for_socket(&endpoint);

    let mut client = AdminClient::connect(&endpoint).expect("connect to real daemon");
    let first = client.status().expect("query daemon status");
    let second = client.status().expect("query daemon status again");
    assert_eq!(first, second, "status queries must be reproducible");
    assert_eq!(first.software_version, nexcab_platform::SOFTWARE_VERSION);
    assert_eq!(first.schema_version, 1);
    assert_eq!(first.node_id.len(), 64);
    assert!(
        first
            .node_id
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    );
    drop(client);

    let log = std::fs::read_to_string(home_path.join("logs").join("nexcabd.log"))
        .expect("read daemon log");
    assert!(log.contains("admin endpoint listening"));
    assert!(log.contains(&first.node_id));

    let status = daemon.shutdown();
    assert_eq!(status.code(), Some(0), "clean shutdown exit code");
    assert!(
        !endpoint.as_path().exists(),
        "clean shutdown must remove the admin socket"
    );
    let outcome = AdminClient::connect(&endpoint);
    assert!(
        matches!(outcome, Err(AdminError::Ipc(IpcError::NotRunning))),
        "unexpected connect outcome after shutdown: {outcome:?}"
    );
}

#[test]
fn real_daemon_recovers_identity_after_restart() {
    let runtime = tempfile::tempdir().expect("runtime temp dir");
    let home_temp = tempfile::tempdir().expect("home temp dir");
    let home_path = home_temp.path().join("home");
    let endpoint = endpoint_for(runtime.path());

    let mut first_daemon = DaemonProcess::spawn(runtime.path(), &home_path);
    first_daemon.wait_for_socket(&endpoint);
    let mut client = AdminClient::connect(&endpoint).expect("connect to real daemon");
    let first = client.status().expect("query first daemon status");
    drop(client);
    let status = first_daemon.shutdown();
    assert_eq!(status.code(), Some(0));

    let mut second_daemon = DaemonProcess::spawn(runtime.path(), &home_path);
    second_daemon.wait_for_socket(&endpoint);
    let mut client = AdminClient::connect(&endpoint).expect("connect to restarted daemon");
    let second = client.status().expect("query restarted daemon status");
    drop(client);
    assert_eq!(second.node_id, first.node_id);
    assert_eq!(second.schema_version, first.schema_version);
    assert_eq!(second.software_version, first.software_version);
    let status = second_daemon.shutdown();
    assert_eq!(status.code(), Some(0));
}

#[test]
fn real_daemon_returns_protocol_errors_and_keeps_serving() {
    let runtime = tempfile::tempdir().expect("runtime temp dir");
    let home_temp = tempfile::tempdir().expect("home temp dir");
    let home_path = home_temp.path().join("home");
    let endpoint = endpoint_for(runtime.path());
    let mut daemon = DaemonProcess::spawn(runtime.path(), &home_path);
    daemon.wait_for_socket(&endpoint);

    // A malformed request payload must produce an unsupported_request error response.
    let malformed_frame = {
        let mut frame = Vec::new();
        write_frame(&mut frame, b"nope").expect("frame malformed request");
        frame
    };
    let mut stream = IpcStream::connect(&endpoint).expect("connect raw stream");
    std::io::Write::write_all(&mut stream, &malformed_frame).expect("write malformed request");
    let payload = read_frame(&mut stream)
        .expect("read response frame")
        .expect("error response present");
    let response = decode_response(&payload).expect("decode response");
    assert_eq!(response.protocol, ADMIN_PROTOCOL_VERSION);
    assert!(matches!(
        response.body,
        AdminResponseBody::Error {
            code: AdminErrorCode::UnsupportedRequest,
            ..
        }
    ));
    drop(stream);

    // A request with a newer protocol major must be rejected with the daemon version.
    let future_request = AdminRequest {
        protocol: AdminProtocolVersion::new(2, 0),
        body: AdminRequestBody::Status,
    };
    let payload = encode_request(&future_request).expect("encode future request");
    let mut frame = Vec::new();
    write_frame(&mut frame, &payload).expect("frame future request");
    let mut stream = IpcStream::connect(&endpoint).expect("connect raw stream");
    std::io::Write::write_all(&mut stream, &frame).expect("write future request");
    let payload = read_frame(&mut stream)
        .expect("read response frame")
        .expect("error response present");
    let response = decode_response(&payload).expect("decode response");
    assert_eq!(response.protocol, ADMIN_PROTOCOL_VERSION);
    match response.body {
        AdminResponseBody::Error { code, message } => {
            assert_eq!(code, AdminErrorCode::IncompatibleVersion);
            assert!(message.contains(&format!("daemon {ADMIN_PROTOCOL_VERSION}")));
            assert!(message.contains("client 2.0"));
        }
        other => panic!("unexpected response body: {other:?}"),
    }
    drop(stream);

    // The daemon must still serve valid requests after both protocol errors.
    let mut client = AdminClient::connect(&endpoint).expect("connect after protocol errors");
    let status = client.status().expect("status after protocol errors");
    assert_eq!(status.software_version, nexcab_platform::SOFTWARE_VERSION);
    drop(client);

    let exit = daemon.shutdown();
    assert_eq!(exit.code(), Some(0));
}

#[test]
fn daemon_fails_clearly_when_runtime_dir_is_missing() {
    let home_temp = tempfile::tempdir().expect("home temp dir");
    let home_path = home_temp.path().join("home");
    let mut child = Command::new(env!("CARGO_BIN_EXE_nexcabd"))
        .env_remove("XDG_RUNTIME_DIR")
        .arg("--home")
        .arg(&home_path)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn nexcabd");
    let status = wait_with_timeout(&mut child, STARTUP_TIMEOUT);
    assert_eq!(status.code(), Some(1));
    let mut stderr = String::new();
    child
        .stderr
        .take()
        .expect("stderr pipe")
        .read_to_string(&mut stderr)
        .expect("read stderr");
    assert!(
        stderr.contains("XDG_RUNTIME_DIR"),
        "unexpected stderr: {stderr}"
    );
}

#[test]
fn daemon_reports_version_and_usage_exit_codes() {
    let version = Command::new(env!("CARGO_BIN_EXE_nexcabd"))
        .arg("--version")
        .output()
        .expect("run nexcabd --version");
    assert_eq!(version.status.code(), Some(0));
    assert_eq!(
        String::from_utf8(version.stdout).expect("utf8 stdout"),
        format!("nexcabd {}\n", nexcab_platform::SOFTWARE_VERSION)
    );

    let help = Command::new(env!("CARGO_BIN_EXE_nexcabd"))
        .arg("--help")
        .output()
        .expect("run nexcabd --help");
    assert_eq!(help.status.code(), Some(0));
    assert!(
        String::from_utf8(help.stdout)
            .expect("utf8 stdout")
            .contains("Usage: nexcabd")
    );

    let unknown = Command::new(env!("CARGO_BIN_EXE_nexcabd"))
        .arg("--bogus")
        .output()
        .expect("run nexcabd --bogus");
    assert_eq!(unknown.status.code(), Some(2));
    assert!(
        String::from_utf8(unknown.stderr)
            .expect("utf8 stderr")
            .contains("unknown argument")
    );
}

#[test]
fn real_daemon_stops_within_budget_with_idle_connection_after_status_response() {
    let runtime = tempfile::tempdir().expect("runtime temp dir");
    let home_temp = tempfile::tempdir().expect("home temp dir");
    let home_path = home_temp.path().join("home");
    let endpoint = endpoint_for(runtime.path());
    let mut daemon = DaemonProcess::spawn(runtime.path(), &home_path);
    daemon.wait_for_socket(&endpoint);

    let mut client = AdminClient::connect(&endpoint).expect("connect to real daemon");
    let before = client.status().expect("query daemon status");

    // The client keeps the connection open after reading a complete response.
    let (status, elapsed) = daemon.shutdown_with_signal(libc::SIGTERM);
    assert_clean_shutdown_within_budget(
        "idle connection after status response (SIGTERM)",
        status,
        elapsed,
        &endpoint,
    );
    drop(client);

    // The same home restarts cleanly and keeps the identity.
    let mut restarted = DaemonProcess::spawn(runtime.path(), &home_path);
    restarted.wait_for_socket(&endpoint);
    let mut client = AdminClient::connect(&endpoint).expect("connect to restarted daemon");
    let after = client.status().expect("query restarted daemon status");
    assert_eq!(after.node_id, before.node_id);
    drop(client);
    let (status, elapsed) = restarted.shutdown_with_signal(libc::SIGTERM);
    assert_clean_shutdown_within_budget(
        "restarted idle connection (SIGTERM)",
        status,
        elapsed,
        &endpoint,
    );
}

#[test]
fn real_daemon_stops_within_budget_with_incomplete_frame_on_sigint() {
    let runtime = tempfile::tempdir().expect("runtime temp dir");
    let home_temp = tempfile::tempdir().expect("home temp dir");
    let home_path = home_temp.path().join("home");
    let endpoint = endpoint_for(runtime.path());
    let mut daemon = DaemonProcess::spawn(runtime.path(), &home_path);
    daemon.wait_for_socket(&endpoint);
    // The socket can appear before gateway startup completes.
    let mut client = AdminClient::connect(&endpoint).expect("connect for readiness check");
    client.status().expect("status before incomplete frame");
    drop(client);

    let payload = encode_request(&AdminRequest {
        protocol: ADMIN_PROTOCOL_VERSION,
        body: AdminRequestBody::Status,
    })
    .expect("encode status request");
    let header = u32::try_from(payload.len())
        .expect("payload length")
        .to_be_bytes();
    let mut stream = IpcStream::connect(&endpoint).expect("connect raw client");
    stream.write_all(&header).expect("write frame header");
    stream
        .write_all(&payload[..1])
        .expect("write partial payload");
    // Leave the frame incomplete without assuming when the server reads it.
    let (status, elapsed) = daemon.shutdown_with_signal(libc::SIGINT);
    assert_clean_shutdown_within_budget("incomplete frame (SIGINT)", status, elapsed, &endpoint);
    drop(stream);

    let mut restarted = DaemonProcess::spawn(runtime.path(), &home_path);
    restarted.wait_for_socket(&endpoint);
    let mut client = AdminClient::connect(&endpoint).expect("connect to restarted daemon");
    assert_eq!(
        client
            .status()
            .expect("status after restart")
            .schema_version,
        1
    );
    drop(client);
    let (status, elapsed) = restarted.shutdown_with_signal(libc::SIGTERM);
    assert_clean_shutdown_within_budget(
        "restart after incomplete frame (SIGTERM)",
        status,
        elapsed,
        &endpoint,
    );
}

#[test]
fn real_daemon_stops_within_budget_while_response_write_is_blocked() {
    let runtime = tempfile::tempdir().expect("runtime temp dir");
    let home_temp = tempfile::tempdir().expect("home temp dir");
    let home_path = home_temp.path().join("home");
    let endpoint = endpoint_for(runtime.path());
    let mut daemon = DaemonProcess::spawn(runtime.path(), &home_path);
    daemon.wait_for_socket(&endpoint);

    // A client that never reads responses fills the socket buffers. Once the
    // client cannot write more requests, the daemon is blocked writing a
    // response and not consuming new requests.
    let mut stream = UnixStream::connect(endpoint.as_path()).expect("connect raw client");
    stream
        .set_nonblocking(true)
        .expect("set client nonblocking");
    let ping = encode_request(&AdminRequest {
        protocol: ADMIN_PROTOCOL_VERSION,
        body: AdminRequestBody::Ping,
    })
    .expect("encode ping");
    let mut frame = Vec::new();
    write_frame(&mut frame, &ping).expect("frame ping");
    let flood_deadline = Instant::now() + Duration::from_secs(5);
    let mut write_blocked = false;
    while Instant::now() < flood_deadline {
        match stream.write(&frame) {
            Ok(_) => {}
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                write_blocked = true;
                break;
            }
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            Err(error) => panic!("write ping requests: {error}"),
        }
    }
    assert!(write_blocked, "client request buffer should fill");
    thread::sleep(Duration::from_millis(100));
    assert!(daemon.is_running(), "daemon should still be running");

    let (status, elapsed) = daemon.shutdown_with_signal(libc::SIGTERM);
    assert_clean_shutdown_within_budget(
        "blocked response write (SIGTERM)",
        status,
        elapsed,
        &endpoint,
    );
    drop(stream);
}

#[test]
fn real_daemon_serves_slow_request_without_poll_truncation() {
    let runtime = tempfile::tempdir().expect("runtime temp dir");
    let home_temp = tempfile::tempdir().expect("home temp dir");
    let home_path = home_temp.path().join("home");
    let endpoint = endpoint_for(runtime.path());
    let mut daemon = DaemonProcess::spawn(runtime.path(), &home_path);
    daemon.wait_for_socket(&endpoint);

    let mut stream = IpcStream::connect(&endpoint).expect("connect raw client");
    let request = AdminRequest {
        protocol: ADMIN_PROTOCOL_VERSION,
        body: AdminRequestBody::Status,
    };
    let payload = encode_request(&request).expect("encode status request");
    let mut frame = Vec::new();
    write_frame(&mut frame, &payload).expect("frame status request");

    // Half a frame, then a pause longer than the shutdown poll interval and the
    // documented shutdown budget, then the rest of the request.
    stream
        .write_all(&frame[..2])
        .expect("write partial frame header");
    thread::sleep(Duration::from_millis(400));
    stream
        .write_all(&frame[2..])
        .expect("complete slow request");
    let response = read_frame(&mut stream)
        .expect("read slow response")
        .expect("slow response present");
    let response = decode_response(&response).expect("decode slow response");
    match response.body {
        AdminResponseBody::Status { status } => {
            assert_eq!(status.software_version, nexcab_platform::SOFTWARE_VERSION);
            assert_eq!(status.schema_version, 1);
        }
        other => panic!("unexpected slow response body: {other:?}"),
    }

    // The same connection remains usable after another pause.
    thread::sleep(Duration::from_millis(250));
    write_frame(&mut stream, &payload).expect("write second status request");
    let response = read_frame(&mut stream)
        .expect("read second response")
        .expect("second response present");
    let response = decode_response(&response).expect("decode second response");
    assert!(matches!(response.body, AdminResponseBody::Status { .. }));
    drop(stream);

    let mut client = AdminClient::connect(&endpoint).expect("connect after slow client");
    assert_eq!(
        client
            .status()
            .expect("status after slow client")
            .schema_version,
        1
    );
    drop(client);
    let (status, elapsed) = daemon.shutdown_with_signal(libc::SIGTERM);
    assert_clean_shutdown_within_budget("after slow request (SIGTERM)", status, elapsed, &endpoint);
}

#[test]
fn real_daemon_recovers_after_unknown_request_on_same_connection() {
    let runtime = tempfile::tempdir().expect("runtime temp dir");
    let home_temp = tempfile::tempdir().expect("home temp dir");
    let home_path = home_temp.path().join("home");
    let endpoint = endpoint_for(runtime.path());
    let mut daemon = DaemonProcess::spawn(runtime.path(), &home_path);
    daemon.wait_for_socket(&endpoint);

    let mut stream = IpcStream::connect(&endpoint).expect("connect raw client");
    write_frame(&mut stream, b"nope").expect("write unknown request");
    let payload = read_frame(&mut stream)
        .expect("read error response")
        .expect("error response present");
    let response = decode_response(&payload).expect("decode error response");
    assert!(matches!(
        response.body,
        AdminResponseBody::Error {
            code: AdminErrorCode::UnsupportedRequest,
            ..
        }
    ));

    // The same connection recovers for a valid following request.
    let status_payload = encode_request(&AdminRequest {
        protocol: ADMIN_PROTOCOL_VERSION,
        body: AdminRequestBody::Status,
    })
    .expect("encode status request");
    write_frame(&mut stream, &status_payload).expect("write status request");
    let payload = read_frame(&mut stream)
        .expect("read status response")
        .expect("status response present");
    let response = decode_response(&payload).expect("decode status response");
    match response.body {
        AdminResponseBody::Status { status } => {
            assert_eq!(status.software_version, nexcab_platform::SOFTWARE_VERSION);
            assert_eq!(status.schema_version, 1);
        }
        other => panic!("unexpected recovered response body: {other:?}"),
    }
    drop(stream);

    let mut client = AdminClient::connect(&endpoint).expect("connect after recovery");
    assert_eq!(
        client
            .status()
            .expect("status after recovery")
            .schema_version,
        1
    );
    drop(client);
    let (status, elapsed) = daemon.shutdown_with_signal(libc::SIGTERM);
    assert_clean_shutdown_within_budget("after unknown request", status, elapsed, &endpoint);
}

#[test]
fn real_daemon_survives_truncated_frame_eof_and_keeps_serving() {
    let runtime = tempfile::tempdir().expect("runtime temp dir");
    let home_temp = tempfile::tempdir().expect("home temp dir");
    let home_path = home_temp.path().join("home");
    let endpoint = endpoint_for(runtime.path());
    let mut daemon = DaemonProcess::spawn(runtime.path(), &home_path);
    daemon.wait_for_socket(&endpoint);

    let mut stream = IpcStream::connect(&endpoint).expect("connect raw client");
    stream
        .write_all(&[0u8, 0u8, 0u8])
        .expect("write partial frame header");
    drop(stream);

    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        match AdminClient::connect(&endpoint) {
            Ok(mut client) => match client.status() {
                Ok(status) => {
                    assert_eq!(status.schema_version, 1);
                    break;
                }
                Err(error) if Instant::now() < deadline => {
                    let _ = error;
                    thread::sleep(Duration::from_millis(10));
                }
                Err(error) => panic!("status after truncated EOF failed: {error:?}"),
            },
            Err(error) if Instant::now() < deadline => {
                let _ = error;
                thread::sleep(Duration::from_millis(10));
            }
            Err(error) => panic!("connect after truncated EOF failed: {error:?}"),
        }
    }

    let (status, elapsed) = daemon.shutdown_with_signal(libc::SIGTERM);
    assert_clean_shutdown_within_budget("after truncated EOF", status, elapsed, &endpoint);
}

#[test]
fn daemon_occupied_endpoint_failure_preserves_file_and_restart_succeeds() {
    let runtime = tempfile::tempdir().expect("runtime temp dir");
    let home_temp = tempfile::tempdir().expect("home temp dir");
    let home_path = home_temp.path().join("home");
    let endpoint = endpoint_for(runtime.path());
    create_private_endpoint_directory(&endpoint);
    std::fs::write(endpoint.as_path(), b"keep me").expect("write occupying file");

    let mut daemon = DaemonProcess::spawn(runtime.path(), &home_path);
    let exit = wait_with_timeout(
        daemon.child.as_mut().expect("daemon process running"),
        STARTUP_TIMEOUT,
    );
    assert_eq!(exit.code(), Some(1));
    let stderr = daemon.take_stderr();
    assert!(
        stderr.contains("not a socket"),
        "unexpected stderr: {stderr}"
    );
    assert_eq!(
        std::fs::read(endpoint.as_path()).expect("read occupying file"),
        b"keep me"
    );
    let log = std::fs::read_to_string(home_path.join("logs").join("nexcabd.log"))
        .expect("read daemon log");
    assert!(log.contains("shutdown: closing storage and log"));
    assert!(!log.contains("admin endpoint listening"));

    std::fs::remove_file(endpoint.as_path()).expect("remove occupying file");
    let mut restarted = DaemonProcess::spawn(runtime.path(), &home_path);
    restarted.wait_for_socket(&endpoint);
    let mut client = AdminClient::connect(&endpoint).expect("connect restarted daemon");
    assert_eq!(
        client
            .status()
            .expect("status restarted daemon")
            .schema_version,
        1
    );
    drop(client);
    let (status, elapsed) = restarted.shutdown_with_signal(libc::SIGTERM);
    assert_clean_shutdown_within_budget(
        "restart after occupied endpoint",
        status,
        elapsed,
        &endpoint,
    );
}

#[test]
fn daemon_insecure_endpoint_directory_failure_and_restart_succeeds() {
    let runtime = tempfile::tempdir().expect("runtime temp dir");
    let home_temp = tempfile::tempdir().expect("home temp dir");
    let home_path = home_temp.path().join("home");
    let endpoint = endpoint_for(runtime.path());
    create_private_endpoint_directory(&endpoint);
    let parent = endpoint.as_path().parent().expect("endpoint parent");
    std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o777))
        .expect("make endpoint directory insecure");

    let mut daemon = DaemonProcess::spawn(runtime.path(), &home_path);
    let exit = wait_with_timeout(
        daemon.child.as_mut().expect("daemon process running"),
        STARTUP_TIMEOUT,
    );
    assert_eq!(exit.code(), Some(1));
    let stderr = daemon.take_stderr();
    assert!(stderr.contains("not safe"), "unexpected stderr: {stderr}");
    let log = std::fs::read_to_string(home_path.join("logs").join("nexcabd.log"))
        .expect("read daemon log");
    assert!(log.contains("shutdown: closing storage and log"));
    assert!(!log.contains("admin endpoint listening"));

    std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o700))
        .expect("restore endpoint directory permissions");
    let mut restarted = DaemonProcess::spawn(runtime.path(), &home_path);
    restarted.wait_for_socket(&endpoint);
    let mut client = AdminClient::connect(&endpoint).expect("connect restarted daemon");
    assert_eq!(
        client
            .status()
            .expect("status restarted daemon")
            .schema_version,
        1
    );
    drop(client);
    let (status, elapsed) = restarted.shutdown_with_signal(libc::SIGTERM);
    assert_clean_shutdown_within_budget(
        "restart after insecure endpoint directory",
        status,
        elapsed,
        &endpoint,
    );
}

#[test]
fn real_daemon_stops_within_budget_during_continuous_requests() {
    use std::sync::atomic::{AtomicUsize, Ordering};

    let runtime = tempfile::tempdir().expect("runtime temp dir");
    let home_temp = tempfile::tempdir().expect("home temp dir");
    let home_path = home_temp.path().join("home");
    let endpoint = endpoint_for(runtime.path());
    let mut daemon = DaemonProcess::spawn(runtime.path(), &home_path);
    daemon.wait_for_socket(&endpoint);

    let completed = AtomicUsize::new(0);
    let request = encode_request(&AdminRequest {
        protocol: ADMIN_PROTOCOL_VERSION,
        body: AdminRequestBody::Status,
    })
    .expect("encode status request");

    let (status, elapsed) = thread::scope(|scope| {
        let endpoint_ref = &endpoint;
        let completed_ref = &completed;
        let request_ref = &request;
        let handle = scope.spawn(move || {
            let mut stream = IpcStream::connect(endpoint_ref).expect("connect continuous client");
            loop {
                if write_frame(&mut stream, request_ref).is_err() {
                    break;
                }
                match read_frame(&mut stream) {
                    Ok(Some(payload)) => match decode_response(&payload) {
                        Ok(response)
                            if matches!(response.body, AdminResponseBody::Status { .. }) =>
                        {
                            completed_ref.fetch_add(1, Ordering::SeqCst);
                        }
                        _ => break,
                    },
                    _ => break,
                }
            }
        });
        let deadline = Instant::now() + Duration::from_secs(5);
        while completed.load(Ordering::SeqCst) < 5 {
            assert!(
                Instant::now() < deadline,
                "continuous requests did not start"
            );
            thread::sleep(Duration::from_millis(1));
        }
        let result = daemon.shutdown_with_signal(libc::SIGTERM);
        handle.join().expect("continuous client thread panicked");
        result
    });
    assert_clean_shutdown_within_budget(
        "continuous requests (SIGTERM)",
        status,
        elapsed,
        &endpoint,
    );
    assert!(
        completed.load(Ordering::SeqCst) >= 5,
        "continuous requests should have completed before shutdown"
    );
}

const SERVICE_WEB: &str = r#"
name = "Web"
visibility = "shared"
[[entries]]
id = "api"
name = "Web API"
endpoint_type = "http_path"
endpoint = "/web/"
upstream = "http://127.0.0.1:8080/v1/"
"#;

const SERVICE_WEB_UPDATED: &str = r#"
name = "Web 2"
visibility = "shared"
[[entries]]
id = "api"
name = "Web API 2"
endpoint_type = "http_path"
endpoint = "/web2/"
upstream = "http://127.0.0.1:8081/"
"#;

const SERVICE_CONFLICT: &str = r#"
[[entries]]
id = "conflict"
endpoint_type = "http_path"
endpoint = "/web/models"
upstream = "127.0.0.1:9090"
"#;

#[test]
fn real_daemon_serves_service_registration_and_restart_recovery() {
    let runtime = tempfile::tempdir().expect("runtime temp dir");
    let home_temp = tempfile::tempdir().expect("home temp dir");
    let home_path = home_temp.path().join("home");
    let endpoint = endpoint_for(runtime.path());
    let mut daemon = DaemonProcess::spawn(runtime.path(), &home_path);
    daemon.wait_for_socket(&endpoint);

    let mut client = AdminClient::connect(&endpoint).expect("connect to real daemon");
    let empty = client.service_list().expect("initial service list");
    assert_eq!(empty.snapshot_version, 0);
    assert!(empty.groups.is_empty());

    let added = client
        .service_add("web", SERVICE_WEB)
        .expect("add service through real daemon");
    assert_eq!(added.snapshot_version, 1);
    assert_eq!(added.notification, NotificationStatus::Enqueued);
    let listed = client.service_list().expect("list after add");
    assert_eq!(listed.snapshot_version, 1);
    assert_eq!(listed.groups.len(), 1);
    assert_eq!(listed.groups[0].group_id, "web");
    assert_eq!(
        listed.groups[0].entries[0].endpoint.as_deref(),
        Some("/web/")
    );

    let loose = home_path.join("services/loose.toml");
    std::fs::write(&loose, SERVICE_WEB).expect("external file");
    let other = SERVICE_WEB_UPDATED.replace("id = \"api\"", "id = \"other\"");
    match client
        .service_add("loose", &other)
        .expect_err("unloaded file")
    {
        AdminError::ServerError { code, .. } => {
            assert_eq!(code, AdminErrorCode::ServiceExists);
        }
        other => panic!("unexpected add result: {other:?}"),
    }
    assert_eq!(
        std::fs::read_to_string(&loose).expect("preserved file"),
        SERVICE_WEB
    );
    std::fs::remove_file(loose).expect("remove external fixture");
    match client
        .service_add("conflict", SERVICE_CONFLICT)
        .expect_err("conflicting add")
    {
        AdminError::ServerError { code, .. } => {
            assert_eq!(code, AdminErrorCode::ServiceConflict);
        }
        other => panic!("unexpected conflict result: {other:?}"),
    }
    let unchanged = client.service_list().expect("list after rejected changes");
    assert_eq!(unchanged.snapshot_version, 1);
    assert_eq!(unchanged.groups.len(), 1);

    let updated = client
        .service_add("web", SERVICE_WEB_UPDATED)
        .expect("update service");
    assert_eq!(updated.snapshot_version, 2);
    assert_eq!(updated.notification, NotificationStatus::Enqueued);
    assert_eq!(
        client.service_show("web").expect("show updated").group.name,
        "Web 2"
    );
    drop(client);

    let exit = daemon.shutdown();
    assert_eq!(exit.code(), Some(0));

    let mut restarted = DaemonProcess::spawn(runtime.path(), &home_path);
    restarted.wait_for_socket(&endpoint);
    let mut client = AdminClient::connect(&endpoint).expect("connect after restart");
    let restored = client.service_list().expect("list after restart");
    assert_eq!(restored.snapshot_version, 0);
    assert_eq!(restored.groups.len(), 1);
    assert_eq!(restored.groups[0].name, "Web 2");
    assert_eq!(
        restored.groups[0].entries[0].endpoint.as_deref(),
        Some("/web2/")
    );
    let removed = client.service_remove("web").expect("remove after restart");
    assert_eq!(removed.snapshot_version, 1);
    assert!(
        client
            .service_list()
            .expect("empty after remove")
            .groups
            .is_empty()
    );
    drop(client);
    let exit = restarted.shutdown();
    assert_eq!(exit.code(), Some(0));
}

#[test]
fn real_daemon_same_connection_recovers_from_oversized_error_diagnostics() {
    let runtime = tempfile::tempdir().expect("runtime temp dir");
    let home_temp = tempfile::tempdir().expect("home temp dir");
    let home_path = home_temp.path().join("home");
    let endpoint = endpoint_for(runtime.path());
    let mut daemon = DaemonProcess::spawn(runtime.path(), &home_path);
    daemon.wait_for_socket(&endpoint);

    let mut client = AdminClient::connect(&endpoint).expect("connect to real daemon");
    let added = client
        .service_add("g1", SERVICE_WEB)
        .expect("add existing service");
    assert_eq!(added.snapshot_version, 1);
    let g1_path = home_path.join("services").join("g1.toml");
    let before_file = std::fs::read_to_string(&g1_path).expect("read g1");

    let mut bad_toml = String::from("name = \"");
    bad_toml.push_str(&"a".repeat(40000));
    match client.service_add("bad", &bad_toml).expect_err("bad toml") {
        AdminError::ServerError { code, message } => {
            assert_eq!(code, AdminErrorCode::InvalidService);
            assert_eq!(message, OVERSIZED_ERROR_FALLBACK_MESSAGE);
        }
        other => panic!("unexpected bad toml result: {other:?}"),
    }

    let huge_group_id = "\"".repeat(35000);
    match client
        .service_show(&huge_group_id)
        .expect_err("huge show id")
    {
        AdminError::ServerError { code, message } => {
            assert_eq!(code, AdminErrorCode::ServiceNotFound);
            assert_eq!(message, OVERSIZED_ERROR_FALLBACK_MESSAGE);
        }
        other => panic!("unexpected huge show result: {other:?}"),
    }

    let listed = client
        .service_list()
        .expect("list on same connection after error responses");
    assert_eq!(listed.snapshot_version, 1);
    assert_eq!(listed.groups.len(), 1);
    assert_eq!(listed.groups[0].group_id, "g1");
    let status = client
        .status()
        .expect("status on same connection after error responses");
    assert_eq!(status.schema_version, 1);
    drop(client);

    assert_eq!(
        std::fs::read_to_string(&g1_path).expect("read g1 after"),
        before_file
    );
    assert!(!home_path.join("services").join("bad.toml").exists());
    let names: Vec<String> = std::fs::read_dir(home_path.join("services"))
        .expect("read services dir")
        .map(|entry| {
            entry
                .expect("entry")
                .file_name()
                .to_string_lossy()
                .into_owned()
        })
        .collect();
    assert_eq!(names, vec!["g1.toml".to_owned()]);

    let exit = daemon.shutdown();
    assert_eq!(exit.code(), Some(0));
}

fn flat_ping_payload() -> Vec<u8> {
    let mut payload = vec![0x82];
    payload.push(0xa8);
    payload.extend_from_slice(b"protocol");
    payload.extend_from_slice(&[0x82, 0xa5]);
    payload.extend_from_slice(b"major");
    payload.push(0x01);
    payload.push(0xa5);
    payload.extend_from_slice(b"minor");
    payload.push(0x00);
    payload.push(0xa4);
    payload.extend_from_slice(b"body");
    payload.extend_from_slice(&[0x81, 0xa4]);
    payload.extend_from_slice(b"type");
    payload.push(0xa4);
    payload.extend_from_slice(b"ping");
    payload
}

#[test]
fn legacy_flat_admin_request_gets_new_envelope_incompatible_version_and_closes() {
    let runtime = tempfile::tempdir().expect("runtime temp dir");
    let home_temp = tempfile::tempdir().expect("home temp dir");
    let home_path = home_temp.path().join("home");
    let endpoint = endpoint_for(runtime.path());
    let mut daemon = DaemonProcess::spawn(runtime.path(), &home_path);
    daemon.wait_for_socket(&endpoint);

    let mut stream = IpcStream::connect(&endpoint).expect("connect raw stream");
    let payload = flat_ping_payload();
    write_frame(&mut stream, &payload).expect("write legacy flat request");
    let response_payload = read_frame(&mut stream)
        .expect("read response frame")
        .expect("error response present");
    let response = decode_response(&response_payload).expect("decode new-envelope error");
    assert_eq!(response.protocol, ADMIN_PROTOCOL_VERSION);
    match response.body {
        AdminResponseBody::Error { code, message } => {
            assert_eq!(code, AdminErrorCode::IncompatibleVersion);
            assert_eq!(message, nexcab_daemon::admin::INCOMPATIBLE_ENVELOPE_MESSAGE);
        }
        other => panic!("unexpected response body: {other:?}"),
    }
    // The server closes the connection after the outer-envelope rejection.
    drop(stream);

    let mut client = AdminClient::connect(&endpoint).expect("connect next client");
    assert_eq!(
        client
            .status()
            .expect("status after rejection")
            .software_version,
        nexcab_platform::SOFTWARE_VERSION
    );
    drop(client);
    let exit = daemon.shutdown();
    assert_eq!(exit.code(), Some(0));
}

#[test]
fn wrong_major_unknown_request_order_and_connection_reuse_over_raw_admin_socket() {
    let runtime = tempfile::tempdir().expect("runtime temp dir");
    let home_temp = tempfile::tempdir().expect("home temp dir");
    let home_path = home_temp.path().join("home");
    let endpoint = endpoint_for(runtime.path());
    let mut daemon = DaemonProcess::spawn(runtime.path(), &home_path);
    daemon.wait_for_socket(&endpoint);

    let mut stream = IpcStream::connect(&endpoint).expect("connect raw stream");

    // Unknown request + wrong major: inner decoding precedes the version
    // check, so the daemon answers unsupported_request and keeps the
    // connection reusable.
    let mut unknown = encode_request(&AdminRequest {
        protocol: AdminProtocolVersion::new(2, 0),
        body: AdminRequestBody::Ping,
    })
    .expect("encode wrong-major request");
    let position = unknown
        .windows(4)
        .position(|window| window == b"ping")
        .expect("type bytes");
    unknown[position..position + 4].copy_from_slice(b"nope");
    write_frame(&mut stream, &unknown).expect("write unknown request");
    let payload = read_frame(&mut stream)
        .expect("read unknown response")
        .expect("response present");
    let response = decode_response(&payload).expect("decode unknown response");
    assert_eq!(response.protocol, ADMIN_PROTOCOL_VERSION);
    assert!(matches!(
        response.body,
        AdminResponseBody::Error {
            code: AdminErrorCode::UnsupportedRequest,
            ..
        }
    ));

    // Valid request with wrong major: incompatible_version with the daemon
    // baseline version, connection stays reusable.
    let wrong_major = encode_request(&AdminRequest {
        protocol: AdminProtocolVersion::new(2, 0),
        body: AdminRequestBody::Ping,
    })
    .expect("encode wrong-major ping");
    write_frame(&mut stream, &wrong_major).expect("write wrong major");
    let payload = read_frame(&mut stream)
        .expect("read wrong major response")
        .expect("response present");
    let response = decode_response(&payload).expect("decode wrong major response");
    assert_eq!(response.protocol, ADMIN_PROTOCOL_VERSION);
    assert!(matches!(
        response.body,
        AdminResponseBody::Error {
            code: AdminErrorCode::IncompatibleVersion,
            ..
        }
    ));

    // Same connection still serves a valid baseline ping.
    let ping = encode_request(&AdminRequest {
        protocol: ADMIN_PROTOCOL_VERSION,
        body: AdminRequestBody::Ping,
    })
    .expect("encode ping");
    write_frame(&mut stream, &ping).expect("write ping");
    let payload = read_frame(&mut stream)
        .expect("read pong")
        .expect("response present");
    let response = decode_response(&payload).expect("decode pong");
    assert_eq!(response.protocol, ADMIN_PROTOCOL_VERSION);
    assert_eq!(response.body, AdminResponseBody::Pong);
    drop(stream);

    let exit = daemon.shutdown();
    assert_eq!(exit.code(), Some(0));
}

#[test]
fn startup_fails_exit_one_before_binding_admin_when_service_responses_exceed_limit() {
    let runtime = tempfile::tempdir().expect("runtime temp dir");
    let home_temp = tempfile::tempdir().expect("home temp dir");
    let home_path = home_temp.path().join("home");
    let endpoint = endpoint_for(runtime.path());
    {
        use std::os::unix::fs::DirBuilderExt;
        std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(home_path.join("services"))
            .expect("create services dir");
    }
    let mut content = "name = \"Huge\"\nvisibility = \"shared\"\n".to_owned();
    for index in 0..180 {
        let id = format!("{}{index}", "a".repeat(200));
        content.push_str(&format!(
            "[[entries]]\nid = \"{id}\"\nendpoint_type = \"http_path\"\nendpoint = \"/0/{index}\"\nupstream = \"http://127.0.0.1:8080/\"\n"
        ));
    }
    let service_path = home_path.join("services").join("huge.toml");
    std::fs::write(&service_path, content).expect("write huge service");
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&service_path, std::fs::Permissions::from_mode(0o600))
            .expect("chmod service");
    }

    let mut child = Command::new(env!("CARGO_BIN_EXE_nexcabd"))
        .env("XDG_RUNTIME_DIR", runtime.path())
        .arg("--home")
        .arg(&home_path)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn nexcabd");
    let status = wait_with_timeout(&mut child, STARTUP_TIMEOUT);
    assert_eq!(
        status.code(),
        Some(1),
        "oversized startup responses must fail"
    );
    assert!(
        !endpoint.as_path().exists(),
        "startup failure must happen before binding the admin endpoint"
    );
}
