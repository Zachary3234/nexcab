#![cfg(unix)]

use std::io::Read;
use std::process::{Child, Command, ExitStatus, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use nexcab_client::{AdminClient, AdminError};
use nexcab_platform::{AdminEndpoint, IpcError, IpcStream};
use nexcab_protocol::admin::{
    ADMIN_PROTOCOL_VERSION, AdminErrorCode, AdminProtocolVersion, AdminRequest, AdminRequestBody,
    AdminResponseBody, decode_response, encode_request,
};
use nexcab_protocol::frame::{read_frame, write_frame};

const STARTUP_TIMEOUT: Duration = Duration::from_secs(10);
const SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(10);

fn endpoint_for(runtime_dir: &std::path::Path) -> AdminEndpoint {
    AdminEndpoint::from_path(runtime_dir.join("nexcab").join("admin.sock"))
}

/// Runs the real `nexcabd` binary and guarantees it is terminated on drop.
struct DaemonProcess {
    child: Option<Child>,
}

impl DaemonProcess {
    fn spawn(runtime_dir: &std::path::Path, home: &std::path::Path) -> Self {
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

    fn shutdown(mut self) -> ExitStatus {
        let child = self.child.as_mut().expect("daemon process running");
        // SAFETY: `child.id()` is the exact spawned daemon process and SIGTERM asks for clean shutdown.
        let sent = unsafe { libc::kill(child.id() as i32, libc::SIGTERM) };
        assert_eq!(sent, 0, "send SIGTERM to nexcabd");
        let deadline = Instant::now() + SHUTDOWN_TIMEOUT;
        loop {
            match self
                .child
                .as_mut()
                .expect("daemon process running")
                .try_wait()
                .expect("poll daemon process")
            {
                Some(status) => {
                    self.child = None;
                    return status;
                }
                None if Instant::now() >= deadline => {
                    let stderr = self.take_stderr();
                    panic!("nexcabd did not exit after SIGTERM within the timeout; {stderr}");
                }
                None => thread::sleep(Duration::from_millis(10)),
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
    assert_eq!(first.software_version, "0.1.0");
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
            assert!(message.contains("daemon 1.0"));
            assert!(message.contains("client 2.0"));
        }
        other => panic!("unexpected response body: {other:?}"),
    }
    drop(stream);

    // The daemon must still serve valid requests after both protocol errors.
    let mut client = AdminClient::connect(&endpoint).expect("connect after protocol errors");
    let status = client.status().expect("status after protocol errors");
    assert_eq!(status.software_version, "0.1.0");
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
        "nexcabd 0.1.0\n"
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
