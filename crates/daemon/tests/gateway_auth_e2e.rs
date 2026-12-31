//! End-to-end tests for gateway inbound credential authentication (P5
//! CAB-008/014 access authentication) driven through the real `nexcabd`
//! binary. Readiness is verified with the management IPC `status` RPC (the
//! startup log boundary plus a successful status round trip), never with
//! socket existence or fixed waits.

#![cfg(unix)]

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use nexcab_client::{AdminClient, AdminError};
use nexcab_platform::AdminEndpoint;

#[path = "common/ports.rs"]
mod ports;
use ports::free_port;

const STARTUP_TIMEOUT: Duration = Duration::from_secs(10);
const EXIT_TIMEOUT: Duration = Duration::from_secs(10);

const GOOD_TOKEN: &str = "e2e-good-token-0123456789abcdef";
const WRONG_TOKEN: &str = "e2e-wrong-token";

fn endpoint_for(runtime_dir: &Path) -> AdminEndpoint {
    AdminEndpoint::from_path(runtime_dir.join("nexcab").join("admin.sock"))
}

fn write_config(home: &Path, config: &str) {
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(home)
        .expect("create home");
    let path = home.join("config.toml");
    std::fs::write(&path, config).expect("write config");
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).expect("chmod config");
}

fn read_log(home: &Path) -> String {
    std::fs::read_to_string(home.join("logs").join("nexcabd.log")).unwrap_or_default()
}

fn wait_for_log(home: &Path, needle: &str) -> String {
    let deadline = Instant::now() + STARTUP_TIMEOUT;
    loop {
        let log = read_log(home);
        if log.contains(needle) {
            return log;
        }
        assert!(
            Instant::now() < deadline,
            "daemon log never contained {needle:?}: {log}"
        );
        thread::sleep(Duration::from_millis(10));
    }
}

struct Daemon {
    child: Option<Child>,
    runtime_dir: PathBuf,
    home: PathBuf,
}

impl Daemon {
    fn spawn(runtime_dir: PathBuf, home: PathBuf) -> Self {
        std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(&runtime_dir)
            .expect("create runtime dir");
        let child = Command::new(env!("CARGO_BIN_EXE_nexcabd"))
            .env("XDG_RUNTIME_DIR", &runtime_dir)
            .arg("--home")
            .arg(&home)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn nexcabd");
        Self {
            child: Some(child),
            runtime_dir,
            home,
        }
    }

    fn endpoint(&self) -> AdminEndpoint {
        endpoint_for(&self.runtime_dir)
    }

    fn read_log(&self) -> String {
        read_log(&self.home)
    }

    /// Readiness boundary: the daemon flushes the startup log lines only
    /// after the gateway startup handshake completed, and the management
    /// `status` RPC must then succeed. Socket existence and fixed waits are
    /// not readiness.
    fn wait_ready(&self) {
        wait_for_log(&self.home, "gateway listening: ");
        wait_for_log(&self.home, "admin endpoint listening: ");
        let deadline = Instant::now() + STARTUP_TIMEOUT;
        loop {
            let result =
                AdminClient::connect(&self.endpoint()).and_then(|mut client| client.status());
            match result {
                Ok(status) => {
                    assert_eq!(status.schema_version, 1, "unexpected schema");
                    return;
                }
                Err(AdminError::Ipc(_) | AdminError::Frame(_) | AdminError::ConnectionClosed) => {
                    // The management loop may not be serving yet; keep
                    // polling within the shared deadline.
                }
                Err(error) => panic!("management status RPC failed: {error:?}"),
            }
            assert!(
                Instant::now() < deadline,
                "management status RPC never succeeded within the deadline"
            );
            thread::sleep(Duration::from_millis(10));
        }
    }

    fn wait_exit(&mut self) -> ExitStatus {
        let child = self.child.as_mut().expect("child");
        let deadline = Instant::now() + EXIT_TIMEOUT;
        loop {
            if let Some(status) = child.try_wait().expect("poll") {
                return status;
            }
            assert!(Instant::now() < deadline, "daemon did not exit in time");
            thread::sleep(Duration::from_millis(10));
        }
    }

    fn take_stderr(&mut self) -> String {
        let Some(child) = self.child.as_mut() else {
            return String::new();
        };
        let Some(stderr) = child.stderr.as_mut() else {
            return String::new();
        };
        let mut text = String::new();
        let _ = stderr.read_to_string(&mut text);
        text
    }

    fn stop(mut self) -> ExitStatus {
        if let Some(child) = self.child.as_mut() {
            // SAFETY: exact spawned daemon pid.
            unsafe {
                libc::kill(child.id() as i32, libc::SIGTERM);
            }
        }
        self.wait_exit()
    }
}

impl Drop for Daemon {
    fn drop(&mut self) {
        if let Some(child) = self.child.as_mut() {
            // SAFETY: exact spawned daemon pid.
            unsafe {
                libc::kill(child.id() as i32, libc::SIGKILL);
            }
            let _ = child.wait();
        }
    }
}

fn parse_gateway_addr(log: &str) -> SocketAddr {
    let line = log
        .lines()
        .find(|line| line.contains("gateway listening: http://"))
        .expect("gateway listening line");
    let tail = line
        .split("gateway listening: http://")
        .nth(1)
        .expect("gateway address");
    let text = tail.split_whitespace().next().expect("address token");
    text.parse::<SocketAddr>().expect("gateway socket address")
}

fn exit_code(status: ExitStatus) -> Option<i32> {
    status.code()
}

struct ProbeResponse {
    status: u16,
    headers: Vec<(String, String)>,
    body: String,
}

impl ProbeResponse {
    fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(key, _)| key.eq_ignore_ascii_case(name))
            .map(|(_, value)| value.as_str())
    }
}

/// One raw HTTP/1.1 request over a fresh connection; reads the full response
/// (Content-Length or close-delimited).
fn http_probe(addr: SocketAddr, request: &str) -> ProbeResponse {
    let mut stream = TcpStream::connect(addr).expect("connect gateway");
    stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .expect("read timeout");
    stream.write_all(request.as_bytes()).expect("write request");
    stream.flush().expect("flush request");
    let mut response = String::new();
    stream.read_to_string(&mut response).expect("read response");
    let header_end = response.find("\r\n\r\n").expect("header terminator") + 4;
    let head = &response[..header_end];
    let mut lines = head.lines();
    let status_line = lines.next().expect("status line");
    let status: u16 = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|code| code.parse().ok())
        .expect("status code");
    let mut headers = Vec::new();
    for line in lines {
        if let Some((name, value)) = line.split_once(':') {
            headers.push((name.to_owned(), value.trim().to_owned()));
        }
    }
    ProbeResponse {
        status,
        headers,
        body: response[header_end..].to_owned(),
    }
}

fn get_request(target: &str, headers: &[(&str, &str)]) -> String {
    let mut request = format!("GET {target} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n");
    for (name, value) in headers {
        request.push_str(&format!("{name}: {value}\r\n"));
    }
    request.push_str("\r\n");
    request
}

/// Two requests over one keep-alive connection.
fn keep_alive_probe(addr: SocketAddr, first: &str, second: &str) -> (String, String) {
    let mut stream = TcpStream::connect(addr).expect("connect gateway");
    stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .expect("read timeout");
    stream.write_all(first.as_bytes()).expect("write first");
    stream.flush().expect("flush first");
    let mut first_response = String::new();
    read_until_body_end(&mut stream, &mut first_response);
    stream.write_all(second.as_bytes()).expect("write second");
    stream.flush().expect("flush second");
    let mut second_response = String::new();
    read_until_body_end(&mut stream, &mut second_response);
    (first_response, second_response)
}

/// Reads one Content-Length response from the stream into `output`.
fn read_until_body_end(stream: &mut TcpStream, output: &mut String) {
    let mut chunk = [0u8; 4096];
    loop {
        let read = stream.read(&mut chunk).expect("read response");
        if read == 0 {
            return;
        }
        output.push_str(&String::from_utf8_lossy(&chunk[..read]));
        // Stop once the head and the declared body are complete.
        if let Some(head_end) = output.find("\r\n\r\n") {
            let head = &output[..head_end];
            let content_length = head
                .lines()
                .find_map(|line| {
                    let (name, value) = line.split_once(':')?;
                    name.eq_ignore_ascii_case("content-length")
                        .then(|| value.trim().parse::<usize>().ok())?
                })
                .unwrap_or(0);
            if output.len() >= head_end + 4 + content_length {
                return;
            }
        }
    }
}

fn parse_probe(raw: &str) -> ProbeResponse {
    let header_end = raw.find("\r\n\r\n").expect("header terminator") + 4;
    let head = &raw[..header_end];
    let mut lines = head.lines();
    let status_line = lines.next().expect("status line");
    let status: u16 = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|code| code.parse().ok())
        .expect("status code");
    let mut headers = Vec::new();
    for line in lines {
        if let Some((name, value)) = line.split_once(':') {
            headers.push((name.to_owned(), value.trim().to_owned()));
        }
    }
    ProbeResponse {
        status,
        headers,
        body: raw[header_end..].to_owned(),
    }
}

fn enabled_config(node_port: u16, port: u16) -> String {
    format!(
        "\
[daemon]
port = {node_port}
listen = [\"127.0.0.1\"]
mode = \"passive\"
gateway = \"127.0.0.1:{port}\"

[gateway_auth]
enabled = true
tokens = [\"{GOOD_TOKEN}\"]
"
    )
}

#[test]
fn enabled_gateway_auth_gates_the_local_entry_and_logs_no_credentials() {
    let temp = tempfile::tempdir().expect("tempdir");
    let home = temp.path().join("home-auth");
    let runtime = temp.path().join("run-auth");
    let port = free_port();
    let node_port = free_port();
    write_config(&home, &enabled_config(node_port, port));
    let daemon = Daemon::spawn(runtime, home.clone());
    daemon.wait_ready();
    let addr = parse_gateway_addr(&daemon.read_log());
    assert_eq!(addr.port(), port);

    // Missing credential: uniform 401, no-store, close, fixed body.
    let response = http_probe(addr, &get_request("/api/directory", &[]));
    assert_eq!(response.status, 401);
    assert_eq!(response.body, "unauthorized\n");
    assert_eq!(response.header("cache-control"), Some("no-store"));
    assert_eq!(response.header("connection"), Some("close"));
    assert!(response.header("www-authenticate").is_none());

    // Wrong credential: the same uniform rejection.
    let response = http_probe(
        addr,
        &get_request(&format!("/api/directory?token={WRONG_TOKEN}"), &[]),
    );
    assert_eq!(response.status, 401);
    assert_eq!(response.body, "unauthorized\n");

    // First connection with the valid token: 200 plus the seeded cookie.
    let response = http_probe(
        addr,
        &get_request(&format!("/api/directory?token={GOOD_TOKEN}"), &[]),
    );
    assert_eq!(response.status, 200);
    assert!(response.body.contains("snapshot_version"));
    let set_cookie = response
        .header("set-cookie")
        .expect("gateway session cookie");
    assert!(
        set_cookie.starts_with("nexcab_gateway_token=") && set_cookie.contains(GOOD_TOKEN),
        "cookie seeds the credential: {set_cookie}"
    );

    // Cookie-only request authenticates.
    let response = http_probe(
        addr,
        &get_request(
            "/api/directory",
            &[("Cookie", &format!("nexcab_gateway_token={GOOD_TOKEN}"))],
        ),
    );
    assert_eq!(response.status, 200);
    assert!(response.body.contains("snapshot_version"));

    // Keep-alive reuse: the second request on the same connection re-runs
    // the entry decision and authenticates from the cookie.
    let first = format!(
        "GET /api/directory?token={GOOD_TOKEN} HTTP/1.1\r\nHost: localhost\r\nConnection: keep-alive\r\n\r\n"
    );
    let second = format!(
        "GET /api/directory HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\nCookie: nexcab_gateway_token={GOOD_TOKEN}\r\n\r\n"
    );
    let (first_raw, second_raw) = keep_alive_probe(addr, &first, &second);
    assert_eq!(parse_probe(&first_raw).status, 200);
    assert_eq!(parse_probe(&second_raw).status, 200);

    // Credentials never enter the daemon log.
    let log = daemon.read_log();
    assert!(
        !log.contains(GOOD_TOKEN),
        "daemon log leaked the gateway credential"
    );

    let status = daemon.stop();
    assert_eq!(
        exit_code(status),
        Some(0),
        "clean shutdown with auth enabled"
    );
}

#[test]
fn disabled_gateway_auth_keeps_the_trusted_network_default() {
    let temp = tempfile::tempdir().expect("tempdir");
    let home = temp.path().join("home-noauth");
    let runtime = temp.path().join("run-noauth");
    let port = free_port();
    let node_port = free_port();
    write_config(
        &home,
        &format!(
            "\
[daemon]
port = {node_port}
listen = [\"127.0.0.1\"]
mode = \"passive\"
gateway = \"127.0.0.1:{port}\"
"
        ),
    );
    let daemon = Daemon::spawn(runtime, home.clone());
    daemon.wait_ready();
    let addr = parse_gateway_addr(&daemon.read_log());
    assert_eq!(addr.port(), port);

    // Without [gateway_auth] the gateway serves without inbound validation.
    let response = http_probe(addr, &get_request("/api/directory", &[]));
    assert_eq!(response.status, 200);
    assert!(response.body.contains("snapshot_version"));

    let status = daemon.stop();
    assert_eq!(exit_code(status), Some(0), "clean shutdown without auth");
}

#[test]
fn invalid_gateway_auth_config_fails_startup_before_binding() {
    let temp = tempfile::tempdir().expect("tempdir");
    let home = temp.path().join("home-badauth");
    let runtime = temp.path().join("run-badauth");
    let port = free_port();
    let node_port = free_port();
    // Enabled without tokens fails closed at config validation, before any
    // listener binds.
    write_config(
        &home,
        &format!(
            "\
[daemon]
port = {node_port}
listen = [\"127.0.0.1\"]
mode = \"passive\"
gateway = \"127.0.0.1:{port}\"

[gateway_auth]
enabled = true
"
        ),
    );
    let mut daemon = Daemon::spawn(runtime, home.clone());
    let status = daemon.wait_exit();
    let stderr = daemon.take_stderr();
    assert_eq!(exit_code(status), Some(1), "invalid auth config exits 1");
    assert!(
        stderr.contains("gateway_auth"),
        "startup failure must explain the invalid auth config: {stderr}"
    );
    // No gateway listener was bound for the configured port.
    assert!(
        TcpStream::connect_timeout(
            &format!("127.0.0.1:{port}")
                .parse::<SocketAddr>()
                .expect("addr"),
            Duration::from_millis(200),
        )
        .is_err()
    );
}

#[test]
fn withdrawn_token_fails_auth_after_config_change_and_restart() {
    let temp = tempfile::tempdir().expect("tempdir");
    let home = temp.path().join("home-withdraw");
    let runtime = temp.path().join("run-withdraw");
    let port = free_port();
    let node_port = free_port();

    // First generation: the token is configured; it authenticates and seeds a
    // session cookie.
    write_config(&home, &enabled_config(node_port, port));
    let daemon = Daemon::spawn(runtime.clone(), home.clone());
    daemon.wait_ready();
    let addr = parse_gateway_addr(&daemon.read_log());
    let response = http_probe(
        addr,
        &get_request(&format!("/api/directory?token={GOOD_TOKEN}"), &[]),
    );
    assert_eq!(response.status, 200);
    let status = daemon.stop();
    assert_eq!(exit_code(status), Some(0), "first generation stops cleanly");

    // Second generation: the token is removed from configuration; a different
    // token keeps the entry enabled. Withdrawal is configuration-based per the
    // frozen inbound-auth decision, so the removed token must fail on both the
    // query parameter and a previously issued cookie after restart.
    write_config(
        &home,
        &format!(
            "\
[daemon]
port = {node_port}
listen = [\"127.0.0.1\"]
mode = \"passive\"
gateway = \"127.0.0.1:{port}\"

[gateway_auth]
enabled = true
tokens = [\"e2e-replacement-token\"]
"
        ),
    );
    let daemon = Daemon::spawn(runtime, home.clone());
    daemon.wait_ready();
    let addr = parse_gateway_addr(&daemon.read_log());

    // Query token no longer present in configuration: uniform 401.
    let response = http_probe(
        addr,
        &get_request(&format!("/api/directory?token={GOOD_TOKEN}"), &[]),
    );
    assert_eq!(response.status, 401);
    assert_eq!(response.body, "unauthorized\n");

    // Previously issued cookie also rejected.
    let response = http_probe(
        addr,
        &get_request(
            "/api/directory",
            &[("Cookie", &format!("nexcab_gateway_token={GOOD_TOKEN}"))],
        ),
    );
    assert_eq!(response.status, 401);
    assert_eq!(response.body, "unauthorized\n");

    let status = daemon.stop();
    assert_eq!(
        exit_code(status),
        Some(0),
        "second generation stops cleanly"
    );
}
