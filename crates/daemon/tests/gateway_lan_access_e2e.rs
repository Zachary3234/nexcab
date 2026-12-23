//! CAB-008 LAN access control: the gateway listen address is the trust
//! boundary. These end-to-end cases cover the dual-stack listen forms and the
//! non-loopback startup warning, forged forwarding headers (which must not
//! change access or dial the upstream), the removed legacy `[gateway]` table,
//! and invalid gateway configuration rejected before any listener binds.
//!
//! Readiness is verified with the management IPC handshake: the `status` RPC
//! must succeed. Socket existence and fixed waits are never the readiness
//! signal. The actual gateway address (for ephemeral ports) is read from the
//! `gateway listening:` startup log, which is address discovery only.

#![cfg(unix)]

use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, Shutdown, SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use nexcab_client::AdminClient;
use nexcab_platform::AdminEndpoint;

const STARTUP_TIMEOUT: Duration = Duration::from_secs(15);
const EXIT_TIMEOUT: Duration = Duration::from_secs(10);

fn create_private_dir(path: &Path) {
    use std::os::unix::fs::DirBuilderExt;
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(path)
        .expect("create private dir");
}

fn write_private_file(path: &Path, content: &str) {
    use std::os::unix::fs::PermissionsExt;
    std::fs::write(path, content).expect("write private file");
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))
        .expect("set private file permissions");
}

fn free_port() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind ephemeral port");
    listener.local_addr().expect("local addr").port()
}

fn ipv6_loopback_available() -> bool {
    TcpListener::bind("[::1]:0").is_ok()
}

fn ipv6_wildcard_available() -> bool {
    TcpListener::bind("[::]:0").is_ok()
}

fn endpoint_for(runtime_dir: &Path) -> AdminEndpoint {
    AdminEndpoint::from_path(runtime_dir.join("nexcab").join("admin.sock"))
}

fn admin_socket(runtime_dir: &Path) -> PathBuf {
    runtime_dir.join("nexcab").join("admin.sock")
}

/// A loopback upstream that counts accepted connections and records the raw
/// request target of each. The gateway dials one upstream connection per
/// request, so the accept count is the number of requests that reached it.
struct CountingUpstream {
    addr: SocketAddr,
    accepts: Arc<AtomicUsize>,
    targets: Arc<Mutex<Vec<String>>>,
}

impl CountingUpstream {
    fn start(body: &str) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind upstream");
        let addr = listener.local_addr().expect("upstream addr");
        let accepts = Arc::new(AtomicUsize::new(0));
        let targets = Arc::new(Mutex::new(Vec::new()));
        let accepts_clone = Arc::clone(&accepts);
        let targets_clone = Arc::clone(&targets);
        let response_body = body.to_owned();
        thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(mut stream) = stream else { break };
                let accepts = Arc::clone(&accepts_clone);
                let targets = Arc::clone(&targets_clone);
                let response_body = response_body.clone();
                thread::spawn(move || {
                    accepts.fetch_add(1, Ordering::SeqCst);
                    let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
                    let mut head = Vec::new();
                    let mut byte = [0u8; 1];
                    while !head.windows(4).any(|window| window == b"\r\n\r\n") {
                        match stream.read(&mut byte) {
                            Ok(1) => head.push(byte[0]),
                            _ => return,
                        }
                    }
                    let text = String::from_utf8_lossy(&head);
                    let target = text
                        .lines()
                        .next()
                        .and_then(|line| line.split(' ').nth(1))
                        .unwrap_or("")
                        .to_owned();
                    targets.lock().expect("targets").push(target);
                    let response = format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        response_body.len(),
                        response_body
                    );
                    let _ = stream.write_all(response.as_bytes());
                    let _ = stream.flush();
                    let _ = stream.shutdown(Shutdown::Both);
                });
            }
        });
        Self {
            addr,
            accepts,
            targets,
        }
    }

    fn url(&self, path: &str) -> String {
        format!("http://127.0.0.1:{}{}", self.addr.port(), path)
    }

    fn accept_count(&self) -> usize {
        self.accepts.load(Ordering::SeqCst)
    }

    fn last_target(&self) -> Option<String> {
        self.targets.lock().expect("targets").last().cloned()
    }
}

fn service_toml(endpoint: &str, upstream: &str) -> String {
    format!(
        "name = \"LAN test service\"\n[[entries]]\nid = \"entry\"\nendpoint_type = \"http_path\"\nendpoint = \"{endpoint}\"\nupstream = \"{upstream}\"\n"
    )
}

struct TestDaemon {
    child: Option<Child>,
    runtime_dir: PathBuf,
    home: PathBuf,
    gateway_addr: SocketAddr,
}

impl TestDaemon {
    /// Writes `config` and `services` into `home`, spawns `nexcabd`, waits for
    /// readiness through the management `status` RPC, then discovers the actual
    /// gateway address from the startup log.
    fn spawn(runtime_dir: &Path, home: &Path, config: &str, services: &[(&str, &str)]) -> Self {
        create_private_dir(home);
        write_private_file(&home.join("config.toml"), config);
        let services_dir = home.join("services");
        create_private_dir(&services_dir);
        for (group, content) in services {
            write_private_file(&services_dir.join(format!("{group}.toml")), content);
        }
        create_private_dir(runtime_dir);
        let mut child = Command::new(env!("CARGO_BIN_EXE_nexcabd"))
            .env("XDG_RUNTIME_DIR", runtime_dir)
            .arg("--home")
            .arg(home)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn nexcabd");
        let pid = child.id();
        wait_ready_status(&endpoint_for(runtime_dir), &mut child);
        let gateway_addr = discover_gateway_addr(home, pid);
        Self {
            child: Some(child),
            runtime_dir: runtime_dir.to_path_buf(),
            home: home.to_path_buf(),
            gateway_addr,
        }
    }

    fn read_log(&self) -> String {
        std::fs::read_to_string(self.home.join("logs").join("nexcabd.log")).unwrap_or_default()
    }

    /// Graceful stop (SIGTERM) with a bounded wait; the daemon releases its own
    /// admin endpoint and listeners. Any leftover endpoint is removed.
    fn stop(mut self) -> ExitStatus {
        let Some(mut child) = self.child.take() else {
            panic!("daemon already stopped");
        };
        // SAFETY: exact pid of the daemon spawned by this test.
        let sent = unsafe { libc::kill(child.id() as i32, libc::SIGTERM) };
        assert_eq!(sent, 0, "SIGTERM delivery failed");
        let status = wait_exit_bounded(&mut child, EXIT_TIMEOUT);
        self.cleanup();
        status
    }

    fn cleanup(&self) {
        let _ = std::fs::remove_file(admin_socket(&self.runtime_dir));
    }
}

impl Drop for TestDaemon {
    fn drop(&mut self) {
        if let Some(mut child) = self.child.take() {
            // SAFETY: exact pid of the daemon spawned by this test.
            unsafe {
                libc::kill(child.id() as i32, libc::SIGKILL);
            }
            let _ = child.wait();
        }
        self.cleanup();
    }
}

/// Polls the management `status` RPC until it succeeds — the readiness
/// handshake. A daemon that exits before becoming ready fails fast with its
/// stderr. Before the admin endpoint is bound the connect fails and polling
/// continues; once bound the call resolves when the management loop serves.
fn wait_ready_status(endpoint: &AdminEndpoint, child: &mut Child) {
    let deadline = Instant::now() + STARTUP_TIMEOUT;
    loop {
        if let Some(status) = child.try_wait().expect("poll daemon") {
            let mut stderr = String::new();
            if let Some(mut pipe) = child.stderr.take() {
                let _ = pipe.read_to_string(&mut stderr);
            }
            panic!("nexcabd exited before the status RPC succeeded ({status}): {stderr}");
        }
        if let Ok(mut client) = AdminClient::connect(endpoint)
            && client.status().is_ok()
        {
            return;
        }
        if Instant::now() >= deadline {
            panic!("nexcabd did not reach the management status RPC within {STARTUP_TIMEOUT:?}");
        }
        thread::sleep(Duration::from_millis(10));
    }
}

/// Discovers the actual gateway address from the `gateway listening:` startup
/// log line for this pid. This is address discovery (needed for ephemeral
/// ports), not the readiness signal.
fn discover_gateway_addr(home: &Path, pid: u32) -> SocketAddr {
    let log = std::fs::read_to_string(home.join("logs").join("nexcabd.log")).unwrap_or_default();
    let prefix = "gateway listening: http://";
    let pid_token = format!("pid={pid}");
    let line = log
        .lines()
        .find(|line| line.contains(prefix) && line.contains(&pid_token))
        .unwrap_or_else(|| panic!("gateway listening line for pid {pid} not found in log: {log}"));
    let tail = line.split(prefix).nth(1).expect("address after prefix");
    let token = tail.split_whitespace().next().expect("address token");
    token
        .parse::<SocketAddr>()
        .unwrap_or_else(|error| panic!("invalid gateway address {token:?}: {error}"))
}

fn wait_exit_bounded(child: &mut Child, timeout: Duration) -> ExitStatus {
    let deadline = Instant::now() + timeout;
    loop {
        if let Some(status) = child.try_wait().expect("poll child") {
            return status;
        }
        if Instant::now() >= deadline {
            let _ = child.kill();
            panic!("daemon did not exit within {timeout:?}");
        }
        thread::sleep(Duration::from_millis(10));
    }
}

fn http_get(addr: SocketAddr, target: &str) -> (u16, String) {
    http_get_with_headers(addr, target, &[])
}

fn http_get_with_headers(
    addr: SocketAddr,
    target: &str,
    headers: &[(&str, &str)],
) -> (u16, String) {
    let mut stream = TcpStream::connect(addr).expect("connect gateway");
    stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .expect("read timeout");
    let mut request = format!("GET {target} HTTP/1.1\r\nHost: localhost\r\n");
    for (name, value) in headers {
        request.push_str(&format!("{name}: {value}\r\n"));
    }
    request.push_str("Connection: close\r\n\r\n");
    stream.write_all(request.as_bytes()).expect("write request");
    stream.flush().expect("flush request");
    let mut response = String::new();
    stream.read_to_string(&mut response).expect("read response");
    // Split the status line + headers from the body at the first CRLFCRLF.
    let (head, body) = response
        .split_once("\r\n\r\n")
        .unwrap_or((response.as_str(), ""));
    let status = head
        .lines()
        .next()
        .and_then(|line| line.split_whitespace().nth(1))
        .and_then(|code| code.parse::<u16>().ok())
        .unwrap_or_else(|| panic!("missing HTTP status line: {response:?}"));
    (status, body.to_owned())
}

fn assert_port_bindable(addr: SocketAddr) {
    let listener = TcpListener::bind(addr).expect("port must be bindable (no leftover listener)");
    drop(listener);
}

/// The listen address is the trust boundary: loopback forms stay local with no
/// warning; non-loopback and wildcard forms warn and still serve.
#[test]
fn dual_stack_gateway_listen_forms_and_warnings() {
    // IPv4 loopback: local trust domain, no warning, serves on the ephemeral port.
    {
        let temp = tempfile::tempdir().expect("tempdir");
        let runtime = temp.path().join("run-v4-loopback");
        let home = temp.path().join("home-v4-loopback");
        let daemon = TestDaemon::spawn(
            &runtime,
            &home,
            "[daemon]\nport = 0\nlisten = [\"127.0.0.1\"]\nmode = \"passive\"\ngateway = \"127.0.0.1:0\"\n",
            &[],
        );
        assert!(daemon.gateway_addr.ip().is_ipv4());
        assert!(daemon.gateway_addr.ip().is_loopback());
        assert_ne!(daemon.gateway_addr.port(), 0);
        let log = daemon.read_log();
        assert!(
            !log.contains("security warning"),
            "loopback must not warn: {log}"
        );
        let (code, _) = http_get(daemon.gateway_addr, "/api/directory");
        assert_eq!(code, 200);
        daemon.stop();
    }

    // IPv6 loopback: the same local trust domain over IPv6.
    if ipv6_loopback_available() {
        let temp = tempfile::tempdir().expect("tempdir");
        let runtime = temp.path().join("run-v6-loopback");
        let home = temp.path().join("home-v6-loopback");
        let daemon = TestDaemon::spawn(
            &runtime,
            &home,
            "[daemon]\nport = 0\nlisten = [\"127.0.0.1\"]\nmode = \"passive\"\ngateway = \"[::1]:0\"\n",
            &[],
        );
        assert!(daemon.gateway_addr.ip().is_ipv6());
        assert_eq!(daemon.gateway_addr.ip().to_string(), "::1");
        assert_ne!(daemon.gateway_addr.port(), 0);
        let log = daemon.read_log();
        assert!(
            !log.contains("security warning"),
            "IPv6 loopback must not warn: {log}"
        );
        let (code, _) = http_get(daemon.gateway_addr, "/api/directory");
        assert_eq!(code, 200);
        daemon.stop();
    }

    // IPv4 wildcard: explicit non-loopback exposure warns and serves.
    {
        let port = free_port();
        let temp = tempfile::tempdir().expect("tempdir");
        let runtime = temp.path().join("run-v4-wildcard");
        let home = temp.path().join("home-v4-wildcard");
        let config = format!(
            "[daemon]\nport = 0\nlisten = [\"127.0.0.1\"]\nmode = \"passive\"\ngateway = \"0.0.0.0:{port}\"\n"
        );
        let daemon = TestDaemon::spawn(&runtime, &home, &config, &[]);
        assert_eq!(daemon.gateway_addr.to_string(), format!("0.0.0.0:{port}"));
        let log = daemon.read_log();
        assert!(
            log.contains(&format!(
                "WARN security warning: HTTP gateway listens on non-loopback address 0.0.0.0:{port}"
            )),
            "wildcard gateway must warn: {log}"
        );
        assert!(
            log.contains(&format!("all local interfaces on port {port}")),
            "{log}"
        );
        assert!(log.contains("remote node services"), "{log}");
        assert!(log.contains("firewall rules are not changed"), "{log}");
        let addr = format!("127.0.0.1:{port}").parse().expect("addr");
        let (code, _) = http_get(addr, "/api/directory");
        assert_eq!(code, 200);
        daemon.stop();
        assert_port_bindable(format!("0.0.0.0:{port}").parse().expect("addr"));
    }

    // IPv6 wildcard: explicit non-loopback exposure over IPv6 warns and serves.
    if ipv6_wildcard_available() {
        let port = free_port();
        let temp = tempfile::tempdir().expect("tempdir");
        let runtime = temp.path().join("run-v6-wildcard");
        let home = temp.path().join("home-v6-wildcard");
        let config = format!(
            "[daemon]\nport = 0\nlisten = [\"127.0.0.1\"]\nmode = \"passive\"\ngateway = \"[::]:{port}\"\n"
        );
        let daemon = TestDaemon::spawn(&runtime, &home, &config, &[]);
        assert_eq!(daemon.gateway_addr.to_string(), format!("[::]:{port}"));
        let log = daemon.read_log();
        assert!(
            log.contains(&format!(
                "WARN security warning: HTTP gateway listens on non-loopback address [::]:{port}"
            )),
            "IPv6 wildcard gateway must warn: {log}"
        );
        assert!(
            log.contains(&format!("all local interfaces on port {port}")),
            "{log}"
        );
        assert!(log.contains("firewall rules are not changed"), "{log}");
        let addr = format!("[::1]:{port}").parse().expect("addr");
        let (code, _) = http_get(addr, "/api/directory");
        assert_eq!(code, 200);
        daemon.stop();
        assert_port_bindable(format!("[::]:{port}").parse().expect("addr"));
    }
}

/// Forged `Forwarded` / `X-Forwarded-*` headers must not change access, must
/// not escalate trust, and must not create a bypass: a denied route stays
/// denied and dials no upstream.
#[test]
fn forged_forwarding_headers_do_not_change_access_or_dial_upstream() {
    let upstream = CountingUpstream::start("ok");
    let temp = tempfile::tempdir().expect("tempdir");
    let runtime = temp.path().join("run-forged");
    let home = temp.path().join("home-forged");
    let config = "[daemon]\nport = 0\nlisten = [\"127.0.0.1\"]\nmode = \"passive\"\ngateway = \"127.0.0.1:0\"\n";
    let service = service_toml("/svc/", &upstream.url("/"));
    let services = [("svc", service.as_str())];
    let daemon = TestDaemon::spawn(&runtime, &home, config, &services);
    let addr = daemon.gateway_addr;

    let forged = [
        ("Forwarded", "for=192.168.1.10;proto=https"),
        ("X-Forwarded-For", "192.168.1.10"),
        ("X-Real-IP", "192.168.1.10"),
        ("X-Forwarded-Host", "evil.example"),
        ("X-Forwarded-Proto", "https"),
    ];

    // Allowed route without forged headers: forwarded once, target preserved.
    let (plain_code, _) = http_get(addr, "/api/svc/models");
    assert_eq!(plain_code, 200);
    assert_eq!(upstream.accept_count(), 1);
    let plain_target = upstream.last_target().expect("plain target");

    // Allowed route with forged headers: identical access and routing, no
    // trust escalation, exactly one more upstream request.
    let (forged_code, forged_body) = http_get_with_headers(addr, "/api/svc/models", &forged);
    assert_eq!(forged_code, 200);
    assert_eq!(forged_body, "ok");
    assert_eq!(upstream.accept_count(), 2);
    assert_eq!(
        upstream.last_target().as_deref(),
        Some(plain_target.as_str()),
        "forged headers must not change the upstream target"
    );

    // Denied route (no such service) with forged headers: still 404 and the
    // upstream is never dialed — no bypass through forwarding headers.
    let before_denied = upstream.accept_count();
    let (denied_code, _) = http_get_with_headers(addr, "/api/does-not-exist", &forged);
    assert_eq!(denied_code, 404);
    assert_eq!(
        upstream.accept_count(),
        before_denied,
        "a denied route must not dial the upstream even with forged headers"
    );

    // Denied route (outside the gateway prefix) with forged headers: 404, no
    // upstream connection.
    let (outside_code, _) = http_get_with_headers(addr, "/etc/passwd", &forged);
    assert_eq!(outside_code, 404);
    assert_eq!(upstream.accept_count(), before_denied);

    daemon.stop();
}

/// The removed legacy `[gateway]` table is preserved and ignored when a
/// `[daemon]` table is present; the gateway address comes only from
/// `[daemon].gateway`.
#[test]
fn legacy_gateway_table_ignored_when_daemon_gateway_present() {
    let upstream = CountingUpstream::start("ok");
    let temp = tempfile::tempdir().expect("tempdir");
    let runtime = temp.path().join("run-legacy-ignored");
    let home = temp.path().join("home-legacy-ignored");
    // A distinctive legacy listen port that must NOT be bound: if the legacy
    // table were still honored the gateway would listen on 19999.
    let config = "[daemon]\nport = 0\nlisten = [\"127.0.0.1\"]\nmode = \"passive\"\ngateway = \"127.0.0.1:0\"\n\n[gateway]\nlisten = \"127.0.0.1:19999\"\n";
    let service = service_toml("/svc/", &upstream.url("/"));
    let services = [("svc", service.as_str())];
    let daemon = TestDaemon::spawn(&runtime, &home, config, &services);
    let addr = daemon.gateway_addr;
    assert_ne!(
        addr.port(),
        19999,
        "the ignored [gateway] listen port must not be bound"
    );
    assert!(addr.ip().is_loopback());
    assert_ne!(addr.port(), 0);
    let (code, _) = http_get(addr, "/api/svc/models");
    assert_eq!(code, 200);
    assert_eq!(upstream.accept_count(), 1);
    // The distinctive legacy port stays free (never bound by the daemon).
    assert_port_bindable("127.0.0.1:19999".parse().expect("addr"));
    daemon.stop();
}

/// An invalid `[daemon].gateway` is rejected before any listener binds: the
/// daemon exits 1, leaves no admin endpoint, preserves the config, and dials
/// no upstream.
#[test]
fn invalid_gateway_config_rejected_before_bind_without_upstream() {
    let upstream = CountingUpstream::start("ok");
    let temp = tempfile::tempdir().expect("tempdir");
    let runtime = temp.path().join("run-invalid");
    let home = temp.path().join("home-invalid");
    create_private_dir(&home);
    create_private_dir(&runtime);

    for invalid in [
        "[daemon]\nport = 0\nlisten = [\"127.0.0.1\"]\ngateway = \"localhost:5080\"\n",
        "[daemon]\nport = 0\nlisten = [\"127.0.0.1\"]\ngateway = \"127.0.0.1\"\n",
        "[daemon]\nport = 0\nlisten = [\"127.0.0.1\"]\ngateway = \"127.0.0.1:70000\"\n",
        "[daemon]\nport = 0\nlisten = [\"127.0.0.1\"]\ngateway = \"[::ffff:127.0.0.1]:5080\"\n",
    ] {
        write_private_file(&home.join("config.toml"), invalid);
        let mut child = Command::new(env!("CARGO_BIN_EXE_nexcabd"))
            .env("XDG_RUNTIME_DIR", &runtime)
            .arg("--home")
            .arg(&home)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn nexcabd");
        let status = wait_exit_bounded(&mut child, EXIT_TIMEOUT);
        assert_eq!(
            status.code(),
            Some(1),
            "invalid gateway config: {invalid:?}"
        );
        let mut stderr = String::new();
        if let Some(mut pipe) = child.stderr.take() {
            let _ = pipe.read_to_string(&mut stderr);
        }
        assert!(
            stderr.contains("config") || stderr.contains("gateway"),
            "unexpected stderr for {invalid:?}: {stderr}"
        );
        assert!(
            !admin_socket(&runtime).exists(),
            "invalid config must not leave an admin endpoint: {invalid:?}"
        );
        // The config is preserved byte-for-byte (never rewritten).
        assert_eq!(
            std::fs::read_to_string(home.join("config.toml")).expect("config"),
            invalid,
            "invalid config must be preserved: {invalid:?}"
        );
    }

    // No gateway ever bound, so no upstream was dialed.
    assert_eq!(upstream.accept_count(), 0);
}

fn local_nonloopback_ipv4() -> Option<Ipv4Addr> {
    let socket = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)).ok()?;
    socket.connect((Ipv4Addr::new(192, 0, 2, 1), 9)).ok()?;
    match socket.local_addr().ok()?.ip() {
        IpAddr::V4(ip) if !ip.is_loopback() => Some(ip),
        _ => None,
    }
}

fn raw_http(addr: SocketAddr, target: &str) -> String {
    let mut stream = TcpStream::connect(addr).expect("connect gateway");
    stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .expect("read timeout");
    let request = format!("GET {target} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
    stream.write_all(request.as_bytes()).expect("write request");
    stream.flush().expect("flush request");
    let mut response = String::new();
    stream.read_to_string(&mut response).expect("read response");
    response
}

/// T2 regression: a non-loopback client must not be redirected to its own
/// loopback address by a `/tcp/` route, and the mapping listener is never
/// widened. Loopback clients keep the existing 302 behaviour.
#[test]
fn non_loopback_tcp_redirect_is_rejected_without_location() {
    let Some(lan_ip) = local_nonloopback_ipv4() else {
        return;
    };
    let upstream = CountingUpstream::start("ok");
    let port = free_port();
    let service = format!(
        "name = \"TCP redirect\"\n[[entries]]\nid = \"echo\"\nendpoint_type = \"tcp_port\"\nupstream = \"127.0.0.1:{}\"\n",
        upstream.addr.port()
    );
    let temp = tempfile::tempdir().expect("tempdir");
    let runtime = temp.path().join("run-tcp-redirect");
    let home = temp.path().join("home-tcp-redirect");
    let config = format!(
        "[daemon]\nport = 0\nlisten = [\"127.0.0.1\"]\nmode = \"passive\"\ngateway = \"0.0.0.0:{port}\"\n"
    );
    let daemon = TestDaemon::spawn(&runtime, &home, &config, &[("tcp", &service)]);

    let local = raw_http(
        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port),
        "/tcp/echo",
    );
    assert!(
        local.starts_with("HTTP/1.1 302"),
        "loopback client keeps redirect: {local}"
    );
    assert!(
        local.contains(&format!("http://127.0.0.1:{}/", upstream.addr.port())),
        "loopback Location points at declared upstream authority: {local}"
    );

    let lan = raw_http(SocketAddr::new(IpAddr::V4(lan_ip), port), "/tcp/echo");
    assert!(
        lan.starts_with("HTTP/1.1 403"),
        "non-loopback client must be rejected: {lan}"
    );
    assert!(
        !lan.contains("Location:"),
        "non-loopback rejection must not carry a Location header: {lan}"
    );
    assert!(
        !lan.contains(&format!("127.0.0.1:{}", upstream.addr.port())),
        "non-loopback rejection must not leak or point at loopback upstream: {lan}"
    );
    daemon.stop();
}
