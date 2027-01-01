#![cfg(unix)]

use std::io::{Read, Write};
use std::net::{Shutdown, SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Output, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, mpsc};
use std::thread;
use std::time::{Duration, Instant};

#[path = "common/ports.rs"]
mod ports;
use ports::{free_port, free_port_on};

const STARTUP_TIMEOUT: Duration = Duration::from_secs(10);
const EXIT_TIMEOUT: Duration = Duration::from_secs(5);
const CLIENT_SHUTDOWN_BUDGET: Duration = Duration::from_millis(200);
const SHUTDOWN_BUDGET: Duration = Duration::from_millis(2200);

fn isolated_gateway_config() -> String {
    let node_port = free_port();
    let gateway_port = free_port();
    format!(
        "[daemon]\nport = {node_port}\nlisten = [\"127.0.0.1\"]\nmode = \"passive\"\ngateway = \"127.0.0.1:{gateway_port}\"\n"
    )
}

fn nex_cab_binary() -> PathBuf {
    Path::new(env!("CARGO_BIN_EXE_nexcabd"))
        .parent()
        .expect("nexcabd parent")
        .join("nexcab")
}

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

fn admin_socket(runtime_dir: &Path) -> PathBuf {
    runtime_dir.join("nexcab").join("admin.sock")
}

struct TestDaemon {
    child: Option<Child>,
    runtime_dir: PathBuf,
    home: PathBuf,
    gateway_addr: SocketAddr,
    pid: u32,
    captured_stderr: Option<String>,
}

impl TestDaemon {
    fn spawn(runtime_dir: &Path, home: &Path) -> Self {
        let child = Command::new(env!("CARGO_BIN_EXE_nexcabd"))
            .env("XDG_RUNTIME_DIR", runtime_dir)
            .arg("--home")
            .arg(home)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn nexcabd");
        Self {
            pid: child.id(),
            child: Some(child),
            runtime_dir: runtime_dir.to_path_buf(),
            home: home.to_path_buf(),
            gateway_addr: "127.0.0.1:0".parse().expect("placeholder addr"),
            captured_stderr: None,
        }
    }

    fn spawn_and_wait(runtime_dir: &Path, home: &Path) -> Self {
        let mut daemon = Self::spawn(runtime_dir, home);
        let addr = daemon.wait_ready();
        daemon.gateway_addr = addr;
        daemon
    }

    fn log_path(&self) -> PathBuf {
        self.home.join("logs").join("nexcabd.log")
    }

    fn read_log(&self) -> String {
        std::fs::read_to_string(self.log_path()).unwrap_or_default()
    }

    fn wait_ready(&mut self) -> SocketAddr {
        let deadline = Instant::now() + STARTUP_TIMEOUT;
        loop {
            if let Ok(log) = std::fs::read_to_string(self.log_path())
                && let Some(addr) = parse_gateway_log(&log, self.pid)
                && admin_socket(&self.runtime_dir).exists()
            {
                return addr;
            }
            if let Some(status) = self
                .child
                .as_mut()
                .expect("daemon running")
                .try_wait()
                .expect("poll daemon")
            {
                let stderr = self.take_stderr();
                panic!("nexcabd exited before gateway startup ({status}): {stderr}");
            }
            if Instant::now() >= deadline {
                let stderr = self.take_stderr();
                panic!(
                    "nexcabd did not reach gateway handshake within timeout; log={} stderr={stderr}",
                    self.read_log()
                );
            }
            thread::sleep(Duration::from_millis(10));
        }
    }

    fn take_stderr(&mut self) -> String {
        if let Some(text) = self.captured_stderr.take() {
            return text;
        }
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

    fn wait_exit_timeout(&mut self, timeout: Duration) -> Option<ExitStatus> {
        let deadline = Instant::now() + timeout;
        loop {
            match self
                .child
                .as_mut()
                .expect("daemon running")
                .try_wait()
                .expect("poll daemon")
            {
                Some(status) => {
                    let stderr = self.take_stderr();
                    self.captured_stderr = Some(stderr);
                    self.child = None;
                    return Some(status);
                }
                None if Instant::now() >= deadline => return None,
                None => thread::sleep(Duration::from_millis(2)),
            }
        }
    }

    fn shutdown_with_signal(mut self, signal: i32) -> (ExitStatus, Duration) {
        let child = self.child.as_ref().expect("daemon running");
        let started = Instant::now();
        // SAFETY: sending a signal to the exact spawned daemon process.
        let sent = unsafe { libc::kill(child.id() as i32, signal) };
        assert_eq!(sent, 0, "send signal {signal}");
        let deadline = started + EXIT_TIMEOUT;
        loop {
            match self
                .child
                .as_mut()
                .expect("daemon running")
                .try_wait()
                .expect("poll daemon")
            {
                Some(status) => {
                    let elapsed = started.elapsed();
                    let stderr = self.take_stderr();
                    self.child = None;
                    assert!(
                        !stderr.contains("shutdown exceeded total budget"),
                        "{stderr}"
                    );
                    return (status, elapsed);
                }
                None if Instant::now() >= deadline => {
                    let stderr = self.take_stderr();
                    panic!("nexcabd did not exit after signal {signal}; stderr={stderr}");
                }
                None => thread::sleep(Duration::from_millis(1)),
            }
        }
    }
}

impl Drop for TestDaemon {
    fn drop(&mut self) {
        if let Some(mut child) = self.child.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

fn parse_gateway_log(log: &str, expected_pid: u32) -> Option<SocketAddr> {
    let marker = "gateway listening: http://";
    for line in log.lines() {
        let Some(index) = line.find(marker) else {
            continue;
        };
        let rest = &line[index + "gateway listening: ".len()..];
        let mut parts = rest.split_whitespace();
        let url = parts.next()?;
        let pid_token = parts.next()?;
        let pid: u32 = pid_token.strip_prefix("pid=")?.parse().ok()?;
        if pid != expected_pid {
            continue;
        }
        let address = url.strip_prefix("http://")?;
        return address.parse::<SocketAddr>().ok();
    }
    None
}

fn run_cli(runtime_dir: &Path, args: &[&str]) -> Output {
    Command::new(nex_cab_binary())
        .env("XDG_RUNTIME_DIR", runtime_dir)
        .args(args)
        .output()
        .expect("run nexcab")
}

fn cli_status(runtime_dir: &Path) -> String {
    let output = run_cli(runtime_dir, &["status"]);
    assert!(
        output.status.success(),
        "status failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let text = String::from_utf8(output.stdout).expect("utf8 status");
    let lines: Vec<&str> = text.lines().collect();
    assert_eq!(lines.len(), 4, "status output format changed: {text:?}");
    assert!(lines[0].starts_with("daemon: running"));
    assert!(lines[1].starts_with("software_version: "));
    assert!(lines[2].starts_with("node_id: "));
    assert!(lines[3].starts_with("schema_version: "));
    text
}

fn http_get(addr: SocketAddr, target: &str) -> (u16, String) {
    let mut stream = TcpStream::connect(addr).expect("connect gateway");
    stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .expect("set read timeout");
    let request =
        format!("GET {target} HTTP/1.1\r\nHost: gateway.test\r\nConnection: close\r\n\r\n");
    stream
        .write_all(request.as_bytes())
        .expect("write HTTP request");
    stream.flush().expect("flush HTTP request");
    let mut raw = Vec::new();
    stream.read_to_end(&mut raw).expect("read HTTP response");
    let text = String::from_utf8_lossy(&raw).into_owned();
    let (head, body) = text.split_once("\r\n\r\n").expect("response separator");
    let status = head
        .lines()
        .next()
        .and_then(|line| line.split(' ').nth(1))
        .and_then(|code| code.parse().ok())
        .expect("status code");
    (status, body.to_owned())
}

struct FixedUpstream {
    addr: SocketAddr,
    targets: Arc<Mutex<Vec<String>>>,
}

impl FixedUpstream {
    fn start(delay: Duration, body: &str) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind upstream");
        let addr = listener.local_addr().expect("upstream addr");
        let targets = Arc::new(Mutex::new(Vec::new()));
        let targets_clone = Arc::clone(&targets);
        let response_body = body.to_owned();
        thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(mut stream) = stream else {
                    break;
                };
                let targets = Arc::clone(&targets_clone);
                let response_body = response_body.clone();
                thread::spawn(move || {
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
                    if !delay.is_zero() {
                        thread::sleep(delay);
                    }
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
        Self { addr, targets }
    }

    fn url(&self, path: &str) -> String {
        format!("http://127.0.0.1:{}{}", self.addr.port(), path)
    }

    fn last_target(&self) -> Option<String> {
        self.targets.lock().expect("targets").last().cloned()
    }
}

fn service_toml(endpoint: &str, upstream: &str) -> String {
    format!(
        "name = \"Test service\"\n[[entries]]\nid = \"entry\"\nendpoint_type = \"http_path\"\nendpoint = \"{endpoint}\"\nupstream = \"{upstream}\"\n"
    )
}

fn setup_home(settings: Option<&str>, services: &[(&str, &str)]) -> tempfile::TempDir {
    let temp = tempfile::tempdir().expect("temp home");
    let home = temp.path().join("home");
    create_private_dir(&home);
    if let Some(config) = settings {
        write_private_file(&home.join("config.toml"), config);
    }
    let services_dir = home.join("services");
    create_private_dir(&services_dir);
    for (group, content) in services {
        write_private_file(&services_dir.join(format!("{group}.toml")), content);
    }
    temp
}

fn runtime_dir() -> tempfile::TempDir {
    tempfile::tempdir().expect("runtime dir")
}

fn assert_endpoint_released(path: &Path) {
    assert!(!path.exists(), "owned admin socket must be released");
}

fn assert_port_bindable(addr: SocketAddr) {
    let listener = TcpListener::bind(addr).expect("gateway port must be immediately bindable");
    drop(listener);
}

#[test]
fn default_config_gateway_cli_restart_and_default_port_conflict() {
    let runtime = runtime_dir();
    let home_temp = tempfile::tempdir().expect("temp home");
    let home = home_temp.path().join("home");
    let upstream = FixedUpstream::start(Duration::ZERO, "ok");

    for _ in 0..2 {
        // First start has no config file (template created); restart reuses it.
        let mut daemon = TestDaemon::spawn(runtime.path(), &home);
        let addr = daemon.wait_ready();
        assert_eq!(addr.to_string(), "127.0.0.1:5080");
        let pid = daemon.pid;
        let log = daemon.read_log();
        assert!(log.contains(&format!(
            "gateway listening: http://127.0.0.1:5080 pid={pid}"
        )));
        cli_status(runtime.path());

        if !home.join("services").join("web.toml").exists() {
            let file = home.join("web.toml");
            write_private_file(&file, &service_toml("/web/", &upstream.url("/base/")));
            let added = run_cli(
                runtime.path(),
                &["service", "add", file.to_str().expect("path")],
            );
            assert!(
                added.status.success(),
                "CLI add failed: {}",
                String::from_utf8_lossy(&added.stderr)
            );
            let stdout = String::from_utf8_lossy(&added.stdout);
            assert!(stdout.contains("snapshot_version: 1"));
        } else {
            // Restart restores the service from TOML (snapshot version resets to 0).
            let listed = run_cli(runtime.path(), &["service", "list"]);
            assert!(listed.status.success());
            let stdout = String::from_utf8_lossy(&listed.stdout);
            assert!(stdout.contains("snapshot_version: 0"), "{stdout}");
            assert!(stdout.contains("group: web"), "{stdout}");
        }
        let (status, body) = http_get(addr, "/api/web/models?k=1&k=2");
        assert_eq!(status, 200);
        assert_eq!(body, "ok");
        assert_eq!(
            upstream.last_target().as_deref(),
            Some("/base/models?k=1&k=2")
        );
        let (dir_status, dir_body) = http_get(addr, "/api/directory");
        assert_eq!(dir_status, 200);
        assert!(dir_body.contains("\"entry_id\":\"entry\""));
        assert!(dir_body.contains("snapshot_version"));
        assert!(!dir_body.contains("upstream"));
        assert!(!dir_body.contains("127.0.0.1"));

        let (exit, elapsed) = daemon.shutdown_with_signal(libc::SIGTERM);
        assert_eq!(exit.code(), Some(0), "clean default shutdown");
        assert!(elapsed <= SHUTDOWN_BUDGET, "shutdown took {elapsed:?}");
        assert_endpoint_released(&admin_socket(runtime.path()));
        assert_port_bindable(addr);
    }
    // Missing config was created as the new [daemon] template and never overwritten.
    let config_after = std::fs::read_to_string(home.join("config.toml")).expect("config");
    assert!(config_after.contains("NexCab daemon configuration"));
    assert!(config_after.contains("\n[daemon]\n"));
    // Existing identity, database and service file remain readable.
    assert!(home.join("identity").join("node_key").is_file());
    assert!(home.join("data").join("nexcab.sqlite").is_file());
    assert!(home.join("services").join("web.toml").is_file());

    // Default fixed port conflict: an existing listener is preserved and the
    // new daemon exits 1 after cleaning its own admin endpoint.
    let occupant = TcpListener::bind("127.0.0.1:5080").expect("occupy default port");
    let conflict_runtime = runtime_dir();
    let conflict_home = tempfile::tempdir().expect("conflict home");
    let mut conflict =
        TestDaemon::spawn(conflict_runtime.path(), &conflict_home.path().join("home"));
    let status = conflict
        .wait_exit_timeout(Duration::from_secs(5))
        .expect("conflict daemon exits");
    assert_eq!(status.code(), Some(1));
    let stderr = conflict.take_stderr();
    assert!(stderr.contains("gateway listen failed"), "{stderr}");
    assert!(!admin_socket(conflict_runtime.path()).exists());
    drop(occupant);
}

#[test]
fn custom_gateway_port_preserves_cli_flows_h1_h2_and_status_compatibility() {
    let upstream = FixedUpstream::start(Duration::ZERO, "ok");
    // Unknown root keys (`setting`, `[other]`) are preserved and ignored; the
    // gateway listener comes from the `[daemon]` table.
    let node_port = free_port();
    let gateway_port = free_port();
    let custom_config = format!(
        "# custom configuration\nsetting = 1\n\n[other]\nname = \"keep\"\n\n[daemon]\nport = {node_port}\nlisten = [\"127.0.0.1\"]\nmode = \"passive\"\ngateway = \"127.0.0.1:{gateway_port}\"\n"
    );
    let temp = setup_home(Some(&custom_config), &[]);
    let home = temp.path().join("home");
    let runtime = runtime_dir();
    let daemon = TestDaemon::spawn_and_wait(runtime.path(), &home);
    let addr = daemon.gateway_addr;
    assert_eq!(addr, SocketAddr::from(([127, 0, 0, 1], gateway_port)));
    assert_eq!(
        std::fs::read_to_string(home.join("config.toml")).expect("config preserved"),
        custom_config
    );
    cli_status(runtime.path());

    // Register prefix /ollama/ via real CLI; H1 mapping and query preservation.
    let file = home.join("ollama.toml");
    write_private_file(&file, &service_toml("/ollama/", &upstream.url("/")));
    let added = run_cli(runtime.path(), &["service", "add", file.to_str().unwrap()]);
    assert!(
        added.status.success(),
        "{}",
        String::from_utf8_lossy(&added.stderr)
    );
    let (status, body) = http_get(addr, "/api/ollama/v1/models?k=1&k=2");
    assert_eq!(status, 200);
    assert_eq!(body, "ok");
    assert_eq!(
        upstream.last_target().as_deref(),
        Some("/v1/models?k=1&k=2")
    );

    // Re-add the group with an exact endpoint and verify the subpath returns 404.
    write_private_file(
        &file,
        &service_toml("/ollama/v1/models", &upstream.url("/v1/")),
    );
    let updated = run_cli(runtime.path(), &["service", "add", file.to_str().unwrap()]);
    assert!(
        updated.status.success(),
        "{}",
        String::from_utf8_lossy(&updated.stderr)
    );
    let (status, body) = http_get(addr, "/api/ollama/v1/models?k=1&k=2");
    assert_eq!(status, 200);
    assert_eq!(body, "ok");
    assert_eq!(upstream.last_target().as_deref(), Some("/v1/?k=1&k=2"));
    let (status, _) = http_get(addr, "/api/ollama/v1/models/extra");
    assert_eq!(status, 404);
    let removed = run_cli(runtime.path(), &["service", "remove", "ollama"]);
    assert!(
        removed.status.success(),
        "{}",
        String::from_utf8_lossy(&removed.stderr)
    );

    // H2 overlapping order A: /real/ first, exact /real/x rejected.
    let base = home.join("base.toml");
    write_private_file(&base, &service_toml("/real/", &upstream.url("/")));
    let added = run_cli(runtime.path(), &["service", "add", base.to_str().unwrap()]);
    assert!(added.status.success());
    let conflict = home.join("exact.toml");
    write_private_file(&conflict, &service_toml("/real/x", &upstream.url("/exact")));
    let rejected = run_cli(
        runtime.path(),
        &["service", "add", conflict.to_str().unwrap()],
    );
    assert_eq!(rejected.status.code(), Some(5));
    let stderr = String::from_utf8_lossy(&rejected.stderr);
    assert!(stderr.contains("service_conflict"), "{stderr}");
    let listed = run_cli(runtime.path(), &["service", "list"]);
    let list_text = String::from_utf8_lossy(&listed.stdout);
    assert!(list_text.contains("snapshot_version: 4"), "{list_text}");
    let (status, _) = http_get(addr, "/api/real/x");
    assert_eq!(status, 200);
    assert_eq!(upstream.last_target().as_deref(), Some("/x"));
    let removed = run_cli(runtime.path(), &["service", "remove", "base"]);
    assert!(removed.status.success());

    // H2 overlapping order B: exact /real/x first, prefix /real/ rejected.
    let exact = home.join("exact.toml");
    write_private_file(&exact, &service_toml("/real/x", &upstream.url("/exact")));
    let added = run_cli(runtime.path(), &["service", "add", exact.to_str().unwrap()]);
    assert!(added.status.success());
    let prefix = home.join("prefix.toml");
    write_private_file(&prefix, &service_toml("/real/", &upstream.url("/")));
    let rejected = run_cli(
        runtime.path(),
        &["service", "add", prefix.to_str().unwrap()],
    );
    assert_eq!(rejected.status.code(), Some(5));
    assert!(String::from_utf8_lossy(&rejected.stderr).contains("service_conflict"));
    let (status, _) = http_get(addr, "/api/real/x");
    assert_eq!(status, 200);
    assert_eq!(upstream.last_target().as_deref(), Some("/exact"));
    let (status, _) = http_get(addr, "/api/real/other");
    assert_eq!(status, 404);

    let (exit, elapsed) = daemon.shutdown_with_signal(libc::SIGTERM);
    assert_eq!(exit.code(), Some(0));
    assert!(elapsed <= SHUTDOWN_BUDGET, "shutdown took {elapsed:?}");
    assert_eq!(
        std::fs::read_to_string(home.join("config.toml")).expect("config preserved"),
        custom_config
    );
    assert_endpoint_released(&admin_socket(runtime.path()));
    assert_port_bindable(addr);
}

#[test]
fn invalid_config_and_log_failure_exit_nonzero_without_touching_existing_data() {
    let upstream = FixedUpstream::start(Duration::ZERO, "ok");
    let runtime = runtime_dir();
    let valid_config = isolated_gateway_config();
    let temp = setup_home(Some(&valid_config), &[]);
    let home = temp.path().join("home");
    let daemon = TestDaemon::spawn_and_wait(runtime.path(), &home);
    let file = home.join("web.toml");
    write_private_file(&file, &service_toml("/web/", &upstream.url("/")));
    let added = run_cli(runtime.path(), &["service", "add", file.to_str().unwrap()]);
    assert!(added.status.success());
    let (exit, _) = daemon.shutdown_with_signal(libc::SIGTERM);
    assert_eq!(exit.code(), Some(0));
    let key_before = std::fs::read(home.join("identity").join("node_key")).expect("key");
    let service_before = std::fs::read(home.join("services").join("web.toml")).expect("service");
    let db_before = std::fs::read(home.join("data").join("nexcab.sqlite")).expect("db");

    // The gateway address is rejected before any listener binds: hostnames,
    // missing ports, out-of-range ports, non-strings, IPv4-mapped IPv6 and
    // malformed TOML all fail startup with exit 1 and leave existing data.
    let invalid_configs = [
        "[daemon]\ngateway = \"localhost:5080\"\n",
        "[daemon]\ngateway = \"127.0.0.1\"\n",
        "[daemon]\ngateway = \"127.0.0.1:70000\"\n",
        "[daemon]\ngateway = 5080\n",
        "[daemon]\ngateway = \"[::ffff:127.0.0.1]:5080\"\n",
        "[daemon\nport = 5022\n",
    ];
    for invalid in invalid_configs {
        write_private_file(&home.join("config.toml"), invalid);
        let mut child = TestDaemon::spawn(runtime.path(), &home);
        let status = child
            .wait_exit_timeout(Duration::from_secs(5))
            .expect("invalid config exits");
        assert_eq!(status.code(), Some(1), "invalid config: {invalid:?}");
        let stderr = child.take_stderr();
        assert!(
            stderr.contains("config") || stderr.contains("gateway"),
            "unexpected stderr for {invalid:?}: {stderr}"
        );
        assert!(!admin_socket(runtime.path()).exists());
        assert_eq!(
            std::fs::read(home.join("config.toml")).expect("config unchanged"),
            invalid.as_bytes()
        );
        assert_eq!(
            std::fs::read(home.join("identity").join("node_key")).expect("key unchanged"),
            key_before
        );
        assert_eq!(
            std::fs::read(home.join("services").join("web.toml")).expect("service unchanged"),
            service_before
        );
        assert_eq!(
            std::fs::read(home.join("data").join("nexcab.sqlite")).expect("db unchanged"),
            db_before
        );
    }

    // Log failure (log path is a directory) fails startup cleanly.
    let log_fail_temp = setup_home(Some(&isolated_gateway_config()), &[]);
    let log_fail_home = log_fail_temp.path().join("home");
    std::fs::create_dir(log_fail_home.join("logs")).expect("create logs dir");
    std::fs::set_permissions(
        log_fail_home.join("logs"),
        std::os::unix::fs::PermissionsExt::from_mode(0o700),
    )
    .expect("logs perms");
    std::fs::create_dir(log_fail_home.join("logs").join("nexcabd.log"))
        .expect("create log directory");
    let mut child = TestDaemon::spawn(runtime.path(), &log_fail_home);
    let status = child
        .wait_exit_timeout(Duration::from_secs(5))
        .expect("log failure exits");
    assert_eq!(status.code(), Some(1));
    let stderr = child.take_stderr();
    assert!(stderr.contains("log"), "{stderr}");
    assert!(!admin_socket(runtime.path()).exists());

    // Restore valid config and confirm original data remains usable.
    write_private_file(&home.join("config.toml"), &valid_config);
    let daemon = TestDaemon::spawn_and_wait(runtime.path(), &home);
    let listed = run_cli(runtime.path(), &["service", "list"]);
    assert!(listed.status.success());
    let text = String::from_utf8_lossy(&listed.stdout);
    assert!(text.contains("group: web"), "{text}");
    let (status, _) = http_get(daemon.gateway_addr, "/api/web/x");
    assert_eq!(status, 200);
    let (exit, elapsed) = daemon.shutdown_with_signal(libc::SIGTERM);
    assert_eq!(exit.code(), Some(0));
    assert!(elapsed <= SHUTDOWN_BUDGET);
    assert_eq!(
        std::fs::read(home.join("identity").join("node_key")).expect("key"),
        key_before
    );
}

#[test]
fn gateway_port_bind_failure_cleans_own_handles_and_preserves_occupant_and_data() {
    let upstream_test = FixedUpstream::start(Duration::ZERO, "ok");
    let runtime = runtime_dir();
    let valid_config = isolated_gateway_config();
    let temp = setup_home(Some(&valid_config), &[]);
    let home = temp.path().join("home");
    // Seed existing identity/DB/service through one clean run.
    let seeded = TestDaemon::spawn_and_wait(runtime.path(), &home);
    let file = home.join("web.toml");
    write_private_file(&file, &service_toml("/web/", &upstream_test.url("/")));
    assert!(
        run_cli(runtime.path(), &["service", "add", file.to_str().unwrap()])
            .status
            .success()
    );
    let (exit, _) = seeded.shutdown_with_signal(libc::SIGTERM);
    assert_eq!(exit.code(), Some(0));
    let key_before = std::fs::read(home.join("identity").join("node_key")).expect("key");
    let service_before = std::fs::read(home.join("services").join("web.toml")).expect("service");
    let db_before = std::fs::read(home.join("data").join("nexcab.sqlite")).expect("db");

    // Occupy a fixed port with another service.
    let occupant = TcpListener::bind("127.0.0.1:0").expect("bind occupant");
    let occupied_addr = occupant.local_addr().expect("occupant addr");
    let node_port = free_port();
    let occupant_thread = thread::spawn(move || {
        if let Ok((mut stream, _)) = occupant.accept() {
            let _ = stream.write_all(b"occupant");
            let _ = stream.shutdown(Shutdown::Both);
        }
    });
    let fixed_config = format!(
        "[daemon]\nport = {node_port}\nlisten = [\"127.0.0.1\"]\nmode = \"passive\"\ngateway = \"{occupied_addr}\"\n"
    );
    write_private_file(&home.join("config.toml"), &fixed_config);
    let mut failing = TestDaemon::spawn(runtime.path(), &home);
    let status = failing
        .wait_exit_timeout(Duration::from_secs(5))
        .expect("bind failure exits");
    assert_eq!(status.code(), Some(1));
    let stderr = failing.take_stderr();
    assert!(stderr.contains("gateway listen failed"), "{stderr}");
    assert!(!admin_socket(runtime.path()).exists());

    // Existing occupant still serves and existing data/config are intact.
    let mut probe = TcpStream::connect(occupied_addr).expect("occupant still accepting");
    let mut occupant_data = String::new();
    probe
        .read_to_string(&mut occupant_data)
        .expect("read occupant");
    assert_eq!(occupant_data, "occupant");
    occupant_thread.join().expect("occupant thread");
    assert_eq!(
        std::fs::read_to_string(home.join("config.toml")).expect("config unchanged"),
        fixed_config
    );
    assert_eq!(
        std::fs::read(home.join("identity").join("node_key")).expect("key"),
        key_before
    );
    assert_eq!(
        std::fs::read(home.join("services").join("web.toml")).expect("service"),
        service_before
    );
    assert_eq!(
        std::fs::read(home.join("data").join("nexcab.sqlite")).expect("db"),
        db_before
    );

    // Fix config and restart with restored data.
    write_private_file(&home.join("config.toml"), &valid_config);
    let recovered = TestDaemon::spawn_and_wait(runtime.path(), &home);
    let listed = run_cli(runtime.path(), &["service", "list"]);
    assert!(listed.status.success());
    assert!(String::from_utf8_lossy(&listed.stdout).contains("group: web"));
    let (status, _) = http_get(recovered.gateway_addr, "/api/web/x");
    assert_eq!(status, 200);
    let (exit, _) = recovered.shutdown_with_signal(libc::SIGTERM);
    assert_eq!(exit.code(), Some(0));
}

#[test]
fn existing_admin_endpoint_failure_preserves_other_daemon_and_cleanup() {
    let runtime = runtime_dir();
    let home_a = setup_home(Some(&isolated_gateway_config()), &[]);
    let home_b = setup_home(Some(&isolated_gateway_config()), &[]);
    let path_a = home_a.path().join("home");
    let path_b = home_b.path().join("home");
    let daemon_a = TestDaemon::spawn_and_wait(runtime.path(), &path_a);
    let addr_a = daemon_a.gateway_addr;

    let mut daemon_b = TestDaemon::spawn(runtime.path(), &path_b);
    let status = daemon_b
        .wait_exit_timeout(Duration::from_secs(5))
        .expect("second daemon exits on admin endpoint conflict");
    assert_eq!(status.code(), Some(1));
    let stderr = daemon_b.take_stderr();
    assert!(
        stderr.contains("admin") || stderr.contains("endpoint"),
        "{stderr}"
    );
    // Original admin endpoint and daemon A gateway remain operational.
    assert!(admin_socket(runtime.path()).exists());
    cli_status(runtime.path());
    let (status, _) = http_get(addr_a, "/api/directory");
    assert_eq!(status, 200);

    // Stop A, then B can start with its preserved home/config.
    let (exit_a, elapsed_a) = daemon_a.shutdown_with_signal(libc::SIGTERM);
    assert_eq!(exit_a.code(), Some(0));
    assert!(elapsed_a <= SHUTDOWN_BUDGET);
    assert_port_bindable(addr_a);
    let daemon_b = {
        let mut started = TestDaemon::spawn(runtime.path(), &path_b);
        let addr = started.wait_ready();
        started.gateway_addr = addr;
        started
    };
    let (status, _) = http_get(daemon_b.gateway_addr, "/api/directory");
    assert_eq!(status, 200);
    let (exit_b, elapsed_b) = daemon_b.shutdown_with_signal(libc::SIGTERM);
    assert_eq!(exit_b.code(), Some(0));
    assert!(elapsed_b <= SHUTDOWN_BUDGET);
    assert_endpoint_released(&admin_socket(runtime.path()));
}

#[test]
fn shutdown_idle_keepalive_and_short_inflight_request_graceful() {
    let runtime = runtime_dir();
    let upstream = FixedUpstream::start(Duration::from_millis(60), "short");
    let temp = setup_home(
        Some(&isolated_gateway_config()),
        &[("slow", &service_toml("/slow/", &upstream.url("/")))],
    );
    let home = temp.path().join("home");
    let daemon = TestDaemon::spawn_and_wait(runtime.path(), &home);
    let addr = daemon.gateway_addr;

    // Idle keep-alive connection: first request completes, socket stays open;
    // SIGTERM must close it without reusing it for a new request.
    let mut keepalive = TcpStream::connect(addr).expect("connect keepalive");
    keepalive
        .write_all(b"GET /api/slow/x HTTP/1.1\r\nHost: t\r\nConnection: keep-alive\r\n\r\n")
        .expect("write keepalive request");
    keepalive.flush().expect("flush keepalive request");
    let response = read_http_response_with_length(&mut keepalive);
    assert!(response.starts_with("HTTP/1.1 200 OK"));
    assert!(response.ends_with("short"));
    let started = Instant::now();
    let sent = unsafe { libc::kill(daemon.pid as i32, libc::SIGTERM) };
    assert_eq!(sent, 0);
    assert!(read_shutdown_response(&mut keepalive, started, false).is_empty());
    let status = wait_child_exit(daemon, EXIT_TIMEOUT);
    let elapsed = started.elapsed();
    assert_eq!(status.code(), Some(0), "keepalive idle shutdown");
    assert!(elapsed <= SHUTDOWN_BUDGET, "shutdown took {elapsed:?}");
    eprintln!("keepalive idle shutdown elapsed {elapsed:?}");
    let log = std::fs::read_to_string(home.join("logs").join("nexcabd.log")).expect("log");
    assert!(!log.contains("gateway shutdown budget:"), "{log}");
    assert!(
        log.find("gateway listening:").expect("gateway log")
            < log
                .find("shutdown: closing storage and log")
                .expect("shutdown log")
    );
    assert_endpoint_released(&admin_socket(runtime.path()));
    assert_port_bindable(addr);

    // Short in-flight request completes within the 100 ms drain window.
    let runtime2 = runtime_dir();
    let upstream2 = FixedUpstream::start(Duration::from_millis(60), "short");
    let temp2 = setup_home(
        Some(&isolated_gateway_config()),
        &[("slow", &service_toml("/slow/", &upstream2.url("/")))],
    );
    let home2 = temp2.path().join("home");
    let daemon2 = TestDaemon::spawn_and_wait(runtime2.path(), &home2);
    let addr2 = daemon2.gateway_addr;
    let mut client = TcpStream::connect(addr2).expect("connect client");
    client
        .write_all(b"GET /api/slow/x HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n")
        .expect("write short request");
    client.flush().expect("flush short request");
    // Wait until upstream has read the request head, then signal while the
    // delayed response is still in flight.
    let deadline = Instant::now() + Duration::from_secs(2);
    while upstream2.last_target().is_none() && Instant::now() < deadline {
        thread::sleep(Duration::from_millis(2));
    }
    assert!(
        upstream2.last_target().is_some(),
        "upstream did not receive request"
    );
    let started2 = Instant::now();
    let sent2 = unsafe { libc::kill(daemon2.pid as i32, libc::SIGTERM) };
    assert_eq!(sent2, 0);
    let response_bytes = read_shutdown_response(&mut client, started2, false);
    let status2 = wait_child_exit(daemon2, EXIT_TIMEOUT);
    let elapsed2 = started2.elapsed();
    let response_text = String::from_utf8_lossy(&response_bytes);
    assert!(
        response_text.starts_with("HTTP/1.1 200 OK"),
        "{response_text}"
    );
    assert!(response_text.ends_with("short"), "{response_text}");
    assert_eq!(status2.code(), Some(0), "short inflight graceful shutdown");
    assert!(elapsed2 <= SHUTDOWN_BUDGET, "shutdown took {elapsed2:?}");
    eprintln!("short inflight shutdown elapsed {elapsed2:?}");
}

fn read_shutdown_response(client: &mut TcpStream, started: Instant, allow_reset: bool) -> Vec<u8> {
    let deadline = started + CLIENT_SHUTDOWN_BUDGET;
    let mut response = Vec::new();
    let mut chunk = [0; 1024];
    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        assert!(!remaining.is_zero(), "client connection survived shutdown");
        client
            .set_read_timeout(Some(remaining))
            .expect("set shutdown read timeout");
        match client.read(&mut chunk) {
            Ok(0) => break,
            Ok(read) => response.extend_from_slice(&chunk[..read]),
            Err(error) if allow_reset && error.kind() == std::io::ErrorKind::ConnectionReset => {
                break;
            }
            Err(error) => panic!("client did not disconnect during shutdown: {error}"),
        }
    }
    let elapsed = started.elapsed();
    assert!(
        elapsed <= CLIENT_SHUTDOWN_BUDGET,
        "client disconnect took {elapsed:?}"
    );
    response
}

fn wait_child_exit(mut daemon: TestDaemon, timeout: Duration) -> ExitStatus {
    let status = daemon
        .wait_exit_timeout(timeout)
        .expect("daemon should exit within timeout");
    let stderr = daemon.take_stderr();
    assert!(
        !stderr.contains("shutdown exceeded total budget"),
        "{stderr}"
    );
    status
}

fn read_http_response_with_length(stream: &mut TcpStream) -> String {
    stream
        .set_read_timeout(Some(Duration::from_secs(2)))
        .expect("timeout");
    let mut raw = Vec::new();
    let mut buf = [0u8; 1024];
    loop {
        if let Some(pos) = raw.windows(4).position(|window| window == b"\r\n\r\n") {
            let head = String::from_utf8_lossy(&raw[..pos]).into_owned();
            let length = head
                .lines()
                .find_map(|line| {
                    let (name, value) = line.split_once(':')?;
                    name.eq_ignore_ascii_case("content-length")
                        .then(|| value.trim().parse::<usize>().ok())?
                })
                .unwrap_or(0);
            if raw.len() >= pos + 4 + length {
                return String::from_utf8_lossy(&raw).into_owned();
            }
        }
        let read = stream.read(&mut buf).expect("read response");
        assert!(read > 0, "unexpected EOF");
        raw.extend_from_slice(&buf[..read]);
    }
}

struct StreamingUpstream {
    addr: SocketAddr,
    accepted: mpsc::Receiver<()>,
    closed: mpsc::Receiver<()>,
}

fn spawn_streaming_upstream() -> StreamingUpstream {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind streaming upstream");
    let addr = listener.local_addr().expect("streaming addr");
    let (accepted_tx, accepted_rx) = mpsc::channel();
    let (closed_tx, closed_rx) = mpsc::channel();
    thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else {
                break;
            };
            let accepted = accepted_tx.clone();
            let closed = closed_tx.clone();
            thread::spawn(move || {
                let mut head = Vec::new();
                let mut byte = [0u8; 1];
                while !head.windows(4).any(|window| window == b"\r\n\r\n") {
                    match stream.read(&mut byte) {
                        Ok(1) => head.push(byte[0]),
                        _ => return,
                    }
                }
                let _ = accepted.send(());
                if stream
                    .write_all(
                        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n",
                    )
                    .is_err()
                {
                    let _ = closed.send(());
                    return;
                }
                let _ = stream.flush();
                let payload = vec![b'x'; 4096];
                let size_line = format!("{:x}\r\n", payload.len());
                loop {
                    if stream.write_all(size_line.as_bytes()).is_err()
                        || stream.write_all(&payload).is_err()
                        || stream.write_all(b"\r\n").is_err()
                        || stream.flush().is_err()
                    {
                        let _ = closed.send(());
                        return;
                    }
                    thread::sleep(Duration::from_millis(10));
                }
            });
        }
    });
    StreamingUpstream {
        addr,
        accepted: accepted_rx,
        closed: closed_rx,
    }
}

struct SilentUpstream {
    addr: SocketAddr,
    accepted: mpsc::Receiver<usize>,
    closed: mpsc::Receiver<usize>,
}

fn spawn_silent_upstream() -> SilentUpstream {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind silent upstream");
    let addr = listener.local_addr().expect("silent addr");
    let (accepted_tx, accepted_rx) = mpsc::channel();
    let (closed_tx, closed_rx) = mpsc::channel();
    let next_id = Arc::new(AtomicUsize::new(0));
    thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else {
                break;
            };
            let id = next_id.fetch_add(1, Ordering::SeqCst);
            let accepted = accepted_tx.clone();
            let closed = closed_tx.clone();
            thread::spawn(move || {
                let mut head = Vec::new();
                let mut buf = [0u8; 1024];
                while !head.windows(4).any(|window| window == b"\r\n\r\n") {
                    match stream.read(&mut buf) {
                        Ok(0) | Err(_) => return,
                        Ok(read) => head.extend_from_slice(&buf[..read]),
                    }
                }
                let _ = accepted.send(id);
                let mut probe = [0u8; 1024];
                loop {
                    match stream.read(&mut probe) {
                        Ok(0) | Err(_) => {
                            let _ = closed.send(id);
                            break;
                        }
                        Ok(_) => {}
                    }
                }
            });
        }
    });
    SilentUpstream {
        addr,
        accepted: accepted_rx,
        closed: closed_rx,
    }
}

fn service_setup_with_upstream(
    addr: SocketAddr,
) -> (tempfile::TempDir, tempfile::TempDir, PathBuf) {
    let runtime = runtime_dir();
    let temp = setup_home(
        Some(&isolated_gateway_config()),
        &[("svc", &service_toml("/svc/", &format!("http://{addr}/")))],
    );
    let home = temp.path().join("home");
    (runtime, temp, home)
}

fn log_has_budget_diagnostic_before_shutdown(log: &str) -> bool {
    let Some(diag) = log.find("gateway shutdown budget:") else {
        return false;
    };
    let Some(admin_release) = log.find("shutdown: admin endpoint released") else {
        return false;
    };
    let Some(shutdown) = log.find("shutdown: closing storage and log") else {
        return false;
    };
    diag < admin_release && admin_release < shutdown
}

fn assert_shutdown_event_order(log: &str, expect_budget_diagnostic: bool) {
    let Some(sequence) = log.find("gateway shutdown sequence:") else {
        panic!("missing shutdown sequence event: {log}");
    };
    let Some(admin_release) = log.find("shutdown: admin endpoint released") else {
        panic!("missing admin endpoint release event: {log}");
    };
    let Some(shutdown) = log.find("shutdown: closing storage and log") else {
        panic!("missing storage/log close event: {log}");
    };
    assert!(
        sequence < admin_release,
        "sequence must precede admin release"
    );
    assert!(
        admin_release < shutdown,
        "admin release must precede storage/log close"
    );
    let end = log[sequence..]
        .find('\n')
        .map_or(log.len(), |offset| sequence + offset);
    let line = &log[sequence..end];
    assert!(line.contains("task_count_after_join=0"), "{line}");
    assert!(line.contains("runtime_dropped_at_t0=Some("), "{line}");
    assert!(line.contains("t0_to_join_returned="), "{line}");
    assert!(line.contains("listener_closed=Some("), "{line}");
    assert!(line.contains("tasks_collected=Some("), "{line}");
    if expect_budget_diagnostic {
        let diag = log
            .find("gateway shutdown budget:")
            .expect("budget diagnostic present");
        assert!(
            diag < admin_release,
            "diagnostic must precede admin release"
        );
        let line_end = log[diag..]
            .find('\n')
            .map_or(log.len(), |offset| diag + offset);
        let diag_line = &log[diag..line_end];
        assert!(diag_line.contains("first_cause="), "{diag_line}");
    }
}

#[test]
fn shutdown_long_stream_and_slow_upload_are_bounded_and_diagnosed() {
    // Long SSE-like stream: drain deadline aborts, reports diagnostic, exits nonzero.
    let upstream = spawn_streaming_upstream();
    let (runtime, _temp, home) = service_setup_with_upstream(upstream.addr);
    let daemon = TestDaemon::spawn_and_wait(runtime.path(), &home);
    let gateway_addr = daemon.gateway_addr;
    let mut client = TcpStream::connect(gateway_addr).expect("connect long stream");
    client
        .write_all(b"GET /api/svc/stream HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n")
        .expect("write stream request");
    client.flush().expect("flush stream request");
    let mut buf = [0u8; 1024];
    let read = client.read(&mut buf).expect("first stream bytes");
    assert!(read > 0, "stream must start before shutdown");
    upstream
        .accepted
        .recv_timeout(Duration::from_secs(2))
        .expect("upstream accepted");
    let started = Instant::now();
    let sent = unsafe { libc::kill(daemon.pid as i32, libc::SIGTERM) };
    assert_eq!(sent, 0);
    read_shutdown_response(&mut client, started, true);
    let status = wait_child_exit(daemon, EXIT_TIMEOUT);
    let elapsed = started.elapsed();
    assert_eq!(
        status.code(),
        Some(1),
        "aborted in-flight shutdown is non-success"
    );
    assert!(
        elapsed <= SHUTDOWN_BUDGET,
        "long stream shutdown took {elapsed:?}"
    );
    eprintln!("long stream shutdown elapsed {elapsed:?}");
    assert!(
        upstream.closed.recv_timeout(Duration::from_secs(2)).is_ok(),
        "streaming upstream connection must be released"
    );
    let log = std::fs::read_to_string(home.join("logs").join("nexcabd.log")).expect("log");
    assert!(
        log_has_budget_diagnostic_before_shutdown(&log),
        "missing ordered budget diagnostic: {log}"
    );
    assert!(log.contains("gateway shutdown budget:"));
    assert_shutdown_event_order(&log, true);
    assert_endpoint_released(&admin_socket(runtime.path()));
    assert_port_bindable(gateway_addr);

    // Slow upload: client keeps body incomplete; shutdown aborts and releases.
    let upstream = spawn_silent_upstream();
    let (runtime, _temp, home) = service_setup_with_upstream(upstream.addr);
    let daemon = TestDaemon::spawn_and_wait(runtime.path(), &home);
    let gateway_addr = daemon.gateway_addr;
    let mut client = TcpStream::connect(gateway_addr).expect("connect slow upload");
    client
        .write_all(b"POST /api/svc/upload HTTP/1.1\r\nHost: t\r\nContent-Length: 10485760\r\nConnection: close\r\n\r\npartial")
        .expect("write partial upload");
    client.flush().expect("flush partial upload");
    let _ = upstream
        .accepted
        .recv_timeout(Duration::from_secs(2))
        .expect("slow upload upstream accepted");
    let started = Instant::now();
    let sent = unsafe { libc::kill(daemon.pid as i32, libc::SIGINT) };
    assert_eq!(sent, 0);
    read_shutdown_response(&mut client, started, true);
    let status = wait_child_exit(daemon, EXIT_TIMEOUT);
    let elapsed = started.elapsed();
    assert_eq!(status.code(), Some(1));
    assert!(
        elapsed <= SHUTDOWN_BUDGET,
        "slow upload shutdown took {elapsed:?}"
    );
    eprintln!("slow upload shutdown elapsed {elapsed:?}");
    assert!(
        upstream.closed.recv_timeout(Duration::from_secs(2)).is_ok(),
        "slow upload upstream connection must be released"
    );
    let log = std::fs::read_to_string(home.join("logs").join("nexcabd.log")).expect("log");
    assert!(log_has_budget_diagnostic_before_shutdown(&log), "{log}");
    assert_shutdown_event_order(&log, true);
    assert_endpoint_released(&admin_socket(runtime.path()));
    assert_port_bindable(gateway_addr);
}

#[test]
fn shutdown_silent_upstream_and_concurrent_load_release_tasks_bounded_and_restart() {
    // Silent upstream, single request.
    let upstream = spawn_silent_upstream();
    let (runtime, _temp, home) = service_setup_with_upstream(upstream.addr);
    let daemon = TestDaemon::spawn_and_wait(runtime.path(), &home);
    let gateway_addr = daemon.gateway_addr;
    let mut client = TcpStream::connect(gateway_addr).expect("connect silent");
    client
        .write_all(b"GET /api/svc/silent HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n")
        .expect("write silent request");
    client.flush().expect("flush silent request");
    let _ = upstream
        .accepted
        .recv_timeout(Duration::from_secs(2))
        .expect("silent upstream accepted");
    let started = Instant::now();
    let sent = unsafe { libc::kill(daemon.pid as i32, libc::SIGTERM) };
    assert_eq!(sent, 0);
    read_shutdown_response(&mut client, started, true);
    let status = wait_child_exit(daemon, EXIT_TIMEOUT);
    let elapsed = started.elapsed();
    assert_eq!(status.code(), Some(1));
    assert!(
        elapsed <= SHUTDOWN_BUDGET,
        "silent shutdown took {elapsed:?}"
    );
    assert!(
        upstream.closed.recv_timeout(Duration::from_secs(2)).is_ok(),
        "silent upstream connection must be released"
    );
    let log = std::fs::read_to_string(home.join("logs").join("nexcabd.log")).expect("log");
    assert!(log_has_budget_diagnostic_before_shutdown(&log), "{log}");
    assert_shutdown_event_order(&log, true);
    assert_endpoint_released(&admin_socket(runtime.path()));
    assert_port_bindable(gateway_addr);

    // Same home/config restarts and serves after diagnosed non-success stop.
    let daemon = TestDaemon::spawn_and_wait(runtime.path(), &home);
    let (status, _) = http_get(daemon.gateway_addr, "/api/directory");
    assert_eq!(status, 200);
    let (exit, elapsed) = daemon.shutdown_with_signal(libc::SIGTERM);
    assert_eq!(exit.code(), Some(0));
    assert!(elapsed <= SHUTDOWN_BUDGET);

    // Concurrent load: many silent in-flight requests are all released.
    let upstream = spawn_silent_upstream();
    let (runtime, _temp, home) = service_setup_with_upstream(upstream.addr);
    let daemon = TestDaemon::spawn_and_wait(runtime.path(), &home);
    let gateway_addr = daemon.gateway_addr;
    let mut clients = Vec::new();
    for index in 0..64 {
        clients.push(thread::spawn(move || {
            let mut client = TcpStream::connect(gateway_addr).expect("connect concurrent");
            let request =
                format!("GET /api/svc/c{index} HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n");
            client
                .write_all(request.as_bytes())
                .expect("write concurrent request");
            client.flush().expect("flush concurrent request");
            client
        }));
    }
    let mut accepted_ids = Vec::new();
    for _ in 0..64 {
        accepted_ids.push(
            upstream
                .accepted
                .recv_timeout(Duration::from_secs(2))
                .expect("concurrent upstream accepted"),
        );
    }
    let clients: Vec<_> = clients
        .into_iter()
        .map(|client| client.join().expect("concurrent client sent request"))
        .collect();
    let started = Instant::now();
    let sent = unsafe { libc::kill(daemon.pid as i32, libc::SIGTERM) };
    assert_eq!(sent, 0);
    for mut client in clients {
        read_shutdown_response(&mut client, started, true);
    }
    let status = wait_child_exit(daemon, EXIT_TIMEOUT);
    let elapsed = started.elapsed();
    assert_eq!(status.code(), Some(1));
    assert!(
        elapsed <= SHUTDOWN_BUDGET,
        "concurrent shutdown took {elapsed:?}"
    );
    let mut closed_ids = Vec::new();
    for _ in 0..64 {
        closed_ids.push(
            upstream
                .closed
                .recv_timeout(Duration::from_secs(2))
                .expect("concurrent upstream closed"),
        );
    }
    accepted_ids.sort_unstable();
    closed_ids.sort_unstable();
    assert_eq!(accepted_ids, closed_ids);
    let log = std::fs::read_to_string(home.join("logs").join("nexcabd.log")).expect("log");
    assert!(log_has_budget_diagnostic_before_shutdown(&log), "{log}");
    assert_shutdown_event_order(&log, true);
    assert_endpoint_released(&admin_socket(runtime.path()));
    assert_port_bindable(gateway_addr);
}

#[test]
fn ipv6_loopback_gateway_uses_configured_port_when_available() {
    if TcpListener::bind("[::1]:0").is_err() {
        eprintln!("IPv6 loopback unavailable; skipping IPv6 listener test");
        return;
    }
    let runtime = runtime_dir();
    let node_port = free_port();
    let gateway_port = free_port_on("::1");
    let config = format!(
        "[daemon]\nport = {node_port}\nlisten = [\"127.0.0.1\"]\nmode = \"passive\"\ngateway = \"[::1]:{gateway_port}\"\n"
    );
    let temp = setup_home(Some(&config), &[]);
    let home = temp.path().join("home");
    let daemon = TestDaemon::spawn_and_wait(runtime.path(), &home);
    assert_eq!(
        daemon.gateway_addr.to_string(),
        format!("[::1]:{gateway_port}")
    );
    let addr = daemon.gateway_addr;
    let (status, _) = http_get(addr, "/api/directory");
    assert_eq!(status, 200);
    let (exit, elapsed) = daemon.shutdown_with_signal(libc::SIGTERM);
    assert_eq!(exit.code(), Some(0));
    assert!(elapsed <= SHUTDOWN_BUDGET);
    assert_port_bindable(addr);
}
