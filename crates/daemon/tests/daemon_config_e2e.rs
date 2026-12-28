//! End-to-end tests for the unified `[daemon]` configuration schema:
//! fresh-install template and defaults, dual-stack SSH listeners, explicit
//! bind failure cleanup, legacy upgrade behavior, active/passive peer
//! reconnection from persisted enrollment addresses, gateway exposure
//! warning, and TCP port pool boundaries.

#![cfg(unix)]

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use nexcab_client::{AdminClient, AdminError};
use nexcab_daemon::config::DAEMON_CONFIG_TEMPLATE;
use nexcab_daemon::identity::Identity;
use nexcab_platform::AdminEndpoint;
use nexcab_protocol::admin::{AdminErrorCode, NodeConnectionState, NodeOfflineReason};
use nexcab_transport::public_key_fingerprint;
use rusqlite::{Connection, OpenFlags, OptionalExtension};

/// Serializes the daemon lifecycle cases in this binary so the fixed shutdown
/// budget assertions are not measured under concurrent process load.
static SERIAL: std::sync::Mutex<()> = std::sync::Mutex::new(());

fn serial() -> std::sync::MutexGuard<'static, ()> {
    SERIAL
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

const STARTUP_TIMEOUT: Duration = Duration::from_secs(10);
const EXIT_TIMEOUT: Duration = Duration::from_secs(10);
const LOG_WAIT_TIMEOUT: Duration = Duration::from_secs(10);

const OLD_PLACEHOLDER: &str = "# NexCab static runtime configuration.\n# Created on first start. Static parameters are added by later tasks.\n";

fn endpoint_for(runtime_dir: &Path) -> AdminEndpoint {
    AdminEndpoint::from_path(runtime_dir.join("nexcab").join("admin.sock"))
}

fn free_port() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind ephemeral port");
    listener.local_addr().expect("local addr").port()
}

fn ipv6_wildcard_available() -> bool {
    TcpListener::bind("[::]:0").is_ok()
}

fn ipv6_loopback_available() -> bool {
    TcpListener::bind("[::1]:0").is_ok()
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
    let deadline = Instant::now() + LOG_WAIT_TIMEOUT;
    loop {
        let log = read_log(home);
        if log.contains(needle) {
            return log;
        }
        assert!(
            Instant::now() < deadline,
            "log never contained {needle:?}: {log}"
        );
        thread::sleep(Duration::from_millis(10));
    }
}

fn wait_for_log_count(home: &Path, needle: &str, minimum: usize) -> String {
    let deadline = Instant::now() + LOG_WAIT_TIMEOUT;
    loop {
        let log = read_log(home);
        if log.matches(needle).count() >= minimum {
            return log;
        }
        assert!(
            Instant::now() < deadline,
            "log contained {needle:?} fewer than {minimum} times: {log}"
        );
        thread::sleep(Duration::from_millis(10));
    }
}

/// Waits for the daemon startup readiness boundary: both startup log flushes
/// completed, so a later SIGTERM is a normal runtime stop (exit 0) instead of
/// a startup cancellation (exit 1).
fn wait_ready(home: &Path) -> String {
    wait_for_log(home, "admin endpoint listening: ")
}

struct Daemon {
    child: Option<Child>,
    runtime_dir: PathBuf,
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
        }
    }

    fn endpoint(&self) -> AdminEndpoint {
        endpoint_for(&self.runtime_dir)
    }

    fn wait_for_socket(&mut self) {
        let endpoint = self.endpoint();
        let deadline = Instant::now() + STARTUP_TIMEOUT;
        loop {
            if endpoint.as_path().exists() {
                return;
            }
            if let Some(status) = self
                .child
                .as_mut()
                .expect("child")
                .try_wait()
                .expect("poll")
            {
                panic!("nexcabd exited before admin bind: {status}");
            }
            assert!(Instant::now() < deadline, "nexcabd admin socket timeout");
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
            assert!(Instant::now() < deadline, "nexcabd did not exit in time");
            thread::sleep(Duration::from_millis(10));
        }
    }

    fn take_stderr(&mut self) -> String {
        let Some(child) = self.child.as_mut() else {
            return String::new();
        };
        let mut text = String::new();
        if let Some(mut stderr) = child.stderr.take() {
            let _ = stderr.read_to_string(&mut text);
        }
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

fn connect(endpoint: &AdminEndpoint) -> AdminClient {
    AdminClient::connect(endpoint).expect("connect admin client")
}

fn http_get(addr: SocketAddr, path: &str) -> (u16, String) {
    let mut stream = TcpStream::connect(addr).expect("connect gateway");
    stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .expect("read timeout");
    write!(
        stream,
        "GET {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n"
    )
    .expect("write request");
    stream.flush().expect("flush request");
    let mut response = String::new();
    stream.read_to_string(&mut response).expect("read response");
    let status = response
        .lines()
        .next()
        .and_then(|line| line.split_whitespace().nth(1))
        .and_then(|code| code.parse::<u16>().ok())
        .unwrap_or_else(|| panic!("missing HTTP status line: {response:?}"));
    (status, response)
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

#[test]
fn fresh_install_writes_active_daemon_template_and_binds_default_dual_stack() {
    let _serial = serial();
    let temp = tempfile::tempdir().expect("tempdir");
    let home = temp.path().join("home");
    let runtime = temp.path().join("run");
    let mut daemon = Daemon::spawn(runtime, home.clone());
    daemon.wait_for_socket();

    let config = std::fs::read_to_string(home.join("config.toml")).expect("config.toml created");
    assert_eq!(config, DAEMON_CONFIG_TEMPLATE);
    assert!(config.contains("\n[daemon]\n"));
    for field in ["name", "port", "listen", "mode", "gateway", "tcp_pool"] {
        assert!(config.contains(&format!("# {field} = ")), "{field}");
        assert!(
            !config.contains(&format!("\n{field} = ")),
            "{field} must stay commented"
        );
    }

    let log = wait_for_log(&home, "gateway listening: http://127.0.0.1:5080");
    let _ = wait_ready(&home);
    assert!(
        log.contains("daemon name: "),
        "display-only name must be reported from the default system host name: {log}"
    );
    assert!(
        log.contains("node enrollment listening: 0.0.0.0:5022"),
        "default node listener must bind the IPv4 wildcard on 5022: {log}"
    );
    assert!(
        !log.contains("legacy configuration detected"),
        "fresh template must not report the legacy migration hint: {log}"
    );
    assert!(!log.contains("security warning"), "{log}");

    // Both families accept connections on the default port when available.
    TcpStream::connect_timeout(
        &"127.0.0.1:5022".parse().expect("addr"),
        Duration::from_secs(2),
    )
    .expect("IPv4 default listener accepts connections");
    if ipv6_wildcard_available() {
        let log = read_log(&home);
        assert!(
            log.contains("[::]:5022"),
            "dual-stack default must also bind the IPv6 wildcard: {log}"
        );
        TcpStream::connect_timeout(&"[::1]:5022".parse().expect("addr"), Duration::from_secs(2))
            .expect("IPv6 default listener accepts connections");
    }

    let status = connect(&daemon.endpoint()).status().expect("status");
    assert_eq!(status.schema_version, 1);
    let (code, _) = http_get("127.0.0.1:5080".parse().expect("addr"), "/api/directory");
    assert_eq!(code, 200);

    let stopped = daemon.stop();
    assert_eq!(exit_code(stopped), Some(0));
    assert!(
        TcpListener::bind("127.0.0.1:5022").is_ok(),
        "IPv4 default listener must be released after stop"
    );
    if ipv6_wildcard_available() {
        assert!(
            TcpListener::bind("[::1]:5022").is_ok(),
            "IPv6 default listener must be released after stop"
        );
    }
}

#[test]
fn explicit_ipv6_wildcard_listener_is_ipv6_only_and_independent() {
    let _serial = serial();
    if !ipv6_wildcard_available() {
        eprintln!("skipping: host has no IPv6 wildcard support");
        return;
    }
    let temp = tempfile::tempdir().expect("tempdir");
    let home = temp.path().join("home-v6");
    write_config(
        &home,
        "[daemon]\nport = 0\nlisten = [\"::\"]\ngateway = \"127.0.0.1:0\"\n",
    );
    let mut daemon = Daemon::spawn(temp.path().join("run-v6"), home.clone());
    daemon.wait_for_socket();
    let log = wait_for_log(&home, "node enrollment listening: [::]:");
    let port = log
        .lines()
        .find(|line| line.contains("node enrollment listening: [::]:"))
        .and_then(|line| line.split("node enrollment listening: [::]:").nth(1))
        .and_then(|rest| rest.split_whitespace().next())
        .and_then(|text| text.parse::<u16>().ok())
        .expect("IPv6 listener port in log");
    assert!(port > 0, "ephemeral port must be assigned: {log}");
    let _ = wait_ready(&home);

    TcpStream::connect_timeout(
        &format!("[::1]:{port}").parse().expect("addr"),
        Duration::from_secs(2),
    )
    .expect("IPv6 loopback reaches the IPv6-only listener");
    // An IPv6-only wildcard socket must not accept IPv4 connections.
    assert!(
        TcpStream::connect_timeout(
            &format!("127.0.0.1:{port}").parse().expect("addr"),
            Duration::from_millis(500),
        )
        .is_err(),
        "IPv6-only listener must reject IPv4 connections"
    );

    let stopped = daemon.stop();
    assert_eq!(exit_code(stopped), Some(0));
    assert!(TcpListener::bind(format!("[::1]:{port}")).is_ok());
    assert!(TcpListener::bind(format!("127.0.0.1:{port}")).is_ok());
}

#[test]
fn explicit_bind_conflict_errors_and_releases_partial_binds() {
    let _serial = serial();
    if !ipv6_loopback_available() {
        eprintln!("skipping: host has no IPv6 loopback support");
        return;
    }
    let temp = tempfile::tempdir().expect("tempdir");
    let home = temp.path().join("home-conflict");
    let occupant = TcpListener::bind("127.0.0.1:0").expect("occupy IPv4 port");
    let port = occupant.local_addr().expect("occupied addr").port();
    // ::1 binds first, then 127.0.0.1 fails with the occupied port.
    let config = format!(
        "[daemon]\nport = {port}\nlisten = [\"::1\", \"127.0.0.1\"]\ngateway = \"127.0.0.1:0\"\n"
    );
    write_config(&home, &config);
    let runtime = temp.path().join("run-conflict");
    let mut daemon = Daemon::spawn(runtime.clone(), home.clone());
    let status = daemon.wait_exit();
    assert_eq!(
        exit_code(status),
        Some(1),
        "bind conflict must fail startup"
    );
    let stderr = daemon.take_stderr();
    assert!(
        stderr.contains("node listener bind failed"),
        "bind failure must be explicit: {stderr}"
    );
    assert!(
        stderr.contains("127.0.0.1"),
        "bind failure must name the failing address: {stderr}"
    );
    assert!(
        !endpoint_for(&runtime).as_path().exists(),
        "failed startup must not leave the admin endpoint"
    );
    let log = read_log(&home);
    assert!(
        !log.contains("node enrollment listening"),
        "failed startup must not log listening: {log}"
    );
    assert_eq!(
        std::fs::read_to_string(home.join("config.toml")).expect("config unchanged"),
        config
    );
    assert!(
        TcpListener::bind(format!("[::1]:{port}")).is_ok(),
        "partially bound IPv6 socket must be closed on failure"
    );
    assert!(TcpListener::bind(format!("127.0.0.1:{port}")).is_err());

    drop(occupant);
    let mut restarted = Daemon::spawn(temp.path().join("run-recover"), home.clone());
    restarted.wait_for_socket();
    let log = wait_for_log(&home, &format!("node enrollment listening: [::1]:{port}"));
    assert!(log.contains(&format!("127.0.0.1:{port}")));
    let _ = wait_ready(&home);
    assert_eq!(
        connect(&restarted.endpoint())
            .status()
            .expect("status")
            .schema_version,
        1
    );
    let stopped = restarted.stop();
    assert_eq!(exit_code(stopped), Some(0));
    assert!(TcpListener::bind(format!("127.0.0.1:{port}")).is_ok());
}

#[test]
fn legacy_tables_keep_original_listener_and_report_migration_hint() {
    let _serial = serial();
    let temp = tempfile::tempdir().expect("tempdir");
    let home = temp.path().join("home-legacy");
    let port = free_port();
    let peer = "0123456789abcdef".repeat(4);
    // The `[gateway]` table is no longer a recognized schema; it is preserved
    // and ignored, so the gateway falls back to the current loopback default
    // while the legacy `[node]` listener and `[node.peers]` addresses survive.
    let config = format!(
        "[gateway]\nlisten = \"127.0.0.1:0\"\n[node]\nlisten = \"127.0.0.1:{port}\"\nmode = \"passive\"\n\n[node.peers]\n\"{peer}\" = [\"192.168.1.10:5022\"]\n"
    );
    write_config(&home, &config);
    let mut daemon = Daemon::spawn(temp.path().join("run-legacy"), home.clone());
    daemon.wait_for_socket();
    let log = wait_for_log(
        &home,
        &format!("node enrollment listening: 127.0.0.1:{port}"),
    );
    assert!(
        log.contains("WARN legacy configuration detected"),
        "legacy config must log the migration hint: {log}"
    );
    assert!(
        !log.contains("node enrollment listening: 0.0.0.0"),
        "legacy listener must not expand to the wildcard: {log}"
    );
    assert!(!log.contains("[::]:"), "{log}");
    assert!(!log.contains("security warning"), "{log}");
    let log = wait_ready(&home);
    assert!(log.contains("gateway listening: http://"));
    let gateway_addr = parse_gateway_addr(&log);
    assert!(gateway_addr.ip().is_loopback());

    let stopped = daemon.stop();
    assert_eq!(exit_code(stopped), Some(0));

    // The previous release placeholder also stays legacy and is never
    // overwritten on upgrade.
    let old_home = temp.path().join("home-old-placeholder");
    write_config(&old_home, OLD_PLACEHOLDER);
    let mut upgraded = Daemon::spawn(temp.path().join("run-old"), old_home.clone());
    upgraded.wait_for_socket();
    let _ = wait_ready(&old_home);
    let upgraded_log = wait_for_log(&old_home, "node enrollment listening: 127.0.0.1:");
    assert!(
        upgraded_log.contains("WARN legacy configuration detected"),
        "old placeholder must report the legacy migration hint: {upgraded_log}"
    );
    assert!(
        !upgraded_log.contains("node enrollment listening: 0.0.0.0"),
        "old placeholder must keep the loopback ephemeral listener: {upgraded_log}"
    );
    assert_eq!(
        std::fs::read_to_string(old_home.join("config.toml")).expect("legacy config"),
        OLD_PLACEHOLDER,
        "existing config files must never be overwritten"
    );
    let stopped = upgraded.stop();
    assert_eq!(exit_code(stopped), Some(0));
}

#[test]
fn legacy_ipv6_wildcard_node_listener_keeps_native_default_bind_semantics() {
    let _serial = serial();
    let Ok(native) = std::net::TcpListener::bind("[::]:0") else {
        eprintln!("skipping: host has no IPv6 wildcard support");
        return;
    };
    let native_port = native.local_addr().expect("native addr").port();
    let native_accepts_v4 = std::net::TcpStream::connect(("127.0.0.1", native_port)).is_ok();
    drop(native);

    let temp = tempfile::tempdir().expect("tempdir");
    let home = temp.path().join("home-legacy-v6");
    write_config(
        &home,
        "[gateway]\nlisten = \"127.0.0.1:0\"\n[node]\nlisten = \"[::]:0\"\n",
    );
    let mut daemon = Daemon::spawn(temp.path().join("run-legacy-v6"), home.clone());
    daemon.wait_for_socket();
    let log = wait_for_log(&home, "node enrollment listening: [::]:");
    let port = log
        .lines()
        .find(|line| line.contains("node enrollment listening: [::]:"))
        .and_then(|line| line.split("node enrollment listening: [::]:").nth(1))
        .and_then(|rest| rest.split_whitespace().next())
        .and_then(|text| text.parse::<u16>().ok())
        .expect("legacy IPv6 listener port in log");
    assert!(
        log.contains("WARN legacy configuration detected"),
        "legacy config must still report the migration hint: {log}"
    );
    let _ = wait_ready(&home);
    TcpStream::connect_timeout(
        &format!("[::1]:{port}").parse().expect("addr"),
        Duration::from_secs(2),
    )
    .expect("IPv6 loopback reaches the legacy listener");
    let v4_ok = TcpStream::connect_timeout(
        &format!("127.0.0.1:{port}").parse().expect("addr"),
        Duration::from_millis(500),
    )
    .is_ok();
    assert_eq!(
        v4_ok, native_accepts_v4,
        "legacy IPv6 wildcard listener must keep the native OS default for IPv4-mapped connections"
    );
    let stopped = daemon.stop();
    assert_eq!(exit_code(stopped), Some(0));
    assert!(
        TcpListener::bind(format!("[::1]:{port}")).is_ok(),
        "legacy listener port must be released after stop"
    );
}

fn wait_peer_state(home: &Path, peer: &str, after: usize, state: &str) -> String {
    let prefix = format!("peer {peer} state=");
    let deadline = Instant::now() + Duration::from_secs(15);
    loop {
        let log = read_log(home);
        let latest = log
            .lines()
            .skip(after)
            .filter_map(|line| line.split_once(&prefix))
            .last();
        if let Some((_, fields)) = latest
            && fields.starts_with(state)
        {
            return fields.to_owned();
        }
        assert!(
            Instant::now() < deadline,
            "peer {peer} never reached {state}: {latest:?}"
        );
        thread::sleep(Duration::from_millis(20));
    }
}

fn assert_ready_peer(fields: &str, initiated: bool, address: &str) -> u64 {
    let has_field = |value: &str| fields.split_whitespace().any(|field| field == value);
    assert!(
        has_field(&format!("initiated_by_local={initiated}")),
        "{fields}"
    );
    assert!(has_field(&format!("address={address}")), "{fields}");
    fields
        .split_whitespace()
        .find_map(|field| field.strip_prefix("generation="))
        .expect("Ready generation")
        .parse()
        .expect("numeric Ready generation")
}

fn directory_version(home: &Path, sql: &str, owner: &str, timeout: Duration) -> Option<i64> {
    let connection = Connection::open_with_flags(
        home.join("data/nexcab.sqlite"),
        OpenFlags::SQLITE_OPEN_READ_ONLY,
    )
    .expect("open live directory database read-only");
    connection
        .busy_timeout(timeout)
        .expect("set directory read timeout");
    connection
        .query_row(sql, [owner], |row| row.get(0))
        .optional()
        .expect("read committed directory version")
}

fn publication_version(home: &Path, owner: &str) -> i64 {
    directory_version(
        home,
        "SELECT version FROM local_directory_publications WHERE node_id = ?1",
        owner,
        Duration::from_secs(5),
    )
    .expect("owner publication exists after daemon readiness")
}

fn wait_directory_watermark(home: &Path, owner: &str, version: i64) {
    let deadline = Instant::now() + Duration::from_secs(15);
    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        assert!(
            !remaining.is_zero(),
            "missing committed watermark {version} for {owner}"
        );
        let watermark = directory_version(
            home,
            "SELECT version FROM remote_directory_watermarks WHERE source_node_id = ?1",
            owner,
            remaining.min(Duration::from_secs(5)),
        );
        if let Some(observed) = watermark {
            assert!(
                observed <= version,
                "unexpected watermark {observed} for {owner}, expected {version}"
            );
            if observed == version {
                return;
            }
        }
        thread::sleep(Duration::from_millis(20));
    }
}

#[test]
fn active_passive_nodes_interoperate_via_enrollment_address_and_reconnect_after_restart() {
    let _serial = serial();
    let temp = tempfile::tempdir().expect("tempdir");
    let home_a = temp.path().join("home-a");
    let home_b = temp.path().join("home-b");
    let port_a = free_port();
    let port_b = free_port();
    let address_a = format!("127.0.0.1:{port_a}");
    let address_b = format!("127.0.0.1:{port_b}");
    write_config(
        &home_a,
        &format!(
            "[daemon]\nport = {port_a}\nlisten = [\"127.0.0.1\"]\nmode = \"passive\"\ngateway = \"127.0.0.1:0\"\n"
        ),
    );
    // Active applicant without any [node.peers]: the issuer address is reused
    // from the persisted enrollment operation.
    write_config(
        &home_b,
        &format!(
            "[daemon]\nport = {port_b}\nlisten = [\"127.0.0.1\"]\nmode = \"active\"\ngateway = \"127.0.0.1:0\"\n"
        ),
    );

    let mut daemon_a = Daemon::spawn(temp.path().join("run-a"), home_a.clone());
    let mut daemon_b = Daemon::spawn(temp.path().join("run-b"), home_b.clone());
    daemon_a.wait_for_socket();
    daemon_b.wait_for_socket();
    let _ = wait_ready(&home_a);
    let _ = wait_ready(&home_b);
    wait_for_log(&home_a, &format!("node enrollment listening: {address_a}"));
    wait_for_log(&home_b, &format!("node enrollment listening: {address_b}"));

    let node_a = connect(&daemon_a.endpoint()).status().expect("status a");
    let node_b = connect(&daemon_b.endpoint()).status().expect("status b");
    // A fresh node with no active relations lists no nodes.
    assert!(
        connect(&daemon_a.endpoint())
            .node_list()
            .expect("empty node list")
            .is_empty()
    );
    assert!(
        matches!(
            connect(&daemon_b.endpoint()).node_show(&node_a.node_id),
            Err(AdminError::ServerError {
                code: AdminErrorCode::NodeNotFound,
                ..
            })
        ),
        "an unenrolled node is reported as not found"
    );
    let identity_a = Identity::load_or_create(&home_a.join("identity")).expect("identity a");
    let pin_a = public_key_fingerprint(identity_a.keypair().public_key());
    let invite = connect(&daemon_a.endpoint())
        .invite("mutual", 60)
        .expect("invite");
    let linked = connect(&daemon_b.endpoint())
        .link(&address_a, &invite.token, &pin_a)
        .expect("link");
    assert_eq!(linked.state, "committed");

    let generation_a = assert_ready_peer(
        &wait_peer_state(&home_a, &node_b.node_id, 0, "ready "),
        false,
        "-",
    );
    assert_ready_peer(
        &wait_peer_state(&home_b, &node_a.node_id, 0, "ready "),
        true,
        &address_a,
    );
    let version_a = publication_version(&home_a, &node_a.node_id);
    let version_b = publication_version(&home_b, &node_b.node_id);
    wait_directory_watermark(&home_a, &node_b.node_id, version_b);
    wait_directory_watermark(&home_b, &node_a.node_id, version_a);

    let detail_b_on_a = connect(&daemon_a.endpoint())
        .node_show(&node_b.node_id)
        .expect("show b on a");
    assert_eq!(detail_b_on_a.state, NodeConnectionState::Online);
    assert_eq!(detail_b_on_a.node_id, node_b.node_id);
    assert_eq!(detail_b_on_a.name, Some(node_b.node_id[..12].to_owned()));
    assert_eq!(detail_b_on_a.offline_reason, None);
    let listed_on_a = connect(&daemon_a.endpoint()).node_list().expect("list a");
    assert_eq!(listed_on_a.len(), 1);
    assert_eq!(listed_on_a[0].node_id, node_b.node_id);
    assert_eq!(listed_on_a[0].state, NodeConnectionState::Online);
    assert_eq!(listed_on_a[0].offline_reason, None);

    let detail_a_on_b = connect(&daemon_b.endpoint())
        .node_show(&node_a.node_id)
        .expect("show a on b");
    assert_eq!(detail_a_on_b.node_id, node_a.node_id);
    assert_eq!(detail_a_on_b.state, NodeConnectionState::Online);
    assert_eq!(
        detail_a_on_b.name, None,
        "applicant side records no peer name"
    );
    assert_eq!(detail_a_on_b.offline_reason, None);
    let listed_on_b = connect(&daemon_b.endpoint()).node_list().expect("list b");
    assert_eq!(listed_on_b.len(), 1);
    assert_eq!(listed_on_b[0].node_id, node_a.node_id);
    assert_eq!(listed_on_b[0].state, NodeConnectionState::Online);
    assert_eq!(listed_on_b[0].offline_reason, None);

    // Restart the active node: it reconnects using only persisted enrollment
    // state (the new config has no node.peers entry).
    let before_stop_a = read_log(&home_a).lines().count();
    let old_endpoint_b = daemon_b.endpoint();
    let stopped = daemon_b.stop();
    assert_eq!(exit_code(stopped), Some(0));
    assert!(!old_endpoint_b.as_path().exists());
    wait_peer_state(&home_a, &node_b.node_id, before_stop_a, "offline:");
    let offline_nodes = connect(&daemon_a.endpoint())
        .node_list()
        .expect("list a after b stopped");
    assert_eq!(offline_nodes.len(), 1);
    let offline_on_a = &offline_nodes[0];
    assert_eq!(offline_on_a.state, NodeConnectionState::Offline);
    assert_eq!(offline_on_a.node_id, node_b.node_id);
    assert!(
        matches!(
            offline_on_a.offline_reason,
            Some(
                NodeOfflineReason::SessionClosed
                    | NodeOfflineReason::DialFailed
                    | NodeOfflineReason::HandshakeFailed
                    | NodeOfflineReason::HeartbeatExpired
                    | NodeOfflineReason::PassiveOnly
            )
        ),
        "unexpected offline reason: {:?}",
        offline_on_a.offline_reason
    );
    let before_restart_a = read_log(&home_a).lines().count();
    let log_b = read_log(&home_b);
    let before_restart_b = log_b.lines().count();
    let startup_marker = "admin endpoint listening: ";
    let previous_startups = log_b.matches(startup_marker).count();
    let mut restarted_b = Daemon::spawn(temp.path().join("run-b2"), home_b.clone());
    restarted_b.wait_for_socket();
    wait_for_log_count(&home_b, startup_marker, previous_startups + 1);
    let endpoint_b = restarted_b.endpoint();
    assert_ne!(endpoint_b.as_path(), old_endpoint_b.as_path());
    let status_b = connect(&endpoint_b)
        .status()
        .expect("status b after restart");
    assert_eq!(status_b.node_id, node_b.node_id);
    assert_eq!(status_b.schema_version, node_b.schema_version);
    assert_ready_peer(
        &wait_peer_state(&home_b, &node_a.node_id, before_restart_b, "ready "),
        true,
        &address_a,
    );
    let new_generation_a = assert_ready_peer(
        &wait_peer_state(&home_a, &node_b.node_id, before_restart_a, "ready "),
        false,
        "-",
    );
    assert!(new_generation_a > generation_a);
    let new_version_b = publication_version(&home_b, &node_b.node_id);
    assert!(new_version_b > version_b);
    wait_directory_watermark(&home_a, &node_b.node_id, new_version_b);

    let recovered_on_a = connect(&daemon_a.endpoint())
        .node_show(&node_b.node_id)
        .expect("show b after restart");
    assert_eq!(recovered_on_a.node_id, node_b.node_id);
    assert_eq!(recovered_on_a.name, detail_b_on_a.name);
    assert_eq!(recovered_on_a.state, NodeConnectionState::Online);
    assert_eq!(recovered_on_a.offline_reason, None);
    let listed_after_recovery = connect(&daemon_a.endpoint()).node_list().expect("list a");
    assert_eq!(listed_after_recovery.len(), 1);
    assert_eq!(listed_after_recovery[0].node_id, node_b.node_id);
    assert_eq!(listed_after_recovery[0].state, NodeConnectionState::Online);
    assert_eq!(listed_after_recovery[0].offline_reason, None);

    // Revoking the last edge hides the peer from both diagnostics.
    let revoked = connect(&daemon_a.endpoint())
        .unlink(&node_b.node_id, None)
        .expect("unlink");
    assert_eq!(revoked.len(), 2);
    assert!(
        connect(&daemon_a.endpoint())
            .node_list()
            .expect("list after unlink")
            .is_empty(),
        "revoked peer must not be listed"
    );
    match connect(&daemon_a.endpoint()).node_show(&node_b.node_id) {
        Err(AdminError::ServerError { code, .. }) => {
            assert_eq!(code, AdminErrorCode::NodeNotFound);
        }
        other => panic!("revoked peer must be reported as not found: {other:?}"),
    }

    let stopped = daemon_a.stop();
    assert_eq!(exit_code(stopped), Some(0));
    let stopped = restarted_b.stop();
    assert_eq!(exit_code(stopped), Some(0));
}

#[test]
fn non_loopback_gateway_logs_security_warning_and_serves_http() {
    let _serial = serial();
    let temp = tempfile::tempdir().expect("tempdir");
    let home = temp.path().join("home-gateway");
    let port = free_port();
    write_config(
        &home,
        &format!("[daemon]\nport = 0\nlisten = [\"127.0.0.1\"]\ngateway = \"0.0.0.0:{port}\"\n"),
    );
    let mut daemon = Daemon::spawn(temp.path().join("run-gateway"), home.clone());
    daemon.wait_for_socket();
    let log = wait_for_log(&home, &format!("gateway listening: http://0.0.0.0:{port}"));
    let _ = wait_ready(&home);
    assert!(
        log.contains(&format!(
            "WARN security warning: HTTP gateway listens on non-loopback address 0.0.0.0:{port}"
        )),
        "non-loopback gateway must log a security warning: {log}"
    );
    assert!(
        log.contains(&format!("all local interfaces on port {port}")),
        "warning must describe the access scope: {log}"
    );
    assert!(
        log.contains("remote node services"),
        "warning must describe remote service exposure: {log}"
    );
    assert!(
        log.contains("firewall rules are not changed"),
        "warning must state that the firewall is unchanged: {log}"
    );
    let addr = format!("127.0.0.1:{port}").parse().expect("addr");
    let (code, _) = http_get(addr, "/api/directory");
    assert_eq!(code, 200, "non-loopback gateway must serve requests");
    let stopped = daemon.stop();
    assert_eq!(exit_code(stopped), Some(0));
}

#[test]
fn tcp_pool_accepts_closed_interval_bounds_and_rejects_invalid_daemon_configs() {
    let _serial = serial();
    let temp = tempfile::tempdir().expect("tempdir");
    let home = temp.path().join("home-pool");
    let pool_start = 50000;
    write_config(
        &home,
        &format!(
            "[daemon]\nport = 0\nlisten = [\"127.0.0.1\"]\ngateway = \"127.0.0.1:0\"\ntcp_pool = [{pool_start}, {pool_start}]\n"
        ),
    );
    let mut daemon = Daemon::spawn(temp.path().join("run-pool"), home.clone());
    daemon.wait_for_socket();
    let _ = wait_ready(&home);
    assert_eq!(
        connect(&daemon.endpoint())
            .status()
            .expect("status")
            .schema_version,
        1
    );
    assert!(
        TcpStream::connect_timeout(
            &format!("127.0.0.1:{pool_start}").parse().expect("addr"),
            Duration::from_millis(300),
        )
        .is_err(),
        "tcp_pool ports must not be allocated or listened on"
    );
    let stopped = daemon.stop();
    assert_eq!(exit_code(stopped), Some(0));

    let invalid_configs = [
        (
            "[daemon]\nport = 0\nlisten = [\"127.0.0.1\"]\ntcp_pool = [50999, 50000]\n",
            "start <= end",
        ),
        (
            "[daemon]\nport = 0\nlisten = [\"127.0.0.1\"]\ntcp_pool = [0, 50000]\n",
            "between 1 and 65535",
        ),
        (
            "[daemon]\nport = 0\nlisten = [\"127.0.0.1\"]\ntcp_pool = [50000, 65536]\n",
            "65536",
        ),
        (
            "[daemon]\nport = 0\nlisten = [\"127.0.0.1\"]\ntcp_pool = [50000]\n",
            "exactly two integers",
        ),
        (
            "[daemon]\nport = 0\nlisten = [\"127.0.0.1\"]\nextra = 1\n",
            "unknown field",
        ),
        (
            "[daemon]\nport = 0\nlisten = [\"127.0.0.1\"]\n\n[node]\nlisten = \"127.0.0.1:0\"\n",
            "cannot mix [daemon]",
        ),
    ];
    for (index, (config, expected)) in invalid_configs.iter().enumerate() {
        let invalid_home = temp.path().join(format!("home-invalid-{index}"));
        let runtime = temp.path().join(format!("run-invalid-{index}"));
        write_config(&invalid_home, config);
        let mut invalid = Daemon::spawn(runtime.clone(), invalid_home.clone());
        let status = invalid.wait_exit();
        assert_eq!(
            exit_code(status),
            Some(1),
            "invalid config must exit 1: {config:?}"
        );
        let stderr = invalid.take_stderr();
        assert!(
            stderr.contains(expected),
            "stderr for {config:?} must contain {expected:?}: {stderr}"
        );
        assert!(
            !endpoint_for(&runtime).as_path().exists(),
            "invalid config must not leave an admin endpoint: {config:?}"
        );
        assert_eq!(
            std::fs::read_to_string(invalid_home.join("config.toml")).expect("config unchanged"),
            *config
        );
    }
}
