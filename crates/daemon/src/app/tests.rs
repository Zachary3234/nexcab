use std::io::{Read, Write};
use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode, Stdio};
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};

use nexcab_client::AdminClient;
use nexcab_platform::AdminEndpoint;
use nexcab_protocol::admin::DaemonStatus;
use rusqlite::Connection;

use crate::app::run_daemon;
use crate::app::test_hooks;

fn write_private_dir(path: &std::path::Path) {
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(path)
        .expect("private dir");
}

fn write_private_file(path: &std::path::Path, content: &str) {
    std::fs::write(path, content).expect("write file");
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).expect("file perms");
}

fn parse_gateway_addr(log: &str, pid: u32) -> Option<std::net::SocketAddr> {
    let marker = "gateway listening: http://";
    for line in log.lines() {
        let Some(index) = line.find(marker) else {
            continue;
        };
        let rest = &line[index + "gateway listening: ".len()..];
        let mut parts = rest.split_whitespace();
        let url = parts.next()?;
        let pid_token = parts.next()?;
        let parsed_pid: u32 = pid_token.strip_prefix("pid=")?.parse().ok()?;
        if parsed_pid != pid {
            continue;
        }
        return url.strip_prefix("http://")?.parse().ok();
    }
    None
}

fn wait_gateway_ready(
    log_path: &std::path::Path,
    admin_socket: &std::path::Path,
    child: &mut std::process::Child,
) -> std::net::SocketAddr {
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        if let Ok(log) = std::fs::read_to_string(log_path)
            && let Some(addr) = parse_gateway_addr(&log, child.id())
            && admin_socket.exists()
        {
            return addr;
        }
        if let Ok(Some(status)) = child.try_wait() {
            panic!("child exited before gateway ready: {status}");
        }
        assert!(Instant::now() < deadline, "gateway ready timeout");
        thread::sleep(Duration::from_millis(10));
    }
}

fn wait_file(path: &std::path::Path, timeout: Duration) {
    let deadline = Instant::now() + timeout;
    while !path.exists() {
        assert!(
            Instant::now() < deadline,
            "file barrier timeout: {}",
            path.display()
        );
        thread::sleep(Duration::from_millis(5));
    }
}

fn wait_exit(child: &mut std::process::Child, timeout: Duration) -> std::process::ExitStatus {
    let deadline = Instant::now() + timeout;
    loop {
        if let Some(status) = child.try_wait().expect("poll child") {
            return status;
        }
        assert!(Instant::now() < deadline, "child exit timeout");
        thread::sleep(Duration::from_millis(5));
    }
}

#[test]
fn r04_injection_child_driver() {
    let Ok(home) = std::env::var("CAB008_R04_CHILD_HOME") else {
        return;
    };
    let trigger = std::env::var_os("CAB008_R04_TRIGGER").map(PathBuf::from);
    let stage = std::env::var_os("CAB008_R04_STAGE").map(PathBuf::from);
    let fault = std::env::var("CAB008_R04_FAULT").unwrap_or_default();
    test_hooks::set_hooks(test_hooks::Hooks {
        trigger: if fault == "panic" { trigger } else { None },
        stage,
        barrier_stage: None,
        barrier_dir: None,
        fault: if fault.is_empty() {
            None
        } else {
            Some(fault.clone())
        },
    });
    let code = run_daemon(Some(PathBuf::from(home)));
    let success = code == ExitCode::SUCCESS;
    std::process::exit(if success { 0 } else { 1 });
}

#[test]
fn partial_reader_pool_failure_leaves_a_reopenable_database() {
    let temp = tempfile::tempdir().unwrap();
    let home = temp.path().join("home");
    let runtime = temp.path().join("runtime");
    write_private_dir(&home);
    write_private_dir(&runtime);
    write_private_file(
        &home.join("config.toml"),
        "[daemon]\nport = 0\nlisten = [\"127.0.0.1\"]\nmode = \"passive\"\ngateway = \"127.0.0.1:0\"\n",
    );
    let mut child = Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "app::tests::r04_injection_child_driver",
            "--nocapture",
        ])
        .env("XDG_RUNTIME_DIR", &runtime)
        .env("CAB008_R04_CHILD_HOME", &home)
        .env("CAB008_R04_FAULT", "second_reader")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let status = wait_exit(&mut child, Duration::from_secs(10));
    let mut error = String::new();
    child
        .stderr
        .take()
        .unwrap()
        .read_to_string(&mut error)
        .unwrap();
    assert_eq!(status.code(), Some(1), "{error}");
    assert!(error.contains("second reader unavailable"), "{error}");
    assert!(home.join("data/nexcab.sqlite").is_file());
    for suffix in ["-journal", "-wal", "-shm"] {
        assert!(
            !home
                .join(format!("data/nexcab.sqlite{suffix}"))
                .try_exists()
                .unwrap()
        );
    }
    let mut reopened = crate::runtime::DaemonRuntime::initialize(Some(&home)).unwrap();
    reopened.shutdown().unwrap();
}

#[test]
fn r04_blocked_admin_residual_frame_with_gateway_panic_exits_cleanly() {
    let temp = tempfile::tempdir().expect("temp");
    let home = temp.path().join("home");
    write_private_dir(&home);
    write_private_dir(&home.join("services"));
    let runtime = temp.path().join("run");
    write_private_dir(&runtime);

    // Silent upstream with active gateway request.
    let upstream = std::net::TcpListener::bind("127.0.0.1:0").expect("upstream");
    let upstream_addr = upstream.local_addr().expect("upstream addr");
    let (accepted_tx, accepted_rx) = mpsc::channel();
    let (closed_tx, closed_rx) = mpsc::channel();
    thread::spawn(move || {
        if let Ok((mut stream, _)) = upstream.accept() {
            let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
            let mut buf = [0u8; 1024];
            match stream.read(&mut buf) {
                Ok(read) if read > 0 => {
                    let _ = accepted_tx.send(());
                }
                _ => return,
            }
            loop {
                match stream.read(&mut buf) {
                    Ok(0) | Err(_) => {
                        let _ = closed_tx.send(());
                        break;
                    }
                    Ok(_) => {}
                }
            }
        }
    });
    write_private_file(
        &home.join("config.toml"),
        "[daemon]\nport = 0\nlisten = [\"127.0.0.1\"]\nmode = \"passive\"\ngateway = \"127.0.0.1:0\"\n",
    );
    write_private_file(
        &home.join("services").join("svc.toml"),
        &format!(
            "[[entries]]\nid = \"e\"\nendpoint_type = \"http_path\"\nendpoint = \"/svc/\"\nupstream = \"http://{upstream_addr}/\"\n"
        ),
    );
    let trigger = temp.path().join("trigger");
    let stage = temp.path().join("stage");
    let admin_socket = runtime.join("nexcab").join("admin.sock");
    let log_path = home.join("logs").join("nexcabd.log");
    let exe = std::env::current_exe().expect("current exe");
    let mut child = Command::new(exe)
        .arg("--exact")
        .arg("app::tests::r04_injection_child_driver")
        .arg("--nocapture")
        .env("XDG_RUNTIME_DIR", &runtime)
        .env("CAB008_R04_CHILD_HOME", &home)
        .env("CAB008_R04_FAULT", "panic")
        .env("CAB008_R04_TRIGGER", &trigger)
        .env("CAB008_R04_STAGE", &stage)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn child driver");
    let gateway_addr = wait_gateway_ready(&log_path, &admin_socket, &mut child);

    let mut gateway_client = std::net::TcpStream::connect(gateway_addr).expect("connect gateway");
    gateway_client
        .write_all(b"GET /api/svc/x HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n")
        .expect("write gateway request");
    gateway_client.flush().expect("flush gateway request");
    accepted_rx
        .recv_timeout(Duration::from_secs(3))
        .expect("upstream accepted active request");

    // Block an admin connection on an incomplete frame (2 of 4 header bytes).
    let mut admin_client = UnixStream::connect(&admin_socket).expect("connect admin");
    admin_client
        .write_all(&[0u8, 0])
        .expect("write partial frame");
    admin_client.flush().expect("flush partial frame");
    wait_file(&stage, Duration::from_secs(3));

    // Trigger the gateway thread panic; no new admin bytes or signal are sent.
    std::fs::write(&trigger, b"go").expect("trigger gateway panic");
    let status = wait_exit(&mut child, Duration::from_secs(5));
    assert_eq!(
        status.code(),
        Some(1),
        "panic combination must exit nonzero"
    );
    let mut stderr = String::new();
    if let Some(mut pipe) = child.stderr.take() {
        let _ = pipe.read_to_string(&mut stderr);
    }
    assert!(stderr.contains("gateway shutdown budget"), "{stderr}");
    closed_rx
        .recv_timeout(Duration::from_secs(3))
        .expect("upstream connection closed");
    let mut client_tail = [0u8; 16];
    let _ = gateway_client.read(&mut client_tail);
    let log = std::fs::read_to_string(&log_path).expect("log");
    assert!(log.contains("gateway shutdown budget:"), "{log}");
    let budget_line = log
        .lines()
        .find(|line| line.contains("gateway shutdown budget:"))
        .expect("budget line");
    assert!(
        budget_line.contains("first_cause=gateway_panic"),
        "{budget_line}"
    );
    assert!(
        budget_line.contains("task_count_after_join=0"),
        "{budget_line}"
    );
    let sequence = log
        .lines()
        .find(|line| line.contains("gateway shutdown sequence:"))
        .expect("sequence line");
    assert!(sequence.contains("task_count_after_join=0"), "{sequence}");
    assert!(
        sequence.contains("runtime_dropped_at_t0=Some("),
        "{sequence}"
    );
    let budget_pos = log.find("gateway shutdown budget:").unwrap();
    let seq_pos = log.find("gateway shutdown sequence:").unwrap();
    let admin_pos = log.find("shutdown: admin endpoint released").unwrap();
    let close_pos = log.find("shutdown: closing storage and log").unwrap();
    assert!(budget_pos < seq_pos && seq_pos < admin_pos && admin_pos < close_pos);
    drop(admin_client);
    assert!(!admin_socket.exists(), "owned admin endpoint released");
    let rebound = std::net::TcpListener::bind(gateway_addr).expect("gateway port rebindable");
    drop(rebound);

    // Same home restarts cleanly and serves /api/directory.
    let mut restarted = Command::new(std::env::current_exe().expect("current exe"))
        .arg("--exact")
        .arg("app::tests::r04_injection_child_driver")
        .arg("--nocapture")
        .env("XDG_RUNTIME_DIR", &runtime)
        .env("CAB008_R04_CHILD_HOME", &home)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("restart child");
    let new_addr = wait_gateway_ready(&log_path, &admin_socket, &mut restarted);
    let mut client = std::net::TcpStream::connect(new_addr).expect("connect restarted");
    client
        .write_all(b"GET /api/directory HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n")
        .expect("write directory request");
    client.flush().expect("flush directory request");
    let mut response = Vec::new();
    client.read_to_end(&mut response).expect("read directory");
    assert!(
        String::from_utf8_lossy(&response).starts_with("HTTP/1.1 200 OK"),
        "{}",
        String::from_utf8_lossy(&response)
    );
    let pid = restarted.id() as i32;
    let sent = unsafe { libc::kill(pid, libc::SIGTERM) };
    assert_eq!(sent, 0);
    let exit = wait_exit(&mut restarted, Duration::from_secs(3));
    assert_eq!(exit.code(), Some(0), "restarted daemon clean SIGTERM exit");
}

// ---------------------------------------------------------------------------
// Startup directory publication under an external SQLite write lock.
//
// The parent holds a `BEGIN IMMEDIATE` write lock on the daemon database
// through an independent connection and drives the real `run_daemon` through
// the child driver below. The single `ready_wait` barrier stage (after the
// admin/gateway binds, before the gateway handshake) makes the lock
// acquisition deterministic: the daemon cannot reach its startup publication
// before the parent holds the lock. Readiness is always proven by a
// successful status RPC plus the gateway startup log line, never by the
// socket file alone.
// ---------------------------------------------------------------------------

/// Barrier stage parked by the publication contention child driver.
const PUBLICATION_BARRIER_STAGE: &str = "ready_wait";

/// Writes the new-schema test config with parent-probed loopback ports so a
/// failed startup can be checked for released listeners without log parsing.
fn write_publication_test_config(home: &Path, node_port: u16, gateway_port: u16, pool_port: u16) {
    write_private_dir(home);
    write_private_dir(&home.join("services"));
    let config = format!(
        "[daemon]\nport = {node_port}\nlisten = [\"127.0.0.1\"]\ngateway = \"127.0.0.1:{gateway_port}\"\ntcp_pool = [{pool_port}, {pool_port}]\n"
    );
    write_private_file(&home.join("config.toml"), &config);
}

/// Probes a free loopback port by binding and releasing port 0.
fn probe_free_loopback_port() -> u16 {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("probe loopback port");
    listener.local_addr().expect("probe addr").port()
}

/// Child driver for the publication contention tests: runs the real
/// `run_daemon` with an optional single barrier stage so the parent can hold
/// an external SQLite write lock before the first publication attempt.
#[test]
fn startup_publication_child_driver() {
    let Ok(home) = std::env::var("CAB_PUB_CHILD_HOME") else {
        return;
    };
    test_hooks::set_hooks(test_hooks::Hooks {
        trigger: None,
        stage: None,
        barrier_stage: std::env::var("CAB_PUB_BARRIER_STAGE").ok(),
        barrier_dir: std::env::var_os("CAB_PUB_BARRIER_DIR").map(PathBuf::from),
        fault: None,
    });
    let code = run_daemon(Some(PathBuf::from(home)));
    std::process::exit(if code == ExitCode::SUCCESS { 0 } else { 1 });
}

fn spawn_publication_child(
    home: &Path,
    runtime_dir: &Path,
    barrier_dir: Option<&Path>,
) -> std::process::Child {
    let mut command = Command::new(std::env::current_exe().expect("current exe"));
    command
        .arg("--exact")
        .arg("app::tests::startup_publication_child_driver")
        .arg("--nocapture")
        .env("XDG_RUNTIME_DIR", runtime_dir)
        .env("CAB_PUB_CHILD_HOME", home)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped());
    if let Some(dir) = barrier_dir {
        command.env("CAB_PUB_BARRIER_DIR", dir);
        command.env("CAB_PUB_BARRIER_STAGE", PUBLICATION_BARRIER_STAGE);
    }
    command.spawn().expect("spawn publication child")
}

fn wait_barrier_ready(barrier_dir: &Path, child: &mut std::process::Child) {
    let ready = barrier_dir.join(format!("{PUBLICATION_BARRIER_STAGE}.ready"));
    let deadline = Instant::now() + Duration::from_secs(15);
    while !ready.exists() {
        if let Ok(Some(status)) = child.try_wait() {
            panic!("child exited before reaching the publication barrier: {status}");
        }
        assert!(
            Instant::now() < deadline,
            "publication barrier timeout: {}",
            ready.display()
        );
        thread::sleep(Duration::from_millis(5));
    }
}

fn release_barrier(barrier_dir: &Path) {
    std::fs::write(
        barrier_dir.join(format!("{PUBLICATION_BARRIER_STAGE}.release")),
        b"go",
    )
    .expect("release publication barrier");
}

fn publication_db_path(home: &Path) -> PathBuf {
    home.join("data").join("nexcab.sqlite")
}

/// Returns `(row_count, version_or_none)` for the owner publication table.
fn publication_state(db_path: &Path) -> (i64, Option<i64>) {
    let connection = Connection::open(db_path).expect("open publication db");
    let count: i64 = connection
        .query_row(
            "SELECT COUNT(*) FROM local_directory_publications",
            [],
            |row| row.get(0),
        )
        .expect("count publication rows");
    let version = connection
        .query_row(
            "SELECT version FROM local_directory_publications LIMIT 1",
            [],
            |row| row.get(0),
        )
        .ok();
    (count, version)
}

/// Readiness requires a successful status RPC and the gateway startup log
/// line for this child; the socket file alone is never proof of readiness.
fn wait_publication_ready(
    endpoint: &AdminEndpoint,
    log_path: &Path,
    child: &mut std::process::Child,
    timeout: Duration,
) -> DaemonStatus {
    let deadline = Instant::now() + timeout;
    loop {
        if let Ok(log) = std::fs::read_to_string(log_path)
            && parse_gateway_addr(&log, child.id()).is_some()
        {
            let mut client =
                AdminClient::connect(endpoint).expect("admin reachable after publication");
            let status = client.status().expect("status RPC after publication");
            return status;
        }
        if let Ok(Some(status)) = child.try_wait() {
            panic!("daemon exited before startup publication succeeded: {status}");
        }
        assert!(
            Instant::now() < deadline,
            "daemon readiness timeout after lock release"
        );
        thread::sleep(Duration::from_millis(10));
    }
}

fn send_sigterm(child: &mut std::process::Child) {
    let sent = unsafe { libc::kill(child.id() as i32, libc::SIGTERM) };
    assert_eq!(sent, 0, "SIGTERM delivery");
}

fn assert_port_released(port: u16) {
    let listener = std::net::TcpListener::bind(("127.0.0.1", port))
        .unwrap_or_else(|error| panic!("port {port} must be released after daemon exit: {error}"));
    drop(listener);
}

/// A transient external writer holds the database write lock for ~150 ms:
/// the daemon retries within its bounded budget, becomes ready, persists
/// exactly one higher publication row and exits cleanly on SIGTERM.
#[test]
fn startup_publication_short_external_lock_retries_and_publishes_once() {
    let temp = tempfile::tempdir().expect("temp");
    let home = temp.path().join("home");
    let runtime_dir = temp.path().join("run");
    let barrier_dir = temp.path().join("barrier");
    write_private_dir(&runtime_dir);
    write_private_dir(&barrier_dir);
    let node_port = probe_free_loopback_port();
    let gateway_port = probe_free_loopback_port();
    let pool_port = probe_free_loopback_port();
    write_publication_test_config(&home, node_port, gateway_port, pool_port);

    let log_path = home.join("logs").join("nexcabd.log");
    let admin_socket = runtime_dir.join("nexcab").join("admin.sock");
    let mut child = spawn_publication_child(&home, &runtime_dir, Some(&barrier_dir));

    // Deterministic ordering: the daemon parks at the barrier, the parent
    // acquires the write lock, then the daemon proceeds into publication.
    wait_barrier_ready(&barrier_dir, &mut child);
    let db_path = publication_db_path(&home);
    let lock = Connection::open(&db_path).expect("open external lock connection");
    lock.execute_batch("BEGIN IMMEDIATE")
        .expect("acquire external write lock");
    release_barrier(&barrier_dir);

    // A transient writer holds the lock for ~150 ms and releases it.
    thread::sleep(Duration::from_millis(150));
    lock.execute_batch("ROLLBACK")
        .expect("release external write lock");
    drop(lock);

    let endpoint = AdminEndpoint::from_path(admin_socket.clone());
    let status = wait_publication_ready(&endpoint, &log_path, &mut child, Duration::from_secs(10));
    assert_eq!(status.schema_version, 1);

    // Retries never advance the version more than once: exactly one row at
    // the fresh-home baseline + 1, and exactly one success log line.
    let (count, version) = publication_state(&db_path);
    assert_eq!(count, 1, "exactly one publication row after retries");
    assert_eq!(version, Some(1), "fresh-home baseline + 1");
    let log = std::fs::read_to_string(&log_path).expect("read log");
    assert_eq!(
        log.lines()
            .filter(|line| line.contains("directory published:"))
            .count(),
        1,
        "the publication success log is written exactly once"
    );
    assert!(
        log.contains(&format!("node enrollment listening: 127.0.0.1:{node_port}")),
        "node listener log must report the configured port: {log}"
    );

    send_sigterm(&mut child);
    let exit = wait_exit(&mut child, Duration::from_secs(3));
    assert_eq!(exit.code(), Some(0), "clean SIGTERM exit");
    assert!(!admin_socket.exists(), "admin endpoint removed on shutdown");
    assert_port_released(gateway_port);
    assert_port_released(node_port);
    assert_port_released(pool_port);
}

/// A sustained external writer blocks the bounded retry until its deadline:
/// startup fails with the contention diagnostic, every listener is released
/// and the persisted publication version is untouched; a restart on the same
/// home then publishes the baseline + 1 version.
#[test]
fn startup_publication_sustained_external_lock_fails_startup_and_cleans_listeners() {
    let temp = tempfile::tempdir().expect("temp");
    let home = temp.path().join("home");
    let runtime_dir = temp.path().join("run");
    let barrier_dir = temp.path().join("barrier");
    write_private_dir(&runtime_dir);
    write_private_dir(&barrier_dir);
    let node_port = probe_free_loopback_port();
    let gateway_port = probe_free_loopback_port();
    let pool_port = probe_free_loopback_port();
    write_publication_test_config(&home, node_port, gateway_port, pool_port);

    let log_path = home.join("logs").join("nexcabd.log");
    let admin_socket = runtime_dir.join("nexcab").join("admin.sock");
    let mut child = spawn_publication_child(&home, &runtime_dir, Some(&barrier_dir));
    wait_barrier_ready(&barrier_dir, &mut child);
    let db_path = publication_db_path(&home);
    let lock = Connection::open(&db_path).expect("open external lock connection");
    lock.execute_batch("BEGIN IMMEDIATE")
        .expect("acquire external write lock");
    let released_at = Instant::now();
    release_barrier(&barrier_dir);

    // The bounded retry waits out STARTUP_PUBLICATION_TIMEOUT (5 s) and the
    // shared startup-failure cleanup then releases every listener; the cap
    // below is the timeout plus a cleanup margin.
    let exit = wait_exit(&mut child, Duration::from_secs(7));
    let elapsed = released_at.elapsed();
    assert_eq!(exit.code(), Some(1), "sustained lock must fail startup");
    assert!(
        elapsed >= Duration::from_secs(3),
        "bounded retry must actually wait out the deadline: elapsed={elapsed:?}"
    );
    let mut stderr = String::new();
    if let Some(mut pipe) = child.stderr.take() {
        let _ = pipe.read_to_string(&mut stderr);
    }
    assert!(stderr.contains("startup failure"), "{stderr}");
    assert!(stderr.contains("database is locked"), "{stderr}");

    // Startup-failure cleanup: endpoint gone, every listener released, the
    // persisted publication version untouched (no row on a fresh home).
    assert!(
        !admin_socket.exists(),
        "admin endpoint removed on startup failure"
    );
    assert_port_released(gateway_port);
    assert_port_released(node_port);
    assert_port_released(pool_port);
    let (count, version) = publication_state(&db_path);
    assert_eq!(count, 0, "failed publication must not persist a row");
    assert_eq!(version, None);

    // After the lock releases, a restart on the same home publishes the
    // baseline + 1 version and serves normally.
    lock.execute_batch("ROLLBACK")
        .expect("release external write lock");
    drop(lock);
    let mut restarted = spawn_publication_child(&home, &runtime_dir, None);
    let endpoint = AdminEndpoint::from_path(admin_socket.clone());
    let status = wait_publication_ready(
        &endpoint,
        &log_path,
        &mut restarted,
        Duration::from_secs(10),
    );
    assert_eq!(status.schema_version, 1);
    let (count, version) = publication_state(&db_path);
    assert_eq!(count, 1, "restart persists exactly one publication row");
    assert_eq!(
        version,
        Some(1),
        "restart reaches the fresh-home baseline + 1"
    );
    send_sigterm(&mut restarted);
    let exit = wait_exit(&mut restarted, Duration::from_secs(3));
    assert_eq!(exit.code(), Some(0), "restarted daemon clean SIGTERM exit");
}

/// A stop observed while the bounded retry waits under a sustained lock
/// cancels startup through the shared cancellation path: the daemon exits 1
/// well inside the publication deadline, removes the endpoint, releases every
/// listener and persists nothing; a repeated stop neither hangs nor resets
/// the shared stop budget.
#[test]
fn startup_publication_stop_during_contention_wait_cancels_startup() {
    let temp = tempfile::tempdir().expect("temp");
    let home = temp.path().join("home");
    let runtime_dir = temp.path().join("run");
    let barrier_dir = temp.path().join("barrier");
    write_private_dir(&runtime_dir);
    write_private_dir(&barrier_dir);
    let node_port = probe_free_loopback_port();
    let gateway_port = probe_free_loopback_port();
    let pool_port = probe_free_loopback_port();
    write_publication_test_config(&home, node_port, gateway_port, pool_port);

    let admin_socket = runtime_dir.join("nexcab").join("admin.sock");
    let mut child = spawn_publication_child(&home, &runtime_dir, Some(&barrier_dir));
    wait_barrier_ready(&barrier_dir, &mut child);
    let db_path = publication_db_path(&home);
    let lock = Connection::open(&db_path).expect("open external lock connection");
    lock.execute_batch("BEGIN IMMEDIATE")
        .expect("acquire external write lock");
    release_barrier(&barrier_dir);

    // The lock was held before the barrier release, so the daemon's first
    // publication attempt deterministically fails with lock contention and it
    // enters the bounded retry wait; 300 ms is a generous margin over the
    // gateway handshake plus the first attempt.
    thread::sleep(Duration::from_millis(300));
    let sent_at = Instant::now();
    send_sigterm(&mut child);
    // A repeated stop while the cancellation cleanup runs must not hang or
    // reset the shared stop budget; it is delivered if still running and
    // dropped if the child already exited.
    thread::sleep(Duration::from_millis(50));
    let _ = unsafe { libc::kill(child.id() as i32, libc::SIGTERM) };

    let exit = wait_exit(&mut child, Duration::from_secs(2));
    let elapsed = sent_at.elapsed();
    assert_eq!(
        exit.code(),
        Some(1),
        "startup cancellation must exit nonzero"
    );
    assert!(
        elapsed < Duration::from_secs(2),
        "cancellation must complete well inside the 5 s publication deadline: elapsed={elapsed:?}"
    );
    let mut stderr = String::new();
    if let Some(mut pipe) = child.stderr.take() {
        let _ = pipe.read_to_string(&mut stderr);
    }
    assert!(stderr.contains("startup cancelled"), "{stderr}");

    assert!(
        !admin_socket.exists(),
        "admin endpoint removed on cancellation"
    );
    assert_port_released(gateway_port);
    assert_port_released(node_port);
    assert_port_released(pool_port);
    let (count, _version) = publication_state(&db_path);
    assert_eq!(count, 0, "cancelled publication must not persist a row");

    lock.execute_batch("ROLLBACK")
        .expect("release external write lock");
    drop(lock);
}
