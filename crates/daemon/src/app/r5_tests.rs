use std::io::{Read, Write};
use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
use std::process::{Command, Stdio};
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};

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
        let parsed_pid: u32 = parts.next()?.strip_prefix("pid=")?.parse().ok()?;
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

fn wait_exit(child: &mut std::process::Child, timeout: Duration) -> std::process::ExitStatus {
    let deadline = Instant::now() + timeout;
    loop {
        if let Some(status) = child.try_wait().expect("poll child") {
            return status;
        }
        if Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            panic!("child exit timeout");
        }
        thread::sleep(Duration::from_millis(5));
    }
}

#[test]
fn shutdown_total_release_time_is_distinct_from_admin_release() {
    assert_eq!(
        released_ms("admin_released_at_t0=12ms released_at_t0=205.25ms"),
        205.25
    );
}

fn released_ms(line: &str) -> f64 {
    timing_ms(line, "released_at_t0=")
}

fn timing_ms(line: &str, key: &str) -> f64 {
    let value = line
        .split_ascii_whitespace()
        .find_map(|field| field.strip_prefix(key))
        .unwrap_or_else(|| panic!("missing {key} in {line}"));
    for (suffix, scale) in [
        ("ns", 0.000_001),
        ("µs", 0.001),
        ("ms", 1.0),
        ("s", 1_000.0),
    ] {
        if let Some(number) = value.strip_suffix(suffix) {
            return number.parse::<f64>().expect("duration") * scale;
        }
    }
    panic!("unknown duration: {value}");
}

fn storage_start_ms(line: &str) -> f64 {
    let started = timing_ms(line, "storage_started_at_t0=");
    assert!(started <= 200.0, "{line}");
    started
}

fn budget_line(stderr: &str) -> String {
    stderr
        .lines()
        .find(|line| line.contains("gateway shutdown budget:"))
        .unwrap_or_else(|| panic!("missing budget line: {stderr}"))
        .to_owned()
}

fn spawn_fault_child(
    home: &std::path::Path,
    runtime: &std::path::Path,
    log_path: &std::path::Path,
    admin_socket: &std::path::Path,
    fault: &str,
) -> (std::process::Child, std::net::SocketAddr) {
    let mut child = start_child(home, runtime, fault);
    let addr = wait_gateway_ready(log_path, admin_socket, &mut child);
    (child, addr)
}

fn start_child(
    home: &std::path::Path,
    runtime: &std::path::Path,
    fault: &str,
) -> std::process::Child {
    let exe = std::env::current_exe().expect("current exe");
    Command::new(exe)
        .arg("--exact")
        .arg("app::tests::r04_injection_child_driver")
        .arg("--nocapture")
        .env("XDG_RUNTIME_DIR", runtime)
        .env("CAB008_R04_CHILD_HOME", home)
        .env("CAB008_R04_FAULT", fault)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn child driver")
}

#[test]
fn shutdown_log_failure_keeps_the_startup_error_and_reports_cleanup() {
    let temp = tempfile::tempdir().expect("temp");
    let (home, runtime) = setup_home_fixture(&temp);
    let mut child = start_child(&home, &runtime, "first_log_flush,shutdown_sequence_log");
    let status = wait_exit(&mut child, Duration::from_secs(5));
    let mut stderr = String::new();
    child
        .stderr
        .take()
        .unwrap()
        .read_to_string(&mut stderr)
        .unwrap();
    assert_eq!(status.code(), Some(1), "{stderr}");
    assert!(
        stderr.contains("failed to flush gateway startup log"),
        "{stderr}"
    );
    let summary = budget_line(&stderr);
    assert!(
        summary.contains("first_cause=startup_failure "),
        "{summary}"
    );
    assert!(summary.contains("log_flush"), "{summary}");
    assert!(!runtime.join("nexcab/admin.sock").exists());
}

#[test]
fn probe_stop_delay_shutdown_stays_within_shared_deadline() {
    let temp = tempfile::tempdir().expect("temp");
    let home = temp.path().join("home");
    write_private_dir(&home);
    write_private_dir(&home.join("services"));
    let runtime = temp.path().join("run");
    write_private_dir(&runtime);
    write_private_file(
        &home.join("config.toml"),
        &crate::config::passive_test_config(),
    );
    let log_path = home.join("logs").join("nexcabd.log");
    let admin_socket = runtime.join("nexcab").join("admin.sock");

    let (mut child, gateway_addr) = spawn_fault_child(
        &home,
        &runtime,
        &log_path,
        &admin_socket,
        "probe_stop_delay",
    );
    let sent = unsafe { libc::kill(child.id() as i32, libc::SIGINT) };
    assert_eq!(sent, 0);
    let status = wait_exit(&mut child, Duration::from_secs(5));
    assert_eq!(
        status.code(),
        Some(1),
        "injected probe teardown must exit 1"
    );
    let mut stderr = String::new();
    if let Some(mut pipe) = child.stderr.take() {
        let _ = pipe.read_to_string(&mut stderr);
    }
    let budget = budget_line(&stderr);
    for expected in [
        "failures=cleanup,health_probe,threads_unjoined",
        "threads_unjoined=1",
        "unjoined_threads=health-probe",
        "cleanup_error=runtime shutdown failed: daemon health probe error",
    ] {
        assert!(
            budget.contains(expected),
            "missing {expected:?} in {budget}"
        );
    }
    storage_start_ms(&budget);
    assert!(!admin_socket.exists(), "admin endpoint released");
    let rebound = std::net::TcpListener::bind(gateway_addr).expect("gateway port rebindable");
    drop(rebound);
}

#[test]
fn probe_stop_delay_with_hanging_drain_stays_within_shared_deadline() {
    let temp = tempfile::tempdir().expect("temp");
    let home = temp.path().join("home");
    write_private_dir(&home);
    write_private_dir(&home.join("services"));
    let runtime = temp.path().join("run");
    write_private_dir(&runtime);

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
        &crate::config::passive_test_config(),
    );
    write_private_file(
        &home.join("services").join("svc.toml"),
        &format!(
            "[[entries]]\nid = \"e\"\nendpoint_type = \"http_path\"\nendpoint = \"/svc/\"\nupstream = \"http://{upstream_addr}/\"\n"
        ),
    );
    let log_path = home.join("logs").join("nexcabd.log");
    let admin_socket = runtime.join("nexcab").join("admin.sock");

    let (mut child, gateway_addr) = spawn_fault_child(
        &home,
        &runtime,
        &log_path,
        &admin_socket,
        "probe_stop_delay",
    );
    let mut client = std::net::TcpStream::connect(gateway_addr).expect("connect gateway");
    client
        .write_all(b"GET /api/svc/x HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n")
        .expect("write gateway request");
    client.flush().expect("flush gateway request");
    accepted_rx
        .recv_timeout(Duration::from_secs(3))
        .expect("upstream accepted active request");

    let sent = unsafe { libc::kill(child.id() as i32, libc::SIGINT) };
    assert_eq!(sent, 0);
    let status = wait_exit(&mut child, Duration::from_secs(5));
    assert_eq!(
        status.code(),
        Some(1),
        "injected probe teardown plus drain timeout must exit 1"
    );
    let mut stderr = String::new();
    if let Some(mut pipe) = child.stderr.take() {
        let _ = pipe.read_to_string(&mut stderr);
    }
    let budget = budget_line(&stderr);
    for expected in [
        "failures=drain_timeout,tasks_aborted,cleanup,health_probe,threads_unjoined",
        "threads_unjoined=1",
        "unjoined_threads=health-probe",
        "cleanup_error=runtime shutdown failed: daemon health probe error",
    ] {
        assert!(
            budget.contains(expected),
            "missing {expected:?} in {budget}"
        );
    }
    storage_start_ms(&budget);
    assert!(
        !stderr.contains("shutdown exceeded total budget"),
        "shared deadline must hold: {stderr}"
    );
    closed_rx
        .recv_timeout(Duration::from_secs(3))
        .expect("upstream connection closed");
    let mut tail = [0u8; 16];
    let _ = client.read(&mut tail);
    assert!(!admin_socket.exists(), "admin endpoint released");
    let rebound = std::net::TcpListener::bind(gateway_addr).expect("gateway port rebindable");
    drop(rebound);
}

fn setup_home_fixture(temp: &tempfile::TempDir) -> (std::path::PathBuf, std::path::PathBuf) {
    let home = temp.path().join("home");
    write_private_dir(&home);
    write_private_dir(&home.join("services"));
    let runtime = temp.path().join("run");
    write_private_dir(&runtime);
    write_private_file(
        &home.join("config.toml"),
        &crate::config::passive_test_config(),
    );
    (home, runtime)
}

#[test]
fn shutdown_log_failure_in_gateway_sequence() {
    assert_shutdown_log_failure(
        "shutdown_sequence_log",
        "gateway shutdown sequence:",
        "shutdown: admin endpoint released",
    );
}

#[test]
fn shutdown_log_failure_in_admin_release() {
    assert_shutdown_log_failure(
        "admin_release_log",
        "shutdown: admin endpoint released",
        "gateway shutdown sequence:",
    );
}

fn assert_shutdown_log_failure(fault: &str, missing: &str, retained: &str) {
    let temp = tempfile::tempdir().expect("temp");
    let (home, runtime) = setup_home_fixture(&temp);
    let log_path = home.join("logs").join("nexcabd.log");
    let admin_socket = runtime.join("nexcab").join("admin.sock");
    let (mut child, gateway_addr) =
        spawn_fault_child(&home, &runtime, &log_path, &admin_socket, fault);
    let endpoint = nexcab_platform::AdminEndpoint::from_path(admin_socket.clone());
    nexcab_client::AdminClient::connect(&endpoint)
        .expect("connect admin")
        .status()
        .expect("ready before shutdown");

    assert_eq!(unsafe { libc::kill(child.id() as i32, libc::SIGINT) }, 0);
    let status = wait_exit(&mut child, Duration::from_secs(3));
    let mut stderr = String::new();
    child
        .stderr
        .take()
        .unwrap()
        .read_to_string(&mut stderr)
        .unwrap();
    assert_eq!(status.code(), Some(1), "{fault}: {stderr}");
    let budget = budget_line(&stderr);
    assert!(
        budget.contains("first_cause=signal failures=log_flush "),
        "{budget}"
    );
    assert!(budget.contains("threads_unjoined=0 "), "{budget}");
    assert!(
        budget.contains("cleanup_error=none log_sync_incomplete=false"),
        "{budget}"
    );
    let log = std::fs::read_to_string(log_path).expect("shutdown log");
    assert!(!log.contains(missing), "{fault}: {log}");
    assert!(log.contains(retained), "{fault}: {log}");
    assert!(log.contains("shutdown: closing storage and log"), "{log}");
    assert!(!admin_socket.exists(), "admin endpoint released");
    std::net::TcpListener::bind(gateway_addr).expect("gateway port rebindable");
}

#[test]
fn slow_storage_close_finishes_cleanly_after_runtime_deadline() {
    let temp = tempfile::tempdir().expect("temp");
    let (home, runtime) = setup_home_fixture(&temp);
    let log_path = home.join("logs/nexcabd.log");
    let admin_socket = runtime.join("nexcab/admin.sock");
    let (mut child, gateway_addr) = spawn_fault_child(
        &home,
        &runtime,
        &log_path,
        &admin_socket,
        "storage_close_delay",
    );
    let endpoint = nexcab_platform::AdminEndpoint::from_path(admin_socket.clone());
    let mut client = nexcab_client::AdminClient::connect(&endpoint).expect("connect admin");
    client.invite("mutual", 600).expect("confirmed invite");
    client
        .node_alias_set(&"ab".repeat(32), "Edge.Lan")
        .expect("confirmed alias");
    drop(client);
    assert!(home.join("data/nexcab.sqlite-wal").is_file());
    assert!(home.join("data/nexcab.sqlite-shm").is_file());

    let sent = unsafe { libc::kill(child.id() as i32, libc::SIGTERM) };
    assert_eq!(sent, 0);
    let status = wait_exit(&mut child, Duration::from_millis(1_500));
    let mut stderr = String::new();
    child
        .stderr
        .take()
        .unwrap()
        .read_to_string(&mut stderr)
        .unwrap();
    assert_eq!(status.code(), Some(0), "{stderr}");
    assert!(!stderr.contains("gateway shutdown budget:"), "{stderr}");
    let timing = stderr
        .lines()
        .find(|line| line.contains("shutdown timing:"))
        .expect("timing");
    assert!(
        released_ms(timing) - storage_start_ms(timing) >= 350.0,
        "{timing}"
    );
    assert!(!admin_socket.exists(), "admin endpoint released");
    drop(std::net::TcpListener::bind(gateway_addr).expect("gateway port rebindable"));
    drop(
        nexcab_platform::paths::InstanceLock::acquire(&home.join("data/nexcab.lock"))
            .expect("released lock"),
    );
    for suffix in ["-journal", "-wal", "-shm"] {
        assert!(
            !home.join(format!("data/nexcab.sqlite{suffix}")).exists(),
            "{suffix}"
        );
    }
}

#[test]
fn late_runtime_release_remains_a_failure_after_storage_closes() {
    let temp = tempfile::tempdir().expect("temp");
    let (home, runtime) = setup_home_fixture(&temp);
    let log_path = home.join("logs/nexcabd.log");
    let admin_socket = runtime.join("nexcab/admin.sock");
    let (mut child, _) =
        spawn_fault_child(&home, &runtime, &log_path, &admin_socket, "release_delay");

    let sent = unsafe { libc::kill(child.id() as i32, libc::SIGTERM) };
    assert_eq!(sent, 0);
    let status = wait_exit(&mut child, Duration::from_millis(1_500));
    let mut stderr = String::new();
    child
        .stderr
        .take()
        .unwrap()
        .read_to_string(&mut stderr)
        .unwrap();
    assert_eq!(status.code(), Some(1), "{stderr}");
    let budget = budget_line(&stderr);
    assert!(budget.contains("failures=total_budget "), "{budget}");
    assert!(
        timing_ms(&budget, "storage_started_at_t0=") > 200.0,
        "{budget}"
    );
    assert!(
        stderr.contains("shutdown exceeded total budget"),
        "{stderr}"
    );
    assert!(!home.join("data/nexcab.sqlite-wal").exists());
    assert!(!home.join("data/nexcab.sqlite-shm").exists());
}

#[test]
fn storage_close_timeout_reports_unjoined_and_restart_reads_write() {
    let temp = tempfile::tempdir().expect("temp");
    let (home, runtime) = setup_home_fixture(&temp);
    let log_path = home.join("logs").join("nexcabd.log");
    let admin_socket = runtime.join("nexcab").join("admin.sock");

    let (mut child, gateway_addr) = spawn_fault_child(
        &home,
        &runtime,
        &log_path,
        &admin_socket,
        "storage_close_timeout",
    );
    let endpoint = nexcab_platform::AdminEndpoint::from_path(admin_socket.clone());
    let mut client = nexcab_client::AdminClient::connect(&endpoint).expect("connect admin");
    client
        .service_add(
            "svc",
            "name = \"Svc\"\nvisibility = \"shared\"\nenabled = true\n\n[[entries]]\nid = \"e\"\nendpoint_type = \"http_path\"\nendpoint = \"/svc/\"\nupstream = \"http://127.0.0.1:1/\"\n",
        )
        .expect("confirmed service add");
    drop(client);

    let sent_at = Instant::now();
    let sent = unsafe { libc::kill(child.id() as i32, libc::SIGTERM) };
    assert_eq!(sent, 0);
    while admin_socket.exists() && sent_at.elapsed() < Duration::from_millis(200) {
        thread::sleep(Duration::from_millis(1));
    }
    assert!(
        !admin_socket.exists(),
        "admin endpoint released before storage"
    );
    let lock_path = home.join("data/nexcab.lock");
    assert!(matches!(
        nexcab_platform::paths::InstanceLock::acquire(&lock_path),
        Err(nexcab_platform::paths::LockError::Busy(_))
    ));
    let remaining = Duration::from_secs(3).saturating_sub(sent_at.elapsed());
    let status = wait_exit(&mut child, remaining);
    assert_eq!(status.code(), Some(1), "slow storage close must exit 1");
    let mut stderr = String::new();
    if let Some(mut pipe) = child.stderr.take() {
        let _ = pipe.read_to_string(&mut stderr);
    }
    let budget = budget_line(&stderr);
    for expected in [
        "failures=cleanup,threads_unjoined,storage_close",
        "threads_unjoined=1",
        "unjoined_threads=storage-close",
        "cleanup_error=runtime shutdown failed: storage/log close did not complete within budget; logger sync_all incomplete",
        "log_sync_incomplete=true",
    ] {
        assert!(
            budget.contains(expected),
            "missing {expected:?} in {budget}"
        );
    }
    let storage_started = storage_start_ms(&budget);
    assert!(
        released_ms(&budget) - storage_started >= 2_000.0,
        "{budget}"
    );
    drop(nexcab_platform::paths::InstanceLock::acquire(&lock_path).expect("released lock"));
    assert!(home.join("data/nexcab.sqlite-wal").is_file());
    assert!(home.join("data/nexcab.sqlite-shm").is_file());
    assert!(
        !stderr.contains("shutdown exceeded total budget"),
        "shared deadline must hold: {stderr}"
    );
    assert!(!admin_socket.exists(), "admin endpoint released");
    let rebound = std::net::TcpListener::bind(gateway_addr).expect("gateway port rebindable");
    drop(rebound);

    // Confirmed SQLite write (directory publication) must be durable even
    // though the slow close worker was detached and the process exited.
    let db_path = home.join("data").join("nexcab.sqlite");
    let connection = rusqlite::Connection::open(&db_path).expect("open database after exit");
    let version: i64 = connection
        .query_row(
            "SELECT version FROM local_directory_publications LIMIT 1",
            [],
            |row| row.get(0),
        )
        .expect("persisted publication version");
    assert!(
        version >= 2,
        "confirmed service add publication must persist: {version}"
    );
    drop(connection);

    // Immediate restart on the same home must cleanly read back the
    // confirmed service and allocate a strictly higher publication version.
    let (mut restarted, new_addr) =
        spawn_fault_child(&home, &runtime, &log_path, &admin_socket, "");
    let endpoint = nexcab_platform::AdminEndpoint::from_path(admin_socket.clone());
    let mut client =
        nexcab_client::AdminClient::connect(&endpoint).expect("connect restarted admin");
    let list = client.service_list().expect("service list after restart");
    assert!(
        format!("{list:?}").contains("svc"),
        "restart must read back confirmed service: {list:?}"
    );
    drop(client);
    let log = std::fs::read_to_string(&log_path).expect("log after restart");
    assert!(
        log.contains(&format!("Published {{ version: {},", version + 1)),
        "restart must publish a higher version than persisted {version}: {log}"
    );
    let sent = unsafe { libc::kill(restarted.id() as i32, libc::SIGINT) };
    assert_eq!(sent, 0);
    let status = restarted.wait().expect("wait restarted");
    assert_eq!(status.code(), Some(0), "normal restart must exit 0");
    let log = std::fs::read_to_string(&log_path).expect("log after restart exit");
    assert!(
        log.contains("shutdown: closing storage and log"),
        "normal close must complete and log: {log}"
    );
    assert!(!admin_socket.exists(), "restart admin endpoint released");
    let rebound = std::net::TcpListener::bind(new_addr).expect("restart port rebindable");
    drop(rebound);
}

#[test]
fn storage_close_delay_preserves_hanging_drain_failure() {
    let temp = tempfile::tempdir().expect("temp");
    let (home, runtime) = setup_home_fixture(&temp);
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
        &home.join("services").join("svc.toml"),
        &format!(
            "[[entries]]\nid = \"e\"\nendpoint_type = \"http_path\"\nendpoint = \"/svc/\"\nupstream = \"http://{upstream_addr}/\"\n"
        ),
    );
    let log_path = home.join("logs").join("nexcabd.log");
    let admin_socket = runtime.join("nexcab").join("admin.sock");
    let (mut child, gateway_addr) = spawn_fault_child(
        &home,
        &runtime,
        &log_path,
        &admin_socket,
        "storage_close_delay",
    );
    let mut client = std::net::TcpStream::connect(gateway_addr).expect("connect gateway");
    client
        .write_all(b"GET /api/svc/x HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n")
        .expect("write gateway request");
    client.flush().expect("flush gateway request");
    accepted_rx
        .recv_timeout(Duration::from_secs(3))
        .expect("upstream accepted active request");
    let sent = unsafe { libc::kill(child.id() as i32, libc::SIGINT) };
    assert_eq!(sent, 0);
    let status = wait_exit(&mut child, Duration::from_millis(1_500));
    assert_eq!(
        status.code(),
        Some(1),
        "combined drain + storage delay must exit 1"
    );
    let mut stderr = String::new();
    if let Some(mut pipe) = child.stderr.take() {
        let _ = pipe.read_to_string(&mut stderr);
    }
    let budget = budget_line(&stderr);
    for expected in [
        "failures=drain_timeout,tasks_aborted",
        "threads_unjoined=0",
        "log_sync_incomplete=false",
    ] {
        assert!(
            budget.contains(expected),
            "missing {expected:?} in {budget}"
        );
    }
    assert!(
        released_ms(&budget) - storage_start_ms(&budget) >= 350.0,
        "{budget}"
    );
    assert!(!stderr.contains("shutdown exceeded total budget"));
    closed_rx
        .recv_timeout(Duration::from_secs(3))
        .expect("upstream connection closed");
    let mut tail = [0u8; 16];
    let _ = client.read(&mut tail);
    assert!(!admin_socket.exists(), "admin endpoint released");
    let rebound = std::net::TcpListener::bind(gateway_addr).expect("gateway port rebindable");
    drop(rebound);
}

#[test]
fn probe_and_storage_delays_accumulate_unjoined_threads_and_failures() {
    let temp = tempfile::tempdir().expect("temp");
    let (home, runtime) = setup_home_fixture(&temp);
    let log_path = home.join("logs").join("nexcabd.log");
    let admin_socket = runtime.join("nexcab").join("admin.sock");
    let (mut child, gateway_addr) = spawn_fault_child(
        &home,
        &runtime,
        &log_path,
        &admin_socket,
        "probe_stop_delay,storage_close_timeout",
    );
    let sent = unsafe { libc::kill(child.id() as i32, libc::SIGINT) };
    assert_eq!(sent, 0);
    let status = wait_exit(&mut child, Duration::from_secs(3));
    assert_eq!(status.code(), Some(1));
    let mut stderr = String::new();
    if let Some(mut pipe) = child.stderr.take() {
        let _ = pipe.read_to_string(&mut stderr);
    }
    let budget = budget_line(&stderr);
    for expected in [
        "failures=cleanup,health_probe,threads_unjoined,storage_close",
        "threads_unjoined=2",
        "unjoined_threads=health-probe,storage-close",
        "log_sync_incomplete=true",
    ] {
        assert!(
            budget.contains(expected),
            "missing {expected:?} in {budget}"
        );
    }
    assert!(
        released_ms(&budget) - storage_start_ms(&budget) >= 2_000.0,
        "{budget}"
    );
    assert!(!admin_socket.exists());
    let rebound = std::net::TcpListener::bind(gateway_addr).expect("port rebindable");
    drop(rebound);
}
