use std::io::{Read, Write};
use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::process::{Command, ExitCode, Stdio};
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};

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
        if let Ok(log) = std::fs::read_to_string(log_path) {
            if let Some(addr) = parse_gateway_addr(&log, child.id()) {
                if admin_socket.exists() {
                    return addr;
                }
            }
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
        "[gateway]\nlisten = \"127.0.0.1:0\"\n",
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
