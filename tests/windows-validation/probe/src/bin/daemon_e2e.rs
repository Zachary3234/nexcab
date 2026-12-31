//! Real-process end-to-end validation of nexcabd/nexcab on Windows.
//!
//! Runs only against the real binaries built from the verified source tree:
//! daemon start/stop, CLI exit codes, service registration conflicts and
//! reload recovery, H1/H2 HTTP gateway mapping on a live daemon, streaming,
//! reserved paths, error classification, SQLite/identity persistence across a
//! restart, duplicate endpoint conflict, and invalid config/port handling.

use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

struct Report {
    lines: Vec<String>,
    failed: usize,
}

impl Report {
    fn new() -> Self {
        Self {
            lines: Vec::new(),
            failed: 0,
        }
    }
    fn case(&mut self, name: &str, ok: bool, detail: &str) {
        if !ok {
            self.failed += 1;
        }
        let line = format!(
            "CASE {} {} {}",
            name,
            if ok { "PASS" } else { "FAIL" },
            detail.replace('\n', " | ")
        );
        println!("{line}");
        self.lines.push(line);
    }
    fn note(&mut self, text: &str) {
        println!("NOTE {text}");
        self.lines.push(format!("NOTE {text}"));
    }
}

struct Run {
    code: i32,
    stdout: String,
    stderr: String,
}

fn run(exe: &Path, args: &[&str]) -> Run {
    let output = Command::new(exe)
        .args(args)
        .stdin(Stdio::null())
        .output()
        .unwrap_or_else(|error| panic!("spawn {} failed: {error}", exe.display()));
    Run {
        code: output.status.code().unwrap_or(-1),
        stdout: String::from_utf8_lossy(&output.stdout).into_owned(),
        stderr: String::from_utf8_lossy(&output.stderr).into_owned(),
    }
}

fn write_file(path: &Path, content: &str) {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).expect("create parent");
    }
    std::fs::write(path, content).expect("write file");
}

fn hash_file(path: &Path) -> String {
    use std::process::Command as C;
    let out = C::new("powershell")
        .args([
            "-NoProfile",
            "-Command",
            &format!(
                "(Get-FileHash -Algorithm SHA256 -LiteralPath '{}').Hash.ToLower()",
                path.display()
            ),
        ])
        .output()
        .expect("hash");
    String::from_utf8_lossy(&out.stdout).trim().to_owned()
}

/// Creates a directory whose DACL is protected owner-only (like the daemon
/// creates for managed directories) so test homes are not rejected; used only
/// for fixture homes that must exist before the daemon starts.
fn private_dir(path: &Path) {
    std::fs::create_dir_all(path).expect("create fixture dir");
    let user = std::env::var("USERNAME").unwrap_or_else(|_| "administrator".to_owned());
    let grant = format!("{user}:(OI)(CI)F");
    let status = Command::new("icacls")
        .arg(path)
        .args(["/inheritance:r", "/grant:r", &grant])
        .output()
        .expect("run icacls");
    assert!(
        status.status.success(),
        "icacls failed for {}: {}",
        path.display(),
        String::from_utf8_lossy(&status.stdout)
    );
}

struct Upstream {
    addr: SocketAddr,
    records: Arc<Mutex<Vec<String>>>,
}

fn start_upstream() -> Upstream {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind upstream");
    let addr = listener.local_addr().expect("upstream addr");
    let records = Arc::new(Mutex::new(Vec::new()));
    let sink = records.clone();
    thread::spawn(move || {
        for incoming in listener.incoming() {
            let Ok(mut stream) = incoming else { break };
            let sink = sink.clone();
            thread::spawn(move || {
                let mut head = Vec::new();
                let mut byte = [0u8; 1];
                while !head.windows(4).any(|w| w == b"\r\n\r\n") {
                    match stream.read(&mut byte) {
                        Ok(0) | Err(_) => return,
                        Ok(_) => head.push(byte[0]),
                    }
                    if head.len() > 32 * 1024 {
                        return;
                    }
                }
                let text = String::from_utf8_lossy(&head).into_owned();
                let request_line = text.lines().next().unwrap_or("").to_owned();
                let target = request_line
                    .split_whitespace()
                    .nth(1)
                    .unwrap_or("")
                    .to_owned();
                sink.lock().unwrap().push(target.clone());
                if target.starts_with("/sse") {
                    let _ = stream.write_all(
                        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nContent-Type: text/event-stream\r\nConnection: close\r\n\r\n",
                    );
                    let first = b"data: first\n\n";
                    let _ = stream.write_all(format!("{:x}\r\n", first.len()).as_bytes());
                    let _ = stream.write_all(first);
                    let _ = stream.write_all(b"\r\n");
                    let _ = stream.flush();
                    thread::sleep(Duration::from_millis(900));
                    let second = b"data: second\n\n";
                    let _ = stream.write_all(format!("{:x}\r\n", second.len()).as_bytes());
                    let _ = stream.write_all(second);
                    let _ = stream.write_all(b"\r\n0\r\n\r\n");
                    let _ = stream.flush();
                } else {
                    let body = format!("ok:{target}");
                    let response = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        body.len(),
                        body
                    );
                    let _ = stream.write_all(response.as_bytes());
                    let _ = stream.flush();
                }
            });
        }
    });
    Upstream { addr, records }
}

struct HttpResponse {
    status: u16,
    headers: HashMap<String, String>,
    body: Vec<u8>,
    first_body_at: Option<Duration>,
    /// Time at which the complete byte marker (for example one full SSE event
    /// including its trailing blank line) had arrived in the body.
    first_event_at: Option<Duration>,
    total: Duration,
}

fn http_request(addr: SocketAddr, raw: &[u8]) -> HttpResponse {
    http_request_marked(addr, raw, None)
}

fn http_request_marked(addr: SocketAddr, raw: &[u8], marker: Option<&[u8]>) -> HttpResponse {
    let started = Instant::now();
    let mut stream = TcpStream::connect(addr).expect("connect gateway");
    stream.set_read_timeout(Some(Duration::from_secs(15))).ok();
    stream.write_all(raw).expect("write request");
    stream.flush().ok();
    let mut buffer = Vec::new();
    let mut chunk = [0u8; 4096];
    let mut header_end: Option<usize> = None;
    let mut first_body_at = None;
    let mut first_event_at: Option<Duration> = None;
    loop {
        match stream.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => {
                buffer.extend_from_slice(&chunk[..n]);
                if header_end.is_none() {
                    if let Some(pos) = buffer.windows(4).position(|w| w == b"\r\n\r\n") {
                        header_end = Some(pos + 4);
                    }
                }
                if first_body_at.is_none() {
                    if let Some(end) = header_end {
                        if buffer.len() > end {
                            first_body_at = Some(started.elapsed());
                        }
                    }
                }
                if let (Some(marker), None, Some(end)) = (marker, first_event_at, header_end) {
                    if buffer.len() >= end + marker.len()
                        && buffer[end..].windows(marker.len()).any(|window| window == marker)
                    {
                        first_event_at = Some(started.elapsed());
                    }
                }
            }
            Err(_) => break,
        }
    }
    let total = started.elapsed();
    let end = header_end.unwrap_or(buffer.len());
    let head_text = String::from_utf8_lossy(&buffer[..end]).into_owned();
    let mut lines = head_text.lines();
    let status_line = lines.next().unwrap_or("");
    let status: u16 = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|value| value.parse().ok())
        .unwrap_or(0);
    let mut headers = HashMap::new();
    for line in lines {
        if let Some((key, value)) = line.split_once(':') {
            headers.insert(key.trim().to_ascii_lowercase(), value.trim().to_owned());
        }
    }
    let body = buffer[end.min(buffer.len())..].to_vec();
    HttpResponse {
        status,
        headers,
        body,
        first_body_at,
        first_event_at,
        total,
    }
}

fn get(addr: SocketAddr, path: &str) -> HttpResponse {
    let raw = format!("GET {path} HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n");
    http_request(addr, raw.as_bytes())
}

fn spawn_daemon(bin_dir: &Path, home: &Path, stdout: &Path, stderr: &Path) -> Child {
    let out = std::fs::File::create(stdout).expect("stdout file");
    let err = std::fs::File::create(stderr).expect("stderr file");
    Command::new(bin_dir.join("nexcabd.exe"))
        .args(["--home", &home.to_string_lossy()])
        .stdin(Stdio::null())
        .stdout(Stdio::from(out))
        .stderr(Stdio::from(err))
        .spawn()
        .expect("spawn nexcabd")
}

fn read_log(home: &Path) -> String {
    std::fs::read_to_string(home.join("logs").join("nexcabd.log")).unwrap_or_default()
}

fn wait_for_startup(home: &Path, child: &mut Child, timeout: Duration) -> Result<(SocketAddr, String), String> {
    let deadline = Instant::now() + timeout;
    let pid_marker = format!("pid={}", child.id());
    loop {
        let log = read_log(home);
        let mut gateway = None;
        let mut admin = None;
        let mut seen_this_run = false;
        for line in log.lines() {
            if line.contains("gateway listening: http://") && line.contains(&pid_marker) {
                seen_this_run = true;
                if let Some(start) = line.find("gateway listening: http://") {
                    let rest = &line[start + "gateway listening: http://".len()..];
                    let end = rest.find(char::is_whitespace).unwrap_or(rest.len());
                    gateway = rest[..end].parse::<SocketAddr>().ok();
                }
            } else if seen_this_run && line.contains("admin endpoint listening: ") {
                admin = line
                    .split("admin endpoint listening: ")
                    .nth(1)
                    .map(|value| value.trim().to_owned());
            }
        }
        if let (Some(addr), Some(endpoint)) = (gateway, admin) {
            return Ok((addr, endpoint));
        }
        if let Ok(Some(status)) = child.try_wait() {
            return Err(format!(
                "daemon exited before startup ({status}); log={} stderr={}",
                log,
                std::fs::read_to_string(home.join("..").join("stderr.log")).unwrap_or_default()
            ));
        }
        if Instant::now() >= deadline {
            return Err(format!("daemon startup timeout; log tail={log}"));
        }
        thread::sleep(Duration::from_millis(50));
    }
}

fn pipe_exists(pipe_name: &str) -> bool {
    let out = Command::new("powershell")
        .args([
            "-NoProfile",
            "-Command",
            &format!(
                "if (Test-Path -LiteralPath '\\\\.\\pipe\\{pipe_name}') {{ 'yes' }} else {{ 'no' }}"
            ),
        ])
        .output()
        .expect("pipe check");
    String::from_utf8_lossy(&out.stdout).trim() == "yes"
}

fn kill(child: &mut Child) {
    let pid = child.id();
    let _ = Command::new("taskkill")
        .args(["/PID", &pid.to_string(), "/F"])
        .output();
    let _ = child.wait();
}

fn port_open(addr: SocketAddr) -> bool {
    TcpStream::connect_timeout(&addr, Duration::from_millis(500)).is_ok()
}

fn service_toml(name: &str, entries: &[(&str, &str, &str)]) -> String {
    let mut text = format!("name = \"{name}\"\nenabled = true\n");
    for (id, endpoint, upstream) in entries {
        text.push_str(&format!(
            "\n[[entries]]\nid = \"{id}\"\nendpoint_type = \"http_path\"\nendpoint = \"{endpoint}\"\nupstream = \"{upstream}\"\n"
        ));
    }
    text
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let mut work = PathBuf::from(r"C:\work");
    let mut bin_dir = PathBuf::from(r"C:\work\target\debug");
    let mut index = 1;
    while index + 1 < args.len() {
        match args[index].as_str() {
            "--work" => work = PathBuf::from(&args[index + 1]),
            "--bin-dir" => bin_dir = PathBuf::from(&args[index + 1]),
            _ => {}
        }
        index += 2;
    }
    let nexcab = bin_dir.join("nexcab.exe");
    let root = work.join("e2e-owner");
    std::fs::create_dir(&root).expect("exclusive e2e dir");
    let svc_dir = root.join("service-files");
    std::fs::create_dir_all(&svc_dir).expect("service files dir");

    let mut report = Report::new();
    let upstream = start_upstream();
    let up = upstream.addr;

    // Environment facts.
    let whoami = run(Path::new("whoami"), &["/user"]);
    let groups = run(Path::new("whoami"), &["/groups"]);
    report.note(&format!("whoami_user={}", whoami.stdout.trim()));
    report.note(&format!(
        "admin_group={}",
        groups.stdout.contains("S-1-5-32-544")
    ));
    let os = run(Path::new("cmd"), &["/c", "ver"]);
    report.note(&format!("os={}", os.stdout.trim()));

    // Binary hashes.
    for exe in ["nexcab.exe", "nexcabd.exe"] {
        let path = bin_dir.join(exe);
        let meta = std::fs::metadata(&path).expect("binary exists");
        report.note(&format!(
            "binary {exe} bytes={} sha256={}",
            meta.len(),
            hash_file(&path)
        ));
    }

    // ---- Daemon start, status, CLI exit codes ----
    // The home directory is intentionally not created here: the daemon creates
    // it with a protected owner-only DACL (default gateway 127.0.0.1:5080,
    // default SSH node listener port 5022).
    let home = root.join("home");
    let mut child = spawn_daemon(
        &bin_dir,
        &home,
        &root.join("stdout.log"),
        &root.join("stderr.log"),
    );
    let pid = child.id();
    match wait_for_startup(&home, &mut child, Duration::from_secs(20)) {
        Ok((gateway, admin_endpoint)) => {
            report.case(
                "daemon_start_logs",
                admin_endpoint.contains(r"\\.\pipe\nexcab-admin-"),
                &format!("pid={pid} gateway=http://{gateway} admin={admin_endpoint}"),
            );
            write_file(
                &root.join("state.txt"),
                &format!(
                    "PID={pid}\nGATEWAY=http://{gateway}\nADMIN={admin_endpoint}\nHOME={}\n",
                    home.display()
                ),
            );
            let pipe_name = admin_endpoint
                .rsplit('\\')
                .next()
                .unwrap_or("")
                .to_owned();
            report.case(
                "admin_pipe_visible_to_owner",
                pipe_exists(&pipe_name),
                &format!("pipe={pipe_name}"),
            );

            let status = run(&nexcab, &["status"]);
            let lines: Vec<&str> = status.stdout.lines().collect();
            let expected_software =
                format!("software_version: {}", nexcab_platform::SOFTWARE_VERSION);
            let status_ok = status.code == 0
                && lines.len() == 4
                && lines[0] == "daemon: running"
                && lines[1] == expected_software.as_str()
                && lines[2].starts_with("node_id: ")
                && lines[3] == "schema_version: 1";
            report.case(
                "cli_status_roundtrip",
                status_ok,
                &format!(
                    "exit={} stdout={:?} stderr={:?}",
                    status.code,
                    status.stdout.trim(),
                    status.stderr.trim()
                ),
            );
            let node_id = lines
                .get(2)
                .and_then(|line| line.strip_prefix("node_id: "))
                .unwrap_or("")
                .to_owned();

            let version = run(&nexcab, &["--version"]);
            report.case(
                "cli_version_exit_0",
                version.code == 0
                    && version.stdout.trim() == nexcab_platform::version_line("nexcab").as_str(),
                &format!("exit={} out={:?}", version.code, version.stdout.trim()),
            );
            let help = run(&nexcab, &["--help"]);
            report.case(
                "cli_help_exit_0",
                help.code == 0 && help.stdout.contains("Usage: nexcab status"),
                &format!("exit={} bytes={}", help.code, help.stdout.len()),
            );
            let usage = run(&nexcab, &["status", "extra"]);
            report.case(
                "cli_usage_error_exit_2",
                usage.code == 2,
                &format!("exit={} stderr={:?}", usage.code, usage.stderr.trim()),
            );

            // ---- H1: exact endpoint with path, four mapping cases ----
            let records_len = |records: &Arc<Mutex<Vec<String>>>| records.lock().unwrap().len();

            let exact = svc_dir.join("h1-exact.toml");
            write_file(
                &exact,
                &service_toml(
                    "Ollama exact",
                    &[(
                        "ollama-models",
                        "/ollama/v1/models",
                        &format!("http://{up}/v1/"),
                    )],
                ),
            );
            let add = run(&nexcab, &["service", "add", &exact.to_string_lossy()]);
            report.case(
                "h1_exact_add",
                add.code == 0 && add.stdout.contains("snapshot_version: 1"),
                &format!("exit={} out={:?} err={:?}", add.code, add.stdout.trim(), add.stderr.trim()),
            );
            let before = records_len(&upstream.records);
            let response = get(gateway, "/api/ollama/v1/models?k=1&k=2");
            let recorded = upstream.records.lock().unwrap().last().cloned().unwrap_or_default();
            report.case(
                "h1_case1_exact_with_path",
                response.status == 200
                    && recorded == "/v1/?k=1&k=2"
                    && response.body == b"ok:/v1/?k=1&k=2",
                &format!(
                    "status={} upstream_target={recorded:?} body={:?}",
                    response.status,
                    String::from_utf8_lossy(&response.body)
                ),
            );
            let sub = get(gateway, "/api/ollama/v1/models/extra");
            report.case(
                "h1_exact_subpath_404",
                sub.status == 404 && records_len(&upstream.records) == before + 1,
                &format!("status={} upstream_records={}", sub.status, records_len(&upstream.records)),
            );
            let _ = run(&nexcab, &["service", "remove", "h1-exact"]);

            let prefix = svc_dir.join("h1-prefix.toml");
            write_file(
                &prefix,
                &service_toml(
                    "Ollama prefix",
                    &[(
                        "ollama",
                        "/ollama/",
                        &format!("{up}"),
                    )],
                ),
            );
            let add = run(&nexcab, &["service", "add", &prefix.to_string_lossy()]);
            report.case("h1_prefix_add", add.code == 0, &format!("exit={} err={:?}", add.code, add.stderr.trim()));
            let response = get(gateway, "/api/ollama/v1/models?k=1&k=2");
            let recorded = upstream.records.lock().unwrap().last().cloned().unwrap_or_default();
            report.case(
                "h1_case2_prefix_no_path",
                response.status == 200 && recorded == "/ollama/v1/models?k=1&k=2",
                &format!("status={} upstream_target={recorded:?}", response.status),
            );
            write_file(
                &prefix,
                &service_toml(
                    "Ollama prefix",
                    &[(
                        "ollama",
                        "/ollama/",
                        &format!("http://{up}/"),
                    )],
                ),
            );
            let update = run(&nexcab, &["service", "add", &prefix.to_string_lossy()]);
            report.case("h1_prefix_update_root", update.code == 0, &format!("exit={} err={:?}", update.code, update.stderr.trim()));
            let response = get(gateway, "/api/ollama/v1/models?k=1&k=2");
            let recorded = upstream.records.lock().unwrap().last().cloned().unwrap_or_default();
            report.case(
                "h1_case3_prefix_root_path",
                response.status == 200 && recorded == "/v1/models?k=1&k=2",
                &format!("status={} upstream_target={recorded:?}", response.status),
            );
            let _ = run(&nexcab, &["service", "remove", "h1-prefix"]);

            let prefix_v1 = svc_dir.join("h1-prefix-v1.toml");
            write_file(
                &prefix_v1,
                &service_toml(
                    "Ollama prefix v1",
                    &[(
                        "ollama-v1",
                        "/ollama/v1/",
                        &format!("http://{up}/v1/"),
                    )],
                ),
            );
            let add = run(&nexcab, &["service", "add", &prefix_v1.to_string_lossy()]);
            let response = get(gateway, "/api/ollama/v1/models?k=1&k=2");
            let recorded = upstream.records.lock().unwrap().last().cloned().unwrap_or_default();
            report.case(
                "h1_case4_prefix_v1_path",
                add.code == 0 && response.status == 200 && recorded == "/v1/models?k=1&k=2",
                &format!("add_exit={} status={} upstream_target={recorded:?}", add.code, response.status),
            );
            let _ = run(&nexcab, &["service", "remove", "h1-prefix-v1"]);

            // ---- H2: overlapping prefix/exact registration order ----
            let v1_root = svc_dir.join("v1-root.toml");
            write_file(
                &v1_root,
                &service_toml("V1 root", &[("v1", "/v1/", &format!("{up}"))]),
            );
            let v1_chat = svc_dir.join("v1-chat.toml");
            write_file(
                &v1_chat,
                &service_toml(
                    "V1 chat",
                    &[("v1-chat", "/v1/chat/", &format!("{up}"))],
                ),
            );
            let add_root = run(&nexcab, &["service", "add", &v1_root.to_string_lossy()]);
            let list_before = run(&nexcab, &["service", "list"]);
            let add_chat = run(&nexcab, &["service", "add", &v1_chat.to_string_lossy()]);
            let list_after = run(&nexcab, &["service", "list"]);
            let forward = get(gateway, "/api/v1/anything");
            report.case(
                "h2_prefix_then_overlap_rejected",
                add_root.code == 0
                    && add_chat.code == 5
                    && add_chat.stderr.contains("service_conflict")
                    && list_after.stdout == list_before.stdout
                    && list_after.stdout.contains("group: v1-root")
                    && !list_after.stdout.contains("v1-chat")
                    && forward.status == 200,
                &format!(
                    "add_root={} add_chat={} err={:?} list_version={:?} list_unchanged={} forward={}",
                    add_root.code,
                    add_chat.code,
                    add_chat.stderr.trim(),
                    list_after.stdout.lines().next(),
                    list_after.stdout == list_before.stdout,
                    forward.status
                ),
            );
            let _ = run(&nexcab, &["service", "remove", "v1-root"]);

            // Reverse order: exact /v1/models first, then prefix /v1/.
            let v1_models = svc_dir.join("v1-models.toml");
            write_file(
                &v1_models,
                &service_toml(
                    "V1 models",
                    &[("v1-models", "/v1/models", &format!("{up}"))],
                ),
            );
            let add_models = run(&nexcab, &["service", "add", &v1_models.to_string_lossy()]);
            let add_root_rev = run(&nexcab, &["service", "add", &v1_root.to_string_lossy()]);
            let list_rev = run(&nexcab, &["service", "list"]);
            let forward_rev = get(gateway, "/api/v1/models");
            report.case(
                "h2_exact_then_overlap_rejected",
                add_models.code == 0
                    && add_root_rev.code == 5
                    && add_root_rev.stderr.contains("service_conflict")
                    && list_rev.stdout.contains("snapshot_version: 1")
                    && forward_rev.status == 200,
                &format!(
                    "add_models={} add_root={} err={:?} forward={}",
                    add_models.code,
                    add_root_rev.code,
                    add_root_rev.stderr.trim(),
                    forward_rev.status
                ),
            );
            let _ = run(&nexcab, &["service", "remove", "v1-models"]);

            // Disjoint exact and prefix paths both work.
            let add_models = run(&nexcab, &["service", "add", &v1_models.to_string_lossy()]);
            let add_chat = run(&nexcab, &["service", "add", &v1_chat.to_string_lossy()]);
            let f1 = get(gateway, "/api/v1/models");
            let f2 = get(gateway, "/api/v1/chat/completions");
            report.case(
                "h2_disjoint_paths_both_usable",
                add_models.code == 0 && add_chat.code == 0 && f1.status == 200 && f2.status == 200,
                &format!(
                    "add_models={} add_chat={} f1={} f2={}",
                    add_models.code, add_chat.code, f1.status, f2.status
                ),
            );
            let _ = run(&nexcab, &["service", "remove", "v1-models"]);
            let _ = run(&nexcab, &["service", "remove", "v1-chat"]);

            // ---- Streaming (SSE-style segmented response) ----
            let sse = svc_dir.join("sse.toml");
            write_file(
                &sse,
                &service_toml("SSE", &[("sse", "/sse/", &format!("{up}"))]),
            );
            let add = run(&nexcab, &["service", "add", &sse.to_string_lossy()]);
            // Time the arrival of the complete first SSE event (line plus its
            // terminating blank line), not just any bytes after the headers.
            let sse_request =
                format!("GET /api/sse/stream HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n");
            let response = http_request_marked(
                gateway,
                sse_request.as_bytes(),
                Some(b"data: first\n\n"),
            );
            let body = String::from_utf8_lossy(&response.body).into_owned();
            let first_body_ms = response.first_body_at.map(|d| d.as_millis()).unwrap_or(9_999);
            let first_event_ms = response
                .first_event_at
                .map(|d| d.as_millis())
                .unwrap_or(9_999);
            let total_ms = response.total.as_millis();
            report.case(
                "streaming_first_complete_event_before_end",
                add.code == 0
                    && response.status == 200
                    && response.first_event_at.is_some()
                    && first_event_ms + 400 < total_ms
                    && body.contains("data: first\n\n")
                    && body.contains("data: second\n\n"),
                &format!(
                    "status={} first_body_ms={first_body_ms} first_event_ms={first_event_ms} total_ms={total_ms} chunked={:?}",
                    response.status,
                    response.headers.get("transfer-encoding")
                ),
            );
            let directory_with_service = get(gateway, "/api/directory");
            let directory_with_service_body =
                String::from_utf8_lossy(&directory_with_service.body).into_owned();
            report.case(
                "directory_lists_enabled_group_without_upstream",
                directory_with_service.status == 200
                    && directory_with_service_body.contains("\"group_id\":\"sse\"")
                    && directory_with_service_body.contains("\"endpoint\":\"/sse/\"")
                    && !directory_with_service_body.contains("upstream"),
                &format!("body={directory_with_service_body}"),
            );
            let _ = run(&nexcab, &["service", "remove", "sse"]);

            // ---- Reserved paths never forwarded ----
            let records_before = records_len(&upstream.records);
            let directory = get(gateway, "/api/directory");
            let directory_body = String::from_utf8_lossy(&directory.body).into_owned();
            report.case(
                "reserved_directory_get",
                directory.status == 200
                    && directory
                        .headers
                        .get("content-type")
                        .map(|value| value.starts_with("application/json"))
                        .unwrap_or(false)
                    && directory_body.contains("\"services\""),
                &format!("status={} body={directory_body:?}", directory.status),
            );
            let post = http_request(
                gateway,
                b"POST /api/directory HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\nContent-Length: 0\r\n\r\n",
            );
            report.case(
                "reserved_directory_post_405",
                post.status == 405
                    && post
                        .headers
                        .get("allow")
                        .map(|value| value.eq_ignore_ascii_case("GET"))
                        .unwrap_or(false),
                &format!("status={} allow={:?}", post.status, post.headers.get("allow")),
            );
            let remote_dir = get(gateway, "/api/directory/some-node");
            let remote_directory = get(gateway, "/node:edge/api/directory");
            let old_prefix = get(gateway, "/api/node:edge/x");
            report.case(
                "reserved_remote_and_node_prefix",
                remote_dir.status == 404
                    && remote_directory.status == 404
                    && old_prefix.status == 404
                    && records_len(&upstream.records) == records_before,
                &format!(
                    "directory_child={} remote_directory={} old_prefix={} upstream_records_delta={}",
                    remote_dir.status,
                    remote_directory.status,
                    old_prefix.status,
                    records_len(&upstream.records) - records_before
                ),
            );

            // ---- Error classification on the live gateway ----
            let bad_encoding = get(gateway, "/api/%zz/thing");
            let bad_request_505 = http_request(
                gateway,
                b"GET /api/v1/ HTTP/2.0\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n",
            );
            let unknown = get(gateway, "/api/not-registered");
            let long_header = format!(
                "GET /api/directory HTTP/1.1\r\nHost: 127.0.0.1\r\nX-Big: {}\r\nConnection: close\r\n\r\n",
                "a".repeat(9 * 1024)
            );
            let too_large = http_request(gateway, long_header.as_bytes());
            let dead = svc_dir.join("dead.toml");
            write_file(
                &dead,
                &service_toml("Dead", &[("dead", "/dead/", "http://127.0.0.1:1/")]),
            );
            let _ = run(&nexcab, &["service", "add", &dead.to_string_lossy()]);
            let bad_gateway = get(gateway, "/api/dead/x");
            let _ = run(&nexcab, &["service", "remove", "dead"]);
            report.case(
                "gateway_error_classification",
                bad_encoding.status == 400
                    && bad_request_505.status == 505
                    && unknown.status == 404
                    && too_large.status == 431
                    && bad_gateway.status == 502,
                &format!(
                    "bad_path={} http2={} unknown={} oversized_header={} upstream_down={}",
                    bad_encoding.status,
                    bad_request_505.status,
                    unknown.status,
                    too_large.status,
                    bad_gateway.status
                ),
            );

            // ---- Service registry conflict, external edit, reload recovery ----
            let web = svc_dir.join("web.toml");
            write_file(
                &web,
                &service_toml("Web", &[("web", "/web/", &format!("{up}"))]),
            );
            let add_web = run(&nexcab, &["service", "add", &web.to_string_lossy()]);
            let web_file = home.join("services").join("web.toml");
            let web_hash_before = hash_file(&web_file);
            let list_before = run(&nexcab, &["service", "list"]);
            let upper = svc_dir.join("Web.toml");
            write_file(
                &upper,
                &service_toml("Web upper", &[("web-upper", "/web-upper/", &format!("{up}"))]),
            );
            let add_upper = run(&nexcab, &["service", "add", &upper.to_string_lossy()]);
            let list_after_upper = run(&nexcab, &["service", "list"]);
            report.case(
                "registry_case_insensitive_conflict",
                add_web.code == 0
                    && add_upper.code == 5
                    && add_upper.stderr.contains("service_conflict")
                    && hash_file(&web_file) == web_hash_before
                    && list_after_upper.stdout == list_before.stdout
                    && !web_file.with_file_name("Web-upper.toml").exists(),
                &format!(
                    "add_web={} add_upper={} err={:?} file_unchanged={} version_line={:?}",
                    add_web.code,
                    add_upper.code,
                    add_upper.stderr.trim(),
                    hash_file(&web_file) == web_hash_before,
                    list_after_upper.stdout.lines().next()
                ),
            );
            // On a case-insensitive filesystem the differently-cased name resolves to the same file.
            let web_upper_path = home.join("services").join("Web.toml");
            let upper_resolves = Command::new("powershell")
                .args([
                    "-NoProfile",
                    "-Command",
                    &format!(
                        "if (Test-Path -LiteralPath '{}') {{ 'yes' }} else {{ 'no' }}",
                        web_upper_path.display()
                    ),
                ])
                .output()
                .map(|out| String::from_utf8_lossy(&out.stdout).trim() == "yes")
                .unwrap_or(false);
            report.note(&format!(
                "windows_case_insensitive_fs: services/Web.toml resolves to existing web.toml = {upper_resolves}"
            ));

            // External edit then CLI mutation requires reload.
            let edited = service_toml(
                "Web edited",
                &[("web", "/web/", &format!("{up}"))],
            );
            write_file(&web_file, &edited);
            let disable = run(&nexcab, &["service", "disable", "web"]);
            report.case(
                "external_edit_requires_reload",
                disable.code == 5 && disable.stderr.contains("reload_required"),
                &format!("exit={} stderr={:?}", disable.code, disable.stderr.trim()),
            );
            let reload = run(&nexcab, &["service", "reload"]);
            let disable_after = run(&nexcab, &["service", "disable", "web"]);
            report.case(
                "reload_recovers_after_external_edit",
                reload.code == 0 && disable_after.code == 0,
                &format!(
                    "reload={} out={:?} disable_after={}",
                    reload.code,
                    reload.stdout.trim(),
                    disable_after.code
                ),
            );

            // ---- Duplicate daemon on the same endpoint ----
            let mut second = Command::new(bin_dir.join("nexcabd.exe"))
                .args(["--home", &home.to_string_lossy()])
                .stdin(Stdio::null())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
                .expect("spawn second daemon");
            let deadline = Instant::now() + Duration::from_secs(15);
            let mut second_exit = None;
            while Instant::now() < deadline {
                if let Ok(Some(status)) = second.try_wait() {
                    second_exit = Some(status);
                    break;
                }
                thread::sleep(Duration::from_millis(50));
            }
            if second_exit.is_none() {
                let _ = Command::new("taskkill")
                    .args(["/PID", &second.id().to_string(), "/F"])
                    .output();
                let _ = second.wait();
            }
            let mut second_stderr = String::new();
            if let Some(mut pipe) = second.stderr.take() {
                let _ = pipe.read_to_string(&mut second_stderr);
            }
            report.case(
                "duplicate_daemon_rejected",
                matches!(second_exit.and_then(|status| status.code()), Some(1)),
                &format!("exit={:?} stderr={:?}", second_exit.and_then(|s| s.code()), second_stderr.trim()),
            );

            // ---- Persistence across restart, identity consistency ----
            let identity_dir = home.join("identity");
            let identity_files: Vec<PathBuf> = std::fs::read_dir(&identity_dir)
                .expect("identity dir")
                .filter_map(|entry| entry.ok().map(|e| e.path()))
                .filter(|path| path.is_file())
                .collect();
            let identity_before: Vec<(String, String)> = identity_files
                .iter()
                .map(|path| {
                    (
                        path.file_name().unwrap().to_string_lossy().into_owned(),
                        hash_file(path),
                    )
                })
                .collect();
            let sqlite = home.join("data").join("nexcab.sqlite");
            let sqlite_meta_before = std::fs::metadata(&sqlite).map(|m| m.len()).unwrap_or(0);
            report.note(&format!(
                "identity_files={:?} sqlite_bytes={sqlite_meta_before}",
                identity_before
                    .iter()
                    .map(|(name, hash)| format!("{name}:{}", &hash[..16]))
                    .collect::<Vec<_>>()
            ));

            kill(&mut child);
            thread::sleep(Duration::from_millis(300));
            let after_kill_status = run(&nexcab, &["status"]);
            report.case(
                "daemon_stopped_and_cli_not_running",
                after_kill_status.code == 3
                    && after_kill_status.stderr.contains("daemon is not running")
                    && !pipe_exists(&pipe_name)
                    && !port_open(gateway),
                &format!(
                    "status_exit={} stderr={:?} pipe_present={} port_open={}",
                    after_kill_status.code,
                    after_kill_status.stderr.trim(),
                    pipe_exists(&pipe_name),
                    port_open(gateway)
                ),
            );

            // Write a durable marker row into the same SQLite database (through
            // the product's DirectoryStore) and record the database hash.
            let marker_node_id = "0123456789abcdef".repeat(4);
            #[cfg(windows)]
            let sqlite_hash_with_marker = {
                use nexcab_daemon::directory_store::DirectoryStore;
                use nexcab_protocol::message::DirectoryUpdate;

                let mut store = DirectoryStore::open(&sqlite).expect("open store for marker");
                let schema = store.schema_version();
                let marker = DirectoryUpdate {
                    node_id: marker_node_id.clone(),
                    node_name: "merck31-marker".to_owned(),
                    version: 987_654_321,
                    entries: Vec::new(),
                    grant_id: None,
                };
                store.replace_snapshot(&marker).expect("write marker snapshot");
                store.close().expect("close marker store");
                let hash = hash_file(&sqlite);
                report.case(
                    "sqlite_marker_written",
                    schema == 1,
                    &format!("schema={schema} bytes={}", sqlite_meta_before),
                );
                hash
            };

            // Restart with same home.
            let mut child2 = spawn_daemon(
                &bin_dir,
                &home,
                &root.join("stdout2.log"),
                &root.join("stderr2.log"),
            );
            match wait_for_startup(&home, &mut child2, Duration::from_secs(20)) {
                Ok((gateway2, _)) => {
                    let status2 = run(&nexcab, &["status"]);
                    let node_id2 = status2
                        .stdout
                        .lines()
                        .find_map(|line| line.strip_prefix("node_id: "))
                        .unwrap_or("")
                        .to_owned();
                    let list2 = run(&nexcab, &["service", "list"]);
                    let forward2 = get(gateway2, "/api/web/x");
                    let identity_after: Vec<(String, String)> = identity_files
                        .iter()
                        .map(|path| {
                            (
                                path.file_name().unwrap().to_string_lossy().into_owned(),
                                hash_file(path),
                            )
                        })
                        .collect();
                    report.case(
                        "restart_restores_state",
                        status2.code == 0
                            && node_id2 == node_id
                            && node_id2.len() == 64
                            && list2.stdout.contains("group: web")
                            && list2.stdout.contains("snapshot_version: 0")
                            && list2.stdout.contains("enabled=false")
                            && forward2.status == 404
                            && identity_after == identity_before,
                        &format!(
                            "status_exit={} node_id_same={} list={:?} forward_disabled_group={}",
                            status2.code,
                            node_id2 == node_id,
                            list2.stdout.replace('\n', " | "),
                            forward2.status
                        ),
                    );
                    report.note(&format!("node_id={node_id}"));
                    #[cfg(windows)]
                    {
                        use nexcab_daemon::directory_store::DirectoryStore;

                        let store = DirectoryStore::open(&sqlite).expect("reopen store");
                        let loaded = store.load_snapshot(&marker_node_id).expect("load marker");
                        let schema_after = store.schema_version();
                        let marker_ok = matches!(
                            &loaded,
                            Some(update)
                                if update.version == 987_654_321
                                    && update.node_name == "merck31-marker"
                                    && update.entries.is_empty()
                        );
                        report.case(
                            "sqlite_marker_persists_across_restart",
                            marker_ok && schema_after == 1,
                            &format!(
                                "schema={schema_after} marker_present={marker_ok} loaded={:?}",
                                loaded.as_ref().map(|u| (u.version, u.node_name.clone()))
                            ),
                        );
                        let hash_after_restart = hash_file(&sqlite);
                        report.note(&format!(
                            "sqlite_file_bytes_after_restart={} hash_identical_to_marker_state={} (the daemon may update SQLite header metadata when it opens the database; identity of the database is proven by the persisted marker row)",
                            std::fs::metadata(&sqlite).map(|m| m.len()).unwrap_or(0),
                            hash_after_restart == sqlite_hash_with_marker
                        ));
                    }
                    let _ = run(&nexcab, &["service", "enable", "web"]);
                    let forward3 = get(gateway2, "/api/web/x");
                    report.case(
                        "restart_enable_and_forward",
                        forward3.status == 200,
                        &format!("status={}", forward3.status),
                    );
                    kill(&mut child2);
                    thread::sleep(Duration::from_millis(300));
                    #[cfg(windows)]
                    {
                        use nexcab_daemon::directory_store::DirectoryStore;

                        let store = DirectoryStore::open(&sqlite).expect("reopen store after stop");
                        let loaded = store
                            .load_snapshot(&marker_node_id)
                            .expect("load marker after daemon stop");
                        report.case(
                            "sqlite_marker_persists_after_daemon_stop",
                            matches!(&loaded, Some(update) if update.version == 987_654_321 && update.node_name == "merck31-marker"),
                            &format!(
                                "marker={:?} schema={}",
                                loaded.as_ref().map(|u| (u.version, u.node_name.clone())),
                                store.schema_version()
                            ),
                        );
                    }
                }
                Err(error) => report.case("restart_restores_state", false, &error),
            }

            // ---- Invalid config and fixed-port conflict ----
            let invalid_home = root.join("home-invalid");
            private_dir(&invalid_home);
            // The gateway must be a numeric IP:port address; the hostname form
            // is invalid and the daemon rejects the config before any bind.
            write_file(
                &invalid_home.join("config.toml"),
                "[daemon]\nlisten = [\"127.0.0.1\"]\nmode = \"passive\"\ngateway = \"localhost:8787\"\n",
            );
            let invalid = Command::new(bin_dir.join("nexcabd.exe"))
                .args(["--home", &invalid_home.to_string_lossy()])
                .stdin(Stdio::null())
                .output()
                .expect("run invalid config");
            report.case(
                "invalid_gateway_config_rejected",
                invalid.status.code() == Some(1),
                &format!(
                    "exit={:?} stderr={:?}",
                    invalid.status.code(),
                    String::from_utf8_lossy(&invalid.stderr).trim()
                ),
            );

            let occupied = TcpListener::bind("127.0.0.1:0").expect("bind occupied");
            let occupied_addr = occupied.local_addr().unwrap();
            let conflict_home = root.join("home-port-conflict");
            private_dir(&conflict_home);
            // Reserve the node port while the occupied gateway socket is open.
            let node = TcpListener::bind("127.0.0.1:0").expect("reserve node listener");
            let node_port = node.local_addr().unwrap().port();
            write_file(
                &conflict_home.join("config.toml"),
                &format!(
                    "[daemon]\nport = {node_port}\nlisten = [\"127.0.0.1\"]\nmode = \"passive\"\ngateway = \"{occupied_addr}\"\n"
                ),
            );
            drop(node);
            let conflict = Command::new(bin_dir.join("nexcabd.exe"))
                .args(["--home", &conflict_home.to_string_lossy()])
                .stdin(Stdio::null())
                .output()
                .expect("run port conflict");
            drop(occupied);
            report.case(
                "occupied_gateway_port_rejected",
                conflict.status.code() == Some(1),
                &format!(
                    "exit={:?} stderr={:?}",
                    conflict.status.code(),
                    String::from_utf8_lossy(&conflict.stderr).trim()
                ),
            );

            // ---- Default 5080 when free ----
            if !port_open("127.0.0.1:5080".parse().unwrap())
                && !port_open("127.0.0.1:5022".parse().unwrap())
            {
                let default_home = root.join("home-default");
                let mut default_child = spawn_daemon(
                    &bin_dir,
                    &default_home,
                    &root.join("stdout-default.log"),
                    &root.join("stderr-default.log"),
                );
                match wait_for_startup(&default_home, &mut default_child, Duration::from_secs(20)) {
                    Ok((gateway_default, _)) => {
                        report.case(
                            "default_gateway_port_5080",
                            gateway_default.port() == 5080
                                && gateway_default.ip().is_loopback(),
                            &format!("gateway=http://{gateway_default}"),
                        );
                        kill(&mut default_child);
                    }
                    Err(error) => report.case("default_gateway_port_5080", false, &error),
                }
            } else {
                report.note(
                    "default_gateway_port_5080 skipped: port 5080 or 5022 busy in environment",
                );
            }
        }
        Err(error) => {
            report.case("daemon_start_logs", false, &error);
            kill(&mut child);
        }
    }

    report.note(&format!("FAILED_CASES={}", report.failed));
    write_file(&root.join("e2e-result.txt"), &(report.lines.join("\n") + "\n"));
    std::process::exit(if report.failed == 0 { 0 } else { 1 });
}
