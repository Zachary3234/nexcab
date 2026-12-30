//! Real-process isolation evidence for the bounded startup publication retry.
//!
//! The daemon runs storage writes (schema contract, enrollment store,
//! coordinator open, mapping restore) during initialization, so an external
//! write lock held from process start only exercises the init phase. This
//! test instead gates on the `node enrollment listening` log line — written
//! after every startup storage write and immediately before the gateway and
//! the startup publication — and holds an external `BEGIN IMMEDIATE` write
//! lock from that point. The startup publication's first attempt then hits
//! the lock on the zero-wait coordinator connection and enters the bounded
//! retry phase, which the one-line log diagnostic makes explicit.
//!
//! While the lock is held the test verifies that the node runtime keeps
//! answering gateway requests (gateway HTTP stack, local route snapshot and
//! the bounded mapping command channel worker) and that the persisted
//! publication version does not advance. Releasing the lock lets the retry
//! persist exactly one higher version before the readiness handshake
//! completes. Readiness is verified by the management IPC status handshake
//! plus the run's own gateway listening log line, never by the socket file.
//!
//! The gate-to-publication window is short (~1.5 ms), so a scenario attempt
//! can occasionally lose the race (the first attempt persists before the
//! lock is held). The test then retries the whole scenario with a fresh
//! home; a lost race is never counted as evidence.

#![cfg(unix)]

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};

use nexcab_client::AdminClient;
use nexcab_daemon::runtime::STARTUP_PUBLICATION_TIMEOUT;
use nexcab_platform::AdminEndpoint;
use nexcab_protocol::admin::DaemonStatus;
use rusqlite::Connection;

const STARTUP_TIMEOUT: Duration = Duration::from_secs(10);
const EXIT_TIMEOUT: Duration = Duration::from_secs(10);
const ENROLL_LISTENING_MARKER: &str = "node enrollment listening";
const RETRY_MARKER: &str = "startup directory publication contended, bounded retry engaged";
const PUBLISHED_MARKER: &str = "directory published:";
/// Budget for the retry diagnostic to appear after the write lock is held.
/// The diagnostic fires on the first contended attempt, within milliseconds.
const RETRY_PHASE_BUDGET: Duration = Duration::from_secs(2);
const QUERY_ROUNDS: usize = 10;
const QUERY_INTERVAL: Duration = Duration::from_millis(200);
const QUERY_BUDGET: Duration = Duration::from_millis(700);
/// Scenario attempts before giving up; each attempt uses a fresh home.
const MAX_ATTEMPTS: usize = 3;

fn free_port() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind ephemeral port");
    listener.local_addr().expect("local addr").port()
}

fn write_config(home: &Path, gateway_port: u16, node_port: u16) {
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(home)
        .expect("create home");
    let config = format!(
        "[daemon]\nport = {node_port}\nlisten = [\"127.0.0.1\"]\nmode = \"passive\"\ngateway = \"127.0.0.1:{gateway_port}\"\n"
    );
    let path = home.join("config.toml");
    std::fs::write(&path, config).expect("write config");
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).expect("chmod config");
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

    fn pid(&self) -> u32 {
        self.child.as_ref().expect("child").id()
    }

    fn try_wait(&mut self) -> Option<ExitStatus> {
        self.child
            .as_mut()
            .expect("child")
            .try_wait()
            .expect("poll")
    }

    fn wait_exit(&mut self) -> ExitStatus {
        let child = self.child.as_mut().expect("child");
        let deadline = Instant::now() + EXIT_TIMEOUT;
        loop {
            if let Some(status) = child.try_wait().expect("poll") {
                self.child.take();
                return status;
            }
            if Instant::now() >= deadline {
                let _ = child.kill();
                panic!("nexcabd did not exit in time");
            }
            thread::sleep(Duration::from_millis(10));
        }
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

/// Independent reader of the persisted startup publication version. Reads
/// stay compatible with an external `BEGIN IMMEDIATE` write lock.
struct VersionReader {
    connection: Connection,
}

impl VersionReader {
    fn open(home: &Path) -> Self {
        let path = home.join("data").join("nexcab.sqlite");
        let connection = Connection::open(&path).expect("open database for version reads");
        Self { connection }
    }

    fn version(&self) -> i64 {
        self.connection
            .query_row(
                "SELECT version FROM local_directory_publications",
                [],
                |row| row.get(0),
            )
            .expect("read persisted version")
    }
}

/// One bounded gateway request: the caller asserts the expected status code.
fn http_get_bounded(addr: SocketAddr, target: &str, budget: Duration) -> Option<u16> {
    let mut stream = TcpStream::connect_timeout(&addr, budget).ok()?;
    stream.set_read_timeout(Some(budget)).ok()?;
    stream.set_write_timeout(Some(budget)).ok()?;
    let request =
        format!("GET {target} HTTP/1.1\r\nHost: gateway.test\r\nConnection: close\r\n\r\n");
    stream.write_all(request.as_bytes()).ok()?;
    stream.flush().ok()?;
    let mut raw = Vec::new();
    stream.read_to_end(&mut raw).ok()?;
    let text = String::from_utf8_lossy(&raw).into_owned();
    let (head, _body) = text.split_once("\r\n\r\n")?;
    let status = head.lines().next()?.split(' ').nth(1)?.parse().ok()?;
    Some(status)
}

fn read_log(home: &Path) -> String {
    std::fs::read_to_string(home.join("logs").join("nexcabd.log")).unwrap_or_default()
}

fn count_lines(log: &str, marker: &str) -> usize {
    log.lines().filter(|line| line.contains(marker)).count()
}

/// Parses the `gateway listening: http://<addr> pid=<pid>` line of one run.
fn gateway_listening_address(log: &str, expected_pid: u32) -> Option<SocketAddr> {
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

/// Runs one management IPC `status` exchange in a worker thread with a
/// bounded wait: the IPC stream itself has no read timeout.
fn status_with_budget(endpoint: &AdminEndpoint, budget: Duration) -> Option<DaemonStatus> {
    let endpoint = endpoint.clone();
    let (tx, rx) = mpsc::channel();
    thread::spawn(move || {
        let result = AdminClient::connect(&endpoint).and_then(|mut client| client.status());
        let _ = tx.send(result);
    });
    match rx.recv_timeout(budget) {
        Ok(Ok(status)) => Some(status),
        _ => None,
    }
}

/// Readiness handshake for one run: the run's own gateway listening log line
/// plus a real management IPC `status` response. Never waits on the socket
/// file alone.
fn wait_ready(daemon: &mut Daemon, home: &Path) -> DaemonStatus {
    let endpoint = AdminEndpoint::from_path(daemon.runtime_dir.join("nexcab").join("admin.sock"));
    let deadline = Instant::now() + STARTUP_TIMEOUT;
    loop {
        if let Some(status) = daemon.try_wait() {
            panic!("nexcabd exited before readiness: {status}");
        }
        let log = read_log(home);
        let pid = daemon.pid();
        if gateway_listening_address(&log, pid).is_some()
            && let Some(status) = status_with_budget(&endpoint, Duration::from_secs(2))
        {
            return status;
        }
        if Instant::now() >= deadline {
            panic!("readiness handshake deadline exceeded");
        }
        thread::sleep(Duration::from_millis(5));
    }
}

fn assert_port_bindable(addr: SocketAddr) {
    let listener = TcpListener::bind(addr)
        .unwrap_or_else(|error| panic!("endpoint {addr} was not released after the stop: {error}"));
    drop(listener);
}

/// A 64-character lowercase hex node id matching no local or synchronized
/// node: the gateway's node-prefixed TCP route answers 404 through the
/// bounded mapping command channel, proving that worker responsive during
/// the retry wait.
fn unknown_node_ref() -> String {
    "b".repeat(64)
}

enum AttemptOutcome {
    /// The bounded retry phase was entered and the evidence collected.
    Evidence,
    /// The publication first attempt persisted before the write lock was
    /// held; the scenario must be retried with a fresh home.
    RaceLost,
}

/// Waits until the run logs its `node enrollment listening` line (all
/// startup storage writes are complete) and holds the write lock there.
fn hold_lock_at_enroll_listening(
    home: &Path,
    daemon: &mut Daemon,
    lock: &Connection,
    expected_enroll_lines: usize,
) {
    let deadline = Instant::now() + STARTUP_TIMEOUT;
    loop {
        let log = read_log(home);
        if count_lines(&log, ENROLL_LISTENING_MARKER) >= expected_enroll_lines {
            break;
        }
        if let Some(status) = daemon.try_wait() {
            panic!("nexcabd exited before the enrollment listening gate: {status}");
        }
        if Instant::now() >= deadline {
            panic!("enrollment listening gate deadline exceeded");
        }
        // Tight poll: the gate-to-publication window is ~1.5 ms.
        thread::sleep(Duration::from_micros(100));
    }
    lock.execute_batch("BEGIN IMMEDIATE")
        .expect("hold the write lock across the publication retry");
}

/// Waits for the bounded retry diagnostic. Returns `Some(instant)` when the
/// diagnostic appears (the retry phase is active), or `None` when the
/// publication already persisted and the version advanced (lost race).
/// Panics if the daemon exits or neither event happens within the budget.
fn wait_for_retry_phase(
    home: &Path,
    daemon: &mut Daemon,
    reader: &VersionReader,
    seed_version: i64,
) -> Option<Instant> {
    let deadline = Instant::now() + RETRY_PHASE_BUDGET;
    loop {
        let log = read_log(home);
        let diagnostics = count_lines(&log, RETRY_MARKER);
        if diagnostics > 0 {
            assert_eq!(
                diagnostics, 1,
                "the bounded retry must report its first contention exactly once"
            );
            return Some(Instant::now());
        }
        if reader.version() > seed_version {
            // The first attempt persisted before the lock was held.
            return None;
        }
        if let Some(status) = daemon.try_wait() {
            panic!("nexcabd exited during the retry wait: {status}");
        }
        if Instant::now() >= deadline {
            panic!(
                "neither the retry diagnostic nor a persisted version appeared within {RETRY_PHASE_BUDGET:?}"
            );
        }
        thread::sleep(Duration::from_millis(2));
    }
}

/// One full scenario attempt with a fresh home.
fn run_attempt(attempt: usize, window_guard: Duration) -> AttemptOutcome {
    let temp = tempfile::tempdir().expect("tempdir");
    let home = temp.path().join("home");
    let runtime_dir = temp.path().join("run");
    let gateway_port = free_port();
    let node_port = free_port();
    let gateway_addr: SocketAddr = format!("127.0.0.1:{gateway_port}")
        .parse()
        .expect("gateway addr");
    let node_addr: SocketAddr = format!("127.0.0.1:{node_port}").parse().expect("node addr");
    write_config(&home, gateway_port, node_port);

    // Seed run: the first startup publishes version 1 and stops cleanly.
    let mut seed = Daemon::spawn(runtime_dir.clone(), home.clone());
    let seed_status = wait_ready(&mut seed, &home);
    assert_eq!(seed_status.schema_version, 1);
    let seed_version = VersionReader::open(&home).version();
    assert_eq!(
        seed_version, 1,
        "the seed run must publish exactly version 1"
    );
    let seed_exit = seed.stop();
    assert!(
        seed_exit.success(),
        "seed daemon must stop cleanly: {seed_exit}"
    );

    // The seed logged one enrollment-listening line; the locked run adds the
    // second. Pre-open the lock connection so the hold is a single fast
    // `BEGIN IMMEDIATE` once the gate fires.
    let baseline_enroll = count_lines(&read_log(&home), ENROLL_LISTENING_MARKER);
    assert_eq!(baseline_enroll, 1);
    let lock =
        Connection::open(home.join("data").join("nexcab.sqlite")).expect("open lock connection");

    let mut daemon = Daemon::spawn(runtime_dir.clone(), home.clone());
    let daemon_pid = daemon.pid();
    let reader = VersionReader::open(&home);

    hold_lock_at_enroll_listening(&home, &mut daemon, &lock, baseline_enroll + 1);

    let Some(retry_seen) = wait_for_retry_phase(&home, &mut daemon, &reader, seed_version) else {
        // Lost race: release the lock, stop the ready daemon, retry.
        lock.execute_batch("ROLLBACK")
            .expect("release racing writer");
        drop(reader);
        lock.close().expect("close external connection");
        assert!(daemon.stop().success(), "clean stop after lost race");
        return AttemptOutcome::RaceLost;
    };
    assert!(
        retry_seen.elapsed() < window_guard,
        "retry phase observed too late for the bounded window: {:?}",
        retry_seen.elapsed()
    );

    // Node runtime liveness during the retry wait: the gateway keeps
    // answering while the write lock is still held and the persisted
    // publication version has not advanced. The targets exercise the
    // gateway HTTP stack, the local route snapshot and the bounded mapping
    // command channel worker.
    for round in 0..QUERY_ROUNDS {
        assert!(
            daemon.try_wait().is_none(),
            "daemon exited during the retry window (attempt {attempt}, round {round})"
        );
        assert!(
            retry_seen.elapsed() < window_guard,
            "query window left the bounded retry deadline (attempt {attempt}, round {round})"
        );
        assert_eq!(
            reader.version(),
            seed_version,
            "publication must not advance while the write lock is held (attempt {attempt}, round {round})"
        );
        let (target, expected): (std::borrow::Cow<'_, str>, u16) = match round % 3 {
            0 => ("/".into(), 404),
            1 => ("/api/directory".into(), 200),
            _ => (
                format!("/node:{}/tcp/probe", unknown_node_ref()).into(),
                404,
            ),
        };
        let status = http_get_bounded(gateway_addr, &target, QUERY_BUDGET).unwrap_or_else(|| {
            panic!(
                "gateway did not answer {target} within {QUERY_BUDGET:?} during the retry window (attempt {attempt}, round {round})"
            )
        });
        assert_eq!(
            status, expected,
            "unexpected gateway answer for {target} during the retry window (attempt {attempt}, round {round})"
        );
        thread::sleep(QUERY_INTERVAL);
    }

    // Release the lock: the bounded retry persists exactly one higher
    // version and the daemon completes its readiness handshake.
    lock.execute_batch("ROLLBACK").expect("release write lock");
    let status = wait_ready(&mut daemon, &home);
    assert_eq!(status.schema_version, 1);
    assert_eq!(
        status.node_id, seed_status.node_id,
        "node identity must stay stable across the retry"
    );
    assert_eq!(
        reader.version(),
        seed_version + 1,
        "the recovery must persist exactly one higher version"
    );

    let log = read_log(&home);
    assert!(
        gateway_listening_address(&log, daemon_pid).is_some(),
        "the gateway listening line must belong to the locked run"
    );
    assert_eq!(
        count_lines(&log, RETRY_MARKER),
        1,
        "exactly one retry diagnostic for the whole run"
    );
    assert_eq!(
        count_lines(&log, PUBLISHED_MARKER),
        2,
        "the seed run and the recovery each publish exactly once"
    );

    // Close both external handles before requesting a clean WAL shutdown.
    // The separate lifecycle case checks refusal with an outstanding reader.
    drop(reader);
    lock.close().expect("close external connection");
    let exit = daemon.stop();
    assert!(
        exit.success(),
        "daemon must stop cleanly after recovery: {exit}"
    );
    assert_port_bindable(gateway_addr);
    assert_port_bindable(node_addr);
    AttemptOutcome::Evidence
}

#[test]
fn node_runtime_responsive_while_startup_publication_retries_under_write_lock() {
    // The query window must stay inside the bounded retry deadline, which
    // runs from the first contended attempt.
    let window_guard = STARTUP_PUBLICATION_TIMEOUT - Duration::from_secs(1);
    for attempt in 1..=MAX_ATTEMPTS {
        match run_attempt(attempt, window_guard) {
            AttemptOutcome::Evidence => return,
            AttemptOutcome::RaceLost => continue,
        }
    }
    panic!(
        "the bounded startup publication retry phase was not entered within {MAX_ATTEMPTS} attempts"
    );
}
