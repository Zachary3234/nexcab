//! Production TCP forwarding through normal daemon enrollment and service APIs.

#![cfg(unix)]

use std::io::{self, Read, Write};
use std::net::{Shutdown, SocketAddr, TcpListener, TcpStream};
use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use nexcab_client::AdminClient;
use nexcab_daemon::identity::Identity;
use nexcab_platform::AdminEndpoint;
use nexcab_transport::public_key_fingerprint;
use rusqlite::{Connection, OpenFlags, OptionalExtension};

const WAIT: Duration = Duration::from_secs(20);
const TAIL: &[u8] = b"tail-after-client-eof";
static SERIAL: std::sync::Mutex<()> = std::sync::Mutex::new(());

fn serial() -> std::sync::MutexGuard<'static, ()> {
    SERIAL
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

fn wait_until(message: &str, mut predicate: impl FnMut() -> bool) {
    let deadline = Instant::now() + WAIT;
    loop {
        if predicate() {
            return;
        }
        assert!(Instant::now() < deadline, "{message}");
        thread::sleep(Duration::from_millis(20));
    }
}

fn log(home: &Path) -> String {
    std::fs::read_to_string(home.join("logs/nexcabd.log")).unwrap_or_default()
}

struct Daemon {
    child: Option<Child>,
    endpoint: AdminEndpoint,
}

impl Daemon {
    fn start(home: &Path, runtime: PathBuf) -> Self {
        std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(&runtime)
            .expect("runtime directory");
        let previous = log(home).matches("admin endpoint listening: ").count();
        let child = Command::new(env!("CARGO_BIN_EXE_nexcabd"))
            .env("XDG_RUNTIME_DIR", &runtime)
            .arg("--home")
            .arg(home)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .expect("start daemon");
        let mut daemon = Self {
            child: Some(child),
            endpoint: AdminEndpoint::from_path(runtime.join("nexcab/admin.sock")),
        };
        wait_until("daemon readiness timeout", || {
            let child = daemon.child.as_mut().expect("child");
            if let Some(status) = child.try_wait().expect("poll daemon") {
                let mut stderr = String::new();
                child
                    .stderr
                    .take()
                    .unwrap()
                    .read_to_string(&mut stderr)
                    .unwrap();
                panic!("daemon exited before readiness: {status}: {stderr}");
            }
            log(home).matches("admin endpoint listening: ").count() > previous
                && AdminClient::connect(&daemon.endpoint).is_ok()
        });
        daemon
    }

    fn client(&self) -> AdminClient {
        AdminClient::connect(&self.endpoint).expect("admin connection")
    }

    fn wait_failure(&mut self) -> String {
        let deadline = Instant::now() + WAIT;
        let child = self.child.as_mut().expect("running daemon");
        let status = loop {
            if let Some(status) = child.try_wait().expect("poll failure") {
                break status;
            }
            assert!(Instant::now() < deadline, "failed node left daemon running");
            thread::sleep(Duration::from_millis(10));
        };
        let mut stderr = String::new();
        child
            .stderr
            .take()
            .unwrap()
            .read_to_string(&mut stderr)
            .unwrap();
        assert_eq!(status.code(), Some(1), "{stderr}");
        self.child.take();
        stderr
    }

    fn stop(&mut self) {
        let Some(mut child) = self.child.take() else {
            return;
        };
        // SAFETY: the child has not been reaped and its PID belongs to this test.
        unsafe { libc::kill(child.id() as i32, libc::SIGTERM) };
        let deadline = Instant::now() + Duration::from_secs(10);
        let status = loop {
            if let Some(status) = child.try_wait().expect("poll stop") {
                break status;
            }
            if Instant::now() >= deadline {
                let _ = child.kill();
                let _ = child.wait();
                panic!("daemon failed to stop");
            }
            thread::sleep(Duration::from_millis(10));
        };
        let mut stderr = String::new();
        child
            .stderr
            .take()
            .unwrap()
            .read_to_string(&mut stderr)
            .unwrap();
        assert!(status.success(), "daemon stop failed: {status}: {stderr}");
    }
}

impl Drop for Daemon {
    fn drop(&mut self) {
        if let Some(mut child) = self.child.take() {
            if child.try_wait().ok().flatten().is_none() {
                let _ = child.kill();
            }
            let _ = child.wait();
        }
    }
}

struct Upstream {
    address: SocketAddr,
    accepted: Arc<AtomicUsize>,
    stop: Arc<AtomicBool>,
    join: Option<thread::JoinHandle<()>>,
}

impl Upstream {
    fn start() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").expect("upstream bind");
        let address = listener.local_addr().unwrap();
        listener.set_nonblocking(true).unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let stopping = Arc::clone(&stop);
        let accepted = Arc::new(AtomicUsize::new(0));
        let counted = Arc::clone(&accepted);
        let join = thread::spawn(move || {
            let mut connections = Vec::new();
            while !stopping.load(Ordering::Acquire) {
                match listener.accept() {
                    Ok((mut stream, _)) => {
                        counted.fetch_add(1, Ordering::SeqCst);
                        let stopping = Arc::clone(&stopping);
                        connections.push(thread::spawn(move || {
                            stream
                                .set_read_timeout(Some(Duration::from_millis(100)))
                                .unwrap();
                            stream
                                .set_write_timeout(Some(Duration::from_secs(1)))
                                .unwrap();
                            let mut buffer = [0_u8; 8192];
                            while !stopping.load(Ordering::Acquire) {
                                match stream.read(&mut buffer) {
                                    Ok(0) => {
                                        let _ = stream.write_all(TAIL);
                                        break;
                                    }
                                    Ok(count) => {
                                        if stream.write_all(&buffer[..count]).is_err() {
                                            break;
                                        }
                                    }
                                    Err(error)
                                        if matches!(
                                            error.kind(),
                                            io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock
                                        ) => {}
                                    Err(_) => break,
                                }
                            }
                        }));
                    }
                    Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(5))
                    }
                    Err(error) => panic!("upstream accept: {error}"),
                }
            }
            for connection in connections {
                connection.join().expect("upstream connection task");
            }
        });
        Self {
            address,
            accepted,
            stop,
            join: Some(join),
        }
    }
}

impl Drop for Upstream {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        if let Some(join) = self.join.take() {
            let _ = join.join();
        }
    }
}

fn database(home: &Path) -> Connection {
    let connection = Connection::open_with_flags(
        home.join("data/nexcab.sqlite"),
        OpenFlags::SQLITE_OPEN_READ_ONLY,
    )
    .expect("read-only mapping database");
    connection.busy_timeout(Duration::from_secs(1)).unwrap();
    connection
}

fn mapping(home: &Path, owner: &str) -> Option<(Option<u16>, String)> {
    database(home).query_row(
        "SELECT assigned_port, state FROM tcp_mappings WHERE source_node_id = ?1 AND entry_id = 'echo'",
        [owner], |row| Ok((row.get(0)?, row.get(1)?)),
    ).optional().expect("read mapping")
}

fn config(home: &Path, port: u16, mode: &str, pool: u16) {
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(home)
        .unwrap();
    let path = home.join("config.toml");
    std::fs::write(&path, format!(
        "[daemon]\nport = {port}\nlisten = [\"127.0.0.1\"]\nmode = \"{mode}\"\ngateway = \"127.0.0.1:0\"\ntcp_pool = [{pool}, {pool}]\n"
    )).unwrap();
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).unwrap();
}

struct Nodes {
    owner: Daemon,
    consumer: Daemon,
    _upstream: Upstream,
    owner_home: PathBuf,
    consumer_home: PathBuf,
    owner_id: String,
    consumer_id: String,
    temp: tempfile::TempDir,
}

impl Nodes {
    fn start() -> Self {
        Self::start_mode("outbound")
    }

    fn start_mode(mode: &str) -> Self {
        let temp = tempfile::tempdir().unwrap();
        let owner_home = temp.path().join("owner");
        let consumer_home = temp.path().join("consumer");
        // Hold all seeds together so this test cannot choose the same port twice.
        let owner_seed = TcpListener::bind("127.0.0.1:0").unwrap();
        let consumer_seed = TcpListener::bind("127.0.0.1:0").unwrap();
        let pool_seed = TcpListener::bind("127.0.0.1:0").unwrap();
        let owner_port = owner_seed.local_addr().unwrap().port();
        let consumer_port = consumer_seed.local_addr().unwrap().port();
        let pool = pool_seed.local_addr().unwrap().port();
        config(&owner_home, owner_port, "passive", pool);
        config(&consumer_home, consumer_port, "active", pool);
        drop((owner_seed, consumer_seed, pool_seed));
        let owner = Daemon::start(&owner_home, temp.path().join("run-owner"));
        let consumer = Daemon::start(&consumer_home, temp.path().join("run-consumer"));
        let upstream = Upstream::start();
        owner.client().service_add("tcp", &format!(
            "name = \"TCP\"\nvisibility = \"shared\"\n[[entries]]\nid = \"echo\"\nendpoint_type = \"tcp_port\"\nupstream = \"{}\"\n", upstream.address
        )).expect("normal service registration");
        let owner_id = owner.client().status().unwrap().node_id;
        let consumer_id = consumer.client().status().unwrap().node_id;
        let identity = Identity::load_or_create(&owner_home.join("identity")).unwrap();
        let pin = public_key_fingerprint(identity.keypair().public_key());
        let invite = owner.client().invite(mode, 60).expect("one-way invite");
        let linked = consumer
            .client()
            .link(&format!("127.0.0.1:{owner_port}"), &invite.token, &pin)
            .expect("normal enrollment");
        assert_eq!(linked.state, "committed");
        Self {
            owner,
            consumer,
            _upstream: upstream,
            owner_home,
            consumer_home,
            owner_id,
            consumer_id,
            temp,
        }
    }

    fn port(&self) -> u16 {
        let mut assigned = None;
        wait_until("active TCP mapping was not published", || {
            assigned = mapping(&self.consumer_home, &self.owner_id)
                .filter(|(_, state)| state == "active")
                .and_then(|(port, _)| port);
            assigned.is_some()
        });
        assigned.unwrap()
    }

    fn ready(&self, port: u16) {
        wait_until("mapped connection never became ready", || {
            let Ok(mut stream) = TcpStream::connect_timeout(
                &SocketAddr::from(([127, 0, 0, 1], port)),
                Duration::from_millis(200),
            ) else {
                return false;
            };
            stream
                .set_read_timeout(Some(Duration::from_millis(300)))
                .unwrap();
            stream
                .set_write_timeout(Some(Duration::from_millis(300)))
                .unwrap();
            let mut response = [0_u8; 5];
            stream.write_all(b"ready").is_ok()
                && stream.read_exact(&mut response).is_ok()
                && response == *b"ready"
        });
    }

    fn assert_one_way(&self) {
        let reverse: i64 = database(&self.owner_home)
            .query_row(
                "SELECT count(*) FROM remote_directory_projections WHERE source_node_id = ?1",
                [&self.consumer_id],
                |row| row.get(0),
            )
            .expect("owner reverse projection query");
        assert_eq!(
            reverse, 0,
            "owner must admit callers without a reverse projection"
        );
    }

    fn restart_consumer(&mut self) {
        self.consumer.stop();
        self.consumer = Daemon::start(
            &self.consumer_home,
            self.temp.path().join("run-consumer-restarted"),
        );
    }

    fn wait_removed(&self) {
        wait_until(
            "removed TCP mapping reappeared or remained persisted",
            || mapping(&self.consumer_home, &self.owner_id).is_none(),
        );
    }
}

impl Drop for Nodes {
    fn drop(&mut self) {
        if thread::panicking() {
            eprintln!("owner daemon log:\n{}", log(&self.owner_home));
            eprintln!("consumer daemon log:\n{}", log(&self.consumer_home));
        }
    }
}

fn open_confirmed(port: u16) -> TcpStream {
    let mut stream = TcpStream::connect(("127.0.0.1", port)).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(6)))
        .unwrap();
    stream
        .set_write_timeout(Some(Duration::from_secs(3)))
        .unwrap();
    stream.write_all(b"live").unwrap();
    let mut echo = [0_u8; 4];
    stream.read_exact(&mut echo).unwrap();
    assert_eq!(&echo, b"live");
    stream
}

fn assert_closed(mut stream: TcpStream) {
    let mut byte = [0_u8; 1];
    match stream.read(&mut byte) {
        Ok(0) => {}
        Err(error)
            if matches!(
                error.kind(),
                io::ErrorKind::ConnectionReset
                    | io::ErrorKind::BrokenPipe
                    | io::ErrorKind::NotConnected
            ) => {}
        other => panic!("revoked tunnel did not close within its grace: {other:?}"),
    }
}

fn assert_port_released(port: u16) {
    wait_until("mapped listener did not release its port", || {
        TcpListener::bind(("127.0.0.1", port)).is_ok()
    });
}

#[test]
fn normal_one_way_tcp_preserves_bytes_half_close_and_restart_port() {
    let _serial = serial();
    let mut nodes = Nodes::start();
    let port = nodes.port();
    nodes.ready(port);
    nodes.assert_one_way();
    let payload: Vec<u8> = (0..196_637).map(|i| (i % 251) as u8).collect();
    let mut stream = TcpStream::connect(("127.0.0.1", port)).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    stream
        .set_write_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    let mut reader = stream.try_clone().unwrap();
    let receive = thread::spawn(move || {
        let mut response = Vec::new();
        reader.read_to_end(&mut response).unwrap();
        response
    });
    stream.write_all(&payload).unwrap();
    stream.shutdown(Shutdown::Write).unwrap();
    let response = receive.join().unwrap();
    assert_eq!(response.len(), payload.len() + TAIL.len());
    let mismatch = response
        .iter()
        .zip(&payload)
        .position(|(received, sent)| received != sent);
    assert!(mismatch.is_none(), "payload mismatch at {mismatch:?}");
    assert_eq!(&response[payload.len()..], TAIL);
    drop(stream);
    nodes.restart_consumer();
    assert_eq!(
        nodes.port(),
        port,
        "restart must preserve the allocated port"
    );
    nodes.ready(port);
    nodes.consumer.stop();
    nodes.owner.stop();
    assert_port_released(port);
}

#[test]
fn owner_visibility_change_and_outbound_revoke_reclaim_existing_connections() {
    let _serial = serial();
    let mut nodes = Nodes::start();
    let port = nodes.port();
    nodes.ready(port);
    let stream = open_confirmed(port);
    nodes.owner.client().service_disable("tcp").unwrap();
    assert_closed(stream);
    nodes.wait_removed();
    assert_port_released(port);
    nodes.owner.client().service_enable("tcp").unwrap();
    let restored = nodes.port();
    nodes.ready(restored);
    let stream = open_confirmed(restored);
    let revoked = nodes
        .consumer
        .client()
        .unlink(&nodes.owner_id, Some("outbound"))
        .unwrap();
    assert_eq!(revoked.len(), 1);
    let mut stream = stream;
    thread::sleep(Duration::from_secs(1));
    stream
        .write_all(b"grace")
        .expect("existing tunnel remains writable during grace");
    let mut echoed = [0; 5];
    stream
        .read_exact(&mut echoed)
        .expect("existing tunnel remains readable during grace");
    assert_eq!(&echoed, b"grace");
    assert_closed(stream);
    nodes.wait_removed();
    assert_port_released(restored);
    nodes.restart_consumer();
    assert!(mapping(&nodes.consumer_home, &nodes.owner_id).is_none());
    assert_port_released(restored);
    nodes.consumer.stop();
    nodes.owner.stop();
}

#[test]
fn owner_inbound_unlink_preserves_original_tunnel_grace_then_reclaims() {
    let _serial = serial();
    let mut nodes = Nodes::start();
    let port = nodes.port();
    nodes.ready(port);
    let mut stream = open_confirmed(port);
    let revoked = nodes
        .owner
        .client()
        .unlink(&nodes.consumer_id, Some("inbound"))
        .unwrap();
    assert_eq!(revoked.len(), 1);
    thread::sleep(Duration::from_secs(1));
    stream
        .write_all(b"grace")
        .expect("owner keeps the captured tunnel during grace");
    let mut echoed = [0; 5];
    stream
        .read_exact(&mut echoed)
        .expect("consumer keeps the captured tunnel during grace");
    assert_eq!(&echoed, b"grace");
    assert_closed(stream);
    nodes.wait_removed();
    assert_port_released(port);
    nodes.restart_consumer();
    assert!(mapping(&nodes.consumer_home, &nodes.owner_id).is_none());
    nodes.consumer.stop();
    nodes.owner.stop();
}

#[test]
fn deleted_owner_entry_does_not_return_after_consumer_restart() {
    let _serial = serial();
    let mut nodes = Nodes::start();
    let port = nodes.port();
    nodes.ready(port);
    let stream = open_confirmed(port);
    nodes.owner.client().service_remove("tcp").unwrap();
    assert_closed(stream);
    nodes.wait_removed();
    assert_port_released(port);
    nodes.restart_consumer();
    wait_until("restarted consumer did not reconnect", || {
        nodes
            .consumer
            .client()
            .node_list()
            .unwrap()
            .iter()
            .any(|node| {
                node.node_id == nodes.owner_id
                    && node.state == nexcab_protocol::admin::NodeConnectionState::Online
            })
    });
    assert!(mapping(&nodes.consumer_home, &nodes.owner_id).is_none());
    assert_port_released(port);
    nodes.consumer.stop();
    nodes.owner.stop();
}

#[test]
fn mutual_outbound_revocation_closes_entry_without_retiring_reverse_session() {
    let _serial = serial();
    let mut nodes = Nodes::start_mode("mutual");
    let port = nodes.port();
    nodes.ready(port);
    let stream = open_confirmed(port);
    let owner_ready = format!("peer {} state=ready", nodes.consumer_id);
    let consumer_ready = format!("peer {} state=ready", nodes.owner_id);
    let before = (
        log(&nodes.owner_home).matches(&owner_ready).count(),
        log(&nodes.consumer_home).matches(&consumer_ready).count(),
    );
    let revoked = nodes
        .consumer
        .client()
        .unlink(&nodes.owner_id, Some("outbound"))
        .unwrap();
    assert_eq!(revoked.len(), 1);
    let mut stream = stream;
    thread::sleep(Duration::from_secs(1));
    stream
        .write_all(b"grace")
        .expect("existing tunnel remains writable during grace");
    let mut echoed = [0; 5];
    stream
        .read_exact(&mut echoed)
        .expect("existing tunnel remains readable during grace");
    assert_eq!(&echoed, b"grace");
    assert_closed(stream);
    nodes.wait_removed();
    wait_until("reverse relation lost its live session", || {
        nodes
            .consumer
            .client()
            .node_show(&nodes.owner_id)
            .is_ok_and(|node| node.state == nexcab_protocol::admin::NodeConnectionState::Online)
            && nodes
                .owner
                .client()
                .node_show(&nodes.consumer_id)
                .is_ok_and(|node| node.state == nexcab_protocol::admin::NodeConnectionState::Online)
    });
    assert_eq!(
        log(&nodes.owner_home).matches(&owner_ready).count(),
        before.0,
        "the reverse relation must retain its existing Ready session"
    );
    assert_eq!(
        log(&nodes.consumer_home).matches(&consumer_ready).count(),
        before.1
    );
    assert_port_released(port);
    nodes.consumer.stop();
    nodes.owner.stop();
}

#[test]
fn renaming_and_changing_upstream_preserves_existing_tunnel_and_mapping() {
    let _serial = serial();
    let mut nodes = Nodes::start();
    let port = nodes.port();
    nodes.ready(port);
    let mut old = open_confirmed(port);
    let replacement = Upstream::start();
    nodes.owner.client().service_update("tcp", &format!(
        "name = \"Renamed TCP\"\nvisibility = \"shared\"\n[[entries]]\nid = \"echo\"\nendpoint_type = \"tcp_port\"\nupstream = \"{}\"\n", replacement.address
    )).expect("update display name and upstream");
    nodes.ready(port);
    wait_until("new connections did not use the updated upstream", || {
        replacement.accepted.load(Ordering::SeqCst) > 0
    });
    // Exercise the original connection past the revocation grace boundary.
    let until = Instant::now() + Duration::from_millis(5250);
    while Instant::now() < until {
        old.write_all(b"old")
            .expect("existing tunnel remains writable");
        let mut echoed = [0_u8; 3];
        old.read_exact(&mut echoed)
            .expect("existing tunnel remains readable");
        assert_eq!(&echoed, b"old");
        thread::sleep(Duration::from_millis(40));
    }
    assert_eq!(nodes.port(), port);
    drop(old);
    nodes.consumer.stop();
    nodes.owner.stop();
    assert_port_released(port);
}

#[test]
fn fatal_mapping_worker_failure_stops_the_daemon() {
    let _serial = serial();
    let mut nodes = Nodes::start();
    // Corrupt only this test's private database to exercise fatal supervision.
    let connection = Connection::open(nodes.consumer_home.join("data/nexcab.sqlite")).unwrap();
    connection.busy_timeout(Duration::from_secs(2)).unwrap();
    connection
        .execute(
            "ALTER TABLE remote_directory_projections RENAME COLUMN snapshot TO broken_snapshot",
            [],
        )
        .unwrap();
    drop(connection);
    let _ = nodes
        .consumer
        .client()
        .unlink(&nodes.owner_id, Some("outbound"));
    let stderr = nodes.consumer.wait_failure();
    assert!(stderr.contains("node_failure"), "{stderr}");
    assert!(AdminClient::connect(&nodes.consumer.endpoint).is_err());
    nodes.owner.stop();
}
