//! Production TCP forwarding through normal daemon enrollment and service APIs.

#![cfg(unix)]

use std::io::{self, Read, Write};
use std::net::{Shutdown, SocketAddr, TcpListener, TcpStream};
use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU16, AtomicUsize, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use nexcab_client::{AdminClient, AdminError};
use nexcab_daemon::identity::Identity;
use nexcab_daemon::storage::open_offline_reader;
use nexcab_platform::paths::InstanceLock;
use nexcab_platform::{AdminEndpoint, IpcStream};
use nexcab_protocol::admin::{
    AdminErrorCode, AdminProtocolVersion, AdminRequest, AdminRequestBody, AdminResponseBody,
    CatalogAccess, CatalogQuery, MappingMode, MappingState, TcpMappingView, decode_response,
    encode_request,
};
use nexcab_protocol::frame::{read_frame, write_frame};
use nexcab_transport::public_key_fingerprint;
use rusqlite::{Connection, OpenFlags, OptionalExtension};

#[path = "common/ports.rs"]
mod ports;
use ports::free_port as free_daemon_port;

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

fn service_change<T>(what: &str, change: impl FnOnce() -> Result<T, AdminError>) {
    change().unwrap_or_else(|error| panic!("{what}: {error}"));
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
    // The running child holds the WAL open. Finish each inspection before
    // stopping it so this reader cannot hold the companion files open.
    let connection = Connection::open_with_flags(
        home.join("data/nexcab.sqlite"),
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NOFOLLOW,
    )
    .expect("read-only mapping database");
    connection.busy_timeout(Duration::from_secs(1)).unwrap();
    connection
}

/// Opens a deliberate external writer for lock and fault injection.
fn external_writer(path: &Path, timeout: Duration) -> Connection {
    let connection = Connection::open_with_flags(
        path,
        OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NOFOLLOW,
    )
    .expect("open external fixture writer");
    connection
        .busy_timeout(timeout)
        .expect("writer busy timeout");
    connection
        .pragma_update(None, "synchronous", "FULL")
        .expect("writer synchronous FULL");
    connection
}

fn stored_mapping(connection: &Connection, owner: &str) -> Option<(Option<u16>, String)> {
    connection
        .query_row(
            "SELECT assigned_port, state FROM tcp_mappings \
             WHERE source_node_id = ?1 AND entry_id = 'echo'",
            [owner],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .optional()
        .expect("read mapping")
}

fn mapping(home: &Path, owner: &str) -> Option<(Option<u16>, String)> {
    stored_mapping(&database(home), owner)
}

fn config(home: &Path, port: u16, mode: &str, pool: u16) {
    let gateway_port = free_daemon_port();
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(home)
        .unwrap();
    let path = home.join("config.toml");
    std::fs::write(&path, format!(
        "[daemon]\nport = {port}\nlisten = [\"127.0.0.1\"]\nmode = \"{mode}\"\ngateway = \"127.0.0.1:{gateway_port}\"\ntcp_pool = [{pool}, {pool}]\n"
    )).unwrap();
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).unwrap();
}

struct Nodes {
    owner: Daemon,
    consumer: Daemon,
    _upstream: Upstream,
    owner_home: PathBuf,
    owner_port: u16,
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
        Self::start_mode_with_owner_template(mode, None)
    }

    /// Starts the pair with a custom owner service TOML template. The
    /// `{upstream}` placeholder is replaced with the running upstream's
    /// `host:port`; `None` keeps the default single-`echo` registration.
    fn start_mode_with_owner_template(mode: &str, owner_template: Option<&str>) -> Self {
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
        let toml = match owner_template {
            Some(template) => template.replace("{upstream}", &upstream.address.to_string()),
            None => format!(
                "name = \"TCP\"\nvisibility = \"shared\"\n[[entries]]\nid = \"echo\"\nendpoint_type = \"tcp_port\"\nupstream = \"{}\"\n",
                upstream.address
            ),
        };
        owner
            .client()
            .service_add("tcp", &toml)
            .expect("normal service registration");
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
            owner_port,
            consumer_home,
            owner_id,
            consumer_id,
            temp,
        }
    }

    /// The running loopback upstream address of the owner `tcp_port` group.
    fn upstream_address(&self) -> SocketAddr {
        self._upstream.address
    }

    /// The full mapping row of one entry: port, state, mode, diagnostic code
    /// and update stamp; `None` while the row does not exist.
    fn mapping_row_opt(
        &self,
        home: &Path,
        entry: &str,
    ) -> Option<(Option<u16>, String, String, String, i64)> {
        database(home)
            .query_row(
                "SELECT assigned_port, state, mode, COALESCE(last_error, ''), updated_at \
             FROM tcp_mappings WHERE source_node_id = ?1 AND entry_id = ?2",
                [&self.owner_id, entry],
                |row| {
                    Ok((
                        row.get(0)?,
                        row.get(1)?,
                        row.get(2)?,
                        row.get(3)?,
                        row.get(4)?,
                    ))
                },
            )
            .optional()
            .expect("read mapping row")
    }

    /// The full mapping row of one entry, requiring it to exist.
    fn mapping_row(&self, home: &Path, entry: &str) -> (Option<u16>, String, String, String, i64) {
        self.mapping_row_opt(home, entry).expect("mapping row")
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
    service_change("disable tcp", || {
        nodes.owner.client().service_disable("tcp")
    });
    assert_closed(stream);
    nodes.wait_removed();
    assert_port_released(port);
    service_change("enable tcp", || nodes.owner.client().service_enable("tcp"));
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
fn idle_owner_unlink_reclaims_the_remote_mapping_without_a_tunnel() {
    let _serial = serial();
    let mut nodes = Nodes::start();
    // Wait for the synced mapping without opening a stream. A live tunnel
    // would itself defer session retirement and mask a lost notification.
    let port = nodes.port();
    let revoked = nodes
        .owner
        .client()
        .unlink(&nodes.consumer_id, None)
        .unwrap();
    assert_eq!(revoked.len(), 1);
    assert_eq!(revoked[0].direction, "inbound");
    nodes.wait_removed();
    let state: String = database(&nodes.consumer_home)
        .query_row(
            "SELECT state FROM relations WHERE peer = ?1 AND direction = 'outbound' AND grant_id = ?2",
            [&nodes.owner_id, &revoked[0].grant_id],
            |row| row.get(0),
        )
        .expect("matching outbound grant");
    assert_eq!(state, "revoked");
    assert_port_released(port);
    nodes.restart_consumer();
    assert!(mapping(&nodes.consumer_home, &nodes.owner_id).is_none());
    assert_port_released(port);
    assert_eq!(nodes._upstream.accepted.load(Ordering::SeqCst), 0);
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
fn revoked_manual_mapping_stays_unusable_during_failed_cleanup_and_restarts_as_auto() {
    let _serial = serial();
    let mut nodes = Nodes::start();
    let pool_port = nodes.port();
    nodes.ready(pool_port);
    let manual_port = free_port();
    let view = set_port_view(
        &mut nodes.consumer.client(),
        &nodes.owner_id,
        "echo",
        manual_port,
    );
    assert_eq!(view.mode, MappingMode::Manual);
    let old_stream = open_confirmed(manual_port);

    let data = nodes.consumer_home.join("data");
    let path = data.join("nexcab.sqlite");
    external_writer(&path, Duration::from_secs(2))
        .execute_batch(
            "CREATE TRIGGER fail_mapping_cleanup BEFORE DELETE ON tcp_mappings
             WHEN OLD.entry_id = 'echo'
             BEGIN SELECT RAISE(ABORT, 'mapping cleanup blocked'); END;",
        )
        .expect("block only mapping cleanup");

    let revoked = nodes
        .consumer
        .client()
        .unlink(&nodes.owner_id, Some("outbound"))
        .expect("revocation commits while mapping deletion fails");
    assert_eq!(revoked.len(), 1);
    let old_grant = &revoked[0].grant_id;
    let owner_id = nodes.owner_id.clone();
    let mapping_row = |connection: &Connection| {
        connection
            .query_row(
                "SELECT grant_id, assigned_port, mode FROM tcp_mappings
                 WHERE source_node_id = ?1 AND entry_id = 'echo'",
                [&owner_id],
                |row| {
                    Ok((
                        row.get::<_, String>(0)?,
                        row.get::<_, u16>(1)?,
                        row.get::<_, String>(2)?,
                    ))
                },
            )
            .expect("retained mapping row")
    };
    let remote_request = format!(
        "GET /node:{}/tcp/echo HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
        nodes.owner_id
    );
    let consumer_gateway = gateway_address(&nodes.consumer_home);
    let response = gateway_exchange(consumer_gateway, &remote_request);
    assert_eq!(response.status, 404);
    assert!(response.location.is_none());
    assert_port_released(manual_port);
    assert!(TcpStream::connect(("127.0.0.1", manual_port)).is_err());
    let retained = mapping_row(&database(&nodes.consumer_home));
    assert_eq!(
        (&retained.0, retained.1, retained.2.as_str()),
        (old_grant, manual_port, "manual")
    );
    assert_closed(old_stream);

    let invite = nodes
        .owner
        .client()
        .invite("outbound", 60)
        .expect("reinvite");
    let identity = Identity::load_or_create(&nodes.owner_home.join("identity")).unwrap();
    let pin = public_key_fingerprint(identity.keypair().public_key());
    let linked = nodes
        .consumer
        .client()
        .link(
            &format!("127.0.0.1:{}", nodes.owner_port),
            &invite.token,
            &pin,
        )
        .expect("reauthorize the same service");
    assert_eq!(linked.state, "committed");
    let new_grant = &linked.grants[0].grant_id;
    assert_ne!(old_grant, new_grant);
    wait_until("replacement grant did not sync its projection", || {
        database(&nodes.consumer_home)
            .query_row(
                "SELECT EXISTS (
                     SELECT 1 FROM remote_directory_projections
                     WHERE source_node_id = ?1 AND grant_id = ?2
                 )",
                [&nodes.owner_id, new_grant],
                |row| row.get::<_, bool>(0),
            )
            .expect("read replacement projection")
    });
    assert_eq!(mapping_row(&database(&nodes.consumer_home)), retained);
    assert!(
        nodes
            .consumer
            .client()
            .tcp_mapping_list()
            .unwrap()
            .is_empty()
    );
    let response = gateway_exchange(consumer_gateway, &remote_request);
    assert_eq!(response.status, 404);
    assert!(response.location.is_none());
    assert_port_released(manual_port);

    // Remove the injection after stop while leaving the stale manual row in
    // place. Cold startup must reconcile it against the replacement grant.
    nodes.consumer.stop();
    {
        let _instance =
            InstanceLock::acquire(&data.join("nexcab.lock")).expect("stopped consumer lock");
        external_writer(&path, Duration::from_secs(2))
            .execute_batch("DROP TRIGGER fail_mapping_cleanup")
            .expect("repair mapping cleanup");
        let connection = open_offline_reader(&path).expect("open offline inspector");
        assert_eq!(mapping_row(&connection), retained);
    }
    nodes.restart_consumer();
    wait_until("replacement mapping was not rebuilt", || {
        mapping(&nodes.consumer_home, &nodes.owner_id)
            .is_some_and(|(port, state)| port == Some(pool_port) && state == "active")
    });
    nodes.ready(pool_port);
    let mapping = mapping_row(&database(&nodes.consumer_home));
    assert_eq!(
        (&mapping.0, mapping.1, mapping.2.as_str()),
        (new_grant, pool_port, "auto")
    );
    let response = gateway_exchange(gateway_address(&nodes.consumer_home), &remote_request);
    assert_eq!(response.status, 302);
    assert_eq!(
        response.location.as_deref(),
        Some(format!("http://127.0.0.1:{pool_port}/").as_str())
    );
    assert_port_released(manual_port);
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
    service_change("remove tcp", || nodes.owner.client().service_remove("tcp"));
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
    nodes.ready(nodes.port());
    // Corrupt only this test's private database to exercise fatal supervision.
    let connection = external_writer(
        &nodes.consumer_home.join("data/nexcab.sqlite"),
        Duration::from_secs(2),
    );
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

// ---- Management protocol 1.5 mapping management over real daemons ----

/// A free loopback port released immediately for the worker to bind later.
fn free_port() -> u16 {
    static NEXT: AtomicU16 = AtomicU16::new(44_000);
    for _ in 0..1000 {
        let port = NEXT.fetch_add(32, Ordering::Relaxed);
        if let Ok(listener) = TcpListener::bind(("127.0.0.1", port)) {
            drop(listener);
            return port;
        }
    }
    panic!("no free loopback port for the mapping management test");
}

/// A loopback port held by a test listener for the whole guard lifetime.
struct HeldPort {
    // The listener is only held to keep the port occupied; it is never read.
    _listener: TcpListener,
    port: u16,
}

fn hold_port() -> HeldPort {
    static NEXT: AtomicU16 = AtomicU16::new(45_000);
    for _ in 0..1000 {
        let port = NEXT.fetch_add(32, Ordering::Relaxed);
        if let Ok(listener) = TcpListener::bind(("127.0.0.1", port)) {
            let bound = listener.local_addr().unwrap().port();
            return HeldPort {
                _listener: listener,
                port: bound,
            };
        }
    }
    panic!("no free loopback port for the occupied-port test");
}

/// Sends one management request and returns the stable server error pair.
fn server_error(client: &mut AdminClient, body: AdminRequestBody) -> (AdminErrorCode, String) {
    match client.request(body) {
        Err(AdminError::ServerError { code, message }) => (code, message),
        other => panic!("expected a server error, got {other:?}"),
    }
}

/// Successful `tcp_mapping_set_port` view.
fn set_port_view(client: &mut AdminClient, source: &str, entry: &str, port: u16) -> TcpMappingView {
    let response = client
        .request(AdminRequestBody::TcpMappingSetPort {
            source_node_ref: source.to_owned(),
            entry_id: entry.to_owned(),
            port: u32::from(port),
        })
        .unwrap_or_else(|error| panic!("tcp_mapping_set_port failed: {error}"));
    match response {
        AdminResponseBody::TcpMappingSetPort { mapping } => mapping,
        other => panic!("unexpected set_port body: {other:?}"),
    }
}

/// Successful `tcp_mapping_set_auto` view.
fn set_auto_view(client: &mut AdminClient, source: &str, entry: &str) -> TcpMappingView {
    let response = client
        .request(AdminRequestBody::TcpMappingSetAuto {
            source_node_ref: source.to_owned(),
            entry_id: entry.to_owned(),
        })
        .unwrap_or_else(|error| panic!("tcp_mapping_set_auto failed: {error}"));
    match response {
        AdminResponseBody::TcpMappingSetAuto { mapping } => mapping,
        other => panic!("unexpected set_auto body: {other:?}"),
    }
}

#[test]
fn admin_1_5_tcp_mapping_management_commands() {
    let _serial = serial();
    let mut nodes = Nodes::start_mode_with_owner_template(
        "outbound",
        Some(
            "name = \"TCP\"\nvisibility = \"shared\"\n[[entries]]\nid = \"echo\"\nendpoint_type = \"tcp_port\"\nupstream = \"{upstream}\"\n[[entries]]\nid = \"echo2\"\nendpoint_type = \"tcp_port\"\nupstream = \"{upstream}\"\n",
        ),
    );
    let pool_port = nodes.port();
    nodes.ready(pool_port);
    // The second entry exhausts the single-port pool and stays unallocated.
    wait_until("second mapping did not settle as unallocated", || {
        matches!(
            nodes.mapping_row_opt(&nodes.consumer_home, "echo2"),
            Some((None, state, ..)) if state == "unallocated"
        )
    });
    assert_eq!(
        nodes.mapping_row(&nodes.consumer_home, "echo2").3,
        "pool_exhausted"
    );

    let mut client = nodes.consumer.client();
    // list: sorted by (source_node_id, entry_id) with omitted optional keys.
    let response = client
        .request(AdminRequestBody::TcpMappingList)
        .expect("tcp_mapping_list");
    let mappings = match response {
        AdminResponseBody::TcpMappingList { mappings } => mappings,
        other => panic!("unexpected body: {other:?}"),
    };
    assert_eq!(mappings.len(), 2);
    assert_eq!(mappings[0].source_node_id, nodes.owner_id);
    assert_eq!(mappings[0].entry_id, "echo");
    assert_eq!(mappings[0].assigned_port, Some(pool_port));
    assert_eq!(mappings[0].mode, MappingMode::Auto);
    assert_eq!(mappings[0].state, MappingState::Active);
    assert_eq!(mappings[0].last_error, None);
    assert_eq!(mappings[1].entry_id, "echo2");
    assert_eq!(mappings[1].assigned_port, None);
    assert_eq!(mappings[1].mode, MappingMode::Auto);
    assert_eq!(mappings[1].state, MappingState::Unallocated);
    assert_eq!(mappings[1].last_error.as_deref(), Some("pool_exhausted"));

    // show: the same view for one entry.
    let response = client
        .request(AdminRequestBody::TcpMappingShow {
            source_node_ref: nodes.owner_id.clone(),
            entry_id: "echo".to_owned(),
        })
        .expect("tcp_mapping_show");
    let shown = match response {
        AdminResponseBody::TcpMappingShow { mapping } => mapping,
        other => panic!("unexpected body: {other:?}"),
    };
    assert_eq!(shown, mappings[0]);

    // Idempotent set_port on the current port: auto becomes manual, no rebind.
    let view = set_port_view(&mut client, &nodes.owner_id, "echo", pool_port);
    assert_eq!(view.mode, MappingMode::Manual);
    assert_eq!(view.state, MappingState::Active);
    assert_eq!(view.assigned_port, Some(pool_port));

    // A manual port outside the pool succeeds and forwards bytes.
    let manual_port = free_port();
    let view = set_port_view(&mut client, &nodes.owner_id, "echo2", manual_port);
    assert_eq!(view.mode, MappingMode::Manual);
    assert_eq!(view.state, MappingState::Active);
    assert_eq!(view.assigned_port, Some(manual_port));
    nodes.ready(manual_port);
    // The same port again is an idempotent success.
    let view = set_port_view(&mut client, &nodes.owner_id, "echo2", manual_port);
    assert_eq!(view.mode, MappingMode::Manual);
    assert_eq!(view.assigned_port, Some(manual_port));

    // The management endpoint rejects port zero even without CLI validation.
    let before = nodes.mapping_row(&nodes.consumer_home, "echo2");
    let (code, message) = server_error(
        &mut client,
        AdminRequestBody::TcpMappingSetPort {
            source_node_ref: nodes.owner_id.clone(),
            entry_id: "echo2".to_owned(),
            port: 0,
        },
    );
    assert_eq!(code, AdminErrorCode::InvalidTcpRequest);
    assert_eq!(message, "invalid tcp mapping request");
    assert_eq!(before, nodes.mapping_row(&nodes.consumer_home, "echo2"));
    drop(open_confirmed(manual_port));

    // A conflict must also preserve the old mapping.
    let (code, message) = server_error(
        &mut client,
        AdminRequestBody::TcpMappingSetPort {
            source_node_ref: nodes.owner_id.clone(),
            entry_id: "echo2".to_owned(),
            port: u32::from(pool_port),
        },
    );
    assert_eq!(code, AdminErrorCode::TcpPortConflict);
    assert_eq!(message, "tcp port is already assigned to another mapping");
    let after = nodes.mapping_row(&nodes.consumer_home, "echo2");
    assert_eq!(before, after, "conflict must preserve the whole row");
    drop(open_confirmed(pool_port));

    // External listener occupation: bind failure is classified unavailable
    // and the old row and listener stay untouched.
    let held = hold_port();
    let (code, message) = server_error(
        &mut client,
        AdminRequestBody::TcpMappingSetPort {
            source_node_ref: nodes.owner_id.clone(),
            entry_id: "echo2".to_owned(),
            port: u32::from(held.port),
        },
    );
    assert_eq!(code, AdminErrorCode::TcpPortUnavailable);
    assert_eq!(message, "tcp port is unavailable");
    let after = nodes.mapping_row(&nodes.consumer_home, "echo2");
    assert_eq!(before, after, "bind failure must preserve the whole row");
    drop(open_confirmed(manual_port));
    drop(held);

    // Restore auto with the pool occupied by another row: exhausted, and the
    // manual row is preserved without a half-written unallocated row.
    let (code, message) = server_error(
        &mut client,
        AdminRequestBody::TcpMappingSetAuto {
            source_node_ref: nodes.owner_id.clone(),
            entry_id: "echo2".to_owned(),
        },
    );
    assert_eq!(code, AdminErrorCode::TcpPoolExhausted);
    assert_eq!(message, "tcp port pool is exhausted");
    let after = nodes.mapping_row(&nodes.consumer_home, "echo2");
    assert_eq!(before, after, "exhausted restore must preserve the row");

    // Restore auto inside the pool keeps the port and switches mode back.
    let view = set_auto_view(&mut client, &nodes.owner_id, "echo");
    assert_eq!(view.mode, MappingMode::Auto);
    assert_eq!(view.state, MappingState::Active);
    assert_eq!(view.assigned_port, Some(pool_port));

    // Restore auto outside the pool reassigns from the pool: move `echo` out
    // first so the pool port is free for `echo2`.
    let outside = free_port();
    let view = set_port_view(&mut client, &nodes.owner_id, "echo", outside);
    assert_eq!(view.mode, MappingMode::Manual);
    assert_eq!(view.assigned_port, Some(outside));
    let view = set_auto_view(&mut client, &nodes.owner_id, "echo2");
    assert_eq!(view.mode, MappingMode::Auto);
    assert_eq!(view.assigned_port, Some(pool_port));
    nodes.ready(pool_port);
    assert_port_released(manual_port);

    // The manual port persists across a consumer restart.
    nodes.restart_consumer();
    wait_until("restarted consumer did not restore the manual port", || {
        matches!(
            nodes.mapping_row_opt(&nodes.consumer_home, "echo"),
            Some((Some(port), ..)) if port == outside
        )
    });
    let row = nodes.mapping_row(&nodes.consumer_home, "echo");
    assert_eq!(row.2, "manual");
    let row = nodes.mapping_row(&nodes.consumer_home, "echo2");
    assert_eq!(row.0, Some(pool_port));
    assert_eq!(row.2, "auto");
    nodes.ready(outside);
    nodes.ready(pool_port);

    // Mapping queries do not add listeners or change rows. The administration
    // server serves one connection at a time until disconnect, so this client
    // must be dropped before the next connection below is opened.
    let before_echo = nodes.mapping_row(&nodes.consumer_home, "echo");
    let before_echo2 = nodes.mapping_row(&nodes.consumer_home, "echo2");
    {
        let mut client = nodes.consumer.client();
        let _ = client
            .request(AdminRequestBody::TcpMappingList)
            .expect("list after restart");
        let _ = client
            .request(AdminRequestBody::TcpMappingShow {
                source_node_ref: nodes.owner_id.clone(),
                entry_id: "echo".to_owned(),
            })
            .expect("show after restart");
    }
    assert_eq!(nodes.mapping_row(&nodes.consumer_home, "echo"), before_echo);
    assert_eq!(
        nodes.mapping_row(&nodes.consumer_home, "echo2"),
        before_echo2
    );
    nodes.ready(outside);
    nodes.ready(pool_port);

    // A future-minor same-major request is clamped to the server version and
    // keeps the same connection usable for subsequent requests.
    let mut stream = IpcStream::connect(&nodes.consumer.endpoint).expect("raw admin connection");
    let future_minor = AdminProtocolVersion::new(1, 4);
    let payload = encode_request(&AdminRequest {
        protocol: future_minor,
        body: AdminRequestBody::TcpMappingList,
    })
    .expect("encode future-minor request");
    write_frame(&mut stream, &payload).expect("write future-minor request");
    let frame = read_frame(&mut stream)
        .expect("read future-minor response")
        .expect("response frame");
    let response = decode_response(&frame).expect("decode future-minor response");
    assert_eq!(
        response.protocol,
        nexcab_protocol::admin::ADMIN_PROTOCOL_VERSION
    );
    assert!(matches!(
        response.body,
        AdminResponseBody::TcpMappingList { .. }
    ));
    let payload = encode_request(&AdminRequest {
        protocol: future_minor,
        body: AdminRequestBody::Ping,
    })
    .expect("encode ping");
    write_frame(&mut stream, &payload).expect("write ping");
    let frame = read_frame(&mut stream)
        .expect("read pong")
        .expect("pong frame");
    let response = decode_response(&frame).expect("decode pong");
    assert_eq!(response.body, AdminResponseBody::Pong);
    // Close the raw connection before stopping so the serving loop returns to
    // accepting instead of idling on this connection.
    drop(stream);

    nodes.consumer.stop();
    nodes.owner.stop();
    assert_port_released(outside);
    assert_port_released(pool_port);
}

// ---- Continuous management queries under directory updates and stop ----

/// Counters of one continuous `tcp_mapping_list` producer thread.
#[derive(Default)]
struct MappingQueryLoad {
    /// Successful listing round trips.
    answered: AtomicUsize,
    /// Failures observed before the stop signal; the active administration
    /// path must stay healthy, so this stays zero.
    errors_before_stop: AtomicUsize,
    /// Failures observed after the stop signal; the released endpoint proves
    /// the query connections were closed by the stop.
    errors_after_stop: AtomicUsize,
}

/// Runs `tcp_mapping_list` round trips over short-lived management
/// connections until `exit` is set. `stop_signal` marks the point where the
/// consumer began shutting down, so late failures are expected and recorded
/// separately from active-phase failures.
fn spawn_mapping_query_load(
    endpoint: AdminEndpoint,
    exit: Arc<AtomicBool>,
    stop_signal: Arc<AtomicBool>,
    counters: Arc<MappingQueryLoad>,
) -> thread::JoinHandle<()> {
    thread::spawn(move || {
        while !exit.load(Ordering::Acquire) {
            let outcome =
                AdminClient::connect(&endpoint).and_then(|mut client| client.tcp_mapping_list());
            match outcome {
                Ok(_) => {
                    counters.answered.fetch_add(1, Ordering::SeqCst);
                }
                Err(_) => {
                    if stop_signal.load(Ordering::Acquire) {
                        counters.errors_after_stop.fetch_add(1, Ordering::SeqCst);
                    } else {
                        counters.errors_before_stop.fetch_add(1, Ordering::SeqCst);
                    }
                }
            }
            // No pacing sleep: the synchronous round trip bounds the request
            // rate on its own (one connection at a time, each awaited before
            // the next connect), so the listen backlog cannot overflow. The
            // administration service stays continuously loaded instead of
            // leaving millisecond gaps where the mapping worker's command
            // queue would drain empty between requests.
        }
    })
}

/// Stops the producer thread on scope exit, including test-failure unwinding.
struct MappingQueryLoadGuard {
    exit: Arc<AtomicBool>,
    join: Option<thread::JoinHandle<()>>,
}

impl Drop for MappingQueryLoadGuard {
    fn drop(&mut self) {
        self.exit.store(true, Ordering::Release);
        if let Some(join) = self.join.take() {
            let _ = join.join();
        }
    }
}

/// Sends SIGTERM and returns the captured stderr after a successful stop.
fn stop_capturing_stderr(daemon: &mut Daemon) -> String {
    let Some(mut child) = daemon.child.take() else {
        panic!("daemon was already stopped");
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
    stderr
}

/// Parses the standalone `released_at_t0` duration of the shutdown timing
/// line into milliseconds. The `admin_released_at_t0=` field never matches
/// because the search key includes the leading space of the standalone key.
fn released_at_t0_ms(stderr: &str) -> Option<f64> {
    const KEY: &str = " released_at_t0=";
    let line = stderr
        .lines()
        .find(|line| line.contains("shutdown timing:") && line.contains(KEY))?;
    let rest = &line[line.find(KEY)? + KEY.len()..];
    let value = &rest[..rest.find(' ').unwrap_or(rest.len())];
    if let Some(millis) = value.strip_suffix("ms") {
        millis.parse::<f64>().ok()
    } else if let Some(seconds) = value.strip_suffix('s') {
        seconds.parse::<f64>().ok().map(|value| value * 1000.0)
    } else if let Some(micros) = value.strip_suffix("µs") {
        micros.parse::<f64>().ok().map(|value| value / 1000.0)
    } else if let Some(nanos) = value.strip_suffix("ns") {
        nanos.parse::<f64>().ok().map(|value| value / 1_000_000.0)
    } else {
        None
    }
}

/// Under continuous `tcp_mapping_list` load the consumer administration
/// service and mapping worker stay busy while an outbound revocation still
/// removes the mapping row and releases the port within the existing WAIT,
/// and a SIGTERM under the same load exits cleanly within the shared
/// T0+200ms budget with the query connections closed.
#[test]
fn continuous_mapping_queries_survive_outbound_revoke_and_bounded_stop() {
    let _serial = serial();
    let mut nodes = Nodes::start();
    let port = nodes.port();
    nodes.ready(port);

    // Keep the consumer administration service and mapping worker busy with
    // continuous read-only listing round trips.
    let exit = Arc::new(AtomicBool::new(false));
    let stop_signal = Arc::new(AtomicBool::new(false));
    let counters = Arc::new(MappingQueryLoad::default());
    let join = spawn_mapping_query_load(
        nodes.consumer.endpoint.clone(),
        Arc::clone(&exit),
        Arc::clone(&stop_signal),
        Arc::clone(&counters),
    );
    let _guard = MappingQueryLoadGuard {
        exit: Arc::clone(&exit),
        join: Some(join),
    };
    wait_until("continuous mapping queries were never answered", || {
        counters.answered.load(Ordering::SeqCst) > 0
    });

    // Revoke the consumer outbound edge while the queries keep arriving: the
    // mapping row must disappear and the port be released within the
    // existing WAIT, and the queries must keep being answered throughout.
    let answered_before_revoke = counters.answered.load(Ordering::SeqCst);
    let revoked = nodes
        .consumer
        .client()
        .unlink(&nodes.owner_id, Some("outbound"))
        .expect("unlink outbound under continuous queries");
    assert_eq!(revoked.len(), 1);
    nodes.wait_removed();
    assert_port_released(port);
    // The producer keeps answering after the revoke; a bounded wait keeps
    // the measurement independent of the producer's pacing, while a dead
    // or stalled producer still fails the timeout.
    wait_until("queries stopped being answered during the revoke", || {
        counters.answered.load(Ordering::SeqCst) > answered_before_revoke
    });

    // Stop the consumer while the queries keep arriving.
    stop_signal.store(true, Ordering::Release);
    let stderr = stop_capturing_stderr(&mut nodes.consumer);

    // Clean stop under continuous query load: no failure bits anywhere and
    // the shared release budget holds.
    assert!(
        !stderr.contains("gateway shutdown budget:"),
        "shutdown reported failure bits: {stderr}"
    );
    assert!(
        !stderr.contains("shutdown exceeded total budget"),
        "shutdown exceeded the total budget: {stderr}"
    );
    let log = log(&nodes.consumer_home);
    let sequence = log
        .lines()
        .find(|line| line.contains("gateway shutdown sequence:"))
        .unwrap_or_else(|| panic!("missing gateway shutdown sequence: {log}"));
    assert!(sequence.contains("failures=none"), "{sequence}");
    assert!(sequence.contains("threads_unjoined=0"), "{sequence}");
    assert!(sequence.contains("unjoined_threads=none"), "{sequence}");
    assert!(
        !log.contains("gateway shutdown budget:"),
        "log reported failure bits: {log}"
    );
    let released_ms = released_at_t0_ms(&stderr)
        .unwrap_or_else(|| panic!("missing released_at_t0 timing: {stderr}"));
    assert!(
        released_ms <= 200.0,
        "shared deadline exceeded: released_at_t0={released_ms}ms in {stderr}"
    );

    // The stop closed the query connections: after the endpoint release
    // every producer attempt fails, and the active phase stayed healthy.
    wait_until("query connections were not closed by the stop", || {
        counters.errors_after_stop.load(Ordering::SeqCst) > 0
    });
    exit.store(true, Ordering::Release);
    let counters_snapshot = (
        counters.answered.load(Ordering::SeqCst),
        counters.errors_before_stop.load(Ordering::SeqCst),
        counters.errors_after_stop.load(Ordering::SeqCst),
    );
    assert_eq!(
        counters_snapshot.1, 0,
        "the administration path must stay healthy for the whole active load: \
         answered={}, errors_before_stop={}, errors_after_stop={}",
        counters_snapshot.0, counters_snapshot.1, counters_snapshot.2
    );
    assert!(
        counters_snapshot.0 > 1,
        "continuous queries were not answered"
    );

    // The administration endpoint and the mapping port are released.
    assert!(
        AdminClient::connect(&nodes.consumer.endpoint).is_err(),
        "administration endpoint survived the stop"
    );
    assert_port_released(port);
    nodes.owner.stop();
}

/// Under a persistent external enrollment-store write lock the management
/// unlink enters its bounded contention retry on the administration thread.
/// A SIGTERM during that retry must still release within the shared
/// T0+200ms budget and exit cleanly: the retry observes the stop instead of
/// sitting out its deadline, and nothing is revoked while the lock is held.
#[test]
fn unlink_under_write_lock_stop_stays_within_shared_budget() {
    let _serial = serial();
    let mut nodes = Nodes::start();
    let port = nodes.port();
    nodes.ready(port);

    // Hold a real BEGIN IMMEDIATE write lock on the consumer enrollment
    // database. The daemon store runs the zero-wait busy policy, so every
    // unlink attempt fails immediately and the bounded retry engages.
    let locker_path = nodes.consumer_home.join("data/nexcab.sqlite");
    let (held_tx, held_rx) = std::sync::mpsc::channel();
    let (release_tx, release_rx) = std::sync::mpsc::channel();
    let locker = thread::spawn(move || {
        let connection = external_writer(&locker_path, Duration::from_secs(5));
        connection
            .execute_batch("BEGIN IMMEDIATE")
            .expect("acquire BEGIN IMMEDIATE write lock");
        held_tx.send(()).expect("signal lock held");
        let _ = release_rx.recv();
        connection
            .execute_batch("ROLLBACK")
            .expect("release write lock");
    });
    held_rx.recv().expect("lock held");

    // Issue the unlink on a separate thread: the administration request
    // blocks inside the daemon's bounded retry for up to the whole budget.
    let endpoint = nodes.consumer.endpoint.clone();
    let owner_id = nodes.owner_id.clone();
    let unlink_thread = thread::spawn(move || {
        let mut client = AdminClient::connect(&endpoint).expect("admin connection");
        client.unlink(&owner_id, Some("outbound"))
    });
    // Give the daemon's retry loop time to engage under the lock.
    thread::sleep(Duration::from_millis(500));

    // SIGTERM while the administration thread waits inside the retry: the
    // shared release budget must still hold and the stop must stay clean.
    let stderr = stop_capturing_stderr(&mut nodes.consumer);
    assert!(
        !stderr.contains("gateway shutdown budget:"),
        "shutdown reported failure bits: {stderr}"
    );
    assert!(
        !stderr.contains("shutdown exceeded total budget"),
        "shutdown exceeded the total budget: {stderr}"
    );
    let released_ms = released_at_t0_ms(&stderr)
        .unwrap_or_else(|| panic!("missing released_at_t0 timing: {stderr}"));
    assert!(
        released_ms <= 200.0,
        "shared deadline exceeded: released_at_t0={released_ms}ms in {stderr}"
    );

    // The blocked administration request must not have committed a
    // revocation: the connection is answered with an error (or closed by
    // the stop), never with a committed unlink.
    let unlink_outcome = unlink_thread.join().expect("unlink thread must not panic");
    assert!(
        unlink_outcome.is_err(),
        "the stopped unlink must not report a committed revocation: {unlink_outcome:?}"
    );

    // Release the write lock and verify nothing was persisted: the outbound
    // relation stays active at its original epoch and the mapping row is
    // untouched.
    release_tx.send(()).expect("release write lock");
    locker.join().expect("locker thread");
    let data = nodes.consumer_home.join("data");
    let _instance =
        InstanceLock::acquire(&data.join("nexcab.lock")).expect("stopped consumer lock");
    let connection =
        open_offline_reader(&data.join("nexcab.sqlite")).expect("open offline inspector");
    let relation = connection
        .query_row(
            "SELECT state, epoch FROM relations WHERE peer = ?1 AND direction = 'outbound'",
            [&nodes.owner_id],
            |row| -> Result<(String, i64), rusqlite::Error> { Ok((row.get(0)?, row.get(1)?)) },
        )
        .expect("outbound relation row");
    assert_eq!(
        (relation.0.as_str(), relation.1),
        ("active", 1),
        "the stopped retry must not revoke the outbound relation or bump its epoch"
    );
    assert!(
        stored_mapping(&connection, &nodes.owner_id).is_some(),
        "the stopped retry must not delete the TCP mapping row"
    );
    nodes.owner.stop();
}

// ---- Gateway /tcp/ redirect paths over real daemons ----

/// One parsed HTTP response for the `/tcp/` redirect checks.
struct GatewayResponse {
    status: u16,
    location: Option<String>,
    allow: Option<String>,
    connection: Option<String>,
    body: Vec<u8>,
}

fn gateway_exchange(gateway: SocketAddr, request: &str) -> GatewayResponse {
    let mut stream = TcpStream::connect(gateway).expect("gateway connect");
    stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .expect("read timeout");
    stream
        .set_write_timeout(Some(Duration::from_secs(5)))
        .expect("write timeout");
    stream.write_all(request.as_bytes()).expect("write request");
    let mut raw = Vec::new();
    stream.read_to_end(&mut raw).expect("read response");
    let split = raw
        .windows(4)
        .position(|window| window == b"\r\n\r\n")
        .expect("response head terminator");
    let head = String::from_utf8_lossy(&raw[..split]).into_owned();
    let body = raw[split + 4..].to_vec();
    let mut lines = head.lines();
    let status_line = lines.next().expect("status line");
    let status: u16 = status_line
        .split_whitespace()
        .nth(1)
        .expect("status code")
        .parse()
        .expect("numeric status");
    let mut location = None;
    let mut allow = None;
    let mut connection = None;
    for line in lines {
        let Some((name, value)) = line.split_once(':') else {
            continue;
        };
        let name = name.trim().to_ascii_lowercase();
        let value = value.trim().to_owned();
        match name.as_str() {
            "location" => location = Some(value),
            "allow" => allow = Some(value),
            "connection" => connection = Some(value),
            _ => {}
        }
    }
    GatewayResponse {
        status,
        location,
        allow,
        connection,
        body,
    }
}

/// The most recently logged gateway listening address of one home.
fn gateway_address(home: &Path) -> SocketAddr {
    let text = log(home);
    let line = text
        .lines()
        .rev()
        .find(|line| line.contains("gateway listening: http://"))
        .expect("gateway listening log line");
    let start = line.find("http://").unwrap() + "http://".len();
    let end = start + line[start..].find(" pid=").expect("pid suffix");
    line[start..end].parse().expect("gateway address")
}

#[test]
fn gateway_tcp_redirect_local_and_remote_entries() {
    let _serial = serial();
    let mut nodes = Nodes::start();
    let port = nodes.port();
    nodes.ready(port);
    let owner_gateway = gateway_address(&nodes.owner_home);
    let consumer_gateway = gateway_address(&nodes.consumer_home);
    let upstream = nodes.upstream_address();
    let get = |gateway: SocketAddr, path: &str| {
        gateway_exchange(
            gateway,
            &format!("GET {path} HTTP/1.1\r\nHost: local\r\nConnection: close\r\n\r\n"),
        )
    };

    // Local redirect on the owner gateway: 302 to the upstream root address.
    let response = get(owner_gateway, "/tcp/echo");
    assert_eq!(response.status, 302);
    assert_eq!(
        response.location.as_deref(),
        Some(format!("http://{upstream}/").as_str())
    );
    assert_eq!(response.connection.as_deref(), Some("close"));
    assert!(response.body.is_empty());

    // Non-GET on the reserved family: 405 with Allow: GET.
    let response = gateway_exchange(
        owner_gateway,
        "POST /tcp/echo HTTP/1.1\r\nHost: local\r\nConnection: close\r\nContent-Length: 0\r\n\r\n",
    );
    assert_eq!(response.status, 405);
    assert_eq!(response.allow.as_deref(), Some("GET"));

    // Local non-tcp entry: 404.
    service_change("http group registration", || {
        nodes.owner.client().service_add(
            "web",
            "name = \"Web\"\nvisibility = \"local\"\n[[entries]]\nid = \"api\"\nendpoint_type = \"http_path\"\nendpoint = \"/web/\"\nupstream = \"http://127.0.0.1:9/\"\n",
        )
    });
    assert_eq!(get(owner_gateway, "/tcp/api").status, 404);

    // Remote redirect on the consumer gateway while the mapping is stably
    // active: full id and display name both redirect to the loopback mapping
    // root.
    let display = format!("node-{}", &nodes.owner_id[..8]);
    let expected = format!("http://127.0.0.1:{port}/");
    let response = get(
        consumer_gateway,
        &format!("/node:{}/tcp/echo", nodes.owner_id),
    );
    assert_eq!(response.status, 302);
    assert_eq!(response.location.as_deref(), Some(expected.as_str()));
    assert_eq!(response.connection.as_deref(), Some("close"));
    assert!(response.body.is_empty());
    let response = get(consumer_gateway, &format!("/node:{display}/tcp/echo"));
    assert_eq!(response.status, 302);
    assert_eq!(response.location.as_deref(), Some(expected.as_str()));

    // A local alias and a unique ID prefix resolve to the same mapping.
    let mut client = nodes.consumer.client();
    client
        .node_alias_set(&nodes.owner_id, "Tcp-Owner")
        .expect("assign owner alias");
    let prefix = &nodes.owner_id[..8];
    for reference in ["tcp-owner", prefix] {
        let response = get(consumer_gateway, &format!("/node:{reference}/tcp/echo"));
        assert_eq!(response.status, 302);
        assert_eq!(response.location.as_deref(), Some(expected.as_str()));
    }

    // Even an alias assigned before enrollment participates in ambiguity.
    let other = if nodes.owner_id.starts_with('c') {
        'd'
    } else {
        'c'
    };
    let other = other.to_string().repeat(64);
    client
        .node_alias_set(&other, prefix)
        .expect("assign colliding alias");
    let response = get(consumer_gateway, &format!("/node:{prefix}/tcp/echo"));
    assert_eq!(response.status, 409);
    assert!(response.location.is_none());
    assert_eq!(response.body, b"ambiguous node reference\n");
    client
        .node_alias_clear(&other)
        .expect("clear colliding alias");
    drop(client);
    let response = get(consumer_gateway, &format!("/node:{prefix}/tcp/echo"));
    assert_eq!(response.status, 302);
    assert_eq!(response.location.as_deref(), Some(expected.as_str()));

    // Repeated redirect does not add listeners or change the mapping.
    let before = nodes.mapping_row(&nodes.consumer_home, "echo");
    let response = get(
        consumer_gateway,
        &format!("/node:{}/tcp/echo", nodes.owner_id),
    );
    assert_eq!(response.status, 302);
    assert_eq!(response.location.as_deref(), Some(expected.as_str()));
    assert_eq!(nodes.mapping_row(&nodes.consumer_home, "echo"), before);

    // Disabled tcp group: 404 on the owner gateway, then re-enable restores
    // the local redirect.
    service_change("disable tcp", || {
        nodes.owner.client().service_disable("tcp")
    });
    assert_eq!(get(owner_gateway, "/tcp/echo").status, 404);
    // Observe both transitions on the consumer so the first removal cannot
    // satisfy the wait for the second disable while the enable is in flight.
    nodes.wait_removed();
    let remote_path = format!("/node:{}/tcp/echo", nodes.owner_id);
    assert_eq!(get(consumer_gateway, &remote_path).status, 404);
    service_change("enable tcp", || nodes.owner.client().service_enable("tcp"));
    wait_until("owner local redirect did not recover", || {
        get(owner_gateway, "/tcp/echo").status == 302
    });
    nodes.ready(nodes.port());
    assert_eq!(get(consumer_gateway, &remote_path).status, 302);

    // Projection cleared: the owner disables the group again, the consumer
    // releases the mapping, and the remote redirect becomes 404; re-enabling
    // rebuilds the mapping and the redirect.
    service_change("disable tcp", || {
        nodes.owner.client().service_disable("tcp")
    });
    wait_until("consumer mapping not released after disable", || {
        nodes
            .mapping_row_opt(&nodes.consumer_home, "echo")
            .is_none()
    });
    assert_eq!(
        get(
            consumer_gateway,
            &format!("/node:{}/tcp/echo", nodes.owner_id)
        )
        .status,
        404
    );
    service_change("enable tcp", || nodes.owner.client().service_enable("tcp"));
    let restored = nodes.port();
    nodes.ready(restored);
    let response = get(
        consumer_gateway,
        &format!("/node:{}/tcp/echo", nodes.owner_id),
    );
    assert_eq!(response.status, 302);
    assert_eq!(
        response.location.as_deref(),
        Some(format!("http://127.0.0.1:{restored}/").as_str())
    );

    // The same query exposes both protocols, including a live HTTP route.
    service_change("publish shared HTTP entry", || {
        nodes.owner.client().service_add(
            "docs",
            &format!(
                r#"
visibility = "shared"
[[entries]]
id = "index"
endpoint_type = "http_path"
endpoint = "/docs"
upstream = "http://{owner_gateway}/api/directory"
"#
            ),
        )
    });
    let catalog = || {
        nodes
            .consumer
            .client()
            .service_catalog(CatalogQuery::All)
            .unwrap()
    };
    wait_until("shared HTTP directory not confirmed", || {
        catalog()
            .remote
            .first()
            .is_some_and(|node| !node.cached && node.groups.len() == 2)
    });
    let online = catalog();
    assert_eq!(online.gateway, consumer_gateway.to_string());
    assert_eq!(online.remote.len(), 1);
    let peer = &online.remote[0];
    assert_eq!(peer.reference.as_deref(), Some("Tcp-Owner"));
    assert_eq!(peer.groups[0].group_id, "docs");
    assert_eq!(peer.groups[1].group_id, "tcp");
    let CatalogAccess::HttpPath { endpoint } = &peer.groups[0].entries[0].access else {
        panic!("missing HTTP access");
    };
    let path = format!("/node:{}/api{endpoint}", peer.reference.as_ref().unwrap());
    assert_eq!(get(consumer_gateway, &path).status, 200);
    assert!(
        matches!(&peer.groups[1].entries[0].access, CatalogAccess::TcpPort { mapping: Some(mapping), ready: true } if mapping.assigned_port == Some(restored))
    );
    let detail = nodes
        .consumer
        .client()
        .service_catalog(CatalogQuery::Target {
            peer: "tcp-owner".into(),
            target: "echo".into(),
            group_only: false,
        })
        .unwrap();
    assert_eq!(detail.remote[0].groups, [peer.groups[1].clone()]);
    let local = nodes
        .owner
        .client()
        .service_catalog(CatalogQuery::All)
        .unwrap();
    assert!(local.remote.is_empty());
    assert!(
        matches!(&local.local[1].entries[0].access, CatalogAccess::Direct {address} if *address == upstream.to_string())
    );

    // Offline: the owner daemon stops; the entry gate refuses the redirect
    // with 503 while the mapping record and listener survive.
    nodes.owner.stop();
    wait_until("offline redirect did not become unavailable", || {
        get(
            consumer_gateway,
            &format!("/node:{}/tcp/echo", nodes.owner_id),
        )
        .status
            == 503
    });

    let offline = catalog();
    assert!(offline.remote[0].cached);
    assert_eq!(offline.remote[0].groups[0].group_id, "docs");
    assert!(
        matches!(&offline.remote[0].groups[1].entries[0].access, CatalogAccess::TcpPort { mapping: Some(mapping), ready: false } if mapping.assigned_port == Some(restored))
    );

    // Revoked: the consumer unlinks the owner; the mapping is removed and the
    // redirect becomes 404.
    nodes
        .consumer
        .client()
        .unlink(&nodes.owner_id, Some("outbound"))
        .expect("unlink owner");
    assert!(catalog().remote.is_empty());
    wait_until("revoked mapping not removed", || {
        nodes
            .mapping_row_opt(&nodes.consumer_home, "echo")
            .is_none()
    });
    assert_eq!(
        get(
            consumer_gateway,
            &format!("/node:{}/tcp/echo", nodes.owner_id)
        )
        .status,
        404
    );

    nodes.consumer.stop();
    assert_port_released(restored);
}
