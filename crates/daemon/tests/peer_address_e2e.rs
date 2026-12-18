//! End-to-end tests for per-peer dial address maintenance with real `nexcabd`
//! processes: list/set/clear through the admin IPC, storage failure rollback,
//! restart persistence with unchanged enrollment relations, and refusal when
//! the changed address belongs to a different node identity.

#![cfg(unix)]

use std::net::TcpListener;
use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use nexcab_client::{AdminClient, AdminError};
use nexcab_daemon::enrollment::EnrollmentStore;
use nexcab_daemon::identity::Identity;
use nexcab_platform::AdminEndpoint;
use nexcab_protocol::admin::{
    AdminErrorCode, NodeAddressSource, NodeAddressView, NodeConnectionState, NodeOfflineReason,
};
use nexcab_transport::public_key_fingerprint;

const STARTUP_TIMEOUT: Duration = Duration::from_secs(10);
const EXIT_TIMEOUT: Duration = Duration::from_secs(10);
const WAIT_TIMEOUT: Duration = Duration::from_secs(15);
const WRITE_FAILURE_MARKER: &str = "simulated e2e address write failure marker";

fn endpoint_for(runtime_dir: &Path) -> AdminEndpoint {
    AdminEndpoint::from_path(runtime_dir.join("nexcab").join("admin.sock"))
}

fn free_port() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind ephemeral port");
    listener.local_addr().expect("local addr").port()
}

fn write_config(home: &Path, port: u16, mode: &str) {
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(home)
        .expect("create home");
    let path = home.join("config.toml");
    std::fs::write(
        &path,
        format!(
            "[daemon]\nport = {port}\nlisten = [\"127.0.0.1\"]\nmode = \"{mode}\"\ngateway = \"127.0.0.1:0\"\n"
        ),
    )
    .expect("write config");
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
            if Instant::now() >= deadline {
                panic!("nexcabd admin socket timeout");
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

fn pin_for(home: &Path) -> String {
    let identity = Identity::load_or_create(&home.join("identity")).expect("local identity");
    public_key_fingerprint(identity.keypair().public_key())
}

fn wait_until<F>(mut condition: F, label: &str)
where
    F: FnMut() -> bool,
{
    let deadline = Instant::now() + WAIT_TIMEOUT;
    loop {
        if condition() {
            return;
        }
        if Instant::now() >= deadline {
            panic!("timed out waiting for {label}");
        }
        thread::sleep(Duration::from_millis(50));
    }
}

fn node_state(
    endpoint: &AdminEndpoint,
    peer: &str,
) -> Option<(NodeConnectionState, Option<NodeOfflineReason>)> {
    connect(endpoint)
        .node_show(peer)
        .ok()
        .map(|node| (node.state, node.offline_reason))
}

fn relations_snapshot(home: &Path, peer: &str) -> Vec<String> {
    let mut store =
        EnrollmentStore::open(&home.join("data").join("nexcab.sqlite")).expect("open store");
    let mut rows: Vec<String> = store
        .relations_for(peer)
        .expect("relations")
        .into_iter()
        .map(|record| {
            format!(
                "{}|{}|{}|{}|{}|{}",
                record.peer,
                record.direction.as_str(),
                record.state,
                record.epoch,
                record.grant_id,
                record.operation_id
            )
        })
        .collect();
    rows.sort();
    rows
}

#[test]
fn address_list_set_clear_restart_and_identity_rejection() {
    let temp = tempfile::tempdir().expect("tempdir");
    let home_a = temp.path().join("home-a");
    let home_b = temp.path().join("home-b");
    let home_c = temp.path().join("home-c");
    let run_a = temp.path().join("run-a");
    let run_b = temp.path().join("run-b");
    let run_c = temp.path().join("run-c");
    let port_a = free_port();
    let port_b = free_port();
    let port_c = free_port();
    let address_a = format!("127.0.0.1:{port_a}");
    let address_c = format!("127.0.0.1:{port_c}");
    write_config(&home_a, port_a, "passive");
    write_config(&home_b, port_b, "active");
    write_config(&home_c, port_c, "passive");

    let mut daemon_a = Daemon::spawn(run_a.clone(), home_a.clone());
    let mut daemon_b = Daemon::spawn(run_b.clone(), home_b.clone());
    let mut daemon_c = Daemon::spawn(run_c, home_c.clone());
    daemon_a.wait_for_socket();
    daemon_b.wait_for_socket();
    daemon_c.wait_for_socket();
    let endpoint_a = daemon_a.endpoint();
    let endpoint_b = daemon_b.endpoint();

    let node_a = connect(&endpoint_a).status().expect("status a").node_id;
    let node_b = connect(&endpoint_b).status().expect("status b").node_id;
    let node_c = connect(&daemon_c.endpoint())
        .status()
        .expect("status c")
        .node_id;
    assert_ne!(node_a, node_c);
    let pin_a = pin_for(&home_a);

    let invite = connect(&endpoint_a).invite("mutual", 60).expect("invite");
    let linked = connect(&endpoint_b)
        .link(&address_a, &invite.token, &pin_a)
        .expect("link");
    assert_eq!(linked.state, "committed");
    assert_eq!(linked.grants.len(), 2);

    // B is active and dials the recorded enrollment address of A.
    wait_until(
        || {
            matches!(
                node_state(&endpoint_b, &node_a),
                Some((NodeConnectionState::Online, None))
            )
        },
        "B online with A before address change",
    );
    assert_eq!(
        connect(&endpoint_b)
            .node_address_list(&node_a)
            .expect("list default"),
        NodeAddressView {
            node_id: node_a.clone(),
            source: NodeAddressSource::Default,
            addresses: vec![address_a.clone()],
        }
    );
    let baseline_relations = relations_snapshot(&home_b, &node_a);
    assert_eq!(baseline_relations.len(), 2);

    // Stop A so the existing Ready session ends before the address changes.
    assert!(daemon_a.stop().success(), "clean A stop");
    wait_until(
        || {
            matches!(
                node_state(&endpoint_b, &node_a),
                Some((NodeConnectionState::Offline, _))
            )
        },
        "B offline after A stops",
    );

    // Point B's dial address for A at C (a different node identity). The dial
    // is refused: the bound key/pin of A does not match C's host key.
    assert_eq!(
        connect(&endpoint_b)
            .node_address_set(&node_a, std::slice::from_ref(&address_c))
            .expect("set override"),
        NodeAddressView {
            node_id: node_a.clone(),
            source: NodeAddressSource::Override,
            addresses: vec![address_c.clone()],
        }
    );
    wait_until(
        || {
            matches!(
                node_state(&endpoint_b, &node_a),
                Some((
                    NodeConnectionState::Offline,
                    Some(NodeOfflineReason::CredentialRejected)
                ))
            )
        },
        "credential rejection when dialing another identity",
    );
    assert!(
        !matches!(
            node_state(&endpoint_b, &node_a),
            Some((NodeConnectionState::Online, _))
        ),
        "a mismatched identity must never be reported online"
    );

    // A storage failure while updating the address keeps the old override in
    // the running daemon and on disk, and returns only a fixed safe message.
    {
        let db = home_b.join("data").join("nexcab.sqlite");
        let fault = rusqlite::Connection::open(&db).expect("fault connection");
        fault
            .busy_timeout(Duration::from_secs(5))
            .expect("busy timeout");
        fault
            .execute_batch(&format!(
                "CREATE TRIGGER fail_e2e_insert BEFORE INSERT ON peer_dial_addresses \
                 BEGIN SELECT RAISE(ABORT, '{WRITE_FAILURE_MARKER}'); END;\
                 CREATE TRIGGER fail_e2e_update BEFORE UPDATE ON peer_dial_addresses \
                 BEGIN SELECT RAISE(ABORT, '{WRITE_FAILURE_MARKER}'); END;"
            ))
            .expect("install fault triggers");
        match connect(&endpoint_b).node_address_set(&node_a, std::slice::from_ref(&address_a)) {
            Err(AdminError::ServerError { code, message }) => {
                assert_eq!(code, AdminErrorCode::Internal);
                assert_eq!(message, "node address maintenance is unavailable");
                assert!(!message.contains(WRITE_FAILURE_MARKER));
            }
            other => panic!("unexpected failed write outcome: {other:?}"),
        }
        assert_eq!(
            connect(&endpoint_b)
                .node_address_list(&node_a)
                .expect("list after failed write"),
            NodeAddressView {
                node_id: node_a.clone(),
                source: NodeAddressSource::Override,
                addresses: vec![address_c.clone()],
            }
        );
        fault
            .execute_batch("DROP TRIGGER fail_e2e_insert; DROP TRIGGER fail_e2e_update;")
            .expect("drop fault triggers");
        let disk = rusqlite::Connection::open(&db).expect("disk connection");
        let stored: String = disk
            .query_row(
                "SELECT addresses FROM peer_dial_addresses WHERE peer = ?1",
                rusqlite::params![node_a],
                |row| row.get(0),
            )
            .expect("stored override");
        assert_eq!(stored, address_c);
    }

    // Restart B. Enrollment relations and recorded enrollment address stay
    // intact and the committed override survives the restart.
    assert!(daemon_b.stop().success(), "clean B stop");
    assert_eq!(relations_snapshot(&home_b, &node_a), baseline_relations);
    {
        let mut store =
            EnrollmentStore::open(&home_b.join("data").join("nexcab.sqlite")).expect("b store");
        assert_eq!(
            store.peer_address_override(&node_a).expect("override row"),
            Some(vec![address_c.clone()])
        );
        let hints = store.peer_dial_hints(&node_b, &node_a).expect("hints");
        assert!(
            hints.addresses.contains(&address_a),
            "enrollment address must stay recorded: {:?}",
            hints.addresses
        );
        assert_eq!(hints.fingerprint_pin.as_deref(), Some(pin_a.as_str()));
    }
    let mut daemon_b = Daemon::spawn(run_b, home_b.clone());
    daemon_b.wait_for_socket();
    let endpoint_b = daemon_b.endpoint();
    assert_eq!(
        connect(&endpoint_b)
            .node_address_list(&node_a)
            .expect("list after restart"),
        NodeAddressView {
            node_id: node_a.clone(),
            source: NodeAddressSource::Override,
            addresses: vec![address_c.clone()],
        }
    );
    let listed = connect(&endpoint_b)
        .node_list()
        .expect("node list after restart");
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0].node_id, node_a);
    assert_eq!(relations_snapshot(&home_b, &node_a), baseline_relations);
    wait_until(
        || {
            matches!(
                node_state(&endpoint_b, &node_a),
                Some((
                    NodeConnectionState::Offline,
                    Some(NodeOfflineReason::CredentialRejected)
                ))
            )
        },
        "persisted override still refuses the other identity after restart",
    );

    // A pre-commit failure while clearing (recorded enrollment data
    // unreadable) must keep the committed override in memory and on disk,
    // return a fixed safe error and must not refresh or redial the worker.
    thread::sleep(Duration::from_millis(100));
    let log_path = home_b.join("logs").join("nexcabd.log");
    let peer_marker = format!("peer {node_a} ");
    let peer_log_count = |path: &Path| -> usize {
        std::fs::read_to_string(path)
            .map(|text| {
                text.lines()
                    .filter(|line| line.contains(&peer_marker))
                    .count()
            })
            .unwrap_or(0)
    };
    let before_log = peer_log_count(&log_path);
    {
        let db = home_b.join("data").join("nexcab.sqlite");
        let fault = rusqlite::Connection::open(&db).expect("fault connection");
        fault
            .busy_timeout(Duration::from_secs(5))
            .expect("busy timeout");
        fault
            .execute_batch("ALTER TABLE peers RENAME TO peers_bak")
            .expect("hide peers table");
        match connect(&endpoint_b).node_address_clear(&node_a) {
            Err(AdminError::ServerError { code, message }) => {
                assert_eq!(code, AdminErrorCode::Internal);
                assert_eq!(message, "node address maintenance is unavailable");
            }
            other => panic!("unexpected failed clear outcome: {other:?}"),
        }
        let disk = rusqlite::Connection::open(&db).expect("disk connection");
        let stored: String = disk
            .query_row(
                "SELECT addresses FROM peer_dial_addresses WHERE peer = ?1",
                rusqlite::params![node_a],
                |row| row.get(0),
            )
            .expect("preserved override row");
        assert_eq!(stored, address_c);
        assert_eq!(
            connect(&endpoint_b)
                .node_address_list(&node_a)
                .expect("list after failed clear"),
            NodeAddressView {
                node_id: node_a.clone(),
                source: NodeAddressSource::Override,
                addresses: vec![address_c.clone()],
            }
        );
        thread::sleep(Duration::from_millis(300));
        assert_eq!(
            peer_log_count(&log_path),
            before_log,
            "failed clear must not refresh or redial the worker"
        );
        fault
            .execute_batch("ALTER TABLE peers_bak RENAME TO peers")
            .expect("restore peers table");
    }

    // Clearing the override restores the enrollment address and reconnects
    // once the real peer A is running again.
    let mut daemon_a = Daemon::spawn(run_a, home_a);
    daemon_a.wait_for_socket();
    assert_eq!(
        connect(&endpoint_b)
            .node_address_clear(&node_a)
            .expect("clear override"),
        NodeAddressView {
            node_id: node_a.clone(),
            source: NodeAddressSource::Default,
            addresses: vec![address_a.clone()],
        }
    );
    wait_until(
        || {
            matches!(
                node_state(&endpoint_b, &node_a),
                Some((NodeConnectionState::Online, None))
            )
        },
        "B online again after restoring the enrollment address",
    );
    assert_eq!(relations_snapshot(&home_b, &node_a), baseline_relations);

    assert!(daemon_a.stop().success(), "clean A stop");
    assert!(daemon_b.stop().success(), "clean B stop");
    assert!(daemon_c.stop().success(), "clean C stop");
    assert!(node_c.len() == 64);
}
