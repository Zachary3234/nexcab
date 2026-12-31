//! CAB-009 end-to-end tests with real `nexcabd` processes, real SSH listeners,
//! admin IPC, persistence and restricted recovery.

#![cfg(unix)]

use std::net::{SocketAddr, TcpListener};
use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use nexcab_client::{AdminClient, AdminError};
use nexcab_daemon::enrollment::{
    EnrollmentStore, GrantRef, GrantState, InviteMode, RelationRecord,
};
use nexcab_daemon::identity::Identity;
use nexcab_platform::AdminEndpoint;
use nexcab_protocol::admin::{AdminErrorCode, AdminRequestBody, AdminResponseBody};
use nexcab_protocol::enrollment::{EnrollmentMessage, EnrollmentState};
use nexcab_transport::enrollment::{EnrollmentClientConfig, EnrollmentClientError, enroll_recover};
use nexcab_transport::{
    NodeKeypair, parse_invite_token_claims, public_key_fingerprint, public_key_openssh,
};

use rusqlite::{Connection, OpenFlags};

const STARTUP_TIMEOUT: Duration = Duration::from_secs(10);
const EXIT_TIMEOUT: Duration = Duration::from_secs(10);

fn endpoint_for(runtime_dir: &Path) -> AdminEndpoint {
    AdminEndpoint::from_path(runtime_dir.join("nexcab").join("admin.sock"))
}

#[path = "common/ports.rs"]
mod ports;
use ports::free_port;

fn loopback_config(node_port: u16) -> String {
    let gateway_port = free_port();
    format!(
        "[daemon]\nport = {node_port}\nlisten = [\"127.0.0.1\"]\nmode = \"passive\"\ngateway = \"127.0.0.1:{gateway_port}\"\n"
    )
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

fn connect(endpoint: &AdminEndpoint) -> AdminClient {
    AdminClient::connect(endpoint).expect("connect admin client")
}

fn read_live_relations(home: &Path, peer: &str) -> Vec<RelationRecord> {
    // Open a live WAL snapshot so committed frames are visible.
    let connection = Connection::open_with_flags(
        home.join("data").join("nexcab.sqlite"),
        OpenFlags::SQLITE_OPEN_READ_ONLY,
    )
    .expect("open live enrollment database read-only");
    connection
        .busy_timeout(Duration::from_secs(5))
        .expect("set busy timeout");
    EnrollmentStore::from_connection(connection)
        .relations_for(peer)
        .expect("read committed relations")
}

fn identity_for(home: &Path) -> Identity {
    Identity::load_or_create(&home.join("identity")).expect("local identity")
}

fn pin_for(identity: &Identity) -> String {
    public_key_fingerprint(identity.keypair().public_key())
}

fn admin_error_code(error: AdminError) -> AdminErrorCode {
    match error {
        AdminError::ServerError { code, .. } => code,
        other => panic!("expected server error, got {other:?}"),
    }
}

#[test]
fn daemon_invite_link_wrong_pin_unlink_restart_and_listener_release() {
    let temp = tempfile::tempdir().expect("tempdir");
    let home_a = temp.path().join("home-a");
    let home_b = temp.path().join("home-b");
    let runtime_a = temp.path().join("run-a");
    let runtime_b = temp.path().join("run-b");
    let port_a = free_port();
    let port_b = free_port();
    let address_a = format!("127.0.0.1:{port_a}");
    write_config(&home_a, &loopback_config(port_a));
    write_config(&home_b, &loopback_config(port_b));

    let mut daemon_a = Daemon::spawn(runtime_a, home_a.clone());
    let mut daemon_b = Daemon::spawn(runtime_b, home_b.clone());
    daemon_a.wait_for_socket();
    daemon_b.wait_for_socket();
    let endpoint_a = daemon_a.endpoint();
    let endpoint_b = daemon_b.endpoint();

    let node_a = connect(&endpoint_a).status().expect("status a");
    let node_b = connect(&endpoint_b).status().expect("status b");
    assert_eq!(node_a.schema_version, 1);
    assert_eq!(node_b.schema_version, 1);
    let identity_a = identity_for(&home_a);
    let pin_a = pin_for(&identity_a);

    let invite = connect(&endpoint_a).invite("mutual", 60).expect("invite");
    assert_eq!(invite.mode, "mutual");
    assert_eq!(invite.issuer, node_a.node_id);
    assert!(invite.token.starts_with("v1:"));

    // Pin mismatch aborts before sending the token and leaves the invite usable.
    let wrong_pin = format!("SHA256:{}", "A".repeat(43));
    let error = connect(&endpoint_b)
        .link(&address_a, &invite.token, &wrong_pin)
        .expect_err("wrong pin must fail");
    assert_eq!(
        admin_error_code(error),
        AdminErrorCode::NodeIdentityMismatch
    );
    let relations_b = read_live_relations(&home_b, &node_a.node_id);
    assert!(relations_b.is_empty(), "failed pin must leave no relation");

    // Correct pin binds and commits mutual directed relations.
    let linked = connect(&endpoint_b)
        .link(&address_a, &invite.token, &pin_a)
        .expect("link");
    assert_eq!(linked.state, "committed");
    assert_eq!(linked.mode, "mutual");
    assert_eq!(linked.grants.len(), 2);
    assert!(linked.grants.iter().all(|g| g.state == "committed"));

    let a_relations = read_live_relations(&home_a, &node_b.node_id);
    assert_eq!(a_relations.len(), 2);
    assert!(a_relations.iter().all(|r| r.state == "active"));
    let b_relations = read_live_relations(&home_b, &node_a.node_id);
    assert_eq!(b_relations.len(), 2);
    assert!(b_relations.iter().all(|r| r.state == "active"));
    let a_grants: Vec<&str> = a_relations.iter().map(|r| r.grant_id.as_str()).collect();
    let b_grants: Vec<&str> = b_relations.iter().map(|r| r.grant_id.as_str()).collect();
    for grant in &a_grants {
        assert!(b_grants.contains(grant), "grant_id shared across nodes");
    }

    // Restart B: relations persist and listener rebinds the configured port.
    let status_b = daemon_b.stop();
    assert!(status_b.success(), "clean SIGTERM shutdown");
    let bind_check = TcpListener::bind(format!("127.0.0.1:{port_b}"));
    assert!(bind_check.is_ok(), "B listener released after shutdown");
    drop(bind_check);
    let mut daemon_b = Daemon::spawn(temp.path().join("run-b"), home_b.clone());
    daemon_b.wait_for_socket();
    let endpoint_b = daemon_b.endpoint();
    let restarted_b = connect(&endpoint_b)
        .status()
        .expect("status b after restart");
    assert_eq!(restarted_b.node_id, node_b.node_id);
    assert_eq!(restarted_b.schema_version, node_b.schema_version);
    let b_after_restart = read_live_relations(&home_b, &node_a.node_id);
    assert_eq!(b_after_restart.len(), 2);
    assert!(b_after_restart.iter().all(|r| r.state == "active"));
    assert_eq!(b_after_restart, b_relations);

    // Single-direction unlink revokes only that edge.
    let revoked = connect(&endpoint_b)
        .unlink(&node_a.node_id, Some("outbound"))
        .expect("unlink outbound");
    assert_eq!(revoked.len(), 1);
    assert_eq!(revoked[0].direction, "outbound");
    assert_eq!(revoked[0].state, "revoked");
    let remaining = read_live_relations(&home_b, &node_a.node_id);
    assert_eq!(remaining.len(), 2);
    let outbound = remaining
        .iter()
        .find(|r| r.direction.as_str() == "outbound")
        .expect("outbound row");
    let inbound = remaining
        .iter()
        .find(|r| r.direction.as_str() == "inbound")
        .expect("inbound row");
    assert_eq!(outbound.state, "revoked");
    assert_eq!(inbound.state, "active");
    let revoked = connect(&endpoint_b)
        .unlink(&node_a.node_id, None)
        .expect("unlink both remaining");
    assert_eq!(revoked.len(), 1);
    assert_eq!(revoked[0].direction, "inbound");
    let error = connect(&endpoint_b)
        .unlink(&node_a.node_id, None)
        .expect_err("no relations left");
    assert_eq!(admin_error_code(error), AdminErrorCode::NodeNotFound);

    let status_a = daemon_a.stop();
    assert!(status_a.success(), "clean A shutdown");
    let status_b = daemon_b.stop();
    assert!(status_b.success(), "clean B shutdown");
    assert!(
        TcpListener::bind(format!("127.0.0.1:{port_a}")).is_ok(),
        "A listener released after shutdown"
    );
    assert!(
        TcpListener::bind(format!("127.0.0.1:{port_b}")).is_ok(),
        "B listener released after shutdown"
    );
}

#[test]
fn daemon_configuration_uses_configured_loopback_node_listener() {
    let temp = tempfile::tempdir().expect("tempdir");
    let home = temp.path().join("home-loopback");
    let port = free_port();
    write_config(&home, &loopback_config(port));
    let mut daemon = Daemon::spawn(temp.path().join("run-loopback"), home.clone());
    daemon.wait_for_socket();
    let endpoint = daemon.endpoint();
    let status = connect(&endpoint).status().expect("status");
    assert_eq!(status.schema_version, 1);
    let log = std::fs::read_to_string(home.join("logs").join("nexcabd.log")).expect("log");
    assert!(
        log.contains(&format!("node enrollment listening: 127.0.0.1:{port}")),
        "explicit node listener must bind loopback: {log}"
    );
    assert!(!log.contains("node enrollment listening: 0.0.0.0"));
    assert!(log.contains("gateway listening: http://127.0.0.1:"));
    let status = daemon.stop();
    assert!(status.success());
}

#[test]
fn occupied_node_port_fails_startup_cleanly_and_restart_succeeds() {
    let temp = tempfile::tempdir().expect("tempdir");
    let home = temp.path().join("home-conflict");
    let occupant = TcpListener::bind("127.0.0.1:0").expect("occupy port");
    let port = occupant.local_addr().expect("occupied addr").port();
    write_config(&home, &loopback_config(port));
    let runtime = temp.path().join("run-conflict");
    let mut daemon = Daemon::spawn(runtime.clone(), home.clone());
    let status = daemon.wait_exit();
    assert!(!status.success(), "port conflict must fail startup");
    let endpoint = endpoint_for(&runtime);
    assert!(
        !endpoint.as_path().exists(),
        "port conflict must not leave admin endpoint"
    );
    let log = std::fs::read_to_string(home.join("logs").join("nexcabd.log")).unwrap_or_default();
    assert!(
        !log.contains("node enrollment listening"),
        "failed startup must not log listening: {log}"
    );
    drop(occupant);
    let mut restarted = Daemon::spawn(runtime, home.clone());
    restarted.wait_for_socket();
    assert_eq!(
        connect(&restarted.endpoint())
            .status()
            .expect("status")
            .schema_version,
        1
    );
    let status = restarted.stop();
    assert!(status.success());
    assert!(
        TcpListener::bind(format!("127.0.0.1:{port}")).is_ok(),
        "port released after conflict recovery and stop"
    );
}

#[test]
fn lost_response_recovery_after_restart_and_token_expiry_over_real_ssh() {
    let temp = tempfile::tempdir().expect("tempdir");
    let home_a = temp.path().join("home-a");
    let home_b = temp.path().join("home-b");
    let runtime_a = temp.path().join("run-a");
    let runtime_b = temp.path().join("run-b");
    let port_a = free_port();
    let port_b = free_port();
    let address_a = format!("127.0.0.1:{port_a}");
    write_config(&home_a, &loopback_config(port_a));
    write_config(&home_b, &loopback_config(port_b));

    let mut daemon_a = Daemon::spawn(runtime_a.clone(), home_a.clone());
    daemon_a.wait_for_socket();
    let endpoint_a = daemon_a.endpoint();
    let node_a = connect(&endpoint_a).status().expect("status a");
    let identity_a = identity_for(&home_a);
    let pin_a = pin_for(&identity_a);

    // Prepare B identity and database before its daemon starts.
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(home_b.join("data"))
        .expect("b data dir");
    let identity_b = identity_for(&home_b);
    nexcab_daemon::storage::create_database(
        &home_b.join("data").join("nexcab.sqlite"),
        identity_b.node_id(),
    )
    .expect("create complete v1 database for b");
    let node_b = identity_b.node_id().to_owned();
    let key_b = public_key_openssh(identity_b.keypair().public_key()).expect("key b");
    let key_a = public_key_openssh(identity_a.keypair().public_key()).expect("key a");

    let invite = connect(&endpoint_a).invite("mutual", 1).expect("invite");
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("clock")
        .as_secs();
    let claims = parse_invite_token_claims(&invite.token).expect("claims");
    assert_eq!(claims.issuer, node_a.node_id);
    let op_id = "op-recover-0001";
    let offered = GrantRef {
        caller: node_a.node_id.clone(),
        owner: node_b.clone(),
        grant_id: "c".repeat(64),
    };
    assert!(
        daemon_a.stop().success(),
        "clean A shutdown before fixture writes"
    );

    // A binds, prepares and commits offline; B never receives the committed response
    // (only its persisted pending operation exists on disk).
    let full_grants = {
        let mut store_a =
            EnrollmentStore::open(&home_a.join("data").join("nexcab.sqlite")).expect("store a");
        store_a
            .bind_invite(&claims, &key_b, op_id, now)
            .expect("bind");
        let prepared = store_a
            .prepare_operation(
                &node_b,
                &node_a.node_id,
                op_id,
                InviteMode::Mutual,
                std::slice::from_ref(&offered),
                now,
            )
            .expect("prepare");
        let grants: Vec<GrantRef> = prepared.grants.iter().map(|g| g.grant.clone()).collect();
        let committed = store_a
            .confirm_operation(&node_b, &node_a.node_id, op_id, &grants, "127.0.0.1", now)
            .expect("confirm");
        assert_eq!(committed.state, GrantState::Committed);
        grants
    };
    {
        let mut store_b =
            EnrollmentStore::open(&home_b.join("data").join("nexcab.sqlite")).expect("store b");
        store_b
            .applicant_prepare_pending_associated(
                op_id,
                &node_b,
                &key_b,
                &node_a.node_id,
                &key_a,
                &address_a,
                &pin_a,
                &nexcab_transport::sha256_hex(invite.token.as_bytes()),
                InviteMode::Mutual,
                &full_grants,
                now,
            )
            .expect("b pending");
        let pending = store_b.relations_for(&node_a.node_id).expect("relations");
        assert_eq!(pending.len(), 2);
        assert!(pending.iter().all(|r| r.state == "pending"));
    }

    let mut daemon_a = Daemon::spawn(runtime_a, home_a.clone());
    daemon_a.wait_for_socket();
    let restarted_a = connect(&daemon_a.endpoint())
        .status()
        .expect("status a after restart");
    assert_eq!(restarted_a.node_id, node_a.node_id);
    assert_eq!(restarted_a.schema_version, node_a.schema_version);

    // Wait until the token is expired, then start B (restart simulation).
    thread::sleep(Duration::from_secs(2));
    let mut daemon_b = Daemon::spawn(runtime_b, home_b.clone());
    daemon_b.wait_for_socket();
    let endpoint_b = daemon_b.endpoint();

    // Re-issuing link with the same address/pin triggers recovery-first using
    // the bound applicant key, despite the expired token.
    let recovered = connect(&endpoint_b)
        .link(&address_a, &invite.token, &pin_a)
        .expect("recover link");
    assert_eq!(recovered.state, "committed");
    assert_eq!(recovered.grants.len(), 2);
    assert!(recovered.grants.iter().all(|g| g.state == "committed"));
    let b_relations = read_live_relations(&home_b, &node_a.node_id);
    assert_eq!(b_relations.len(), 2);
    assert!(b_relations.iter().all(|r| r.state == "active"));

    // Unbound key recovery is rejected by the real listener.
    let stranger = NodeKeypair::generate().expect("stranger key");
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("tokio runtime");
    let addr: SocketAddr = address_a.parse().expect("addr");
    let config = EnrollmentClientConfig::new_pinned(stranger, &pin_a);
    let outcome = runtime.block_on(enroll_recover(addr, &config, op_id));
    assert!(
        matches!(
            outcome,
            Err(EnrollmentClientError::Rejected(
                nexcab_protocol::enrollment::EnrollmentErrorCode::IdentityMismatch
            ))
        ),
        "unbound key must be rejected: {outcome:?}"
    );
    // Bound key querying unknown operation is rejected.
    let config_b = EnrollmentClientConfig::new_pinned(identity_b.keypair().clone(), &pin_a);
    let outcome = runtime.block_on(enroll_recover(addr, &config_b, "missing-op"));
    assert!(
        matches!(
            outcome,
            Err(EnrollmentClientError::Rejected(
                nexcab_protocol::enrollment::EnrollmentErrorCode::IdentityMismatch
            ))
        ),
        "unknown operation must be rejected uniformly: {outcome:?}"
    );
    let still_pending = read_live_relations(&home_b, &node_a.node_id);
    assert_eq!(still_pending, b_relations);
    assert!(
        still_pending
            .iter()
            .all(|r| r.state == "active" || r.state == "pending"),
        "failed recovery must not grant residual authorization"
    );

    let status = daemon_a.stop();
    assert!(status.success());
    let status = daemon_b.stop();
    assert!(status.success());
}

#[test]
fn restricted_invite_checks_real_peer_before_binding_and_still_allows_recovery() {
    let temp = tempfile::tempdir().expect("isolated enrollment homes");
    let issuer_home = temp.path().join("home-a");
    let rejected_home = temp.path().join("home-b");
    let allowed_home = temp.path().join("home-c");
    let issuer_port = free_port();
    let ipv4_address = format!("127.0.0.1:{issuer_port}");
    let ipv6_address = format!("[::1]:{issuer_port}");

    let config = loopback_config(issuer_port).replace(
        "listen = [\"127.0.0.1\"]",
        "listen = [\"127.0.0.1\", \"::1\"]",
    );
    write_config(&issuer_home, &config);
    write_config(&rejected_home, &loopback_config(free_port()));
    write_config(&allowed_home, &loopback_config(free_port()));
    let mut issuer = Daemon::spawn(temp.path().join("run-a"), issuer_home.clone());
    let mut rejected = Daemon::spawn(temp.path().join("run-b"), rejected_home.clone());
    let mut allowed = Daemon::spawn(temp.path().join("run-c"), allowed_home.clone());
    issuer.wait_for_socket();
    rejected.wait_for_socket();
    allowed.wait_for_socket();

    let mut issuer_client = connect(&issuer.endpoint());
    let issuer_id = issuer_client.status().unwrap().node_id;
    let pin = pin_for(&identity_for(&issuer_home));
    let allowed_id = connect(&allowed.endpoint()).status().unwrap().node_id;
    let restricted_request = |allowed_source_cidrs| AdminRequestBody::InviteRestricted {
        mode: "outbound".to_owned(),
        ttl_secs: 600,
        allowed_source_cidrs,
    };
    for invalid in [vec![], vec!["2001:db8::1/32".to_owned()]] {
        let error = issuer_client
            .request(restricted_request(invalid))
            .unwrap_err();
        assert_eq!(admin_error_code(error), AdminErrorCode::InvalidNodeRequest);
    }

    let db = Connection::open_with_flags(
        issuer_home.join("data").join("nexcab.sqlite"),
        OpenFlags::SQLITE_OPEN_READ_ONLY,
    )
    .expect("open issuer database read-only");
    let count: i64 = db
        .query_row("SELECT COUNT(*) FROM invites", [], |row| row.get(0))
        .unwrap();
    assert_eq!(
        count, 0,
        "invalid restricted requests must not create invitations"
    );
    let response = issuer_client
        .request(restricted_request(vec![
            "0:0:0:0:0:0:0:1/128".to_owned(),
            "::1/128".to_owned(),
        ]))
        .expect("issue restricted invitation");
    let AdminResponseBody::InviteRestricted {
        invite,
        allowed_source_cidrs,
    } = response
    else {
        panic!("expected restricted invitation");
    };
    assert_eq!(allowed_source_cidrs, ["::1/128"]);
    assert!(invite.token.starts_with("v2:"));

    let error = connect(&rejected.endpoint())
        .link(&ipv4_address, &invite.token, &pin)
        .expect_err("IPv4 peer must be rejected for an IPv6-only invite");
    assert!(!error.to_string().contains(&invite.token));
    assert_eq!(admin_error_code(error), AdminErrorCode::NodeTokenInvalid);
    let invitation_state: (String, Option<String>, Option<String>) = db
        .query_row(
            "SELECT state, applicant, operation_id FROM invites",
            [],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        )
        .unwrap();
    assert_eq!(invitation_state, ("pending".to_owned(), None, None));
    let issuer_counts: (i64, i64, i64) = db
        .query_row(
            "SELECT (SELECT COUNT(*) FROM enrollment_operations),
                    (SELECT COUNT(*) FROM peers),
                    (SELECT COUNT(*) FROM relations)",
            [],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        )
        .unwrap();
    assert_eq!(issuer_counts, (0, 0, 0));
    assert!(read_live_relations(&rejected_home, &issuer_id).is_empty());

    let linked = connect(&allowed.endpoint())
        .link(&ipv6_address, &invite.token, &pin)
        .expect("IPv6 peer can use the same invitation");
    assert_eq!(linked.state, "committed");
    assert_eq!(linked.grants.len(), 1);
    assert_eq!(read_live_relations(&issuer_home, &allowed_id).len(), 1);
    let state: String = db
        .query_row("SELECT state FROM invites", [], |row| row.get(0))
        .unwrap();
    assert_eq!(state, "consumed");

    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let config =
        EnrollmentClientConfig::new_pinned(identity_for(&allowed_home).keypair().clone(), &pin);
    let recovered = runtime
        .block_on(enroll_recover(
            ipv4_address.parse().unwrap(),
            &config,
            &linked.operation_id,
        ))
        .expect("the bound applicant can recover independently of source CIDRs");
    let EnrollmentMessage::Status(recovered) = recovered else {
        panic!("expected enrollment status");
    };
    assert_eq!(recovered.state, EnrollmentState::Committed);

    let unrestricted = issuer_client
        .invite("outbound", 600)
        .expect("issue unrestricted invitation");
    assert!(unrestricted.token.starts_with("v1:"));
    let linked = connect(&rejected.endpoint())
        .link(&ipv4_address, &unrestricted.token, &pin)
        .expect("unrestricted v1 invitation permits IPv4 enrollment");
    assert_eq!(linked.state, "committed");

    drop(db);
    drop(issuer_client);
    assert!(rejected.stop().success());
    assert!(allowed.stop().success());
    assert!(issuer.stop().success());
}
