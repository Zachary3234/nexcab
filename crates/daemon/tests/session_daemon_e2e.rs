//! CAB-010 end-to-end check: a real `nexcabd` node listener authenticates a
//! linked peer as Ready, runs the protocol 1.1 handshake with the dispatcher
//! and stops authorizing revoked peers.

#![cfg(unix)]

use std::net::SocketAddr;
use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use nexcab_client::AdminClient;
use nexcab_daemon::identity::Identity;
use nexcab_daemon::session::{HandshakeConfig, SessionDispatcher};
use nexcab_platform::AdminEndpoint;
use nexcab_protocol::version::{CapabilityMap, ProtocolVersion};
use nexcab_transport::{ClientConfig, NodeKeypair, TransportError, dial, public_key_fingerprint};

const STARTUP_TIMEOUT: Duration = Duration::from_secs(10);
const EXIT_TIMEOUT: Duration = Duration::from_secs(10);

fn endpoint_for(runtime_dir: &Path) -> AdminEndpoint {
    AdminEndpoint::from_path(runtime_dir.join("nexcab").join("admin.sock"))
}

fn free_port() -> u16 {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind ephemeral port");
    listener.local_addr().expect("local addr").port()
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

fn identity_for(home: &Path) -> Identity {
    Identity::load_or_create(&home.join("identity")).expect("local identity")
}

fn handshake_config(node_id: String) -> HandshakeConfig {
    HandshakeConfig::new(node_id)
        .with_capabilities(CapabilityMap::new())
        .with_handshake_timeout(Duration::from_secs(5))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn daemon_node_listener_accepts_ready_handshake_and_rejects_revoked_peer() {
    let temp = tempfile::tempdir().expect("tempdir");
    let home_a = temp.path().join("home-a");
    let home_b = temp.path().join("home-b");
    let runtime_a = temp.path().join("run-a");
    let runtime_b = temp.path().join("run-b");
    let port_a = free_port();
    let port_b = free_port();
    let address_a = format!("127.0.0.1:{port_a}");
    write_config(
        &home_a,
        &format!(
            "[daemon]\nport = {port_a}\nlisten = [\"127.0.0.1\"]\nmode = \"passive\"\ngateway = \"127.0.0.1:0\"\n"
        ),
    );
    write_config(
        &home_b,
        &format!(
            "[daemon]\nport = {port_b}\nlisten = [\"127.0.0.1\"]\nmode = \"passive\"\ngateway = \"127.0.0.1:0\"\n"
        ),
    );

    let mut daemon_a = Daemon::spawn(runtime_a, home_a.clone());
    let mut daemon_b = Daemon::spawn(runtime_b, home_b.clone());
    daemon_a.wait_for_socket();
    daemon_b.wait_for_socket();
    let endpoint_a = daemon_a.endpoint();
    let endpoint_b = daemon_b.endpoint();

    let status_a = connect(&endpoint_a).status().expect("status a");
    let status_b = connect(&endpoint_b).status().expect("status b");
    let identity_a = identity_for(&home_a);
    let identity_b = identity_for(&home_b);
    assert_eq!(status_a.node_id, identity_a.node_id());
    assert_eq!(status_b.node_id, identity_b.node_id());
    let pin_a = public_key_fingerprint(identity_a.keypair().public_key());

    // Peer B links to A (mutual): both directions become active relations.
    let invite = connect(&endpoint_a).invite("mutual", 60).expect("invite");
    let linked = connect(&endpoint_b)
        .link(&address_a, &invite.token, &pin_a)
        .expect("link");
    assert_eq!(linked.state, "committed");

    let addr_a: SocketAddr = address_a.parse().expect("addr a");
    let b_kp: NodeKeypair = identity_b.keypair().clone();
    let a_kp: NodeKeypair = identity_a.keypair().clone();

    // B dials A's node listener as the authenticated active peer.
    let dispatcher = SessionDispatcher::new(handshake_config(b_kp.node_id()));
    let session = dial(
        addr_a,
        ClientConfig::new(b_kp.private_key().clone(), a_kp.public_key().clone()),
    )
    .await
    .expect("dial daemon A ready listener");
    let mut client = dispatcher
        .dial(session)
        .await
        .expect("daemon A must complete the 1.1 handshake");
    assert_eq!(
        client.ready().negotiated.protocol,
        ProtocolVersion::new(1, 1)
    );
    assert_eq!(client.ready().peer.node_id(), identity_a.node_id());
    assert_eq!(client.ready().generation, 1);
    client.send_heartbeat(1).await.expect("send heartbeat 1");
    client.send_heartbeat(2).await.expect("send heartbeat 2");
    tokio::time::sleep(Duration::from_millis(100)).await;
    client.close().await.expect("close ready session");

    // An unrelated key is rejected at SSH authentication.
    let outsider = NodeKeypair::generate().expect("outsider");
    match dial(
        addr_a,
        ClientConfig::new(outsider.private_key().clone(), a_kp.public_key().clone()),
    )
    .await
    {
        Ok(_) => panic!("outsider key must not authenticate to the node listener"),
        Err(TransportError::AuthenticationRejected) => {}
        Err(other) => panic!("unexpected error: {other:?}"),
    }

    // Revoking A's relation with B removes Ready authorization for B's key.
    let removed = connect(&endpoint_a)
        .unlink(&status_b.node_id, None)
        .expect("unlink on A");
    assert!(!removed.is_empty(), "relation rows revoked");
    match dial(
        addr_a,
        ClientConfig::new(b_kp.private_key().clone(), a_kp.public_key().clone()),
    )
    .await
    {
        Ok(_) => panic!("revoked peer must not authenticate as Ready"),
        Err(TransportError::AuthenticationRejected) => {}
        Err(other) => panic!("unexpected error: {other:?}"),
    }

    let status = daemon_a.stop();
    assert!(status.success(), "clean A shutdown");
    let status = daemon_b.stop();
    assert!(status.success(), "clean B shutdown");
}
