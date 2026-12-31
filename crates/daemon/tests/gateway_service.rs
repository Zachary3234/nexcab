//! Integration tests for gateway snapshot consumption, H2
//! registration ordering, notification recovery, SQLite isolation, and
//! restart/rollback behavior.

use std::fs;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use nexcab_daemon::gateway::RegistryRouteSource;
use nexcab_daemon::runtime::DaemonRuntime;
use nexcab_daemon::services::{NotificationOutcome, ServiceError, ServiceRegistry};
use nexcab_gateway::GatewayServer;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;
use tokio::time::timeout;

struct Upstream {
    addr: SocketAddr,
    targets: Arc<Mutex<Vec<String>>>,
}

#[path = "common/ports.rs"]
mod ports;
use ports::free_port;

/// Writes an isolated new-schema config so the test never binds the default
/// fixed node or gateway ports.
fn write_isolated_daemon_config(home: &std::path::Path) {
    nexcab_platform::ensure_directory(home, nexcab_platform::DirectoryPolicy::OwnerOnly)
        .expect("private directory");
    let path = home.join("config.toml");
    let node_port = free_port();
    let gateway_port = free_port();
    std::fs::write(
        &path,
        format!(
            "[daemon]\nport = {node_port}\nlisten = [\"127.0.0.1\"]\ngateway = \"127.0.0.1:{gateway_port}\"\n"
        ),
    )
    .expect("write config");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600))
            .expect("config perms");
    }
}

impl Upstream {
    async fn start() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind upstream");
        let addr = listener.local_addr().expect("upstream addr");
        let targets = Arc::new(Mutex::new(Vec::new()));
        let targets_clone = Arc::clone(&targets);
        tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = listener.accept().await else {
                    break;
                };
                let targets = Arc::clone(&targets_clone);
                tokio::spawn(async move {
                    let mut head = Vec::new();
                    let mut temp = [0u8; 1024];
                    loop {
                        if let Some(position) =
                            head.windows(4).position(|window| window == b"\r\n\r\n")
                        {
                            head.truncate(position);
                            break;
                        }
                        let read = match stream.read(&mut temp).await {
                            Ok(0) | Err(_) => return,
                            Ok(read) => read,
                        };
                        head.extend_from_slice(&temp[..read]);
                        if head.len() > 16 * 1024 {
                            return;
                        }
                    }
                    let text = String::from_utf8_lossy(&head);
                    let target = text
                        .lines()
                        .next()
                        .and_then(|line| line.split(' ').nth(1))
                        .unwrap_or("")
                        .to_owned();
                    targets.lock().expect("targets lock").push(target);
                    let body = b"ok";
                    let response = format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\nok",
                        body.len()
                    );
                    let _ = stream.write_all(response.as_bytes()).await;
                    let _ = stream.flush().await;
                    let _ = stream.shutdown().await;
                });
            }
        });
        Self { addr, targets }
    }

    fn url(&self, path: &str) -> String {
        format!("http://127.0.0.1:{}{}", self.addr.port(), path)
    }
}

struct GatewayGuard {
    addr: SocketAddr,
    shutdown: watch::Sender<bool>,
}

impl GatewayGuard {
    async fn start(routes: Arc<RegistryRouteSource>) -> Self {
        let server = Arc::new(GatewayServer::new(routes));
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind gateway");
        let addr = listener.local_addr().expect("gateway addr");
        let (shutdown, shutdown_rx) = watch::channel(false);
        tokio::spawn(async move {
            let _ = server.serve_listener(listener, shutdown_rx).await;
        });
        Self { addr, shutdown }
    }

    fn addr(&self) -> SocketAddr {
        self.addr
    }
}

impl Drop for GatewayGuard {
    fn drop(&mut self) {
        let _ = self.shutdown.send(true);
    }
}

struct SimpleResponse {
    status: u16,
    body: String,
}

async fn get(addr: SocketAddr, target: &str) -> SimpleResponse {
    let mut stream = TcpStream::connect(addr).await.expect("connect gateway");
    let request =
        format!("GET {target} HTTP/1.1\r\nHost: gateway.test\r\nConnection: close\r\n\r\n");
    stream
        .write_all(request.as_bytes())
        .await
        .expect("write request");
    stream.flush().await.expect("flush request");
    let mut raw = Vec::new();
    timeout(Duration::from_secs(5), stream.read_to_end(&mut raw))
        .await
        .expect("response timeout")
        .expect("read response");
    let text = String::from_utf8_lossy(&raw).into_owned();
    let (head, body) = text
        .split_once("\r\n\r\n")
        .expect("response header terminator");
    let status = head
        .lines()
        .next()
        .and_then(|line| line.split(' ').nth(1))
        .and_then(|value| value.parse().ok())
        .expect("status code");
    SimpleResponse {
        status,
        body: body.to_owned(),
    }
}

fn group_toml(endpoint: &str, upstream: &str, entry_id: &str) -> String {
    format!(
        "name = \"Group {entry_id}\"\n[[entries]]\nid = \"{entry_id}\"\nendpoint_type = \"http_path\"\nendpoint = \"{endpoint}\"\nupstream = \"{upstream}\"\n"
    )
}

fn open_registry(
    label: &str,
    capacity: usize,
) -> (
    tempfile::TempDir,
    Arc<ServiceRegistry>,
    nexcab_daemon::services::RouteChangeConsumer,
) {
    let temp = tempfile::tempdir().expect("temp directory");
    let services_dir = temp.path().join(label);
    fs::create_dir(&services_dir).expect("create services dir");
    let (registry, consumer) =
        ServiceRegistry::open(&services_dir, capacity).expect("open registry");
    (temp, Arc::new(registry), consumer)
}

#[tokio::test]
async fn h2_registration_order_rejects_only_the_second_overlap_and_allows_disjoint_paths() {
    let upstream = Upstream::start().await;

    // Order A: /v1/ first, then overlapping /v1/chat/ fails; original stays.
    let (_temp, registry, consumer) = open_registry("services-a", 8);
    let routes = Arc::new(RegistryRouteSource::new(
        Arc::clone(&registry),
        Some(consumer),
    ));
    let gateway = GatewayGuard::start(Arc::clone(&routes)).await;
    let first = registry
        .add_group("v1", &group_toml("/v1/", &upstream.url("/"), "v1-api"))
        .expect("add prefix");
    assert_eq!(first.snapshot_version, 1);
    let conflict = registry
        .add_group(
            "chat",
            &group_toml("/v1/chat/", &upstream.url("/chat/"), "chat-api"),
        )
        .expect_err("overlapping prefix must fail");
    assert!(matches!(conflict, ServiceError::Conflict { .. }));
    assert_eq!(registry.snapshot_version(), 1);
    assert!(!registry.services_dir().join("chat.toml").exists());
    let response = get(gateway.addr(), "/api/v1/chat/hello").await;
    assert_eq!(response.status, 200);
    assert_eq!(
        upstream
            .targets
            .lock()
            .expect("targets")
            .last()
            .map(String::as_str),
        Some("/chat/hello")
    );
    let directory = get(gateway.addr(), "/api/directory").await;
    assert!(directory.body.contains("\"snapshot_version\":1"));
    assert!(!directory.body.contains("chat-api"));

    // Order B: /v1/chat/ first, then overlapping /v1/ fails; original stays.
    let (_temp, registry, consumer) = open_registry("services-b", 8);
    let routes = Arc::new(RegistryRouteSource::new(
        Arc::clone(&registry),
        Some(consumer),
    ));
    let gateway = GatewayGuard::start(Arc::clone(&routes)).await;
    registry
        .add_group(
            "chat",
            &group_toml("/v1/chat/", &upstream.url("/chat/"), "chat-api"),
        )
        .expect("add chat prefix");
    let conflict = registry
        .add_group("v1", &group_toml("/v1/", &upstream.url("/"), "v1-api"))
        .expect_err("overlapping prefix must fail");
    assert!(matches!(conflict, ServiceError::Conflict { .. }));
    assert_eq!(registry.snapshot_version(), 1);
    assert!(!registry.services_dir().join("v1.toml").exists());
    let chat = get(gateway.addr(), "/api/v1/chat/models").await;
    assert_eq!(chat.status, 200);
    assert_eq!(
        upstream
            .targets
            .lock()
            .expect("targets")
            .last()
            .map(String::as_str),
        Some("/chat/models")
    );
    let missing = get(gateway.addr(), "/api/v1/models").await;
    assert_eq!(missing.status, 404);

    // Disjoint /v1/models exact and /v1/chat/ prefix both work in either order.
    let (_temp, registry, consumer) = open_registry("services-c", 8);
    let routes = Arc::new(RegistryRouteSource::new(
        Arc::clone(&registry),
        Some(consumer),
    ));
    let gateway = GatewayGuard::start(Arc::clone(&routes)).await;
    registry
        .add_group(
            "chat",
            &group_toml("/v1/chat/", &upstream.url("/chat/"), "chat-api"),
        )
        .expect("add chat");
    registry
        .add_group(
            "models",
            &group_toml("/v1/models", &upstream.url("/models-target"), "models-api"),
        )
        .expect("add models");
    assert_eq!(registry.snapshot_version(), 2);
    let models = get(gateway.addr(), "/api/v1/models").await;
    assert_eq!(models.status, 200);
    assert_eq!(
        upstream
            .targets
            .lock()
            .expect("targets")
            .last()
            .map(String::as_str),
        Some("/models-target")
    );
    let chat = get(gateway.addr(), "/api/v1/chat/models").await;
    assert_eq!(chat.status, 200);
    assert_eq!(
        upstream
            .targets
            .lock()
            .expect("targets")
            .last()
            .map(String::as_str),
        Some("/chat/models")
    );
    let missing = get(gateway.addr(), "/api/v1/models/sub").await;
    assert_eq!(missing.status, 404);

    // Order C: prefix /v1/ first, then overlapping exact /v1/models fails.
    let (_temp, registry, consumer) = open_registry("services-d", 8);
    let routes = Arc::new(RegistryRouteSource::new(
        Arc::clone(&registry),
        Some(consumer),
    ));
    let gateway = GatewayGuard::start(Arc::clone(&routes)).await;
    let first = registry
        .add_group("v1", &group_toml("/v1/", &upstream.url("/"), "v1-api"))
        .expect("add prefix");
    assert_eq!(first.snapshot_version, 1);
    let conflict = registry
        .add_group(
            "models",
            &group_toml("/v1/models", &upstream.url("/models-target"), "models-api"),
        )
        .expect_err("exact endpoint overlapping prefix must fail");
    assert!(matches!(conflict, ServiceError::Conflict { .. }));
    assert_eq!(registry.snapshot_version(), 1);
    assert!(!registry.services_dir().join("models.toml").exists());
    let via_prefix = get(gateway.addr(), "/api/v1/models").await;
    assert_eq!(via_prefix.status, 200);
    assert_eq!(
        upstream
            .targets
            .lock()
            .expect("targets")
            .last()
            .map(String::as_str),
        Some("/models")
    );
    let other = get(gateway.addr(), "/api/v1/other").await;
    assert_eq!(other.status, 200);
    assert_eq!(
        upstream
            .targets
            .lock()
            .expect("targets")
            .last()
            .map(String::as_str),
        Some("/other")
    );
    let directory = get(gateway.addr(), "/api/directory").await;
    assert!(directory.body.contains("\"snapshot_version\":1"));
    assert!(!directory.body.contains("models-api"));

    // Order D: exact /v1/models first, then overlapping prefix /v1/ fails.
    let (_temp, registry, consumer) = open_registry("services-e", 8);
    let routes = Arc::new(RegistryRouteSource::new(
        Arc::clone(&registry),
        Some(consumer),
    ));
    let gateway = GatewayGuard::start(Arc::clone(&routes)).await;
    let first = registry
        .add_group(
            "models",
            &group_toml("/v1/models", &upstream.url("/models-target"), "models-api"),
        )
        .expect("add exact");
    assert_eq!(first.snapshot_version, 1);
    let conflict = registry
        .add_group("v1", &group_toml("/v1/", &upstream.url("/"), "v1-api"))
        .expect_err("prefix overlapping exact endpoint must fail");
    assert!(matches!(conflict, ServiceError::Conflict { .. }));
    assert_eq!(registry.snapshot_version(), 1);
    assert!(!registry.services_dir().join("v1.toml").exists());
    let exact = get(gateway.addr(), "/api/v1/models").await;
    assert_eq!(exact.status, 200);
    assert_eq!(
        upstream
            .targets
            .lock()
            .expect("targets")
            .last()
            .map(String::as_str),
        Some("/models-target")
    );
    let missing = get(gateway.addr(), "/api/v1/other").await;
    assert_eq!(missing.status, 404);
    let directory = get(gateway.addr(), "/api/directory").await;
    assert!(directory.body.contains("\"snapshot_version\":1"));
    assert!(!directory.body.contains("v1-api"));
}

#[tokio::test]
async fn gateway_reads_latest_snapshot_and_recovers_after_queue_overflow_and_failures() {
    let upstream = Upstream::start().await;
    let (_temp, registry, consumer) = open_registry("services", 32);
    let routes = Arc::new(RegistryRouteSource::new(
        Arc::clone(&registry),
        Some(consumer),
    ));
    let gateway = GatewayGuard::start(Arc::clone(&routes)).await;

    registry
        .add_group("g0", &group_toml("/g0/", &upstream.url("/"), "g0-api"))
        .expect("add g0");
    assert_eq!(get(gateway.addr(), "/api/g0/x").await.status, 200);

    // Update is visible on the next request and the old route disappears.
    registry
        .update_group("g0", &group_toml("/g0new/", &upstream.url("/"), "g0-api"))
        .expect("update g0");
    assert_eq!(get(gateway.addr(), "/api/g0/x").await.status, 404);
    assert_eq!(get(gateway.addr(), "/api/g0new/x").await.status, 200);

    registry
        .add_group("g1", &group_toml("/g1/", &upstream.url("/"), "g1-api"))
        .expect("add g1");
    // Failed update due to endpoint conflict leaves old routes and version.
    let conflict = registry
        .update_group("g0", &group_toml("/g1/", &upstream.url("/"), "g0-api"))
        .expect_err("conflicting update");
    assert!(matches!(conflict, ServiceError::Conflict { .. }));
    assert_eq!(get(gateway.addr(), "/api/g0new/x").await.status, 200);
    assert_eq!(get(gateway.addr(), "/api/g1/x").await.status, 200);
    let directory = get(gateway.addr(), "/api/directory").await;
    assert!(directory.body.contains("\"snapshot_version\":3"));

    registry.remove_group("g1").expect("remove g1");
    assert_eq!(get(gateway.addr(), "/api/g1/x").await.status, 404);
    assert_eq!(get(gateway.addr(), "/api/g0new/x").await.status, 200);

    // Queue overflow: 40 commits exceed the 32-slot hint queue while the
    // gateway makes no reads. The next request must still see the latest state.
    let mut outcomes = Vec::new();
    for index in 0..40u32 {
        let group_id = format!("h{index}");
        let endpoint = format!("/h{index}/");
        let content = group_toml(&endpoint, &upstream.url("/"), &format!("h{index}-api"));
        let outcome = registry
            .add_group(&group_id, &content)
            .expect("add h group");
        outcomes.push(outcome.notification);
    }
    assert!(
        outcomes[..32]
            .iter()
            .all(|outcome| *outcome == NotificationOutcome::Enqueued)
    );
    assert!(
        outcomes[32..]
            .iter()
            .all(|outcome| *outcome == NotificationOutcome::QueueFull)
    );
    assert_eq!(registry.snapshot_version(), 44);
    let latest = get(gateway.addr(), "/api/h39/x").await;
    assert_eq!(latest.status, 200);
    assert_eq!(
        upstream
            .targets
            .lock()
            .expect("targets")
            .last()
            .map(String::as_str),
        Some("/x")
    );
    let directory = get(gateway.addr(), "/api/directory").await;
    assert!(directory.body.contains("\"snapshot_version\":44"));
    assert!(directory.body.contains("\"entry_id\":\"h39-api\""));

    // After recovery, later notifications are still delivered and observable.
    let next = registry
        .add_group("h40", &group_toml("/h40/", &upstream.url("/"), "h40-api"))
        .expect("add h40");
    assert_eq!(next.notification, NotificationOutcome::Enqueued);
    let latest = get(gateway.addr(), "/api/h40/x").await;
    assert_eq!(latest.status, 200);
    let directory = get(gateway.addr(), "/api/directory").await;
    assert!(directory.body.contains("\"snapshot_version\":45"));

    // Failed reload keeps the previous route table and version.
    let invalid_path = registry.services_dir().join("bad.toml");
    fs::write(&invalid_path, "entries = [").expect("write invalid service file");
    let error = registry.reload().expect_err("invalid reload must fail");
    assert!(matches!(error, ServiceError::Parse { .. }));
    assert_eq!(registry.snapshot_version(), 45);
    assert_eq!(get(gateway.addr(), "/api/h40/x").await.status, 200);
    let directory = get(gateway.addr(), "/api/directory").await;
    assert!(directory.body.contains("\"snapshot_version\":45"));
    fs::remove_file(&invalid_path).expect("remove invalid service file");
}

#[tokio::test]
async fn closed_notification_receiver_does_not_block_latest_snapshot_reads() {
    let upstream = Upstream::start().await;
    let (_temp, registry, consumer) = open_registry("services", 4);
    drop(consumer);
    let outcome = registry
        .add_group(
            "solo",
            &group_toml("/solo/", &upstream.url("/"), "solo-api"),
        )
        .expect("commit with closed receiver");
    assert_eq!(outcome.snapshot_version, 1);
    assert_eq!(outcome.notification, NotificationOutcome::ReceiverClosed);

    let routes = Arc::new(RegistryRouteSource::new(Arc::clone(&registry), None));
    assert!(!routes.has_consumer());
    let gateway = GatewayGuard::start(Arc::clone(&routes)).await;
    assert_eq!(get(gateway.addr(), "/api/solo/x").await.status, 200);
    assert_eq!(
        upstream
            .targets
            .lock()
            .expect("targets")
            .last()
            .map(String::as_str),
        Some("/x")
    );
    let directory = get(gateway.addr(), "/api/directory").await;
    assert_eq!(directory.status, 200);
    assert!(directory.body.contains("\"snapshot_version\":1"));
    assert!(directory.body.contains("\"entry_id\":\"solo-api\""));

    // Further commits with a closed receiver still publish latest snapshots.
    registry
        .update_group(
            "solo",
            &group_toml("/solo2/", &upstream.url("/"), "solo-api"),
        )
        .expect("second commit with closed receiver");
    assert_eq!(get(gateway.addr(), "/api/solo/x").await.status, 404);
    assert_eq!(get(gateway.addr(), "/api/solo2/x").await.status, 200);
}

#[tokio::test]
async fn runtime_sqlite_isolation_and_restart_restore_gateway_routes() {
    let upstream = Upstream::start().await;
    let home_temp = tempfile::tempdir().expect("home temp");
    let home = home_temp.path().join("home");
    write_isolated_daemon_config(&home);
    let database_path = home.join("data").join("nexcab.sqlite");

    let mut runtime = DaemonRuntime::initialize(Some(&home)).expect("initialize runtime");
    runtime
        .services()
        .add_group(
            "web",
            &group_toml("/web/", &upstream.url("/v1/"), "web-api"),
        )
        .expect("add web service");
    let routes = runtime.gateway_routes();
    let gateway = GatewayGuard::start(Arc::clone(&routes)).await;
    let response = get(gateway.addr(), "/api/web/models").await;
    assert_eq!(response.status, 200);
    assert_eq!(
        upstream
            .targets
            .lock()
            .expect("targets")
            .last()
            .map(String::as_str),
        Some("/v1/models")
    );

    // Close SQLite and delete the database file: forwarding must still work.
    runtime.shutdown().expect("shutdown runtime");
    assert!(database_path.exists());
    fs::remove_file(&database_path).expect("remove sqlite file");
    let response = get(gateway.addr(), "/api/web/models").await;
    assert_eq!(response.status, 200);
    assert_eq!(
        upstream
            .targets
            .lock()
            .expect("targets")
            .last()
            .map(String::as_str),
        Some("/v1/models")
    );
    let directory = get(gateway.addr(), "/api/directory").await;
    assert_eq!(directory.status, 200);
    assert!(directory.body.contains("\"entry_id\":\"web-api\""));
    drop(gateway);

    // Restart restores services from files; the snapshot version restarts at 0.
    let mut restarted = DaemonRuntime::initialize(Some(&home)).expect("restart runtime");
    assert_eq!(restarted.services().snapshot_version(), 0);
    let routes = restarted.gateway_routes();
    let gateway = GatewayGuard::start(Arc::clone(&routes)).await;
    let response = get(gateway.addr(), "/api/web/models").await;
    assert_eq!(response.status, 200);
    assert_eq!(
        upstream
            .targets
            .lock()
            .expect("targets")
            .last()
            .map(String::as_str),
        Some("/v1/models")
    );
    let directory = get(gateway.addr(), "/api/directory").await;
    assert!(directory.body.contains("\"snapshot_version\":0"));
    restarted.shutdown().expect("shutdown restarted runtime");
}
