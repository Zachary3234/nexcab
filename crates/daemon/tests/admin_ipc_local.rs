//! Cross-platform local administration IPC roundtrip.
//!
//! Linux runs this test over a Unix domain socket. On Windows the same test
//! compiles and links against the named pipe implementation and is run on a
//! real Windows host.

use std::fs;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::thread;

use nexcab_client::AdminClient;
use nexcab_daemon::admin::AdminServer;
use nexcab_daemon::services::ServiceRegistry;
use nexcab_protocol::admin::{DaemonStatus, NotificationStatus, ServiceEndpointType};

fn sample_status() -> DaemonStatus {
    DaemonStatus {
        software_version: "0.1.0".to_owned(),
        node_id: "a".repeat(64),
        schema_version: 1,
    }
}

fn unique_suffix() -> usize {
    static COUNTER: AtomicUsize = AtomicUsize::new(0);
    COUNTER.fetch_add(1, Ordering::Relaxed)
}

#[cfg(unix)]
mod local_endpoint {
    use std::fs;
    use std::os::unix::fs::DirBuilderExt;
    use std::path::PathBuf;

    use nexcab_platform::AdminEndpoint;

    pub struct EndpointGuard {
        path: PathBuf,
    }

    impl Drop for EndpointGuard {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.path);
        }
    }

    pub fn unique_endpoint(label: &str) -> (EndpointGuard, AdminEndpoint) {
        let path = std::env::temp_dir().join(format!(
            "nexcab-admin-local-{}-{label}-{}",
            std::process::id(),
            super::unique_suffix()
        ));
        fs::DirBuilder::new()
            .mode(0o700)
            .create(&path)
            .expect("create test directory");
        let endpoint = AdminEndpoint::from_path(path.join("admin.sock"));
        (EndpointGuard { path }, endpoint)
    }
}

#[cfg(windows)]
mod local_endpoint {
    use nexcab_platform::AdminEndpoint;

    pub struct EndpointGuard;

    pub fn unique_endpoint(label: &str) -> (EndpointGuard, AdminEndpoint) {
        let name = format!(
            "nexcab-admin-test-{}-{label}-{}",
            std::process::id(),
            super::unique_suffix()
        );
        let endpoint = AdminEndpoint::from_pipe_name(name).expect("valid named pipe name");
        (EndpointGuard, endpoint)
    }
}

#[test]
fn roundtrips_ping_over_local_ipc_endpoint() {
    let (_guard, endpoint) = local_endpoint::unique_endpoint("roundtrip");
    let status = sample_status();
    let server = AdminServer::bind(&endpoint, status.clone()).expect("bind admin server");
    thread::scope(|scope| {
        let handle = scope.spawn(|| server.serve_one());
        let mut client = AdminClient::connect(&endpoint).expect("connect admin client");
        client.ping().expect("ping admin server");
        assert_eq!(client.status().expect("status admin server"), status);
        drop(client);
        let served = handle
            .join()
            .expect("server thread panicked")
            .expect("serve connection");
        assert_eq!(served, 2);
    });
}

#[test]
fn roundtrips_service_commands_over_local_ipc_endpoint() {
    let temp = tempfile::tempdir().expect("temp directory");
    let services_dir = temp.path().join("services");
    fs::create_dir(&services_dir).expect("create services directory");
    let (registry, _receiver) =
        ServiceRegistry::open(&services_dir, 8).expect("open service registry");
    let (_guard, endpoint) = local_endpoint::unique_endpoint("services");
    let server = AdminServer::bind_with_services(&endpoint, sample_status(), Arc::new(registry))
        .expect("bind admin server");
    let content = r#"
name = "Web"
[[entries]]
id = "api"
endpoint_type = "http_path"
endpoint = "/api/"
upstream = "http://127.0.0.1:8080/"
"#;
    thread::scope(|scope| {
        let handle = scope.spawn(|| server.serve_one());
        let mut client = AdminClient::connect(&endpoint).expect("connect admin client");
        let added = client.service_add("web", content).expect("add service");
        assert_eq!(added.snapshot_version, 1);
        assert_eq!(added.notification, NotificationStatus::Delivered);
        let listed = client.service_list().expect("list services");
        assert_eq!(listed.snapshot_version, 1);
        assert_eq!(listed.groups.len(), 1);
        assert_eq!(
            listed.groups[0].entries[0].endpoint_type,
            ServiceEndpointType::HttpPath
        );
        let shown = client.service_show("web").expect("show service");
        assert_eq!(shown.group.group_id, "web");
        drop(client);
        let served = handle
            .join()
            .expect("server thread panicked")
            .expect("serve connection");
        assert_eq!(served, 3);
    });
}
